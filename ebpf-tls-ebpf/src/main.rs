#![no_std]
#![no_main]

use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};
use aya_log_ebpf::{debug, info};
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
};

#[map]
static BLACKLIST: HashMap<u32, u32> = HashMap::with_max_entries(1024, 0);

#[repr(C)]
#[derive(Copy, Clone)]
pub struct RateLimitInfo {
    pub count: u32,
    pub timestamp: u64,
}

#[map]
static RATE_LIMITER: HashMap<u32, RateLimitInfo> = HashMap::with_max_entries(4096, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }

    Ok((start + offset) as *const T)
}

const FNV_PRIME: u32 = 16777619;
const FNV_OFFSET_BASIS: u32 = 2166136261;

const MAX_CIPHER_HASH_BYTES: usize = 64;

#[inline(always)]
unsafe fn hash_ciphers(ctx: &XdpContext, mut offset: usize, len: usize) -> Result<u32, ()> {
    let mut hash = FNV_OFFSET_BASIS;

    let hash_len = if len > MAX_CIPHER_HASH_BYTES {
        MAX_CIPHER_HASH_BYTES
    } else {
        len
    };

    for i in 0..MAX_CIPHER_HASH_BYTES {
        if i >= hash_len {
            break;
        }
        let byte_ptr: *const u8 = ptr_at(ctx, offset)?;
        hash ^= unsafe { *byte_ptr } as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
        offset += 1;
    }

    Ok(hash)
}

const ONE_SECOND_IN_NS: u64 = 1_000_000_000;
const RATE_LIMIT_THRESHOLD: u32 = 10;

#[xdp]
pub fn ebpf_tls(ctx: XdpContext) -> u32 {
    match unsafe { try_ebpf_tls(ctx) } {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

unsafe fn try_ebpf_tls(ctx: XdpContext) -> Result<u32, ()> {
    let packet_size = ctx.data_end() - ctx.data();
    info!(&ctx, "got a package of size {}", packet_size);
    let mut offset = 0;

    let eth_hdr: *const EthHdr = ptr_at(&ctx, offset)?;
    if unsafe { (*eth_hdr).ether_type() } != Ok(EtherType::Ipv4) {
        debug!(&ctx, "Not an IPv4 packet, passing.");
        return Ok(xdp_action::XDP_PASS);
    }
    offset += EthHdr::LEN;

    let ipv4_hdr: *const Ipv4Hdr = ptr_at(&ctx, offset)?;

    let (ip_header_len, proto) = unsafe { ((*ipv4_hdr).ihl(), (*ipv4_hdr).proto) };
    if proto != IpProto::Tcp {
        debug!(&ctx, "-> Not a TCP packet, passing.");
        return Ok(xdp_action::XDP_PASS);
    }
    offset += ip_header_len as usize;

    let tcp_hdr: *const TcpHdr = ptr_at(&ctx, offset)?;
    let dest_port = u16::from_be_bytes(unsafe { (*tcp_hdr).dest });
    debug!(&ctx, "TCP packet received on port {}", dest_port);

    if dest_port == 443 {
        let tcp_header_len = unsafe { (*tcp_hdr).doff() } as usize * 4;
        if !(20..=60).contains(&tcp_header_len) {
            debug!(&ctx, "-> Invalid TCP header length: {}", tcp_header_len);
            return Ok(xdp_action::XDP_PASS);
        }
        offset += tcp_header_len;

        let payload_first_byte_adr: *const u8 = ptr_at(&ctx, offset)?;
        let byte = unsafe { *payload_first_byte_adr };
        if byte == 0x16 {
            offset += 5;

            let handshake_type_adr: *const u8 = ptr_at(&ctx, offset)?;
            if unsafe { *handshake_type_adr } == 0x01 {
                // handshake length (3) + version (2) + random (32)
                offset += 37;

                let session_id_len_adr: *const u8 = ptr_at(&ctx, offset)?;
                let session_id_len = unsafe { *session_id_len_adr } as usize;
                offset += 1;
                offset += session_id_len;

                let cipher_len_adr: *const u16 = ptr_at(&ctx, offset)?;
                let cipher_len = u16::from_be(unsafe { *cipher_len_adr });
                offset += mem::size_of::<u16>();

                let fingerprint =
                    unsafe { hash_ciphers(&ctx, offset, cipher_len as usize)? };

                info!(
                    &ctx,
                    "ClientHello detected! SessionID len: {}, Cipher Suites len: {}, Fingerprint: {}",
                    session_id_len,
                    cipher_len,
                    fingerprint
                );

                if let Some(_) = unsafe { BLACKLIST.get(&fingerprint) } {
                    info!(
                        &ctx,
                        "fingerprint {} found in blacklist, DROPPING", fingerprint
                    );
                    return Ok(xdp_action::XDP_DROP);
                }

                let now = unsafe { bpf_ktime_get_ns() };
                match unsafe { RATE_LIMITER.get(&fingerprint) } {
                    Some(info) => {
                        let mut updated_info = *info;
                        if now - info.timestamp > ONE_SECOND_IN_NS {
                            updated_info.count = 1;
                            updated_info.timestamp = now;
                        } else {
                            updated_info.count += 1;
                        }

                        if updated_info.count > RATE_LIMIT_THRESHOLD {
                            info!(
                                &ctx,
                                "Rate limit exceeded for fingerprint {}! Count: {}. DROPPING!",
                                fingerprint,
                                updated_info.count
                            );
                            return Ok(xdp_action::XDP_DROP);
                        }
                        if let Err(e) = RATE_LIMITER.insert(&fingerprint, &updated_info, 0) {
                            debug!(&ctx, "Failed to update rate limiter: {}", e);
                        }
                    }
                    None => {
                        let info = RateLimitInfo {
                            count: 1,
                            timestamp: now,
                        };
                        if let Err(e) = RATE_LIMITER.insert(&fingerprint, &info, 0) {
                            debug!(&ctx, "Failed to insert into rate limiter: {}", e);
                        }
                    }
                }
            }
        }
    }

    debug!(&ctx, "No match, passing.");
    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
