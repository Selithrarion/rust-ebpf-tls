#!/bin/bash
sudo ip netns del ns_server 2>/dev/null
sudo ip netns del ns_client 2>/dev/null

sudo ip netns add ns_server
sudo ip netns add ns_client

sudo ip link add veth_s type veth peer name veth_c

sudo ip link set veth_s netns ns_server
sudo ip link set veth_c netns ns_client

sudo ip netns exec ns_server ip addr add 192.168.10.1/24 dev veth_s
sudo ip netns exec ns_server ip link set veth_s up
sudo ip netns exec ns_server ip link set lo up

sudo ip netns exec ns_client ip addr add 192.168.10.2/24 dev veth_c
sudo ip netns exec ns_client ip link set veth_c up
sudo ip netns exec ns_client ip link set lo up

sudo ip netns exec ns_server ethtool -K veth_s tx off
sudo ip netns exec ns_client ethtool -K veth_c tx off

echo "Server IP: 192.168.10.1 (interface veth_s)"
echo "Client IP: 192.168.10.2 (interface veth_c)"