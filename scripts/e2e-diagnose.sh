#!/usr/bin/env bash
# e2e-diagnose.sh - TEMPORARY. Repeats the network setup of run-e2e.sh on the
# CI runner itself (no container, no RDMA traffic) and prints what decides
# whether a ping between veth0 and veth1 works, then tries candidate fixes one
# at a time. Lives only on the scratch branch ci/e2e-rdma-diagnose.
set -uo pipefail

say() { echo "[diag] $*"; }
mac() { cat "/sys/class/net/$1/address" 2>/dev/null || echo "?"; }
macs() { echo "veth0=$(mac veth0) veth1=$(mac veth1)"; }
try_ping() {
    if ping -c 2 -W 1 -I veth0 10.200.0.1 >/dev/null 2>&1; then echo "OK"; else echo "FAIL"; fi
}

say "kernel: $(uname -r)"
say "systemd: $(systemctl --version 2>/dev/null | head -1)"
say "os: $(. /etc/os-release && echo "$PRETTY_NAME")"
say "--- link files that set a MAC address policy"
grep -rs -H "MACAddressPolicy" /usr/lib/systemd/network /etc/systemd/network /run/systemd/network 2>/dev/null || say "(none found)"
say "--- /usr/lib/systemd/network"
ls /usr/lib/systemd/network /etc/systemd/network /run/systemd/network 2>/dev/null
say "--- networkctl"
networkctl list --no-pager 2>/dev/null | head -20 || true
say "--- sysctl before"
sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter \
       net.ipv4.conf.all.accept_local net.ipv4.conf.default.accept_local \
       net.ipv4.conf.all.arp_ignore net.ipv4.conf.all.arp_filter 2>&1
sysctl -w net.ipv4.conf.all.log_martians=1 >/dev/null 2>&1 || true
dmesg -c >/dev/null 2>&1 || true

udevadm monitor --kernel --udev --property --subsystem-match=net >/tmp/udev-monitor.log 2>&1 &
UDEV_PID=$!
sleep 0.5

say "=== create veth pair exactly as run-e2e.sh does"
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip link add veth0 type veth peer name veth1
say "t+0     : $(macs) addr_assign_type veth0=$(cat /sys/class/net/veth0/addr_assign_type) veth1=$(cat /sys/class/net/veth1/addr_assign_type)"
ip addr add 10.200.0.2/24 dev veth0
ip link set veth0 up
sysctl -w net.ipv4.conf.veth0.rp_filter=0 >/dev/null 2>&1 || true
ip addr add 10.200.0.1/24 dev veth1
ip link set veth1 up
sysctl -w net.ipv4.conf.veth1.rp_filter=0 >/dev/null 2>&1 || true
VETH0_MAC=$(mac veth0)
VETH1_MAC=$(mac veth1)
say "read    : veth0=${VETH0_MAC} veth1=${VETH1_MAC}  (these go into the permanent neighbour entries)"
ip neigh replace 10.200.0.1 lladdr "${VETH1_MAC}" dev veth0 nud permanent
ip neigh replace 10.200.0.2 lladdr "${VETH0_MAC}" dev veth1 nud permanent
for wait in 0.05 0.2 0.5 1 2; do
    sleep "${wait}"
    say "after +${wait}s: $(macs)"
done
udevadm settle --timeout=10 2>/dev/null || true
say "settled : $(macs) addr_assign_type veth0=$(cat /sys/class/net/veth0/addr_assign_type) veth1=$(cat /sys/class/net/veth1/addr_assign_type)"
say "--- neighbour entries now"
ip neigh show | grep -E "veth|10\.200" || say "(no veth neighbour entries left)"
say "--- ip -d link"
ip -d link show veth0 | head -4
ip -d link show veth1 | head -4
say "--- addresses and state"
ip -br addr show | grep -E "veth|lo "

ip rule del prio 0 2>/dev/null || true
ip rule add lookup local prio 100
ip route add 10.200.0.1/32 dev veth0 table main 2>/dev/null || true
ip rule add from 10.200.0.2 to 10.200.0.1 lookup main prio 50
ip route add 10.200.0.2/32 dev veth1 table main 2>/dev/null || true
ip rule add to 10.200.0.2 lookup main prio 51
ip rule add to 10.200.0.1 iif veth1 lookup local prio 49
ip rule add to 10.200.0.2 iif veth0 lookup local prio 48
say "--- rules"
ip rule show
say "--- input route lookups (what the kernel does with a packet that arrives)"
ip route get 10.200.0.1 from 10.200.0.2 iif veth1 2>&1 | head -3
ip route get 10.200.0.2 from 10.200.0.1 iif veth0 2>&1 | head -3

say "=== ping as set up: $(try_ping)"
say "--- sysctl of the veths"
sysctl net.ipv4.conf.veth0.rp_filter net.ipv4.conf.veth1.rp_filter \
       net.ipv4.conf.veth0.accept_local net.ipv4.conf.veth1.accept_local 2>&1
say "--- counters"
nstat -az 2>/dev/null | grep -E "IpInAddrErrors|IpInDiscards|IpInNoRoutes|IpExtInNoRoutes|IPReversePathFilter|IpOutNoRoutes|IcmpInErrors|IpInHdrErrors|ArpFilter" || true
ip -s link show veth0 | sed -n 3,6p
ip -s link show veth1 | sed -n 3,6p
say "--- kernel log (martians)"
dmesg 2>/dev/null | tail -15
say "--- packet filter"
iptables -S 2>/dev/null | head -30 || true
nft list ruleset 2>/dev/null | head -60 || true

say "=== candidate A: neighbour entries with the MAC addresses the veths have NOW"
ip neigh replace 10.200.0.1 lladdr "$(mac veth1)" dev veth0 nud permanent
ip neigh replace 10.200.0.2 lladdr "$(mac veth0)" dev veth1 nud permanent
say "ping after A: $(try_ping)"

say "=== candidate B: accept_local=1"
sysctl -w net.ipv4.conf.all.accept_local=1 net.ipv4.conf.veth0.accept_local=1 net.ipv4.conf.veth1.accept_local=1 >/dev/null 2>&1 || true
say "ping after B: $(try_ping)"

say "=== candidate C: checksum offload off"
ethtool -K veth0 tx off rx off >/dev/null 2>&1 || true
ethtool -K veth1 tx off rx off >/dev/null 2>&1 || true
say "ping after C: $(try_ping)"

say "=== candidate D: accept everything on the veths in the packet filter, no connection tracking"
iptables -I INPUT -i veth0 -j ACCEPT 2>/dev/null || true
iptables -I INPUT -i veth1 -j ACCEPT 2>/dev/null || true
iptables -t raw -I PREROUTING -i veth0 -j NOTRACK 2>/dev/null || true
iptables -t raw -I PREROUTING -i veth1 -j NOTRACK 2>/dev/null || true
iptables -t raw -I OUTPUT -o veth0 -j NOTRACK 2>/dev/null || true
iptables -t raw -I OUTPUT -o veth1 -j NOTRACK 2>/dev/null || true
say "ping after D: $(try_ping)"

say "--- counters at the end"
nstat -az 2>/dev/null | grep -E "IpInAddrErrors|IpInDiscards|IpInNoRoutes|IPReversePathFilter|IcmpInErrors" || true
dmesg 2>/dev/null | tail -8

kill "${UDEV_PID}" 2>/dev/null || true
say "--- udev monitor (what the host did to the new devices)"
grep -E "^(KERNEL|UDEV)|ID_NET_LINK_FILE|ID_NET_NAME|INTERFACE=|ACTION=" /tmp/udev-monitor.log | head -80

say "=== clean up, then a second pair WITH explicit MAC addresses (candidate fix)"
for prio in 48 49 50 51 100; do while ip rule del prio "${prio}" 2>/dev/null; do :; done; done
ip rule add lookup local prio 0 2>/dev/null || true
ip link del veth0 2>/dev/null || true
ip link add veth0 address 02:00:0a:c8:00:02 type veth peer name veth1 address 02:00:0a:c8:00:01
say "t+0     : $(macs) addr_assign_type veth0=$(cat /sys/class/net/veth0/addr_assign_type) veth1=$(cat /sys/class/net/veth1/addr_assign_type)"
sleep 2
udevadm settle --timeout=10 2>/dev/null || true
say "settled : $(macs)"
ip link del veth0 2>/dev/null || true
say "done"
