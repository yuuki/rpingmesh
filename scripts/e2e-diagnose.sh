#!/usr/bin/env bash
# e2e-diagnose.sh - TEMPORARY. Repeats the network setup of run-e2e.sh on the
# CI runner itself (no container, no RDMA traffic), several times, and shows
# for each trial: the MAC addresses the script read right after it created the
# veth pair, the MAC addresses the veths have one second later, and whether
# the two ends can reach each other. Lives only on the scratch branch
# ci/e2e-rdma-diagnose.
set -uo pipefail

say() { echo "[diag] $*"; }
mac() { cat "/sys/class/net/$1/address" 2>/dev/null || echo "?"; }
try_ping() {
    if ping -c 2 -W 1 -I veth0 10.200.0.1 >/dev/null 2>&1; then echo "OK"; else echo "FAIL"; fi
}

cleanup() {
    for prio in 48 49 50 51 100; do while ip rule del prio "${prio}" 2>/dev/null; do :; done; done
    ip rule show | grep -q "^0:.*lookup local" || ip rule add lookup local prio 0 2>/dev/null || true
    ip link del veth0 2>/dev/null || true
}

# trial <number> <random|fixed>
trial() {
    local n="$1" mode="$2" r0 r1 n0 n1 changed p1 p2
    if [ "${mode}" = "fixed" ]; then
        ip link add veth0 address 02:00:0a:c8:00:02 type veth peer name veth1 address 02:00:0a:c8:00:01
    else
        ip link add veth0 type veth peer name veth1
    fi
    # The same commands, in the same order, as run-e2e.sh on main.
    ip addr add 10.200.0.2/24 dev veth0
    ip link set veth0 up
    sysctl -w net.ipv4.conf.veth0.rp_filter=0 >/dev/null 2>&1 || true
    ip addr add 10.200.0.1/24 dev veth1
    ip link set veth1 up
    sysctl -w net.ipv4.conf.veth1.rp_filter=0 >/dev/null 2>&1 || true
    r0=$(mac veth0)
    r1=$(mac veth1)
    ip neigh replace 10.200.0.1 lladdr "${r1}" dev veth0 nud permanent
    ip neigh replace 10.200.0.2 lladdr "${r0}" dev veth1 nud permanent

    sleep 1
    udevadm settle --timeout=10 2>/dev/null || true
    n0=$(mac veth0)
    n1=$(mac veth1)
    changed=no
    if [ "${r0}" != "${n0}" ] || [ "${r1}" != "${n1}" ]; then changed=yes; fi

    ip rule del prio 0 2>/dev/null || true
    ip rule add lookup local prio 100
    ip route add 10.200.0.1/32 dev veth0 table main 2>/dev/null || true
    ip rule add from 10.200.0.2 to 10.200.0.1 lookup main prio 50
    ip route add 10.200.0.2/32 dev veth1 table main 2>/dev/null || true
    ip rule add to 10.200.0.2 lookup main prio 51
    ip rule add to 10.200.0.1 iif veth1 lookup local prio 49
    ip rule add to 10.200.0.2 iif veth0 lookup local prio 48

    p1=$(try_ping)
    p2="-"
    if [ "${changed}" = "yes" ]; then
        ip neigh replace 10.200.0.1 lladdr "${n1}" dev veth0 nud permanent
        ip neigh replace 10.200.0.2 lladdr "${n0}" dev veth1 nud permanent
        p2=$(try_ping)
    fi
    say "trial ${n} (${mode} MAC): read veth0=${r0} veth1=${r1} | 1s later veth0=${n0} veth1=${n1} | changed=${changed} | ping=${p1} | ping after the neighbour entries are corrected=${p2}"
    cleanup
}

say "kernel: $(uname -r)"
say "systemd: $(systemctl --version 2>/dev/null | head -1)"
say "--- link files that set a MAC address policy"
grep -rs -H "MACAddressPolicy" /usr/lib/systemd/network /etc/systemd/network /run/systemd/network 2>/dev/null || say "(none found)"
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
cleanup

say "=== 12 trials as run-e2e.sh on main does it (the kernel chooses the MAC addresses)"
for i in $(seq 1 12); do trial "${i}" random; done

say "=== 6 trials with MAC addresses set at creation (the fix)"
for i in $(seq 1 6); do trial "${i}" fixed; done
say "done"
