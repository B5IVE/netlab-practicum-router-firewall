#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Error: Run this script with sudo or as root." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:-}"

usage() {
  cat <<EOF
Usage: sudo $0 <scenario>

Scenarios:
  route-blackhole   Remove return summary route on edge-fw (breaks WAN return traffic)
  acl-misconfig     Insert broad DROP rule on core-rtr blocking Corp -> DMZ:8080
  vlan-trunk-drop   Strip VLAN 20 from bridge trunk port veth-br-tr (isolates DMZ)
  mtu-blackhole     Clamp transit link MTU to 900 bytes with ICMP frag-needed dropped
  restore           Restore healthy baseline topology
EOF
  exit 1
}

[[ -z "${MODE}" ]] && usage

case "${MODE}" in
  route-blackhole)
    ip netns exec edge-fw ip route del 10.10.0.0/16 2>/dev/null || true
    echo "[FAULT INJECTED] Removed return route 10.10.0.0/16 on edge-fw."
    ;;
  acl-misconfig)
    ip netns exec core-rtr iptables -I FORWARD 1 -i eth1.10 -o eth1.20 -j DROP
    echo "[FAULT INJECTED] Inserted top-priority DROP ACL for VLAN 10 -> VLAN 20 on core-rtr."
    ;;
  vlan-trunk-drop)
    bridge vlan del vid 20 dev veth-br-tr 2>/dev/null || true
    echo "[FAULT INJECTED] Removed VLAN 20 tag from trunk port veth-br-tr on sw-core."
    ;;
  mtu-blackhole)
    ip netns exec edge-fw ip link set dev eth1 mtu 900
    ip netns exec core-rtr ip link set dev eth0 mtu 900
    ip netns exec edge-fw iptables -I FORWARD 1 -p icmp --icmp-type fragmentation-needed -j DROP
    echo "[FAULT INJECTED] Lowered transit MTU to 900 and blocked ICMP Type 3 Code 4 (PMTUD blackhole)."
    ;;
  restore)
    "${SCRIPT_DIR}/setup_lab.sh"
    ;;
  *)
    usage
    ;;
esac
