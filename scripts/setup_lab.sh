#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Error: Run this script with sudo or as root." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_DIR="/tmp/netlab-pids"

# Clean any prior lab state before provisioning
"${SCRIPT_DIR}/teardown_lab.sh" >/dev/null 2>&1 || true
mkdir -p "${PID_DIR}"

echo "[1/6] Creating network namespaces..."
for ns in isp-wan edge-fw core-rtr host-corp host-dmz host-mgmt; do
  ip netns add "${ns}"
  ip netns exec "${ns}" ip link set lo up
done

echo "[2/6] Wiring point-to-point transit links..."
# ISP WAN <-> Edge Firewall
ip link add veth-isp type veth peer name veth-edge-wan
ip link set veth-isp netns isp-wan
ip link set veth-edge-wan netns edge-fw
ip netns exec isp-wan ip link set veth-isp name eth0
ip netns exec edge-fw ip link set veth-edge-wan name eth0

# Edge Firewall <-> Core Router
ip link add veth-edge-lan type veth peer name veth-rtr-wan
ip link set veth-edge-lan netns edge-fw
ip link set veth-rtr-wan netns core-rtr
ip netns exec edge-fw ip link set veth-edge-lan name eth1
ip netns exec core-rtr ip link set veth-rtr-wan name eth0

echo "[3/6] Provisioning 802.1Q VLAN-filtering bridge (sw-core)..."
ip link add sw-core type bridge vlan_filtering 1
ip link set sw-core up

# Trunk link: core-rtr <-> sw-core (VLANs 10, 20, 30 tagged)
ip link add veth-rtr-tr type veth peer name veth-br-tr
ip link set veth-rtr-tr netns core-rtr
ip netns exec core-rtr ip link set veth-rtr-tr name eth1
ip link set veth-br-tr master sw-core
ip link set veth-br-tr up

bridge vlan del vid 1 dev veth-br-tr
for vid in 10 20 30; do
  bridge vlan add vid "${vid}" dev veth-br-tr
done

# Access ports: endpoints <-> sw-core
attach_access_port() {
  local ns="$1"
  local veth_ns="$2"
  local veth_br="$3"
  local vid="$4"

  ip link add "${veth_ns}" type veth peer name "${veth_br}"
  ip link set "${veth_ns}" netns "${ns}"
  ip netns exec "${ns}" ip link set "${veth_ns}" name eth0
  ip link set "${veth_br}" master sw-core
  ip link set "${veth_br}" up

  bridge vlan del vid 1 dev "${veth_br}"
  bridge vlan add vid "${vid}" pvid untagged dev "${veth_br}"
}

attach_access_port "host-corp" "veth-corp" "veth-br-corp" 10
attach_access_port "host-dmz"  "veth-dmz"  "veth-br-dmz"  20
attach_access_port "host-mgmt" "veth-mgmt" "veth-br-mgmt" 30

echo "[4/6] Configuring IP addressing, VLAN sub-interfaces, and routing..."
# isp-wan (intentionally has NO route back to 10.10.0.0/16 to validate SNAT)
ip netns exec isp-wan ip addr add 203.0.113.2/30 dev eth0
ip netns exec isp-wan ip link set eth0 up

# edge-fw
ip netns exec edge-fw ip addr add 203.0.113.1/30 dev eth0
ip netns exec edge-fw ip addr add 10.10.0.1/30 dev eth1
ip netns exec edge-fw ip link set eth0 up
ip netns exec edge-fw ip link set eth1 up
ip netns exec edge-fw sysctl -qw net.ipv4.ip_forward=1
ip netns exec edge-fw ip route add default via 203.0.113.2 dev eth0
ip netns exec edge-fw ip route add 10.10.0.0/16 via 10.10.0.2 dev eth1

# core-rtr
ip netns exec core-rtr ip addr add 10.10.0.2/30 dev eth0
ip netns exec core-rtr ip link set eth0 up
ip netns exec core-rtr ip link set eth1 up

for vid in 10 20 30; do
  ip netns exec core-rtr ip link add link eth1 name "eth1.${vid}" type vlan id "${vid}"
  ip netns exec core-rtr ip addr add "10.10.${vid}.1/24" dev "eth1.${vid}"
  ip netns exec core-rtr ip link set "eth1.${vid}" up
done

ip netns exec core-rtr sysctl -qw net.ipv4.ip_forward=1
ip netns exec core-rtr ip route add default via 10.10.0.1 dev eth0

# Endpoints
configure_host() {
  local ns="$1"
  local ip_cidr="$2"
  local gw="$3"

  ip netns exec "${ns}" ip addr add "${ip_cidr}" dev eth0
  ip netns exec "${ns}" ip link set eth0 up
  ip netns exec "${ns}" ip route add default via "${gw}" dev eth0
}

configure_host "host-corp" "10.10.10.10/24" "10.10.10.1"
configure_host "host-dmz"  "10.10.20.10/24" "10.10.20.1"
configure_host "host-mgmt" "10.10.30.10/24" "10.10.30.1"

echo "[5/6] Applying stateful firewall & NAT policies..."
# edge-fw: SNAT outbound + block unsolicited inbound
ip netns exec edge-fw iptables -F
ip netns exec edge-fw iptables -t nat -F
ip netns exec edge-fw iptables -P FORWARD DROP
ip netns exec edge-fw iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip netns exec edge-fw iptables -A FORWARD -i eth1 -o eth0 -s 10.10.0.0/16 -j ACCEPT
ip netns exec edge-fw iptables -t nat -A POSTROUTING -s 10.10.0.0/16 -o eth0 -j MASQUERADE

# core-rtr: Zero-trust inter-VLAN segmentation
ip netns exec core-rtr iptables -F
ip netns exec core-rtr iptables -P FORWARD DROP
ip netns exec core-rtr iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Mgmt VLAN 30: full administrative reachability
ip netns exec core-rtr iptables -A FORWARD -i eth1.30 -j ACCEPT
# Corp VLAN 10 -> DMZ VLAN 20: TCP/8080 only
ip netns exec core-rtr iptables -A FORWARD -i eth1.10 -o eth1.20 -p tcp --dport 8080 -j ACCEPT
# Corp & DMZ -> WAN outbound
ip netns exec core-rtr iptables -A FORWARD -i eth1.10 -o eth0 -j ACCEPT
ip netns exec core-rtr iptables -A FORWARD -i eth1.20 -o eth0 -j ACCEPT

echo "[6/6] Starting mock application & WAN services..."
ip netns exec host-dmz python3 -m http.server 8080 --bind 10.10.20.10 >/dev/null 2>&1 &
echo $! > "${PID_DIR}/dmz-8080.pid"

ip netns exec host-dmz python3 -m http.server 9090 --bind 10.10.20.10 >/dev/null 2>&1 &
echo $! > "${PID_DIR}/dmz-9090.pid"

ip netns exec isp-wan python3 -m http.server 80 --bind 203.0.113.2 >/dev/null 2>&1 &
echo $! > "${PID_DIR}/isp-80.pid"

sleep 0.5
echo "Lab provisioned successfully. Run 'sudo python3 tests/verify_lab.py' to validate."
