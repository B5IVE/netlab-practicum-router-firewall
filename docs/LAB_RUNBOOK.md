# Packet-Level Diagnostic & Fault Isolation Runbook

Use this runbook to isolate each scenario in `scripts/inject_faults.sh` using standard Linux networking and packet capture tools.

## Scenario 1: `route-blackhole`
**Symptom:** `corp_to_wan_snat_allowed` fails while `corp_to_dmz_app_allowed` still succeeds.

**Diagnostic Commands:**
```bash
# 1. Capture transit packets on edge-fw
sudo ip netns exec edge-fw tcpdump -nn -i eth1 icmp or tcp port 80

# 2. Inspect routing tables on both routers
sudo ip netns exec core-rtr ip route show
sudo ip netns exec edge-fw ip route show
