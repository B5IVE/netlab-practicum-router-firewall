# NetLab Practicum: Multi-VLAN Routing, Stateful Firewalling & Automated Verification

A reproducible, code-defined network engineering lab built with **Linux network namespaces**, **802.1Q VLAN-filtering bridges**, **`iptables` stateful policy enforcement**, **controlled fault injection**, and a **Python verification suite**.

## Architecture & Topology

```text
                                  [ isp-wan ]
                                203.0.113.2/30
                                      |  (HTTP :80)
                                      |
                                203.0.113.1/30  (eth0 - WAN)
                                [  edge-fw  ]   SNAT (MASQUERADE) + Perimeter ACL
                                 10.10.0.1/30   (eth1 - Transit)
                                      |
                                 10.10.0.2/30   (eth0 - Transit)
                                [ core-rtr  ]   Inter-VLAN Router + Stateful Firewall
                                  eth1 (Trunk: 802.1Q VLANs 10, 20, 30)
                                      |
                          +-----------+-----------+
                          |       [ sw-core ]     |  Linux VLAN-Filtering Bridge
                          +-----+-----------+-----+
                                |           |
             +------------------+           +------------------+
             | (VLAN 10 Access)             | (VLAN 20 Access) | (VLAN 30 Access)
       [ host-corp ]                  [ host-dmz ]       [ host-mgmt ]
      10.10.10.10/24                 10.10.20.10/24     10.10.30.10/24
      GW: 10.10.10.1                 GW: 10.10.20.1     GW: 10.10.30.1
                                     (:8080 App, :9090 Admin)
```

## IP & VLAN Addressing Plan

| Segment | VLAN ID | Subnet | Gateway | Endpoint IP | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ISP WAN** | Untranslated | `203.0.113.0/30` | `203.0.113.1` (`edge-fw`) | `203.0.113.2` (`isp-wan`) | Simulated external internet |
| **Transit Link** | Untranslated | `10.10.0.0/30` | `10.10.0.1` (`edge-fw`) | `10.10.0.2` (`core-rtr`) | Edge-to-Core routed transit |
| **Corp LAN** | `10` | `10.10.10.0/24` | `10.10.10.1` (`eth1.10`) | `10.10.10.10` (`host-corp`) | Internal user workstations |
| **App / DMZ** | `20` | `10.10.20.0/24` | `10.10.20.1` (`eth1.20`) | `10.10.20.10` (`host-dmz`) | Application & restricted admin ports |
| **Management** | `30` | `10.10.30.0/24` | `10.10.30.1` (`eth1.30`) | `10.10.30.10` (`host-mgmt`) | Out-of-band admin & telemetry |

## Stateful Security Policy Matrix

| Source | Destination | Protocol / Port | Action | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `Corp (VLAN 10)` | `DMZ (VLAN 20)` | `TCP/8080` | **ALLOW** | Permitted application traffic |
| `Corp (VLAN 10)` | `DMZ (VLAN 20)` | `TCP/9090`, `ICMP` | **DROP** | Block admin port & lateral probing |
| `DMZ (VLAN 20)` | `Corp (VLAN 10)` | `Any (NEW)` | **DROP** | Prevent DMZ-to-LAN lateral movement |
| `Mgmt (VLAN 30)` | `All VLANs & WAN` | `Any` | **ALLOW** | Administrative & monitoring access |
| `Internal VLANs` | `ISP WAN` | `Any (SNAT)` | **ALLOW** | Outbound internet via `MASQUERADE` |
| `ISP WAN` | `Internal RFC1918` | `Any (NEW)` | **DROP** | Block unsolicited inbound traffic |

## Quickstart

### Prerequisites
* Linux host or VM (Ubuntu/Debian/RHEL) with `iproute2`, `iptables`, `tcpdump`, and `python3`
* Root/`sudo` privileges to manage kernel network namespaces and bridges

### 1. Clone & Provision the Topology
```bash
git clone [https://github.com/B5IVE/netlab-practicum-router-firewall.git](https://github.com/B5IVE/netlab-practicum-router-firewall.git)
cd netlab-practicum-router-firewall
chmod +x scripts/*.sh tests/verify_lab.py

sudo ./scripts/setup_lab.sh
```

### 2. Run the Automated Verification Suite
```bash
sudo python3 tests/verify_lab.py
# Optional machine-readable output for CI pipelines:
sudo python3 tests/verify_lab.py --json
```

### 3. Inject & Diagnose Controlled Network Faults
```bash
# Simulate real-world operational failures:
sudo ./scripts/inject_faults.sh route-blackhole
sudo ./scripts/inject_faults.sh acl-misconfig
sudo ./scripts/inject_faults.sh vlan-trunk-drop
sudo ./scripts/inject_faults.sh mtu-blackhole

# Re-run tests to observe deterministic failure detection:
sudo python3 tests/verify_lab.py

# Restore healthy baseline:
sudo ./scripts/inject_faults.sh restore
```

### 4. Tear Down the Lab Cleanly
```bash
sudo ./scripts/teardown_lab.sh
```
