#!/usr/bin/env python3
"""Deterministic Control-Plane, Data-Plane & Security Policy Verification Harness."""

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from typing import List, Tuple


@dataclass
class CheckResult:
    name: str
    category: str
    passed: bool
    expected: str
    actual: str
    duration_ms: float


def run_cmd(cmd: List[str], timeout: float = 3.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def netns_exec(ns: str, args: List[str], timeout: float = 3.0) -> Tuple[int, str, str]:
    return run_cmd(["ip", "netns", "exec", ns] + args, timeout=timeout)


def check_control_plane() -> List[CheckResult]:
    results: List[CheckResult] = []

    # 1. Verify all 6 namespaces exist
    t0 = time.monotonic()
    rc, out, _ = run_cmd(["ip", "netns", "list"])
    expected_ns = {"isp-wan", "edge-fw", "core-rtr", "host-corp", "host-dmz", "host-mgmt"}
    present_ns = {line.split()[0] for line in out.splitlines() if line.strip()}
    missing = sorted(expected_ns - present_ns)
    results.append(
        CheckResult(
            name="namespaces_present",
            category="control_plane",
            passed=(rc == 0 and not missing),
            expected="All 6 namespaces active",
            actual="All present" if not missing else f"Missing: {missing}",
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 2. Verify edge-fw return summary route
    t0 = time.monotonic()
    rc, out, _ = netns_exec("edge-fw", ["ip", "route", "show", "10.10.0.0/16"])
    has_route = rc == 0 and "via 10.10.0.2" in out
    results.append(
        CheckResult(
            name="edge_return_route",
            category="control_plane",
            passed=has_route,
            expected="10.10.0.0/16 via 10.10.0.2",
            actual=out if out else "route missing",
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 3. Verify 802.1Q VLAN 20 membership on bridge trunk
    t0 = time.monotonic()
    rc, out, _ = run_cmd(["bridge", "vlan", "show", "dev", "veth-br-tr"])
    has_vlan20 = rc == 0 and "20" in out.split()
    results.append(
        CheckResult(
            name="bridge_trunk_vlan20",
            category="control_plane",
            passed=has_vlan20,
            expected="VID 20 tagged on veth-br-tr",
            actual="VID 20 present" if has_vlan20 else "VID 20 missing from trunk",
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    return results


def http_probe(ns: str, url: str, timeout: float = 2.0) -> Tuple[bool, str]:
    py_code = (
        "import urllib.request, sys; "
        f"resp = urllib.request.urlopen('{url}', timeout={timeout}); "
        "print(resp.status)"
    )
    rc, out, err = netns_exec(ns, ["python3", "-c", py_code], timeout=timeout + 0.5)
    if rc == 0 and out == "200":
        return True, "HTTP 200"
    return False, f"blocked/error ({err or out or rc})"


def ping_probe(ns: str, target_ip: str, size: int = 56, df: bool = False) -> Tuple[bool, str]:
    cmd = ["ping", "-c", "1", "-W", "1", "-s", str(size)]
    if df:
        cmd += ["-M", "do"]
    cmd.append(target_ip)
    rc, _, _ = netns_exec(ns, cmd, timeout=2.0)
    return (rc == 0), ("ICMP reply received" if rc == 0 else "packet dropped/unreachable")


def check_data_and_policy() -> List[CheckResult]:
    results: List[CheckResult] = []

    # 4. Allowed Inter-VLAN App Traffic: Corp (VLAN 10) -> DMZ (VLAN 20) TCP/8080
    t0 = time.monotonic()
    ok, detail = http_probe("host-corp", "http://10.10.20.10:8080")
    results.append(
        CheckResult(
            name="corp_to_dmz_app_allowed",
            category="policy_allow",
            passed=ok,
            expected="HTTP 200",
            actual=detail,
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 5. Blocked Admin Port: Corp (VLAN 10) -> DMZ (VLAN 20) TCP/9090
    t0 = time.monotonic()
    ok, detail = http_probe("host-corp", "http://10.10.20.10:9090", timeout=1.2)
    results.append(
        CheckResult(
            name="corp_to_dmz_admin_blocked",
            category="policy_deny",
            passed=(not ok),
            expected="blocked/timeout",
            actual=detail,
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 6. Stateful Isolation: DMZ (VLAN 20) -> Corp (VLAN 10) ICMP must drop
    t0 = time.monotonic()
    ok, detail = ping_probe("host-dmz", "10.10.10.10")
    results.append(
        CheckResult(
            name="dmz_to_corp_lateral_blocked",
            category="policy_deny",
            passed=(not ok),
            expected="packet dropped/unreachable",
            actual=detail,
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 7. Management Plane Reachability: Mgmt (VLAN 30) -> DMZ (VLAN 20)
    t0 = time.monotonic()
    ok, detail = ping_probe("host-mgmt", "10.10.20.10")
    results.append(
        CheckResult(
            name="mgmt_to_dmz_allowed",
            category="policy_allow",
            passed=ok,
            expected="ICMP reply received",
            actual=detail,
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 8. Outbound SNAT / WAN HTTP Reachability: Corp -> ISP WAN (203.0.113.2:80)
    t0 = time.monotonic()
    ok, detail = http_probe("host-corp", "http://203.0.113.2:80")
    results.append(
        CheckResult(
            name="corp_to_wan_snat_allowed",
            category="nat_and_routing",
            passed=ok,
            expected="HTTP 200",
            actual=detail,
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 9. Path MTU Check (1400-byte DF probe across transit link)
    t0 = time.monotonic()
    ok, detail = ping_probe("host-corp", "203.0.113.2", size=1400, df=True)
    results.append(
        CheckResult(
            name="wan_path_mtu_1400_df",
            category="nat_and_routing",
            passed=ok,
            expected="ICMP reply received",
            actual=detail,
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    # 10. Unsolicited Inbound WAN Drop: ISP WAN -> DMZ
    t0 = time.monotonic()
    ok, detail = ping_probe("isp-wan", "10.10.20.10")
    results.append(
        CheckResult(
            name="wan_inbound_unsolicited_blocked",
            category="policy_deny",
            passed=(not ok),
            expected="packet dropped/unreachable",
            actual=detail,
            duration_ms=round((time.monotonic() - t0) * 1000, 2),
        )
    )

    return results


def main() -> int:
    if os.geteuid() != 0:
        print("Error: Run verify_lab.py with sudo or as root.", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Verify NetLab topology and security policies.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report.")
    args = parser.parse_args()

    results = check_control_plane() + check_data_and_policy()
    passed_count = sum(1 for r in results if r.passed)
    total_count = len(results)
    all_passed = passed_count == total_count

    if args.json:
        payload = {
            "summary": {
                "passed": passed_count,
                "total": total_count,
                "status": "PASS" if all_passed else "FAIL",
            },
            "checks": [asdict(r) for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"\n=== NetLab Verification Report ({passed_count}/{total_count} Passed) ===\n")
        for r in results:
            tag = "PASS" if r.passed else "FAIL"
            print(f"[{tag}] {r.name:<34} | expected: {r.expected:<26} | actual: {r.actual} ({r.duration_ms} ms)")
        print()

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
