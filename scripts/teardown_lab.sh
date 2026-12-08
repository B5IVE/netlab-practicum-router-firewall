#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Error: Run this script with sudo or as root." >&2
  exit 1
fi

PID_DIR="/tmp/netlab-pids"

if [[ -d "${PID_DIR}" ]]; then
  for pid_file in "${PID_DIR}"/*.pid; do
    [[ -e "${pid_file}" ]] || continue
    pid="$(cat "${pid_file}")"
    kill "${pid}" >/dev/null 2>&1 || true
  done
  rm -rf "${PID_DIR}"
fi

for ns in isp-wan edge-fw core-rtr host-corp host-dmz host-mgmt; do
  if ip netns list | grep -qw "${ns}"; then
    ip netns del "${ns}"
  fi
done

if ip link show sw-core >/dev/null 2>&1; then
  ip link del sw-core
fi

echo "Lab environment torn down cleanly."
