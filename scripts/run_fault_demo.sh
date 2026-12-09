#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 && -z "${HTB_FAULT_DEMO_NS:-}" ]]; then
  export HTB_FAULT_DEMO_NS=1
  exec unshare -Urn bash "$0" "$@"
fi

cd "$(dirname "$0")/.."
STATE_DIR="${STATE_DIR:-/tmp/htb-reconciler-fault-demo}"
CONFIG_V1="${CONFIG_V1:-examples/htb-policy-v1.json}"
CONFIG_V2="${CONFIG_V2:-examples/htb-policy-v2.json}"
IFACE="${IFACE:-htb0}"

ip link add "$IFACE" type veth peer name "${IFACE}p" 2>/dev/null || true
ip link set "$IFACE" up

python3 -m htb_reconciler.cli --state-dir "$STATE_DIR" --interface "$IFACE" apply --config "$CONFIG_V1"
set +e
python3 -m htb_reconciler.cli --state-dir "$STATE_DIR" --interface "$IFACE" \
  apply --config "$CONFIG_V2" --fault-point after-cutover --fault-mode exception
fault_rc=$?
set -e
echo "fault apply exit=$fault_rc (expected non-zero; automatic rollback result is JSON above)"
python3 -m htb_reconciler.cli --state-dir "$STATE_DIR" --interface "$IFACE" status --config "$CONFIG_V1"
