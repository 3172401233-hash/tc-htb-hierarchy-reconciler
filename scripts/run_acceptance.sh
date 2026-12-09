#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# The acceptance harness creates veth pairs.  Unprivileged users can run it
# inside a user+network namespace; root can run it directly on the host.
if [[ "${HTB_RECONCILER_USE_UNSHARE:-1}" == "1" && "$(id -u)" -ne 0 && -z "${HTB_RECONCILER_ACCEPT_NS:-}" ]]; then
  exec unshare -Urn python3 -m htb_reconciler.acceptance "$@"
fi
exec python3 -m htb_reconciler.acceptance "$@"
