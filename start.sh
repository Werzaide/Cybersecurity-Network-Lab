#!/usr/bin/env bash
# Run only on the isolated Kali VM. Invoke with bash start.sh.
set -euo pipefail
cd "$(dirname "$0")"
if [[ $EUID -eq 0 ]]; then echo "Run as your normal desktop user."; exit 1; fi
if [[ ! -x .venv/bin/python || ! -f frontend/dist/index.html ]]; then
  echo "Install the Python dependencies and build the frontend first."; exit 1
fi
if ip route show default | grep -q . || ip -6 route show default | grep -q .; then
  echo "Disconnect NAT and verify network isolation first."; exit 1
fi
if ! ip -4 addr show dev eth0 | grep -q '192\.168\.77\.10/24'; then
  echo "Expected lab IP on eth0 not found."; exit 1
fi
command -v dumpcap >/dev/null
command -v snort >/dev/null
config="${SNORT_CONFIG:-/etc/snort/snort.lua}"
if [[ ! -f "$config" ]]; then echo "Set SNORT_CONFIG to your installed Snort 3 Lua configuration."; exit 1; fi
# Prefer the locally installed community rules; an explicit override is useful for tests.
if [[ -z "${SNORT_RULES:-}" && -s data/snort/community.rules ]]; then
  SNORT_RULES="$PWD/data/snort/community.rules"
fi
if [[ -n "${SNORT_RULES:-}" ]]; then
  if [[ ! -r "$SNORT_RULES" || ! -s "$SNORT_RULES" ]]; then
    echo "Snort rules file is missing, empty or unreadable: $SNORT_RULES" >&2
    exit 1
  fi
  echo "Snort additional rules: $SNORT_RULES"
else
  echo "No additional Snort rules selected; coverage depends on the Lua configuration." >&2
fi
args=(-c "$config" -A alert_json --lua "alert_json = {file = false, fields = 'timestamp seconds pkt_num proto src_addr dst_addr rule msg priority action'}")
if [[ -n "${SNORT_RULES:-}" ]]; then args+=(-R "$SNORT_RULES"); fi
sudo -v
snort -T "${args[@]}"
batch_args=(--config "$config")
if [[ -n "${SNORT_RULES:-}" ]]; then batch_args+=(--rules "$SNORT_RULES"); fi
export MONITOR_DESKTOP_NOTIFY="${MONITOR_DESKTOP_NOTIFY:-1}"
# Job control gives each pipeline a separate group for cleanup.
set -m
pids=()
cleanup() {
  trap - EXIT INT TERM
  for pid in "${pids[@]}"; do kill -TERM -- "-$pid" 2>/dev/null || true; done
  wait || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
.venv/bin/python -m uvicorn monitor.api:app --host 127.0.0.1 --port 8000 &
pids+=("$(jobs -p %+)")
sudo -n dumpcap -i eth0 -p -F pcap -w - | .venv/bin/python -m monitor.live --stdin &
pids+=("$(jobs -p %+)")
sudo -n dumpcap -i eth0 -p -F pcap -s 65535 -w - | .venv/bin/python -m monitor.snort_batch "${batch_args[@]}" &
pids+=("$(jobs -p %+)")
echo "Dashboard: http://127.0.0.1:8000 — Ctrl+C stops the stack."
# Exit if any component stops, rather than silently pretending to monitor.
wait -n
