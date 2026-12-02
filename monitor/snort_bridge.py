"""Normalize Snort 3 JSON alerts from stdin; store metadata only."""
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from ipaddress import ip_address

from .notify import desktop_alert
from .store import Store

TEST_RULE = "1:1000001:1"


def normalize(event):
    rule = str(event["rule"])
    if not re.fullmatch(r"\d{1,10}:\d{1,10}:\d{1,10}", rule):
        raise ValueError("Invalid rule ID")
    priority = int(event.get("priority", 3))
    timestamp = datetime.fromtimestamp(float(event["seconds"]), timezone.utc).isoformat()
    def address(key):
        value = event.get(key)
        return str(ip_address(value)) if value else None
    return {
        "engine": "snort", "rule": rule, "severity": {1: "high", 2: "medium"}.get(priority, "low"),
        "timestamp": timestamp, "source": address("src_addr"), "destination": address("dst_addr"),
        "observed": str(event.get("msg", "Snort rule match"))[:500],
        "threshold": None, "window_seconds": None, "test": rule == TEST_RULE,
        "protocol": str(event.get("proto", ""))[:20],
        "signature": rule, "priority": priority,
    }


def save_event(store, event):
    alert = normalize(event)
    # Include packet number and precise Snort timestamp when present. Suppress identical replays.
    identity = [alert, event.get("pkt_num"), event.get("timestamp")]
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    report = {"source": "snort", "packets": 0, "captured_bytes": 0, "alert_count": 1,
              "alerts": [alert], "detection_skipped_timestamps": 0}
    report.update({name: {} for name in ("protocols", "source_ips", "destination_ips",
                                       "tcp_flags", "tcp_destination_ports", "arp_operations", "icmp_types")})
    # Packet counters are zero: Scapy is responsible for counting captured traffic.
    inserted = store.add_capture(digest, "snort-" + digest[:12], report)
    if inserted:
        desktop_alert(1, "Snort test" if alert["test"] else "Snort", alert["observed"])
    return inserted


def main():
    store = Store()
    store.initialize()
    print("Snort JSON bridge ready.", file=sys.stderr, flush=True)
    for line in sys.stdin:
        if len(line) > 65536 or not line.lstrip().startswith("{"):
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                continue
            if save_event(store, event):
                print("Snort alert stored", file=sys.stderr, flush=True)
        except (KeyError, ValueError, TypeError, OverflowError, OSError) as exc:
            print(f"Skipped Snort record: {exc}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
