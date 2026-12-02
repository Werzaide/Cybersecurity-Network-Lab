"""Export versioned, payload-free features from explicitly labelled live sessions."""
import argparse
import csv
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

SCHEMA_VERSION = "1"
WINDOW = 10
FEATURES = (
    "packets_per_second", "bytes_per_second", "mean_packet_size",
    "tcp_ratio", "udp_ratio", "icmp_ratio", "arp_ratio",
    "distinct_tcp_destination_ports", "distinct_sources", "distinct_destinations",
    "initial_syn_ratio", "rst_ratio", "icmp_echo_request_ratio",
)
METADATA = ("schema_version", "session_id", "window_start", "label")
SESSION = re.compile(r"live-\d{8}T\d{6}Z-([0-9a-f]{8})$")


def ratio(a, b):
    return a / b if b else 0.0


def extract(report):
    """Same feature function for dataset export and future inference."""
    packets = report["packets"]
    if packets <= 0:
        raise ValueError("Empty window")
    protocols = report["protocols"]
    tcp = protocols.get("TCP", 0)
    icmp = protocols.get("ICMP", 0)
    flags = report["tcp_flags"]
    return dict(zip(FEATURES, (
        packets / WINDOW, report["captured_bytes"] / WINDOW,
        report["captured_bytes"] / packets,
        *(ratio(protocols.get(p, 0), packets) for p in ("TCP", "UDP", "ICMP", "ARP")),
        len(report["tcp_destination_ports"]), len(report["source_ips"]),
        len(report["destination_ips"]),
        ratio(sum(n for f, n in flags.items() if "S" in f and "A" not in f), tcp),
        ratio(sum(n for f, n in flags.items() if "R" in f), tcp),
        ratio(report["icmp_types"].get("echo_request", 0), icmp),
    )))


def export(database, output, label):
    """Read only a dedicated, operator-labelled SQLite recording database."""
    if label not in ("benign", "controlled_test", "unlabelled"):
        raise ValueError("Invalid session label")
    database, output = Path(database), Path(output)
    if database.resolve() == output.resolve():
        raise ValueError("Dataset must not overwrite the database")
    sessions = {}
    stats = {"eligible": 0, "excluded": 0, "sessions": 0}
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        for filename, raw in db.execute("SELECT filename, report FROM captures WHERE filename LIKE 'live-%'"):
            match = SESSION.fullmatch(filename)
            report = json.loads(raw)
            if not match or report.get("source") != "live" or not report.get("window_start"):
                stats["excluded"] += 1
                continue
            stamp = datetime.fromisoformat(report["window_start"])
            if stamp.tzinfo is None:
                raise ValueError("Window timestamp needs a timezone")
            sessions.setdefault(match.group(1), []).append((stamp, report))
    output.parent.mkdir(parents=True, exist_ok=True)
    stats["sessions"] = len(sessions)
    with output.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=METADATA + FEATURES)
        writer.writeheader()
        for session, windows in sorted(sessions.items()):
            windows.sort(key=lambda pair: pair[0])
            for i, (stamp, report) in enumerate(windows):
                # Discard edges conservatively: capture can start/end mid-window.
                if (i == 0 or i == len(windows) - 1 or report["packets"] <= 0
                    or report.get("sensor_dropped_packets", 0)
                    or report.get("sensor_late_packets", 0)
                    or report.get("detection_skipped_timestamps", 0)):
                    stats["excluded"] += 1
                    continue
                writer.writerow(dict(schema_version=SCHEMA_VERSION, session_id=session,
                                     window_start=stamp.isoformat(), label=label, **extract(report)))
                stats["eligible"] += 1
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--label", choices=("benign", "controlled_test", "unlabelled"), required=True,
                        help="Operator-provided label for all sessions in this dedicated database")
    args = parser.parse_args()
    try:
        stats = export(args.database, args.output, args.label)
        print(json.dumps(stats, indent=2))
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Feature export failed: {error}\n")


if __name__ == "__main__":
    main()
