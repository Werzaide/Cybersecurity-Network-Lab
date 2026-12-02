"""Evaluate the IDS using offline synthetic packet objects, never transmitted."""

import argparse
import hashlib
import json
from pathlib import Path

from scapy.all import ARP, Ether, ICMP, IP, TCP, UDP, Raw

from .analyzer import PacketAnalyzer
from .detection import Rules
from .store import Store

CLIENT = "192.168.77.10"
SERVER = "192.168.77.20"


def evaluate():
    rules = Rules()

    def frame(layer, timestamp=100):
        packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / layer
        packet.time = timestamp
        return packet

    def ip():
        return IP(src=CLIENT, dst=SERVER)

    def tcp_ports(n):
        return (frame(ip() / TCP(dport=10000 + i, flags="S")) for i in range(n))

    def syns(n):
        return (frame(ip() / TCP(dport=8080, flags="S")) for _ in range(n))

    def echoes(n):
        return (frame(ip() / ICMP(type=8)) for _ in range(n))

    def arp(changed):
        return [
            frame(ARP(op=2, psrc=SERVER, hwsrc="02:00:00:00:00:02")),
            frame(ARP(op=2, psrc=SERVER, hwsrc="02:00:00:00:00:03" if changed else "02:00:00:00:00:02"), 111),
        ]

    def volume(reaches_threshold):
        packet = frame(ip() / UDP(dport=9000) / Raw(b"x" * 1400))
        count = (rules.traffic_bytes + len(packet) - 1) // len(packet)
        return (packet for _ in range(count if reaches_threshold else count - 1))

    normal = [
        frame(ip() / TCP(dport=8080, flags="S")),
        frame(IP(src=SERVER, dst=CLIENT) / TCP(sport=8080, flags="SA")),
        frame(ip() / TCP(dport=8080, flags="A")),
        frame(ip() / ICMP(type=8)),
        frame(IP(src=SERVER, dst=CLIENT) / ICMP(type=0)),
    ]
    cases = [
        ("normal", normal, []),
        ("ports-below", tcp_ports(rules.distinct_ports - 1), []),
        ("ports-at", tcp_ports(rules.distinct_ports), ["possible_port_scan"]),
        ("icmp-below", echoes(rules.echo_requests - 1), []),
        ("icmp-at", echoes(rules.echo_requests), ["high_icmp_echo_rate"]),
        ("syn-below", syns(rules.syn_requests - 1), []),
        ("syn-at", syns(rules.syn_requests), ["high_tcp_syn_rate"]),
        ("arp-stable", arp(False), []),
        ("arp-changed", arp(True), ["arp_mapping_changed"]),
        ("volume-below", volume(False), []),
        ("volume-at", volume(True), ["high_traffic_volume"]),
    ]
    results = []
    for name, packets, expected in cases:
        analyzer = PacketAnalyzer(rules)
        for packet in packets:
            analyzer.observe(packet)
        report = analyzer.finish()
        report["source"] = "synthetic"
        report["evaluation_case"] = name
        actual = sorted(a["rule"] for a in report["alerts"])
        results.append({"case": name, "expected": expected, "actual": actual,
                        "passed": actual == expected, "report": report})
    return results


def save_demo(results, path):
    # Explicit, new SQLite file only; never mix evaluation with real lab data.
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb"):
        pass
    store = Store(path=path)
    store.initialize()
    for result in results:
        report = result["report"]
        digest = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
        store.add_capture(digest, "synthetic-" + result["case"], report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo-db", type=Path, help="Create a new, separate SQLite database for dashboard evaluation")
    args = parser.parse_args()
    results = evaluate()
    if args.demo_db:
        try:
            save_demo(results, args.demo_db)
        except FileExistsError:
            parser.exit(2, "Demo database already exists; choose a new path.\n")
    summary = {"passed": sum(r["passed"] for r in results), "total": len(results),
               "cases": [{k: v for k, v in r.items() if k != "report"} for r in results]}
    print(json.dumps(summary, indent=2))
    raise SystemExit(0 if all(r["passed"] for r in results) else 1)


if __name__ == "__main__":
    main()
