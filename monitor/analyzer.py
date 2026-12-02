"""Summarize packet metadata from local PCAP and PCAPNG files."""

import argparse
import json
from collections import Counter
from pathlib import Path

from scapy.all import ARP, ICMP, IP, IPv6, TCP, UDP, PcapReader
from scapy.error import Scapy_Exception

from .detection import Detector


def analyze_capture(path, rules=None):
    detector = Detector(rules)
    protocols = Counter()
    sources = Counter()
    destinations = Counter()
    tcp_flags = Counter()
    tcp_ports = Counter()
    arp_operations = Counter()
    icmp_types = Counter()
    packets = captured_bytes = 0

    # Stream packets instead of retaining the entire capture in memory.
    with PcapReader(str(path)) as reader:
        for packet in reader:
            detector.observe(packet)
            packets += 1
            captured_bytes += len(packet)
            if ARP in packet:
                protocols["ARP"] += 1
                op = int(packet[ARP].op)
                arp_operations[{1: "request", 2: "reply"}.get(op, str(op))] += 1
                continue

            network = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
            if network is not None:
                sources[str(network.src)] += 1
                destinations[str(network.dst)] += 1

            if TCP in packet:
                protocols["TCP"] += 1
                tcp = packet[TCP]
                tcp_flags[str(tcp.flags)] += 1
                tcp_ports[int(tcp.dport)] += 1
            elif UDP in packet:
                protocols["UDP"] += 1
            elif ICMP in packet:
                protocols["ICMP"] += 1
                kind = int(packet[ICMP].type)
                icmp_types[{8: "echo_request", 0: "echo_reply"}.get(kind, str(kind))] += 1
            elif network is not None:
                protocols["Other IP"] += 1
            else:
                protocols["Other"] += 1

    alerts = detector.finish()
    return {
        "alert_count": len(alerts),
        "alerts": alerts,
        "detection_skipped_timestamps": detector.skipped_timestamps,
        "packets": packets,
        "captured_bytes": captured_bytes,
        "protocols": dict(protocols),
        "source_ips": dict(sources),
        "destination_ips": dict(destinations),
        "tcp_flags": dict(tcp_flags),
        "tcp_destination_ports": {str(port): count for port, count in tcp_ports.items()},
        "arp_operations": dict(arp_operations),
        "icmp_types": dict(icmp_types),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Local PCAP or PCAPNG capture")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    try:
        report = analyze_capture(args.capture)
        result = json.dumps(report, indent=2, sort_keys=True)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            # Do not overwrite an existing capture or report accidentally.
            with args.output.open("x", encoding="utf-8") as output:
                output.write(result + "\n")
        print(result)
    except (OSError, ValueError, Scapy_Exception, EOFError) as error:
        parser.exit(1, f"Could not analyze capture: {error}\n")


if __name__ == "__main__":
    main()
