"""Summarize packet metadata from local PCAP and PCAPNG files."""

import argparse
import json
from collections import Counter
from pathlib import Path

from scapy.all import ARP, ICMP, IP, IPv6, TCP, UDP, PcapReader
from scapy.error import Scapy_Exception

from .detection import Detector


class PacketAnalyzer:
    """Incremental packet statistics; no packet objects retained."""

    def __init__(self, rules=None):
        self.detector = Detector(rules)
        self.protocols = Counter()
        self.sources = Counter()
        self.destinations = Counter()
        self.tcp_flags = Counter()
        self.tcp_ports = Counter()
        self.arp_operations = Counter()
        self.icmp_types = Counter()
        self.packets = self.captured_bytes = 0

    def observe(self, packet):
        self.detector.observe(packet)
        self.packets += 1
        self.captured_bytes += len(packet)
        if ARP in packet:
            self.protocols["ARP"] += 1
            op = int(packet[ARP].op)
            self.arp_operations[{1: "request", 2: "reply"}.get(op, str(op))] += 1
            return
        network = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
        if network is not None:
            self.sources[str(network.src)] += 1
            self.destinations[str(network.dst)] += 1
        if TCP in packet:
            self.protocols["TCP"] += 1
            tcp = packet[TCP]
            self.tcp_flags[str(tcp.flags)] += 1
            self.tcp_ports[int(tcp.dport)] += 1
        elif UDP in packet:
            self.protocols["UDP"] += 1
        elif ICMP in packet:
            self.protocols["ICMP"] += 1
            kind = int(packet[ICMP].type)
            self.icmp_types[{8: "echo_request", 0: "echo_reply"}.get(kind, str(kind))] += 1
        elif network is not None:
            self.protocols["Other IP"] += 1
        else:
            self.protocols["Other"] += 1

    def finish(self):
        alerts = self.detector.finish()
        return {
            "alert_count": len(alerts),
            "alerts": alerts,
            "detection_skipped_timestamps": self.detector.skipped_timestamps,
            "packets": self.packets,
            "captured_bytes": self.captured_bytes,
            "protocols": dict(self.protocols),
            "source_ips": dict(self.sources),
            "destination_ips": dict(self.destinations),
            "tcp_flags": dict(self.tcp_flags),
            "tcp_destination_ports": {str(port): count for port, count in self.tcp_ports.items()},
            "arp_operations": dict(self.arp_operations),
            "icmp_types": dict(self.icmp_types),
        }


def analyze_capture(path, rules=None):
    analyzer = PacketAnalyzer(rules)
    with PcapReader(str(path)) as reader:
        for packet in reader:
            analyzer.observe(packet)
    return analyzer.finish()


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
