"""Passive, offline detection heuristics for authorized packet captures."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from math import floor, isfinite

from scapy.all import ARP, ICMP, IP, IPv6, TCP


@dataclass(frozen=True)
class Rules:
    window_seconds: int = 10
    distinct_ports: int = 12
    echo_requests: int = 50
    syn_requests: int = 100
    traffic_bytes: int = 1_000_000

    def __post_init__(self):
        if any(value <= 0 for value in vars(self).values()):
            raise ValueError("Rule thresholds must be positive.")


class Detector:
    """Aggregate non-overlapping capture-time windows; never send packets."""

    def __init__(self, rules=None):
        self.rules = rules or Rules()
        self.window = None
        self.ports = defaultdict(set)
        self.echo = Counter()
        self.syn = Counter()
        self.volume = Counter()
        self.arp = {}
        self.alerts = []
        self.skipped_timestamps = 0

    def alert(self, rule, severity, timestamp, source, destination, observed, threshold=None):
        self.alerts.append({
            "rule": rule,
            "severity": severity,
            "timestamp": datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
            "source": source,
            "destination": destination,
            "observed": observed,
            "threshold": threshold,
            "window_seconds": self.rules.window_seconds if threshold is not None else None,
        })

    def flush(self):
        if self.window is None:
            return
        timestamp = self.window * self.rules.window_seconds
        for rule, severity, counts, threshold in (
            ("possible_port_scan", "medium", {key: len(ports) for key, ports in self.ports.items()}, self.rules.distinct_ports),
            ("high_icmp_echo_rate", "medium", self.echo, self.rules.echo_requests),
            ("high_tcp_syn_rate", "medium", self.syn, self.rules.syn_requests),
            ("high_traffic_volume", "low", self.volume, self.rules.traffic_bytes),
        ):
            for (source, destination), count in sorted(counts.items()):
                if count >= threshold:
                    self.alert(rule, severity, timestamp, source, destination, count, threshold)
        self.ports.clear()
        self.echo.clear()
        self.syn.clear()
        self.volume.clear()

    def observe(self, packet):
        try:
            timestamp = float(packet.time)
            if not isfinite(timestamp) or not 0 <= timestamp < 253402300800:
                raise ValueError("Invalid timestamp")
        except (ValueError, TypeError, OverflowError):
            self.skipped_timestamps += 1
            return
        window = floor(timestamp / self.rules.window_seconds)
        if self.window is not None and window < self.window:
            self.skipped_timestamps += 1
            return
        if window != self.window:
            self.flush()
            self.window = window

        if ARP in packet:
            arp = packet[ARP]
            if int(arp.op) == 2 and str(arp.psrc) != "0.0.0.0":
                ip, mac = str(arp.psrc), str(arp.hwsrc).lower()
                previous = self.arp.get(ip)
                if previous is not None and previous != mac:
                    # Do not publish hardware addresses in alerts.
                    self.alert("arp_mapping_changed", "medium", timestamp, ip, None,
                               "Different sender MAC observed in ARP reply")
                self.arp[ip] = mac
            return

        network = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
        if network is None:
            return
        key = (str(network.src), str(network.dst))
        self.volume[key] += len(packet)
        if ICMP in packet and int(packet[ICMP].type) == 8:
            self.echo[key] += 1
        if TCP in packet:
            tcp = packet[TCP]
            flags = int(tcp.flags)
            if flags & 0x02 and not flags & 0x10:
                self.syn[key] += 1
                self.ports[key].add(int(tcp.dport))

    def finish(self):
        self.flush()
        self.window = None
        return sorted(self.alerts, key=lambda alert: alert["timestamp"])
