"""Read an authorized local PCAP stream and persist bounded live summaries."""

import argparse
import hashlib
import json
import queue
import sys
import threading
import time
from datetime import datetime, timezone
from math import floor, isfinite
from uuid import uuid4

from scapy.all import PcapReader
from scapy.error import Scapy_Exception

from .analyzer import PacketAnalyzer
from .detection import Rules
from .store import Store
from .notify import desktop_alert

WINDOW = 10
MAX_PACKETS = 20_000
MAX_ARP = 4096
MAX_QUEUE = 256
EOF = object()


class LiveMonitor:
    def __init__(self, store, max_packets=MAX_PACKETS, publish=None):
        self.store = store
        self.max_packets = max_packets
        self.publish = publish or (lambda report: None)
        self.session = uuid4().hex
        self.bucket = None
        self.closed = None
        self.analyzer = None
        self.arp = {}
        self.dropped = 0
        self.late = 0

    def observe(self, packet):
        try:
            timestamp = float(packet.time)
            if not isfinite(timestamp) or not 0 <= timestamp < 253402300800:
                raise ValueError("Invalid timestamp")
        except (ValueError, TypeError, OverflowError):
            self.late += 1
            return
        bucket = floor(timestamp / WINDOW)
        if (self.closed is not None and bucket <= self.closed) or (self.bucket is not None and bucket < self.bucket):
            self.late += 1
            return
        if bucket != self.bucket:
            self.flush()
            self.bucket = bucket
            self.analyzer = PacketAnalyzer(Rules(window_seconds=WINDOW))
            self.analyzer.detector.arp = self.arp
        if self.analyzer.packets >= self.max_packets:
            self.dropped += 1
            return
        self.analyzer.observe(packet)
        if len(self.arp) > MAX_ARP:
            self.arp.pop(next(iter(self.arp)))

    def tick(self, now):
        # Allow a small delivery delay before closing an idle window.
        if self.bucket is not None and now >= (self.bucket + 1) * WINDOW + 1:
            self.flush()

    def flush(self):
        if self.analyzer is None:
            return
        report = self.analyzer.finish()
        start = datetime.fromtimestamp(self.bucket * WINDOW, timezone.utc)
        report["source"] = "live"
        report["window_start"] = start.isoformat()
        report["sensor_dropped_packets"] = self.dropped
        report["sensor_late_packets"] = self.late
        key = hashlib.sha256(f"{self.session}:{self.bucket}".encode()).hexdigest()
        filename = "live-" + start.strftime("%Y%m%dT%H%M%SZ") + "-" + self.session[:8]
        self.store.add_capture(key, filename, report)
        if report['alerts']:
            desktop_alert(report['alert_count'], 'Scapy IDS', report['alerts'][0]['rule'].replace('_', ' '))
        self.publish({"window_start": report["window_start"], "packets": report["packets"],
                      "alerts": report["alert_count"], "dropped": self.dropped, "late": self.late})
        self.closed = self.bucket
        self.bucket = self.analyzer = None
        self.dropped = self.late = 0


def read_stream(stream, output):
    try:
        # The bounded queue applies backpressure instead of accumulating packets.
        reader = PcapReader(stream)
        for packet in reader:
            output.put(packet)
    except Exception as error:
        output.put(error)
    finally:
        output.put(EOF)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdin", action="store_true", required=True,
                        help="Read PCAP from standard input (dumpcap -P -w -)")
    parser.parse_args()
    if sys.stdin.isatty():
        parser.exit(2, "Pipe a PCAP stream into this process. Do not run it as root.\n")
    store = Store()
    store.initialize()
    sensor = LiveMonitor(store, publish=lambda event: print(json.dumps(event), flush=True))
    output = queue.Queue(maxsize=MAX_QUEUE)
    worker = threading.Thread(target=read_stream, args=(sys.stdin.buffer, output), daemon=True)
    worker.start()
    print("Live sensor ready; waiting for packets.", file=sys.stderr, flush=True)
    heartbeat_due = 0.0
    try:
        while True:
            if time.monotonic() >= heartbeat_due:
                store.heartbeat("scapy")
                heartbeat_due = time.monotonic() + 3
            try:
                packet = output.get(timeout=0.5)
            except queue.Empty:
                sensor.tick(time.time())
                continue
            if packet is EOF:
                break
            if isinstance(packet, Exception):
                raise packet
            sensor.observe(packet)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, Scapy_Exception, EOFError) as error:
        parser.exit(1, f"Sensor failed: {error}\n")
    finally:
        sensor.flush()
        store.heartbeat('scapy', 'stopped')
        if sensor.late:
            print(f"Unassigned late/invalid packets: {sensor.late}", file=sys.stderr)


if __name__ == "__main__":
    main()
