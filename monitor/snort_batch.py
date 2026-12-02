"""Analyze short classic PCAP batches without relying on Snort's live DAQ."""

import argparse
import json
import queue
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .snort_bridge import save_event
from .store import Store

WINDOW = 5
MAX_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 10000
EOF = object()
FIELDS = "timestamp seconds pkt_num proto src_addr dst_addr rule msg priority action"


def exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise EOFError("Incomplete PCAP record")
    return data


def pcap_header(stream):
    header = exact(stream, 24)
    endian = {
        b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
        b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
    }.get(header[:4])
    if not endian:
        raise ValueError("Expected classic PCAP from dumpcap -F pcap")
    snaplen = struct.unpack_from(endian + "I", header, 16)[0]
    if not 0 < snaplen <= 262144:
        raise ValueError("Unexpected capture snaplen")
    return header, endian, snaplen


def records(stream, endian, snaplen):
    while True:
        record = stream.read(16)
        if not record:
            return
        if len(record) != 16:
            raise EOFError("Incomplete PCAP packet header")
        size = struct.unpack_from(endian + "I", record, 8)[0]
        if size > snaplen:
            raise ValueError("Invalid PCAP packet length")
        yield record + exact(stream, size)


def read_packets(stream, output, endian, snaplen):
    try:
        for record in records(stream, endian, snaplen):
            output.put(record)
    except Exception as error:
        output.put(error)
    finally:
        output.put(EOF)


def command(config, rules):
    args = ["snort", "-q", "-c", str(config), "-A", "alert_json",
            "--lua", "alert_json = {file = false, fields = '" + FIELDS + "'}"]
    if rules:
        args += ["-R", str(rules)]
    return args


def analyze_batch(store, args, data):
    # Private RAM-backed capture; never retain raw packets in the database.
    with tempfile.TemporaryDirectory(prefix="aegis-snort-", dir="/dev/shm") as directory:
        path = Path(directory) / "window.pcap"
        path.write_bytes(data)
        result = subprocess.run([*args, "-l", directory, "-r", str(path)],
                                capture_output=True, text=True, errors="replace", timeout=30)
        if result.returncode:
            raise RuntimeError(f"Snort failed ({result.returncode}): {(result.stderr or result.stdout)[-2000:]}")
        stored = skipped = 0
        for line in result.stdout.splitlines():
            if not line.lstrip().startswith("{"):
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("Expected JSON object")
                stored += int(save_event(store, event))
            except (KeyError, ValueError, TypeError, OverflowError) as error:
                skipped += 1
                print(f"Skipped Snort JSON record: {error}", file=sys.stderr, flush=True)
        print(f"Snort batch: {stored} new alert(s), {skipped} invalid JSON record(s)", flush=True)


def run(stream, store, args):
    header, endian, snaplen = pcap_header(stream)
    output = queue.Queue(maxsize=256)
    threading.Thread(target=read_packets, args=(stream, output, endian, snaplen), daemon=True).start()
    print("Snort batch sensor ready (5-second windows).", file=sys.stderr, flush=True)
    data = bytearray(header)
    count = 0
    deadline = time.monotonic() + WINDOW
    future = None
    heartbeat_due = 0.0
    with ThreadPoolExecutor(max_workers=1) as pool:
        while True:
            if time.monotonic() >= heartbeat_due:
                store.heartbeat("snort")
                heartbeat_due = time.monotonic() + 3
            if future is not None and future.done():
                future.result()
                future = None
            try:
                item = output.get(timeout=max(0, min(0.25, deadline - time.monotonic())))
            except queue.Empty:
                item = None
            if isinstance(item, Exception):
                raise item
            if (item is EOF or time.monotonic() >= deadline or count >= MAX_PACKETS
                    or (isinstance(item, bytes) and len(data) + len(item) > MAX_BYTES)):
                if count:
                    if future is None:
                        future = pool.submit(analyze_batch, store, args, bytes(data))
                    elif item is EOF:
                        future.result()
                        future = pool.submit(analyze_batch, store, args, bytes(data))
                    else:
                        print(f"Snort busy: skipped batch of {count} packets", file=sys.stderr, flush=True)
                data, count = bytearray(header), 0
                deadline = time.monotonic() + WINDOW
                if item is EOF:
                    if future is not None:
                        future.result()
                    return
            if isinstance(item, bytes):
                data.extend(item)
                count += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--rules", type=Path)
    args = parser.parse_args()
    store = Store()
    store.initialize()
    try:
        run(sys.stdin.buffer, store, command(args.config, args.rules))
    except KeyboardInterrupt:
        return
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Snort batch sensor failed: {error}\n")
    finally:
        store.heartbeat("snort", "stopped")


if __name__ == "__main__":
    main()
