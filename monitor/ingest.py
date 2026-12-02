"""Import an authorized local capture into the monitoring database."""

import argparse
import hashlib
import json
from pathlib import Path

from scapy.error import Scapy_Exception

from .analyzer import analyze_capture
from .store import Store


def fingerprint(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ingest(path, store):
    path = Path(path)
    digest = fingerprint(path)
    existing = store.capture(digest)
    if existing is not None:
        return {"id": digest, "imported": False, "packets": existing["packets"],
                "alert_count": existing["alert_count"]}
    report = analyze_capture(path)
    if fingerprint(path) != digest:
        raise ValueError("Capture changed during analysis. Stop recording before importing.")
    inserted = store.add_capture(digest, path.name, report)
    return {"id": digest, "imported": inserted, "packets": report["packets"],
            "alert_count": report["alert_count"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    try:
        store = Store()
        store.initialize()
        print(json.dumps(ingest(args.capture, store), indent=2))
    except (OSError, ValueError, Scapy_Exception, EOFError) as error:
        parser.exit(1, f"Import failed: {error}\n")


if __name__ == "__main__":
    main()
