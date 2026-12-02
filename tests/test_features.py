import csv
import json
import sqlite3

import pytest

from monitor.features import FEATURES, METADATA, extract, export


def report():
    return dict(source="live", window_start="2026-01-01T00:00:10+00:00",
                packets=10, captured_bytes=1000, protocols={"TCP": 4, "ICMP": 4, "ARP": 2},
                tcp_flags={"S": 1, "SA": 1, "RA": 1, "A": 1},
                tcp_destination_ports={"8080": 2, "49152": 2},
                source_ips={"192.168.77.10": 5, "192.168.77.20": 5},
                destination_ips={"192.168.77.10": 5, "192.168.77.20": 5},
                icmp_types={"echo_request": 2, "echo_reply": 2},
                sensor_dropped_packets=0, sensor_late_packets=0,
                detection_skipped_timestamps=0)


def test_features():
    f = extract(report())
    assert tuple(f) == FEATURES
    assert f["packets_per_second"] == 1
    assert f["bytes_per_second"] == 100
    assert f["mean_packet_size"] == 100
    assert f["tcp_ratio"] == .4
    assert f["initial_syn_ratio"] == .25
    assert f["rst_ratio"] == .25
    assert f["icmp_echo_request_ratio"] == .5
    assert f["distinct_tcp_destination_ports"] == 2
    assert not any(isinstance(v, str) for v in f.values())


def test_export_filters_edges_and_loss(tmp_path):
    db = tmp_path / "source.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE captures (filename TEXT, report TEXT)")
        for i in range(5):
            r = report()
            r["window_start"] = f"2026-01-01T00:00:{i*10:02d}+00:00"
            if i == 2:
                r["sensor_dropped_packets"] = 1
            conn.execute("INSERT INTO captures VALUES (?, ?)",
                         (f"live-20260101T0000{i*10:02d}Z-abcdef01", json.dumps(r)))
        conn.execute("INSERT INTO captures VALUES (?, ?)", ("snort-test", json.dumps(report())))
    out = tmp_path / "features.csv"
    assert export(db, out, "benign") == {"eligible": 2, "excluded": 3, "sessions": 1}
    with out.open() as stream:
        rows = list(csv.DictReader(stream))
    assert tuple(rows[0]) == METADATA + FEATURES
    assert all(r["label"] == "benign" for r in rows)
    assert "192.168" not in out.read_text()
    with pytest.raises(FileExistsError):
        export(db, out, "benign")
