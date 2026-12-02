import io
import json
import struct
from types import SimpleNamespace

import pytest

from monitor.snort_batch import analyze_batch, pcap_header, records
from monitor.store import Store


def test_pcap_records_are_preserved():
    header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    record = struct.pack("<IIII", 100, 25, 3, 3) + b"abc"
    stream = io.BytesIO(header + record)
    actual, endian, snaplen = pcap_header(stream)
    assert actual == header
    assert list(records(stream, endian, snaplen)) == [record]


def test_truncated_record():
    with pytest.raises(EOFError):
        list(records(io.BytesIO(b"abc"), "<", 65535))


def test_batch_ingests_alert_and_removes_capture(tmp_path, monkeypatch):
    store = Store(path=tmp_path / "test.db")
    store.initialize()
    event = {"rule":"1:1000001:1","seconds":100,"pkt_num":1,
             "src_addr":"192.168.77.10","dst_addr":"192.168.77.20",
             "msg":"LAB TEST","priority":3,"proto":"ICMP"}
    from pathlib import Path
    paths = []

    def fake_run(args, **kwargs):
        path = Path(args[-1])
        assert path.read_bytes() == b"capture"
        paths.append(path)
        return SimpleNamespace(returncode=0, stdout=json.dumps(event), stderr="")

    monkeypatch.setattr("monitor.snort_batch.subprocess.run", fake_run)
    analyze_batch(store, ["snort"], b"capture")
    assert store.recent_detections()[0]["test"]
    assert store.summary()["alerts"] == 1
    assert not paths[0].exists()
