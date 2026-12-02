from monitor.snort_bridge import normalize, save_event
from monitor.store import Store
from fastapi.testclient import TestClient
from monitor.api import create_app


def test_snort_normalization_and_recent_feed(tmp_path):
    store = Store(path=tmp_path / "test.db")
    store.initialize()
    event = {"rule":"1:1000001:1","seconds":100,"timestamp":"01/01-00:01:40",
             "pkt_num":1,"src_addr":"192.168.77.10","dst_addr":"192.168.77.20",
             "msg":"LAB TEST","priority":3,"proto":"ICMP"}
    assert normalize(event)["test"]
    assert save_event(store, event)
    assert not save_event(store, event)
    assert store.summary()["packets"] == 0
    assert store.summary()["alerts"] == 1
    with TestClient(create_app(store)) as client:
        alerts = client.get("/api/detections/recent").json()
        assert len(alerts) == 1
        assert alerts[0]["engine"] == "snort"
        assert alerts[0]["severity"] == "low"
