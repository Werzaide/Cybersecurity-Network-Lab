from fastapi.testclient import TestClient
from monitor.api import create_app
from monitor.evaluation import evaluate, save_demo
from monitor.store import Store


def test_soc_review_and_export(tmp_path):
    path = tmp_path / "demo.db"
    save_demo(evaluate(), path)
    store = Store(path=path)
    store.heartbeat("scapy")
    with TestClient(create_app(store)) as client:
        assert client.get("/api/sensors").json()[0]["status"] == "active"
        assert client.get("/api/traffic").json() == []
        a = client.get("/api/alerts?status=new").json()[0]
        url = f"/api/alerts/{a['capture_id']}/{a['ordinal']}/review"
        assert client.patch(url, json={"status":"resolved"}).status_code == 403
        assert client.patch(url, json={"status":"resolved"}, headers={"X-Aegis-Local":"1","Origin":"https://other.invalid"}).status_code == 403
        assert client.patch(url, json={"status":"resolved"}, headers={"X-Aegis-Local":"1"}).status_code == 200
        assert len(client.get("/api/alerts?status=resolved").json()) == 1
        assert len(client.get("/api/alerts?status=new").json()) == 4
        assert client.get("/api/export").json()["alert_limit"] == 200
    assert Store(path=path).alerts(status="resolved")[0]["status"] == "resolved"
    store.heartbeat("scapy","stopped")
    assert store.sensor_status()[0]["status"] == "stopped"


def test_live_traffic_only(tmp_path):
    store = Store(path=tmp_path / "live.db")
    store.initialize()
    report = evaluate()[0]["report"]
    report.update(source="live", window_start="2026-01-01T00:00:00+00:00")
    store.add_capture("a", "live-example", report)
    assert store.traffic()[0]["packets_per_second"] == report["packets"] / 10
