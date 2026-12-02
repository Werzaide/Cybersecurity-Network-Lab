import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, ICMP, wrpcap

from monitor.api import create_app
from monitor.ingest import ingest
from monitor.store import Store


@pytest.fixture(params=["sqlite", "postgresql"])
def store(request, tmp_path):
    if request.param == "sqlite":
        yield Store(path=tmp_path / "test.db")
        return
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("No PostgreSQL test database configured")
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    schema = "test_" + uuid4().hex
    with psycopg.connect(url, autocommit=True) as db:
        db.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        try:
            yield Store(url=make_conninfo(url, options=f"-c search_path={schema}"))
        finally:
            db.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_ingest_and_api(tmp_path, store):
    capture = tmp_path / "synthetic.pcap"
    packets = []
    # Synthetic test records only; no network transmission.
    for _ in range(50):
        packet = Ether() / IP(src="192.168.77.10", dst="192.168.77.20") / ICMP(type=8)
        packet.time = 100
        packets.append(packet)
    wrpcap(str(capture), packets)

    with TestClient(create_app(store)) as client:
        assert client.get("/api/summary").json()["captures"] == 0
        imported = ingest(capture, store)
        assert imported["imported"] and imported["alert_count"] == 1
        assert not ingest(capture, store)["imported"]
        digest = imported["id"]
        assert client.get("/api/health").json()["database"] == store.backend
        assert client.get("/api/summary").json() == {
            "captures": 1, "packets": 50, "captured_bytes": sum(map(len, packets)),
            "alerts": 1, "protocols": {"ICMP": 50}, "severities": {"medium": 1},
        }
        assert len(client.get("/api/captures?protocol=ICMP&ip=192.168.77.10").json()) == 1
        assert client.get("/api/captures?protocol=TCP").json() == []
        assert client.get("/api/captures?offset=1").json() == []
        assert client.get(f"/api/captures/{digest}").json()["report"]["packets"] == 50
        assert client.get("/api/captures/missing").status_code == 404
        alerts = client.get("/api/alerts?severity=medium&ip=192.168.77.20").json()
        assert len(alerts) == 1 and alerts[0]["rule"] == "high_icmp_echo_rate"
        assert client.get("/api/alerts?severity=low").json() == []
        assert client.get("/api/alerts?ip=invalid").status_code == 422
        assert client.get("/api/captures?limit=201").status_code == 422
        assert client.get("/api/summary", headers={"Host": "untrusted.example"}).status_code == 400
    with TestClient(create_app(store)) as client:
        assert client.get("/api/summary").json()["captures"] == 1
