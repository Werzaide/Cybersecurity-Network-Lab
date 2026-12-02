from pathlib import Path

from fastapi.testclient import TestClient

from monitor.api import create_app
from monitor.store import Store


def test_dashboard_and_offline_docs(tmp_path):
    dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"
    with TestClient(create_app(Store(path=tmp_path / "test.db"))) as client:
        root = client.get("/")
        docs = client.get("/docs")
        assert root.status_code == docs.status_code == 200
        assert client.get("/openapi.json").status_code == 200
        assert "cdn.jsdelivr" not in docs.text
        if (dist / "index.html").is_file():
            import re
            asset = re.search(r'src="(/assets/[^"]+)"', root.text)
            assert asset and client.get(asset.group(1)).status_code == 200
            assert client.get("/swagger/swagger-ui-bundle.js").status_code == 200
            assert client.get("/swagger/swagger-ui.css").status_code == 200
            assert "/swagger/swagger-ui-bundle.js" in docs.text
        else:
            assert "Build the local frontend" in root.text
