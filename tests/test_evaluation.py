import pytest

from monitor.evaluation import evaluate, save_demo
from monitor.store import Store


def test_default_rules_and_demo_database(tmp_path):
    results = evaluate()
    assert len(results) == 11
    assert all(r["passed"] for r in results)
    assert sum(len(r["actual"]) for r in results) == 5
    path = tmp_path / "evaluation.db"
    save_demo(results, path)
    store = Store(path=path)
    assert store.summary()["captures"] == 11
    assert store.summary()["alerts"] == 5
    assert store.summary()["severities"] == {"medium": 4, "low": 1}
    assert all(c["filename"].startswith("synthetic-") for c in store.captures())
    with pytest.raises(FileExistsError):
        save_demo(results, path)
    assert store.summary()["captures"] == 11
