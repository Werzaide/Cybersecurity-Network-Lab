"""Persistent capture summaries and detection alerts. No raw packets stored."""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS captures (
        id TEXT PRIMARY KEY, filename TEXT NOT NULL, imported_at TEXT NOT NULL,
        packets BIGINT NOT NULL, captured_bytes BIGINT NOT NULL,
        alert_count BIGINT NOT NULL, report TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS capture_protocols (
        capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
        protocol TEXT NOT NULL, count BIGINT NOT NULL,
        PRIMARY KEY (capture_id, protocol)
    )""",
    """CREATE TABLE IF NOT EXISTS capture_ips (
        capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
        ip TEXT NOT NULL, PRIMARY KEY (capture_id, ip)
    )""",
    """CREATE TABLE IF NOT EXISTS alerts (
        capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
        ordinal INTEGER NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL,
        timestamp TEXT NOT NULL, source TEXT, destination TEXT, detail TEXT NOT NULL,
        PRIMARY KEY (capture_id, ordinal)
    )""",
    "CREATE INDEX IF NOT EXISTS alerts_severity ON alerts(severity)",
    "CREATE INDEX IF NOT EXISTS alerts_time ON alerts(timestamp)",
    "CREATE INDEX IF NOT EXISTS protocol_lookup ON capture_protocols(protocol)",
    "CREATE INDEX IF NOT EXISTS ip_lookup ON capture_ips(ip)",
)


class Store:
    def __init__(self, path=None, url=None):
        self.url = url if url is not None else (os.getenv("DATABASE_URL", "") if path is None else "")
        self.path = Path(path or os.getenv("DATABASE_PATH") or
                         Path(__file__).resolve().parents[1] / "data" / "monitor.db")
        self.backend = "postgresql" if self.url else "sqlite"

    @contextmanager
    def connect(self):
        if self.url:
            import psycopg
            from psycopg.rows import dict_row
            db = psycopg.connect(self.url, row_factory=dict_row, connect_timeout=5)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            db = sqlite3.connect(self.path, timeout=10)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def execute(self, db, sql, params=()):
        return db.execute(sql.replace("?", "%s") if self.url else sql, params)

    def initialize(self):
        with self.connect() as db:
            for statement in SCHEMA:
                self.execute(db, statement)

    def add_capture(self, digest, filename, report):
        """One transaction; identical capture bytes are imported only once."""
        with self.connect() as db:
            inserted = self.execute(db, """
                INSERT INTO captures VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (id) DO NOTHING
            """, (digest, Path(filename).name, datetime.now(timezone.utc).isoformat(),
                  report["packets"], report["captured_bytes"], len(report["alerts"]),
                  json.dumps(report))).rowcount
            if not inserted:
                return False
            for protocol, count in report["protocols"].items():
                self.execute(db, "INSERT INTO capture_protocols VALUES (?, ?, ?)",
                             (digest, protocol, count))
            for ip in sorted(set(report["source_ips"]) | set(report["destination_ips"])):
                self.execute(db, "INSERT INTO capture_ips VALUES (?, ?)", (digest, ip))
            for index, alert in enumerate(report["alerts"]):
                self.execute(db, "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                             (digest, index, alert["rule"], alert["severity"], alert["timestamp"],
                              alert["source"], alert["destination"], json.dumps(alert)))
        return True

    def captures(self, protocol=None, ip=None, limit=50, offset=0):
        conditions, params = [], []
        if protocol:
            conditions.append("EXISTS (SELECT 1 FROM capture_protocols p WHERE p.capture_id=c.id AND p.protocol=?)")
            params.append(protocol)
        if ip:
            conditions.append("EXISTS (SELECT 1 FROM capture_ips i WHERE i.capture_id=c.id AND i.ip=?)")
            params.append(ip)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with self.connect() as db:
            rows = self.execute(db, """
                SELECT c.id,c.filename,c.imported_at,c.packets,c.captured_bytes,c.alert_count
                FROM captures c
            """ + where + " ORDER BY c.imported_at DESC,c.id LIMIT ? OFFSET ?", (*params, limit, offset))
            return [dict(row) for row in rows]

    def capture(self, digest):
        with self.connect() as db:
            row = self.execute(db, "SELECT * FROM captures WHERE id=?", (digest,)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["report"] = json.loads(result["report"])
            return result

    def alerts(self, severity=None, rule=None, ip=None, capture_id=None, limit=50, offset=0):
        conditions, params = [], []
        for field, value in (("severity", severity), ("rule", rule), ("capture_id", capture_id)):
            if value:
                conditions.append(field + "=?")
                params.append(value)
        if ip:
            conditions.append("(source=? OR destination=?)")
            params.extend((ip, ip))
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with self.connect() as db:
            rows = self.execute(db, "SELECT capture_id,ordinal,detail FROM alerts" + where +
                                " ORDER BY timestamp DESC,capture_id,ordinal LIMIT ? OFFSET ?", (*params, limit, offset))
            return [dict(json.loads(row["detail"]), capture_id=row["capture_id"], ordinal=row["ordinal"])
                    for row in rows]

    def recent_detections(self, limit=100):
        """Only live and Snort events, ordered by database receipt time."""
        with self.connect() as db:
            rows = self.execute(db, """
                SELECT a.capture_id,a.ordinal,a.detail,c.imported_at,c.filename
                FROM alerts a JOIN captures c ON a.capture_id=c.id
                WHERE c.filename LIKE 'live-%' OR c.filename LIKE 'snort-%'
                ORDER BY c.imported_at DESC,a.capture_id,a.ordinal DESC LIMIT ?
            """, (limit,))
            return [dict(json.loads(row["detail"]), capture_id=row["capture_id"],
                         ordinal=row["ordinal"], received_at=row["imported_at"],
                         engine="snort" if row["filename"].startswith("snort-") else "scapy")
                    for row in rows]

    def summary(self):
        with self.connect() as db:
            totals = dict(self.execute(db, """
                SELECT COUNT(*) AS captures, COALESCE(SUM(packets),0) AS packets,
                COALESCE(SUM(captured_bytes),0) AS captured_bytes,
                COALESCE(SUM(alert_count),0) AS alerts FROM captures
            """).fetchone())
            totals = {key: int(value) for key, value in totals.items()}
            totals["protocols"] = {row["protocol"]: int(row["total"]) for row in self.execute(db,
                "SELECT protocol,SUM(count) AS total FROM capture_protocols GROUP BY protocol")}
            totals["severities"] = {row["severity"]: int(row["total"]) for row in self.execute(db,
                "SELECT severity,COUNT(*) AS total FROM alerts GROUP BY severity")}
            return totals
