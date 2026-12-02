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
    """CREATE TABLE IF NOT EXISTS sensor_heartbeat (
        engine TEXT PRIMARY KEY, updated_at TEXT NOT NULL, state TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS alert_review (
        capture_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
        status TEXT NOT NULL, updated_at TEXT NOT NULL,
        PRIMARY KEY (capture_id, ordinal),
        FOREIGN KEY (capture_id, ordinal) REFERENCES alerts(capture_id, ordinal) ON DELETE CASCADE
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

    def alerts(self, severity=None, rule=None, ip=None, capture_id=None, limit=50, offset=0, status=None):
        conditions, params = [], []
        for field, value in (("severity", severity), ("rule", rule), ("capture_id", capture_id)):
            if value:
                conditions.append("a." + field + "=?")
                params.append(value)
        if ip:
            conditions.append("(source=? OR destination=?)")
            params.extend((ip, ip))
        if status:
            conditions.append("COALESCE(r.status,'new')=?")
            params.append(status)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with self.connect() as db:
            rows = self.execute(db, """
                SELECT a.capture_id,a.ordinal,a.detail,COALESCE(r.status,'new') AS status
                FROM alerts a LEFT JOIN alert_review r
                ON a.capture_id=r.capture_id AND a.ordinal=r.ordinal
            """ + where + " ORDER BY a.timestamp DESC,a.capture_id,a.ordinal LIMIT ? OFFSET ?", (*params, limit, offset))
            return [dict(json.loads(row["detail"]), capture_id=row["capture_id"],
                         ordinal=row["ordinal"], status=row["status"]) for row in rows]

    def recent_detections(self, limit=100):
        """Only live and Snort events, ordered by database receipt time."""
        with self.connect() as db:
            rows = self.execute(db, """
                SELECT a.capture_id,a.ordinal,a.detail,c.imported_at,c.filename,COALESCE(r.status,'new') AS status
                FROM alerts a JOIN captures c ON a.capture_id=c.id
                LEFT JOIN alert_review r ON a.capture_id=r.capture_id AND a.ordinal=r.ordinal
                WHERE c.filename LIKE 'live-%' OR c.filename LIKE 'snort-%'
                ORDER BY c.imported_at DESC,a.capture_id,a.ordinal DESC LIMIT ?
            """, (limit,))
            return [dict(json.loads(row["detail"]), capture_id=row["capture_id"],
                         ordinal=row["ordinal"], received_at=row["imported_at"], status=row["status"],
                         engine="snort" if row["filename"].startswith("snort-") else "scapy")
                    for row in rows]

    def heartbeat(self, engine, state="running"):
        if engine not in ("scapy", "snort") or state not in ("running", "stopped"):
            raise ValueError("Invalid sensor state")
        with self.connect() as db:
            self.execute(db, """
                INSERT INTO sensor_heartbeat VALUES (?, ?, ?)
                ON CONFLICT (engine) DO UPDATE SET updated_at=excluded.updated_at,state=excluded.state
            """, (engine, datetime.now(timezone.utc).isoformat(), state))

    def sensor_status(self):
        now = datetime.now(timezone.utc)
        with self.connect() as db:
            rows = {r["engine"]: dict(r) for r in self.execute(db, "SELECT * FROM sensor_heartbeat")}
        result = []
        for engine in ("scapy", "snort"):
            row = rows.get(engine)
            if row is None:
                result.append({"engine": engine, "status": "unknown", "updated_at": None})
                continue
            age = (now - datetime.fromisoformat(row["updated_at"])).total_seconds()
            status = "stopped" if row["state"] == "stopped" else "active" if 0 <= age <= 15 else "stale"
            result.append({"engine": engine, "status": status, "updated_at": row["updated_at"]})
        return result

    def review(self, capture_id, ordinal, status):
        if status not in ("new", "investigating", "resolved", "false_positive"):
            raise ValueError("Invalid review status")
        with self.connect() as db:
            row = self.execute(db, "SELECT 1 FROM alerts WHERE capture_id=? AND ordinal=?",
                               (capture_id, ordinal)).fetchone()
            if row is None:
                return False
            self.execute(db, """
                INSERT INTO alert_review VALUES (?, ?, ?, ?)
                ON CONFLICT (capture_id, ordinal) DO UPDATE
                SET status=excluded.status,updated_at=excluded.updated_at
            """, (capture_id, ordinal, status, datetime.now(timezone.utc).isoformat()))
            return True

    def traffic(self, limit=60):
        # Only actual Scapy live windows; no synthetic points or invented idle zeros.
        with self.connect() as db:
            rows = self.execute(db, """
                SELECT report FROM captures WHERE filename LIKE 'live-%'
                ORDER BY imported_at DESC,id LIMIT ?
            """, (limit,))
            result = []
            for row in rows:
                report = json.loads(row["report"])
                if report.get("source") == "live" and report.get("window_start"):
                    result.append({"window_start": report["window_start"],
                                   "packets": report["packets"],
                                   "packets_per_second": report["packets"] / 10,
                                   "captured_bytes": report["captured_bytes"],
                                   "dropped": report.get("sensor_dropped_packets", 0)})
            return sorted(result, key=lambda x: x["window_start"])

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
