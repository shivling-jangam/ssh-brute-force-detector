"""SQLite storage for analysis runs. All queries are parameterised."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    filename TEXT NOT NULL,
    events INTEGER NOT NULL,
    alert_count INTEGER NOT NULL,
    report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    mitre TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip);
"""


def db_path() -> Path:
    default = Path(__file__).resolve().parents[1] / "data" / "detector.db"
    return Path(os.getenv("SSHD_DB_PATH", default))


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def save_run(report: dict, filename: str) -> int:
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(_connect()) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO runs (created_at, filename, events, alert_count, report_json) VALUES (?, ?, ?, ?, ?)",
            (created, filename, report["summary"]["events"], report["alert_count"], json.dumps(report)),
        )
        run_id = cursor.lastrowid
        conn.executemany(
            "INSERT INTO alerts (run_id, ip, type, severity, mitre) VALUES (?, ?, ?, ?, ?)",
            [(run_id, a["ip"], a["type"], a["severity"], a.get("mitre")) for a in report["alerts"]],
        )
    return run_id


def list_runs(limit: int = 50) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT id, created_at, filename, events, alert_count FROM runs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_run(run_id: int) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        return None
    return {"id": row["id"], "created_at": row["created_at"], "filename": row["filename"],
            "report": json.loads(row["report_json"])}


def top_attackers(limit: int = 10) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            """SELECT ip, COUNT(*) AS alert_count, COUNT(DISTINCT run_id) AS runs,
                      MIN(CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END) AS rank
               FROM alerts GROUP BY ip ORDER BY alert_count DESC, rank ASC, ip ASC LIMIT ?""",
            (limit,),
        ).fetchall()
    names = {0: "critical", 1: "high", 2: "medium"}
    return [{"ip": r["ip"], "alert_count": r["alert_count"], "runs": r["runs"],
             "worst_severity": names[r["rank"]]} for r in rows]
