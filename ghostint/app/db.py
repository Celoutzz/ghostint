"""Histórico em SQLite: cada consulta vira uma linha (permite saber quantas vezes um IOC já apareceu)."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Optional

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS lookups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    score INTEGER,
    level TEXT NOT NULL,
    cacheable INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lookups_ioc ON lookups(ioc);
CREATE INDEX IF NOT EXISTS idx_lookups_created ON lookups(created_at);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _connect() -> sqlite3.Connection:
    path = settings.db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(_connect()) as c:
        c.executescript(SCHEMA)
        c.commit()


def repeat_info(ioc: str) -> dict:
    with closing(_connect()) as c:
        row = c.execute(
            "SELECT COUNT(*) AS n, MIN(created_at) AS first, MAX(created_at) AS last FROM lookups WHERE ioc = ?",
            (ioc,),
        ).fetchone()
    return {"count": row["n"], "first_seen": row["first"], "last_seen": row["last"]}


def latest_cacheable(ioc: str, ttl_hours: float) -> Optional[dict]:
    if ttl_hours <= 0:
        return None
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=ttl_hours)).isoformat(timespec="seconds")
    with closing(_connect()) as c:
        row = c.execute(
            "SELECT created_at, result_json FROM lookups WHERE ioc = ? AND cacheable = 1 AND created_at >= ? "
            "ORDER BY id DESC LIMIT 1",
            (ioc, cutoff),
        ).fetchone()
    if not row:
        return None
    return {"created_at": row["created_at"], "result": json.loads(row["result_json"])}


def save(result: dict) -> int:
    with closing(_connect()) as c:
        cur = c.execute(
            "INSERT INTO lookups (ioc, ioc_type, score, level, cacheable, created_at, result_json) VALUES (?,?,?,?,?,?,?)",
            (
                result["ioc"], result["type"], result["score"], result["level"],
                1 if result.get("cacheable") else 0, result["created_at"], json.dumps(result, ensure_ascii=False),
            ),
        )
        c.commit()
        return cur.lastrowid


def history(q: str = "", ioc_type: str = "", level: str = "", limit: int = 50, offset: int = 0) -> list:
    sql, args = "SELECT id, ioc, ioc_type, score, level, created_at, json_extract(result_json, '$.briefing.assessment.confidence') AS confidence FROM lookups WHERE 1=1", []
    if q:
        sql += " AND ioc LIKE ?"
        args.append(f"%{q}%")
    if ioc_type:
        sql += " AND ioc_type = ?"
        args.append(ioc_type)
    if level:
        sql += " AND level = ?"
        args.append(level)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    with closing(_connect()) as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def get(lookup_id: int) -> Optional[dict]:
    with closing(_connect()) as c:
        row = c.execute("SELECT id, result_json FROM lookups WHERE id = ?", (lookup_id,)).fetchone()
    if not row:
        return None
    result = json.loads(row["result_json"])
    result["id"] = row["id"]
    return result


def delete(lookup_id: int) -> bool:
    with closing(_connect()) as c:
        cur = c.execute("DELETE FROM lookups WHERE id = ?", (lookup_id,))
        c.commit()
        return cur.rowcount > 0


def stats() -> dict:
    with closing(_connect()) as c:
        total = c.execute("SELECT COUNT(*) FROM lookups").fetchone()[0]
        unique = c.execute("SELECT COUNT(DISTINCT ioc) FROM lookups").fetchone()[0]
        by_level = {r["level"]: r["n"] for r in c.execute("SELECT level, COUNT(*) AS n FROM lookups GROUP BY level")}
        repeated = [
            dict(r) for r in c.execute(
                "SELECT ioc, ioc_type, COUNT(*) AS n FROM lookups GROUP BY ioc HAVING n > 1 ORDER BY n DESC, MAX(id) DESC LIMIT 5"
            )
        ]
    return {"total": total, "unique": unique, "by_level": by_level, "top_repeated": repeated}
