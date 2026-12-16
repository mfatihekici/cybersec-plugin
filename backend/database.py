"""
SQLite veri tabanı katmanı (standart kütüphane sqlite3, ek bağımlılık yok).

GİZLİLİK: Tam URL, yol, sorgu parametreleri ve sayfa başlığı SAKLANMAZ.
Yalnızca host, kayıtlı alan adı, skor, seviye, risk faktörü kimlikleri/başlıkları,
süre, model adı ve engelleme durumu kaydedilir.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from backend.schemas import SettingsModel

_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    visit_id     TEXT UNIQUE,
    created_at   TEXT NOT NULL,
    stage        TEXT NOT NULL,
    host         TEXT NOT NULL,
    domain       TEXT NOT NULL,
    risk_score   REAL NOT NULL,
    risk_level   TEXT NOT NULL,
    action       TEXT NOT NULL,
    blocked      INTEGER NOT NULL DEFAULT 0,
    factors      TEXT NOT NULL DEFAULT '[]',
    duration_ms  REAL NOT NULL,
    model_name   TEXT
);
CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses(created_at);
CREATE TABLE IF NOT EXISTS feedback (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    host        TEXT NOT NULL,
    domain      TEXT NOT NULL,
    kind        TEXT NOT NULL,
    risk_score  REAL
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._conn() as c:
            c.executescript(_SCHEMA)

    @contextmanager
    def _conn(self):
        with self._lock:
            conn = sqlite3.connect(self.path, timeout=5)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------ geçmiş
    def save_analysis(self, *, visit_id: Optional[str], stage: str, host: str, domain: str,
                      risk_score: float, risk_level: str, action: str, factors: List[Dict],
                      duration_ms: float, model_name: Optional[str]) -> int:
        """
        Aynı ziyaretin (visit_id) URL ve sayfa analizleri tek satırda tutulur:
        sayfa analizi geldiğinde URL analizinin üzerine yazılır.
        """
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        slim = [{"id": f["id"], "title": f["title"]} for f in factors][:20]
        row = (now, stage, host, domain, round(float(risk_score), 2), risk_level, action,
               int(action == "block"), json.dumps(slim, ensure_ascii=False),
               round(float(duration_ms), 2), model_name)
        with self._conn() as c:
            if visit_id:
                cur = c.execute("SELECT id FROM analyses WHERE visit_id = ?", (visit_id,))
                existing = cur.fetchone()
                if existing:
                    c.execute("""UPDATE analyses SET created_at=?, stage=?, host=?, domain=?,
                                 risk_score=?, risk_level=?, action=?, blocked=?, factors=?,
                                 duration_ms=?, model_name=? WHERE id=?""", row + (existing["id"],))
                    return int(existing["id"])
            cur = c.execute("""INSERT INTO analyses (visit_id, created_at, stage, host, domain,
                               risk_score, risk_level, action, blocked, factors, duration_ms,
                               model_name) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (visit_id,) + row)
            return int(cur.lastrowid)

    def history(self, limit: int = 50, offset: int = 0) -> Dict:
        with self._conn() as c:
            total = c.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
            rows = c.execute("""SELECT id, created_at, stage, host, domain, risk_score, risk_level,
                                action, blocked, factors, duration_ms, model_name
                                FROM analyses ORDER BY id DESC LIMIT ? OFFSET ?""",
                             (limit, offset)).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["factors"] = json.loads(d["factors"])
            d["blocked"] = bool(d["blocked"])
            items.append(d)
        return {"total": total, "items": items}

    def clear_history(self) -> int:
        with self._conn() as c:
            n = c.execute("DELETE FROM analyses").rowcount
        return int(n)

    def statistics(self, days: int = 14) -> Dict:
        with self._conn() as c:
            rows = c.execute("""SELECT created_at, risk_level, blocked, factors, duration_ms
                                FROM analyses""").fetchall()
        levels = Counter(r["risk_level"] for r in rows)
        factor_counter: Counter = Counter()
        for r in rows:
            for f in json.loads(r["factors"]):
                factor_counter[f["title"]] += 1
        today = datetime.now(timezone.utc).date()
        daily = {(today - timedelta(days=i)).isoformat(): {"total": 0, "suspicious": 0, "high": 0,
                                                           "critical": 0, "blocked": 0}
                 for i in range(days - 1, -1, -1)}
        for r in rows:
            day = r["created_at"][:10]
            if day in daily:
                daily[day]["total"] += 1
                if r["risk_level"] in ("suspicious", "high", "critical"):
                    daily[day][r["risk_level"]] += 1
                daily[day]["blocked"] += int(r["blocked"])
        durations = [r["duration_ms"] for r in rows]
        return {
            "total": len(rows),
            "by_level": {k: levels.get(k, 0) for k in ("low", "suspicious", "high", "critical", "unknown")},
            "blocked": sum(int(r["blocked"]) for r in rows),
            "avg_duration_ms": round(sum(durations) / len(durations), 2) if durations else 0.0,
            "daily": [{"date": d, **v} for d, v in daily.items()],
            "top_factors": [{"title": t, "count": n} for t, n in factor_counter.most_common(10)],
            "feedback": self.feedback_counts(),
        }

    # ------------------------------------------------------------ geri bildirim
    def save_feedback(self, host: str, domain: str, kind: str, risk_score: Optional[float]) -> int:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._conn() as c:
            cur = c.execute("INSERT INTO feedback (created_at, host, domain, kind, risk_score) "
                            "VALUES (?,?,?,?,?)", (now, host, domain, kind, risk_score))
            return int(cur.lastrowid)

    def feedback(self, limit: int = 200) -> List[Dict]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM feedback ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def feedback_counts(self) -> Dict[str, int]:
        with self._conn() as c:
            rows = c.execute("SELECT kind, COUNT(*) AS n FROM feedback GROUP BY kind").fetchall()
        return {r["kind"]: r["n"] for r in rows}

    # ---------------------------------------------------------------- ayarlar
    def get_settings(self) -> SettingsModel:
        with self._conn() as c:
            row = c.execute("SELECT value FROM settings WHERE key='user'").fetchone()
        if not row:
            return SettingsModel()
        try:
            return SettingsModel(**json.loads(row["value"]))
        except Exception:
            return SettingsModel()

    def save_settings(self, s: SettingsModel) -> SettingsModel:
        with self._conn() as c:
            c.execute("INSERT INTO settings(key, value) VALUES('user', ?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (s.model_dump_json(),))
        return s
