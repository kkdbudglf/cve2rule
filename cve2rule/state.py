"""SQLite state: dedup across ticks + one status per CVE (collected -> ... -> reported) with an event log."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

# Happy path in order. Any stage may divert to NEEDS_HUMAN; NO_POC is re-checked on every tick.
FLOW = ("collected", "poc_found", "lab_ready", "reproduced", "rule_draft", "validated", "reported")
NO_POC = "no_poc"
NEEDS_HUMAN = "needs_human"
STATUSES = FLOW + (NO_POC, NEEDS_HUMAN)

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
  cve          TEXT PRIMARY KEY,
  status       TEXT NOT NULL,
  cvss         REAL,
  cvss_version TEXT,
  vector       TEXT,
  kev          INTEGER NOT NULL DEFAULT 0,
  epss         REAL,
  summary      TEXT,
  published    TEXT,
  data         TEXT NOT NULL DEFAULT '{}',
  first_seen   TEXT NOT NULL,
  updated      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id   INTEGER PRIMARY KEY AUTOINCREMENT,
  cve  TEXT NOT NULL,
  at   TEXT NOT NULL,
  src  TEXT,
  dst  TEXT NOT NULL,
  note TEXT
);
"""
SCORE_FIELDS = ("cvss", "cvss_version", "vector", "kev", "epss")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _row(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["data"] = json.loads(d["data"] or "{}")
    return d


class State:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def get(self, cve: str) -> dict | None:
        row = self.db.execute("SELECT * FROM cves WHERE cve = ?", (cve,)).fetchone()
        return _row(row) if row else None

    def by_status(self, *statuses: str) -> list[dict]:
        if not statuses:
            rows = self.db.execute("SELECT * FROM cves ORDER BY updated DESC").fetchall()
        else:
            marks = ",".join("?" * len(statuses))
            rows = self.db.execute(f"SELECT * FROM cves WHERE status IN ({marks}) ORDER BY updated DESC", statuses).fetchall()
        return [_row(r) for r in rows]

    def events(self, cve: str) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT at, src, dst, note FROM events WHERE cve = ? ORDER BY id", (cve,))]

    def delete(self, cve: str) -> dict:
        """Hard-delete a CVE and its whole event log (full purge → re-collected from scratch later)."""
        with self.db:
            ev = self.db.execute("DELETE FROM events WHERE cve = ?", (cve,)).rowcount
            rc = self.db.execute("DELETE FROM cves WHERE cve = ?", (cve,)).rowcount
        return {"rows": rc, "events": ev}

    def upsert_collected(self, recs: list[dict]) -> list[str]:
        """Insert unseen CVEs as 'collected'; for known ones refresh scores, the collect snapshot
        (sources/CWE/ecosystems) and, when a feed now has a fuller description, the summary too.
        Returns the new IDs (dedup)."""
        new = []
        with self.db:
            for r in recs:
                fields = {k: r.get(k) for k in SCORE_FIELDS}
                fields["kev"] = int(bool(fields["kev"]))
                existing = self.get(r["cve"])
                if existing is None:
                    self.db.execute(
                        "INSERT INTO cves (cve, status, cvss, cvss_version, vector, kev, epss, summary, published, data, first_seen, updated)"
                        " VALUES (:cve, 'collected', :cvss, :cvss_version, :vector, :kev, :epss, :summary, :published, :data, :t, :t)",
                        {"cve": r["cve"], **fields, "summary": r.get("summary"), "published": r.get("published"),
                         "data": json.dumps({"collect": r}, ensure_ascii=False), "t": now()})
                    self._event(r["cve"], None, "collected", f"CVSS {r.get('cvss')} (v{r.get('cvss_version')})")
                    new.append(r["cve"])
                else:
                    cur_sum = existing.get("summary") or ""
                    new_sum = r.get("summary") or ""
                    better = bool(new_sum) and len(new_sum) > len(cur_sum)
                    data = existing.get("data") or {}
                    data["collect"] = {**(data.get("collect") or {}), **r}  # refresh sources/CWE/ecosystems/summary
                    if better:
                        data.pop("summary_ko", None)         # stale brief: regenerate from the fuller text
                        data.pop("summary_ko_failed", None)
                    sql = ("UPDATE cves SET cvss=:cvss, cvss_version=:cvss_version, vector=:vector, kev=:kev,"
                           " epss=:epss, data=:data, updated=:t" + (", summary=:summary" if better else "")
                           + " WHERE cve=:cve")
                    params = {"cve": r["cve"], **fields, "data": json.dumps(data, ensure_ascii=False), "t": now()}
                    if better:
                        params["summary"] = new_sum
                    self.db.execute(sql, params)
        return new

    def set_status(self, cve: str, status: str, note: str | None = None, data: dict | None = None) -> None:
        """Move a CVE to `status` (creating the row for manually added CVEs) and merge `data` into its record."""
        assert status in STATUSES, status
        cur = self.get(cve)
        with self.db:
            if cur is None:
                self.db.execute("INSERT INTO cves (cve, status, data, first_seen, updated) VALUES (?, ?, '{}', ?, ?)",
                                (cve, status, now(), now()))
                cur = {"status": None, "data": {}}
            merged = {**cur["data"], **(data or {})}
            self.db.execute("UPDATE cves SET status=?, data=?, updated=? WHERE cve=?",
                            (status, json.dumps(merged, ensure_ascii=False), now(), cve))
            if cur["status"] != status or note:
                self._event(cve, cur["status"], status, note)

    def _event(self, cve: str, src: str | None, dst: str, note: str | None) -> None:
        self.db.execute("INSERT INTO events (cve, at, src, dst, note) VALUES (?, ?, ?, ?, ?)", (cve, now(), src, dst, note))
