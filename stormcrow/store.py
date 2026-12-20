"""SQLite store for security findings, findings board, and Discord dedupe."""

from __future__ import annotations

import os
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from .classify import COMMIT_SECURITY_PATTERNS, severity_rank

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_HISTORY_CAP = 366


def _merge_csv(left: str | None, right: str | None) -> str:
    parts: list[str] = []
    seen: set[str] = set()
    for raw in (left or "", right or ""):
        for part in raw.split(","):
            token = part.strip()
            if not token:
                continue
            key = token.lower()
            if key in seen:
                continue
            seen.add(key)
            parts.append(token)
    return ",".join(parts)


SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  url TEXT,
  etag TEXT,
  next_eligible_at TEXT NOT NULL,
  last_fetched_at TEXT,
  last_error TEXT
);

CREATE TABLE IF NOT EXISTS items (
  dedupe_key TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  title TEXT NOT NULL,
  url TEXT NOT NULL,
  published TEXT,
  summary TEXT,
  kind TEXT NOT NULL,
  finding_key TEXT,
  cve_ids TEXT,
  severity TEXT,
  products TEXT,
  urgent INTEGER NOT NULL DEFAULT 0,
  ingested_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS items_kind ON items(kind);
CREATE INDEX IF NOT EXISTS items_finding ON items(finding_key);
CREATE INDEX IF NOT EXISTS items_ingested ON items(ingested_at);

CREATE TABLE IF NOT EXISTS findings (
  finding_key TEXT PRIMARY KEY,
  cve_ids TEXT,
  severity TEXT NOT NULL,
  kind TEXT NOT NULL,
  products TEXT,
  title TEXT NOT NULL,
  evidence TEXT,
  source_url TEXT,
  status TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  url TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discord_sent (
  fingerprint TEXT PRIMARY KEY,
  sent_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analyses (
  analysis_key TEXT PRIMARY KEY,
  surface TEXT NOT NULL,
  tag TEXT,
  urgency TEXT NOT NULL,
  summary TEXT NOT NULL,
  mitigations TEXT,
  signals TEXT,
  source TEXT NOT NULL,
  commit_keys TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timeline_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  day TEXT NOT NULL,
  category TEXT NOT NULL,
  finding_key TEXT,
  dedupe_key TEXT,
  created_at TEXT NOT NULL,
  cve_ids TEXT,
  title TEXT,
  products TEXT,
  source_url TEXT,
  severity TEXT
);

CREATE INDEX IF NOT EXISTS timeline_day ON timeline_events(day);
CREATE INDEX IF NOT EXISTS timeline_category ON timeline_events(category);

CREATE TABLE IF NOT EXISTS daily_briefs (
  day TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  attempted_at TEXT NOT NULL,
  source TEXT NOT NULL,
  headline TEXT NOT NULL,
  body TEXT NOT NULL,
  facts TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prediction_outcomes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_key TEXT NOT NULL,
  finding_key TEXT NOT NULL DEFAULT '',
  tag TEXT NOT NULL,
  surface TEXT NOT NULL,
  analysis_source TEXT,
  analysis_urgency TEXT,
  analysis_at TEXT NOT NULL,
  finding_at TEXT,
  outcome TEXT NOT NULL,
  matched_kind TEXT,
  matched_cves TEXT,
  lead_hours REAL,
  title TEXT,
  verified_at TEXT NOT NULL,
  UNIQUE(analysis_key, finding_key, outcome)
);

CREATE INDEX IF NOT EXISTS prediction_outcome_idx ON prediction_outcomes(outcome);
CREATE INDEX IF NOT EXISTS prediction_analysis_idx ON prediction_outcomes(analysis_key);
"""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clip(value: object, limit: int) -> str:
    return str(value or "").strip()[:limit]


def _cve_ids(cve_ids: object, finding_key: object) -> list[str]:
    """CVE ids stored on the row, or encoded in a cve: finding key."""
    blob = str(cve_ids or "")
    key = str(finding_key or "")
    if key.lower().startswith("cve:"):
        blob = f"{blob},{key[4:]}"
    found: list[str] = []
    seen: set[str] = set()
    for match in _CVE_RE.finditer(blob):
        token = match.group(0).upper()
        if token in seen:
            continue
        seen.add(token)
        found.append(token)
    return found


def _better_severity(current: str, candidate: str) -> str:
    if severity_rank(candidate) > severity_rank(current):
        return str(candidate or "").lower() or current
    return current


def _build_timeline(rows: list[sqlite3.Row], days: int, start, today) -> dict[str, Any]:
    """One CVE per row, and one chart count per CVE (or finding) per day."""
    day_list = [(start + timedelta(days=i)).isoformat() for i in range(days)]
    day_set = set(day_list)
    cve_days: dict[str, set[str]] = {day: set() for day in day_list}
    other_days: dict[str, dict[str, set[str]]] = {day: {} for day in day_list}
    cve_groups: dict[str, dict[str, Any]] = {}
    other_groups: dict[str, dict[str, Any]] = {}

    for row in rows:
        day = str(row["day"] or "")
        if day not in day_set:
            continue
        category = str(row["category"] or "advisory").strip().lower() or "advisory"
        finding_key = str(row["finding_key"] or "")
        cves = _cve_ids(row["cve_ids"], finding_key)
        title = _clip(row["title"], 300)
        products = str(row["products"] or "")
        severity = str(row["severity"] or "").lower()
        if cves:
            for cve in cves:
                cve_days[day].add(cve)
                group = cve_groups.get(cve)
                if group is None:
                    group = {
                        "id": cve,
                        "first": day,
                        "last": day,
                        "reports": 0,
                        "products": "",
                        "severity": severity or "unknown",
                        "title": title,
                        "kinds": set(),
                        "days": set(),
                    }
                    cve_groups[cve] = group
                group["reports"] += 1
                group["last"] = day
                if day < group["first"]:
                    group["first"] = day
                group["days"].add(day)
                group["kinds"].add(category)
                group["products"] = _merge_csv(group["products"], products)
                group["severity"] = _better_severity(group["severity"], severity)
                if title:
                    group["title"] = title
            continue
        uniq = finding_key or str(row["dedupe_key"] or "") or f"{category}|{row['created_at']}"
        other_days[day].setdefault(category, set()).add(uniq)
        group = other_groups.get(uniq)
        if group is None:
            group = {
                "key": uniq,
                "title": title or uniq,
                "category": category,
                "first": day,
                "last": day,
                "reports": 0,
                "products": "",
                "days": set(),
            }
            other_groups[uniq] = group
        group["reports"] += 1
        group["last"] = day
        group["category"] = category
        if day < group["first"]:
            group["first"] = day
        group["days"].add(day)
        group["products"] = _merge_csv(group["products"], products)
        if title:
            group["title"] = title

    preferred = ("cve", "exploit", "commit", "breach", "ransomware", "advisory", "pattern", "pattern_hit")
    seen: set[str] = set()
    if any(cve_days[day] for day in day_list):
        seen.add("cve")
    for day in day_list:
        seen.update(other_days[day])
    ordered = [cat for cat in preferred if cat in seen] + sorted(cat for cat in seen if cat not in preferred)
    series: dict[str, list[int]] = {}
    for cat in ordered:
        if cat == "cve":
            series[cat] = [len(cve_days[day]) for day in day_list]
        else:
            series[cat] = [len(other_days[day].get(cat, ())) for day in day_list]

    cve_rows = []
    for group in cve_groups.values():
        cve_rows.append(
            {
                "id": group["id"],
                "first": group["first"],
                "last": group["last"],
                "reports": group["reports"],
                "products": group["products"],
                "severity": group["severity"] or "unknown",
                "title": group["title"],
                "kinds": ",".join(sorted(group["kinds"])),
                "days": sorted(group["days"]),
            }
        )
    cve_rows.sort(key=lambda item: (item["last"], item["reports"], item["id"]), reverse=True)

    other_rows = []
    for group in other_groups.values():
        other_rows.append(
            {
                "key": group["key"],
                "title": group["title"],
                "category": group["category"],
                "first": group["first"],
                "last": group["last"],
                "reports": group["reports"],
                "products": group["products"],
                "days": sorted(group["days"]),
            }
        )
    other_rows.sort(key=lambda item: (item["last"], item["reports"]), reverse=True)

    return {
        "days": days,
        "start": start.isoformat(),
        "end": today.isoformat(),
        "labels": day_list,
        "categories": ordered,
        "series": series,
        "total": len(rows),
        "cve_count": len(cve_rows),
        "cves": cve_rows,
        "other_total": len(other_rows),
        "other": other_rows[:200],
    }


class Store:
    def __init__(self, path: str) -> None:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        analysis_cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(analyses)").fetchall()
        }
        if "tag" not in analysis_cols:
            self._conn.execute("ALTER TABLE analyses ADD COLUMN tag TEXT")
        outcome_cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(prediction_outcomes)").fetchall()
        }
        if outcome_cols and "finding_at" not in outcome_cols:
            self._conn.execute("ALTER TABLE prediction_outcomes ADD COLUMN finding_at TEXT")
        timeline_cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(timeline_events)").fetchall()
        }
        for name in ("cve_ids", "title", "products", "source_url", "severity"):
            if timeline_cols and name not in timeline_cols:
                self._conn.execute(f"ALTER TABLE timeline_events ADD COLUMN {name} TEXT")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_briefs (
              day TEXT PRIMARY KEY,
              created_at TEXT NOT NULL,
              attempted_at TEXT NOT NULL,
              source TEXT NOT NULL,
              headline TEXT NOT NULL,
              body TEXT NOT NULL,
              facts TEXT NOT NULL
            )
            """
        )
        self._enrich_timeline()

    def _enrich_timeline(self) -> None:
        """Fill CVE/title/url on history rows from items still inside the live window."""
        self._conn.execute(
            """
            UPDATE timeline_events
            SET
              cve_ids = COALESCE(NULLIF(timeline_events.cve_ids, ''), (
                SELECT i.cve_ids FROM items i WHERE i.dedupe_key = timeline_events.dedupe_key
              )),
              title = COALESCE(NULLIF(timeline_events.title, ''), (
                SELECT i.title FROM items i WHERE i.dedupe_key = timeline_events.dedupe_key
              )),
              products = COALESCE(NULLIF(timeline_events.products, ''), (
                SELECT i.products FROM items i WHERE i.dedupe_key = timeline_events.dedupe_key
              )),
              source_url = COALESCE(NULLIF(timeline_events.source_url, ''), (
                SELECT i.url FROM items i WHERE i.dedupe_key = timeline_events.dedupe_key
              )),
              severity = COALESCE(NULLIF(timeline_events.severity, ''), (
                SELECT i.severity FROM items i WHERE i.dedupe_key = timeline_events.dedupe_key
              ))
            WHERE EXISTS (
              SELECT 1 FROM items i WHERE i.dedupe_key = timeline_events.dedupe_key
            )
            """
        )
        self._conn.execute(
            """
            UPDATE timeline_events
            SET
              cve_ids = COALESCE(NULLIF(timeline_events.cve_ids, ''), (
                SELECT f.cve_ids FROM findings f WHERE f.finding_key = timeline_events.finding_key
              )),
              title = COALESCE(NULLIF(timeline_events.title, ''), (
                SELECT f.title FROM findings f WHERE f.finding_key = timeline_events.finding_key
              )),
              products = COALESCE(NULLIF(timeline_events.products, ''), (
                SELECT f.products FROM findings f WHERE f.finding_key = timeline_events.finding_key
              )),
              source_url = COALESCE(NULLIF(timeline_events.source_url, ''), (
                SELECT f.source_url FROM findings f WHERE f.finding_key = timeline_events.finding_key
              )),
              severity = COALESCE(NULLIF(timeline_events.severity, ''), (
                SELECT f.severity FROM findings f WHERE f.finding_key = timeline_events.finding_key
              ))
            WHERE timeline_events.finding_key IS NOT NULL
              AND timeline_events.finding_key != ''
              AND EXISTS (
                SELECT 1 FROM findings f WHERE f.finding_key = timeline_events.finding_key
              )
            """
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def seed_source(self, source_id: str, kind: str, url: str) -> None:
        with self._lock:
            row = self._conn.execute("SELECT id FROM sources WHERE id = ?", (source_id,)).fetchone()
            if row is None:
                self._conn.execute(
                    """
                    INSERT INTO sources (id, kind, url, next_eligible_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (source_id, kind, url, iso_z(utc_now())),
                )
            else:
                self._conn.execute(
                    "UPDATE sources SET kind = ?, url = ? WHERE id = ?",
                    (kind, url, source_id),
                )
            self._conn.commit()

    def prune_sources(self, keep_ids: set[str]) -> None:
        with self._lock:
            rows = self._conn.execute("SELECT id FROM sources").fetchall()
            for row in rows:
                if row["id"] not in keep_ids:
                    self._conn.execute("DELETE FROM sources WHERE id = ?", (row["id"],))
            self._conn.commit()

    def due_source(self, now: datetime) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(
                """
                SELECT * FROM sources
                WHERE next_eligible_at <= ?
                ORDER BY next_eligible_at ASC
                LIMIT 1
                """,
                (iso_z(now),),
            ).fetchone()

    def next_eligible(self) -> datetime | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT next_eligible_at FROM sources ORDER BY next_eligible_at ASC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return datetime.fromisoformat(row["next_eligible_at"].replace("Z", "+00:00"))

    def mark_source(
        self,
        source_id: str,
        *,
        next_eligible_at: datetime,
        error: str | None,
        etag: str | None,
    ) -> None:
        with self._lock:
            if etag is not None:
                self._conn.execute(
                    """
                    UPDATE sources
                    SET next_eligible_at = ?, last_fetched_at = ?, last_error = ?, etag = ?
                    WHERE id = ?
                    """,
                    (iso_z(next_eligible_at), iso_z(utc_now()), error, etag, source_id),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE sources
                    SET next_eligible_at = ?, last_fetched_at = ?, last_error = ?
                    WHERE id = ?
                    """,
                    (iso_z(next_eligible_at), iso_z(utc_now()), error, source_id),
                )
            self._conn.commit()

    def upsert_item(self, item: dict[str, Any]) -> bool:
        """Return True when the row is new."""
        with self._lock:
            existing = self._conn.execute(
                "SELECT dedupe_key FROM items WHERE dedupe_key = ?",
                (item["dedupe_key"],),
            ).fetchone()
            self._conn.execute(
                """
                INSERT INTO items (
                  dedupe_key, source, title, url, published, summary, kind,
                  finding_key, cve_ids, severity, products, urgent, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(dedupe_key) DO UPDATE SET
                  summary = excluded.summary,
                  kind = excluded.kind,
                  finding_key = excluded.finding_key,
                  cve_ids = excluded.cve_ids,
                  severity = excluded.severity,
                  products = excluded.products,
                  urgent = excluded.urgent
                """,
                (
                    item["dedupe_key"],
                    item["source"],
                    item["title"],
                    item["url"],
                    item.get("published"),
                    item.get("summary"),
                    item["kind"],
                    item.get("finding_key"),
                    item.get("cve_ids"),
                    item.get("severity"),
                    item.get("products"),
                    1 if item.get("urgent") else 0,
                    item["ingested_at"],
                ),
            )
            self._conn.commit()
            return existing is None

    def upsert_finding(self, finding: dict[str, Any]) -> str:
        """Insert or upgrade a finding. Returns 'new', 'upgraded', or 'same'."""
        with self._lock:
            prior = self._conn.execute(
                "SELECT * FROM findings WHERE finding_key = ?",
                (finding["finding_key"],),
            ).fetchone()
            merged = dict(finding)
            if prior is not None:
                prior_d = dict(prior)
                merged["cve_ids"] = _merge_csv(prior_d.get("cve_ids"), finding.get("cve_ids"))
                merged["products"] = _merge_csv(prior_d.get("products"), finding.get("products"))
                if severity_rank(finding.get("severity")) >= severity_rank(prior_d.get("severity")):
                    merged["severity"] = finding.get("severity") or prior_d.get("severity")
                else:
                    merged["severity"] = prior_d.get("severity")
                kind_rank = {
                    "advisory": 0,
                    "cve": 1,
                    "exploit": 2,
                    "commit": 3,
                    "breach": 4,
                    "ransomware": 5,
                }
                if kind_rank.get(str(finding.get("kind")), 0) >= kind_rank.get(str(prior_d.get("kind")), 0):
                    merged["kind"] = finding.get("kind") or prior_d.get("kind")
                else:
                    merged["kind"] = prior_d.get("kind")
                # Prefer a title that names a CVE when available.
                new_title = str(finding.get("title") or "")
                old_title = str(prior_d.get("title") or "")
                if "CVE-" in new_title.upper() or len(new_title) < len(old_title):
                    merged["title"] = new_title or old_title
                else:
                    merged["title"] = old_title or new_title
                if prior_d.get("status") == "urgent" or finding.get("status") == "urgent":
                    merged["status"] = "urgent"
                if not merged.get("source_url"):
                    merged["source_url"] = prior_d.get("source_url")
                if not merged.get("evidence"):
                    merged["evidence"] = prior_d.get("evidence")
            self._conn.execute(
                """
                INSERT INTO findings (
                  finding_key, cve_ids, severity, kind, products, title,
                  evidence, source_url, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_key) DO UPDATE SET
                  cve_ids = excluded.cve_ids,
                  severity = excluded.severity,
                  kind = excluded.kind,
                  products = excluded.products,
                  title = excluded.title,
                  evidence = excluded.evidence,
                  source_url = excluded.source_url,
                  status = excluded.status,
                  updated_at = excluded.updated_at
                """,
                (
                    merged["finding_key"],
                    merged.get("cve_ids"),
                    merged["severity"],
                    merged["kind"],
                    merged.get("products"),
                    merged["title"],
                    merged.get("evidence"),
                    merged.get("source_url"),
                    merged["status"],
                    merged["updated_at"],
                ),
            )
            self._conn.commit()
            if prior is None:
                return "new"
            old_rank = severity_rank(prior["severity"])
            new_rank = severity_rank(merged["severity"])
            kind_escalated = prior["kind"] != merged["kind"] and merged["kind"] in (
                "exploit",
                "ransomware",
                "breach",
            )
            status_escalated = prior["status"] != "urgent" and merged["status"] == "urgent"
            if new_rank > old_rank or kind_escalated or status_escalated:
                return "upgraded"
            return "same"

    def add_alert(self, kind: str, title: str, body: str, url: str | None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO alerts (kind, title, body, url, created_at) VALUES (?, ?, ?, ?, ?)",
                (kind, title, body, url, iso_z(utc_now())),
            )
            self._conn.commit()

    def discord_seen(self, fingerprint: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT fingerprint FROM discord_sent WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            return row is not None

    def mark_discord(self, fingerprint: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO discord_sent (fingerprint, sent_at) VALUES (?, ?)",
                (fingerprint, iso_z(utc_now())),
            )
            self._conn.commit()

    def findings(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM findings").fetchall()
        out = [dict(row) for row in rows]
        kind_rank = {
            "ransomware": 5,
            "breach": 4,
            "commit": 3,
            "exploit": 2,
            "cve": 1,
            "advisory": 0,
        }
        out.sort(
            key=lambda row: (
                0 if row.get("status") == "urgent" else 1,
                -severity_rank(row.get("severity")),
                -kind_rank.get(str(row.get("kind") or ""), 0),
                # ISO timestamps sort newest-first when reversed via negation of string isn't
                # possible; invert by sorting updated_at descending as last key component.
                str(row.get("updated_at") or ""),
            )
        )
        # Primary keys ascending; force updated_at newest first with a stable secondary pass.
        out.sort(key=lambda row: str(row.get("updated_at") or ""), reverse=True)
        out.sort(
            key=lambda row: (
                0 if row.get("status") == "urgent" else 1,
                -severity_rank(row.get("severity")),
                -kind_rank.get(str(row.get("kind") or ""), 0),
            )
        )
        return out[:100]

    def alerts(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def recent_items(self, limit: int = 40) -> list[dict[str, Any]]:
        """Latest wire items, one per finding_key."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM items ORDER BY ingested_at DESC LIMIT 200"
            ).fetchall()
        seen: set[str] = set()
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            key = str(item.get("finding_key") or item.get("dedupe_key") or "")
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
            if len(out) >= limit:
                break
        return out

    def upsert_analysis(self, row: dict[str, Any]) -> bool:
        """Return True when newly inserted."""
        with self._lock:
            existing = self._conn.execute(
                "SELECT analysis_key FROM analyses WHERE analysis_key = ?",
                (row["analysis_key"],),
            ).fetchone()
            self._conn.execute(
                """
                INSERT INTO analyses (
                  analysis_key, surface, tag, urgency, summary, mitigations, signals,
                  source, commit_keys, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(analysis_key) DO UPDATE SET
                  surface = excluded.surface,
                  tag = excluded.tag,
                  urgency = excluded.urgency,
                  summary = excluded.summary,
                  mitigations = excluded.mitigations,
                  signals = excluded.signals,
                  source = excluded.source,
                  commit_keys = excluded.commit_keys
                """,
                (
                    row["analysis_key"],
                    row["surface"],
                    row.get("tag"),
                    row["urgency"],
                    row["summary"],
                    row.get("mitigations"),
                    row.get("signals"),
                    row["source"],
                    row.get("commit_keys"),
                    row["created_at"],
                ),
            )
            self._conn.commit()
            return existing is None

    def analyses(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM analyses ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_prediction_outcome(self, row: dict[str, Any]) -> bool:
        """Insert a hit/miss row. Returns False if already recorded."""
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO prediction_outcomes (
                      analysis_key, finding_key, tag, surface, analysis_source,
                      analysis_urgency, analysis_at, finding_at, outcome, matched_kind,
                      matched_cves, lead_hours, title, verified_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["analysis_key"],
                        row.get("finding_key") or "",
                        row["tag"],
                        row["surface"],
                        row.get("analysis_source"),
                        row.get("analysis_urgency"),
                        row["analysis_at"],
                        row.get("finding_at"),
                        row["outcome"],
                        row.get("matched_kind"),
                        row.get("matched_cves"),
                        row.get("lead_hours"),
                        row.get("title"),
                        row["verified_at"],
                    ),
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def prediction_has_hit(self, analysis_key: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1 FROM prediction_outcomes
                WHERE analysis_key = ? AND outcome = 'hit' LIMIT 1
                """,
                (analysis_key,),
            ).fetchone()
            return row is not None

    def prediction_has_miss(self, analysis_key: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1 FROM prediction_outcomes
                WHERE analysis_key = ? AND outcome = 'miss' LIMIT 1
                """,
                (analysis_key,),
            ).fetchone()
            return row is not None

    def prediction_outcomes(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM prediction_outcomes
                ORDER BY verified_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_brief(
        self,
        *,
        day: str,
        source: str,
        headline: str,
        body: str,
        facts: str,
        created_at: str,
        attempted_at: str,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO daily_briefs (day, created_at, attempted_at, source, headline, body, facts)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(day) DO UPDATE SET
                  created_at = excluded.created_at,
                  attempted_at = excluded.attempted_at,
                  source = excluded.source,
                  headline = excluded.headline,
                  body = excluded.body,
                  facts = excluded.facts
                """,
                (day, created_at, attempted_at, source, headline, body, facts),
            )
            self._conn.commit()

    def brief_for(self, day: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM daily_briefs WHERE day = ?",
                (day,),
            ).fetchone()
        return dict(row) if row is not None else None

    def latest_brief(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM daily_briefs ORDER BY day DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row is not None else None

    def briefs(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT day, created_at, source, headline
                FROM daily_briefs
                ORDER BY day DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def clear_prediction_outcomes(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM prediction_outcomes")
            self._conn.commit()
            return int(cur.rowcount or 0)

    def earliest_item_time(self, finding_key: str) -> datetime | None:
        """Earliest published/ingested time among items for a finding cluster."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT published, ingested_at FROM items
                WHERE finding_key = ?
                ORDER BY COALESCE(published, ingested_at) ASC
                LIMIT 1
                """,
                (finding_key,),
            ).fetchone()
        if row is None:
            return None
        for key in ("published", "ingested_at"):
            raw = row[key]
            if not raw:
                continue
            try:
                text = str(raw)
                if text.endswith("Z"):
                    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
                dt = datetime.fromisoformat(text)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except ValueError:
                continue
        return None

    def counts(self) -> dict[str, int]:
        with self._lock:
            items = self._conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
            findings = self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            alerts = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            analyses = self._conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
            timeline = self._conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
            predictions = self._conn.execute("SELECT COUNT(*) FROM prediction_outcomes").fetchone()[0]
        return {
            "items": int(items),
            "findings": int(findings),
            "alerts": int(alerts),
            "analyses": int(analyses),
            "timeline": int(timeline),
            "predictions": int(predictions),
        }

    def record_timeline(
        self,
        *,
        category: str,
        finding_key: str | None = None,
        dedupe_key: str | None = None,
        when: datetime | None = None,
        cve_ids: str | None = None,
        title: str | None = None,
        products: str | None = None,
        source_url: str | None = None,
        severity: str | None = None,
    ) -> None:
        """Append one report. Later views collapse rows that share a CVE id."""
        stamp = when or utc_now()
        day = stamp.astimezone(timezone.utc).strftime("%Y-%m-%d")
        cat = (category or "advisory").strip().lower() or "advisory"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO timeline_events (
                  day, category, finding_key, dedupe_key, created_at,
                  cve_ids, title, products, source_url, severity
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    day,
                    cat,
                    finding_key,
                    dedupe_key,
                    iso_z(stamp),
                    _clip(cve_ids, 400),
                    _clip(title, 300),
                    _clip(products, 200),
                    _clip(source_url, 500),
                    _clip(severity, 32).lower(),
                ),
            )
            self._conn.commit()

    def timeline(self, days: int = 30) -> dict[str, Any]:
        """CVE-consolidated history plus daily unique counts for the last N UTC days."""
        days = max(1, min(int(days), _HISTORY_CAP))
        today = utc_now().astimezone(timezone.utc).date()
        start = today - timedelta(days=days - 1)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT day, category, finding_key, dedupe_key, created_at,
                       cve_ids, title, products, source_url, severity
                FROM timeline_events
                WHERE day >= ?
                ORDER BY created_at ASC, id ASC
                """,
                (start.isoformat(),),
            ).fetchall()
        return _build_timeline(rows, days, start, today)

    def timeline_cve(self, cve_id: str, days: int = 30) -> dict[str, Any]:
        """Every retained report that names one CVE, newest first."""
        token = str(cve_id or "").strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", token):
            return {"id": token, "sightings": []}
        days = max(1, min(int(days), _HISTORY_CAP))
        today = utc_now().astimezone(timezone.utc).date()
        start = (today - timedelta(days=days - 1)).isoformat()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT day, category, finding_key, created_at, cve_ids, title, products, source_url, severity
                FROM timeline_events
                WHERE day >= ?
                ORDER BY created_at DESC, id DESC
                """,
                (start,),
            ).fetchall()
        sightings = []
        for row in rows:
            if token not in _cve_ids(row["cve_ids"], row["finding_key"]):
                continue
            sightings.append(
                {
                    "day": row["day"],
                    "created_at": row["created_at"],
                    "category": row["category"],
                    "title": row["title"] or "",
                    "url": row["source_url"] or "",
                    "products": row["products"] or "",
                    "severity": row["severity"] or "",
                }
            )
            if len(sightings) >= 80:
                break
        return {"id": token, "sightings": sightings}

    def alert_series(self, days: int = 30) -> dict[str, Any]:
        """Daily urgent-alert counts by technology for the last N UTC days.

        An alert is a high/critical report, or an exploit, breach, ransomware, or
        security commit. The same finding counts once per technology per day.
        Prediction-hit bookkeeping is excluded.
        """
        days = max(1, min(int(days), 90))
        today = utc_now().astimezone(timezone.utc).date()
        start = today - timedelta(days=days - 1)
        day_list = [(start + timedelta(days=i)).isoformat() for i in range(days)]
        day_index = {day: i for i, day in enumerate(day_list)}
        focus = {
            "eks",
            "bottlerocket",
            "rke2",
            "k3s",
            "kubernetes",
            "linux",
            "rancher",
            "nginx",
            "traefik",
            "containerd",
            "runc",
            "openssl",
            "aws",
            "azure",
            "aks",
            "java",
            "php",
            "nodejs",
        }
        urgent_kinds = {"exploit", "ransomware", "breach", "commit"}
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT day, category, finding_key, dedupe_key, products, severity
                FROM timeline_events
                WHERE day >= ?
                """,
                (start.isoformat(),),
            ).fetchall()
        seen: set[tuple[str, str, str]] = set()
        counts: dict[str, list[int]] = {}
        for row in rows:
            day = str(row["day"] or "")
            if day not in day_index:
                continue
            category = str(row["category"] or "").lower()
            if category == "pattern_hit":
                continue
            severity = str(row["severity"] or "").lower()
            if severity not in ("high", "critical") and category not in urgent_kinds:
                continue
            tags = []
            for part in str(row["products"] or "").split(","):
                tag = part.strip().lower()
                if tag in focus and tag not in tags:
                    tags.append(tag)
            if not tags:
                continue
            key = str(row["finding_key"] or row["dedupe_key"] or "")
            for tag in tags:
                stamp = (day, tag, key or f"row:{tag}:{day}")
                if stamp in seen:
                    continue
                seen.add(stamp)
                series = counts.setdefault(tag, [0] * days)
                series[day_index[day]] += 1
        order = (
            "eks",
            "bottlerocket",
            "rke2",
            "k3s",
            "aks",
            "kubernetes",
            "linux",
            "rancher",
            "nginx",
            "traefik",
            "containerd",
            "runc",
            "openssl",
            "java",
            "php",
            "nodejs",
            "aws",
            "azure",
        )
        technologies = [tag for tag in order if tag in counts]
        series = {tag: counts[tag] for tag in technologies}
        return {
            "days": days,
            "start": start.isoformat(),
            "end": today.isoformat(),
            "labels": day_list,
            "technologies": technologies,
            "series": series,
            "total": sum(sum(vals) for vals in series.values()),
        }

    def backfill_timeline_from_items(self, history_days: int = 30) -> int:
        """One-shot: if timeline is empty, seed it from retained items."""
        with self._lock:
            n = self._conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
            if int(n or 0) > 0:
                return 0
            hist_cutoff = utc_now().timestamp() - (max(1, history_days) * 86400)
            hist_iso = datetime.fromtimestamp(hist_cutoff, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows = self._conn.execute(
                """
                SELECT dedupe_key, finding_key, kind, ingested_at,
                       cve_ids, title, products, url, severity
                FROM items
                WHERE ingested_at >= ?
                """,
                (hist_iso,),
            ).fetchall()
            added = 0
            for row in rows:
                ingested = str(row["ingested_at"] or "")
                day = ingested[:10] if len(ingested) >= 10 else utc_now().strftime("%Y-%m-%d")
                self._conn.execute(
                    """
                    INSERT INTO timeline_events (
                      day, category, finding_key, dedupe_key, created_at,
                      cve_ids, title, products, source_url, severity
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        day,
                        str(row["kind"] or "advisory"),
                        row["finding_key"],
                        row["dedupe_key"],
                        ingested or iso_z(utc_now()),
                        row["cve_ids"],
                        row["title"],
                        row["products"],
                        row["url"],
                        row["severity"],
                    ),
                )
                added += 1
            self._conn.commit()
        return added

    def prune_stale(self, max_age_hours: float, history_days: int = 30) -> int:
        """Drop items/findings older than the recency window; keep timeline for history_days."""
        cutoff = utc_now().timestamp() - (max_age_hours * 3600)
        cutoff_iso = datetime.fromtimestamp(cutoff, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        hist_cutoff = utc_now().timestamp() - (max(1, history_days) * 86400)
        hist_day = datetime.fromtimestamp(hist_cutoff, tz=timezone.utc).strftime("%Y-%m-%d")
        with self._lock:
            cur = self._conn.execute(
                """
                DELETE FROM items
                WHERE (published IS NULL OR published = '' OR published < ?)
                   OR ingested_at < ?
                """,
                (cutoff_iso, cutoff_iso),
            )
            deleted_items = cur.rowcount
            # Drop findings that no longer have a supporting recent item.
            self._conn.execute(
                """
                DELETE FROM findings
                WHERE finding_key NOT IN (
                  SELECT DISTINCT finding_key FROM items WHERE finding_key IS NOT NULL
                )
                """
            )
            self._conn.execute(
                "DELETE FROM alerts WHERE created_at < ?",
                (cutoff_iso,),
            )
            # Drop legacy per-headline keys from before topic clustering.
            self._conn.execute("DELETE FROM findings WHERE finding_key LIKE 'title:%'")
            # Drop merge-commit noise and commits whose subject is no longer security-tagged.
            self._conn.execute(
                """
                DELETE FROM findings
                WHERE kind = 'commit'
                  AND (title LIKE 'Merge %' OR title LIKE '%] Merge %')
                """
            )
            commit_rows = self._conn.execute(
                "SELECT finding_key, title FROM findings WHERE kind = 'commit'"
            ).fetchall()
            for row in commit_rows:
                title = str(row["title"] or "")
                subject = title.split("] ", 1)[-1] if "] " in title else title
                if not any(pattern.search(subject) for pattern in COMMIT_SECURITY_PATTERNS):
                    self._conn.execute(
                        "DELETE FROM findings WHERE finding_key = ?",
                        (row["finding_key"],),
                    )
            self._conn.execute("DELETE FROM timeline_events WHERE day < ?", (hist_day,))
            self._conn.commit()
        return int(deleted_items or 0)
