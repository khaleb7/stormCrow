"""SQLite store for security findings, findings board, and Discord dedupe."""

from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from .classify import COMMIT_SECURITY_PATTERNS, severity_rank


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
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS timeline_day ON timeline_events(day);
CREATE INDEX IF NOT EXISTS timeline_category ON timeline_events(category);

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
    ) -> None:
        """Append one report event for the 30-day category chart."""
        stamp = when or utc_now()
        day = stamp.astimezone(timezone.utc).strftime("%Y-%m-%d")
        cat = (category or "advisory").strip().lower() or "advisory"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO timeline_events (day, category, finding_key, dedupe_key, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (day, cat, finding_key, dedupe_key, iso_z(stamp)),
            )
            self._conn.commit()

    def timeline(self, days: int = 30) -> dict[str, Any]:
        """Daily counts by category for the last N UTC days (inclusive of today)."""
        days = max(1, min(int(days), 90))
        today = utc_now().astimezone(timezone.utc).date()
        start = today - timedelta(days=days - 1)
        start_s = start.isoformat()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT day, category, COUNT(*) AS n
                FROM timeline_events
                WHERE day >= ?
                GROUP BY day, category
                ORDER BY day ASC, category ASC
                """,
                (start_s,),
            ).fetchall()
        day_list = [(start + timedelta(days=i)).isoformat() for i in range(days)]
        seen: set[str] = set()
        preferred = ("cve", "exploit", "commit", "breach", "ransomware", "advisory", "pattern")
        matrix: dict[str, dict[str, int]] = {d: {} for d in day_list}
        for row in rows:
            day = str(row["day"])
            cat = str(row["category"] or "advisory")
            if day not in matrix:
                continue
            matrix[day][cat] = int(row["n"] or 0)
            seen.add(cat)
        ordered = [c for c in preferred if c in seen] + sorted(c for c in seen if c not in preferred)
        series = {cat: [matrix[d].get(cat, 0) for d in day_list] for cat in ordered}
        return {
            "days": days,
            "start": start_s,
            "end": today.isoformat(),
            "labels": day_list,
            "categories": ordered,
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
                SELECT dedupe_key, finding_key, kind, ingested_at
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
                    INSERT INTO timeline_events (day, category, finding_key, dedupe_key, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        day,
                        str(row["kind"] or "advisory"),
                        row["finding_key"],
                        row["dedupe_key"],
                        ingested or iso_z(utc_now()),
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
