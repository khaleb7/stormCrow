"""Verify commit-pattern advisories against later CVE/exploit reports.

When a new CVE/exploit lands on a watched surface, look for earlier heuristic/LLM
pattern analyses on that surface and record hit + lead time. Analyses that age
past the verify window with no hit are marked as misses.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import Config
from .discord import notify
from .store import Store, iso_z, utc_now

COLOR_HIT = 0x2F6F4E
COLOR_MISS = 0x5C564E

MATCH_KINDS = frozenset({"cve", "exploit", "ransomware", "breach"})


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = str(value).strip()
    try:
        if raw.endswith("Z"):
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def analysis_tag(row: dict[str, Any]) -> str:
    explicit = str(row.get("tag") or "").strip().lower()
    if explicit:
        return explicit
    key = str(row.get("analysis_key") or "")
    parts = key.split("|")
    if len(parts) >= 2 and parts[0] == "analysis":
        return parts[1].strip().lower()
    surface = str(row.get("surface") or "").strip().lower()
    return surface.split()[0] if surface else "misc"


def _finding_tags(finding: dict[str, Any]) -> set[str]:
    products = str(finding.get("products") or "")
    return {part.strip().lower() for part in products.split(",") if part.strip()}


def _surfaces_match(tag: str, finding: dict[str, Any]) -> bool:
    """True when the finding is clearly about the analysed surface."""
    if not tag or tag in ("misc", "general"):
        return False
    tags = _finding_tags(finding)
    synonyms = {
        "java": {"java", "openjdk", "jdk", "jvm"},
        "nodejs": {"nodejs", "node.js"},
        "kubernetes": {"kubernetes", "k8s"},
        "openssl": {"openssl"},
        "nginx": {"nginx"},
        "linux": {"linux"},
    }
    wanted = synonyms.get(tag, {tag})
    if tags & wanted:
        return True
    blob = f"{finding.get('title') or ''} {finding.get('evidence') or ''}".lower()
    for name in sorted(wanted, key=len, reverse=True):
        if name == "java":
            if re.search(r"\bjavascript\b", blob):
                if re.search(r"\b(?:openjdk|jvm)\b", blob):
                    return True
                continue
            if re.search(r"\b(?:openjdk|jvm|java)\b", blob):
                return True
            continue
        if name == "node.js" or name == "nodejs":
            if re.search(r"\bnode\.?js\b", blob):
                return True
            continue
        if re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", blob):
            return True
    return False


def verify_finding_against_analyses(
    store: Store,
    finding: dict[str, Any],
    *,
    notify_discord: bool = True,
    min_lead_hours: float = 1.0,
) -> list[dict[str, Any]]:
    """Match one CVE/exploit finding to prior open analyses. Returns new hit rows."""
    kind = str(finding.get("kind") or "").lower()
    if kind not in MATCH_KINDS:
        return []
    finding_key = str(finding.get("finding_key") or "")
    if not finding_key:
        return []
    reported = store.earliest_item_time(finding_key) or _parse_iso(str(finding.get("updated_at") or ""))
    finding_at = reported or utc_now()
    hits: list[dict[str, Any]] = []
    for analysis in store.analyses(limit=200):
        tag = analysis_tag(analysis)
        if not _surfaces_match(tag, finding):
            continue
        analysis_at = _parse_iso(str(analysis.get("created_at") or ""))
        if analysis_at is None:
            continue
        # Prediction must precede the report.
        if analysis_at >= finding_at:
            continue
        lead_hours = (finding_at - analysis_at).total_seconds() / 3600.0
        # Ignore near-simultaneous noise (same ingest window).
        if lead_hours < min_lead_hours:
            continue
        row = {
            "analysis_key": analysis["analysis_key"],
            "finding_key": finding_key,
            "tag": tag,
            "surface": analysis.get("surface") or tag,
            "analysis_source": analysis.get("source") or "heuristic",
            "analysis_urgency": analysis.get("urgency") or "medium",
            "analysis_at": analysis["created_at"],
            "finding_at": iso_z(finding_at),
            "outcome": "hit",
            "matched_kind": kind,
            "matched_cves": finding.get("cve_ids") or "",
            "lead_hours": round(lead_hours, 2),
            "verified_at": iso_z(utc_now()),
            "title": finding.get("title") or "",
        }
        if store.record_prediction_outcome(row):
            hits.append(row)
            store.record_timeline(
                category="pattern_hit",
                finding_key=finding_key,
                dedupe_key=f"hit|{analysis['analysis_key']}|{finding_key}",
                cve_ids=str(finding.get("cve_ids") or ""),
                title=str(finding.get("title") or ""),
                products=str(finding.get("products") or ""),
                source_url=str(finding.get("source_url") or ""),
                severity=str(finding.get("severity") or ""),
            )
            if notify_discord:
                _discord_hit(row)
                time.sleep(1.0)
    return hits


def resolve_prediction_misses(store: Store, cfg: Config, *, notify_discord: bool = False) -> int:
    """Mark aged analyses with no hits as misses. Returns newly recorded misses."""
    window_h = max(24.0, float(cfg.verify_window_hours))
    cutoff = utc_now() - timedelta(hours=window_h)
    recorded = 0
    for analysis in store.analyses(limit=200):
        key = str(analysis.get("analysis_key") or "")
        if not key:
            continue
        if store.prediction_has_hit(key):
            continue
        if store.prediction_has_miss(key):
            continue
        created = _parse_iso(str(analysis.get("created_at") or ""))
        if created is None or created > cutoff:
            continue
        tag = analysis_tag(analysis)
        row = {
            "analysis_key": key,
            "finding_key": "",
            "tag": tag,
            "surface": analysis.get("surface") or tag,
            "analysis_source": analysis.get("source") or "heuristic",
            "analysis_urgency": analysis.get("urgency") or "medium",
            "analysis_at": analysis["created_at"],
            "finding_at": None,
            "outcome": "miss",
            "matched_kind": "",
            "matched_cves": "",
            "lead_hours": None,
            "verified_at": iso_z(utc_now()),
            "title": analysis.get("summary") or "",
        }
        if store.record_prediction_outcome(row):
            recorded += 1
            if notify_discord:
                _discord_miss(row, window_h)
                time.sleep(0.8)
    return recorded


def accuracy_summary(store: Store, *, verify_window_hours: float = 336) -> dict[str, Any]:
    outcomes = store.prediction_outcomes(limit=500)
    hits = [o for o in outcomes if o.get("outcome") == "hit"]
    misses = [o for o in outcomes if o.get("outcome") == "miss"]
    # Open = analyses with neither hit nor miss yet
    resolved_keys = {str(o.get("analysis_key")) for o in outcomes if o.get("outcome") in ("hit", "miss")}
    # A hit resolves; multiple hits share a key — still resolved. Miss resolves too.
    hit_keys = {str(o.get("analysis_key")) for o in hits}
    miss_keys = {str(o.get("analysis_key")) for o in misses}
    resolved_keys = hit_keys | miss_keys
    pending: list[dict[str, Any]] = []
    window = timedelta(hours=max(24.0, float(verify_window_hours)))
    now = utc_now()
    for analysis in store.analyses(limit=200):
        key = str(analysis.get("analysis_key") or "")
        if not key or key in resolved_keys:
            continue
        created = _parse_iso(str(analysis.get("created_at") or ""))
        expires = (created + window) if created else None
        age_h = ((now - created).total_seconds() / 3600.0) if created else None
        pending.append(
            {
                "analysis_key": key,
                "tag": analysis_tag(analysis),
                "surface": analysis.get("surface") or analysis_tag(analysis),
                "source": analysis.get("source") or "heuristic",
                "urgency": analysis.get("urgency") or "medium",
                "summary": analysis.get("summary") or "",
                "created_at": analysis.get("created_at"),
                "expires_at": iso_z(expires) if expires else None,
                "age_hours": round(age_h, 1) if age_h is not None else None,
            }
        )
    pending.sort(key=lambda row: str(row.get("created_at") or ""), reverse=True)
    lead = [float(h["lead_hours"]) for h in hits if h.get("lead_hours") is not None]
    lead_sorted = sorted(lead)
    median_lead = lead_sorted[len(lead_sorted) // 2] if lead_sorted else None
    by_source: dict[str, dict[str, int]] = {}
    for o in outcomes:
        src = str(o.get("analysis_source") or "heuristic")
        bucket = by_source.setdefault(src, {"hit": 0, "miss": 0})
        if o.get("outcome") in ("hit", "miss"):
            bucket[str(o["outcome"])] += 1
    decided = len(hits) + len(misses)
    hit_rate = (len(hits) / decided) if decided else None
    return {
        "hits": len(hits),
        "misses": len(misses),
        "open": len(pending),
        "decided": decided,
        "hit_rate": round(hit_rate, 4) if hit_rate is not None else None,
        "median_lead_hours": round(median_lead, 2) if median_lead is not None else None,
        "mean_lead_hours": round(sum(lead) / len(lead), 2) if lead else None,
        "by_source": by_source,
        "verify_window_hours": verify_window_hours,
        "pending": pending,
        "recent": outcomes[:25],
    }


def _discord_hit(row: dict[str, Any]) -> None:
    cves = row.get("matched_cves") or "—"
    lead = row.get("lead_hours")
    lead_s = f"{lead:.1f}h lead" if lead is not None else "lead n/a"
    title = f"Pattern confirmed ({row.get('tag')}): {lead_s}"
    body = (
        f"Prior {row.get('analysis_source')} advisory ({row.get('analysis_urgency')}) "
        f"matched a later **{row.get('matched_kind')}** report.\n"
        f"CVEs: {cves}\n"
        f"{(row.get('title') or '')[:240]}\n"
        f"analysis: `{row.get('analysis_key')}`"
    )
    notify(title, body, "StormCrow", COLOR_HIT)


def _discord_miss(row: dict[str, Any], window_h: float) -> None:
    title = f"Pattern unresolved ({row.get('tag')}): no CVE/exploit in {window_h:.0f}h"
    body = (
        f"{row.get('analysis_source')} / {row.get('analysis_urgency')}: "
        f"{(row.get('title') or '')[:280]}\n"
        f"Marked miss after verify window. analysis: `{row.get('analysis_key')}`"
    )
    notify(title, body, "StormCrow", COLOR_MISS)
