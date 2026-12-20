"""Once-a-day defensive brief: trends, prediction accuracy, and cross-product watch.

The model sees counts and titles only. It is not asked for exploit steps.
A heuristic brief is stored when no LLM key is set, or when the model call fails.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from .analyze import _TERMINAL, _archive_agent, _http_json, _llm_available
from .config import Config
from .discord import notify
from .store import Store, iso_z, utc_now
from .summary import FOCUS_TAGS
from .verify import accuracy_summary

COLOR_BRIEF = 0x3D5A40
RETRY_AFTER = timedelta(hours=1)

# Upstream product, downstream that consumes it, and why a spillover is worth watching.
# "Not yet" means the CVE has not been named on the downstream product's reports.
LINKS = (
    ("kubernetes", "rke2", "RKE2 ships Kubernetes"),
    ("kubernetes", "k3s", "k3s ships Kubernetes"),
    ("kubernetes", "eks", "EKS runs Kubernetes"),
    ("kubernetes", "aks", "AKS runs Kubernetes"),
    ("kubernetes", "rancher", "Rancher manages Kubernetes clusters"),
    ("kubernetes", "bottlerocket", "Bottlerocket is used as a Kubernetes node OS"),
    ("containerd", "kubernetes", "Kubernetes nodes commonly run containerd"),
    ("containerd", "rke2", "RKE2 uses containerd"),
    ("containerd", "k3s", "k3s uses containerd"),
    ("runc", "containerd", "containerd runs workloads through runc"),
    ("openssl", "nginx", "nginx terminates TLS with OpenSSL"),
    ("openssl", "traefik", "Traefik terminates TLS"),
    ("openssl", "kubernetes", "cluster components terminate TLS"),
    ("linux", "bottlerocket", "Bottlerocket is a Linux distribution"),
    ("linux", "rke2", "RKE2 nodes run on Linux"),
    ("nginx", "kubernetes", "ingress-nginx fronts Kubernetes"),
)

BRIEF_PROMPT = """You are a defensive security analyst writing StormCrow's daily brief.
Use ONLY the supplied facts. Do not invent CVE ids, counts, or products.

Cover:
- which watched technologies look most exposed right now, and whether that is rising or falling versus the prior week
- prediction accuracy over time (hit rate, lead time, misses), including weak spots by technology or by heuristic vs LLM
- cross-product patterns already named on more than one technology
- cross-product patterns that have shown up on one technology and have NOT yet been named on a related technology

Rules:
- Be concrete and concise.
- A "not yet" item is a watch item, not a confirmed impact. Say that.
- Focus on patch readiness and where to look next.
- Do NOT provide exploit steps, payloads, PoCs, or weaponization guidance.
- If the facts are thin, say so.
- Do not use tools or edit files. Reply with ONLY a JSON object (no markdown fences).

Return ONLY JSON with keys:
headline (string, <= 140 chars),
trends (string, <= 700 chars),
accuracy (string, <= 500 chars),
vulnerable (array of up to 5 objects: tag, why),
cross_seen (array of up to 6 short strings),
cross_watch (array of up to 6 short strings),
summary (string, <= 400 chars).
"""


def _tags(products: object) -> list[str]:
    focus = set(FOCUS_TAGS) - {"general"}
    found: list[str] = []
    for part in str(products or "").split(","):
        tag = part.strip().lower()
        if tag in focus and tag not in found:
            found.append(tag)
    return found


def _in_window(days: list[str], start: str, end: str) -> bool:
    return any(start <= day <= end for day in days)


def build_facts(store: Store, cfg: Config) -> dict[str, Any]:
    today = utc_now().astimezone(timezone.utc).date()
    recent_start = (today - timedelta(days=6)).isoformat()
    prior_start = (today - timedelta(days=13)).isoformat()
    prior_end = (today - timedelta(days=7)).isoformat()
    month_start = (today - timedelta(days=29)).isoformat()
    today_s = today.isoformat()
    history = store.timeline(days=min(max(cfg.history_days, 30), 60))
    cves = history.get("cves") or []

    tech: dict[str, dict[str, Any]] = {}
    for tag in FOCUS_TAGS:
        if tag == "general":
            continue
        tech[tag] = {
            "tag": tag,
            "cves_7d": 0,
            "cves_prior_7d": 0,
            "cves_30d": 0,
            "high_or_critical_30d": 0,
            "exploits_30d": 0,
        }

    already: list[dict[str, Any]] = []
    cves_by_tag: dict[str, set[str]] = {tag: set() for tag in tech}
    for row in cves:
        tags = _tags(row.get("products"))
        days = [str(day) for day in (row.get("days") or [])]
        if not tags or not days:
            continue
        cve_id = str(row.get("id") or "")
        severity = str(row.get("severity") or "").lower()
        kinds = str(row.get("kinds") or "")
        in_month = _in_window(days, month_start, today_s)
        for tag in tags:
            cves_by_tag[tag].add(cve_id)
            bucket = tech[tag]
            if _in_window(days, recent_start, today_s):
                bucket["cves_7d"] += 1
            if _in_window(days, prior_start, prior_end):
                bucket["cves_prior_7d"] += 1
            if in_month:
                bucket["cves_30d"] += 1
                if severity in ("high", "critical"):
                    bucket["high_or_critical_30d"] += 1
                if "exploit" in kinds:
                    bucket["exploits_30d"] += 1
        if in_month and len(tags) >= 2:
            already.append(
                {
                    "cve": cve_id,
                    "tags": tags,
                    "title": str(row.get("title") or "")[:160],
                    "last": row.get("last"),
                    "severity": severity or "unknown",
                }
            )

    technologies = []
    for bucket in tech.values():
        recent = int(bucket["cves_7d"])
        prior = int(bucket["cves_prior_7d"])
        if recent > prior:
            trend = "up"
        elif recent < prior:
            trend = "down"
        else:
            trend = "flat"
        bucket["trend"] = trend
        if bucket["cves_30d"] or bucket["cves_7d"] or bucket["cves_prior_7d"]:
            technologies.append(bucket)
    technologies.sort(
        key=lambda item: (item["cves_7d"], item["high_or_critical_30d"], item["cves_30d"]),
        reverse=True,
    )

    already.sort(key=lambda item: str(item.get("last") or ""), reverse=True)
    not_yet = []
    for upstream, downstream, why in LINKS:
        missing = sorted(cves_by_tag.get(upstream, set()) - cves_by_tag.get(downstream, set()))
        # Only CVEs whose reports in the month window actually named the upstream tag.
        month_ids = {
            str(row.get("id") or "")
            for row in cves
            if upstream in _tags(row.get("products"))
            and _in_window([str(day) for day in (row.get("days") or [])], month_start, today_s)
        }
        missing = [cve for cve in missing if cve in month_ids]
        if not missing:
            continue
        not_yet.append(
            {
                "from": upstream,
                "to": downstream,
                "why": why,
                "count": len(missing),
                "cves": missing[:6],
            }
        )
    not_yet.sort(key=lambda item: int(item["count"]), reverse=True)

    outcomes = store.prediction_outcomes(limit=5000)
    acc = accuracy_summary(store, verify_window_hours=cfg.verify_window_hours)
    by_tag: dict[str, dict[str, int]] = {}
    weekly: dict[str, dict[str, int]] = {}
    for row in outcomes:
        outcome = str(row.get("outcome") or "")
        if outcome not in ("hit", "miss"):
            continue
        tag = str(row.get("tag") or "unknown")
        bucket = by_tag.setdefault(tag, {"hit": 0, "miss": 0})
        bucket[outcome] += 1
        stamp = str(row.get("verified_at") or "")[:10]
        if len(stamp) == 10:
            day = datetime.fromisoformat(stamp).date()
            week = (day - timedelta(days=day.weekday())).isoformat()
            slot = weekly.setdefault(week, {"hit": 0, "miss": 0})
            slot[outcome] += 1
    weeks = [{"week": week, **weekly[week]} for week in sorted(weekly)[-8:]]

    patterns = []
    for row in store.analyses(limit=12):
        patterns.append(
            {
                "surface": row.get("surface") or row.get("tag"),
                "urgency": row.get("urgency"),
                "source": row.get("source"),
                "summary": str(row.get("summary") or "")[:180],
                "created_at": row.get("created_at"),
            }
        )

    return {
        "as_of": today_s,
        "recent_start": recent_start,
        "prior_start": prior_start,
        "prior_end": prior_end,
        "month_start": month_start,
        "technologies": technologies[:16],
        "accuracy": {
            "hits": acc.get("hits"),
            "misses": acc.get("misses"),
            "open": acc.get("open"),
            "hit_rate": acc.get("hit_rate"),
            "median_lead_hours": acc.get("median_lead_hours"),
            "by_source": acc.get("by_source"),
            "by_tag": by_tag,
            "weekly": weeks,
        },
        "already_cross": already[:12],
        "not_yet": not_yet[:10],
        "open_patterns": patterns,
    }


def heuristic_brief(facts: dict[str, Any]) -> dict[str, Any]:
    techs = facts.get("technologies") or []
    top = techs[:3]
    if top:
        names = ", ".join(
            f"{item['tag']} ({item['cves_7d']} CVE{'s' if item['cves_7d'] != 1 else ''} in 7d, {item['trend']})"
            for item in top
        )
        trends = f"Busiest technologies this week: {names}."
        n = int(top[0]["cves_7d"])
        headline = f"{top[0]['tag']} leads the week with {n} CVE" + ("" if n == 1 else "s")
    else:
        trends = "No CVE reports in the last 30 days named a watched technology."
        headline = "No watched-technology CVEs in the last 30 days"
    acc = facts.get("accuracy") or {}
    rate = acc.get("hit_rate")
    rate_s = f"{rate * 100:.0f}%" if isinstance(rate, (int, float)) else "not enough scored predictions"
    lead = acc.get("median_lead_hours")
    lead_s = f"{lead:.1f}h median lead" if isinstance(lead, (int, float)) else "no lead time yet"
    accuracy = (
        f"Hit rate {rate_s} across {acc.get('hits') or 0} hits and {acc.get('misses') or 0} misses; "
        f"{acc.get('open') or 0} still pending; {lead_s}."
    )
    vulnerable = [
        {
            "tag": item["tag"],
            "why": (
                f"{item['cves_7d']} CVE{'s' if item['cves_7d'] != 1 else ''} in the last 7 days ({item['trend']} vs the prior week), "
                f"{item['high_or_critical_30d']} high or critical in 30 days"
            ),
        }
        for item in top
    ]
    cross_seen = [
        f"{item['cve']} named on {', '.join(item['tags'])}"
        for item in (facts.get("already_cross") or [])[:6]
    ]
    cross_watch = [
        (
            f"{item['count']} {item['from']} CVE{'s' if item['count'] != 1 else ''} not yet named on {item['to']} "
            f"({item['why']}): {', '.join(item['cves'])}"
        )
        for item in (facts.get("not_yet") or [])[:6]
    ]
    summary = trends + " " + accuracy
    if cross_watch:
        summary += " Spillover watch: " + cross_watch[0]
    return {
        "headline": headline[:140],
        "trends": trends[:700],
        "accuracy": accuracy[:500],
        "vulnerable": vulnerable,
        "cross_seen": cross_seen,
        "cross_watch": cross_watch,
        "summary": summary[:400],
    }


def _parse_brief(text: str) -> dict[str, Any] | None:
    text = str(text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    match = re.search(r"\{[\s\S]*\}", text)
    if match:
        text = match.group(0)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict) or not str(parsed.get("headline") or "").strip():
        return None

    def _strings(value: object, limit: int) -> list[str]:
        if not isinstance(value, list):
            return []
        return [str(item)[:240] for item in value[:limit] if str(item).strip()]

    vulnerable = []
    raw_vuln = parsed.get("vulnerable") or []
    if isinstance(raw_vuln, list):
        for item in raw_vuln[:5]:
            if isinstance(item, dict) and item.get("tag"):
                vulnerable.append(
                    {"tag": str(item.get("tag"))[:40], "why": str(item.get("why") or "")[:240]}
                )
    return {
        "headline": str(parsed.get("headline") or "")[:140],
        "trends": str(parsed.get("trends") or "")[:700],
        "accuracy": str(parsed.get("accuracy") or "")[:500],
        "vulnerable": vulnerable,
        "cross_seen": _strings(parsed.get("cross_seen"), 6),
        "cross_watch": _strings(parsed.get("cross_watch"), 6),
        "summary": str(parsed.get("summary") or "")[:400],
    }


def llm_brief(facts: dict[str, Any], cfg: Config) -> dict[str, Any] | None:
    if not _llm_available(cfg):
        return None
    prompt_text = (
        f"{BRIEF_PROMPT}\n\nFacts:\n{json.dumps(facts, indent=2)}\n\n"
        "Reply with ONLY the JSON object described above."
    )
    create_body: dict[str, Any] = {
        "prompt": {"text": prompt_text},
        "name": "stormcrow-daily-brief",
    }
    if cfg.llm_model:
        create_body["model"] = {"id": cfg.llm_model}
    created = _http_json("POST", cfg.llm_url, cfg.llm_api_key, payload=create_body, timeout=60)
    if not created:
        return None
    agent = created.get("agent") if isinstance(created.get("agent"), dict) else {}
    run = created.get("run") if isinstance(created.get("run"), dict) else {}
    agent_id = str(agent.get("id") or "")
    run_id = str(run.get("id") or agent.get("latestRunId") or "")
    if not agent_id or not run_id:
        print("[stormcrow] daily brief: missing agent/run id", flush=True)
        return None
    base = cfg.llm_url.rstrip("/")
    result_text = ""
    try:
        deadline = time.monotonic() + max(30.0, cfg.llm_timeout_s)
        while time.monotonic() < deadline:
            run_body = _http_json("GET", f"{base}/{agent_id}/runs/{run_id}", cfg.llm_api_key, timeout=30)
            if not run_body:
                time.sleep(5)
                continue
            status = str(run_body.get("status") or "").upper()
            if status in _TERMINAL:
                if status != "FINISHED":
                    print(f"[stormcrow] daily brief run {status}", flush=True)
                    return None
                result_text = str(run_body.get("result") or "")
                break
            time.sleep(5)
        else:
            print("[stormcrow] daily brief timed out", flush=True)
            return None
    finally:
        _archive_agent(cfg, agent_id)
    return _parse_brief(result_text)


def _due(existing: dict[str, Any] | None, cfg: Config, now: datetime) -> bool:
    if existing is None:
        return True
    if str(existing.get("source") or "") == "llm":
        return False
    if not _llm_available(cfg):
        return False
    raw = str(existing.get("attempted_at") or "")
    try:
        attempted = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    return now - attempted >= RETRY_AFTER


def maybe_daily_brief(store: Store, cfg: Config) -> str | None:
    """Write today's brief once. Retry the model hourly if only the heuristic landed."""
    now = utc_now()
    day = now.astimezone(timezone.utc).strftime("%Y-%m-%d")
    existing = store.brief_for(day)
    if not _due(existing, cfg, now):
        return None
    facts = build_facts(store, cfg)
    narrative = llm_brief(facts, cfg) if _llm_available(cfg) else None
    source = "llm" if narrative else "heuristic"
    if narrative is None:
        narrative = heuristic_brief(facts)
    stamp = iso_z(now)
    created = str(existing.get("created_at") or stamp) if existing else stamp
    store.save_brief(
        day=day,
        source=source,
        headline=str(narrative.get("headline") or "Daily brief"),
        body=json.dumps(narrative),
        facts=json.dumps(facts),
        created_at=created,
        attempted_at=stamp,
    )
    upgraded = existing is None or str(existing.get("source") or "") != source
    if upgraded:
        title = f"Daily brief ({source}): {narrative.get('headline')}"
        body = str(narrative.get("summary") or narrative.get("trends") or "")
        store.add_alert("brief", title, body, None)
        notify(title, body, "StormCrow", COLOR_BRIEF)
    print(f"[stormcrow] daily brief {day} source={source}", flush=True)
    return source


def brief_payload(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if not row:
        return None
    try:
        body = json.loads(str(row.get("body") or "{}"))
    except json.JSONDecodeError:
        body = {}
    try:
        facts = json.loads(str(row.get("facts") or "{}"))
    except json.JSONDecodeError:
        facts = {}
    if not isinstance(body, dict):
        body = {}
    if not isinstance(facts, dict):
        facts = {}
    return {
        "day": row.get("day"),
        "created_at": row.get("created_at"),
        "source": row.get("source"),
        "headline": row.get("headline"),
        "brief": body,
        "facts": facts,
    }
