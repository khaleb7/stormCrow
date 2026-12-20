"""Paced poller: one feed per cycle, classify, project findings, Discord on upgrades."""

from __future__ import annotations

import time
from datetime import timedelta

from .analyze import analyze_commit_patterns
from .brief import maybe_daily_brief
from .classify import classify, finding_from_item
from .config import COMMIT_FEEDS, Config, all_feeds
from .discord import notify
from .fetch import fetch_feed
from .store import Store, iso_z, utc_now
from .summary import format_summary_line, watch_summary
from .verify import resolve_prediction_misses, verify_finding_against_analyses

COLOR_FINDING = 0x1C3D5A
COLOR_URGENT = 0x8A3B2E


def seed(store: Store, cfg: Config) -> None:
    _ = cfg
    keep = set()
    commit_ids = {name for name, _ in COMMIT_FEEDS}
    for name, url in all_feeds():
        kind = "commits" if name in commit_ids else "rss"
        store.seed_source(name, kind, url)
        keep.add(name)
    store.prune_sources(keep)


def _eligible_after(cfg: Config, error: str | None, retry_after_s: float | None):
    now = utc_now()
    if error and retry_after_s is not None:
        return now + timedelta(seconds=max(retry_after_s, cfg.rate_limit_s))
    if error and ("429" in error or "rate limit" in error.lower()):
        return now + timedelta(seconds=cfg.rate_limit_s)
    if error:
        return now + timedelta(seconds=cfg.backoff_s)
    return now + timedelta(seconds=cfg.feed_interval_s)


def _discord_finding(store: Store, finding: dict, change: str) -> None:
    if change == "same":
        return
    kind = finding.get("kind") or "advisory"
    severity = finding.get("severity") or "unknown"
    products = finding.get("products") or ""
    cves = finding.get("cve_ids") or ""
    title = f"{severity.upper() if severity != 'unknown' else kind.title()}: {finding['title'][:160]}"
    body = finding.get("evidence") or finding["title"]
    if cves:
        body = f"**{cves}**\n{body}"
    if products:
        body += f"\nTags: {products}"
    if finding.get("source_url"):
        body += f"\n{finding['source_url']}"
    body += "\n\n" + format_summary_line(watch_summary(store.findings()))
    fingerprint = f"finding|{finding['finding_key']}|{kind}|{severity}"
    if store.discord_seen(fingerprint):
        return
    urgent = finding.get("status") == "urgent" or kind in ("exploit", "ransomware", "breach") or severity in (
        "critical",
        "high",
    )
    if urgent:
        store.add_alert(kind, finding["title"], body, finding.get("source_url"))
    notify(title, body, "StormCrow", COLOR_URGENT if urgent else COLOR_FINDING)
    store.mark_discord(fingerprint)
    time.sleep(1.2)


def handle_articles(store: Store, articles: list[dict], cfg: Config) -> tuple[int, int, int, bool]:
    kept = 0
    finding_updates = 0
    alerts = 0
    saw_commit = False
    now_dt = utc_now()
    now = iso_z(now_dt)
    for article in articles:
        item = classify(article, max_age_hours=cfg.max_age_hours, now=now_dt)
        if item is None:
            continue
        item["ingested_at"] = now
        is_new = store.upsert_item(item)
        kept += 1
        if item.get("kind") == "commit":
            saw_commit = True
        finding = finding_from_item(item, now)
        change = store.upsert_finding(finding)
        if is_new:
            store.record_timeline(
                category=str(item.get("kind") or "advisory"),
                finding_key=item.get("finding_key"),
                dedupe_key=item.get("dedupe_key"),
                when=now_dt,
                cve_ids=item.get("cve_ids") or "",
                title=item.get("title") or "",
                products=item.get("products") or "",
                source_url=item.get("url") or "",
                severity=item.get("severity") or "",
            )
        if change in ("new", "upgraded") and (is_new or change == "upgraded"):
            before = store.counts()["alerts"]
            _discord_finding(store, finding, change)
            after = store.counts()["alerts"]
            finding_updates += 1
            if after > before:
                alerts += 1
            if change in ("new", "upgraded") and finding.get("kind") in (
                "cve",
                "exploit",
                "ransomware",
                "breach",
            ):
                verify_finding_against_analyses(store, finding, notify_discord=True)
    return kept, finding_updates, alerts, saw_commit


def poll_once(store: Store, cfg: Config) -> str:
    store.prune_stale(cfg.max_age_hours, history_days=cfg.history_days)
    try:
        resolve_prediction_misses(store, cfg, notify_discord=False)
    except Exception as exc:  # noqa: BLE001
        print(f"[stormcrow] verify miss error: {type(exc).__name__}: {exc}", flush=True)
    try:
        maybe_daily_brief(store, cfg)
    except Exception as exc:  # noqa: BLE001
        print(f"[stormcrow] daily brief error: {type(exc).__name__}: {exc}", flush=True)
    row = store.due_source(utc_now())
    if row is None:
        nxt = store.next_eligible()
        if nxt is None:
            time.sleep(cfg.cycle_sleep_s)
            return "idle: no sources"
        wait = (nxt - utc_now()).total_seconds()
        time.sleep(min(max(wait, 1.0), cfg.cycle_sleep_s))
        return f"idle until {iso_z(nxt)}"

    source_id = row["id"]
    result = fetch_feed(row["url"], source_id, row["etag"])
    kept = findings = alerts = 0
    saw_commit = False
    if result.articles and not result.not_modified:
        kept, findings, alerts, saw_commit = handle_articles(store, result.articles, cfg)
    store.mark_source(
        source_id,
        next_eligible_at=_eligible_after(cfg, result.error, result.retry_after_s),
        error=result.error,
        etag=result.etag,
    )
    analyses = 0
    source_kind = ""
    try:
        source_kind = str(row["kind"] or "")
    except (KeyError, IndexError, TypeError):
        source_kind = ""
    if saw_commit or source_kind == "commits":
        try:
            analyses = analyze_commit_patterns(store, cfg)
        except Exception as exc:  # noqa: BLE001
            print(f"[stormcrow] analyze error: {type(exc).__name__}: {exc}", flush=True)
    time.sleep(cfg.cycle_sleep_s)
    if result.error:
        return f"{source_id}: error {result.error}"
    if result.not_modified:
        return f"{source_id}: not modified"
    return f"{source_id}: kept {kept} findings {findings} alerts {alerts} analyses {analyses}"


def run_forever(store: Store, cfg: Config) -> None:
    seed(store, cfg)
    filled = store.backfill_timeline_from_items(cfg.history_days)
    if filled:
        print(f"[stormcrow] timeline backfill {filled} events", flush=True)
    # Score any retained CVE/exploit findings against prior analyses (idempotent).
    retro = 0
    for finding in store.findings():
        if finding.get("kind") in ("cve", "exploit", "ransomware", "breach"):
            retro += len(verify_finding_against_analyses(store, finding, notify_discord=False))
    if retro:
        print(f"[stormcrow] prediction backfill hits {retro}", flush=True)
    resolve_prediction_misses(store, cfg, notify_discord=False)
    print("[stormcrow] poller started", flush=True)
    while True:
        try:
            msg = poll_once(store, cfg)
            print(f"[stormcrow] {msg}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[stormcrow] poll error: {type(exc).__name__}: {exc}", flush=True)
            time.sleep(cfg.backoff_s)
