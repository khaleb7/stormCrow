"""StormCrow security early-warning board."""

from __future__ import annotations

import json
from html import escape
from typing import Any
from urllib.parse import urlparse

from .summary import FOCUS_TAGS, watch_summary

TAGLINE = (
    "You have ever been a herald of woe. Troubles follow you like crows, "
    "and ever the oftener the worse."
)


def safe_href(url: str) -> str | None:
    """Return an http(s) URL safe for href, else None (blocks javascript:/data:/…)."""
    raw = (url or "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if not parsed.netloc:
        return None
    return raw


def link_or_text(url: str, label_html: str) -> str:
    href = safe_href(url)
    if not href:
        return label_html
    return f'<a href="{escape(href, quote=True)}">{label_html}</a>'


def _tag_attr(products: str) -> str:
    tags = [part.strip().lower() for part in str(products or "").split(",") if part.strip()]
    return escape(" ".join(tags))


def _brief_list(items: object, empty: str) -> str:
    rows = items if isinstance(items, list) else []
    bits = []
    for item in rows:
        if isinstance(item, dict):
            tag = escape(str(item.get("tag") or ""))
            why = escape(str(item.get("why") or ""))
            bits.append(f"<li><b>{tag}</b> — {why}</li>")
        else:
            bits.append(f"<li>{escape(str(item))}</li>")
    if not bits:
        return f'<p class="empty">{escape(empty)}</p>'
    return '<ul class="alerts">' + "".join(bits) + "</ul>"


def _brief_article(payload: dict[str, Any] | None) -> str:
    if not payload:
        return (
            '<p class="empty" id="brief-empty">No daily brief yet. '
            "The poller writes one after startup, then once per UTC day.</p>"
        )
    brief = payload.get("brief") if isinstance(payload.get("brief"), dict) else {}
    source = escape(str(payload.get("source") or ""))
    day = escape(str(payload.get("day") or ""))
    created = escape(str(payload.get("created_at") or ""))
    headline = escape(str(brief.get("headline") or payload.get("headline") or "Daily brief"))
    return (
        f'<p class="muted" id="brief-meta">{day} · {source} · {created}</p>'
        f'<h2 id="brief-headline">{headline}</h2>'
        f'<h3>Trends</h3><p id="brief-trends">{escape(str(brief.get("trends") or ""))}</p>'
        f'<h3>Accuracy</h3><p id="brief-accuracy">{escape(str(brief.get("accuracy") or ""))}</p>'
        "<h3>Most exposed</h3>"
        + _brief_list(brief.get("vulnerable"), "No technology stood out in this window.")
        + "<h3>Already named together</h3>"
        + _brief_list(brief.get("cross_seen"), "No CVE in the last 30 days named two watched technologies.")
        + "<h3>Not yet named on a related technology</h3>"
        + _brief_list(
            brief.get("cross_watch"),
            "No related technology is missing a CVE that its upstream already has.",
        )
        + f'<p id="brief-summary">{escape(str(brief.get("summary") or ""))}</p>'
    )


def render(
    findings: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    items: list[dict[str, Any]],
    analyses: list[dict[str, Any]] | None = None,
    timeline: dict[str, Any] | None = None,
    accuracy: dict[str, Any] | None = None,
    brief: dict[str, Any] | None = None,
    briefs: list[dict[str, Any]] | None = None,
    alert_series: dict[str, Any] | None = None,
) -> str:
    summary = watch_summary(findings)
    sev = summary["by_severity"]
    cards = [
        '<button type="button" class="stat" data-filter="" aria-pressed="true">'
        f'<span class="muted">Findings</span><b>{summary["total"]}</b>'
        f'<span class="muted">urgent {summary["urgent"]}</span></button>',
        f'<div class="stat"><span class="muted">Severity</span>'
        f'<b class="party">C {sev["critical"]} · H {sev["high"]}</b>'
        f'<span class="muted">M {sev["medium"]} · L {sev["low"]} · ? {sev["unknown"]}</span></div>',
    ]
    tags = summary["by_tag"]
    for name in FOCUS_TAGS:
        count = tags.get(name) or 0
        if count:
            cards.append(
                f'<button type="button" class="stat" data-filter="{escape(name)}" aria-pressed="false">'
                f'<span class="muted">{escape(name)}</span><b>{count}</b></button>'
            )
    balance_html = '<section class="stats">' + "".join(cards) + "</section>"

    rows = []
    for finding in findings:
        severity = escape(str(finding.get("severity") or "unknown"))
        kind = escape(str(finding.get("kind") or ""))
        title = escape(str(finding.get("title") or "—"))
        cves = escape(str(finding.get("cve_ids") or "—"))
        products = escape(str(finding.get("products") or "—"))
        evidence = escape(str(finding.get("evidence") or ""))
        url = str(finding.get("source_url") or "")
        link = link_or_text(url, title)
        status = escape(str(finding.get("status") or ""))
        tag_attr = _tag_attr(str(finding.get("products") or ""))
        rows.append(
            f'<tr data-tags="{tag_attr}">'
            f'<td class="status {severity}">{severity}</td>'
            f'<td class="status {kind}">{kind}</td>'
            f"<td>{cves}</td><td>{products}</td><td>{link}</td>"
            f'<td class="status {status}">{status}</td>'
            f'<td class="muted">{evidence}</td>'
            "</tr>"
        )
    if not rows:
        finding_table = '<p class="empty">No matching CVEs, advisories, or security commits yet.</p>'
    else:
        finding_table = (
            "<table><thead><tr><th>Severity</th><th>Kind</th><th>CVE</th>"
            "<th>Tags</th><th>Title</th><th>Status</th><th>Evidence</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )

    analysis_bits = []
    for row in (analyses or [])[:12]:
        urgency = escape(str(row.get("urgency") or "low"))
        surface = escape(str(row.get("surface") or ""))
        summary_txt = escape(str(row.get("summary") or ""))
        source = escape(str(row.get("source") or ""))
        analysis_bits.append(
            f'<li data-tags="{_tag_attr(str(row.get("surface") or ""))}">'
            f'<span class="tag {urgency}">{urgency}</span> '
            f"<b>{surface}</b> — {summary_txt} "
            f'<span class="muted">({source})</span></li>'
        )
    analyses_html = (
        '<ul class="alerts">' + "".join(analysis_bits) + "</ul>"
        if analysis_bits
        else '<p class="empty">No emerging commit-pattern advisories yet.</p>'
    )

    alert_bits = []
    for alert in alerts[:20]:
        kind = escape(str(alert.get("kind") or ""))
        title = escape(str(alert.get("title") or ""))
        url = str(alert.get("url") or "")
        link = link_or_text(url, title)
        alert_bits.append(f'<li><span class="tag {kind}">{kind}</span> {link}</li>')
    alerts_html = (
        '<ul class="alerts">' + "".join(alert_bits) + "</ul>"
        if alert_bits
        else '<p class="empty">No urgent alerts yet.</p>'
    )

    item_bits = []
    for item in items[:25]:
        kind = escape(str(item.get("kind") or ""))
        title = escape(str(item.get("title") or ""))
        source = escape(str(item.get("source") or ""))
        products = escape(str(item.get("products") or ""))
        url = str(item.get("url") or "")
        link = link_or_text(url, title)
        item_bits.append(
            f'<li data-tags="{_tag_attr(str(item.get("products") or ""))}">'
            f'<span class="tag {kind}">{kind}</span> {link} '
            f'<span class="muted">({source} · {products})</span></li>'
        )
    items_html = (
        '<ul class="wire">' + "".join(item_bits) + "</ul>"
        if item_bits
        else '<p class="empty">Waiting on the first matching security items.</p>'
    )

    timeline_payload = timeline or {
        "days": 30,
        "labels": [],
        "categories": [],
        "series": {},
        "total": 0,
    }
    timeline_json = json.dumps(timeline_payload, separators=(",", ":")).replace("<", "\\u003c")
    alert_payload = alert_series or {
        "days": 30,
        "labels": [],
        "technologies": [],
        "series": {},
        "total": 0,
    }
    alert_json = json.dumps(alert_payload, separators=(",", ":")).replace("<", "\\u003c")
    alert_total = int(alert_payload.get("total") or 0)
    hist_days = int(timeline_payload.get("days") or 30)
    hist_total = int(timeline_payload.get("total") or 0)

    acc = accuracy or {}
    hit_n = int(acc.get("hits") or 0)
    miss_n = int(acc.get("misses") or 0)
    open_n = int(acc.get("open") or 0)
    hit_rate = acc.get("hit_rate")
    hit_rate_s = f"{hit_rate * 100:.0f}%" if isinstance(hit_rate, (int, float)) else "—"
    median_lead = acc.get("median_lead_hours")
    median_s = f"{median_lead:.1f}h" if isinstance(median_lead, (int, float)) else "—"
    by_source = acc.get("by_source") or {}
    source_bits = []
    for src, bucket in by_source.items():
        source_bits.append(
            f'<div class="stat"><span class="muted">{escape(str(src))}</span>'
            f"<b>{int(bucket.get('hit') or 0)} hit</b>"
            f'<span class="muted">{int(bucket.get("miss") or 0)} miss</span></div>'
        )
    source_html = "".join(source_bits) or '<p class="empty">No scored predictions yet.</p>'
    window_h = float(acc.get("verify_window_hours") or 336)
    window_d = window_h / 24.0
    brief_html = _brief_article(brief)
    day_bits = []
    for row in briefs or []:
        day = str(row.get("day") or "")
        if not day:
            continue
        pressed = "true" if brief and str(brief.get("day") or "") == day else "false"
        day_bits.append(
            f'<button type="button" data-day="{escape(day)}" aria-pressed="{pressed}">'
            f"{escape(day)}</button>"
        )
    brief_days = (
        '<div class="range" id="brief-days" role="group" aria-label="Earlier briefs">'
        + "".join(day_bits)
        + "</div>"
        if day_bits
        else ""
    )

    def _fmt_ts(value: object) -> str:
        text = str(value or "").strip()
        if not text:
            return "—"
        # Prefer compact UTC display: 2026-12-04 23:44Z
        if "T" in text:
            return escape(text.replace("T", " ")[:16] + "Z")
        return escape(text[:19])

    pending_rows = []
    for row in (acc.get("pending") or [])[:40]:
        tag = escape(str(row.get("tag") or ""))
        src = escape(str(row.get("source") or ""))
        urgency = escape(str(row.get("urgency") or ""))
        summary = escape(str(row.get("summary") or "")[:200])
        age = row.get("age_hours")
        age_s = f"{float(age):.1f}h" if age is not None else "—"
        pending_rows.append(
            "<tr>"
            f"<td>{tag}</td>"
            f'<td class="status {urgency}">{urgency}</td>'
            f"<td>{src}</td>"
            f'<td class="muted">{_fmt_ts(row.get("created_at"))}</td>'
            f"<td>{age_s}</td>"
            f'<td class="muted">{_fmt_ts(row.get("expires_at"))}</td>'
            f'<td class="muted">{summary}</td>'
            "</tr>"
        )
    pending_table = (
        "<table><thead><tr><th>Tag</th><th>Urgency</th><th>Source</th>"
        "<th>Predicted</th><th>Age</th><th>Miss after</th><th>Summary</th></tr></thead><tbody>"
        + "".join(pending_rows)
        + "</tbody></table>"
        if pending_rows
        else '<p class="empty">No pending predictions. New commit-pattern advisories show up here until they hit or time out.</p>'
    )

    recent_rows = []
    for row in (acc.get("recent") or [])[:25]:
        outcome = escape(str(row.get("outcome") or ""))
        tag = escape(str(row.get("tag") or ""))
        src = escape(str(row.get("analysis_source") or ""))
        kind = escape(str(row.get("matched_kind") or "—"))
        cves = escape(str(row.get("matched_cves") or "—"))
        lead = row.get("lead_hours")
        lead_s = f"{float(lead):.1f}h" if lead is not None else "—"
        title = escape(str(row.get("title") or "")[:160])
        recent_rows.append(
            "<tr>"
            f'<td class="status {outcome}">{outcome}</td>'
            f"<td>{tag}</td><td>{src}</td>"
            f'<td class="muted">{_fmt_ts(row.get("analysis_at"))}</td>'
            f'<td class="muted">{_fmt_ts(row.get("finding_at"))}</td>'
            f"<td>{lead_s}</td><td>{kind}</td><td>{cves}</td>"
            f'<td class="muted">{title}</td>'
            "</tr>"
        )
    accuracy_table = (
        "<table><thead><tr><th>Outcome</th><th>Tag</th><th>Source</th>"
        "<th>Predicted</th><th>Report / CVE</th><th>Lead</th><th>Kind</th>"
        "<th>CVEs</th><th>Title</th></tr></thead><tbody>"
        + "".join(recent_rows)
        + "</tbody></table>"
        if recent_rows
        else '<p class="empty">No prediction outcomes yet. Hits appear when a CVE/exploit follows a commit-pattern advisory on the same surface.</p>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>StormCrow — Security Early Warning</title>
  <style>
    :root {{
      color-scheme: dark;
      --ink: #e8e4dc;
      --muted: #9a9388;
      --line: #2a2f36;
      --paper: #12151a;
      --panel: #181c22;
      --call: #7a9e7e;
      --alert: #c45c4a;
      --lead: #6e8fad;
      --brand: #d4c4a8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font: 16px/1.5 "IBM Plex Sans", "Segoe UI", sans-serif;
      color: var(--ink);
      background:
        radial-gradient(1200px 600px at 10% -10%, #1c2430 0%, transparent 55%),
        radial-gradient(900px 500px at 100% 0%, #24181a 0%, transparent 50%),
        var(--paper);
      min-height: 100vh;
    }}
    main {{ max-width: 1100px; margin: 0 auto; padding: 32px 20px 56px; }}
    .brand {{
      font-family: "IBM Plex Serif", Georgia, serif;
      font-size: clamp(36px, 6vw, 52px);
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--brand);
      margin: 0 0 8px;
    }}
    .tagline {{
      font-family: "IBM Plex Serif", Georgia, serif;
      font-style: italic;
      color: var(--muted);
      max-width: 42rem;
      margin: 0 0 10px;
      font-size: 15px;
    }}
    .lede {{ color: var(--muted); font-size: 14px; margin: 0 0 8px; max-width: 48rem; }}
    .tabs {{
      display: flex;
      gap: 0;
      margin: 22px 0 18px;
      border-bottom: 1px solid var(--line);
    }}
    .tab {{
      appearance: none;
      background: transparent;
      border: 0;
      border-bottom: 2px solid transparent;
      color: var(--muted);
      cursor: pointer;
      font: inherit;
      font-size: 13px;
      font-weight: 600;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      padding: 10px 16px;
      margin-bottom: -1px;
    }}
    .tab[aria-selected="true"] {{
      color: var(--brand);
      border-bottom-color: var(--brand);
    }}
    .panel[hidden] {{ display: none; }}
    h2 {{
      font-size: 13px;
      font-weight: 600;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--muted);
      margin: 32px 0 10px;
      border-bottom: 1px solid var(--line);
      padding-bottom: 6px;
    }}
    .muted {{ color: var(--muted); font-size: 14px; }}
    .empty {{ color: var(--muted); }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin: 18px 0 8px;
    }}
    .stat {{
      background: var(--panel);
      border: 1px solid var(--line);
      padding: 10px 12px;
      text-align: left;
    }}
    button.stat {{
      appearance: none;
      color: inherit;
      font: inherit;
      cursor: pointer;
      width: 100%;
    }}
    button.stat:hover {{ border-color: var(--brand); }}
    button.stat[aria-pressed="true"] {{
      border-color: var(--brand);
      box-shadow: inset 0 0 0 1px var(--brand);
    }}
    .stat b, .stat b.party {{
      display: block;
      font-size: 22px;
      font-variant-numeric: tabular-nums;
      margin: 2px 0;
      color: var(--ink);
    }}
    .stat .muted {{ display: block; }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{
      text-align: left;
      padding: 8px 8px;
      border-bottom: 1px solid var(--line);
      font-size: 14px;
      vertical-align: top;
    }}
    th {{ color: var(--muted); font-weight: 600; font-size: 11px; letter-spacing: 0.06em; text-transform: uppercase; }}
    .status.critical, .status.high, .status.urgent, .status.exploit,
    .status.ransomware, .status.breach, .status.commit, .status.miss {{ color: var(--alert); font-weight: 600; }}
    .status.medium, .status.cve, .status.advisory, .status.hit {{ color: var(--call); font-weight: 600; }}
    .tag {{
      display: inline-block;
      min-width: 72px;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }}
    .tag.exploit, .tag.ransomware, .tag.breach, .tag.commit, .tag.critical, .tag.high {{
      color: var(--alert); font-weight: 600;
    }}
    .tag.cve, .tag.advisory, .tag.medium {{ color: var(--lead); }}
    ul {{ padding-left: 18px; margin: 0; }}
    li {{ margin: 0 0 8px; }}
    a {{ color: var(--brand); }}
    a:hover {{ color: var(--ink); }}
    .chart-wrap {{
      background: var(--panel);
      border: 1px solid var(--line);
      padding: 16px 12px 8px;
      overflow-x: auto;
    }}
    .range {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 0 0 12px; }}
    .range button, .text-btn {{
      appearance: none;
      background: var(--panel);
      border: 1px solid var(--line);
      color: var(--ink);
      cursor: pointer;
      font: inherit;
      font-size: 12px;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      font-weight: 600;
      padding: 6px 10px;
    }}
    .range button[aria-pressed="true"], .text-btn[aria-pressed="true"] {{
      border-color: var(--brand);
      color: var(--brand);
    }}
    .history-scroll {{
      max-height: 70vh;
      overflow: auto;
      border: 1px solid var(--line);
      background: var(--panel);
    }}
    tr.cve-row {{ cursor: pointer; }}
    tr.cve-row[aria-pressed="true"] td {{ background: #1c2430; }}
    .sightings {{ margin: 0; padding: 8px 4px 4px 0; }}
    .sightings li {{ margin: 0 0 6px; }}
    #timeline-chart {{ display: block; width: auto; max-width: none; height: 340px; cursor: pointer; }}
    #alert-chart {{ display: block; width: 100%; height: 320px; }}
    .legend {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px 16px;
      margin: 14px 0 0;
      font-size: 13px;
      color: var(--muted);
    }}
    .legend span {{ display: inline-flex; align-items: center; gap: 6px; }}
    .swatch {{ width: 10px; height: 10px; border-radius: 2px; display: inline-block; }}
    .api-grid {{
      display: grid;
      grid-template-columns: minmax(180px, 240px) 1fr;
      gap: 16px;
      margin-top: 12px;
      align-items: start;
    }}
    .api-list {{
      display: flex;
      flex-direction: column;
      gap: 4px;
    }}
    .api-btn {{
      appearance: none;
      text-align: left;
      background: var(--panel);
      border: 1px solid var(--line);
      color: var(--ink);
      cursor: pointer;
      font: inherit;
      font-size: 13px;
      font-family: "IBM Plex Mono", ui-monospace, monospace;
      padding: 8px 10px;
    }}
    .api-btn[aria-pressed="true"] {{
      border-color: var(--brand);
      color: var(--brand);
    }}
    .api-btn .api-desc {{
      display: block;
      font-family: "IBM Plex Sans", sans-serif;
      font-size: 11px;
      color: var(--muted);
      margin-top: 2px;
      letter-spacing: 0;
      text-transform: none;
      font-weight: 400;
    }}
    .api-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px 16px;
      align-items: baseline;
      margin: 0 0 8px;
      font-size: 13px;
    }}
    .api-meta code {{
      font-family: "IBM Plex Mono", ui-monospace, monospace;
      font-size: 12px;
      color: var(--call);
    }}
    .api-meta a {{ font-size: 13px; }}
    #json-view {{
      margin: 0;
      padding: 12px 14px;
      background: var(--panel);
      border: 1px solid var(--line);
      color: var(--ink);
      font-family: "IBM Plex Mono", ui-monospace, monospace;
      font-size: 12px;
      line-height: 1.45;
      overflow: auto;
      max-height: min(70vh, 720px);
      white-space: pre;
    }}
    @media (max-width: 720px) {{
      .stats {{ grid-template-columns: 1fr 1fr; }}
      table {{ display: block; overflow-x: auto; }}
      .api-grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <main>
    <h1 class="brand">StormCrow</h1>
    <p class="tagline">{escape(TAGLINE)}</p>
    <p class="lede">Security early warning from new CVEs, vendor advisories, and upstream security commits — with pattern analysis for patch readiness. Stack focus: kubernetes, linux, nginx/Traefik, OpenSSL, runtimes. Live board: last 48h. Timeline keeps {hist_days}d, grouped by CVE. Research only — this page does not place orders.</p>

    <div class="tabs" role="tablist" aria-label="StormCrow views">
      <button class="tab" role="tab" id="tab-watch" aria-controls="panel-watch" aria-selected="true" type="button">Watch</button>
      <button class="tab" role="tab" id="tab-timeline" aria-controls="panel-timeline" aria-selected="false" type="button">Timeline</button>
      <button class="tab" role="tab" id="tab-accuracy" aria-controls="panel-accuracy" aria-selected="false" type="button">Accuracy</button>
      <button class="tab" role="tab" id="tab-brief" aria-controls="panel-brief" aria-selected="false" type="button">Brief</button>
      <button class="tab" role="tab" id="tab-json" aria-controls="panel-json" aria-selected="false" type="button">JSON</button>
    </div>

    <section class="panel" id="panel-watch" role="tabpanel" aria-labelledby="tab-watch">
      <h2>Summary</h2>
      {balance_html}
      <p class="muted" id="watch-filter-note" hidden></p>
      <h2>Findings</h2>
      <p class="empty" id="findings-filter-empty" hidden>No findings in this category.</p>
      {finding_table}
      <h2>Emerging patterns</h2>
      {analyses_html}
      <h2>Urgent alerts</h2>
      {alerts_html}
      <h2>Wire</h2>
      {items_html}
    </section>

    <section class="panel" id="panel-timeline" role="tabpanel" aria-labelledby="tab-timeline" hidden>
      <h2>History by CVE</h2>
      <p class="muted" id="timeline-note">Reports that name the same CVE are one row. The chart counts each CVE once per day. Kept for {hist_days} days ({hist_total} reports on this load).</p>
      <div class="range" id="timeline-range" role="group" aria-label="History window">
        <button type="button" data-days="30">30d</button>
        <button type="button" data-days="90">90d</button>
        <button type="button" data-days="180">180d</button>
        <button type="button" data-days="365">365d</button>
      </div>
      <div class="chart-wrap" id="timeline-scroll">
        <canvas id="timeline-chart" width="1000" height="340" aria-label="Unique CVEs and other reports by day. Click a bar to filter that day."></canvas>
      </div>
      <div class="legend" id="timeline-legend"></div>
      <p class="empty" id="timeline-empty" hidden>No timeline events yet — they accumulate as StormCrow ingests matches.</p>
      <p class="muted" id="timeline-day-note" hidden></p>
      <h2>Alerts by technology · last 30 days</h2>
      <p class="muted">Urgent reports only: high or critical, plus exploits, breaches, ransomware, and security commits. Each finding counts once per technology per day. Total: {alert_total}.</p>
      <div class="chart-wrap">
        <canvas id="alert-chart" width="1000" height="320" aria-label="Line chart of alerts by technology for the last 30 days"></canvas>
      </div>
      <div class="legend" id="alert-legend"></div>
      <p class="empty" id="alert-empty" hidden>No tagged alerts in the last 30 days.</p>
      <h2>CVEs</h2>
      <div class="history-scroll">
        <table>
          <thead><tr><th>CVE</th><th>Last</th><th>First</th><th>Reports</th><th>Severity</th><th>Tags</th><th>Latest title</th></tr></thead>
          <tbody id="cve-body"></tbody>
        </table>
      </div>
      <p class="empty" id="cve-empty" hidden>No CVEs in this window.</p>
      <p class="muted" id="other-line"><button type="button" id="other-toggle" class="text-btn" aria-pressed="false">Other reports</button> <span id="other-count"></span></p>
      <div class="history-scroll" id="other-panel" hidden></div>
    </section>

    <section class="panel" id="panel-accuracy" role="tabpanel" aria-labelledby="tab-accuracy" hidden>
      <h2>Pattern prediction accuracy</h2>
      <p class="muted">Commit-pattern advisories (heuristic / LLM) scored against later CVE, exploit, ransomware, or breach reports on the same surface. Pending rows stay open for {window_d:.0f} days, then count as miss if nothing lands.</p>
      <section class="stats">
        <div class="stat"><span class="muted">Hit rate</span><b>{escape(hit_rate_s)}</b><span class="muted">{hit_n} hit · {miss_n} miss</span></div>
        <div class="stat"><span class="muted">Pending</span><b>{open_n}</b><span class="muted">awaiting CVE/exploit</span></div>
        <div class="stat"><span class="muted">Median lead</span><b>{escape(median_s)}</b><span class="muted">predicted → report</span></div>
        {source_html}
      </section>
      <h2>Pending predictions</h2>
      {pending_table}
      <h2>Outcomes</h2>
      {accuracy_table}
    </section>

    <section class="panel" id="panel-brief" role="tabpanel" aria-labelledby="tab-brief" hidden>
      <h2>Daily brief</h2>
      <p class="muted">Once per UTC day. Trends, prediction accuracy, the technologies with the most CVE activity, and cross-product patterns that have shown up on one technology but not yet on a related one. A spillover line is a watch item, not a confirmed impact.</p>
      {brief_days}
      <div id="brief-body">{brief_html}</div>
    </section>

    <section class="panel" id="panel-json" role="tabpanel" aria-labelledby="tab-json" hidden>
      <h2>JSON API</h2>
      <p class="muted">Read-only endpoints for other services. Prefer <code>/v1/snapshot</code> for a full board pull; use the focused routes when you only need one slice. ClusterIP — not public by default.</p>
      <div class="api-grid">
        <div class="api-list" id="api-list" role="listbox" aria-label="API endpoints"></div>
        <div>
          <div class="api-meta">
            <span>GET <code id="json-path">/v1/snapshot</code></span>
            <a id="json-open" href="/v1/snapshot" target="_blank" rel="noopener">open raw</a>
            <button type="button" class="api-btn" id="json-refresh" style="width:auto;padding:4px 10px;font-family:inherit;font-size:12px;letter-spacing:0.06em;text-transform:uppercase;font-weight:600;">Refresh</button>
          </div>
          <pre id="json-view" aria-live="polite">Loading…</pre>
        </div>
      </div>
    </section>
  </main>
  <script id="timeline-data" type="application/json">{timeline_json}</script>
  <script id="alert-data" type="application/json">{alert_json}</script>
  <script>
  (function () {{
    var tabs = document.querySelectorAll('.tab');
    var panels = {{
      'tab-watch': document.getElementById('panel-watch'),
      'tab-timeline': document.getElementById('panel-timeline'),
      'tab-accuracy': document.getElementById('panel-accuracy'),
      'tab-brief': document.getElementById('panel-brief'),
      'tab-json': document.getElementById('panel-json')
    }};
    var hashFor = {{
      'tab-watch': '#watch',
      'tab-timeline': '#timeline',
      'tab-accuracy': '#accuracy',
      'tab-brief': '#brief',
      'tab-json': '#json'
    }};
    function activate(id) {{
      tabs.forEach(function (t) {{
        var on = t.id === id;
        t.setAttribute('aria-selected', on ? 'true' : 'false');
      }});
      Object.keys(panels).forEach(function (key) {{
        panels[key].hidden = key !== id;
      }});
      if (id === 'tab-timeline') {{
        drawChart();
        drawAlertChart();
      }}
      if (id === 'tab-json') loadJson(currentPath || '/v1/snapshot');
      try {{ history.replaceState(null, '', hashFor[id] || '#watch'); }} catch (e) {{}}
    }}
    tabs.forEach(function (t) {{
      t.addEventListener('click', function () {{ activate(t.id); }});
    }});

    var watchFilter = '';
    function applyWatchFilter(name) {{
      watchFilter = name || '';
      document.querySelectorAll('#panel-watch .stat[data-filter]').forEach(function (btn) {{
        btn.setAttribute('aria-pressed', btn.getAttribute('data-filter') === watchFilter ? 'true' : 'false');
      }});
      var findingShown = 0;
      var findingTotal = 0;
      document.querySelectorAll('#panel-watch [data-tags]').forEach(function (el) {{
        var tags = (el.getAttribute('data-tags') || '').split(/\\s+/);
        var show = !watchFilter || tags.indexOf(watchFilter) !== -1;
        el.hidden = !show;
        if (el.tagName === 'TR') {{
          findingTotal += 1;
          if (show) findingShown += 1;
        }}
      }});
      var empty = document.getElementById('findings-filter-empty');
      if (empty) empty.hidden = !(watchFilter && findingTotal > 0 && findingShown === 0);
      var note = document.getElementById('watch-filter-note');
      if (note) {{
        note.hidden = !watchFilter;
        note.textContent = watchFilter ? ('Showing ' + watchFilter + '. Click again to show every category.') : '';
      }}
    }}
    document.querySelectorAll('#panel-watch .stat[data-filter]').forEach(function (btn) {{
      btn.addEventListener('click', function () {{
        var next = btn.getAttribute('data-filter') || '';
        applyWatchFilter(next === watchFilter ? '' : next);
      }});
    }});

    var ENDPOINTS = [
      {{ path: '/v1/snapshot', desc: 'Full board snapshot' }},
      {{ path: '/v1', desc: 'Endpoint catalog' }},
      {{ path: '/health', desc: 'Liveness + counts' }},
      {{ path: '/v1/summary', desc: 'Watch summary' }},
      {{ path: '/v1/findings', desc: 'Findings + summary' }},
      {{ path: '/v1/alerts', desc: 'Urgent alerts' }},
      {{ path: '/v1/items', desc: 'Recent wire items' }},
      {{ path: '/v1/analyses', desc: 'Pattern analyses' }},
      {{ path: '/v1/timeline?days={hist_days}', desc: 'CVE history' }},
      {{ path: '/v1/alerts/series?days=30', desc: 'Alerts by technology' }},
      {{ path: '/v1/accuracy', desc: 'Prediction accuracy' }},
      {{ path: '/v1/brief', desc: 'Latest daily brief' }},
      {{ path: '/v1/briefs', desc: 'Daily brief index' }}
    ];
    var currentPath = '/v1/snapshot';
    var list = document.getElementById('api-list');
    var view = document.getElementById('json-view');
    var pathEl = document.getElementById('json-path');
    var openEl = document.getElementById('json-open');
    ENDPOINTS.forEach(function (ep, i) {{
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'api-btn';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-pressed', i === 0 ? 'true' : 'false');
      btn.innerHTML = ep.path + '<span class="api-desc">' + ep.desc + '</span>';
      btn.addEventListener('click', function () {{
        Array.prototype.forEach.call(list.querySelectorAll('.api-btn'), function (b) {{
          b.setAttribute('aria-pressed', 'false');
        }});
        btn.setAttribute('aria-pressed', 'true');
        loadJson(ep.path);
      }});
      list.appendChild(btn);
    }});
    function loadJson(path) {{
      currentPath = path;
      pathEl.textContent = path;
      openEl.href = path;
      view.textContent = 'Loading ' + path + '…';
      fetch(path, {{ headers: {{ 'Accept': 'application/json' }} }})
        .then(function (r) {{
          return r.text().then(function (t) {{
            try {{ return {{ ok: r.ok, status: r.status, body: JSON.parse(t) }}; }}
            catch (e) {{ return {{ ok: r.ok, status: r.status, body: t }}; }}
          }});
        }})
        .then(function (res) {{
          view.textContent = typeof res.body === 'string'
            ? res.body
            : JSON.stringify(res.body, null, 2);
        }})
        .catch(function (err) {{
          view.textContent = 'Error: ' + (err && err.message ? err.message : String(err));
        }});
    }}
    document.getElementById('json-refresh').addEventListener('click', function () {{
      loadJson(currentPath || '/v1/snapshot');
    }});

    var COLORS = {{
      cve: '#6e8fad',
      exploit: '#c45c4a',
      commit: '#c4a35a',
      breach: '#b85c8a',
      ransomware: '#a33b2e',
      advisory: '#7a9e7e',
      pattern: '#8b7bb8',
      general: '#9a9388'
    }};
    var FALLBACK = ['#6e8fad', '#c45c4a', '#c4a35a', '#7a9e7e', '#b85c8a', '#8b9aa8', '#d4c4a8'];

    function colorFor(cat, i) {{
      return COLORS[cat] || FALLBACK[i % FALLBACK.length];
    }}

    var timelineData = null;
    var timelineDays = {hist_days};
    var dayFilter = '';
    var barHits = [];
    var timelineReady = false;

    function esc(s) {{
      return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {{
        return {{ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }}[c];
      }});
    }}
    function safeUrl(u) {{
      try {{
        var parsed = new URL(u, window.location.origin);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.href;
      }} catch (e) {{}}
      return '';
    }}
    function paintRange() {{
      document.querySelectorAll('#timeline-range button').forEach(function (btn) {{
        var on = String(btn.getAttribute('data-days')) === String(timelineDays);
        btn.setAttribute('aria-pressed', on ? 'true' : 'false');
      }});
    }}
    function renderCves() {{
      var body = document.getElementById('cve-body');
      var empty = document.getElementById('cve-empty');
      var cves = (timelineData && timelineData.cves) || [];
      var shown = 0;
      body.innerHTML = cves.map(function (cve) {{
        var days = cve.days || [];
        if (dayFilter && days.indexOf(dayFilter) === -1) return '';
        shown += 1;
        return '<tr class="cve-row" data-cve="' + esc(cve.id) + '" aria-pressed="false">' +
          '<td>' + esc(cve.id) + '</td>' +
          '<td>' + esc(cve.last || '') + '</td>' +
          '<td>' + esc(cve.first || '') + '</td>' +
          '<td>' + esc(cve.reports) + '</td>' +
          '<td class="status ' + esc(cve.severity) + '">' + esc(cve.severity || '—') + '</td>' +
          '<td>' + esc(cve.products || '—') + '</td>' +
          '<td>' + esc(cve.title || '—') + '</td></tr>' +
          '<tr class="cve-detail" data-for="' + esc(cve.id) + '" hidden><td colspan="7"></td></tr>';
      }}).join('');
      if (empty) empty.hidden = shown > 0;
      var dayNote = document.getElementById('timeline-day-note');
      if (dayNote) {{
        dayNote.hidden = !dayFilter;
        dayNote.textContent = dayFilter ? ('Showing ' + dayFilter + '. Click that bar again to clear.') : '';
      }}
    }}
    function renderOther() {{
      var panel = document.getElementById('other-panel');
      if (!panel || panel.hidden) return;
      var rows = ((timelineData && timelineData.other) || []).filter(function (row) {{
        return !dayFilter || (row.days || []).indexOf(dayFilter) !== -1;
      }});
      if (!rows.length) {{
        panel.innerHTML = '<p class="empty">No other reports in this view.</p>';
        return;
      }}
      panel.innerHTML = '<ul class="sightings">' + rows.map(function (row) {{
        return '<li><span class="tag ' + esc(row.category) + '">' + esc(row.category) + '</span> ' +
          esc(row.title || row.key) + ' <span class="muted">' + esc(row.last || '') +
          ' · ' + esc(row.reports) + (row.products ? ' · ' + esc(row.products) : '') + '</span></li>';
      }}).join('') + '</ul>';
    }}
    function renderTimeline(data, scrollEnd) {{
      timelineData = data || {{}};
      timelineDays = data.days || timelineDays;
      paintRange();
      var labels = data.labels || [];
      var categories = data.categories || [];
      var series = data.series || {{}};
      var empty = document.getElementById('timeline-empty');
      var canvas = document.getElementById('timeline-chart');
      var note = document.getElementById('timeline-note');
      var otherCount = document.getElementById('other-count');
      if (note) {{
        note.textContent = timelineDays + ' days · ' + (data.total || 0) + ' reports folded into ' +
          (data.cve_count || 0) + ' CVEs. Each CVE counts once per day. Scroll the chart for older days. Click a bar to filter, click a CVE for every report.';
      }}
      if (otherCount) {{
        var listed = (data.other || []).length;
        var extra = (data.other_total || 0) - listed;
        otherCount.textContent = (data.other_total || 0) + ' without a CVE id' +
          (extra > 0 ? ' (latest ' + listed + ')' : '');
      }}
      renderCves();
      renderOther();
      if (!labels.length || !categories.length || !(data.total > 0)) {{
        empty.hidden = false;
        canvas.hidden = true;
        document.getElementById('timeline-legend').innerHTML = '';
        return;
      }}
      empty.hidden = true;
      canvas.hidden = false;
      document.getElementById('timeline-legend').innerHTML = categories.map(function (c, i) {{
        return '<span><i class="swatch" style="background:' + colorFor(c, i) + '"></i>' + esc(c) + '</span>';
      }}).join('');

      var n = labels.length;
      var gap = 3;
      var slot = 18;
      var pad = {{ t: 16, r: 12, b: 56, l: 40 }};
      var H = 340;
      var plotH = H - pad.t - pad.b;
      var plotW = Math.max(680, n * slot);
      var W = plotW + pad.l + pad.r;
      canvas.width = W;
      canvas.height = H;
      canvas.style.width = W + 'px';
      canvas.style.height = H + 'px';
      var ctx = canvas.getContext('2d');
      var totals = labels.map(function (_, di) {{
        return categories.reduce(function (s, c) {{ return s + ((series[c] && series[c][di]) || 0); }}, 0);
      }});
      var maxY = Math.max(1, Math.max.apply(null, totals));
      maxY = Math.ceil(maxY / 5) * 5 || 5;
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = '#9a9388';
      ctx.font = '11px "IBM Plex Sans", sans-serif';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      var ticks = 5;
      for (var t = 0; t <= ticks; t++) {{
        var v = (maxY / ticks) * t;
        var y = pad.t + plotH - (v / maxY) * plotH;
        ctx.strokeStyle = '#2a2f36';
        ctx.beginPath();
        ctx.moveTo(pad.l, y);
        ctx.lineTo(W - pad.r, y);
        ctx.stroke();
        ctx.fillText(String(Math.round(v)), pad.l - 8, y);
      }}
      var barW = Math.max(4, slot - gap);
      barHits = [];
      for (var i = 0; i < n; i++) {{
        var x = pad.l + i * slot;
        var yBase = pad.t + plotH;
        if (totals[i] > 0) barHits.push({{ x: x, w: barW, day: labels[i] }});
        categories.forEach(function (c, ci) {{
          var val = (series[c] && series[c][i]) || 0;
          if (!val) return;
          var h = (val / maxY) * plotH;
          yBase -= h;
          ctx.fillStyle = colorFor(c, ci);
          ctx.fillRect(x, yBase, barW, Math.max(h, 1));
        }});
        if (i % Math.ceil(n / 12) === 0 || i === n - 1) {{
          ctx.save();
          ctx.fillStyle = '#9a9388';
          ctx.translate(x + barW / 2, H - 36);
          ctx.rotate(-Math.PI / 4);
          ctx.textAlign = 'right';
          ctx.textBaseline = 'middle';
          ctx.fillText((labels[i] || '').slice(5), 0, 0);
          ctx.restore();
        }}
      }}
      ctx.fillStyle = '#9a9388';
      ctx.textAlign = 'left';
      ctx.fillText('Unique CVEs / UTC day', pad.l, H - 8);
      if (scrollEnd) {{
        var wrap = document.getElementById('timeline-scroll');
        wrap.scrollLeft = wrap.scrollWidth;
      }}
    }}
    function drawChart() {{
      if (timelineReady) return;
      timelineReady = true;
      renderTimeline(JSON.parse(document.getElementById('timeline-data').textContent), true);
    }}
    document.getElementById('timeline-chart').addEventListener('click', function (ev) {{
      var canvas = ev.currentTarget;
      var rect = canvas.getBoundingClientRect();
      if (!rect.width) return;
      var x = (ev.clientX - rect.left) * (canvas.width / rect.width);
      var hit = null;
      for (var i = 0; i < barHits.length; i++) {{
        if (x >= barHits[i].x && x <= barHits[i].x + barHits[i].w) hit = barHits[i];
      }}
      if (!hit) return;
      dayFilter = dayFilter === hit.day ? '' : hit.day;
      renderCves();
      renderOther();
    }});
    document.querySelectorAll('#timeline-range button').forEach(function (btn) {{
      btn.addEventListener('click', function () {{
        var days = btn.getAttribute('data-days');
        fetch('/v1/timeline?days=' + encodeURIComponent(days), {{ headers: {{ 'Accept': 'application/json' }} }})
          .then(function (r) {{ return r.json(); }})
          .then(function (data) {{
            dayFilter = '';
            timelineReady = true;
            renderTimeline(data, true);
          }})
          .catch(function (err) {{
            var note = document.getElementById('timeline-note');
            if (note) note.textContent = 'Could not load ' + days + ' days.';
          }});
      }});
    }});
    document.getElementById('cve-body').addEventListener('click', function (ev) {{
      var row = ev.target.closest ? ev.target.closest('tr.cve-row') : null;
      if (!row) return;
      var id = row.getAttribute('data-cve');
      var detail = null;
      var next = row.nextElementSibling;
      if (next && next.classList.contains('cve-detail')) detail = next;
      if (!detail) return;
      var opening = detail.hidden;
      document.querySelectorAll('#cve-body tr.cve-detail').forEach(function (el) {{ el.hidden = true; }});
      document.querySelectorAll('#cve-body tr.cve-row').forEach(function (el) {{
        el.setAttribute('aria-pressed', 'false');
      }});
      if (!opening) return;
      detail.hidden = false;
      row.setAttribute('aria-pressed', 'true');
      var cell = detail.querySelector('td');
      if (cell.getAttribute('data-loaded') === id) return;
      cell.textContent = 'Loading ' + id + '…';
      fetch('/v1/timeline/cve?id=' + encodeURIComponent(id) + '&days=' + encodeURIComponent(timelineDays), {{
        headers: {{ 'Accept': 'application/json' }}
      }})
        .then(function (r) {{ return r.json(); }})
        .then(function (payload) {{
          var items = payload.sightings || [];
          if (!items.length) {{
            cell.textContent = 'No retained reports for ' + id + ' in this window.';
          }} else {{
            cell.innerHTML = '<ul class="sightings">' + items.map(function (item) {{
              var href = safeUrl(item.url);
              var label = esc(item.title || item.category || id);
              var link = href ? '<a href="' + esc(href) + '">' + label + '</a>' : label;
              return '<li><span class="tag ' + esc(item.category) + '">' + esc(item.category) + '</span> ' +
                link + ' <span class="muted">' + esc((item.created_at || item.day || '').replace('T', ' ').slice(0, 16)) +
                (item.products ? ' · ' + esc(item.products) : '') + '</span></li>';
            }}).join('') + '</ul>';
          }}
          cell.setAttribute('data-loaded', id);
        }})
        .catch(function (err) {{
          cell.textContent = 'Error: ' + (err && err.message ? err.message : String(err));
        }});
    }});
    document.getElementById('other-toggle').addEventListener('click', function () {{
      var panel = document.getElementById('other-panel');
      panel.hidden = !panel.hidden;
      this.setAttribute('aria-pressed', panel.hidden ? 'false' : 'true');
      if (!panel.hidden) renderOther();
    }});
    function briefList(items, empty) {{
      if (!items || !items.length) return '<p class="empty">' + esc(empty) + '</p>';
      return '<ul class="alerts">' + items.map(function (item) {{
        if (item && typeof item === 'object') {{
          return '<li><b>' + esc(item.tag || '') + '</b> — ' + esc(item.why || '') + '</li>';
        }}
        return '<li>' + esc(item) + '</li>';
      }}).join('') + '</ul>';
    }}
    function showBrief(payload) {{
      var body = document.getElementById('brief-body');
      if (!body) return;
      if (!payload || !payload.brief) {{
        body.innerHTML = '<p class="empty">No brief for that day.</p>';
        return;
      }}
      var brief = payload.brief;
      body.innerHTML = '<p class="muted">' + esc(payload.day || '') + ' · ' + esc(payload.source || '') +
        ' · ' + esc(payload.created_at || '') + '</p>' +
        '<h2>' + esc(brief.headline || payload.headline || 'Daily brief') + '</h2>' +
        '<h3>Trends</h3><p>' + esc(brief.trends || '') + '</p>' +
        '<h3>Accuracy</h3><p>' + esc(brief.accuracy || '') + '</p>' +
        '<h3>Most exposed</h3>' + briefList(brief.vulnerable, 'No technology stood out in this window.') +
        '<h3>Already named together</h3>' + briefList(brief.cross_seen, 'No CVE in the last 30 days named two watched technologies.') +
        '<h3>Not yet named on a related technology</h3>' + briefList(brief.cross_watch, 'No related technology is missing a CVE that its upstream already has.') +
        '<p>' + esc(brief.summary || '') + '</p>';
    }}
    document.querySelectorAll('#brief-days button').forEach(function (btn) {{
      btn.addEventListener('click', function () {{
        var day = btn.getAttribute('data-day');
        document.querySelectorAll('#brief-days button').forEach(function (other) {{
          other.setAttribute('aria-pressed', other === btn ? 'true' : 'false');
        }});
        fetch('/v1/brief?day=' + encodeURIComponent(day), {{ headers: {{ 'Accept': 'application/json' }} }})
          .then(function (r) {{ return r.json(); }})
          .then(showBrief)
          .catch(function () {{
            var body = document.getElementById('brief-body');
            if (body) body.innerHTML = '<p class="empty">Could not load that brief.</p>';
          }});
      }});
    }});
    var alertDrawn = false;
    function drawAlertChart() {{
      if (alertDrawn) return;
      var data = JSON.parse(document.getElementById('alert-data').textContent);
      var labels = data.labels || [];
      var technologies = data.technologies || [];
      var series = data.series || {{}};
      var empty = document.getElementById('alert-empty');
      var canvas = document.getElementById('alert-chart');
      var legend = document.getElementById('alert-legend');
      if (!labels.length || !technologies.length || !(data.total > 0)) {{
        empty.hidden = false;
        canvas.hidden = true;
        legend.innerHTML = '';
        return;
      }}
      empty.hidden = true;
      canvas.hidden = false;
      alertDrawn = true;
      var palette = ['#6e8fad', '#c45c4a', '#c4a35a', '#7a9e7e', '#b85c8a', '#8b7bb8', '#d4c4a8', '#8b9aa8', '#e0a36a', '#6aa8a0', '#c47a9a', '#9aaa6a'];
      function colorAt(i) {{ return palette[i % palette.length]; }}
      legend.innerHTML = technologies.map(function (tag, i) {{
        return '<span><i class="swatch" style="background:' + colorAt(i) + '"></i>' + esc(tag) + '</span>';
      }}).join('');
      var W = canvas.width, H = canvas.height;
      var pad = {{ t: 16, r: 12, b: 48, l: 40 }};
      var plotW = W - pad.l - pad.r;
      var plotH = H - pad.t - pad.b;
      var maxY = 1;
      technologies.forEach(function (tag) {{
        (series[tag] || []).forEach(function (v) {{ if (v > maxY) maxY = v; }});
      }});
      maxY = Math.ceil(maxY / 5) * 5 || 5;
      var ctx = canvas.getContext('2d');
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = '#9a9388';
      ctx.font = '11px "IBM Plex Sans", sans-serif';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      for (var t = 0; t <= 5; t++) {{
        var v = (maxY / 5) * t;
        var y = pad.t + plotH - (v / maxY) * plotH;
        ctx.strokeStyle = '#2a2f36';
        ctx.beginPath();
        ctx.moveTo(pad.l, y);
        ctx.lineTo(W - pad.r, y);
        ctx.stroke();
        ctx.fillText(String(Math.round(v)), pad.l - 8, y);
      }}
      var n = labels.length;
      function xAt(i) {{
        return pad.l + (n === 1 ? plotW / 2 : (i / (n - 1)) * plotW);
      }}
      technologies.forEach(function (tag, ti) {{
        var vals = series[tag] || [];
        ctx.strokeStyle = colorAt(ti);
        ctx.lineWidth = 2;
        ctx.beginPath();
        for (var i = 0; i < n; i++) {{
          var x = xAt(i);
          var y = pad.t + plotH - (((vals[i] || 0) / maxY) * plotH);
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }}
        ctx.stroke();
        ctx.fillStyle = colorAt(ti);
        for (var j = 0; j < n; j++) {{
          if (!(vals[j] > 0)) continue;
          var px = xAt(j);
          var py = pad.t + plotH - ((vals[j] / maxY) * plotH);
          ctx.beginPath();
          ctx.arc(px, py, 2.5, 0, Math.PI * 2);
          ctx.fill();
        }}
      }});
      ctx.fillStyle = '#9a9388';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      var step = Math.max(1, Math.ceil(n / 8));
      for (var k = 0; k < n; k += step) {{
        ctx.fillText((labels[k] || '').slice(5), xAt(k), H - 32);
      }}
      if ((n - 1) % step !== 0) ctx.fillText((labels[n - 1] || '').slice(5), xAt(n - 1), H - 32);
      ctx.textAlign = 'left';
      ctx.fillText('Alerts / UTC day', pad.l, H - 16);
    }}
    if (location.hash === '#timeline') activate('tab-timeline');
    if (location.hash === '#accuracy') activate('tab-accuracy');
    if (location.hash === '#brief') activate('tab-brief');
    if (location.hash === '#json') activate('tab-json');
    setInterval(function () {{
      var watch = document.getElementById('panel-watch');
      if (watch && !watch.hidden) location.reload();
    }}, 60000);
  }})();
  </script>
</body>
</html>
"""
