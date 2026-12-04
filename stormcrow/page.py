"""StormCrow security early-warning board."""

from __future__ import annotations

from html import escape
from typing import Any

from .summary import FOCUS_TAGS, watch_summary

TAGLINE = (
    "You have ever been a herald of woe. Troubles follow you like crows, "
    "and ever the oftener the worse."
)


def render(
    findings: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    items: list[dict[str, Any]],
    analyses: list[dict[str, Any]] | None = None,
) -> str:
    summary = watch_summary(findings)
    sev = summary["by_severity"]
    cards = [
        f'<div class="stat"><span class="muted">Findings</span><b>{summary["total"]}</b>'
        f'<span class="muted">urgent {summary["urgent"]}</span></div>',
        f'<div class="stat"><span class="muted">Severity</span>'
        f'<b class="party">C {sev["critical"]} · H {sev["high"]}</b>'
        f'<span class="muted">M {sev["medium"]} · L {sev["low"]} · ? {sev["unknown"]}</span></div>',
    ]
    tags = summary["by_tag"]
    for name in FOCUS_TAGS:
        count = tags.get(name) or 0
        if count:
            cards.append(
                f'<div class="stat"><span class="muted">{escape(name)}</span>'
                f"<b>{count}</b></div>"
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
        link = f'<a href="{escape(url)}">{title}</a>' if url else title
        status = escape(str(finding.get("status") or ""))
        rows.append(
            "<tr>"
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
            f'<li><span class="tag {urgency}">{urgency}</span> '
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
        link = f'<a href="{escape(url)}">{title}</a>' if url else title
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
        link = f'<a href="{escape(url)}">{title}</a>' if url else title
        item_bits.append(
            f'<li><span class="tag {kind}">{kind}</span> {link} '
            f'<span class="muted">({source} · {products})</span></li>'
        )
    items_html = (
        '<ul class="wire">' + "".join(item_bits) + "</ul>"
        if item_bits
        else '<p class="empty">Waiting on the first matching security items.</p>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="60">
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
    .status.ransomware, .status.breach, .status.commit {{ color: var(--alert); font-weight: 600; }}
    .status.medium, .status.cve, .status.advisory {{ color: var(--lead); }}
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
    @media (max-width: 720px) {{
      .stats {{ grid-template-columns: 1fr 1fr; }}
      table {{ display: block; overflow-x: auto; }}
    }}
  </style>
</head>
<body>
  <main>
    <h1 class="brand">StormCrow</h1>
    <p class="tagline">{escape(TAGLINE)}</p>
    <p class="lede">Security early warning from new CVEs, vendor advisories, and upstream security commits — with pattern analysis for patch readiness. Stack focus: kubernetes, linux, nginx/Traefik, OpenSSL, runtimes. Last 48h. Research only — this page does not place orders.</p>
    <h2>Summary</h2>
    {balance_html}
    <h2>Findings</h2>
    {finding_table}
    <h2>Emerging patterns</h2>
    {analyses_html}
    <h2>Urgent alerts</h2>
    {alerts_html}
    <h2>Wire</h2>
    {items_html}
  </main>
</body>
</html>
"""
