"""Severity and tag tallies for findings."""

from __future__ import annotations

from typing import Any


SEVERITIES = ("critical", "high", "medium", "low", "unknown")
FOCUS_TAGS = (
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
    "general",
)


def watch_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_severity = {name: 0 for name in SEVERITIES}
    by_kind: dict[str, int] = {}
    by_tag = {name: 0 for name in FOCUS_TAGS}
    urgent = 0
    for row in findings:
        sev = str(row.get("severity") or "unknown").lower()
        if sev not in by_severity:
            sev = "unknown"
        by_severity[sev] += 1
        kind = str(row.get("kind") or "advisory")
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if row.get("status") == "urgent":
            urgent += 1
        products = str(row.get("products") or "")
        tags = {part.strip().lower() for part in products.split(",") if part.strip()}
        for name in FOCUS_TAGS:
            if name in tags:
                by_tag[name] += 1
    return {
        "total": len(findings),
        "urgent": urgent,
        "by_severity": by_severity,
        "by_kind": by_kind,
        "by_tag": by_tag,
    }


def format_summary_line(summary: dict[str, Any]) -> str:
    sev = summary["by_severity"]
    parts = [
        f"Findings n={summary['total']} urgent={summary['urgent']}",
        f"Severity: C {sev['critical']} · H {sev['high']} · M {sev['medium']} · L {sev['low']} · ? {sev['unknown']}",
    ]
    tags = summary.get("by_tag") or {}
    hot = [f"{name} {count}" for name, count in tags.items() if count]
    if hot:
        parts.append("Tags: " + " · ".join(hot[:8]))
    return "\n".join(parts)
