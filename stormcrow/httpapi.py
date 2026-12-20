"""Read API and StormCrow board."""

from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .brief import brief_payload
from .page import render
from .store import Store
from .summary import watch_summary
from .verify import accuracy_summary

API_CATALOG: list[dict[str, str]] = [
    {"path": "/health", "description": "Liveness + finding counts + watch summary (no auth)"},
    {"path": "/v1", "description": "Endpoint catalog (this document)"},
    {"path": "/v1/snapshot", "description": "Full board snapshot for programmatic consumers"},
    {"path": "/v1/summary", "description": "Watch summary only"},
    {"path": "/v1/findings", "description": "Active findings + summary"},
    {"path": "/v1/alerts", "description": "Urgent Discord-class alerts"},
    {"path": "/v1/alerts/series?days=30", "description": "Daily alert counts by technology"},
    {"path": "/v1/items", "description": "Recent feed items (wire)"},
    {"path": "/v1/analyses", "description": "Emerging commit-pattern analyses"},
    {"path": "/v1/timeline?days=365", "description": "CVE-consolidated history (query: days, max 366)"},
    {"path": "/v1/timeline/cve?id=CVE-2026-124275&days=365", "description": "Reports for one CVE"},
    {"path": "/v1/accuracy", "description": "Prediction hit/miss/pending accuracy"},
    {"path": "/v1/brief", "description": "Latest daily brief (query: day=YYYY-MM-DD)"},
    {"path": "/v1/briefs", "description": "Index of daily briefs"},
]


class Handler(BaseHTTPRequestHandler):
    store: Store
    history_days: int = 30
    verify_window_hours: float = 336
    api_token: str = ""

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, payload: dict) -> None:
        self._send(code, json.dumps(payload, default=str).encode("utf-8"), "application/json")

    def _authorized(self, path: str) -> bool:
        """Optional bearer for /v1/* when STORMCROW_API_TOKEN is set. /health and HTML stay open."""
        token = (self.api_token or "").strip()
        if not token:
            return True
        if path in ("/", "/board", "/health") or not path.startswith("/v1"):
            return True
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            offered = auth[7:].strip()
            if offered and hmac.compare_digest(offered, token):
                return True
        return False

    def _accuracy(self) -> dict:
        return accuracy_summary(self.store, verify_window_hours=self.verify_window_hours)

    def _timeline_days(self, qs: dict[str, list[str]]) -> int:
        raw = (qs.get("days") or [str(self.history_days)])[0]
        try:
            return max(1, min(int(raw), 366))
        except ValueError:
            return self.history_days

    def _snapshot(self, days: int) -> dict[str, Any]:
        findings = self.store.findings()
        return {
            "ok": True,
            "counts": self.store.counts(),
            "summary": watch_summary(findings),
            "findings": findings,
            "alerts": self.store.alerts(),
            "items": self.store.recent_items(),
            "analyses": self.store.analyses(),
            "timeline": self.store.timeline(days=days),
            "alert_series": self.store.alert_series(days=30),
            "accuracy": self._accuracy(),
            "brief": brief_payload(self.store.latest_brief()),
            "endpoints": API_CATALOG,
            "auth_required": bool((self.api_token or "").strip()),
        }

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)
        if not self._authorized(path):
            self._json(401, {"ok": False, "error": "unauthorized", "hint": "Authorization: Bearer <STORMCROW_API_TOKEN>"})
            return
        if path == "/health":
            findings = self.store.findings()
            self._json(200, {"ok": True, **self.store.counts(), "summary": watch_summary(findings)})
            return
        if path in ("/", "/board"):
            days = self.history_days
            html = render(
                self.store.findings(),
                self.store.alerts(),
                self.store.recent_items(),
                self.store.analyses(),
                self.store.timeline(days=days),
                self._accuracy(),
                brief_payload(self.store.latest_brief()),
                self.store.briefs(),
                self.store.alert_series(days=30),
            )
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/v1":
            self._json(
                200,
                {
                    "ok": True,
                    "service": "stormcrow",
                    "endpoints": API_CATALOG,
                    "snapshot": "/v1/snapshot",
                    "auth_required": bool((self.api_token or "").strip()),
                },
            )
            return
        if path == "/v1/snapshot":
            self._json(200, self._snapshot(self._timeline_days(qs)))
            return
        if path == "/v1/findings":
            findings = self.store.findings()
            self._json(200, {"findings": findings, "summary": watch_summary(findings)})
            return
        if path == "/v1/summary":
            self._json(200, watch_summary(self.store.findings()))
            return
        if path == "/v1/alerts":
            self._json(200, {"alerts": self.store.alerts()})
            return
        if path == "/v1/alerts/series":
            raw = (qs.get("days") or ["30"])[0]
            try:
                days = max(1, min(int(raw), 90))
            except ValueError:
                days = 30
            self._json(200, self.store.alert_series(days=days))
            return
        if path == "/v1/items":
            self._json(200, {"items": self.store.recent_items()})
            return
        if path == "/v1/analyses":
            self._json(200, {"analyses": self.store.analyses()})
            return
        if path == "/v1/timeline":
            self._json(200, self.store.timeline(days=self._timeline_days(qs)))
            return
        if path == "/v1/timeline/cve":
            cve_id = (qs.get("id") or [""])[0]
            self._json(200, self.store.timeline_cve(cve_id, days=self._timeline_days(qs)))
            return
        if path == "/v1/accuracy":
            self._json(200, self._accuracy())
            return
        if path == "/v1/briefs":
            self._json(200, {"briefs": self.store.briefs()})
            return
        if path == "/v1/brief":
            day = (qs.get("day") or [""])[0].strip()
            row = self.store.brief_for(day) if day else self.store.latest_brief()
            payload = brief_payload(row)
            if payload is None:
                self._json(404, {"ok": False, "error": "no brief"})
                return
            self._json(200, payload)
            return
        self._json(404, {"ok": False})


def serve(
    store: Store,
    bind: str,
    port: int,
    history_days: int = 30,
    verify_window_hours: float = 336,
    api_token: str = "",
) -> ThreadingHTTPServer:
    Handler.store = store
    Handler.history_days = history_days
    Handler.verify_window_hours = verify_window_hours
    Handler.api_token = api_token or ""
    server = ThreadingHTTPServer((bind, port), Handler)
    print(f"[stormcrow] http://{bind}:{port}", flush=True)
    return server
