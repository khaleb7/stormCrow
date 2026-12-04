"""Read API and StormCrow board."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .page import render
from .store import Store
from .summary import watch_summary


class Handler(BaseHTTPRequestHandler):
    store: Store

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, payload: dict) -> None:
        self._send(code, json.dumps(payload).encode("utf-8"), "application/json")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/health":
            findings = self.store.findings()
            self._json(200, {"ok": True, **self.store.counts(), "summary": watch_summary(findings)})
            return
        if path in ("/", "/board"):
            html = render(
                self.store.findings(),
                self.store.alerts(),
                self.store.recent_items(),
                self.store.analyses(),
            )
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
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
        if path == "/v1/items":
            self._json(200, {"items": self.store.recent_items()})
            return
        if path == "/v1/analyses":
            self._json(200, {"analyses": self.store.analyses()})
            return
        self._json(404, {"ok": False})


def serve(store: Store, bind: str, port: int) -> ThreadingHTTPServer:
    Handler.store = store
    server = ThreadingHTTPServer((bind, port), Handler)
    print(f"[stormcrow] http://{bind}:{port}", flush=True)
    return server
