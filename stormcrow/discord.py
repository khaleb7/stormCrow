"""Discord webhook posts. A missing URL or HTTP error never stops the process."""

from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

_ALLOWED_HOSTS = frozenset({"discord.com", "discordapp.com", "www.discord.com", "www.discordapp.com"})


def _webhook_ok(url: str) -> bool:
    try:
        parsed = urlparse(url.strip())
    except Exception:  # noqa: BLE001
        return False
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HOSTS:
        return False
    path = parsed.path or ""
    return path.startswith("/api/webhooks/") and len(path) > len("/api/webhooks/")


def notify(title: str, body: str, username: str = "StormCrow", color: int = 0x2F6F4E) -> None:
    raw = (
        os.environ.get("STORMCROW_DISCORD_WEBHOOK_URL")
        or os.environ.get("DAYTRADE_DISCORD_WEBHOOK_URL")
        or ""
    ).strip()
    if not raw:
        print("[discord] webhook unset", flush=True)
        return
    if not _webhook_ok(raw):
        print("[discord] ignoring invalid webhook URL shape", flush=True)
        return
    payload = {
        "username": username[:80],
        "embeds": [
            {
                "title": title[:240],
                "description": body[:1800],
                "color": color,
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        ],
    }
    req = urllib.request.Request(
        raw,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "StormCrow/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            status = int(getattr(resp, "status", 204) or 204)
        if 200 <= status < 300:
            print("[discord] ping sent", flush=True)
        else:
            print(f"[discord] webhook HTTP {status} (soft-fail)", flush=True)
    except Exception as err:  # noqa: BLE001
        print(f"[discord] webhook error (soft-fail): {type(err).__name__}", flush=True)
