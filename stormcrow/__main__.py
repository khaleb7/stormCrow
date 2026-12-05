"""Start the StormCrow board and the paced poller."""

from __future__ import annotations

import threading

from .config import load_config
from .discord import notify
from .httpapi import serve
from .poll import run_forever
from .store import Store


def main() -> None:
    cfg = load_config()
    store = Store(cfg.db_path)
    server = serve(
        store,
        cfg.bind,
        cfg.port,
        history_days=cfg.history_days,
        verify_window_hours=cfg.verify_window_hours,
        api_token=cfg.api_token,
    )
    thread = threading.Thread(target=server.serve_forever, name="http", daemon=True)
    thread.start()
    notify(
        "StormCrow started",
        "Herald of woe online. Watching CVEs, advisories, and security commits "
        "(linux/nginx/Traefik/k8s/RKE2/k3s/Rancher/OpenSSL/runtimes) with pattern "
        "analysis for patch readiness. Last 48h.",
        "StormCrow",
        0x2C1810,
    )
    try:
        run_forever(store, cfg)
    finally:
        server.shutdown()
        store.close()


if __name__ == "__main__":
    main()
