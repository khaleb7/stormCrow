# StormCrow

> You have ever been a herald of woe. Troubles follow you like crows, and ever the oftener the worse.

Security early-warning board. StormCrow watches public CVE/advisory feeds and upstream security commits, scores emerging commit patterns (heuristic + optional Cursor LLM), tracks whether those predictions later match a CVE or exploit report, and writes one daily brief on trends, accuracy, and cross-product spillover.

**Research only** — this service does not place trades or mutate cluster workloads.

Works standalone on **Rancher Desktop**, **k3s**, **RKE2**, **EKS**, plain Docker, or a local Python process.

## What it does

| Surface | Behavior |
|---------|----------|
| **Watch** | Live findings (last ~48h): CVEs, advisories, exploits, security commits |
| **Timeline** | CVE-consolidated history (default 365d). Click a CVE for each report, or scroll the chart back through the window. A second chart shows urgent alerts by technology for the last 30 days |
| **Accuracy** | Pending predictions (when crafted) vs outcomes (predicted → report/CVE date, lead time) |
| **Brief** | Once per UTC day: trends, accuracy, most exposed technologies, and cross-product patterns not yet named on a related technology |
| **JSON** | Read-only HTTP API for other services (`/v1/snapshot`, focused routes) |

**Watches include:** CISA / security desks / Google News, oss-security and [cve.now](https://cve.now/) (stack-matched posts only), official CVE feeds (Kubernetes CVE feed, Linux `linux-cve-announce`, Node.js vulnerability reports, PHP news, OpenJDK advisories, GitHub Security Advisories for Traefik, ingress-nginx, PHP, k3s, Rancher, RKE2, and Bottlerocket), release notes for nginx / Kubernetes / Traefik / Node.js / PHP plus RKE2, k3s, Rancher, Bottlerocket, EKS Distro, and AKS, and commit Atom feeds for the same stack. AWS security bulletins already cover EKS when AWS publishes them.

## Deploy with Helm (recommended)

Chart: `deploy/helm/stormcrow`

### 1. Build the image

**Rancher Desktop / local k3s** (image must be in the `k8s.io` namespace):

```powershell
nerdctl --namespace k8s.io build -f Dockerfile -t stormcrow:latest .
```

**Docker / dockerd:**

```bash
docker build -t stormcrow:latest .
```

**Remote cluster (EKS / RKE2):** push to your registry, then set `image.repository` / `image.tag` (see `values-cloud.yaml`).

### 2. Install

**Fresh install (any cluster)** — creates namespace `stormcrow`:

```bash
helm upgrade --install stormcrow ./deploy/helm/stormcrow \
  --namespace stormcrow --create-namespace
```

**Rancher Desktop / local** (same defaults; `IfNotPresent` pull):

```bash
helm upgrade --install stormcrow ./deploy/helm/stormcrow \
  --namespace stormcrow --create-namespace
```

**daytrade cluster** (reuses `daytrade-secrets` + existing PVC):

```bash
# Drop prior non-Helm Deployment/Service/NetworkPolicy once; keep the PVC.
kubectl -n daytrade delete deploy,svc,networkpolicy -l app=stormcrow --ignore-not-found
# If unlabeled from an older apply:
kubectl -n daytrade delete deploy stormcrow svc stormcrow networkpolicy stormcrow --ignore-not-found

helm upgrade --install stormcrow ./deploy/helm/stormcrow \
  --namespace daytrade \
  -f ./deploy/helm/stormcrow/values-daytrade.yaml
```

**EKS / RKE2 / registry image:**

```bash
helm upgrade --install stormcrow ./deploy/helm/stormcrow \
  --namespace stormcrow --create-namespace \
  -f ./deploy/helm/stormcrow/values-cloud.yaml \
  --set image.repository=ghcr.io/ORG/stormcrow \
  --set image.tag=1.0.0
```

### 3. Optional secrets

```bash
kubectl -n stormcrow create secret generic stormcrow-secrets \
  --from-literal=CURSOR_API_KEY=... \
  --from-literal=STORMCROW_DISCORD_WEBHOOK_URL=... \
  --from-literal=STORMCROW_API_TOKEN=...
```

Or let the chart create one:

```bash
helm upgrade --install stormcrow ./deploy/helm/stormcrow -n stormcrow --create-namespace \
  --set secret.create=true \
  --set secret.cursorApiKey=... \
  --set secret.discordWebhookUrl=... \
  --set secret.apiToken=...
```

### 4. Open the board

```bash
kubectl -n stormcrow port-forward svc/stormcrow 8080:8080
# daytrade: kubectl -n daytrade port-forward svc/stormcrow 8080:8080
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/).

Useful values knobs: `image.*`, `persistence.*`, `networkPolicy.enabled`, `secret.*`, `config.*`, `resources`, `service.type`.

```bash
helm show values ./deploy/helm/stormcrow
helm lint ./deploy/helm/stormcrow
```

## Docker Compose (no Kubernetes)

```bash
docker compose up --build -d
# http://127.0.0.1:8080/
```

Optional `.env`: `CURSOR_API_KEY`, `STORMCROW_DISCORD_WEBHOOK_URL`, `STORMCROW_API_TOKEN`.

## Local Python (no container)

Stdlib only — no `pip install`.

```bash
PYTHONPATH=. python -m stormcrow
```

## JSON API

HTML board stays open for ClusterIP / port-forward. When `STORMCROW_API_TOKEN` is set, **`/v1/*` requires** `Authorization: Bearer <token>`. `/health` never requires auth (probes).

| Method | Path | Notes |
|--------|------|-------|
| GET | `/health` | Liveness + counts |
| GET | `/v1` | Endpoint catalog |
| GET | `/v1/snapshot` | Full board pull (preferred for other apps) |
| GET | `/v1/summary` | Watch summary |
| GET | `/v1/findings` | Findings + summary |
| GET | `/v1/alerts` | Urgent alerts |
| GET | `/v1/alerts/series?days=30` | Daily urgent-alert counts by technology |
| GET | `/v1/items` | Recent wire items |
| GET | `/v1/analyses` | Commit-pattern analyses |
| GET | `/v1/timeline?days=365` | CVE groups plus daily unique counts (`days` up to 366) |
| GET | `/v1/timeline/cve?id=CVE-2026-124275&days=365` | Reports that named one CVE |
| GET | `/v1/accuracy` | Hits / misses / pending |
| GET | `/v1/brief` | Latest daily brief (`day=YYYY-MM-DD` for an earlier one) |
| GET | `/v1/briefs` | Daily brief index |

```bash
curl -sS http://127.0.0.1:8080/v1/snapshot
curl -sS -H "Authorization: Bearer $STORMCROW_API_TOKEN" \
  http://stormcrow.stormcrow.svc:8080/v1/accuracy
```

## Daily brief

Once per UTC day the poller writes a brief from the last 30 days of tagged CVE history and the prediction scores. It covers week-over-week CVE trends, which watched technologies had the most activity, hit rate and lead time, CVEs already named on more than one technology, and CVEs named on one technology that a related technology has not named yet. A spillover line is a watch item, not a confirmed impact.

With `CURSOR_API_KEY` or `STORMCROW_LLM_API_KEY` set, the model writes the brief from those facts. Without a key, or if the model call fails, StormCrow stores a heuristic brief and retries the model about once an hour. Earlier days stay on the Brief tab and at `/v1/briefs`.

## Alert chart

The Timeline tab plots urgent alerts by technology for the last 30 days. An alert is a high or critical report, or an exploit, breach, ransomware report, or security commit. Each finding counts once per technology per day. The same series is at `/v1/alerts/series?days=30`.

## Accuracy model

1. Commit-pattern analyses become **pending** predictions (crafted time = analysis `created_at`).
2. A later CVE / exploit / ransomware / breach on the **same surface** with enough lead time records a **hit** (`finding_at` = report time).
3. If nothing lands before `STORMCROW_VERIFY_WINDOW_HOURS` (default **336h / 14d**), the prediction is a **miss**.

## Configuration

| Variable | Default | Meaning |
|----------|---------|---------|
| `STORMCROW_DB` | `/data/stormcrow.db` | SQLite path |
| `STORMCROW_BIND` | `0.0.0.0` | HTTP bind |
| `STORMCROW_PORT` | `8080` | HTTP port |
| `STORMCROW_CYCLE_SLEEP` | `20` | Poller loop pause (s) |
| `STORMCROW_FEED_INTERVAL` | `120` | Per-feed cadence (s) |
| `STORMCROW_MAX_AGE_HOURS` | `48` | Live board recency gate |
| `STORMCROW_HISTORY_DAYS` | `365` | How long timeline rows are kept |
| `STORMCROW_VERIFY_WINDOW_HOURS` | `336` | Pending → miss timeout |
| `STORMCROW_API_TOKEN` | _(empty)_ | Bearer for `/v1/*` |
| `STORMCROW_LLM_URL` | Cursor agents API | LLM endpoint |
| `CURSOR_API_KEY` / `STORMCROW_LLM_API_KEY` | _(empty)_ | LLM auth for commit-pattern analysis and the daily brief |
| `STORMCROW_LLM_TIMEOUT` | `180` | LLM timeout (s) |
| `STORMCROW_DISCORD_WEBHOOK_URL` | _(empty)_ | Discord webhook |

## Security posture

- **No secrets in git** — keys via Helm values / cluster Secrets; `.gitignore` covers `.env` and `*.db`.
- **Stdlib + distroless** — no PyPI dependency tree; base image pinned by digest in `Dockerfile`.
- **Board links** — only `http:` / `https:` hrefs.
- **Discord** — HTTPS + host allowlist + `/api/webhooks/` path.
- **Pod** — non-root, read-only root FS, drop ALL caps, no privilege escalation, no service-account token; SQLite on PVC.
- **NetworkPolicy** (chart default on) — same-namespace ingress; DNS + HTTPS egress.
- **Optional API token** — protect `/v1/*` without locking the HTML board.

## Layout

```
stormcrow/                 # Python package (stdlib)
deploy/helm/stormcrow/     # Helm chart
docker-compose.yml         # Non-Kubernetes path
Dockerfile                 # distroless python3, pinned digest
```

## License

StormCrow is released under the [MIT License](LICENSE).

Treat feed content and LLM summaries as unverified signal — confirm before operational patch decisions.
