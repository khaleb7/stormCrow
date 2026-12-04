# StormCrow

> You have ever been a herald of woe. Troubles follow you like crows, and ever the oftener the worse.

Security early warning from new CVEs, vendor advisories, and upstream security commits — with heuristic + Cursor LLM pattern analysis for patch readiness.

## Run locally

`ash
PYTHONPATH=. python -m stormcrow
`

Board: http://127.0.0.1:8080/

## Kubernetes (Rancher / k3s)

`ash
nerdctl --namespace k8s.io build -f Dockerfile -t stormcrow:latest .
kubectl apply -f deploy/k8s/stormcrow.yaml
kubectl -n daytrade port-forward svc/stormcrow 8080:8080
`

Secrets (optional): `CURSOR_API_KEY`, `DAYTRADE_DISCORD_WEBHOOK_URL` in `daytrade-secrets`.

## Scope

- RSS/Atom: CISA, security desks, Google News (stack / runtimes / cloud / KEV)
- Commit watches: linux, nginx, ingress-nginx, Traefik, RKE2, k3s, Rancher, Node.js, PHP, OpenJDK, Kubernetes, containerd, runc, OpenSSL
- 48h recency gate; Discord alerts; emerging-pattern analysis
