# syntax=docker/dockerfile:1
# Pin distroless by digest for reproducible builds (python3-debian12 nonroot).
FROM gcr.io/distroless/python3-debian12@sha256:2fdb05402a2cf21cf78fdb3ba4c5db167241e9e498140f5bf689d7efb773731f
COPY stormcrow /app/stormcrow

ENV PYTHONPATH=/app \
    STORMCROW_BIND=0.0.0.0 \
    STORMCROW_PORT=8080 \
    STORMCROW_DB=/data/stormcrow.db

WORKDIR /app
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/bin/python3", "-m", "stormcrow"]
# bust 2026-12-09T13:20:00-06:00 official-cve-feeds
