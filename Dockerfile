# syntax=docker/dockerfile:1
FROM gcr.io/distroless/python3-debian12
COPY stormcrow /app/stormcrow

ENV PYTHONPATH=/app \
    STORMCROW_BIND=0.0.0.0 \
    STORMCROW_PORT=8080 \
    STORMCROW_DB=/data/stormcrow.db

WORKDIR /app
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/bin/python3", "-m", "stormcrow"]
