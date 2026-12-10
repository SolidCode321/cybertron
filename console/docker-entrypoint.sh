#!/bin/sh
# `api` (default): migrate the database (waiting for it to come up), then serve.
# Anything else is exec'd as-is, e.g. `python -m app.worker` or `python -m app.seed`.
set -eu

if [ "${1:-api}" = "api" ]; then
    attempt=0
    until alembic upgrade head; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 30 ]; then
            echo "entrypoint: database not ready after ~60s, giving up" >&2
            exit 1
        fi
        echo "entrypoint: migration failed (database not ready?), retry ${attempt}/30 in 2s" >&2
        sleep 2
    done
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 \
        --proxy-headers --forwarded-allow-ips='*'
fi

exec "$@"
