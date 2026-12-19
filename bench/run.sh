#!/usr/bin/env bash
# Reproducible benchmark: builds the relay, runs it against a local Postgres,
# and drives it with relaybench at several concurrency levels.
#
#   BENCH_DATABASE_URL=postgres://relay:relay@localhost:5432/relay_bench?sslmode=disable ./bench/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
DB=${BENCH_DATABASE_URL:-postgres://relay:relay@localhost:5432/relay_bench?sslmode=disable}
DURATION=${DURATION:-30s}
OUT=${OUT:-bench/results/$(date -u +%Y%m%dT%H%M%SZ).jsonl}
mkdir -p bench/results bin
go build -o bin/relay ./cmd/relay
go build -o bin/relaybench ./cmd/relaybench

export RELAY_DATABASE_URL=$DB
export RELAY_ENCRYPTION_KEY=$(bin/relay genkey)
export RELAY_ADMIN_TOKEN=bench-admin-token-0123456789
export RELAY_LISTEN=127.0.0.1:18080 RELAY_ADMIN_LISTEN=127.0.0.1:18081
export RELAY_PUBLIC_URL=http://127.0.0.1:18080
export RELAY_ALLOW_HTTP=true RELAY_SSRF_ALLOW_CIDRS=127.0.0.0/8
export RELAY_LOG_LEVEL=WARN
export RELAY_DB_MAX_CONNS=${RELAY_DB_MAX_CONNS:-32}
export RELAY_WORKER_CONCURRENCY=${RELAY_WORKER_CONCURRENCY:-128}
export RELAY_LEASE_BATCH=${RELAY_LEASE_BATCH:-64}

{
  echo "# host: $(nproc) vCPU, $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs), $(free -g | awk '/Mem:/{print $2}') GB RAM"
  echo "# postgres: $(psql "$DB" -Atc 'show server_version') fsync=$(psql "$DB" -Atc 'show fsync') synchronous_commit=$(psql "$DB" -Atc 'show synchronous_commit')"
  echo "# relay, postgres, load generator and sink all on the same host"
} | tee "$OUT.env"

bin/relay serve & RELAY_PID=$!
trap 'kill $RELAY_PID 2>/dev/null || true' EXIT
for i in $(seq 1 50); do curl -sf http://127.0.0.1:18080/healthz >/dev/null && break; sleep 0.2; done

for c in ${CONCURRENCY_LEVELS:-8 32 128}; do
  bin/relaybench -relay http://127.0.0.1:18080 -admin http://127.0.0.1:18081 -token "$RELAY_ADMIN_TOKEN" \
    -duration "$DURATION" -concurrency "$c" -label "c$c" -out "$OUT"
done
bin/relaybench -relay http://127.0.0.1:18080 -admin http://127.0.0.1:18081 -token "$RELAY_ADMIN_TOKEN" \
  -duration "$DURATION" -concurrency 32 -destinations 3 -label "fanout3-c32" -out "$OUT"
echo "results: $OUT"
