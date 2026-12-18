#!/usr/bin/env bash
# NFR-PERF-08 load test on an isolated pipeline (see docker-compose.loadtest.yml).
#   scripts/loadtest/loadtest.sh steps 100,250,500,1000 30 OUT_DIR    # rate steps, seconds each
#   scripts/loadtest/loadtest.sh soak 250 60 OUT_DIR                  # rate, minutes
# Needs the main stack's timescaledb + opensearch running. Everything it creates (the
# vyrexload project, database vyrex_load_test, index loadtest-v1) is removed at the end.
set -euo pipefail
cd "$(dirname "$0")/../.."
MODE=${1:?steps|soak}; ARG=${2:?}; LEN=${3:?}; OUT=${4:?}
PY=${PYTHON:-python3}
TS=vyrex-timescaledb-1
TSPW=$(docker exec vyrex-workers-1 printenv TIMESCALE_PASSWORD)
COMPOSE=(docker compose -f scripts/loadtest/docker-compose.loadtest.yml)
mkdir -p "$OUT"

cleanup() {
  "${COMPOSE[@]}" logs --no-color > "$OUT/pipeline.log" 2>&1 || true
  "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
  docker exec "$TS" psql -U soc -d soc_telemetry -qc "DROP DATABASE IF EXISTS vyrex_load_test WITH (FORCE)" >/dev/null || true
  docker exec vyrex-opensearch-1 curl -s -XDELETE localhost:9200/loadtest-v1 >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Throwaway database, with the table pre-created plus ONE extra column: stored_at, filled by
# the database when the worker's row lands (the worker names its columns, so it is unaffected).
docker exec "$TS" psql -U soc -d soc_telemetry -qc "DROP DATABASE IF EXISTS vyrex_load_test WITH (FORCE)" >/dev/null
docker exec "$TS" psql -U soc -d soc_telemetry -qc "CREATE DATABASE vyrex_load_test" >/dev/null
docker exec "$TS" psql -U soc -d vyrex_load_test -qc "
  CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;
  CREATE TABLE telemetry_raw (ingested_at timestamptz NOT NULL, collected_at timestamptz NOT NULL,
    event_id uuid NOT NULL, agent_id text NOT NULL, host_id text NOT NULL, hostname text,
    kind text NOT NULL, stream_seq bigint, payload jsonb NOT NULL,
    stored_at timestamptz NOT NULL DEFAULT clock_timestamp());" >/dev/null

TIMESCALE_PASSWORD=$TSPW "${COMPOSE[@]}" up -d >/dev/null
for i in $(seq 60); do curl -sf 127.0.0.1:18443/v1/telemetry -XPOST -d '[]' -o /dev/null && break; sleep 1; done
sleep 5   # workers: create the stream consumer
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' vyrexload-lnats-1 vyrexload-ledge-1 vyrexload-lworkers-1 > "$OUT/memory-start.txt"

export LOAD_DSN="host=127.0.0.1 port=5433 dbname=vyrex_load_test user=soc password=$TSPW"
if [ "$MODE" = steps ]; then
  $PY scripts/loadtest/loadgen.py steps --rates "$ARG" --seconds "$LEN" --out "$OUT" | tee "$OUT/steps.log"
else
  $PY scripts/loadtest/loadgen.py soak --rate "$ARG" --minutes "$LEN" --out "$OUT" | tee "$OUT/soak.log"
fi
