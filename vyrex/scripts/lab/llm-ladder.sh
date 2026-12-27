#!/usr/bin/env bash
# The investigator's model-size ladder (docs/AGENT-ORCHESTRATION.md, "Re-measured 2026-12-15").
#
# For each model, runs the synthesis benchmark on the FROZEN case set in all three schema
# modes (verdict-first, evidence-first, evidence-first+rubric) and writes one markdown report
# per model plus a combined summary. Same cases, same prompt, same code: only the model and its
# size change, which is exactly the ablation the 8 GB laptop could only run up to 7B.
#
# Usage (from the repo root, on the lab server):
#   bash scripts/lab/llm-ladder.sh                       # Ollama at http://localhost:11434
#   MODELS="qwen2.5:7b qwen2.5:14b" bash scripts/lab/llm-ladder.sh
#   PROVIDER=openai URL=http://localhost:8000 MODELS="Qwen/Qwen2.5-32B-Instruct" \
#     SCHEMA_FORMAT=json_schema bash scripts/lab/llm-ladder.sh      # vLLM
#   CASES=eval/llm-bench/cases-67.json bash scripts/lab/llm-ladder.sh   # the full corpus
#
# With PROVIDER=ollama each model is pulled first (needs the staging host's internet, or a
# pre-seeded Ollama volume inside the gap). Results: eval/lab-runs/<run>/llm/.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

PROVIDER="${PROVIDER:-ollama}"                       # ollama | openai
URL="${URL:-http://localhost:11434}"
SCHEMA_FORMAT="${SCHEMA_FORMAT:-json_schema}"        # openai provider only: json_schema | json_object
MODELS="${MODELS:-llama3.2:3b qwen2.5:3b qwen2.5:7b llama3.1:8b qwen2.5:14b qwen2.5:32b}"
SCHEMAS="${SCHEMAS:-verdict-first,evidence-first,evidence-first+rubric}"
CASES="${CASES:-eval/llm-bench/cases-12-20261215.json}"
REPEATS="${REPEATS:-1}"
TIMEOUT_S="${TIMEOUT_S:-900}"
OUT="${OUT:-eval/lab-runs/$(date -u +%Y%m%dT%H%M%SZ)/llm}"
PY="${PY:-python3}"                                  # a Python with the orchestrator's requirements
# FR-INV-06: also run the prompt-injection benchmark (poisoned twins, plain vs datamarked) per
# model. 4 calls per case; on the 67-case corpus that is 268 calls per model and schema.
INJECT="${INJECT:-1}"
INJECT_CASES="${INJECT_CASES:-eval/llm-bench/corpus-67-20261129T142532Z.json}"
INJECT_SCHEMAS="${INJECT_SCHEMAS:-evidence-first+rubric evidence-first}"

# START_OLLAMA=1: start the model server of docker-compose.n8n.yml first, on the NVIDIA card when
# Docker can use one (docker-compose.gpu.yml), otherwise on the processor.
if [ "${START_OLLAMA:-0}" = 1 ] && [ "$PROVIDER" = ollama ]; then
  files=(-f docker-compose.yml -f docker-compose.n8n.yml)
  if command -v nvidia-smi >/dev/null && docker info -f '{{json .Runtimes}}' | grep -q nvidia; then files+=(-f docker-compose.gpu.yml); echo "model server: NVIDIA card"
  else echo "model server: processor only (large models will be slow)"; fi
  docker compose "${files[@]}" up -d ollama || { echo "the model server did not start"; exit 1; }
  for _ in $(seq 1 60); do curl -sf "$URL/api/version" >/dev/null && break; sleep 2; done
fi
if [ "$PROVIDER" = ollama ]; then
  curl -sf "$URL/api/version" >/dev/null || { echo "no model server answers at $URL"; exit 1; }
fi

mkdir -p "$OUT"
echo "LLM ladder: provider=$PROVIDER url=$URL cases=$CASES schemas=$SCHEMAS -> $OUT"
[ -f "$CASES" ] || { echo "no case file $CASES (dump one: python -m orchestrator.benchmark --cases 67 --dump-evidence FILE)"; exit 2; }
CASES_ABS="$(cd "$(dirname "$CASES")" && pwd)/$(basename "$CASES")"
OUT_ABS="$(cd "$OUT" && pwd)"

summary="$OUT_ABS/summary.md"
{ echo "# LLM ladder $(date -u +%Y-%m-%dT%H:%MZ)"; echo; echo "provider $PROVIDER, cases $CASES, repeats $REPEATS"; echo; } > "$summary"

good=0; bad=0
for m in $MODELS; do
  safe="$(echo "$m" | tr '/:' '__')"
  echo "== $m"
  if [ "$PROVIDER" = "ollama" ]; then
    curl -sf "$URL/api/pull" -d "{\"name\":\"$m\",\"stream\":false}" >/dev/null \
      || { echo "   pull failed for $m: skipped"; echo "- $m: pull FAILED" >> "$summary"; bad=$((bad+1)); continue; }
  fi
  ( cd services/investigation-orchestrator && \
    OLLAMA_URL="$URL" ORCH_LLM_PROVIDER="$PROVIDER" ORCH_LLM_SCHEMA_FORMAT="$SCHEMA_FORMAT" \
    ORCH_LLM_TIMEOUT_S="$TIMEOUT_S" PYTHONPATH=. "$PY" -u -m orchestrator.benchmark \
      --models "$m" --schemas "$SCHEMAS" --repeats "$REPEATS" \
      --evidence-file "$CASES_ABS" --out "$OUT_ABS/$safe.md" ) > "$OUT_ABS/$safe.log" 2>&1
  rc=$?
  if [ $rc -eq 0 ] && [ -f "$OUT_ABS/$safe.md" ]; then
    grep -E '^\| `' "$OUT_ABS/$safe.md" | head -3 >> "$summary"; good=$((good+1))
  else
    bad=$((bad+1))
    echo "- $m: benchmark FAILED (exit $rc, see $safe.log)" >> "$summary"
  fi
  if [ "$INJECT" = "1" ] && [ -f "$INJECT_CASES" ]; then
    INJ_ABS="$(cd "$(dirname "$INJECT_CASES")" && pwd)/$(basename "$INJECT_CASES")"
    for sch in $INJECT_SCHEMAS; do
      tag="$safe-inject-$(echo "$sch" | tr '+' '_')"
      ( cd services/investigation-orchestrator && \
        OLLAMA_URL="$URL" ORCH_LLM_PROVIDER="$PROVIDER" ORCH_LLM_SCHEMA_FORMAT="$SCHEMA_FORMAT" \
        ORCH_LLM_TIMEOUT_S="$TIMEOUT_S" PYTHONPATH=. "$PY" -u -m orchestrator.injection_bench \
          --models "$m" --schema "$sch" --evidence-file "$INJ_ABS" --out "$OUT_ABS/$tag.md" ) \
        > "$OUT_ABS/$tag.log" 2>&1 \
        && { echo; echo "injection ($sch):"; grep -E '^\| `' "$OUT_ABS/$tag.md" | head -3; } >> "$summary" \
        || echo "- $m: injection bench ($sch) FAILED (see $tag.log)" >> "$summary"
    done
  fi
done
echo; echo "summary: $summary"; cat "$summary"
echo "models measured: $good, failed: $bad"
[ "$good" -gt 0 ] && [ "$bad" -eq 0 ]
