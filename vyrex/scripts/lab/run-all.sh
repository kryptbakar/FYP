#!/usr/bin/env bash
# OLDER runner, kept because docs/TRACEABILITY-AGREED-TO.md cites it. Use scripts/lab/lab.sh.
#
# One command for the lab server: every test suite and every benchmark VYREX has, with the
# environment recorded and one summary report (docs/LAB-SERVER-RUNBOOK.md).
#
#   bash scripts/lab/run-all.sh                 # everything
#   ONLY="tests demo llm" bash scripts/lab/run-all.sh
#   SKIP="perf matcher" bash scripts/lab/run-all.sh
#   DRY_RUN=1 bash scripts/lab/run-all.sh       # print the plan, run nothing
#
# Steps (each logged to its own file; a failing step never stops the next):
#   env      machine, GPU, Docker, git commit            (always)
#   tests    scripts/test-live.sh all                     (every suite, throwaway databases)
#   demo     make demo                                    (the one-command health proof)
#   perf     B1 ingest throughput, B2 end-to-end latency, B3 API load (k6), B5 scoring time
#   matcher  eval/bench/run_bench.sh (VYREX vs Trivy vs Grype on real images)
#   ghost    make ghost-bench (running-but-patched CVEs that scanners miss)
#   isolate  scripts/lab/isolate-lab.sh (real-kernel host isolation and release)
#   llm      scripts/lab/llm-ladder.sh (investigator, 3B -> 32B, three schema modes)
#
# Output: eval/lab-runs/<UTC time>/ with one log per step and SUMMARY.md.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
RUN="${RUN:-eval/lab-runs/$(date -u +%Y%m%dT%H%M%SZ)}"
ALL="tests demo perf matcher ghost isolate llm"
ONLY="${ONLY:-$ALL}"
SKIP="${SKIP:-}"
DRY_RUN="${DRY_RUN:-0}"
export DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-}"
mkdir -p "$RUN"
SUM="$RUN/SUMMARY.md"
echo "# VYREX lab run $(date -u +%Y-%m-%dT%H:%MZ)" > "$SUM"

wanted() { case " $ONLY " in *" $1 "*) case " $SKIP " in *" $1 "*) return 1;; esac; return 0;; esac; return 1; }

step() {   # step <name> <command...>
  local name="$1"; shift
  wanted "$name" || { echo "| $name | skipped | |" >> "$SUM.rows"; return; }
  echo "== [$name] $*"
  if [ "$DRY_RUN" = "1" ]; then echo "| $name | dry-run | \`$*\` |" >> "$SUM.rows"; return; fi
  local t0=$(date +%s)
  bash -c "$*" > "$RUN/$name.log" 2>&1
  local rc=$? t=$(( $(date +%s) - t0 ))
  local tail1; tail1="$(grep -vE '^\s*$' "$RUN/$name.log" | tail -1 | cut -c1-120 | tr '|' '/')"
  if [ $rc -eq 0 ]; then echo "| $name | ok (${t}s) | $tail1 |" >> "$SUM.rows"
  else echo "| $name | **FAILED** exit $rc (${t}s) | $tail1 |" >> "$SUM.rows"; fi
}

# ---------------------------------------------------------------- env (always)
{
  echo; echo "## Environment"; echo; echo '```'
  echo "git: $(git rev-parse --short HEAD) on $(git branch --show-current)$(git diff --quiet || echo ' (dirty)')"
  uname -a
  (command -v nproc >/dev/null && echo "cpus: $(nproc)") || sysctl -n hw.ncpu 2>/dev/null | sed 's/^/cpus: /'
  (free -g 2>/dev/null | head -2) || sysctl -n hw.memsize 2>/dev/null | awk '{printf "memory: %.1f GB\n", $1/1e9}'
  (nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader 2>/dev/null | sed 's/^/gpu: /') || echo "gpu: none detected"
  docker version --format 'docker: {{.Server.Version}} ({{.Server.Arch}})' 2>/dev/null
  echo "images run natively: $( [ "$(uname -m)" = "x86_64" ] && echo yes || echo 'no (emulated amd64 images: benchmarks understate)')"
  echo '```'
} >> "$SUM"
: > "$SUM.rows"

# ---------------------------------------------------------------- steps
step tests   "bash scripts/test-live.sh all"
step demo    "make demo"
step perf    "make bench-ingest N=${BENCH_N:-50000} && make bench-e2e P=${BENCH_P:-200} && make loadtest && /usr/bin/time -p make risk-score"
step matcher "bash eval/bench/run_bench.sh"
step ghost   "make ghost-bench"
step isolate "bash scripts/lab/isolate-lab.sh"
step llm     "OUT=$RUN/llm bash scripts/lab/llm-ladder.sh"

{ echo; echo "## Steps"; echo; echo "| step | result | last line of its log |"; echo "|---|---|---|"; cat "$SUM.rows"; } >> "$SUM"
rm -f "$SUM.rows"
[ -f "$RUN/llm/summary.md" ] && { echo; echo "## Investigator ladder"; echo; tail -n +4 "$RUN/llm/summary.md"; } >> "$SUM"
echo; cat "$SUM"; echo; echo "logs: $RUN/"
