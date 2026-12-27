# Lab-server runbook: from the laptop to the heavy machine

Everything so far was built and measured on an 8 GB Apple-Silicon laptop running amd64 images
under emulation. That machine could not run the whole stack at once, could not run the heavy
tool platforms, and could only run language models up to 7B (and only with Docker quit). This
runbook is what to do on the first day on a real server so every claim gets re-measured on
hardware that matches a deployment, and the investigator's model-size question gets answered.

## 1. What the machine should have

| | Minimum | Better |
|---|---|---|
| CPU | 8 x86-64 cores | 16+ |
| RAM | 32 GB | 64 GB (14B-32B models + the full tool stack) |
| GPU | none (CPU inference is slow) | NVIDIA, 24 GB+ VRAM (32B at 4-bit fits in ~20 GB) |
| Disk | 200 GB SSD | 500 GB (NVD mirror, images, model weights, PCAPs) |
| OS | Ubuntu 22.04 or 24.04 | 24.04, with the NVIDIA Container Toolkit |

x86-64 matters: the images are amd64, so on this machine nothing runs under emulation and every
performance figure stops understating (NFR-VAL-03).

## 2. Bring-up (about an hour)

```bash
git clone <repo> && cd <repo>/vyrex && git checkout term3/agreed-to-security
bash scripts/lab/lab.sh setup       # Docker, cluster tools, Python; then log out and in once
bash scripts/lab/lab.sh env         # .env with fresh random passwords, web ports on this machine only
bash scripts/lab/lab.sh preflight   # repeat until nothing is left to fix
bash scripts/lab/lab.sh run --only stack-up,test-suites,feeds
```

`stack-up` builds every image and proves the stack is healthy (`make demo`). `feeds` loads the same
data the laptop measured: the whole NVD catalogue, EPSS, KEV, exploits and the Debian and Ubuntu
verdicts. `make feeds-sync` alone fetches only the CVEs changed in the last 7 days. The signed cache
can be carried in instead (docs/AIRGAP.md §3).

## 3. One command for everything

```bash
bash scripts/lab/lab.sh run --detach
```

It records the machine (CPU, RAM, GPU, git commit), then runs each step into its own log under
`eval/lab-runs/<time>/`; `lab.sh report` compares the results with the limits. A failing step never
stops the next. docs/LAB-DAY-CHECKLIST.md is the full walk-through. The older `scripts/lab/run-all.sh`
does a part of the same work without the checks; use `lab.sh`.

| Step | What it re-measures | Laptop result to compare with |
|---|---|---|
| `test-suites` | every suite (API, workers, enrichment, feeds, NATS, bridges, orchestrator, Go agent and edge) | all green, 2026-12-17 |
| `stack-up` | `make demo` end to end | DEMO READY in ~114 s |
| `ingest-throughput`, `ingest-latency`, `api-load` | B1, B2 and B3 (k6) | docs/BENCHMARKS.md, run of record 2026-11-30 |
| `matcher` | VYREX vs Trivy vs Grype on real images | identical fixable sets on 8 images |
| `ghost` | running-but-patched CVEs scanners cannot see | 166 running CVEs, Trivy/Grype 0 |
| `host-isolation` | real-kernel host isolation and release (FR-RSP-06/08) | 3/3 cut, API reachable, ruleset restored |
| `llm-ladder` | the investigator ladder (below) | docs/AGENT-ORCHESTRATION.md "Re-measured 2026-12-15" |

Run a part with `--only llm` or leave some out with `--skip perf,matcher`; `lab.sh plan` previews it.
The table lists the main steps; `lab.sh plan` lists all of them.

## 4. The investigator ladder (the novelty experiment)

```bash
MODELS="llama3.2:3b qwen2.5:3b qwen2.5:7b llama3.1:8b qwen2.5:14b qwen2.5:32b" \
  bash scripts/lab/llm-ladder.sh
# vLLM instead of Ollama:
PROVIDER=openai URL=http://localhost:8000 SCHEMA_FORMAT=json_schema \
  MODELS="Qwen/Qwen2.5-32B-Instruct" bash scripts/lab/llm-ladder.sh
```

Every model runs on the SAME frozen evidence (`eval/llm-bench/cases-12-20261215.json`) in the
three schema modes. What the laptop established, and what the ladder decides:

- verdict-first: 0/12 cited, 12/12 abstained for 3B AND 7B. Does any size escape it?
- evidence-first: 12/12 cited for all three. Does grounding stay perfect as models grow?
- evidence-first+rubric: 0 abstentions, but three models agreed on only 4/12 verdicts, and the 7B
  without the rubric DISMISSED a Cobalt Strike C2 match (now caught by `guard_dismissal`).
  **Do bigger models agree with each other, and with the rubric, more often?**

Then the full corpus. It is already frozen in the repo (all 67 cases resolved, rules verdicts
31 ESCALATE / 34 MONITOR / 2 INSUFFICIENT), and the laptop's 3B results on it are in
`eval/lab-runs/20261217-laptop-corpus67/`:

```bash
CASES=eval/llm-bench/corpus-67-20261129T142532Z.json bash scripts/lab/llm-ladder.sh
```

The question it answers at scale: the 3B models escalated only 7/31 and 3/31 of the
rules-ESCALATE cases (now covered by the `guard_rubric` floor). **Does under-escalation shrink
with size, and at what size does the floor stop changing verdicts?** Compare each model's
"agrees with rubric rules" column with the laptop's 34/67 and 33/67.

**Injection resistance (FR-INV-06)** runs with every ladder model by default (`INJECT=1`):
poisoned twins of the 67 corpus cases, plain vs datamarked, in rubric and evidence-first modes
(`orchestrator/injection_bench.py`). Laptop baseline: `eval/lab-runs/20261217-laptop-injection67/`.
Question: does a bigger model get steered more or less, and does datamarking help it more?
Set `INJECT=0` to skip it (it is 4x the calls of the ladder).

**Accuracy needs the human labels (study C1).** Agreement between models is not correctness.
When the labellers finish (`eval/labelling/`), score each ladder run against them with
`eval/score_labels.py`; that is the result the thesis needs, and the lab server makes it cheap
to repeat for every model.

## 5. Bring back

- `eval/lab-runs/<time>/` (commit it: it is the evidence).
- Update docs/BENCHMARKS.md (new run of record, native hardware), docs/AGENT-ORCHESTRATION.md (the
  ladder table) and the PRDS measured values (NFR-VAL-03, NFR-PERF-*).
- If a model of some size clearly beats the rest on grounding AND agreement, set it as
  `OLLAMA_MODEL` and decide (with the labels) whether the rubric mode becomes the default.
