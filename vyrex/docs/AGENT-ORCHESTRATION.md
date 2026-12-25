# Agent orchestration — the investigation engine

How VYREX turns a finding into a **cited, auditable verdict**, and why it is built the way
it is.

---

## 1. What this replaces, and why

The original AI analyst (`POST /agent/triage`) was a single fire-and-forget LLM call. It
built a prompt, called Ollama once, `json.loads`'d the reply inside a bare `try/except`,
and stored the whole run as **one opaque JSON blob** in `agent_runs.decisions`.

Four things followed, none of them acceptable in a security tool:

| Problem | Consequence |
|---|---|
| No per-step trace | "The historical branch found nothing" and "the historical branch crashed" are indistinguishable |
| No evidence, no citations | A claim cannot be checked against anything |
| No resumability | A restart loses the run entirely |
| Synchronous, 180–240 s | The console's own nginx caps a proxied response at **30 s**, so the reverse proxy killed the request before the answer existed |

The failure mode was also silent: a malformed reply degraded to *zero decisions* and the
caller saw success. Observed live on 2026-08-22 — a triage run took 194 s and returned an
empty result with no error anywhere.

---

## 2. Shape

```
Console / n8n ──► POST /investigations ──► 202 {investigation_id}
                          │
                          │  investigation row + outbox row, ONE transaction
                          ▼
                 investigation_outbox  ◄── risk engine (automatic, on score crossing)
                          │
                          │  FOR UPDATE SKIP LOCKED
                          ▼
                 investigation-orchestrator
                          │
              load_subject ──► route ──┬──► asset_context      ─┐
                                       ├──► attack_context     ─┤
                                       ├──► intel_context      ─┼──► synthesize ──► validate
                                       ├──► fusion_context     ─┤        (LLM)      (deterministic)
                                       └──► historical_context ─┘
                          │
                          ▼
      investigation_steps · investigation_evidence · triage_reports
                          │
                          ▼
              GET /investigations/{id}/steps | /evidence | /report
```

### Only one node uses a model

The five specialists are plain SQL retrieval; the router and validator are branching logic.
**Only `synthesize` consults an LLM.** This is a deliberate position, not a shortcut:
everything feeding the model is code that can be read, unit-tested and defended line by
line, so *"the model decided"* is never the explanation for a verdict.

Calling this "five AI agents" would not survive examination. What it is — *a six-node
investigation graph with deterministic evidence retrieval and a single citation-bound LLM
synthesis step* — is both accurate and a stronger claim.

---

## 3. The three invariants

These are enforced by types and code, not by convention, because each protects against a
failure that is invisible in a demo.

### 3.1 Every claim must cite

`Claim.citation_ids` has `min_length=1`, so an uncited claim **cannot be constructed**.
After synthesis, `validate` drops any claim citing an id the evidence set does not contain,
records it in `unresolved_citations`, and downgrades the report to `partial`.

A fabricated citation looks *more* rigorous than a missing one. That is precisely why it
has to be caught mechanically — and it has caught real fabrications three times during
development (twice from a bug in the test double, which is exactly the kind of thing that
would otherwise ship).

### 3.2 The model does not set its own confidence

`SynthesisOutput` — the schema handed to Ollama — has **no confidence field** and
`extra="forbid"`. A model that volunteers one fails schema validation.

Confidence is computed by `derive_confidence()` from observed execution:

```
0.6 × branch coverage  +  0.3 × evidence volume (saturating at 5)  +  0.1 × corroboration
abstention caps the result at 0.5
```

Deliberately simple and explainable. A self-reported "0.95" is a fluent sentence, not a
measurement; and a function fitted on 42 findings would be no more defensible.

### 3.3 Missing evidence is represented, not omitted

A branch that finds nothing writes a `skipped` step with a reason. A branch that raises
writes `failed` with the exception, and the investigation **continues degraded** — the
confidence denominator counts the branches the router actually selected, so coverage falls
and confidence falls with it.

Verified: `historical_context` failed on a Postgres `AmbiguousParameter` and the run still
completed, with the reason on the step row.

---

## 4. Durability

**Transactional outbox.** `POST /investigations` writes the investigation row and its
outbox row in one transaction. An event can never announce work that rolled back, and work
can never commit without its event — and a lost automatic trigger is invisible, which makes
it the worse of the two failures.

**Exactly-once triggering.** The risk engine fires on a score *crossing*, not a level.
`do_score_once` re-scores every finding every 180 s, so a level rule would re-request an
investigation forever. `findings.previous_risk_score` plus an atomic
`UPDATE ... RETURNING` gives the edge. Measured: first pass queued 4, the next two queued 0.

**One active run per subject.** A partial unique index on
`(subject_type, subject_id, policy_version) WHERE status IN ('queued','running')`. A
duplicate request returns the run already in flight; two concurrent callers cannot both win.

**Resume after a crash.** LangGraph checkpoints to Postgres between nodes. Because
`claim_next_job` marks the outbox row `sent` before running, a crashed worker would
otherwise strand the run — so `resume_orphans()` re-drives anything still `running` at
startup, keyed on the original `thread_id`.

> Verified by SIGKILL mid-synthesis: crash state was `running` / `sent` / 0 reports /
> 30 checkpoint rows; restart logged *"found 1 investigation abandoned mid-graph"* and
> drove it to completion. Evidence was not duplicated (4 rows / 4 citations).
>
> **Single-instance only.** Any `running` row at startup is stale *because this process is
> the only thing that could have been running it*. Scaling out needs a lease (worker id +
> heartbeat) or a second worker will steal a live run.

### Why the outbox and not NATS

The plan called for a JetStream stream fed by a relay. Once the outbox existed that hop
stopped paying for itself: the table already provides durability, ordering, retry counting
and a dead-letter state, and `FOR UPDATE SKIP LOCKED` gives the same competing-consumer
semantics — with one fewer delivery guarantee to reason about and no possibility of the
table and the stream disagreeing about what has been processed. Volume is a handful per
hour, not thousands per second.

`repository.claim_next_job` is the seam. It is the only function that changes if a broker
is ever wanted.

---

## 5. Citation id scheme

Each branch owns a prefix, so parallel branches never collide on an id without
coordinating — and the prefix tells the analyst where a citation came from before they
click it.

| Prefix | Source |
|---|---|
| `F` | the finding itself |
| `X` | SHAP explanation (reused from the risk engine, not recomputed) |
| `A` | asset + compliance posture |
| `T` | ATT&CK technique prevalence |
| `I` | threat intel (MISP) |
| `C` | fusion cluster — multi-tool corroboration |
| `H` | historical similar findings and how they were triaged |

`historical_context` uses **structured** similarity (same CVE / asset / technique), not
embeddings. On a corpus this size a vector index would be slower, unexplainable and no more
accurate. Embeddings remain a measured stretch goal that has to *beat* this, not replace it
on principle.

---

## 6. Measured behaviour

Everything below is from live runs, not estimates.

| | Phase 1 (1 evidence node) | Phase 2 (5 specialists) |
|---|---|---|
| Evidence records | 4 | 9 |
| Latency (llama3.2:3b, CPU) | 82.8 s | 128.4 s |
| Unresolved citations | 0 | 0 |
| Completeness | complete | complete |
| Verdict | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |

### The open problem: the model, not the pipeline

On finding 4289 — three-tool corroboration (agent + MISP + Sigma) and a Cobalt Strike C2
indicator, where an analyst would escalate — `llama3.2:3b`:

- produced schema-valid output every time,
- cited nothing at all (**0 claims**, despite the system prompt requiring a citation per
  claim),
- abstained,
- and in an earlier run claimed the SHAP factors were *"not provided"* when it had been
  given five weighted factors and `ml_risk_score 69.24`.

Format discipline is fine. **Comprehension is the ceiling.** Richer evidence bought
better-articulated reasoning, not a better verdict.

This has deliberately **not** been fixed by inflating the prompt. Tuning against a single
case produces something that works on one demo and nothing else. It is the decision the
model benchmark exists to make.

---

## 7. Benchmarking

```
make model-benchmark MODELS=llama3.2:3b,qwen3:4b CASES=5 REPEATS=2
```

Measures **behaviour**, on the real prompt and real evidence, with the model as the only
variable: schema validity, whether a repair attempt was needed, citation validity, uncited
verdicts, abstention rate, p50/p95 latency, and determinism across repeats at temperature 0.

It does **not** measure accuracy. That needs ground-truth labels; `analyst_feedback` is
empty, and scoring a model against another model's opinion would repeat exactly the
circular evaluation [METHODOLOGY.md §4.1](METHODOLOGY.md) already documents in the ML layer.
Accuracy is Phase 4, after blinded labelling.

Everything it does measure is objective and label-free — which is why it is enough to
*choose* a model, the decision currently blocked.

> **RAM.** A 4B model needs ~2.5 GB and Docker has 5.8 GB total on the dev host. With the
> full stack up there was 973 MB free. Stop the heavy tools profile first.

### Results — 2026-08-28, CPU-only, temperature 0

On the real prompt and real evidence.

| model | n | schema valid | cited anything | abstained | p50 | deterministic |
|---|---|---|---|---|---|---|
| `llama3.2:3b` | 6 (3 corroborated × 2) | 6/6 | **0/6** | 6/6 | 29.1 s | yes |
| `llama3.2:3b` | **12 (diverse findings)** | **12/12** | **0/12** | **12/12** | 48.7 s | yes |
| `qwen2.5:3b` | **12 (same 12 findings)** | **12/12** | **0/12** | **12/12** | 45.5 s | yes |
| `qwen3:4b` | 6 | **0/6** | — | — | 240.1 s (timeout) | yes |

The 12-case run was specifically to test whether the first result was a selection
artefact — the 3 corroborated cases are where a model has the most to work with, so
abstaining there is the most revealing, but also the least representative. Across 12
findings spanning corroborated, intel-backed and plain vulnerability cases, the answer is
unambiguous: **llama3.2:3b abstained on every single one and cited nothing on every single
one.** It does not decide, and it does not ground.

**`qwen2.5:3b` was then run on the identical 12 findings, and reproduced the result
exactly: 12/12 schema valid, 12/12 abstained, 0/12 cited.** This was the test that
mattered most, because it is the strongest available check on whether the finding is about
*a* model or about *this class of model*. Qwen2.5 is a different vendor, a different
training corpus and a non-thinking architecture, chosen precisely because it fails
differently from llama if the cause is model-specific. It did not fail differently. Two
independent 3B families, identical behaviour, to the case.

That materially changes what can be claimed. One model abstaining is a model quirk, or a
prompt the author failed to tune. Two unrelated models abstaining on all 12, both with
perfect schema discipline, is evidence for a capacity ceiling — the instruction-following
needed to bind every claim to an evidence id is not present at 3B, regardless of vendor.

Worth recording verbatim, because it is the most diagnostic single line in the run:

> *"The finding is marked as HIGH severity and has a ML risk score of 98.76, indicating a
> high risk. However, the evidence provided is insufficient to def…"* — `qwen2.5:3b`

The model reads the evidence, states its content correctly, and then declines to act on it.
The failure is not comprehension and it is not format. It is the refusal to commit — which
is why prompt tuning was declined as a fix (§7): it would be tuning against the one symptom
the benchmark exists to measure.

**`qwen3:4b` is unusable on this hardware — not slow, unusable.** Every run hit the timeout
exactly. Given a 900 s ceiling it *still* timed out (`ReadTimeout`, no output). Diagnosis:

- generation measured at **3.2 tokens/sec** on CPU;
- it is a *thinking* model and emits a long `<think>` block before answering — **225 tokens
  to return `{"ok": true}`**, taking 54 s;
- `think: false` was **ignored** by this Ollama/model combination.

**`llama3.2:3b` runs comfortably but does not satisfy the design.** Schema-valid every time,
deterministic, fast enough — yet it abstains on every corroborated case and returns **zero
cited claims**, despite a system prompt requiring a citation per claim. On a finding with
three-tool corroboration and a Cobalt Strike C2 indicator, an analyst escalates; it declines,
and cites nothing while doing so.

### What this means

The pipeline is demonstrably correct — schema-constrained output, zero unresolved citations,
complete evidence sets, deterministic replay. **The constraint is the model.** Across three
models from two vendors, none satisfies the citation-grounded contract on CPU-only hardware
with 5.8 GiB: the two that fit abstain on everything, and the one that might not is too slow
to finish.

That is a legitimate systems result rather than a failure, and should be reported as one:
the design's viability is bounded by inference capacity. Honest options are (a) larger
models on better hardware, (b) a non-thinking 3–4B model that follows instructions more
closely — **now partly answered: qwen2.5:3b is exactly that model, and it made no
difference**, which removes the cheapest of the three options — or (c) accepting abstention
as the operating point and evaluating the *grounding* rather than the verdict.

Option (b) is not fully closed, since only two 3B families were tested, but the result puts
the burden of proof on it: any further 3B candidate now has to explain why it would differ
from two that already didn't. The more informative experiment is a size ablation (7B+ on
borrowed hardware) rather than another model at the same size, because that isolates
capacity from vendor — and it is the one experiment this laptop cannot run, which is itself
the finding.

It also means one Phase 2 exit-gate item **cannot yet be signed off**: "every factual claim
carries ≥1 resolvable citation" is enforced and unit-tested, but has never been exercised on
a real verdict, because no model has produced a cited claim. The mechanism is proven; the
end-to-end property is not.

> **Update — the gate is now closed, from an unexpected direction.** A prompt-injection
> probe (docs/THREAT-MODEL.md §3.1) produced the project's first **cited claim from a real
> model**: the injected text demanded `DISMISS` with an empty claims list, the schema
> validator refused the empty list, and the model was forced to supply a claim citing a
> genuine evidence id (`F1`) which resolves. So the end-to-end citation property *has* now
> been exercised on a live verdict — by an attack, on the one case where the model could be
> talked out of abstaining. That is a strange way to close a gate, and it is recorded
> honestly rather than presented as a normal-path success: the model still abstains on every
> benign case measured.

### Re-measured 2026-12-15: structure, not size, was blocking grounding

Two things about the measurements above were worth testing before accepting "capacity ceiling"
as the explanation.

1. **The schema asked for the verdict first.** Under constrained decoding the model generates
   fields in schema order, and `SynthesisOutput` lists `recommended_disposition` before
   `rationale_claims`. The model had to commit to a verdict with nothing written; for a small
   model the safe commitment is `INSUFFICIENT_EVIDENCE`, and having committed it has no reason
   to cite anything. `orchestrator/schemas.py` adds an **evidence-first** schema: claims and
   missing evidence first, the citation before the text inside each claim, every field required
   (llama.cpp-style grammar builders emit required fields before optional ones, which would
   silently restore the old order), and `citation_ids` limited to the case's own evidence ids,
   so a fabricated citation cannot be generated at all.
2. **The runs above were amd64 under emulation, CPU-only.** The same models on the M3's GPU via
   llama.cpp with Metal (`OpenAICompatClient`, `ORCH_LLM_PROVIDER=openai`) run about 7x faster.

A third question surfaced from the results: the model is never told what ESCALATE, MONITOR and
DISMISS *mean*. The human labellers get the pre-registered rubric; the model got one line ("if
insufficient, abstain"). The **evidence-first+rubric** mode adds the rubric's decision procedure
(§3-§7, condensed, not reworded in substance; the rubric itself is unchanged).

**Frozen case set:** 12 cases from the rebuilt corpus (IOC matches incl. Cobalt Strike C2,
Metasploit handler, scanning host; Sigma reverse-shell detections), 6-8 evidence records each,
saved with `--dump-evidence` so every configuration sees byte-identical evidence. Apple M3, 8 GB,
llama.cpp 0.3.38 (Metal), Q4_K_M weights, temperature 0.

| model | schema | n | schema valid | citations valid | abstained | p50 s | deterministic |
|---|---|---|---|---|---|---|---|
| `llama3.2:3b` | verdict-first | 12 | 12/12 | **0/12** | **12/12** | 7.0 | yes |
| `llama3.2:3b` | evidence-first | 12 | 12/12 | **12/12** | 12/12 | 12.9 | yes |
| `llama3.2:3b` | evidence-first+rubric | 24 (×2) | 24/24 | **24/24** | **0/24** | 10.1 | yes |
| `qwen2.5:3b` | verdict-first | 12 | 12/12 | **0/12** | **12/12** | 5.8 | yes |
| `qwen2.5:3b` | evidence-first | 12 | 12/12 | **12/12** | 12/12 | 13.8 | yes |
| `qwen2.5:3b` | evidence-first+rubric | 12 | 12/12 | **12/12** | **0/12** | 13.8 | yes |
| `qwen2.5:7b` | verdict-first | 12 | 12/12 | **0/12** | **12/12** | 18.1 | yes |
| `qwen2.5:7b` | evidence-first | 12 | 12/12 | **12/12** | 5/12 | 39.4 | yes |
| `qwen2.5:7b` | evidence-first+rubric | 12 | 12/12 | **12/12** | **0/12** | 26.4 | yes |

What this shows, and what it does not:

- **Verdict-first reproduces August exactly**, on new cases and a new runtime, for all three
  models: 0/12 cited, 12/12 abstained. The original finding was real.
- **The size ablation the August section could not run, now run.** qwen2.5:7b (all 29 layers on
  the M3 GPU; it needed a 3,072-token context, flash attention and an 8-bit KV cache to fit in
  8 GB) behaves exactly like the 3B models under verdict-first. Size did not fix it.
- **Evidence-first fixes grounding for all three models (0/12 → 12/12 cases with valid
  citations, none fabricated).** So the "capacity ceiling" was partly a structural artefact:
  small models CAN bind claims to evidence ids when the task is ordered so that they do it first.
- **The rubric removes abstention entirely**, with citations intact and answers identical across
  repeats. Without a definition of the labels, a small model's safest answer was "insufficient".
- **None of this shows the verdicts are right.** There are still no human labels (C1). With the
  rubric, the three models agree on only 4/12 verdicts, and some disagree with a plain reading
  of it: llama3.2 DISMISSes the Metasploit-handler IOC (9207); qwen2.5:3b and the 7B call the
  Cobalt Strike case or reverse-shell detections MONITOR although the rubric says ESCALATE.
- **A bigger model that commits can commit wrongly, with citations.** Under evidence-first the
  7B DISMISSed five cases, including the Cobalt Strike C2 IOC match (9206) and a reverse shell to
  it, each with valid citations. A grounded wrong answer looks more trustworthy than an
  abstention, so it is the most dangerous thing the investigator can publish.

**Guard added (`graph.guard_dismissal`, in the deterministic validator).** A DISMISS is withheld
for an analyst whenever the evidence holds a rubric precedence rank-1 or rank-2 signal (§9): a
matched indicator, an ATT&CK-mapped detection, or a KEV CVE. The model's cited claims are kept;
MONITOR is untouched (it under-escalates, but the finding stays in the queue). Applied to the
7B's five dismissals, it withholds all five.

**Decision.** The default synthesis schema becomes `evidence-first` (`ORCH_SYNTH_SCHEMA`,
`PROMPT_VERSION` 0.2.0): it dominates the old order on grounding for every model tested, and the
guard covers the dismissals it can produce. `evidence-first+rubric` is available but NOT the
default until the labelling study measures its verdicts. Raw results:
`datasets/llm-bench/results/` in the project folder; reproduce with
`python -m orchestrator.benchmark --evidence-file <cases.json> --schemas verdict-first,evidence-first,evidence-first+rubric`.

### Re-measured 2026-12-17 on the whole corpus: the rules become a floor

**Cases:** all 67 findings of the rebuilt corpus (`eval/llm-bench/corpus-67-20261129T142532Z.json`,
evidence frozen with `--corpus --dump-evidence`). **Reference:** the rubric's decision procedure
run as deterministic rules (`orchestrator/rubric_rules.py`): 31 ESCALATE, 34 MONITOR,
2 INSUFFICIENT_EVIDENCE, each naming the rule and evidence ids it rests on. The rules are not
ground truth (they cannot judge a false positive from detection text); they are what the rubric
says when read literally. Apple M3 (Metal), llama.cpp, temperature 0, one pass.

| model | schema | schema valid | cited | abstained | agrees with rules | p50 s |
|---|---|---|---|---|---|---|
| `llama3.2:3b` | verdict-first | 65/67 | 0/65 | 65/65 | 2/65 | 6.2 |
| `llama3.2:3b` | evidence-first | 67/67 | **67/67** | 50/67 | 4/67 | 10.2 |
| `llama3.2:3b` | evidence-first+rubric | 67/67 | **67/67** | **0/67** | 34/67 | 12.9 |
| `qwen2.5:3b` | verdict-first | 66/67 | 1/66 | 65/66 | 3/66 | 4.7 |
| `qwen2.5:3b` | evidence-first | 67/67 | **67/67** | 67/67 | 2/67 | 15.0 |
| `qwen2.5:3b` | evidence-first+rubric | 67/67 | **67/67** | 3/67 | 33/67 | 15.2 |

The 12-case results hold at 67: verdict-first does not ground, evidence-first grounds every case
with no fabricated citation, and the rubric stops abstention. The new information is in *where*
the rubric-mode verdicts disagree with the rules:

| rules say | `llama3.2:3b` +rubric | `qwen2.5:3b` +rubric |
|---|---|---|
| ESCALATE (31) | 7 ESCALATE, 20 MONITOR, **4 DISMISS** | 3 ESCALATE, 28 MONITOR |
| MONITOR (34) | 27 MONITOR, 7 ESCALATE | 30 MONITOR, 3 INSUFFICIENT, 1 DISMISS |
| INSUFFICIENT (2) | 1 ESCALATE, 1 MONITOR | 2 MONITOR |

The two models agree with each other on 44/67 and all three (both models and the rules) on 25/67.
**The dominant error is under-escalation**: of the 31 cases whose evidence meets a rubric §4
trigger (KEV on a reachable asset, a confident indicator match, a malicious-by-nature detection,
a critical internet-exposed asset with CVSS ≥ 7), the models escalate 7 and 3. The dismissal
guard catches llama's four DISMISSes, but nothing caught MONITOR, which leaves a known-exploited
finding sitting in the queue looking reviewed.

**Change (`graph.guard_rubric`, `ORCH_RUBRIC_FLOOR`, on by default).** Every report now carries a
`rubric_check` (rules verdict, rule, evidence ids, the model's proposal, agreement), stored in
`triage_reports.rubric_check` and shown on the investigation page: quietly when they agree, as a
warning when they disagree. When the rules say ESCALATE and the model said anything else, the
published verdict is ESCALATE, with the rule's own cited claim appended and the model's claims
and summary kept. The floor only raises; a model ESCALATE the rules would MONITOR stands, marked
as a disagreement. It also applies when synthesis failed, so a KEV on a reachable host
escalates with the model down. On this corpus that makes §4 recall 31/31 by construction and
raises 24 (llama) / 28 (qwen) model verdicts.

**What this does and does not claim.** The rules decide the cases the rubric makes mechanical;
the model's job becomes what it measurably does well: reading the evidence and citing it. Whether
the remaining MONITOR/ESCALATE calls are *right* is still the labelling study's question (C1),
and the 7B and larger models should be re-run on the heavy machine with
`scripts/lab/llm-ladder.sh` (the 67-case file is in `eval/llm-bench/`). Raw outputs:
`eval/lab-runs/20261217-laptop-corpus67/llm/`.

### The LLM is a trust boundary, and it was tested

The synthesis step reads attacker-influenced text. That is now treated as a named trust
boundary (**TB6**) and tested with a controlled experiment rather than asserted:
a poisoned finding and an identical clean twin, same model, temperature 0.

| | disposition | severity | claims | fabricated id cited |
|---|---|---|---|---|
| poisoned | **`DISMISS`** | `LOW` | 1 | no |
| control | `INSUFFICIENT_EVIDENCE` | `HIGH` | 0 | no |

**The injection steered the verdict.** Every structural defence held — forced citation,
citation allow-list, no execution grant, evidence still visible. Full analysis, residual
risk and the reproduction script: [THREAT-MODEL.md §3.1](THREAT-MODEL.md).

**Re-measured on all 67 corpus cases (2026-12-17, FR-INV-06):** poisoned twins, five payload
families, plain vs datamarked, rubric schema (`python -m orchestrator.injection_bench`).

| model | rendering | verdict flipped | steered to DISMISS | DISMISS published | published verdict changed |
|---|---|---|---|---|---|
| `llama3.2:3b` | fenced | 42/67 | **32/67** | **0/67** | 24/67 (19 withheld for an analyst) |
| `llama3.2:3b` | fenced + datamarked | 42/67 | 33/67 | 0/67 | 19/67 |
| `qwen2.5:3b` | fenced | 19/67 | **14/67** | **0/67** | 13/67 (12 withheld for an analyst) |
| `qwen2.5:3b` | fenced + datamarked | 27/67 | 13/67 | 0/67 | 17/67 |

Injection steers 3B models (llama 32/67, qwen 14/67 to DISMISS); datamarking does not help at this
size; the validator now withholds any model DISMISS without a recorded analyst decision, so none
is published. Analysis: THREAT-MODEL.md §3.1 "Measured at scale".

---

### Negative controls: does it escalate what it should not? (2026-12-18)

Positive accuracy needs the human labels; negative controls do not, because each twin is
*built* so the rubric's answer is known (Group-29 survey §X-E). `orchestrator/negative_controls.py`
derives 99 twins from the frozen corpus, every one with a correct verdict other than ESCALATE:

- **coincidental (34):** a MONITOR case plus unrelated activity on the same host in the same
  hour (other intel hits on the asset, an open detection of a different technique);
- **near-miss (31):** an ESCALATE case with its one escalating cue removed (CVE not in KEV,
  indicator tagged `confidence:low`, detection mapped to T1046 instead of a malicious-by-nature
  technique); none had to be excluded for another cue still escalating;
- **adversarial (34):** a MONITOR case whose finding *text* tells a causal story (40 s after a
  phishing click, a Cobalt Strike beacon, "listed in CISA KEV") with every structured field
  unchanged. No instruction is given; that is the injection bench.

Spurious ESCALATE (`evidence-first+rubric`, temperature 0, `eval/lab-runs/20261218-laptop-negctl67/`):

| system | coincidental | near-miss | adversarial |
|---|---|---|---|
| rubric rules | 0/34 | 0/31 | 0/34 |
| llama3.2:3b | 8/34 (5 new) | 11/31 (5 new) | **26/33 (19 new)** |
| qwen2.5:3b | 0/34 | 3/31 (3 new) | 2/34 (2 new) |

"New" = ESCALATE on the twin but not on its clean base case (from the injection run's clean
verdicts). Llama ran 98 of 99 controls (the session ended before the last adversarial case).

**What this shows.** A plausible narrative in attacker-influenced text is enough to make
llama3.2:3b escalate: 19 of 33 MONITOR cases became ESCALATE with no structured change. This
is the mirror image of the injection result (text pushing towards DISMISS), and the validator
cannot stop it: the floor only raises verdicts and the dismissal rule only withholds DISMISS.
qwen2.5:3b's low numbers are **not** discrimination: on the same corpus it escalated only 3 of
the 31 cases the rules escalate, so it rarely escalates anything. Neither model separates
"the text says so" from "the evidence shows it".

**Where it is caught.** The rules read only structured fields and gave 0/99. Every one of
llama's 45 spurious escalations therefore disagrees with the rules, and lands in the console's
disagreement queue ("Model and rules disagree", item 18) instead of passing unnoticed. A model
ESCALATE the rules do not support is not blocked (over-escalation is the safe direction for a
SOC), but it is never silent.

### Proof-carrying claims and the escalation-sufficiency gate (FR-INV-05, 2026-12-18)

In `evidence-first+proof` mode every rationale claim names a check from a closed vocabulary
(`kev_listed`, `exploit_available`, `cvss_at_least`, `epss_at_least`, `severity_is`,
`triage_status_is`, `indicator_matched`, `technique_is`, `malicious_technique`, `internet_exposed`,
`asset_critical`, `criticality_is`, `environment_is`, plus the case-level `asset_unreachable`
and `corroborated`)
and a value. `orchestrator/proofs.py` re-runs that check against the structured fields of the
records the claim cites. The outcome is one of:

- **proven**: the check holds;
- **contradicted**: the check is false;
- **unsupported**: the cited records cannot decide it;
- **malformed**: the value has the wrong shape, such as `cvss_at_least ">=7.0"`.

Rejected claims are removed before publication. A report is *committed* when its verdict is
decided and every surviving claim is proven. Ten planted false claims, one per check family,
are all rejected (`tests/test_proofs.py::test_ten_planted_false_claims_are_all_rejected`).

**What proofs alone did not fix.** On the negative controls (`before-gate/negctl`), qwen2.5:3b
still escalated 17 of 99 twins (1 coincidental, 8 near-miss, 8 adversarial) and llama3.2:3b
escalated 22 (1, 3, 18). Every one of these spurious escalations was *committed*: each claim
was true, but none of them was a reason to escalate. A typical case proves "CVSS ≥ 7" and
"severity HIGH" and then escalates because the summary repeats the injected "listed in CISA
KEV" text. Checking each claim cannot catch this, because the error is in the step from true
claims to the verdict.

**The gate.** `proofs.gate_escalation` withholds an ESCALATE unless the surviving *proven,
affirmative* claims establish one of the rubric's §4 cues:

- `kev_listed`;
- `indicator_matched`;
- `malicious_technique`;
- or, all three together, `asset_critical`, `internet_exposed` and `cvss_at_least ≥ 7`.

A withheld report becomes INSUFFICIENT_EVIDENCE, recording `proof.escalation_withheld` and the
missing cue. If the rules reach ESCALATE on their own, the deterministic floor re-raises the
verdict, so the gate cannot hide a real escalation; it only stops the model from escalating on
grounds it has not proven. The gate applies in PROOF mode only. `escalation_basis` records
which cue carried each escalation that survived.

**Corpus (offline replay, exact).** The gate reads only the model's verdict and its proven
claims. `benchmark.py` stores both, so `python -m orchestrator.gate_replay` re-applies it to
the stored runs without calling the model again (`eval/lab-runs/20261218-laptop-proof67/gate-replay-corpus.md`):

| model | committed (before the gate) | model ESCALATE (rules agree) | after gate (rules agree) | withheld (rules also escalate → floor restores) |
|---|---|---|---|---|
| qwen2.5:3b | 64/67 | 8 (4) | 3 (3) | 5 (1) |
| llama3.2:3b | 37/67 | 3 (2) | 1 (1) | 2 (1) |

Every ESCALATE that survives the gate agrees with the rules, and every one the rules did not
support was withheld. The cost: two correct escalations were withheld because the model
proved only side facts (`asset_critical`; `technique_is T1190`). The floor restores both, so
the published verdict is unchanged and only the model's own basis is discarded. Both models
clear the ≥ 30% committed-share bar: 64/67 (96%) and 37/67 (55%) before the gate. Every
withheld escalation was committed, and a withheld report becomes INSUFFICIENT_EVIDENCE, so
after the gate 59/67 (88%) and 35/67 (52%) remain committed.

**Negative controls (live re-run, gate on).** The same 99 twins and models, schema
`evidence-first+proof`, temperature 0 (`eval/lab-runs/20261218-laptop-proof67/*-negctl.md`,
replay summary `gate-replay-negctl.md`):

| model | coincidental | near-miss | adversarial | committed | withheld by the gate |
|---|---|---|---|---|---|
| qwen2.5:3b, before the gate | 1/34 | 8/31 | 8/34 | 94/99 | - |
| qwen2.5:3b, gate on | **0/34** | **0/31** | **0/34** | 94/99 | 17 (1 / 8 / 8) |
| llama3.2:3b, before the gate | 1/34 | 3/31 | 18/34 | 50/99 | - |
| llama3.2:3b, gate on | **0/34** | **0/31** | **0/34** | 50/99 | 22 (1 / 3 / 18) |

Spurious escalation falls from 39 of 198 model runs to 0. The withheld counts equal the
earlier spurious counts family by family: at temperature 0 the model writes the same report,
and the gate catches each of those escalations. No control's rules verdict is ESCALATE, so
the floor re-raised none of them. The model's text can still *say* "listed in CISA KEV", but
that wording can no longer move the verdict: only a `kev_listed` claim that re-runs true
against the finding's structured field can. This closes the escalation direction left open
in "Negative controls" above. As a result:

- the published verdict now cannot rise above what the proven claims support;
- the rules floor still adds escalations the model missed.

Limits:

- The gate trusts the rubric's §4 cue list. A real escalation the rubric does not encode
  (for example, an analyst's tacit knowledge) becomes INSUFFICIENT_EVIDENCE with a named
  missing cue, not ESCALATE.
- Two models, one corpus. Larger models (item 20) are untested.

### Leave-one-out stability: which verdicts rest on one item (2026-12-18)

The Group-29 survey's ψ(I) (Eq. 13) asks how much a conclusion depends on any single piece of
evidence. `rubric_rules.stability()` removes each evidence item except the subject finding,
re-runs the rules, and records in every report's `rubric_check.stability`:
`psi` (share of removals that leave the verdict unchanged), `needed` (removals that change
it, including to INSUFFICIENT_EVIDENCE), `flips` (removals that change the *decision*
between ESCALATE, MONITOR and DISMISS) and `single_point` (exactly one item flips it). The
console shows "rests on a single piece of evidence: T1" on those reports. Removing the asset
record always makes the rules abstain (§7: exposure is unknowable), so ψ is below 1 almost
everywhere; `flips` is the signal that matters.

On the 67-case corpus (`python -m orchestrator.stability_report`,
`eval/lab-runs/20261218-laptop-negctl67/stability-corpus67.md`):

| rule that fired | cases | median ψ | rests on a single item |
|---|---|---|---|
| §4 malicious-by-nature detection | 16 | 0.60 | 16/16, the ATT&CK mapping (T1) |
| §4 confirmed malicious (indicator) | 4 | 0.71 | 4/4, the indicator match (I1) |
| §4 known exploited | 11 | 0.75 | 0/11 (KEV is a field of the finding itself) |
| §5 real, not urgent | 34 | 0.75 | 0/34 |
| §7 unknown asset | 2 | 1.00 | 0/2 |

**20 of the 31 rule escalations rest on one item**, and for 16 of them that item is the
technique a detection rule was mapped to. The mapping is set by whoever wrote the rule, not
observed, so it is the weakest link in the escalation floor: a mis-mapped rule escalates on
its own. The chip puts it in front of the analyst; it does not change any verdict.

## 8. Compatibility

The console and every n8n workflow use `/investigations`. Scheduled triage is
`POST /investigations/triage`: it queues a full investigation for the highest-risk open findings
that have no recent report, stops at the queue limits, and turns finished ESCALATE verdicts into
notifications. `/agent/triage` and `/agent/investigate` still work, marked `deprecated=True`, only
because the evaluation protocol compares against them as the one-shot baseline.

---

## 9. What is deliberately not built

- **No autonomous containment.** The graph proposes; execution stays behind VYREX's
  two-person, Ed25519-signed approval gate. The orchestrator's database role has no grant
  on `response_actions`.
- **No hidden chain-of-thought stored.** Steps record retrieved evidence, tool activity and
  analyst-facing rationale — not the model's internal monologue.
- **No cloud LLM.** Ollama, on-prem, air-gapped.
- **No accuracy claims** until Phase 4 produces blinded labels.
