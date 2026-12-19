# Nuclei → verified Suricata rules (innovation D2)

For many exploited CVEs the community publishes a **Nuclei template** (how to probe for the flaw)
long before a network detection rule exists, and sometimes no rule ever appears. VYREX compiles
those templates into Suricata rules. **It offers a rule only after an automatic proof** that the
rule fires on the attack and stays silent on benign traffic.

## Pipeline (`tools/nuclei2suricata/`, `make d2-verify`, `make d2-offer`, `make deploy-generated-rules`)

**1. Queue (from D3).** CISA KEV CVEs that have a Nuclei template and **no enabled ET Open or
SigmaHQ rule**: 182 of 1,810 on 2026-12-02.

**2. Compiler (`compile.py`).** Each HTTP request becomes one rule built only from the request's
literal parts:

| Request part | Suricata buffer |
|---|---|
| Method | `http.method` |
| Path, byte-exact | `http.uri.raw` |
| Distinctive headers | `http.header` |
| Payload | `http.request_body` |

- Anything inside `{{…}}` (random strings, callback hosts, variables) changes per run and is
  never matched.
- Each content is capped at 64 bytes.
- A request with nothing distinctive left (for example `GET /` followed by a response check) is
  **rejected**, with the reason.
- Non-HTTP templates (code, JavaScript, raw TCP) are **unsupported** for now.

**3. Harness (`harness.py`).**
- **Attack test.** The **real Nuclei binary** (v3.11.1) fires each template at a catch-all dummy
  server, on its own port, while tcpdump captures. Suricata 7 replays the capture with every
  candidate rule. A rule passes only if it alerts on **its own template's** port.
  - Templates Nuclei sends nothing for are sent instead by VYREX's renderer (`render.py`) on a
    separate port range, and reported separately. These are templates that need an
    out-of-band callback, or whose later requests wait for a real server's answer.
- **Benign test.** Suricata replays every benign capture with the rules that passed. Any alert
  removes the rule.

**4. Offer and deploy.**
- Verified rules are imported as *offered* (`/detections/generated`, Console → Detections).
- **Deployment needs two different analysts; the importer cannot approve**, which is enforced
  in one atomic UPDATE.
- `make deploy-generated-rules` writes the approved set to
  `tools/suricata/rules/vyrex-generated.rules`, the folder Suricata loads.
- The next detections sync marks those CVEs **deployed** in the blind-spot view (D3). Until
  then, the view shows "verified rule offered (D2)".

## Result (2026-12-02, `eval/results/d2-20261202/`)

| | |
|---|---|
| KEV CVEs with a Nuclei template but **no** ET Open / SigmaHQ rule | **182** of 1,810 (10.1%) |
| Templates compiled / rejected (nothing distinctive) / unsupported (not HTTP) | 149 / 15 / 18 |
| Candidate rules · rules Suricata could not parse | 267 · **0** |
| Rules that fired on their own template's traffic | 187 (155 fired by Nuclei itself, the rest by the renderer) |
| Benign traffic replayed | **1.15 GB**: 1.14 GB of the VYREX lab's own plain-HTTP traffic during a 20-minute read-only crawl (10,629 requests) and every service's background traffic, plus 3.8 MB of real internet HTTP (Debian mirrors, plain-HTTP sites) |
| Rules that alerted on benign traffic | **1** (`GET /status`, 415 alerts), removed |
| **Verified rules** | **186**, covering **134 of the 182 CVEs (73.6%)** |
| Rules matching an exploit-like payload / only a vulnerable endpoint | 97 (70 CVEs) / 89 (74 CVEs) |

**Headline.** 10.1% of KEV CVEs have a Nuclei template but no ET Open rule. The compiler produced
verified rules for 73.6% of them, with 0 false alerts from the offered rules on 1.15 GB of benign
traffic. One candidate rule alerted on benign traffic, and the harness removed it.

**Demo (`bash tools/nuclei2suricata/demo.sh`).**
- CVE-2026-90436 (Apache Axis) was added to KEV on 2026-11-18 and has no ET Open rule.
- The recorded probe (`tools/sensors/data/d2-demo-CVE-2026-90436.pcap`) is replayed through
  Suricata with the generated rule. The alert fires: `GET /services/Version?method=getVersion`.

**Bugs the harness caught in its own pipeline, each fixed and recorded.**
- Nuclei read its standard input inside the firing loop, which swallowed the target list.
- Multi-kilobyte contents broke Suricata's parser and failed to match across body chunks. This
  led to the 64-byte cap.
- Suricata appends to an existing log, so a re-run read the previous run's errors. Every replay
  now has its own output folder.
- The benign test removed a generic rule (`/status`). This is the point of the harness.

**Run-to-run variation.** Two full runs gave 186 verified rules each (133 and 134 CVEs). The
first run also misreported one invalid rule because of the stale-log bug. The split between
Nuclei and the renderer moves by a few templates between runs (22 and 25 rendered).

## Rule robustness: the same attack, written differently (FR-DET-03, 2026-12-18)

Firing on its own template's probe is necessary, not sufficient. `variants.py` rebuilds each
verified rule's attack request from the rule's own literals (a **baseline** that must fire, as
a control) and sends rewrites that a web server treats as the **same request** but that change
bytes *inside* a literal the rule matches: a percent-encoded character, `/./`, a doubled slash,
an extra parameter put first, two parameters swapped, `%xx` hex case, `+` for `%20`, a chunked
body split inside the literal, form-encoding, XML/JSON whitespace and quoting, lower-cased
header names, no space after a header colon. A rewrite that leaves every literal on the wire
unchanged is dropped: it would pass without testing anything (an earlier draft had two such
families, HTTP/1.0 and a leading `/./`, and every rule "passed" them). A testable rule that
fires on **none** of its ≥ 3 variants is **unproven**.

Same 948 requests (728 of them variants, 14 rewrite families) against both rule sets (`variants.py --plan-rules`; `eval/results/d3var-20261218/`):

| | rules as shipped (`http.uri.raw`, whole literals) | rules recompiled (normalised URI, split query) |
|---|---|---|
| variants that still fired | 97 / 728 (**13%**) | 563 / 728 (**77%**) |
| too-few-variants (fewer than 3 rewrites apply; not judged) | 23 of 186 | 23 of 186 |
| unproven rules (of 163 testable) | **80** | **9** |
| robust (every variant fired) | 0 | 67 |
| percent-encoding / dot-segment / double-slash | 0% / 0% / 0% | 91% / 91% / 93% |
| parameter put first / swapped | 0% / 0% | 83% / 70% |
| chunked body / header whitespace | 100% / 100% | 100% / 100% (Suricata normalises both) |
| form / XML / JSON body rewrites, header-name case | 0% | 0% |

**What changed in the compiler (`compile.uri_buffer`, `uri_fragments`).** A URI literal is matched
in Suricata's normalised `http.uri` buffer in its decoded form, and a query is split into the
path and one content per parameter, so order and padding no longer matter. Traversal literals
(dot segments, `//`, non-ASCII after decoding) keep the raw buffer: normalising would erase what
they detect. `renormalize.py` re-ran both D2 tests on the recompiled rules without re-firing
Nuclei: 164 of 166 still fire on their template's recorded traffic, and **0 alerts on the 1.15 GB
benign corpus**; the 2 that did not fire keep their raw form (`eval/results/d2-20261218/`).

**The verdict ships with the rule.** Unproven and too-few-variants rules are still offered
(D-070: offering is not deploying), but each offered rule carries its verdict in its own
metadata, `vyrex_robustness robust | partial | unproven | too_few_variants | untestable`
(`robustness.py`; `offer.py --robustness`, which `make d2-offer` passes), and in
`verification.robustness`. A rule with no verdict is marked `untested`, at offer time and again by
`make deploy-generated-rules`, so it never looks proven. `make d3-annotate` writes the marked
file offline: `eval/results/d2rob-20261219/` is `d2-20261218/verified.rules` with the
`d3var-20261218/hybrid` verdicts, re-judged against each stamped rule's own literals
(`D3_PLAN_RULES=eval/results/d2-20261202/verified.rules`): 63 robust, 86 partial, 9 unproven,
28 too-few-variants. The hybrid run built its requests from the OLD rules, so its "literal
intact -> drop" guard ran against the old literals: `param-first`/`param-swap` reorder a query
that the old rule matched whole, but leave the recompiled rule's split literals intact, so 5
rules "caught" rewrites that tested nothing (sids 9105200, 9105800, 9112800, 9117900 robust and
9117000 partial in the report; review finding 2026-12-19). `variants.py` now applies the guard to
the replayed rule too, and records `plan_rules` in its report so `annotate` and `offer.py` re-judge
automatically. Its `summary.md` lists every unproven and too-few-variants rule by sid with the rewrites tried.
Rows already in `generated_rules` keep their old text (re-offering never rewrites a row).

### Looser rules (2026-12-20)

`tolerant.py` (`make d3-tolerant`) makes a rule accept other spellings of its own attack with
Suricata's transforms: `url_decode` and one content per parameter for form bodies and raw traversal
URIs, `strip_whitespace` for JSON, XML and PHP bodies, `nocase` for header names and Windows paths, and no
multipart boundary. It changed 108 of the 186 rules. All 108 still fire on their template's recorded
traffic and none alerts on the benign corpus (`eval/results/d2-20261220/`). The generator also got
eight new rewrite families, so every rule now has at least 3 rewrites.

| same attacks, old and new rules | before | after |
|---|---:|---:|
| robust | 75 | 152 |
| partial | 101 | 34 |
| unproven | 10 | 0 |
| rewrites caught | 842 / 1,109 (76%) | 1,018 / 1,084 (94%) |

Rules with their verdicts: `eval/results/d2rob-20261220/`. Details, what is still missed and the
false-alarm check for body rules: `eval/results/d3var-20261220/README.md`.

**Still open.** (1) Three of the rewrite families are forms of percent-encoding; counted as one, 31
rules have fewer than 3 kinds of rewrite. (2) The rewrites are ours, not independent exploits:
replaying Metasploit/ExploitDB traffic for the same CVEs is the lab part of FR-DET-03 that is not done.
(3) The 186 rules now offered in the database are the older ones, and re-offering never rewrites a
row, so the looser set has to be offered on purpose and approved by two people.

## Honest limits

- **Probe, not every variant.** A rule catches the probe pattern, not every exploit variant. 89 of
  the 186 rules match only the vulnerable endpoint, so they detect reconnaissance for that CVE,
  not the payload.
- **No TLS visibility:** Suricata cannot see inside HTTPS unless TLS is decrypted first.
- **Benign corpus is lab-sized.** It is our own lab plus a small internet sample, 1.15 GB. The
  public CIC-IDS2017 benign Monday (about 11 GB) has not been replayed yet: the download is
  impractical on this link. Production traffic will contain things our lab does not.
- **Renderer sends literals byte for byte.** It reproduces the literal parts of a template, not
  Nuclei's exact header set. Rules verified only through it are labelled `renderer`.
- **Non-HTTP templates are not compiled yet** (18 of the 182).
