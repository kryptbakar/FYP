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
