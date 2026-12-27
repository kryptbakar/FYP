# Plan for when the lab resources arrive

For the VYREX team. It says what to get, what each thing lets us measure, in which order to work, and what to write down afterwards. The commands for the day itself are in [LAB-DAY-CHECKLIST.md](LAB-DAY-CHECKLIST.md). The verdict of every requirement is in [TRACEABILITY-AGREED-TO.md](TRACEABILITY-AGREED-TO.md).

Written 2026-12-25. On that date the traceability file has 101 clauses: 60 are met, 24 wait for the lab or for people, 12 were only shown on the laptop, 2 are gaps and 3 are not met.

## 1. What to get

### Machines and devices

| What | Needed for | Note |
|---|---|---|
| One server: Ubuntu 22.04 or 24.04, x86-64, 32 GB of RAM or more, 8 cores or more, 200 GB of free disk | everything in section 2 | 64 GB and an NVIDIA card with 24 GB are needed only for the largest AI models |
| Our own laptops as watched machines | attack test, USB test, agents on real hosts | one of them should be a Linux machine that may be isolated and restored |
| Two different USB sticks, one ordinary USB keyboard, one small board that types by itself (for example a Raspberry Pi Pico) | USB test | the board types a harmless line. It must also be able to show itself as storage and keyboard together |
| A webcam and a screen | update sent through the camera | |
| Write-once discs and a writer, or another write-once store | signed log checkpoints | |
| A second Linux machine or VM with no internet | install with the network cut | |

Two things have to be decided **before** Ubuntu is installed, because they are hard to change later:

- Turn on disk encryption (LUKS) in the installer. Without it the encryption requirement cannot be met on that server.
- Ask which time server the lab uses, and point the machine at it.

### People

| Who | How many | What they do |
|---|---|---|
| Labellers from outside the team | 2 | label the 67 cases, each alone |
| Supervisor | 1 | decides the cases where the two labellers differ |
| Judges for finding pairs | 2 | judge 200 pairs or more, each alone |
| Test users who have never used VYREX | 5 | five tasks and a ten-question form, about 45 minutes each |
| Auditor from outside the team | 1 | makes their own key and signs the log checkpoints |

Ask the people before the machines arrive.

## 2. What we can measure then

"Step" is the name used by `bash scripts/lab/lab.sh`. Where it says "by hand", the runner has no step for it.

### Waits for the lab or for people

| Requirement | What has to be shown | How |
|---|---|---|
| FR-AIR-02 | the bundle installs with the network cut, and `make demo` passes there | step `cut-install`, last of all |
| FR-DET-02 (a), (b) | at least 4 of 5 USB behaviours found, each within 60 s | step `usb-reenactment`, with a person |
| FR-DET-02 (c) | no false USB finding in 24 h of normal use | **by hand**: use a watched laptop normally for a day, then count the USB findings |
| FR-SEC-08 (a) | a signed checkpoint for every day | **by hand**: the auditor signs daily. The step `anchor-drill` only proves that a rewrite is caught |
| FR-SEC-08 (b) | each checkpoint on write-once media | **by hand** |
| FR-TIN-02 (b) | MISP, OpenCTI and Wazuh healthy for 24 h, at least one finding from each | **by hand**, on the server with 32 GB |
| NFR-ACC-02 | fusion precision 0.95 or more and recall 0.90 or more, on 200 pairs or more | **by hand**: first collect findings from several tools on the same hosts, then `eval/fusion/pairs.py sample`, two judges, `score` |
| NFR-PERF-08 (b) | 24 h at half load, memory growth 10% or less | step `soak-24h` |
| NFR-REL-04 (a) | 99.5% availability over a month | **by hand**: start the month as soon as the server is stable |
| NFR-SEC-04 (c) | volumes encrypted at rest | step `encryption-at-rest` |
| NFR-SEC-05 (a) | the site's own time source on every machine | step `time-sync`, repeated on each machine |
| NFR-VAL-01 | agreement (kappa) of 0.6 or more between the labellers, then macro-F1 and NDCG with 95% intervals | people, then `eval/score_labels.py` |
| NFR-VAL-03 | the same speed and AI tests on lab hardware, with a table of the machine | steps `ingest-throughput`, `ingest-latency`, `api-load`, `llm-ladder` |
| NFR-VAL-04 | 80% task success or more and a mean SUS score of 68 or more | five people, `eval/usability/PROTOCOL.md` |

### Gaps that the server can close

| Requirement | What has to be shown | How |
|---|---|---|
| NFR-QUA-07 | the whole chart on three nodes, and `make demo` against it | step `k3s-full-install`. Its three nodes are containers on one server, so say that in the report |

### Shown on the laptop, to repeat on real hardware

| Requirement | What to repeat | How |
|---|---|---|
| FR-AIR-02 | nothing gets out of the sealed network | steps `egress-seal`, `phone-home` |
| FR-SEC-07 (c) | the stolen-key drill, on the cluster | step `key-drill`. It runs on throwaway databases, so the cluster run is **by hand** |
| NFR-PERF-08 (a), (c) | 95% of events searchable within 1 s at 1,000 per second, none lost | step `load-steps` |
| NFR-REL-03 | backup and restore | step `k3s-restore`. The laptop run left out the large mirror tables, so add one restore at **full size** |
| NFR-REL-04 (b) | a drained node loses no accepted event | step `k3s-ingest-drain` |
| NFR-SEC-06 (a) to (e) | TLS on every hop | no step of its own: repeat `make k3d-edge-policy`, `deploy/smoke/k3d-data-jobs.sh` and `deploy/smoke/k3d-opensearch-tls.sh` on the server |

### Not met today

| Requirement | Why | Does the lab help? |
|---|---|---|
| FR-DET-03 (a) | 31 of 186 rules have fewer than 3 different kinds of rewrite | partly: record independent attack traffic on the lab network and test the rules on it |
| FR-RSK-04 (b2) | 98.1% of CVE findings show a patch-by date, not all | no: the team has to choose a rule for CVEs that are not in the NVD copy |
| FR-RSK-04 (c) | forecast 1 has no public tag or time proof, and four weeks were missed (4, 11, 18 and 25 December) | no: missed weeks stay missed. New weeks can be done properly |

### What the first checklist did not say

Comparing the checklist, the runner steps and the traceability file showed these items, which are now in the tables above:

- the 24 h with MISP, OpenCTI and Wazuh
- the 24 h of normal USB use
- daily signing and write-once media (the checklist only had the first signature)
- collecting findings from several tools before the pairs can be judged
- a restore at full size
- repeating the TLS checks and the stolen-key drill on the server
- independent attack traffic for the detection rules
- autonomous defense: the block and the freeze on a real kernel (`host-isolation`), three timed fire drills (`defense-drill`), and one real guessing attempt from a second laptop
- disk encryption and the time server, which are chosen at installation

## 3. Order of work

1. **Prepare the server.** Install Ubuntu with encryption, clone the repository, run `lab.sh setup` (with `LAB_NTP=` for the lab's time server) and `lab.sh env`, copy the forecast files from the USB stick, then `lab.sh preflight` until nothing is left to fix.
2. **Short tests first.** `lab.sh run --only tests` builds every image, runs all suites and loads the real vulnerability feeds. Then `lab.sh run --resume --only perf`. Fix what fails before anything long is started.
3. **Overnight.** `lab.sh run --resume --all --detach` for the rest, including the AI models and the cluster.
4. **Start the long clocks together.** The 24 h soak has to run alone. After it, run the 24 h with the three tool platforms and the 24 h of USB use on a laptop. Then start the month of availability and the daily signing.
5. **Steps with a person.** USB and camera: `lab.sh run --resume --only optical-transfer,usb-reenactment --with-person`.
6. **People.** The labellers and judges need only a browser and can work at the same time as steps 2 to 4. The five test users need a fresh install with `API_AUTH_REQUIRED=true` and a finished AI investigation for their case.
7. **Cut the network last.** Stop the stack, then `lab.sh run --resume --only cut-install`.

If time is short, do these first: NFR-VAL-01 (labels), NFR-VAL-03 (speed on real hardware), NFR-QUA-07 (three nodes) and NFR-VAL-04 (test users). They are the largest open items.

## 4. What does not need the lab

These can be finished now:

- Commit and push all work, and get the automatic tests on GitHub green. They run on a fresh Ubuntu on x86-64, which is the best rehearsal for the server. They have failed since 9 December, because a data file was missing from the repository.
- Choose the image versions (`eval/results/image-bumps-20261218/README.md`). Until then a full offline bundle stops at the vulnerability gate, and `cut-install` has nothing to install.
- Keep a copy of `forecasts/*/ranking.csv.gz` on another disk. The files are not in git, and a forecast without its file can never be scored.
- Decide which laptops run Linux. The agent does not run on Windows, and the USB test needs a real Linux machine.
- The weekly forecast, with its public tag and time proof, before each window opens.
- The rule for patch-by dates outside the NVD copy (an owner decision).
- Finding the two labellers, two judges, five test users and the auditor.
- A practice session of the usability test with a friend. That result does not count.

## 5. After each run

1. `bash scripts/lab/lab.sh report` writes the table of limits and measured values.
2. Commit the run folder in `eval/lab-runs/`, including results that were not met.
3. Change the verdicts in `TRACEABILITY-AGREED-TO.md`. A clause is met only if a file shows it.
4. Copy the values into the PRDS and the slides.

A number that was not measured is written as "not measured". A test that failed stays in the report with its number.
