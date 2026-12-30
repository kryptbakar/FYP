# Decision Log

Non-obvious engineering choices, with rationale, so they can be defended in a viva
and revisited later. Newest at the top. Each entry: **context → decision → why →
alternatives considered**.

---

## D-086 — People report suspicious e-mails to VYREX, and a person has the last word (2026-12-31)

A phishing mail is mostly seen first by somebody who does not work in security. Until now an analyst had to paste
it into the page E-mail check. Now everybody forwards it to one address, gets an answer, and the SOC gets
one case for each message (`app/mailbox.py`, [REPORTED-MAIL.md](REPORTED-MAIL.md)).

VYREX's own judgement answers people and opens a case, and goes no further. Only an analyst's "it is phishing" puts addresses on the
watch list, because a wrong judgement there would raise alarms on every machine. It never tells anybody
that a message is safe. It answers only the site's own domains, since a forged sender would otherwise turn it
into a program that mails strangers.

The mailbox is read-only and has its own loop, so a slow mail server cannot delay alerts about attacks. No
language model reads the messages: they are written by attackers.

Building it showed that a sealed Docker installation could not reach the site's mail server, so alerts by
e-mail had never worked there. `mailgate` is that one way.

## D-085 — Accounts are managed in the console (2026-12-27)

The rules for passwords, the second factor and roles existed only as API calls. With the second factor
enforced, sign-in told administrators and approvers to call an endpoint, and no page could do it. The
console now sets up an authenticator at sign-in (the QR code is made by `app/qr.py`, so the secret reaches
no other program), and has the pages Your account and People.

One administrator may switch an account off, because that only takes power away. Switched on again it is a
viewer, since giving a role takes two administrators. There is still no password reset by an administrator
in the console: one person could reset two approvers and approve alone. It stays a command on the server
(`make password WHO=name`), written to the audit log.

Being asked for a code no longer counts as a failed sign-in. It did, for the address too, so five normal
sign-ins from one lab address locked everybody behind it out for 15 minutes.

## D-084 — VYREX is a member of the SOC's Slack channel, by choice, and approves nothing there
**Context:** the owner asked for it on 27 December 2026: in many companies the SOC talks in Slack, so VYREX should sit in that channel like a colleague, and say critical, medium and low alerts in different ways. Until then a chat channel got one line of plain text for each alert, and medium and low ones were never told to anybody.
**Decision:** four levels, each with its own loudness (`attention.LEVELS`). Critical and high are said at once, medium ones are collected once an hour, low ones are a number in the morning message. One case is one message with a thread, and the message is rewritten as the case goes on. "I'm on it" gives a case to a person whose Slack account is linked to a VYREX account; questions are answered by Ask VYREX.
**The line it does not cross:** no approval, no containment and no closing from Slack. Two people signed in to VYREX decide, as before (D-078, D-083). A Slack session can be stolen, and Slack's word for who somebody is would then be enough to cut a server off.
**The air gap:** Slack is on the internet. It is off until somebody puts a token on the server. A sealed site then gets one program with a leg outside that passes connections to slack.com and refuses all others; `make airgap-verify` tries it, and the console says "sealed, but for Slack". `SLACK_DETAILS=short` keeps every name here.
**Why Slack's Socket Mode:** VYREX opens the connection, so no address of the site has to be reachable from the internet.
**Alternatives:** an n8n workflow (it would hold the token and a second list of what was said), an incoming webhook (it cannot edit a message, so no living case), and approving in Slack with two different members (rejected above).

## D-083 — VYREX may act alone, but only with actions that end by themselves
**Context:** the owner asked whether autonomous defense works (27 December 2026). It did not. The engine signed commands such as `ip_block`, but no agent had code for them, so nothing ever happened on a host. It also ran only when somebody pressed a button, and detection ran only on demand. PRDS FR-REJ-02 rejects autonomous destructive containment, and that stays.
**Decision:** two new actions exist on the host, a block of one address and a freeze of one login session. Both carry an end time that the host itself keeps, and only these two may start without a person. The engine runs all the time and acts on exact evidence (address, session, file), never on a risk score. Everything else is a request to two people. Raising the level takes two people and lapses, lowering it takes one. An emergency stop ends what is in force. Standing orders, approved by two people beforehand, let a host react while the server is away. **Why:** a wrong block of 15 minutes is a nuisance, a wrong isolation of a server is an outage, and the time an attacker needs is often shorter than the time two people need.
**Beyond the PRDS:** FR-RSP-01 names process_kill, file_quarantine, network_isolate, user_disable and service_restart. The new types (`ip_block`, `session_pause`, their two reversals, `reflex_arm`, `reflex_disarm`, `file_rollback`, `rollback_undo`, `baseline_accept`, `drill`) are not in that list and have to be added when the PRDS is next revised. `RESPONSE_ALLOWED_ACTIONS` can switch any of them off.
**Detection rules unchanged:** password guessing is counted in Python (`services/intel-enricher/defense.py`), so the Sigma rule pack behind the sealed detection numbers stays as it was.
**Proof:** a fire drill sends a harmless marker through the whole chain, and a health check names the broken link. Deliberate faults in copies of the code showed that three of eight went unnoticed by the first tests. The longest-lived error among them: the test that claimed to wait for a block to end was in fact seeing the emergency stop lift it.
**What this gives up:** guessing from many addresses stays below the limit, and a program without a login session cannot be frozen. The real kernel test and real times are still open (lab steps `host-isolation` and `defense-drill`).
**Alternatives:** revoking tokens and DNS sinkholes, as the old page promised (VYREX controls neither), acting on the risk score (it names nobody), and letting n8n act (it must never approve containment, D-078).

## D-082 — The first hour on a new server is part of the product, and is tested
**Context:** a review before the lab servers arrive (27 December 2026) played the plan through on a fresh copy of the repository. It would have stopped several times: the runner's own `preflight` was never written, the API needed a data file that `.gitignore` hid, the first test step ran before there was a database, two images were built by nobody, one step called its script without the folder it demands, the AI ladder ended as "ok" without a model server, and `run --resume` did not add the steps the checklist promised. A runner killed between noting a step and noting its process could never continue that run.
**Decision:** `lab.sh setup`, `env` and `preflight` prepare and judge the machine, and a new step `feeds` loads the real vulnerability catalogue before the comparison with other scanners. Tests check that every script and make target a step names exists and gets the arguments it demands, and that every step that talks to the stack says so. A step is noted before it starts.
**Open ports:** the server stands on a shared network, so services without a login (NATS, Ollama, Mailpit, Prometheus, the databases) listen on the machine itself only, and `BIND_ADDR` decides for the ones with a login. `lab.sh env` closes them and writes random passwords. Only the agents' port, which asks for a client certificate, and Wazuh's own agent ports are always open.
**Alternatives:** Ansible (one more tool to learn for one server), a prepared disk image (nobody could see what is in it).

## D-081 — The open house show runs by itself, and the version to play is a second page
**Context:** at a stall that is open all day nobody can stand at the keyboard, and the first show waited in a menu between its stories.
**Decision:** `/city/` is one continuous show that loops without any input (first a day with seven attacks, now twelve at once, see below). The stories, the game and the live view moved to `/city/play.html`, and the old addresses with `?live` and `?play` lead there. Both draw with the same engine. **Why:** a screen that shows a menu is a screen that people walk past, and the live view must stay separate from the simulation (D-080). **Rules kept:** "Simulation" is on the screen at every moment, the trap file only raises an alarm, and nothing is closed off before two people said yes. A test plays whole rounds and checks all of this. **For a day without supervision:** a part that fails is skipped and logged, the picture is built again after the graphics card loses its memory, nothing grows from day to day, the picture quality goes down when the computer is busy and up again after a calm time, and the launcher opens the browser again after a crash.
**Look:** the first version told each attack with a giant creature. The owner found it too much like a cartoon and too full, so it was replaced by a realistic city: true sizes in metres, wide streets, real daylight and weather, and attacks that happen the way people know them (a delivery, a queue, a burglar). A test refuses the old creature words in the texts. **Honest limit:** the city is a picture for an idea. It does not show how the product looks, so the show ends with "Ask us to show you the real one". The touch version still has its first, simpler look.
**All attacks at once (26 December 2026):** the owner found seven attacks one after the other too tame. `/city/` now has twelve attacks that run at the same time, each with its own clock, and a director that only moves the camera. The rule of two people holds for each attack by itself: `act()` does nothing before that attack has two votes, and a test checks every single one. Eleven of the twelve are kinds of attack that have a rule in `rules/vyrex`. The twelfth, fake messages, says on the screen that VYREX does not read e-mail. Flooding a server (DDoS) was left out because VYREX has no rule for it. The older show stays under `?day`, since the new one is built on it and it explains a single attack more slowly.
**One view of the whole city (26 December 2026):** the owner did not want a camera that keeps moving from attack to attack. `/city/` now shows the whole city from one place, with a very slow drift, and every attack is found, decided on and stopped inside that picture. Because nothing can be shown from close by, each place carries a name that changes colour with the state of the attack, the two votes are drawn on that name, and the VYREX view opens as a round window over the place instead of over the whole screen. **What this gives up:** details such as the thief with the torch are too small to see from there. The version with camera flights therefore stays under `?tour` (key C), for a visitor who asks how one attack works.
**A planet, and one attack after another (26 December 2026):** the owner preferred the neon look of an earlier try to the realistic city, liked camera flights once they were calm, and found twelve attacks at once too full. `/city/` is now a small planet with a city of computers (`js/world/`). A round visits the twelve attacks one by one. A quota in `show.js` decides how many may run: one while the city is introduced, no new one while an attack is explained, two or three where the show is about many alerts, on the camera wall and in the finale. A test holds the limit of three. The buildings look like computers (server racks, glass towers, chips and fans on the roofs), and neighbours share a colour so that the city reads as one picture from far away. The first music had a siren and hard electronic tones and was replaced by a quiet piano score in one key. **What this gives up:** the statement that everything happens in the same minute, which only the camera wall and the finale still make. The realistic city stays at `real.html` (key C).
**The vote became the main moment (26 December 2026):** the two approvals were two small circles, and in all twelve attacks they came while the camera was still flying. In half of them neither the attacker nor the tower was in the picture. Now the camera lands first, two figures of light stand beside the attacker and raise a hand one after the other, and the tower acts after the second one. Visitors can take these two places (keys A and L, `?hands`). One key alone never stops an attack, and without visitors the show goes on by itself, so it cannot get stuck. Damage is visible too: streets go dark, and the light returns in a wave. Four quiet attacks cause no darkness, because in reality nobody would notice them. **What this gives up:** a round is about a minute longer (7:15 instead of 6:20). A band with the attacker's words round each district was tried and taken out, because it made the picture crowded and covered the text.
**What is behind VYREX, and a real ending (26 December 2026):** the owner wanted visitors to see the product as well as the attacks. After the fourth attack the camera now flies up through five floors that follow one alarm: ten tools, fusion, the score, the AI with its proof, and the console. Every number and name there comes from the product (the parts of the score are those of finding 9206 in the test data), and a test adds them up. The console appears as three saved pictures with a line that calls them pictures with test data, because a live view inside the show would break D-080. They are stored as data inside a script, since a page opened by double click may not give a picture file to WebGL. The two people are now drawn as one closed body of light, because the earlier wire figures looked like shop mannequins. During an attack the legend, the map and the numbers are hidden. The finale used to end in one flat blue and now ends with a sunrise, which stays away from every other part so that it means something. **What this gives up:** a round takes about 50 seconds longer (a little over 8 minutes), and the saved pictures have to be renewed by hand when the console changes.
**Alternatives:** a film in a loop (same picture every time, large file, no jump to a question; one is kept as the fallback), a game engine (see D-080).

## D-080 — VYREX City: a show for visitors, drawn without a library, that never mixes simulation and live data
**Context:** an open house brings visitors who cannot read a console, and judges who ask whether what they see is live.
**Decision:** one page at `/city/` with its own small WebGL 2 engine. The five stories and the game are marked as a simulation. The live view is a separate mode that draws only what the API returns, marks itself "Live from VYREX", has no cars because VYREX does not count messages, and shows a message instead of a city when the API does not answer. In the stories a machine never closes off a building before two people approve, as in the product. **Why:** D-044 rules out a download, FR-WS-06 rules out made-up data in a live view, and a show that let VYREX act alone would contradict the product.
**Not done:** a view of attackers spreading over the real hosts with a chance of success. A5 orders paths by rank and says that its numbers are not probabilities, and the demo database holds no connections between hosts.
**Alternatives:** three.js (a dependency of several hundred kilobytes for a picture we can draw ourselves), a game engine export (a large binary nobody can review), a film (nobody can touch it; it is kept as the fallback).

## D-079 — The phone-home check also watches every service start
**Context:** a sidecar can only join a container that already runs. One quiet minute on the live stack showed 14 of 14 services silent, but a capture during a restart showed Ollama 0.32.14 asking ollama.com for "model recommendations" at every start. Two n8n modules did the same with api.n8n.io.
**Decision:** `phonehome.py --starts` restarts the services while a capture on the Docker host listens, and the lab step uses it. The calls are switched off with `OLLAMA_NO_CLOUD`, `N8N_DISABLED_MODULES` and `N8N_COMMUNITY_PACKAGES_ENABLED`, in Compose and (Ollama) in Helm. **Why:** the network seal would have blocked the calls, but a tool that keeps trying is a risk on the day someone opens a network. **Result (2026-12-25, laptop):** one restart of everything and 60 minutes, 14 of 14 services watched, none called out. **Limit:** Docker forwards name questions itself, so a name asked at start may be listed without its service. **Alternative considered:** a longer quiet window; it misses a call that is made once.

## D-078 — One n8n canvas for the whole process, built by a script and limited by tests
**Context:** the n8n part was eleven separate files that nobody could follow, and the largest ones were lists of unconnected flows.
**Decision:** one canvas follows a case from signal to signed report. `deploy/n8n/build_command_center.py` builds it and refuses overlaps, loose wires and nodes outside a zone. Tests fix which VYREX endpoints it may write to, that containment is only requested, and that AI text passes a guard. **Why:** a drawn canvas drifts, and a rule that is only written on a sticky note is not a rule. **What a real run taught us:** the local model advised an update for a CVE that has no fixed version, with every name and number correct. The guard now compares advice with the fix data, and the next step is always taken from the record. Running the last untried routes then showed three faults of our own: the canvas read a field that the API does not send, so it said "no fix exists" for CVEs that have one (the first demo case really has none, which hid it); a report about an unknown host ended without anybody being told; and the text of a staff report was dropped. Each now has a test. **Alternative considered:** letting the AI agent choose the actions; refused, because the route must be the same for the same case.

## D-077 — The console shows a change only when it has two real values
**Context:** KPI tiles showed "vs yesterday" from a small invented offset, and the sign-in page and overview showed fixed claims such as "0 bytes egressed, air-gap verified".
**Decision:** a tile compares with the last earlier day on which this browser saw the live number, names that day, and otherwise shows nothing. Fixed text describes the product and never reports a state. **Why:** a reader cannot tell a decorative number from a measured one. **Alternative considered:** server-side history for every tile; `posture_snapshots` already covers the trend charts.

## D-076 — An incident report is one HTML file with its signature on the last line
**Context:** an incident has to be handed to people who have no access to VYREX.
**Decision:** sign the exact bytes of the page with the receipt key and put the signature in a final comment. The offline verifier checks it with the public key. **Why:** everything the reader sees is covered, and there is one file to carry. **Alternatives considered:** a signed JSON record beside the page (the page could then differ from what was signed), and PDF signing (needs a new dependency in the image).

## D-075 — Questions in plain English use fixed queries, not a language model
**Context:** analysts want to ask questions, and a small local model writing SQL can answer a slightly different question without anyone noticing.
**Decision:** match the words to prepared questions with fixed SQL, and refuse when any word is left over. **Why:** every answer can be traced to a query and its rows, and it answers without loading a model. **Alternative considered:** model-written SQL behind a read-only role: safe for the data, but wrong answers would still look right.

## D-074 — Detection rules are evaluated in-process on every event, not as OpenSearch queries
**Context:** With the kernel sensor (D-073) in place, the queries themselves became the weak part:
- Lucene could not express the rules exactly. Compared with a direct evaluation of the same
  rules on the same events, 12 of 318 gave a different answer, and each time the query was wrong.
- OpenSearch refused some queries for lack of memory, and the detector lost those rules silently.
- A finding waited for index refresh plus a query per rule and pass.

**Decision:**
- `sigma_eval.py` reads each event once from TimescaleDB (`telemetry_raw`) and runs it through
  every rule. pySigma still parses the rules and `sigma_pipeline.py` still maps the fields;
  `matcher.py` turns the parsed rule into a plain function. OpenSearch remains the search index.
- Regular expressions run on RE2, whose running time is linear in the input, because command lines
  are written by the attacker. A rule that needs look-around is reported as unsupported.
- Vendor SigmaHQ's Linux `auditd` and threat-hunting rules as well, unmodified and pinned by commit.
  What we change about a vendored rule (off, or another level) is one line with a reason in
  `rules/tuning.txt`, never an edit of the rule.
- Add our own rules in `rules/vyrex/linux/` for what SigmaHQ leaves out. They are written from the
  development set, GTFOBins and the ATT&CK technique pages.
- Two levels with one meaning each: LOW is ordinary administration worth keeping as context, MEDIUM
  and above asks an analyst to look. Three different LOW rules from three different programs of one
  login session within five minutes raise one MEDIUM finding.

**Why:** a rule now means the same in the tests and in production, every event is judged, and no
rule can drop out unnoticed.

**What this gives up:** D-071 argued that only third-party rules give a number that can be defended.
With our own rules that argument no longer holds by itself, so the number now rests on sealed test
sets, a second author's attacks (Caldera) and a false-alarm limit, all fixed in advance
(`deploy/smoke/attack-sim/v2/PREREGISTRATION.md`).

**Alternatives:**
- A larger OpenSearch heap and hand-written queries: the translation stays inexact.
- A stream engine (Flink, Sigma on Kafka): a new service for a volume one process handles.

---

## D-073 — The agent reads the Linux kernel audit stream itself
**Context:** The first detection measurement found 6 of 29 attacks. Most misses had no telemetry to
match: a process list does not show which file was read, who opened a connection, or a program that
lived for a few milliseconds.

**Decision:** The agent speaks to the kernel audit subsystem over netlink, in Go, with no `auditd`,
kernel module or eBPF (`agent/audit_*.go`). It reports every program start with its arguments and
chain of parents, and as `audit_event` the reads, writes, connections and system calls that matter
for detection. This reverses the last alternative rejected in D-071.

**Why:** the two objections there have answers:
- *It conflicts with a host's own auditd.* If one is registered, the agent adds its rules and reads
  the multicast copy. Otherwise it registers itself.
- *It changes the host's rules.* Ours carry the key prefix `vyrex-` and are removed on stop.

Raw and packet sockets and eBPF program loads were added after the first confirmation run, in which 26
of 31 misses were packets forged through a raw socket (`eval/results/detection-v2.1-20261220`).

`backlog_wait_time` is 0, so a slow agent loses records, which it counts and reports, and never
slows the host.

**Alternatives:**
- eBPF: sees more, including shell built-ins, but needs a kernel with BTF and CAP_BPF or root.
- Requiring `auditd` or Sysmon for Linux: another service to install and configure on every host.

**Limits:** not inside an ordinary container, where the agent falls back to process events. A shell
built-in that arrives on standard input starts no program and stays invisible.

---

## D-072 — Fabricated-PoC hardening is evaluated beside the frozen model, not served
**Context:** FR-RSK-04 (a).
- Up to five fabricated GitHub repositories, each passing the PoC filter, push 15–29% of
  ordinary CVEs into v3's top 1% (2024 and 2025).
- A variant chosen on 2023 by a rule fixed in advance (`cap1`: PoC presence, not counts)
  cuts that to 2.7–7.8%, with recall@1% 0.02 lower. It meets both FR fits in both years at the
  fit's budget of up to five repositories. At smaller budgets it does not: at k = 1 cap1
  promotes more than v3 (2.74% vs 2.01% in 2024, 7.83% vs 5.03% in 2025), and at k ≤ 2 in 2024
  the ratio is 0.54 (2.74% vs 5.03%) (`promoted_by_k` in `ml/models/exploit-model-v3h-eval/report.json`).

**Decision:** Keep `ml/poc_robust.py` and its results (`ml/models/exploit-model-v3h-eval/`)
as the evaluated hardened recipe. Leave the served and forecast model
(`ml/models/exploit-model-v3/`) unchanged.

**Why:**
- The forecast pre-registration freezes that directory, and serving reads the same one.
- Changing the served model changes every finding's exploit percentile and explanation.
- A recall cost of 0.02 is within the training-draw noise of the recipe (0.569 vs 0.601 on
  2024 for two draws of v3 itself), so neither model is clearly better on accuracy.
- That makes the switch a product decision for the owner, not a measurement.

**To switch:**
- Train cap1 on all labelled snapshots into a new directory (for example
  `ml/models/exploit-model-v3h/`), with the transform recorded in `meta.json`.
- Apply the cap in `exploit_score.py` before both prediction and explanation.
- Add a ledger column beside the frozen forecast (FORECAST-PREREGISTRATION allows this).

**Alternatives:**
- `corroborated` (GitHub counts only with Exploit-DB/Metasploit code) and adversarial training
  were the most robust (≤ 0.6% promoted on 2023). Both cost 0.05–0.06 recall, outside the
  tolerance.
- Dropping PoC features entirely is fully robust but costs 0.13 recall.

---

## D-071 — Host detection uses unmodified SigmaHQ rules through a field-mapping pipeline
**Partly superseded** by D-073 (audit source) and D-074 (own rules, in-process evaluation).

**Context:** Item 49, an NFR-VAL-02 dry run, found three gaps:
- No VYREX component turned agent process or file telemetry into findings. There was only one
  hand-written Sigma rule, for egress to :4444.
- The Sigma image pinned a pySigma backend release that does not exist. Because the install
  was optional, the failure was hidden and every rule ran its fallback query (this undoes the
  premise of D-039).
- The edge rejected the agent's process events, which lacked `name`.

**Decision:**
- Vendor SigmaHQ's Linux `process_creation`, `file_event` and `network_connection` rules from
  a pinned release, unmodified (DRL 1.1).
- Compile them with pySigma through `sigma_pipeline.py`. It maps the Sigma Linux taxonomy onto
  agent fields and adds the matching `kind`.
- Make pySigma a required dependency: the image build fails without it.
- Report a rule that needs a field the agent does not collect as unsupported, naming the field
  (8 of 135). It is never silently compiled into a query that cannot match.
- Keep VYREX's own rules (`rules/vyrex/`) only for what SigmaHQ covers through auditd: file
  persistence, setuid and YARA. Write them before the attack simulation runs.
- Store detection fields as whole keywords in new indices. On an older index, point queries
  at the `.keyword` subfields.
- Keep one finding per host, rule and subject (command line, path or peer). Keep the first
  matching event time as evidence, so time to detect can be measured.

**Why:** rules written by the people grading their own attack simulation measure the authors,
not the product. Third-party rules against third-party attacks (Atomic Red Team) give a number
that can be defended. A strict failure on unmapped fields keeps the coverage claim honest.

**Alternatives:**
- Hand-written rules per technique: rejected; circular.
- Dropping filters that use unsupported fields, so more rules compile: rejected; it makes
  those rules noisier than their authors intended.
- auditd as a second source: it conflicts with a host's own auditd, and it would mean the
  agent changes the host's audit rules.

## D-070 — A generated rule is offered only after it fires on the attack and stays silent on benign traffic
**Context:** D2 compiles Nuclei templates into Suricata rules. A compiler alone produces rules
of unknown quality: a rule may never match the real request, or may match ordinary traffic.
**Decision:**
- Every rule is tested twice.
  - **Attack:** the real Nuclei binary fires its template at a dummy server on a port of its
    own; Suricata must alert on that port.
  - **Benign:** 1.15 GB of benign captures; no alert allowed.
- Templates Nuclei sends nothing for are sent by a renderer and labelled separately.
- Contents are capped at 64 bytes.
- **Rules are matched only on literals:** everything inside `{{…}}` is excluded.
- Rules are **offered**, never deployed automatically. Deployment needs two different analysts,
  neither of them the importer. `make deploy-generated-rules` writes only approved rules.
**Why:** this is a proof per rule, not an expectation. The benign test removed a real false
positive (`GET /status`) in the first full run.
**Alternatives:**
- Check rules against the template text only: no proof that Suricata matches what Nuclei
  actually sends.
- Auto-deploy verified rules: rejected, deployment changes a sensor and stays a human
  decision.

## D-069 — Runtime exposure is an OPTIONAL composite factor; VEX "not affected" needs a full window
**Context:** A2 adds "is this code running?" to the score and exports VEX. Two risks:
- adding an eleventh factor silently re-scores every finding, including the C4 results;
- one snapshot that did not see a library loaded proves nothing.
**Decision:**
- `scoring.OPTIONAL_WEIGHTS = {"runtime": 0.06}`, kept out of `WEIGHTS`. The factor counts only
  when the finding carries a tier. Because `composite()` renormalises over the weight in play,
  a finding without runtime evidence scores exactly as before. Tests pin this.
- Tier values: listening 1.0, loaded 0.6, installed 0.15 (never 0).
- OpenVEX `not_affected` requires `installed` in the latest snapshot **and** loaded in zero of
  at least 140 snapshots in a 7-day window. Otherwise `under_investigation`. A ghost is
  always `affected`.
**Why:** the score and the VEX must only become more certain when the evidence does.
**Alternatives:**
- rebalance the ten weights: re-scores everything and invalidates C4;
- hide not-loaded findings (some products do): rejected, a later job may load the library.

## D-068 — Ghost vulnerabilities come from /proc and dpkg.log; the agent reads, enrichment judges
**Context:** A1. A process that loaded a library before an upgrade keeps running the old
code; package scanners call it fixed.
**Decision:**
- **The agent** (`col_runtime.go`) reads `/proc/*/maps` directly: executable file mappings
  and the `(deleted)` flag. It ties ports to processes through socket inodes, attributes
  files to packages by streaming the dpkg `.list` files (keeping only mapped paths, both
  merged-/usr spellings), and takes the running version from `dpkg.log` (the old side of the
  first upgrade after the process started).
- **Enrichment** matches the running and on-disk versions with the existing matcher and
  reports the difference.
- **Ghosts close** only after an observed snapshot.
- **Remediation** is `service_restart`, which is allow-listed on both the API and the agent.
**Why:**
- Reading `/proc` keeps the collector independent of osquery and testable with a fake proc
  tree.
- Matching both versions with the same matcher means a ghost is exactly "fixed on disk,
  still in memory", with every distro-backport rule applied.
- Process start time plus `dpkg.log` gives the precise running version even after several
  upgrades.
**Alternatives:**
- osquery's `process_memory_map`: an extra dependency, and no start-time logic.
- needrestart: it names services, not CVEs.
- Using the previous inventory snapshot as the old version: wrong after two upgrades within
  one process lifetime.

## D-067 — The weekly NVD upsert scanned 2.1M rows per CVE; `nvd_affected(cve_id)` is indexed
**Context:** forecast #1's feed sync spent about 30 minutes in `upsert_cves`. Each of the
7,316 changed CVEs runs `DELETE FROM nvd_affected WHERE cve_id = …`, and the table (about
2.1M rows) was indexed only on `product`. So every delete was a full scan.
**Decision:** `CREATE INDEX IF NOT EXISTS nvd_affected_cve ON nvd_affected (cve_id)` in the
mirror DDL. The live mirror was indexed with `CREATE INDEX CONCURRENTLY` (4.8 s), which
does not block the writer.
**Why:** a weekly job that takes hours gets skipped, and B1 forbids a skipped week.
**Alternatives:** batch the deletes (`cve_id = ANY(…)`): still a scan without the index.

## D-066 — Blind spots count only rules our sensors load; a probe is not a detection
**Context:** D3 asks which likely-to-be-exploited CVEs on our hosts no deployed rule would
detect. Four sources could answer "covered":
- the console's detection-rules catalogue;
- upstream ET Open and SigmaHQ;
- Nuclei templates;
- the rule folders mounted into Suricata and the intel-enricher.
**Decision:**
- **Deployed** = an enabled rule in a folder a sensor loads. feed-sync scans them read-only
  at `/deployed`.
- The console catalogue is **not** counted: no engine evaluates it.
- A rule shipped commented out (`# alert`) is recorded with `enabled = false` and never
  counts.
- A Nuclei template is kind `scanner`: it probes for the flaw, it does not detect an attack.
- Coverage has four classes: deployed / available upstream / probe-only (the D2 queue) /
  blind.
**Why:** counting the catalogue or the probes would turn "we could detect this" into "we
do", which is the claim D3 exists to check. The wording is "no rule referencing this CVE",
never "undetectable": a rule without a CVE reference may still fire.
**Alternatives:** match rules to CVEs by product or keyword. Rejected for now: high recall,
unknown precision, and the headline would depend on a fuzzy matcher.

## D-065 — The staleness replay retrains the recipe; it does not reuse the production model
**Context:** B2 measures how recall decays as the site's last update ages. The production
v3 model was trained on snapshots that include the 2024 and 2025 test years.
**Decision:**
- Retrain v3's chosen recipe per test year, on purged snapshots, exactly as the v3
  evaluation did.
- L = 0 must reproduce the published numbers; it does, within 0.004.
- Positives published after the site's update count as misses.
- A missing EPSS day skips that snapshot; it is never filled from a neighbouring day.
**Why:** scoring the production model on its own training period would flatter every row
equally and hide nothing, except the decay we are measuring.
**Alternatives:** freeze the production model and replay only 2026. Rejected: there is no
closed 2026 test window yet.

## D-064 — The forecast is sealed by hash before its outcome exists; the model is frozen
**Context:** every exploitation result so far is a backtest. An examiner can always ask
whether the test years shaped the model.
**Decision:**
- Every week, publish `ranking.csv.gz` and `meta.json` with their SHA-256 values in
  `forecasts/LEDGER.md`, before the 90-day window opens.
- Pre-register the outcome, the metrics and the sign test
  (`docs/FORECAST-PREREGISTRATION.md`).
- Freeze the model by hash: `d890fca2…`.
- The script refuses to overwrite a forecast; `reveal` refuses files whose hash changed.
- Ties in a baseline share their mean rank.
**Why:** a hash published before the outcome cannot be fitted to the outcome. It is the
only result in the project that is prospective by construction.
**Alternatives:** keep backtesting on newer years. Rejected: still retrospective.
**Forecast #1 (2026-12-01):**
- `0ee1435f…` (ranking) and `d0aa8aa4…` (meta).
- Its PoC index is from 2026-11-30: that day's download failed. This is recorded in the
  pre-registration change log, not hidden.
- From forecast #2 on, `meta.json` records each feed's sync time, and archive downloads
  retry.

## D-063 — Inapplicable ≠ zero: the composite renormalises over evidenceable weight
**Context:** 63 findings, **0 critical and 0 high**, on a corpus containing an actively
exploited CVSS-10 backdoor (CVE-2024-3094) and a Cobalt Strike C2 beacon corroborated by
three independent tools. That is not a benign estate; it was a scoring defect, and it is
also the reason Phase 0 recorded that "an automatic trigger at 60 or 80 fires on nothing".

**Diagnosis, from the stored `risk_components`:**

| finding | maxed factors | zeroed factors | score | ceiling |
|---|---|---|---|---|
| CVE-2024-3094 (KEV, CVSS 10, exposed) | cvss 18/18, kev 15/15, exposure 12/12 | epss, threat_intel, consensus | **54.7** | 65 |
| Cobalt Strike C2 (3 tools, live IOC) | threat_intel 10/10, consensus 9/9 | kev, epss | **57.5** | 69 |

Both sat at their structural ceiling. The ten weights sum to 1.0 only if all ten questions
can be asked of one finding, and they never can — the factor sets are close to disjoint by
finding type. A package vulnerability has CVSS/EPSS/KEV but cannot match a network IOC; an
IP indicator has threat-intel and consensus but has no CVE, so EPSS and KEV are undefined
for it. Each type was charged for the other's evidence, capping **both** below the bands.

**Decision:** `features.applicability()` marks the factors that are UNDEFINED for a finding
(`epss`/`kev` need a `cve_id`; `threat_intel` needs a network observable), and
`scoring.composite()` renormalises over the weight actually in play. Components are scaled
by the same divisor so the XAI waterfall still sums to the score, and an inapplicable factor
is reported as `null` — rendering as "—", never as a confident `0.0`.

**The distinction that carries the whole argument** — and the one an examiner should press:
- *"We looked and the answer is no"* — one tool reported it, no IOC matched. **Real
  negative. Stays 0 and must keep hurting**, pinned by
  `test_a_real_negative_still_costs_the_finding`.
- *"This question cannot be asked"* — an IP has no CVSS percentile and cannot be on a list
  of CVEs. **Undefined. Consumes no weight**, because there is no evidence the finding could
  ever produce to earn those points back.
Only the second is renormalised. Without that line this is a score-inflation knob, so
`test_evidence_bearing_factors_are_never_marked_inapplicable` asserts the six evidenceable
factors can never appear in the map.

**Measured effect (63 real findings, re-scored):** bands 0/0/19/42 → **1 critical, 8 high,
40 medium, 14 low**; range 18.9–57.5 → 30.9–83.4; mean 37.0 → 50.1. Ranking became
analytically defensible: live three-tool C2 (83.4) now sits above latent KEV CVEs (60.8),
which is how a SOC actually triages. Nearly every score rose, because nearly every finding
had at least one inapplicable factor — stated plainly because it is the obvious objection.

**An honest negative result, recorded because it was nearly reported as the opposite.**
Agreement with the XGBoost score looked like independent corroboration: mean divergence
halved, 17.83 → 8.07. It is not. Reconstructing the exact pre-change scores from the null
components (validated: reconstructed max = 57.5, matching the measurement taken before the
change) shows **rank agreement with the ML model FELL, 0.965 → 0.808**. The magnitude
convergence is mechanical — renormalising raises scores toward a model that was already
higher. And the old 0.965 was never evidence: `ml/dataset.py:_label` literally starts from
`composite(fd)`, so the model was trained on the thing it appeared to confirm. The new
composite genuinely re-ranks; whether it re-ranks *better* cannot be settled by a model
that is downstream of the old one. **Only analyst labels can decide it (Phase 4).**

**Deliberately NOT retrained.** The synthetic label generator has no finding rows, so it
cannot derive applicability without inventing a fictional type distribution — more fiction,
no more truth — and refitting to the new composite would deepen the circularity rather than
resolve it. The console's model card now states the divergence instead of hiding it.

**Bands left at 80/60/40/20.** They are absolute and shared with severity language; moving
them to fit the data would have been the dishonest version of this fix.
## D-062 — Wall mode is cinematic; the workspace stays flat. D-049 is scoped, not revoked
**Context:** D-049 locks the console to flat surfaces, no gradients, no glows, colour only
where it carries meaning. That is the right call for a screen an analyst stares at for six
hours. It is the wrong call for a display read at four metres for ten seconds by someone
walking past at an expo, which is what the Command Deck's wall mode is for.
**Decision:** scope the decoration to `body.wallmode` and nothing else. Wall mode gets an
ambient grid, HUD corner brackets, a scan plane that rises through the isometric stack, node
halos, a room-wide scan pass, a staggered boot assembly and a KPI count-up. The analyst
workspace — every other route, and the Deck itself outside wall mode — is untouched and
still obeys D-049 exactly.
**Why not just relax D-049 everywhere:** the two surfaces have opposite briefs. Glow and
motion that make a wall display legible across a room make a triage queue tiring to work in,
and the queue is where the actual work happens.
**Three rules that keep it from becoming a screensaver:**
1. **Decoration never contributes layout.** Every layer is `position: fixed` or a
   pseudo-element with `pointer-events: none`. This was learned the hard way twice: an
   `inline-block` title tick grew a caption's line box by 5px, and letter-spacing pushed a
   subtitle onto a second line — each alone was enough to overflow a cell at 1366×768 and
   break the single-screen guarantee (D-060). A caption row that can wrap is a latent height
   bomb in a fixed grid; it is now pinned to one line with an ellipsis.
2. **No filters on moving elements.** A CSS filter on an animated element forces a full
   repaint every frame, and this board is expected to run for days on a modest host. Glows
   are applied only to static text; the flow dots and scan planes get their presence from
   size and opacity instead.
3. **Everything stops under `prefers-reduced-motion`.** Not just dimmed — every animation is
   explicitly cancelled, and the static state still reads correctly.
**Still true, and it is the point:** none of this invents data. The scan plane sweeps the
tiers in the order data actually travels, node halos pulse only on nodes that are live, and
the riser into GOVERNANCE still never flows.
## D-061 — Identity is a FastAPI dependency, and a test asserts it is never a query param
**Context:** every router does `from __future__ import annotations`, so
`who: Annotated[str, Depends(current_actor)] = "anonymous"` is stored as a *string* and
only evaluated when FastAPI builds the route. Five routers never imported `Depends`, that
evaluation raised `NameError`, and FastAPI silently fell back to treating `who` as an
ordinary **query parameter** — so `POST /findings/1/triage?who=ceo` wrote "ceo" into the
audit trail on six routes. Nothing failed loudly: the app booted, the routes worked, and
the ten existing identity tests passed, because they tested `actor()` in isolation and
never the wiring. The only visible symptom was `GET /openapi.json` returning 500.
**Decision:** fix the imports, and add two tests that assert the *property* rather than the
implementation — no route in any router may expose `who`/`who_src`/`actor` as a query
parameter, and the OpenAPI schema must still generate. Both were confirmed to FAIL with the
bug reintroduced while the original ten kept passing.
**Why the schema test earns its place:** it is the cheap canary. Any annotation that stops
resolving breaks schema generation first, and that is a one-line assertion.
**Alternative rejected:** dropping `from __future__ import annotations`. It is used
repo-wide for a reason and removing it to dodge one class of typo trades a real ergonomic
for an illusion of safety — the next router to omit an import would fail the same way.

## D-060 — The wall board is ONE screen, and eight panels rotate through one cell
**Context:** the Dashboard is meant to hang on an operations-room wall (and to run at the
FYP expo), where nobody scrolls. Sixteen panels do not fit legibly on one viewport.
**Decision:** wall mode is a fixed 12×3 grid exactly one viewport tall, ten panels hold
permanent cells, and the remaining eight share one cell and cycle every 9s. Verified to fit
with zero scrolling and zero clipping at 1366×768, 1600×900, 1920×1080 and 2560×1440.
**Why rotation rather than dropping panels:** the board still shows everything the backend
produces, across time rather than across space, and a changing board holds attention at an
expo better than a static one.
**Why not scale-to-fit (`transform: scale()` on a fixed canvas):** it is the usual kiosk
trick and it works, but it resamples text. A SOC board is read at distance, so crisp
glyphs matter more than pixel-exact layout; a CSS grid with `vh`-scaled type keeps text
native at every resolution.
**Two traps, both hit:** hiding `.rail` removes it as a grid *item* but leaves its 232px
*track*, so the board rendered 200px wide with the screen empty beside it — the template
has to collapse too. And grid rows must be `minmax(0, 1fr)`: the default `auto` minimum
lets a child's content force a track taller than its share, which is exactly how a
"fixed" grid silently starts scrolling again.

## D-059 — Charts are hand-built inline SVG, and no chart may invent data
**Context:** a SOC wall board is mostly charts, and the obvious move is a charting library.
**Decision:** hand-build the primitives (`web/console/assets/charts.js`). D-044 makes the
console dependency-free; one CDN `<script>` would end the air-gap claim, which is the
project's central thesis. Colour lives only in CSS tokens, so the light/dark flip needs no
JS and a re-theme cannot miss a chart.
**The rule that matters more than the rendering:** empty input renders an explicit empty
state, never a plausible-looking zero line. `/posture/trends` holds a single all-zero
snapshot, so a trend line drawn from it would be a flat line implying "nothing is
changing" — worse than no chart. The detection timeline buckets real `observed_at`
timestamps instead, and picks hour-vs-day bucketing from the data's own span.
**Why this is defensible in a viva:** the first question anyone competent asks at an expo
is "is that live?", and the answer has to survive them unplugging something.
## D-058 — The orchestrator is a single-writer service, and the manifest says so
**Context:** `claim_next_job` marks the outbox row `sent` *before* the graph runs, so a
worker that dies mid-investigation strands the run — outbox delivered, investigation
running, nothing to redeliver. `resume_orphans()` re-drives those at startup, which is
correct **only** for a single instance: a second replica starting up would seize
investigations the first is still working on and re-run them, including the LLM call.
**Decision:** `replicas: 1`, hard-coded in the Helm template rather than exposed as a
value, with `strategy: Recreate` so a rolling update cannot briefly run two. The reason is
written in the manifest where an operator will actually meet it, not only in the code.
**Why not fix it properly:** scaling needs a worker-id + heartbeat lease on
`investigations`, so "abandoned" means "lease expired" rather than "not mine". That is real
work for no current benefit — throughput is a few investigations an hour and the LLM is the
bottleneck, not the worker count. **Also decided:** its DB credentials come from a separate
`soc-db-orchestrator` secret, so the one service that reads untrusted evidence into a model
cannot read the superuser password merely by sharing a secret with everything else. **No
probes**, deliberately: there is no HTTP surface, and an exec probe that cannot distinguish
"waiting for work" from "wedged" would restart a healthy idle worker every quiet period —
`GET /orchestrator/status` is where the alert belongs.

## D-057 — The production air-gap NetworkPolicy selected a label no pod carried
**Context:** `networkpolicy.yaml` (D-042, "the production air-gap primitive") default-denies
egress for pods matching `app.kubernetes.io/part-of: vyrex`. That label existed only in the
chart's `soc.labels` helper, which is stamped on the **Deployment object**. A NetworkPolicy
selects **pods**. Rendering the chart and counting: **9 pod templates, 0 carrying
`part-of`** — the policy matched nothing, and every workload had unrestricted egress in the
production target while the chart, AIRGAP.md and this log all called it sealed.
**Decision:** a separate `soc.podLabels` helper (selector + `part-of`) used only in pod
template metadata. **Why not just add it to `soc.selector`:** that helper feeds
`spec.selector.matchLabels`, which Kubernetes treats as **immutable** — changing it forces
every existing Deployment to be deleted and recreated. After the fix, 9/9 pods carry the
label and 0/5 selector blocks changed, so upgrades apply in place. **Why it is now a CI
check:** this was the *third* air-gap defect in one day where the enforcement looked right
but selected the wrong thing — services missing from the overlay (D-055),
`networks: [default]` unioning rather than replacing (D-054), and object labels standing in
for pod labels here. Each time the system worked and nothing failed. The generalisable
lesson, and the reason `check-coverage.py` is verified in both directions: **a security
property nobody has watched fail is not yet known to hold.**

## D-056 — Two independent 3B models abstain identically; the ceiling is capacity, not the prompt
**Context:** `llama3.2:3b` abstained on 12/12 findings and cited nothing on 12/12. That is
consistent with two very different explanations — a model quirk, or a prompt the author
failed to tune — and the second would undermine every conclusion built on it.
**Decision:** run `qwen2.5:3b` on the **identical 12 findings**: different vendor, different
training corpus, non-thinking architecture, same size class, chosen precisely because it
should fail *differently* if the cause is model-specific. Result: 12/12 schema valid, 12/12
abstained, 0/12 cited — identical, to the case. **Why it matters:** two unrelated families
behaving identically, both with perfect schema discipline, is evidence for a **capacity
ceiling at 3B**, and it closes the cheapest remaining option ("try a non-thinking 3–4B model
that follows instructions better") because qwen2.5:3b *is* that model. **Consequence:** the
informative next experiment is a size ablation (7B+ on borrowed hardware), not another model
at the same size — and that is the one experiment this laptop cannot run, which is itself
the finding. **Rejected:** prompt inflation, declined four times, because tuning against the
symptom the benchmark exists to measure produces something that demos well and generalises
to nothing.

## D-055 — Air-gap verification must audit service *membership*, not just the network
**Context:** `verify-egress.sh` probed whether `socnet` had a route off-host and printed
**AIR-GAP ENFORCED**. It never asked which services were *on* socnet. On 2026-08-28 an
audit found **21 of 35 services unsealed** — including the investigation orchestrator,
`ollama`, `n8n`, `mailpit` and the whole tool stack — and the check had passed throughout.
**Decision:** the script now enumerates running containers, resolves each one's actual
network attachments, and fails (exit 1) if any non-exempt service sits on a network that is
not `internal: true`. Proven with a negative control: `ollama` was deliberately attached to
a bridge, and the check named it and failed. **Why:** a verification that cannot fail when
the property is violated is not a verification — it is a comment that runs. **Limit stated
in the output:** only running containers can be audited, so a partly-started stack is not a
clean bill of health. **Alternative rejected:** per-service egress probes, which need a
shell and a network tool inside every image; Docker's network metadata is authoritative and
needs neither.

## D-054 — Air-gap sealing split into overlays paired with the stack they seal
**Context:** putting every service into `docker-compose.airgap.yml` broke the documented
`-f docker-compose.yml -f docker-compose.airgap.yml` command: a compose overlay may not
name a service that no included file defines, and the project then fails to load entirely
with *"has neither an image nor a build context"*. **Decision:** three paired files —
`airgap.yml` (core), `airgap.n8n.yml`, `airgap.tools.yml` — each included alongside the
stack it seals. **Why:** keeps the core command working while making the LLM and tool
stacks sealable. **Trap recorded:** declaring `networks: [default]` explicitly does *not*
merely restate the default — compose **unions** it with an override's `[socnet]` rather than
replacing it, so `ollama`, `n8n` and `mailpit` were landing on both networks at once,
sealed and egress-capable simultaneously. The redundant declarations were removed.

## D-053 — The model-pull DNS workaround is opt-in, never in the base compose file
**Context:** Docker's embedded resolver could not sustain a multi-GB `ollama pull` on the
dev host; explicit `dns:` entries fixed it. **Decision:** they live in
`docker-compose.pull.yml`, used only on a connected staging host. **Why:** `dns:` **cannot
be undone by a later override** — compose ignores `dns: []` and the entries survive into the
merged config — so a resolver committed to the base file would follow the service into an
air-gapped deployment and point a sealed container at 8.8.8.8, with no supported way to
remove it. Opt-in beats opt-out when the default is the one that breaks the central claim.

## D-052 — Prompt-injection defence is structural, not semantic; the residual risk is stated
**Context:** the synthesis step reads evidence an attacker can influence. A controlled
experiment (poisoned finding vs. identical clean twin, same model, temperature 0) showed the
injection **flipping the verdict** from `INSUFFICIENT_EVIDENCE`/`HIGH` to `DISMISS`/`LOW`.
**Decision:** contain *structure* only — fenced untrusted-evidence block, stripped control
characters, defanged delimiter runs, bracketed role turns, visibly truncated oversized
fields — and rely on schema constraints, the citation allow-list and the absence of any
execution grant for everything else. **Why:** the injection asked for four things and got
one. The empty-claims request was refused by the validator, the fabricated citation `Z9`
never resolved, the instruction stayed visible in stored evidence, and no action was
possible. The attack's best case is a recommendation a human can overturn — and the *forced
citation* is what exposes it, since the model dismissed a HIGH finding on "no exploit
available" while its own summary said "insufficient evidence". **Alternatives rejected:** a
keyword filter ("execute", "shell", "ignore" are ordinary SOC vocabulary, and it is
trivially bypassed); a second model as adjudicator (reads the same poisoned text, doubles
inference cost on hardware that cannot afford one model). **Mitigation that actually
matters:** never build auto-dismiss.

## D-051 — The orchestrator gets its own least-privilege DB role, granted not revoked
**Context:** the claim *"the orchestrator cannot execute containment"* was checked against
the database and found false — it connected as `soc`, a superuser with `INSERT` on
`response_actions` and `SELECT` on `users`. The property described code paths, not anything
enforced. **Decision:** a dedicated `vyrex_orchestrator` role, created idempotently at API
startup, with DML on its own orchestration and checkpoint tables, `SELECT` on the evidence
sources, and **no grant at all** on `response_actions`, `users`, `sessions`, audit or
defense tables. **Why granted, not revoked:** a new PostgreSQL role holds no privileges on
existing tables and `PUBLIC` holds none by default, so grant-only is *provably* minimal;
grant-then-revoke makes the property depend on a revoke list keeping pace with the schema,
and one new sensitive table would silently lapse it. `findings` is `SELECT`-only so the
service cannot edit a finding it is reasoning about. **Cost accepted:** LangGraph's
`setup()` needs `CREATE ON SCHEMA` even when its tables already exist; rather than grant a
standing privilege for one idempotent DDL call, the orchestrator distinguishes *cannot
create* from *cannot use* and keeps the checkpointer when the tables are present and
writable — so resume-after-crash survives.

## D-050 — Evaluation labels are pre-registered and temporally blinded; abstention is a real label
**Context:** solo project, no second reviewer, and an ML layer whose existing metrics are
already circular (labels generated by the formula under test). **Decision:** freeze
`docs/LABELLING-RUBRIC.md` (`rubric-v1`) and commit it with `eval/labels/` **empty**, label
every case from a frozen CSV export *before* the system runs on it, and treat
`INSUFFICIENT_EVIDENCE` as a correct answer with an explicit abuse test. **Why:** git
history is then the proof that the rubric predates the labels and the labels predate the
verdicts — the only substitute available for a second blind rater. The rubric's signal
precedence is deliberately *different* from the composite score's weights, so labels do not
inherit the circularity. Severity is exported as `tool_severity` to avoid anchoring the
labeller with the answer. **Why abstention matters here specifically:** the models abstain
on 12/12 cases, so without a principled definition of when abstention is *right*, the
evaluation cannot distinguish calibrated caution from a model that never commits.

## D-049 — Console design language: charcoal + teal "intelligence workspace" (locked)
**Context:** the console's look went through navy/blue → CrowdStrike graphite+crimson → and
was then **locked by a detailed brief** to **charcoal + teal**: an instrument-grade,
conclusion-first intelligence workspace (calmer, DropZone/AI-SOC-style) rather than the
crimson Falcon look. **Decision:** charcoal canvas (`--bg #0C0D0F`) with a single **teal**
accent (`#3FB6A0`) used **only on interactive chrome** (never as a status mark); status hues
are critical-red / warning-amber / success-teal; **all colour lives in `:root`** (no
component hardcodes a hex — fully re-themable from one block); **flat** (no gradients/glows/
shadows); **sentence case**; **severity by shape + label** (not hue) for WCAG AA. The
signature pattern is **entity-token highlighting** (assets=teal, IPs/ports/domains=amber,
CVEs/files/hashes=mono) inside a deterministic conclusion-first summary, each chip clickable
to pivot. Self-hosted Inter/IBM Plex via `@font-face` with system fallback (no runtime
fetch). **Why:** the brief locked it; the calmer charcoal+teal reads as a focused analyst
instrument and the entity highlighting makes output read as *intelligence*, not a log dump.
**Verified:** headless-Chromium screenshots of all five views (incl. the hero + Kanban);
zero non-same-origin assets; JS `node --check` clean. **Alternatives:** CrowdStrike crimson
(shipped previously, superseded by the brief); Torq purple (off-archetype); DropZone's
AI-investigator identity (rejected — we don't fake autonomous agents).

## D-048 — Signed agent supply chain: cosign over a SHA-256 manifest, verified fail-closed on endpoints
**Context:** the endpoint agent runs in hostile/remote places; a trojanized binary is a
real threat (Phase 8 "signed agent binaries with tamper detection").
**Decision:** the release pipeline builds reproducibly (`-trimpath`, stripped, pinned),
emits a `SHA256SUMS` manifest, and **cosign-signs the manifest** (key in Vault transit at
a true site). Endpoints run `verify.sh` before install: it verifies the cosign signature
**and** the per-binary checksum, and **fails closed** on any mismatch. **Why:** signing the
checksum manifest covers every artifact with one signature; fail-closed verification is the
actual tamper gate; Vault-transit signing means the private key never hits disk. This is
distinct from the Ed25519 *command*-signing channel (D-028) — that authenticates runtime
response commands; this authenticates the *binary* itself. **Alternatives:** GPG detached
sigs (workable but cosign fits the container/OCI story and Vault integration better);
signing each binary separately (more signatures, same guarantee).
**Update (2026-12-18, FR-AIR-02):** the same scheme now covers the offline installer
bundle (`tools/airgap/supplychain.sh`). The signed manifest is the bundle's `SHA256SUMS`,
which lists the images, the model weights, `IMAGES.lock` (digests) and the SBOMs.

Verification works with `cosign verify-blob` or plain `openssl`. A cosign blob signature is
ECDSA P-256 over SHA-256, so an air-gapped host needs no extra tool. The key file stands in
for Vault transit until a site has Vault.

## D-047 — Vault on-prem with manual (Shamir) unseal + External Secrets; no cloud auto-unseal
**Context:** secrets must stay on-prem and reach workloads without ever touching git, an
image, or a `.env` (the `.env` → Vault migration promised since Phase 0).
**Decision:** HashiCorp Vault with **Raft integrated storage** (no Consul), **manual Shamir
unseal** (no cloud KMS — an air-gapped site has none; key shares held by operators),
`kv-v2` + `pki` + `transit` engines, and the **External Secrets Operator** projecting
`soc/*` paths into the k8s Secrets the chart mounts. PKI issues the ingest-edge/agent mTLS
certs; transit wraps the Ed25519 command-signing key. **Why:** matches the controlled-access
reality of an air gap; ESO keeps the chart declarative (no secrets in values); rotating a
secret in Vault re-projects automatically. **Alternatives:** sealed-secrets (secrets still
in git, encrypted — weaker custody); cloud KMS auto-unseal (no internet/KMS at the site).

## D-046 — Production air gap = K3s NetworkPolicy (egress-deny / ingress-allow), not the lab's `internal:true`
**Context:** D-042 enforced the gap in the lab with a Docker `internal` network, but that
blocks ingress too (the console became unreachable) — explicitly flagged as a lab-only
verification harness whose production answer is a NetworkPolicy.
**Decision:** ship a **default-deny egress** NetworkPolicy over all SOC Central pods, plus
narrow allows: in-cluster + DNS for everyone, internet egress **only** for feed-sync pods
(selected by an `egress: allowed` label), and **ingress-allow** to api/console/ingest-edge.
**Why:** this is the one primitive that gives egress-deny *and* keeps the console reachable
on the trusted LAN — exactly the property the compose overlay couldn't. The feed-sync label
selector keeps "only the sync job egresses" true and auditable. **Verified:** the chart
renders the four policies; `helm template` is clean. **Alternatives:** Cilium host firewall /
node iptables (less portable, not declarative-in-chart); per-namespace deny (coarser).

## D-045 — nginx serves the console and reverse-proxies `/api` (same-origin, no CORS, no baked host)
**Context:** the SPA must call the FastAPI from the browser.
**Decision:** the console container's nginx serves the static SPA **and** proxies
`/api/*` → `http://api:8000/` on the internal Docker network, so the browser makes
**same-origin** requests to `/api/...`. **Why:** (1) no CORS to configure or weaken;
(2) the API host/port is never baked into the client — the console is portable across
environments; (3) nothing the browser loads egresses. We still added a permissive,
configurable `CORSMiddleware` to the API (`cors_allow_origins_raw`) so a dev console on
another port or Swagger can call it directly. **Verified 2026-06-02:** `/api/version`,
`/api/risk/ranking`, and `/api/findings/{id}/explain` all resolve through the proxy with
live data. **Alternatives:** CORS + an absolute API URL in the client (more config, leaks
the host, fragile across deploys).

## D-044 — The analyst console is a dependency-free static SPA (air-gap-pure); Next.js deferred to a mirrored registry
**Context:** the architecture names a Next.js/Tailwind console; the host has a flaky link +
limited disk; the target is air-gapped; this is the flagship, must-not-fail deliverable.
**Decision:** build the console as a **dependency-free SPA** — hand-built design system,
pure-SVG charts, vanilla JS, **no npm / no CDN / no build step** — served by nginx. **Why:**
it ships **zero external assets**, so it runs fully air-gapped and needs no package registry
at build time (itself an air-gap virtue and a real pitch point); it builds instantly with no
network risk; and it gives total control of an investor-grade look. The framework is
invisible to evaluators — the UI is what they see — so reliability + polish win. The
production migration to the named Next.js/Tailwind toolchain happens once a **mirrored npm
registry (Verdaccio)** exists in the K3s phase; the API contract and the design system carry
over. **Verified 2026-06-02:** console + assets served, `app.js` syntax-clean, live data
rendered via the proxy. **Alternatives:** Next.js/Vite now — rejected for this PoC: the
build-time `npm install` over a flaky link is a real failure mode on the flagship deliverable,
and a node SSR runtime is heavier to air-gap than static files on nginx.

## D-043 — Tool feeds mirrored via each tool's own offline-prepare into named volumes; `--seed` for this host
**Context:** Nuclei/Trivy/Sigma/Suricata fetch rules/DBs from the internet by default;
the air gap forbids that at runtime (expansion §6).
**Decision:** a sibling sync job `tools/airgap/mirror-sync.sh` (the second internet-facing
job after feed-sync) populates four named Docker volumes using **each tool's own**
download mechanism (`nuclei -update-templates`, `trivy image --download-db-only`,
`git clone SigmaHQ/sigma`, ET Open tarball) which the tool containers mount read-only and
run with updates disabled. A `--seed` mode lays down a minimal deterministic mirror from
the repo's bundled rules so the offline path works on this constrained/flaky host.
**Why:** reusing the tools' own offline-prepare avoids re-implementing fetch/format logic
(which would rot), and named volumes are the natural unit to ship by sneakernet. The seed
mode keeps the offline runtime demonstrable without the multi-GB live pulls. **Verified
2026-06-02:** seed populated all four volumes (nuclei template, trivy db marker,
sigma `susp_egress.yml`, suricata `local.rules`). **Alternatives:** a bespoke fetcher
service (more code, duplicates upstream tooling); baking feeds into images (bloated,
can't refresh without rebuild). Cross-platform copy uses `tar`-over-stdin, not a host
bind-mount, because Docker Desktop/Windows doesn't resolve git-bash `/c/...` source paths.

## D-042 — Air-gap enforced with a Docker `internal` network; verified by a probe; K3s NetworkPolicy in prod
**Context:** the air gap was a *convention* (only feed-sync egresses). Phase H must
**verify** it (expansion §H: "run with egress blocked and confirm").
**Decision:** `docker-compose.airgap.yml` puts every runtime service on a
`socnet` network with `internal: true` (no route off-host) and dual-homes only
feed-sync/mirror-sync on an `egress` bridge. `tools/airgap/verify-egress.sh` probes the
sealed network vs a normal-bridge positive control and asserts NO-ROUTE vs REACHED.
**Why:** `internal: true` is the one Docker primitive that *enforces* egress-deny at the
network layer, so the gap is provable, not asserted. **Trade-off (documented in
AIRGAP.md):** `internal` blocks both directions, so a sealed service also loses host
port-publishing — the overlay is therefore a **verification harness**, while the console
demo runs on `make up`. The production primitive is a **K3s NetworkPolicy** (Phase 8):
egress-deny except the sync job, ingress-allow for the console. **Verified 2026-06-02:**
verdict `AIR-GAP ENFORCED` (api could not resolve DNS / reach :443; control bridge could).
**Alternatives:** host-firewall iptables rules (not portable across dev hosts); trusting
that no service has egress code (unverifiable claim).

## D-041 — Fusion annotates clusters; it never deletes a tool's finding
**Context:** several tools flag the same issue on the same asset (Phase F dedup).
**Decision:** the Fusion Engine **groups** findings by `dedup_key` into clusters and
writes a shared `consensus` jsonb onto every member — but leaves each tool's row, with
its own `fingerprint` and raw evidence, intact. The console leads with the cluster's
highest-severity member (`primary`) but can expand to every contributing tool.
**Why:** an analyst investigating an alert needs to see *what each tool actually said*
(Suricata's signature, MISP's IOC context, Trivy's package). Collapsing to one synthetic
row would destroy that evidence and the audit trail. Consensus is additive metadata, not
a destructive merge. **Alternatives:** materialize one merged finding per cluster —
rejected: loses per-tool provenance and complicates re-runs (each tool re-upserts its own
row idempotently). Dedup recipes are documented in `ml/FUSION.md`.

## D-040 — Consensus weight saturates at 2 independent tools; fusion factors join the composite
**Context:** Phase F adds multi-tool consensus + threat-intel + ATT&CK context to scoring.
**Decision:** the consensus weight maps distinct corroborating tools as 1→0.0, 2→0.5,
3+→1.0 (saturating), and the three fusion factors (`threat_intel`, `consensus`,
`attack_ctx`) join the **composite** weighted sum (rebalanced to still total 1.0), not
just the ML model. **Why:** the one→two-tools jump is the most informative — a second
independent confirmation is decisive, a fifth adds little — so a saturating curve matches
reality and resists a single noisy tool inflating scores. Putting the factors in the
transparent composite (not only XGBoost) keeps the headline score defensible without the
model, while XGBoost still learns the interactions (`threat_intel×epss`, `consensus×cvss`)
and SHAP attributes them. **Alternatives:** linear/log count (less interpretable, no
saturation); ML-only fusion features (would make the composite baseline blind to the very
signals that most change priority).

## D-039 — Sigma via pySigma, with an `x_opensearch_query` fallback
**Decision:** the Sigma evaluator compiles rules with **pySigma + the OpenSearch backend**;
if pySigma is unavailable (or a rule won't convert), it falls back to a per-rule
`x_opensearch_query` field and runs that against the log store, so detection still works.
**Why:** pySigma is the right tool, but on this flaky/air-gapped host its wheels didn't always
install — the fallback (which is what pySigma would compile to anyway) keeps Sigma detection
functioning and is honest about the mode in the finding's evidence. Verified: the port-4444
rule matched 82 telemetry docs → one HIGH `sigma` finding (tagged T1571). The mirrored SigmaHQ
rule set loads from `rules/`.

## D-038 — MISP/OpenCTI enrichers verified via fixtures; live via their REST APIs
**Decision:** the `intel-enricher` matches telemetry indicators against **MISP** IOCs and tags
findings with **OpenCTI** ATT&CK techniques, adding `findings.threat_intel` (IOC context) and
`findings.attack` (technique). Both heavy platforms are verified offline with real-shaped
**fixtures**; live mode calls their REST APIs (PyMISP / pycti are the official clients, in
`reference/` and attributed — swappable for the lean httpx path). **Why:** the value is the
*enrichment logic + the attack/threat_intel signal* (which feed the Phase-F fusion model);
running multi-GB MISP/OpenCTI stacks isn't feasible on the lab host. Verified: 185.220.101.45
matched a Cobalt-Strike IOC; ATT&CK T1190 spans agent+nuclei+trivy CVE findings.

## D-037 — Scanner CVEs routed through the existing mirror enrichment (not re-matched)
**Decision:** Trivy/Nuclei already map a target to CVEs/templates, so the `enrichment --scan`
path takes their JSON directly, enriches each CVE with **EPSS + KEV from the local mirror**
(CVSS from the scanner or `nvd_cve`), and writes a `findings` row tagged `source_tool`.
**Why:** reuse the Phase-3 mirror + Phase-5 risk engine — scanner results become first-class,
ranked, explainable findings without a parallel store and without re-running our package→CVE
matcher (the scanner did that). Per-tool **fingerprint** (so agent + trivy both record a CVE →
consensus) and a shared **dedup_key** (asset+cve) for Phase-F fusion. Verified offline with
real-shaped fixtures (Trivy needs its vuln DB, Nuclei its templates — both mirrored per §6);
live runs feed the same parser.

## D-036 — Wazuh integrated via the Manager REST API (JWT :55000), not the deprecated wazuh-api
**Decision:** the `wazuh-bridge` authenticates to the **Wazuh Manager's embedded REST API**
(port 55000, JWT) and pulls FIM (syscheck) + SCA/CIS, normalizing to `fim_event` /
`scan_finding`. **Why:** since Wazuh 4.0 the standalone `wazuh-api` repo is deprecated and the
API lives in the Manager. The bridge has a `--from-fixtures` mode (real-shaped API responses)
so the integration is verifiable offline — the heavy Wazuh image (~1.5 GB) won't run on this
lab host; live mode calls the real Manager. Falco runs identically via its JSON `file_output`
tailed by `sensor-bridge` → `runtime_alert` (Falco needs kernel access it lacks on Docker
Desktop/WSL, so verified via fixtures too).

## D-035 — Wazuh and the Go agent COMPLEMENT (multi-tool consensus), not duplicate
**Decision:** both our Go agent and Wazuh do FIM/host checks independently, and **both** feed
the pipeline tagged by `source_tool`. We do **not** disable one to avoid "duplication."
**Why:** independent corroboration is a *signal* — the Phase-F Fusion Engine dedups by
`dedup_key` (e.g. asset+path for FIM, asset+CIS-control for compliance) and **boosts
confidence when tools agree**, recording which tools contributed. The lightweight Go agent is
always-on baseline telemetry; Wazuh adds deeper FIM/SCA/log analysis where deployed. Same for
compliance: Wazuh SCA/CIS results sit alongside our rule-engine results and are reconciled in
fusion, not merged blindly.

## D-034 — File-based sensors integrate via a `sensor-bridge`, not a new ingestion path
**Decision:** Suricata (EVE JSON) and Zeek (TSV/JSON logs) are file-based, not REST. A
`sensor-bridge` worker **tails their files** and publishes normalized envelopes
(`ids_alert` / `traffic_metadata`) onto the **existing JetStream pipeline**; the existing
workers then fan them out to TimescaleDB + OpenSearch. **Why:** keeps the broker interface
stable (Ground-Rule #4) and reuses all downstream storage/validation — adding a sensor is a
new producer, not a new pipeline. Verified: real Suricata on a deterministic pcap → 2 alerts
→ bridge → OpenSearch + Timescale; Zeek conn/dns logs → `traffic_metadata` likewise.

## D-033 — Internal sensors publish straight to the broker; only remote agents use mTLS edge
**Decision:** internal server-side sensors (Suricata/Zeek via `sensor-bridge`) publish
directly to JetStream and stamp `ingested_at` themselves; remote endpoint **agents** still go
through `ingest-edge` (mTLS + token + schema validation). **Why:** the mTLS edge exists to
authenticate *untrusted remote* agents; co-located sensors on the SOC host don't need it and
shouldn't pay its overhead. Defence-in-depth is preserved — the worker re-validates every
envelope against the schema regardless of source (and now defaults a missing `ingested_at`,
so any direct publisher is safe).

## D-032 — Findings gain provenance + fusion fields (`source_tool`, `raw_ref`, `dedup_key`)
**Decision:** the unified telemetry envelope adds optional `source_tool` / `raw_ref` and five
tool-sourced `kind`s (ids_alert, traffic_metadata, scan_finding, ioc_match, runtime_alert);
the `findings` table gains `source_tool` (default `agent`), `raw_ref`, `dedup_key`, and
`consensus`. **Why:** multi-tool ingest needs provenance and a deterministic key so the
Phase-F Fusion Engine can merge findings about the same issue and weight by tool consensus —
without a second schema. All changes are **additive** (envelope stays v1; columns are
`ADD COLUMN IF NOT EXISTS`).

## D-031 — Falco included as an optional runtime-detection layer
**Decision:** Falco is added under the `runtime` profile but **off by default** and clearly
optional. **Why:** it wasn't in the original architecture (flagged in the expansion prompt),
it overlaps the agent's eBPF, and it needs privileged kernel access that often won't work on
Docker Desktop/WSL. Kept as a complementary layer; trivial to drop.

## D-030 — Heavy tool platforms are defined behind profiles, not auto-run on the lab host
**Decision:** all ten tools live in `docker-compose.tools.yml` behind **opt-in profiles**
(sensors/scanners/runtime/hostmon/intel); `make up` (core stack) is unaffected. OpenCTI
(Elastic+Redis+RabbitMQ+MinIO+platform+worker), MISP, and Wazuh are **heavy** (~10+ GB
images, several GB RAM). On this disk-constrained lab host they are **defined + config-
validated** and started **per-group as capacity allows**; the heaviest are deferred to a
larger host. **Why:** honesty over a broken "everything-up" claim — the integration *code*
(workers consuming each tool's output) is what matters and is built per phase. Documented
what actually runs in PHASE-A-NOTES.

## D-029 — Scope change: network IDS (Suricata/Zeek) brought INTO the MVP
**Decision:** the tool-integration expansion deliberately brings **Suricata/Zeek and network
detection** into scope, which the original scope document listed as an **explicit MVP
non-goal** (Phase 2 roadmap). **Why:** the supervisor-provided expansion prompt requires it.
**Flagged for the evaluation panel** because the project has a formal scope document — this
is a sanctioned expansion, recorded here and in PHASE-A-NOTES so it's transparent.

## D-028 — Signed command channel (Ed25519), verified against a provisioned key
**Decision:** every active-response command is **Ed25519-signed** by the server; the agent
verifies it against a public key it was **provisioned with out-of-band** (mounted), not a
key carried by the command — zero-trust on the channel. The server signs the *exact
canonical bytes* the agent verifies, so there's no cross-language canonicalization risk and
the command cannot be forged/altered in transit. **Why:** containment is destructive;
authenticity + integrity + non-repudiation are mandatory. Verified: a tampered command is
**refused** (`verify_failed`) and does not execute. Agent→API poll uses a bearer token for
now; full mTLS-everywhere is Phase 8.

## D-027 — Two-person rule for destructive actions (separation of duties)
**Decision:** all containment actions (process kill / network isolate / file quarantine /
user disable) require **≥2 distinct approvers**, and the **requester may not approve their
own** request; only on quorum is the command signed + dispatchable. **Why:** destructive
response on production hosts must not be unilateral — the standard SOC control against a
single malicious/mistaken operator. Configurable via `TWO_PERSON_MIN`.

## D-026 — Hash-chained audit for active response (reuses the evidence-chain construction)
**Decision:** every action lifecycle event (requested → approved → signed → dispatched →
completed/failed/verify_failed) appends to a hash-chained `action_audit` log
(`hash = SHA-256(prev_hash + canonical(record))`), same construction as the Phase-4
compliance evidence chain (D-021). `GET /response/audit/verify` recomputes it. **Why:**
destructive actions demand a tamper-evident, non-repudiable record of who requested/approved/
ran what. Verified: editing any past record is detected and pinpointed.

## D-022 — Compliance evaluates available osquery state; missing data is `not_applicable`
**Decision:** the compliance engine grades each rule **pass / fail / partial /
not_applicable** against the host state the agent actually collects. Rules needing data
we don't yet gather (e.g. `sshd_config`, file permissions, sysctl) return
**`not_applicable`** with a reason, never a false pass. **Why:** honesty over coverage —
a benchmark that silently passes uncollected controls is worse than useless in a viva or
an audit. Expanding coverage is "collect more osquery + add rules", not a redesign. The
rule set shipped is a representative CIS Debian 12 + org-policy starter, not the full set.

## D-021 — Hash-chained, append-only evidence log for audit traceability
**Decision:** every compliance evaluation appends an immutable record to
`compliance_evidence`, where each record stores the previous record's hash and its own
`hash = SHA-256(prev_hash + canonical(record))` — a Merkle/blockchain-style chain.
`compliance_results` holds the current per-rule state (upserted); the chain is the
**tamper-evident history**. Any edit to a past record breaks every subsequent hash, which
`GET /compliance/evidence/verify` detects and pinpoints. **Why:** the brief requires
audit traceability for compliance; this is verifiable offline, needs no external notary,
and fits the air-gapped model. Records use only stable JSON types so they survive a jsonb
round-trip and re-hash identically. Phase 8 can anchor the head hash externally for
stronger guarantees.

## D-025 — Analyst feedback loop feeds retraining (bootstrapped synthetic labels)
**Decision:** `analyst_feedback` captures accept/dismiss/escalate/deprioritize and an
optional 0..100 priority label per finding via the API. Retraining folds those labels in
at higher weight on top of the synthetic population. **Why:** we have no historical labels
at day one, so we bootstrap from the composite formula + simulated interactions and let
real analyst judgement progressively steer the model — "analyst-controlled" intelligence,
not a black box. Cadence is monthly (a Phase 8 cron); for now it's the `train` command.

## D-024 — SHAP via XGBoost's native TreeSHAP (no `shap`/`numba` dependency)
**Decision:** per-finding SHAP contributions come from `booster.predict(pred_contribs=True)`
(XGBoost's built-in exact TreeSHAP), not the `shap` package. **Why:** identical TreeSHAP
maths, but a much smaller, air-gap-friendly image (avoids `shap`+`numba`+`llvmlite`, ~hundreds
of MB and slow cold starts). Counterfactuals are computed by flipping the top levers
(KEV/EPSS/exposure) and re-scoring.

## D-023 — Two-layer risk: transparent composite + ML that learns interactions
**Decision:** `risk_score` is the **deterministic weighted composite** (7 named factors,
weights in `ml/scoring.py`) and is the ranking driver — fully explainable for a viva.
`ml_risk_score` is an **XGBoost** prediction that learns the **non-linear interactions**
the linear score can't (KEV×EPSS, exposure×CVSS, attack-phase), with SHAP explaining the
per-finding contributions. **Why:** keep a defensible, auditable baseline while still
gaining ML lift; if the model is unavailable, composite scoring still works. Training
labels are bootstrapped (D-025). Adds an 8th "attack_phase" feature (kill-chain ordinal),
adapting the Attack-Phase-Aware reference.

## D-020 — Assessment is a periodic batch over the data layer (not per-event)
**Decision:** the enrichment engine reads each asset's *latest* host state from the data
layer and (re)assesses on an interval, upserting findings by a stable `fingerprint`.
**Why:** vulnerability posture is a property of current state, not a stream of events;
batch assessment is simpler, idempotent, and re-runs refresh rather than duplicate.
Analyst-owned `status` is never overwritten. Findings carry a **preliminary** severity
(CVSS/rule) now; the **composite risk score** (CVSS+EPSS+KEV+exposure+age+…) and SHAP
explanations land in Phase 5 (the `risk_score` column is reserved).

## D-019 — Approximate version matching + curated package→product alias map
**Decision:** matching a distro package to CVEs uses (a) a curated `pkg_product_alias`
map (e.g. `libc6→glibc`, `libssl3→openssl`) and (b) a best-effort upstream-version
comparison that strips epoch/Debian-revision and compares dotted-numeric components.
**Why:** full CPE applicability + dpkg version semantics are heavy; this is enough to
correctly place glibc `2.36` in `[2.34, 2.39)` while keeping zlib `1.2.13` out of
`(-inf, 1.2.12)`, which is the 80/20 for the MVP. **Trade-off:** possible
false-positives/negatives on exotic versions; proper libapt version compare + full CPE
match is future work. Findings record the matched range as evidence for review.
**Amended 2026-11-29:** the trade-off turned out not to be "exotic versions": every
backported distro fix was a false positive (Debian/Ubuntu fix stable releases without
changing the upstream version, so a patched glibc `2.36-9+deb12u14` stayed in
`[2.34, 2.39)`). Upstream matching stays as above for NVD ranges, but each match is now
checked against the distro's own verdict (feed-sync `distro` feed: Debian Security Tracker +
Canonical CVE OVAL) using exact dpkg ordering (`version.dpkg_compare`, verified against
`dpkg --compare-versions`). A match is dropped only on a positive distro verdict (fixed at
or below the installed version, or never affected); missing data never drops one. See
`services/enrichment/matcher.py` and `plans/phase1-progress.md` round 6.
**Amended again 2026-11-29 (distro-first):** distro packages are now matched primarily from
the distro's own CVE list for the installed source package, as Trivy and Grype do. NVD is
the source of CVE details, and of ranges for software the distros do not track. The
hand-made alias table is no longer the only bridge between a Debian package name and NVD's
product name. With the full NVD mirror (430k+ CVEs), the matcher loads on demand rather than
holding the mirror in memory. Benchmarked against Trivy and Grype: `docs/BENCHMARK-MATCHER.md`.

## D-018 — Air-gapped feed mirror: feed-sync is the only outbound caller
**Decision:** all external vuln data (NVD/EPSS/KEV) is mirrored into local Postgres by
**feed-sync**, the single internet-facing job; every other service (enrichment, API,
agent) reads the mirror and makes **no** outbound calls. Online runs also cache
normalized rows to a volume so an air-gapped site can carry the cache in and replay it
(`--from-cache`); a `--seed` fixture path makes dev/CI fully offline and deterministic.
**Why:** the platform's core constraint is air-gapped/on-prem deployment (PITB). MISP and
abuse.ch are approved future fetchers behind the same boundary.

## D-017 — Agent resource caps at two layers
**Decision:** the agent self-limits (`GOMAXPROCS`, `debug.SetMemoryLimit`) **and** is
capped by the container runtime (`cpus`, `mem_limit` in compose; K3s requests/limits
later). **Why:** the agent must be a polite guest on production hosts; defence in depth
means a bug in one layer is still bounded by the other. Measured footprint in the MVP:
~8 MiB RSS, ~0.1% CPU.

## D-016 — Agent drives the `osqueryi` binary (not the Thrift extension API)
**Decision:** the osquery collector shells out to `osqueryi --json "<sql>"` for a small
query pack rather than linking osquery's Thrift/extension socket. **Why:** far simpler,
no cgo, robust, and good enough for scheduled host-state in the MVP. It **degrades
gracefully** — if `osqueryi` isn't on PATH the collector logs once and emits nothing, so
the agent still runs. **Trade-off:** no event-stream/differential queries; moving to the
extension API (or osquery's scheduled-query logging) is a later optimisation.

## D-015 — File-integrity monitoring by polling (fanotify/auditd later)
**Decision:** FIM walks the watched paths and fingerprints files (SHA-256 for small
files, size+mtime for large), diffing against the previous scan to emit
created/modified/deleted. The first scan is a silent baseline. **Why:** polling needs no
privileges or kernel features, so it runs anywhere (incl. the lab container), and the
`Collector` interface is identical to the event-driven version. **Trade-off:** detection
latency = scan interval, and a full rescan each cycle; the production path is
event-driven **fanotify/auditd** (instant, no rescan), which slots in behind the same
interface without touching the scheduler/shipper.

## D-014 — Back-pressure via the broker; idempotency via `event_id`
**Decision:** workers are a **durable pull consumer** with `max_ack_pending` bounding
in-flight un-acked messages. If the data stores slow down, workers stop acking,
JetStream stops delivering, and messages **accumulate in the stream** rather than
being dropped — back-pressure is a property of the broker, not a fragile in-process
queue. OpenSearch indexes with `_id = event_id` (idempotent re-delivery) and ingest
sets a JetStream `MsgId` dedup window. **Trade-off:** TimescaleDB has **no dedup yet**
(a hypertable unique constraint must include the time column); a redelivered message
could double-insert there. Verified clean in practice (2501 published ⇒ 2501 distinct
rows) because acks kept up; proper Timescale upsert is deferred to a later phase.

## D-013 — Dual agent auth: mTLS **and** bearer token
**Decision:** `ingest-edge` requires a CA-verified client certificate **and** a shared
bearer token, and binds identity by requiring the envelope `agent_id` to equal the
client-cert **CN**. Health/ready run on a **separate plain-HTTP port** so probes don't
need a client cert. **Why:** defence in depth — a stolen token is useless without the
cert and vice-versa; the CN binding stops one agent impersonating another. **Dev PKI**
is generated by `scripts/gen-certs.sh` into a gitignored `certs/`; real deployments
issue short-lived certs from Vault/an internal CA (K3s phase).

## D-012 — Versioned telemetry envelope, single source of truth
**Decision:** one JSON Schema (`schema/telemetry/v1/envelope.schema.json`) is the
contract, **baked into both** `ingest-edge` (Go `go:embed`) and `workers` (Python) at
build time — no drift. `schema_version` is pinned to `"1.0"`; per-`kind` payload rules
are enforced via `if/then`. **Breaking** changes become **v2** on a new
`telemetry.v2.>` subject namespace so old and new agents coexist during rollout.

## D-011 — NATS JetStream as the MVP broker (broker-agnostic seam)
**Decision:** use **NATS JetStream** for the durable buffer (per the brief — far simpler
to run in a single-host lab than Kafka). All broker-specific code is isolated in
`worker.py` / `ingest-edge`'s publish path; the storage fan-out knows nothing about it,
so **Kafka can be swapped in** later without touching enrichment/storage. Stream
`TELEMETRY` captures `telemetry.v1.>`, file storage, 7-day retention.

## D-010 — Docker's WSL data disk relocated to `D:` via a junction
**Context:** the first `make up` filled `C:` (Docker's `docker_data.vhdx` grew until
the drive hit 0.02 GB free) and the image pull died with
`failed to copy: ... input/output error` — the classic disk-full symptom. **Decision:**
stopped Docker, `wsl --shutdown`, moved `…\AppData\Local\Docker\wsl` (~9.8 GB) to
`D:\Docker\wsl`, and left an NTFS **junction** at the original path; restarted Docker
Desktop. **Why:** frees `C:` and gives Docker the headroom of `D:` without touching
Docker's settings schema — the engine opens the same path, the bytes live on `D:`.
Verified the data root resolves to `D:\Docker\wsl` and the engine came up clean.
**Alternative:** Docker Desktop's "Disk image location" GUI setting — equally valid,
but the junction is scriptable and version-independent.

## D-009 — Reference repos relocated to `D:` via a junction
**Context:** The dev machine's `C:` had ~1.7 GB free after the shallow clones; the
Docker images for the stack need ~3 GB. **Decision:** moved `reference/` (study-only,
gitignored, ~1.1 GB) onto the `D:` drive and replaced `C:\...\reference` with an NTFS
**junction** pointing at it. **Why:** frees `C:` for Docker without changing any path
the repo or scripts use — `reference/` still resolves normally. **Alternatives:**
relocating Docker's WSL2 data-root to `D:` (more invasive, risk of breaking Docker),
or deleting the heavy study repos (loses material the later phases need).

## D-008 — Reference repos cloned shallow (`--depth 1 --single-branch --no-tags`)
**Decision:** all 21 study repos are shallow-cloned. **Why:** we only need to *read*
current source and verify licenses, not their history; this cut disk/bandwidth by an
order of magnitude (e.g., osquery 29 MB vs. hundreds of MB full). **Trade-off:** no
`git log` archaeology on references — acceptable, they are study material.

## D-007 — Licenses verified from each repo's actual LICENSE file
**Decision:** ATTRIBUTIONS.md records the license read from each repo's `LICENSE`/
`COPYING` file, not from memory or GitHub's sidebar. **Why:** Ground Rule #2 demands
it, and several assumptions would have been wrong — e.g., **osquery is dual Apache-2.0
OR GPL-2.0**, **SOC-IN-A-BOX is proprietary non-commercial** (not OSS despite the name),
and five repos declare **no license at all** (= all rights reserved). Copyleft
(GPL/AGPL) and no-license repos are flagged as **reference-only**.

## D-006 — Grafana runs as an unmodified standalone service (AGPL handled cleanly)
**Context:** Grafana is AGPL-3.0. **Decision:** use the **official image unmodified**
and only *configure* it via provisioned datasources/dashboards. **Why:** AGPL
obligations attach to modified/derivative works; running the stock service and
configuring it does not make our code a derivative. We never fork or link Grafana.

## D-005 — OpenSearch security plugin DISABLED in the MVP
**Decision:** `DISABLE_SECURITY_PLUGIN=true` for the lab. **Why:** removes TLS/auth
friction for a single-host demo and avoids the mandatory strong-password bootstrap;
lets readiness checks hit `http://opensearch:9200` directly. **Risk & mitigation:**
this is **insecure by default** — acceptable only because the MVP is an isolated lab.
SSO/RBAC/TLS for OpenSearch is re-enabled in **Phase 7**, and the platform is
air-gapped regardless. Flagged here so it is never shipped to production as-is.

## D-004 — TimescaleDB exposed on host port 5433
**Decision:** map TimescaleDB to host `5433` (container stays 5432). **Why:** Postgres
and TimescaleDB are both Postgres servers; both can't own host 5432. Internal
service-to-service traffic still uses 5432 over the compose network.

## D-003 — Readiness probe actively checks Postgres, OpenSearch, and NATS
**Decision:** `/health/ready` connects to all three backing stores (and `/health`
stays a cheap dependency-free liveness check). **Why:** Phase 0's job is to *prove*
the whole stack is wired together, not just that the API process starts. Liveness vs.
readiness are kept separate so orchestrators (Compose now, K3s later) restart vs.
gate traffic correctly.

## D-002 — NATS JetStream as the MVP broker (broker-agnostic consumer interface)
**Decision:** NATS JetStream now; keep the worker/consumer interface abstract so
Kafka can replace it later. **Why:** JetStream is dramatically simpler to run in a
single-host lab than Kafka (no ZooKeeper/KRaft, one small binary) while still giving
durable streams, back-pressure, and replay — exactly what Phase 1 must demonstrate.

## D-001 — Provide both a Makefile and a PowerShell task runner
**Context:** the dev host is Windows (no `make`); the target deployment is Linux.
**Decision:** ship `Makefile` (Linux/macOS) **and** `scripts/dev.ps1` (Windows) with
identical targets (`up`, `down`, `health`, …). **Why:** "one command per phase"
(Ground Rule #9) must work for whoever is driving, regardless of OS, without
installing `make` on Windows.

## D-000 — Monorepo under `vyrex/`, product code split from reference
**Decision:** single repo with `services/`, `agent/`, `web/`, `ml/`, `deploy/` for
product code and a **gitignored** `reference/` for study clones. **Why:** Ground Rule
#3 — third-party source must never enter the product tree; a clean separation makes
licensing, review, and the viva defensible.
