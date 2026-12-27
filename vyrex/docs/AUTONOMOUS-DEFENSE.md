# Autonomous defense

VYREX can stop an attack by itself for a few minutes, and it asks two people about everything that lasts longer or cannot be undone. This page says what it does, what it refuses to do, how to switch it on, and how to prove that it works on a given day.

Code: `services/api/app/autodefense.py` (the engine), `services/api/app/timed.py` (actions that end by themselves), `services/api/app/routers/defense.py` (endpoints), `services/intel-enricher/defense.py` (detection), `agent/block.go`, `pause.go`, `reflex.go`, `mend.go`, `timed.go`, `outbox.go` (the host). Console: Automate, Autonomous Defense. Decision: D-083.

## The rule that never changes

Only an action that ends by itself may start without a person. There are two: blocking an address and freezing a login session. Killing a process, cutting a host off, moving a file and locking an account always need two different people, at every level (PRDS FR-REJ-02, FR-RSP-02).

Three separate places hold this rule. The engine asks people when an action cannot undo itself, each level has a list of what it allows, and the function that signs commands refuses anything else. The agent adds its own: a standing order that names another action is refused on the host, even with a valid signature.

## What happens, step by step

1. The agent reads the kernel's audit records and sends them to the server.
2. The detection worker looks at new records every few seconds (`INTEL_LOOP_SEC`) and writes findings.
3. The engine looks at new findings every two seconds (`DEFENSE_INTERVAL_S`). It acts only on something exact that the host reported: an address, a login session or a file. A high risk score is no reason to act, because a score describes a weakness and names nobody.
4. If it may act, the decision, the signed command and the audit records are stored together or not at all.
5. The agent holds a request open at the server, so a command arrives as soon as it is signed. It checks the signature, applies its own limits, acts, and reads the result back from the kernel.
6. Only that report makes the console say "in force". Until then it says "waiting for the agent".
7. When the time is up the action ends on the host, with or without the server.

## What it reacts to

| What the host saw | What the engine wants | Alone? |
|---|---|---|
| Someone opened a decoy file | freeze that login session, block the address it came from | yes, if the level allows |
| Someone tried to switch off the recorder | the same | yes, if the level allows |
| Eight or more failed logins from one address, each on its own connection, within ten minutes | block the address; if a login then worked, freeze that session too | yes, if the level allows |
| A connection to an address on the threat list | block it for an hour; for a critical entry also ask to cut the host off | the block only |
| A critical detection inside a login session | freeze the session | yes, if the level allows |
| A file that matches a malware pattern | quarantine it | never, two people |
| A protected configuration file changed | put the good copy back | never, two people |

One connection with many wrong passwords is not counted as guessing: the SSH server ends that by itself.

## The levels

| Level | Alone | Everything else |
|---|---|---|
| Only ask (`advisory`, the default) | nothing | two people |
| Block addresses (`reversible`) | block an address | two people |
| Block and freeze (`full`) | block an address, freeze a login session | two people |

An administrator asks for a higher level, and a second person (administrator or approver) agrees within an hour. The agreement lapses after the time they chose, 30 days at most, and then the engine only asks again. One person can lower the level or press the emergency stop.

**Emergency stop.** From that moment nothing is done alone. Commands that no agent has fetched are withdrawn, standing orders are called back, and what the engine or a standing order has in force is ended. A block that people asked for stays. The answer names hosts that could not be reached.

## When it holds back

The first reason that applies is written down with the decision:

- The address is on the site's never-block list (`DEFENSE_NEVER_BLOCK`).
- The host said that it cannot do this, for example because `nft` is missing.
- A person refused or ended the same action in the last 24 hours.
- The host is on the list where people decide (`DEFENSE_PROTECTED_HOSTS`).
- The event is older than 15 minutes.
- There were six automatic actions on this host, or 30 in all, within the last hour.
- Five automatic actions failed within the last hour.
- The address is already blocked on five hosts, so many people may share it.

The agent has the last word. It refuses to block its own address, its gateway, its DNS servers, the VYREX server and its own never-block list. It refuses to freeze a session that runs a service, a session it runs in itself, and the accounts in `DEFENSE_NEVER_PAUSE`. If one process cannot be frozen, all of them are woken again. No signed command can switch these refusals off.

A block lasts 15 minutes, then 30, then 60 for an address that keeps coming back, up to a day. A freeze lasts 10 minutes. The nftables entry has its own timer, so the kernel ends a block even if the agent is gone. A freeze is ended by the agent, also after a restart.

## Standing orders: when the server is gone

An attacker may cut a host off from the server. For that case two people can approve an order in advance: "if a decoy is opened on this host, freeze the session and block its address for ten minutes". The agent stores the order as it was signed, checks the signature every time it loads it, and acts at once when its own sensor sees the event. An order can only name the two actions that undo themselves, runs at most three times an hour and ends after 31 days at the latest. What the host did while the server was away is reported when the server is back.

## File repair

At its first start the agent keeps copies of the files an intruder changes to stay on a host (`MEND_PATHS`: sudo rules, cron, PAM, SSH, systemd units). When one changes, two people can approve putting the copy back. Their approval is for the version they saw, so the agent refuses if the file has changed again. The replaced version is kept as evidence, and the repair can be undone.

## Is it working today?

`GET /defense/health`, shown at the top of the console page, checks every link: engine, detection, signing key, hosts listening, hosts able to act, clocks. If one that is needed is missing, it says that the server would do nothing.

A fire drill proves the rest. The agent reports a harmless marker that names an address belonging to nobody (192.0.2.x). Detection has to find it, the engine has to decide, and the host has to block that address for one minute, with the same code and firewall as in a real attack. The console shows the time of every stage, or the stage where it stopped. Drills are never counted in the track record.

## Switching it on

1. Detection runs all the time, every 5 seconds (`INTEL_LOOP_SEC` in `.env`), from the first `make up`. Put the administrators' machines, scanners and monitoring into `DEFENSE_NEVER_BLOCK`.
2. Start the agent with its own credential: `make agent-run`. Without one it cannot fetch commands.
3. The host needs `nftables`. The packaged agent runs as root. The demo container has the right for its own network only (`cap_add: NET_ADMIN`).
4. Start a fire drill in the console, or three with `bash scripts/lab/defense-drill.sh <folder>`.
5. Ask for a level, and let a second person agree.

`make detection-off` stops the continuous detection, for example before a speed test.

## What is proven, and what is not yet

Tested on a laptop on 27 December 2026:

- `services/api/tests/test_autodefense.py`: the engine's rules against a real database.
- `services/api/tests/test_autodefense_agent.py`: the real server over HTTP and the real agent. It covers a drill, password guessing, ending a block early, a standing order with the server switched off, the emergency stop, a file repair, and with `CHAIN_FULL=1` a one-minute block that ends by itself. The firewall and `/proc` are played by stand-ins.
- Eight deliberate faults were put into copies of the code (for example "ignore the emergency stop", "act at the lowest level", "never end a block"). The tests now catch all of them. Three were missed at first, and the tests were extended for those.

Not yet done, because it needs Docker or the lab:

- The block and the freeze on a real Linux kernel: `bash scripts/lab/isolate-lab.sh` (lab step `host-isolation`).
- A fire drill through the real message broker, with real times: lab step `defense-drill`. Until then no reaction time may be quoted.
- A real attack from another machine.

Limits to say openly:

- Password guessing is counted per address. An attacker who uses many addresses stays below the limit.
- Freezing needs a login session. A program that broke in through a web server has none, so the engine cannot freeze it.
- A frozen program is not removed. The freeze gives people time to look and decide.
- Whoever has full control of the host can stop the agent. The try is reported if the recorder still sees it.
- An attacker who shares an address with real users can get them blocked for a while. The never-block list, the limit of five hosts and the short times are there for this.

## Decision support before acting (FR-RSP-05)

Two read-only views (`services/api/app/decision_support.py`) answer the questions an analyst
and an approver ask before anything is sent to an agent.

**Fix-first plan** (`GET /assets/{host}/fix-plan`; host drawer in the console). Open CVE
findings with a distro fix are grouped into one upgrade command per source package (libc6 and
libc-bin are one `apt-get install --only-upgrade`, because one upgrade fixes both). A command's
share is the predicted exploitation risk it removes (1.0 for a CISA-KEV CVE, else the exploit
model's probability, each CVE counted once per command) over all removable risk on the host,
so the shares sum to 100% and the list in order is the fewest commands for the most risk. Risk
no command can remove (no fix yet) is reported beside the plan, not folded into it. On the
demo estate (2026-12-18): host-lab-01, 7 of 33 commands remove 80% (libssl3 alone 38%);
wazuh-monitored-01, 5 of 19; lab-vm-01 has no fixable CVE and the plan says so.

**Blast radius** (`GET /actions/{id}/blast-radius`, and `GET /assets/{host}/blast-radius?action_type=`
before requesting; shown in the approval gate). From the host's latest snapshot (osquery
`listening_ports` and `logged_in_users` of the newest snapshot id, processes and flows of the
24 h before its last event): isolating a host lists every service, connection and session;
killing a process, the services it listens on and its connections; disabling a user, their
sessions, processes and those processes' services; quarantining a file, the processes started
from it. Counts are shown as "n of total". With no snapshot, or an unreadable telemetry store,
the preview says the impact is **unknown** rather than showing an empty, reassuring list.

## Endpoints

```
GET  /defense/health                      POST /defense/drill            GET /defense/drills
GET  /defense/policy                      PUT  /defense/policy           {level, hours}
POST /defense/policy/requests/{id}/confirm
POST /defense/stop                        GET  /defense/in-force         POST /defense/actions/{id}/undo
GET  /defense/decisions                   GET  /defense/record           GET /defense/stats
POST /defense/requests                    POST /defense/evaluate         (look now instead of in a moment)
GET  /defense/decoys                      POST /defense/decoys/{id}/rearm
POST /defense/decoys/{id}/trip            (practice: marks the decoy, sends nothing to any host)
POST /defense/heal                        GET  /defense/remediations
POST /defense/emulate                     POST /defense/harden           (a look-up of rules; no attack is run)
POST /v1/agents/{id}/ended                POST /v1/agents/{id}/reflex    (for agents)
GET  /assets/{host}/fix-plan              GET  /assets/{host}/blast-radius   GET /actions/{id}/blast-radius
```

Administrators may use all of them. An approver may read everything here, agree to a level, end an action early and press the emergency stop.
