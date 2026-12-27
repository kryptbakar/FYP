# Lab day: from an empty server to the results table

For whoever is at the server, including someone who did not write the code. Everything goes through one command, `bash scripts/lab/lab.sh`. It is safe to stop at any point and continue later.

## 1. Before the day

- [ ] The server has Ubuntu 24.04 (22.04 also works) on x86-64, 32 GB of RAM or more, and 200 GB of free disk.
- [ ] Disk encryption was switched on in the installer, and the name of the lab's time server is known.
- [ ] All work is committed and pushed, and the automatic tests on GitHub are green. That test machine is a fresh Ubuntu on x86-64, like this server.
- [ ] A USB stick with what git does not hold: `forecasts/*/ranking.csv.gz`.
- [ ] Someone may use `sudo`, and the server has internet for the first part (images and models).
- [ ] The network-cut steps (group `airgap`) are planned for the end.

## 2. Set up

Clone the repository, go into its `vyrex` folder, then:

| Step | Command |
|---|---|
| Docker, cluster tools, Python (then log out and in once) | `bash scripts/lab/lab.sh setup`, or with the lab's time server: `LAB_NTP=<server> bash scripts/lab/lab.sh setup` |
| Settings file with fresh random passwords | `bash scripts/lab/lab.sh env` |
| Files from the USB stick | copy them to the same place under `forecasts/` |
| Is the machine ready? Each problem is printed with its fix; repeat until clean | `bash scripts/lab/lab.sh preflight` |
| What will run and what it needs | `bash scripts/lab/lab.sh plan` |

The web ports listen on this machine only (`BIND_ADDR=127.0.0.1` in `.env`). From another computer, use `ssh -L 3001:localhost:3001 -L 8000:localhost:8000 <server>` and open `http://localhost:3001`.

A step without a recorded run time shows "unknown". Leave a whole night for the first run, and 26 hours for the soak.

## 3. Run

| When | Command |
|---|---|
| First: build, test, load the real feeds | `bash scripts/lab/lab.sh run --only tests` |
| Then the speed tests | `bash scripts/lab/lab.sh run --resume --only perf` |
| Overnight: everything this run has not had yet | `bash scripts/lab/lab.sh run --resume --all --detach` |
| Any time | `bash scripts/lab/lab.sh status` |
| After a power cut or a stop | `bash scripts/lab/lab.sh run --resume` |
| Repeat what failed | `bash scripts/lab/lab.sh run --resume --retry-failed` |
| Steps that need a person (camera, USB) | `bash scripts/lab/lab.sh run --resume --only optical-transfer,usb-reenactment --with-person` |
| Install with the internet cut (last, with the stack stopped) | set `BUNDLE_DIR` and `BUNDLE_PUBKEY`, then `bash scripts/lab/lab.sh run --resume --only cut-install` |

A failed step never stops the others, only the ones that need it. Speed tests run alone, so do not use the server for anything else while they run.

## 4. Laptops as watched machines

The agent runs on Linux only. A Windows or Mac laptop needs a Linux virtual machine, or Ubuntu started from a USB disk. For the USB attack test the USB device must reach that Linux, so real Linux is easier than a virtual machine.

1. In `.env` set `API_AUTH_REQUIRED=true` and `BIND_ADDR=0.0.0.0`, then `docker compose up -d`. Change the passwords of the demo users (`admin`, `analyst`, `approver`, `approver2`, `viewer`) before anyone else is on the network.
2. `SERVER_NAMES="<address of the server>" bash scripts/gen-certs.sh`, then `docker compose restart ingest-edge`.
3. `bash scripts/gen-certs.sh agent laptop-1 laptop-2` makes one certificate for each laptop.
4. Install the agent as `docs/LAB-DEPLOYMENT.md` (Phase C) and `agent/packaging/README.md` describe.
5. The name you gave as `AGENT_HOST_ID` is the `USB_HOST_ID` of the USB test.

Go back to `BIND_ADDR=127.0.0.1` and `API_AUTH_REQUIRED=false` before the speed tests are repeated: the load test does not log in.

## 5. Autonomous defense

`lab.sh env` already sets detection to run all the time. The step `host-isolation` tests the block and the freeze on a real kernel, and `defense-drill` measures three fire drills.

1. Sign-in must be on (`API_AUTH_REQUIRED=true`), with one administrator and one approver who are different people.
2. Before raising the level, put your own laptops' addresses into `DEFENSE_NEVER_BLOCK` in `.env`, on the server and for each agent.
3. Install `nftables` on each watched laptop. The page Autonomous Defense names a host that cannot block.
4. Do a fire drill on each laptop from that page. A drill that fails names the stage where it stopped.
5. Then try a real one: ten wrong passwords over SSH from another laptop, each on a new connection. The laptop that guesses loses the connection for 15 minutes. "End now" gives it back.

## 6. Results

`bash scripts/lab/lab.sh report` writes the table: requirement, limit, measured value, met or not met, and the values to copy into the PRDS. It judges only numbers that a step really wrote. Anything else is "not measured" and stays that way in the documents.

- [ ] Commit the run folder in `eval/lab-runs/`, including the results that were not met.
- [ ] Update `docs/TRACEABILITY-AGREED-TO.md` from the report.

## 7. Needs people, not the runner

- Two people label the 67 cases separately, and the supervisor decides where they differ (`eval/labelling/`).
- Two people judge at least 200 pairs of findings, for fusion accuracy (`eval/fusion/pairs.py`: `sample`, then `score`).
- Five people do the usability test.
- An outside auditor makes their own key and signs the first checkpoint.
- Monthly availability needs a month of running.

## Adding a step

Put one YAML file in `scripts/lab/steps.d/`. Copy a neighbour, then run `lab.sh check`. A step writes its numbers with `scripts/lab/measure.py`, or takes them from a program's output with `scripts/lab/collect.py`.
