"""Detection across events: things that are ordinary one at a time and not together.

Two forms, both per host and login session (the kernel's session number, which survives sudo):

- a rule with `x_correlation` (rules/vyrex/corr_*.yml): its own Sigma detection selects events,
  and it fires when one session has at least `distinct` different values of `field` within
  `timespan_s`. Example: six different discovery programs in two minutes.
- weak signals: at least three different LOW rules, from at least three different
  programs, in one session within five minutes become one MEDIUM finding, so a chain of small
  steps is seen without alerting on each of them. Health checks (df, free, uptime) do not count.

Everything here is a pure function over (time, host, session, value) rows; sigma_eval fetches
the rows and stores the findings.
"""
from __future__ import annotations

from collections import Counter, defaultdict

# Three rules often describe one command (uname is "system information" to three authors), so
# the programs are counted too.
WEAK_MIN_RULES = 3
WEAK_MIN_PROGRAMS = 3
WEAK_WINDOW_S = 300
HEALTH_CHECKS = {"df", "free", "uptime", "date"}   # what an administrator types first


def program(command: str) -> str:
    return str(command).split(" ", 1)[0].rsplit("/", 1)[-1]


def clusters(rows: list[tuple], span: float, need: int, programs: int = 1) -> list[dict]:
    """rows: (time, host, session, value, label). Returns, per host and session, each maximal
    run of events in which some window of `span` seconds holds `need` different values
    and `programs` different programs (the first word of the label)."""
    groups: dict[tuple, list] = defaultdict(list)
    for t, host, session, value, label in rows:
        if session is not None and value is not None:
            groups[(host, session)].append((t, value, label))
    out = []
    for (host, session), evs in groups.items():
        evs.sort(key=lambda e: e[0])
        lo, count, cmds, open_at = 0, Counter(), Counter(), None
        for hi, (t, v, label) in enumerate(evs):
            count[v] += 1
            cmds[program(label)] += 1
            while t - evs[lo][0] > span:
                for c, k in ((count, evs[lo][1]), (cmds, program(evs[lo][2]))):
                    c[k] -= 1
                    if not c[k]:
                        del c[k]
                lo += 1
            if len(count) >= need and len(cmds) >= programs:
                if open_at is not None and lo <= out[-1]["_hi"]:
                    out[-1]["_hi"] = hi
                else:
                    open_at = lo
                    out.append({"host": host, "session": session, "_lo": lo, "_hi": hi, "_evs": evs})
    for c in out:
        ev = c.pop("_evs")[c.pop("_lo"):c.pop("_hi") + 1]
        c["times"] = [e[0] for e in ev]
        c["values"] = sorted({str(e[1]) for e in ev})
        c["labels"] = list(dict.fromkeys(str(e[2]) for e in ev))[:20]
    return out
