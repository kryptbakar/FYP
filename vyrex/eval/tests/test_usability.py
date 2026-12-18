"""NFR-VAL-04 study kit (eval/usability/usability.py): the scoring the protocol pre-registers."""
from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "usability"))
import usability as U  # noqa: E402

TASKS = U.TASKS


def test_sus_scoring_matches_brooke():
    assert U.sus_score([3] * 10) == 50.0
    assert U.sus_score([5, 1] * 5) == 100.0
    assert U.sus_score([1, 5] * 5) == 0.0
    # a published worked example: 4,2,4,2,4,2,4,2,4,2 -> (3*5 + 3*5) * 2.5 = 75
    assert U.sus_score([4, 2] * 5) == 75.0
    with pytest.raises(ValueError):
        U.sus_score([3] * 9)
    with pytest.raises(ValueError):
        U.sus_score([0] + [3] * 9)


def test_wilson_interval():
    lo, hi = U.wilson(20, 25)
    assert round(lo, 2) == 0.61 and round(hi, 2) == 0.91      # the figure PROTOCOL.md quotes
    assert U.wilson(25, 25)[1] == 1.0 and U.wilson(0, 25)[0] == 0.0


def test_t_interval_uses_df_n_minus_1():
    lo, hi = U.t_interval([60, 70, 80, 70, 70])
    # mean 70, sd 7.07, t(4)=2.776 -> half width 8.78
    assert round(lo, 1) == 61.2 and round(hi, 1) == 78.8


def write(tmp, name, text):
    p = tmp / name
    p.write_text(text)
    return p


def sheet(rows):
    return "participant,task,success,time_s,assists,errors,over_limit,notes\n" + "\n".join(rows) + "\n"


def full(p, ok=(1, 1, 1, 1, 1), assists=(0,) * 5, over=(0,) * 5):
    return [f"{p},{t},{o},60,{a},0,{v}," for t, o, a, v in zip(TASKS, ok, assists, over)]


def test_assisted_or_late_success_counts_as_failure(tmp_path):
    rows = U.read_results(write(tmp_path, "r.csv", sheet(full("P1", assists=(0, 1, 0, 0, 0), over=(0, 0, 0, 1, 0)))))
    got = {r["task"]: r["success"] for r in rows}
    assert got == {"triage": True, "investigate": False, "request": True, "approve": False, "verify": True}
    assert sum(r["downgraded"] for r in rows) == 2


def test_a_missing_task_row_is_refused_not_dropped(tmp_path):
    with pytest.raises(ValueError, match="missing tasks"):
        U.read_results(write(tmp_path, "r.csv", sheet(full("P1")[:4])))


def test_fit_needs_both_thresholds_and_five_people(tmp_path):
    rows = []
    for i in range(1, 6):
        rows += full(f"P{i}", ok=(1, 1, 1, 1, 0 if i == 1 else 1))        # 24/25
    sus = "participant," + ",".join(f"q{i}" for i in range(1, 11)) + "\n" + \
          "\n".join(f"P{i}," + ",".join(["4", "2"] * 5) for i in range(1, 6)) + "\n"     # 75 each
    s = U.score(U.read_results(write(tmp_path, "r.csv", sheet(rows))), U.read_sus(write(tmp_path, "s.csv", sus)))
    assert s["task_success"]["successes"] == 24 and s["sus"]["mean"] == 75.0
    assert s["fit"] == {"task_success_ge_0.80": True, "mean_sus_ge_68": True, "met": True, "five_participants": True}
    assert "NFR-VAL-04: **met**" in U.report_md(s)
    # SUS 50 each: the success rate alone does not pass the requirement
    low = sus.replace(",".join(["4", "2"] * 5), ",".join(["3"] * 10))
    s2 = U.score(U.read_results(write(tmp_path, "r.csv", sheet(rows))), U.read_sus(write(tmp_path, "s2.csv", low)))
    assert not s2["fit"]["met"] and "**not met**" in U.report_md(s2)


def test_participants_must_match_between_sheets(tmp_path):
    sus = "participant," + ",".join(f"q{i}" for i in range(1, 11)) + "\nP9," + ",".join(["3"] * 10) + "\n"
    with pytest.raises(ValueError, match="differ"):
        U.score(U.read_results(write(tmp_path, "r.csv", sheet(full("P1")))), U.read_sus(write(tmp_path, "s.csv", sus)))


def test_target_is_the_riskiest_open_kev_finding():
    ranking = [{"id": 1, "risk_rank": 1, "kev": False, "asset_id": "h"},
               {"id": 2, "risk_rank": 2, "kev": True, "triage_status": "triaged", "asset_id": "h"},
               {"id": 3, "risk_rank": 4, "kev": True, "triage_status": "open", "asset_id": "h"},
               {"id": 4, "risk_rank": 3, "kev": True, "triage_status": "open", "asset_id": "h"}]
    assert U.pick_target(ranking)["id"] == 4
    ranking.append({"id": 5, "risk_rank": 3, "kev": True, "triage_status": "open", "asset_id": "h"})
    assert U.pick_target(ranking)["id"] == 4 and U.tied(ranking, ranking[3]) == [4, 5]


class FakeApi:
    def __init__(self, routes):
        self.routes = routes

    def get(self, path):
        return self.routes[path]


def test_check_reads_each_task_from_the_server():
    start = "2027-03-01T10:00:00+00:00"
    s = {"started_at": start, "target": {"finding": 7, "host": "h1", "accept": [7, 8]}, "investigation": "inv-1"}
    later, earlier = "2027-03-01T10:05:00Z", "2027-02-28T09:00:00Z"
    api = FakeApi({
        "/findings/7": {"triage_status": "open"},
        "/findings/8": {"triage_status": "triaged", "triaged_by": "analyst", "triaged_at": later},   # a tied one
        "/investigations/inv-1/report": {"analyst_action": "accept", "reviewed_by": "analyst", "reviewed_at": later},
        "/actions": [
            {"id": 3, "agent_id": "h1", "action_type": "network_isolate", "requested_by": "analyst", "created_at": later,
             "status": "approved", "approvals": [{"approver": "approver"}, {"approver": "approver2"}]},
            {"id": 1, "agent_id": "h1", "action_type": "network_isolate", "requested_by": "analyst", "created_at": earlier,
             "status": "expired", "approvals": []}],
        "/response/actions/3/audit": [{"event": "requested", "actor": "analyst"}, {"event": "approved", "actor": "approver"}],
        "/response/audit/verify": {"ok": True}})
    c = U.check(api, s)
    assert c["triage"]["ok"] and c["investigate"]["ok"] and c["request"]["ok"] and c["approve"]["ok"]
    assert [x["id"] for x in c["request"]["seen"]] == [3], "an action from before the session does not count"
    assert c["verify"]["ok"] is None and c["verify"]["server_shows"]["chain_ok"] is True
    # a triage done by someone else, or before the session, is not the participant's
    assert c["triage"]["triaged"] == [8]
    api.routes["/findings/8"] = {"triage_status": "triaged", "triaged_by": "admin", "triaged_at": later}
    assert not U.check(api, s)["triage"]["ok"]
