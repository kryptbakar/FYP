import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import phonehome as P  # noqa: E402

LOG = """2026-12-25 10:00:01.1 eth0  Out IP 172.20.0.5.44321 > 127.0.0.11.53: 4242+ A? telemetry.vendor.com. (38)
2026-12-25 10:00:01.2 eth0  Out IP 172.20.0.5.44321 > 127.0.0.11.53: 4243+ AAAA? postgres. (26)
2026-12-25 10:00:01.3 eth0  Out IP 172.20.0.5.50000 > 93.184.216.34.443: Flags [S], seq 1, win 64240, length 0
2026-12-25 10:00:01.4 eth0  Out IP 172.20.0.5.50001 > 172.20.0.9.5432: Flags [S], seq 1, win 64240, length 0
2026-12-25 10:00:01.5 eth0  In  IP 8.8.8.8.50001 > 172.20.0.5.443: Flags [S], seq 1, win 64240, length 0
2026-12-25 10:00:01.6 eth0  Out IP6 fd00::5.4000 > 2606:4700::1111.443: Flags [S], seq 1, length 0
2026-12-25 10:00:01.7 lo    In  IP 127.0.0.1.4000 > 127.0.0.11.53: 1+ A? stats.grafana.org. (35)
listening on any"""


def test_only_attempts_to_leave_are_counted_and_attributed():
    a = P.attempts(LOG, {"172.20.0.5", "fd00::5"})
    assert dict(a) == {("name", "telemetry.vendor.com"): 1, ("address", "93.184.216.34:443"): 1,
                       ("address", "2606:4700::1111:443"): 1, ("name", "stats.grafana.org"): 1}


def _folder(tmp_path, services, logs):
    (tmp_path / "meta.json").write_text(json.dumps({"minutes": 1, "services": services}))
    for k, v in logs.items():
        (tmp_path / f"{k}.txt").write_text(v)
    return tmp_path


def test_a_quiet_stack_passes_and_a_caller_or_an_unwatched_service_fails(tmp_path):
    ok = {"ips": ["172.20.0.5"], "tcpdump": True}
    f = _folder(tmp_path, {"api": ok, "feed-sync": ok}, {"api": "", "feed-sync": LOG})
    assert P.judge(f, {"feed-sync"})["passed"]
    r = P.judge(f, set())
    assert not r["passed"] and r["unexpected"] == ["feed-sync"]
    f = _folder(tmp_path, {"api": ok | {"tcpdump": False}}, {})
    assert P.judge(f, set())["not_watched"] == ["api"] and not P.judge(f, set())["passed"]


def test_a_call_made_only_at_start_is_found_and_named(tmp_path):
    ok = {"ips": ["172.20.0.5"], "tcpdump": True}
    f = _folder(tmp_path, {"ollama": ok, "api": ok | {"ips": ["172.20.0.6"]}}, {"ollama": "", "api": ""})
    (f / "starts.json").write_text(json.dumps({"tcpdump": True, "services": {"ollama": ["172.20.0.5"], "api": ["172.20.0.6"]}}))
    (f / "starts.log").write_text("""2026-12-25 10:00:01.1 veth1 P   IP 172.20.0.5.5000 > 34.36.133.15.443: Flags [S], seq 1, win 64240, length 0
2026-12-25 10:00:01.1 eth0  Out IP 192.168.65.3.5000 > 34.36.133.15.443: Flags [S], seq 1, win 64240, length 0
2026-12-25 10:00:01.0 eth0  Out IP 192.168.65.6.4000 > 192.168.65.7.53: 1+ A? ollama.com. (28)
2026-12-25 10:00:01.2 veth2 P   IP 172.20.0.6.5000 > 172.20.0.9.5432: Flags [S], seq 1, win 64240, length 0""")
    r = P.judge(f, set())
    assert not r["passed"] and r["starts_watched"] and set(r["attempts"]) == {"ollama", "(asked through Docker)"}
    assert r["attempts"]["ollama"][0]["target"] == "34.36.133.15:443"
    assert [x["target"] for x in r["attempts"]["(asked through Docker)"]] == ["ollama.com"]
