"""matcher.py: Sigma values and conditions as functions over one event."""
import sys
import time
import uuid
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import matcher  # noqa: E402
import sigma_eval as se  # noqa: E402


def match(detection, payload, kind="process_event"):
    test, _kinds, why = se.compile_rule(yaml.safe_dump({
        "title": "t", "id": str(uuid.uuid4()), "level": "high", "logsource": {"product": "vyrex"},
        "detection": detection if "condition" in detection else {"sel": detection, "condition": "sel"}}))
    assert why == "ok", why
    return test(matcher.View(kind, "h", payload))


@pytest.mark.parametrize("field, value, data, want", [
    ("payload.exe", "/usr/bin/NC", "/usr/bin/nc", True),                     # text has no case in Sigma
    ("payload.exe|cased", "/usr/bin/NC", "/usr/bin/nc", False),
    ("payload.exe|endswith", "/nc", "/usr/bin/nc", True),
    ("payload.exe|endswith", "/nc", "/usr/bin/rsync", False),
    ("payload.cmdline|contains", "/etc/shadow", "cat /etc/shadow", True),
    ("payload.cmdline", "cat*shadow", "cat /etc/shadow", True),
    ("payload.cmdline", "c?t /etc/shadow", "cat /etc/shadow", True),
    ("payload.cmdline", "a.c", "abc", False),                                # a dot is a dot
    ("payload.cmdline|contains", "/etc/shadow", None, False),
    ("payload.cmdline|re", r"\bnc\b", "nc -l 1", True),
    ("payload.cmdline|re", r"\bnc\b", "rsync -l 1", False),
    ("payload.cmdline|re", "Shadow", "cat /etc/shadow", False),              # regular expressions do
    ("payload.cmdline|re|i", "Shadow", "cat /etc/shadow", True),
    ("payload.cmdline|re", "a.*z", "a\nz", True),                            # a script spans lines
    ("payload.remote_port", 4444, 4444, True),
    ("payload.remote_port|gte", 1024, 80, False),
    ("payload.remote_port|lt", 1024, 80, True),
    ("payload.remote_port|lt", 1024, "none", False),
    ("payload.remote_ip|cidr", "10.0.0.0/8", "10.1.2.3", True),
    ("payload.remote_ip|cidr", "10.0.0.0/8", "fe80::1", False),
    ("payload.success", True, True, True),
    ("payload.success", True, False, False),
    ("payload.tty", None, None, True),
    ("payload.tty", None, "pts0", False),
    ("payload.tty|exists", True, "pts0", True),
    ("payload.tty|exists", False, "pts0", False),
])
def test_values(field, value, data, want):
    assert match({field: value}, {field.split("|")[0].split(".")[1]: data}) is want


def test_lists_match_if_any_element_does_and_arguments_have_names():
    p = {"argv": ["tar", "-czf", "/tmp/x", "/etc"]}
    assert match({"payload.argv": "-czf"}, p)
    assert match({"payload.a0": "tar", "payload.a3": "/etc"}, p)
    assert not match({"payload.a1": "tar"}, p)
    assert match({"payload.argv|contains": ["zzz", "/tmp/"]}, p)
    assert not match({"payload.argv|contains|all": ["zzz", "/tmp/"]}, p)


def test_conditions_and_keywords():
    d = {"a": {"payload.x": "1"}, "b1": {"payload.y": "1"}, "b2": {"payload.z": "1"}, "condition": "a and not 1 of b*"}
    assert match(d, {"x": 1}) and not match(d, {"x": 1, "z": 1})
    assert match({"k": ["evil"], "condition": "k"}, {"anything": "an EVIL word"})


def test_kinds_are_derived_so_other_events_skip_the_rule():
    def kinds(text):
        return se.compile_rule(text)[1]
    base = "title: t\nid: 0d9a3c2e-0000-4000-8000-0000000000{}\nlogsource: {{product: vyrex}}\ndetection:\n{}"
    assert kinds(base.format("01", "  a: {kind: audit_event, payload.x: 1}\n  b: {kind: fim_event}\n  condition: a or b")) == {"audit_event", "fim_event"}
    assert kinds(base.format("02", "  a: {payload.x: 1}\n  condition: a")) is None


def test_a_regular_expression_cannot_be_stalled_by_its_input():
    t = time.monotonic()
    assert not match({"payload.cmdline|re": "(a+)+$"}, {"cmdline": "a" * 8000 + "!"})
    assert time.monotonic() - t < 1.0


def test_a_rule_re2_cannot_run_is_reported_not_skipped_silently():
    _t, _k, why = se.compile_rule(yaml.safe_dump({
        "title": "t", "id": str(uuid.uuid4()), "level": "high", "logsource": {"product": "vyrex"},
        "detection": {"s": {"payload.cmdline|re": "(?<!x)y"}, "condition": "s"}}))
    assert why.startswith("unsupported") and "egular expression" in why
