"""Investigation job API — the contract the console and the orchestrator both rely on.

Endpoints are async coroutines called directly (no TestClient), matching
test_identity.py. They touch Postgres, so they skip cleanly in the DB-less unit CI job
exactly like test_db_transaction.py.

The behaviours asserted here are the ones that are expensive to get wrong:
  * a duplicate request must NOT start a second run
  * "no report yet" must be distinguishable from "no such investigation"
  * the investigation row and its outbox row must appear together or not at all
"""
from __future__ import annotations

import asyncio
import uuid

import psycopg
import pytest
from fastapi import HTTPException, Response

from app import db
from app.config import settings
from app.routers.investigations import (
    InvestigationIn,
    ReviewIn,
    cancel,
    create_investigation,
    get_investigation,
    get_report,
    list_investigations,
    orchestrator_status,
    review,
    review_counts,
)


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(
            f"{settings.postgres_dsn} connect_timeout=2"
        ) as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True

    try:
        return asyncio.run(probe())
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture()
def finding_id() -> int:
    """A real finding to investigate — creation validates the subject exists."""
    row = _run(db.fetch_one("SELECT id FROM findings ORDER BY id LIMIT 1"))
    if not row:
        pytest.skip("no findings in the database to investigate")
    return row["id"]


@pytest.fixture()
def cleanup():
    """Remove whatever the test created. Children cascade from investigations."""
    created: list[str] = []
    yield created
    for inv in created:
        _run(db.execute("DELETE FROM investigation_outbox WHERE event_key LIKE %s", (f"%{inv}%",)))
        _run(db.execute("DELETE FROM investigations WHERE investigation_id=%s", (inv,)))


def _create(finding_id: int, cleanup: list) -> tuple[dict, Response]:
    resp = Response()
    out = _run(create_investigation(
        InvestigationIn(subject_type="finding", subject_id=finding_id), resp, "pytest"))
    if out.get("investigation_id") not in cleanup:
        cleanup.append(out["investigation_id"])
    return out, resp


def test_create_returns_queued_investigation(finding_id, cleanup):
    out, resp = _create(finding_id, cleanup)
    assert out["status"] == "queued"
    assert uuid.UUID(out["investigation_id"])          # a real uuid, not a counter
    assert not out.get("existing")


def test_duplicate_request_returns_the_run_already_in_flight(finding_id, cleanup):
    """The whole point of the one-active index: asking twice must not queue twice."""
    first, _ = _create(finding_id, cleanup)
    second, resp = _create(finding_id, cleanup)
    assert second["investigation_id"] == first["investigation_id"]
    assert second["existing"] is True
    assert resp.status_code == 200                     # 200, not a second 202

    rows = _run(db.fetch(
        "SELECT count(*) AS n FROM investigations WHERE subject_id=%s AND status='queued'",
        (finding_id,)))
    assert rows[0]["n"] == 1


def test_creation_writes_the_outbox_row_atomically(finding_id, cleanup):
    """An orchestrator must never see a request whose investigation row didn't commit."""
    out, _ = _create(finding_id, cleanup)
    rows = _run(db.fetch(
        "SELECT status, trigger_type FROM investigation_outbox WHERE event_key LIKE %s",
        (f"%{out['investigation_id']}%",)))
    assert len(rows) == 1
    assert rows[0]["status"] == "pending"
    assert rows[0]["trigger_type"] == "manual"


def test_unknown_subject_is_rejected(cleanup):
    with pytest.raises(HTTPException) as e:
        _run(create_investigation(
            InvestigationIn(subject_type="finding", subject_id=999_999_999), Response(), "pytest"))
    assert e.value.status_code == 404


def test_report_not_ready_is_409_not_404(finding_id, cleanup):
    """A polling client must tell 'not finished' apart from 'wrong id'."""
    out, _ = _create(finding_id, cleanup)
    with pytest.raises(HTTPException) as e:
        _run(get_report(out["investigation_id"]))
    assert e.value.status_code == 409
    assert "queued" in e.value.detail


def test_unknown_investigation_is_404():
    with pytest.raises(HTTPException) as e:
        _run(get_investigation(str(uuid.uuid4())))
    assert e.value.status_code == 404


def test_cancel_moves_to_cancelled_and_frees_the_subject(finding_id, cleanup):
    out, _ = _create(finding_id, cleanup)
    assert _run(cancel(out["investigation_id"], "pytest"))["status"] == "cancelled"
    assert _run(get_investigation(out["investigation_id"]))["status"] == "cancelled"

    # Cancelling releases the partial unique index, so the subject can be re-investigated.
    again, _ = _create(finding_id, cleanup)
    assert again["investigation_id"] != out["investigation_id"]
    assert not again.get("existing")


def test_cancelling_a_finished_run_is_rejected(finding_id, cleanup):
    out, _ = _create(finding_id, cleanup)
    _run(cancel(out["investigation_id"], "pytest"))
    with pytest.raises(HTTPException) as e:
        _run(cancel(out["investigation_id"], "pytest"))
    assert e.value.status_code == 409


def test_review_requires_a_report(finding_id, cleanup):
    out, _ = _create(finding_id, cleanup)
    with pytest.raises(HTTPException) as e:
        _run(review(out["investigation_id"], ReviewIn(action="accept"), "pytest"))
    assert e.value.status_code == 409


def test_review_rejects_a_disposition_outside_the_taxonomy(finding_id, cleanup):
    out, _ = _create(finding_id, cleanup)
    with pytest.raises(HTTPException) as e:
        _run(review(out["investigation_id"],
                    ReviewIn(action="override", disposition="PROBABLY_BAD"), "pytest"))
    assert e.value.status_code == 422


def test_orchestrator_status_reports_queue_depth(finding_id, cleanup):
    _create(finding_id, cleanup)
    s = _run(orchestrator_status())
    assert s["pending_outbox"] >= 1
    assert s["investigations"].get("queued", 0) >= 1
    assert s["oldest_pending"] is not None


def test_list_is_newest_first(finding_id, cleanup):
    _create(finding_id, cleanup)
    rows = _run(list_investigations(limit=5))
    assert rows
    times = [r["created_at"] for r in rows]
    assert times == sorted(times, reverse=True)


def test_disagreement_queue_filters_and_counts(cleanup):
    """Each queue condition reads rubric_check; reviewed reports leave the pending queue."""
    import json
    ids = [r["id"] for r in _run(db.fetch("SELECT id FROM findings ORDER BY id LIMIT 3"))]
    if len(ids) < 3:
        pytest.skip("need three findings")
    checks = [
        {"agrees": False, "floor_applied": True, "dismissal_withheld": False,
         "stability": {"single_point": True}},                       # floor + disagree + single
        {"agrees": False, "floor_applied": False, "dismissal_withheld": True},  # withheld + disagree
        {"agrees": True, "floor_applied": False, "dismissal_withheld": False},  # nothing to review
    ]
    before = _run(review_counts())
    invs = []
    for fid, rc in zip(ids, checks):
        out, _ = _create(fid, cleanup)
        invs.append(out["investigation_id"])
        _run(db.execute("INSERT INTO triage_reports (investigation_id, recommended_disposition, rubric_check) "
                        "VALUES (%s, 'MONITOR', %s::jsonb)", (out["investigation_id"], json.dumps(rc))))
    after = _run(review_counts())
    delta = {k: after[k]["pending"] - before[k]["pending"] for k in ("disagree", "floor", "withheld", "single", "any")}
    assert delta == {"disagree": 2, "floor": 1, "withheld": 1, "single": 1, "any": 2}
    assert after["reports"] - before["reports"] == 3

    got = {r["investigation_id"] for r in _run(list_investigations(review="any", limit=500))}
    assert invs[0] in got and invs[1] in got and invs[2] not in got
    floor = {r["investigation_id"] for r in _run(list_investigations(review="floor", limit=500))}
    assert invs[0] in floor and invs[1] not in floor

    _run(db.execute("UPDATE triage_reports SET analyst_action='accept' WHERE investigation_id=%s", (invs[0],)))
    assert invs[0] not in {r["investigation_id"] for r in _run(list_investigations(review="any", limit=500))}
    assert invs[0] in {r["investigation_id"] for r in _run(list_investigations(review="any", pending=False, limit=500))}
    final = _run(review_counts())
    assert final["floor"]["pending"] == before["floor"]["pending"]
    assert final["floor"]["total"] == before["floor"]["total"] + 1


# ── triage over the queue (replaces the one-shot /agent/triage) ──────────────
@pytest.fixture()
def risky():
    ids = [_run(db.execute(
        "INSERT INTO findings (dedup_key, domain, title, severity, risk_score) VALUES (%s,'system',%s,'high',%s) RETURNING id",
        (f"triage-test-{uuid.uuid4()}", f"triage test {n}", 99990 + n)))["id"] for n in range(3)]
    yield ids
    _run(db.execute("DELETE FROM notifications WHERE ref_id = ANY(%s) AND kind='agent'", ([str(i) for i in ids],)))
    for table in ("investigation_outbox", "investigations"):
        _run(db.execute(f"DELETE FROM {table} WHERE subject_id = ANY(%s)", (ids,)))
    _run(db.execute("DELETE FROM findings WHERE id = ANY(%s)", (ids,)))


def _triage(limit, who):
    from app.routers.investigations import TriageIn, triage
    return _run(triage(TriageIn(limit=limit), who, "test"))


def test_triage_queues_the_riskiest_and_does_not_repeat_itself(risky):
    out = _triage(2, "triage-a")
    assert [q["id"] for q in out["queued"]] == [risky[2], risky[1]]
    assert risky[0] == _triage(1, "triage-a")["queued"][0]["id"]
    assert not set(risky) & {q["id"] for q in _triage(3, "triage-b")["queued"]}


def test_triage_stops_at_the_rate_limit_and_says_so(risky, monkeypatch):
    monkeypatch.setattr(settings, "investigation_rate_limit", 1)
    out = _triage(3, "triage-limited")
    assert len(out["queued"]) == 1 and out["left_for_later"] == 2 and out["stopped_by"]


def test_an_escalation_is_notified_once_and_a_rejected_one_never(risky):
    from app.routers.investigations import notify_escalations
    for fid, action in ((risky[0], None), (risky[1], "reject")):
        inv = str(uuid.uuid4())
        _run(db.execute("INSERT INTO investigations (investigation_id, subject_type, subject_id, status, finished_at) "
                        "VALUES (%s,'finding',%s,'completed',now())", (inv, fid)))
        _run(db.execute("INSERT INTO triage_reports (investigation_id, recommended_severity, recommended_disposition, "
                        "summary, analyst_action) VALUES (%s,'CRITICAL','ESCALATE','why',%s)", (inv, action)))
    _run(notify_escalations())
    _run(notify_escalations())
    rows = _run(db.fetch("SELECT ref_id, severity FROM notifications WHERE ref_id = ANY(%s) AND kind='agent'",
                         ([str(i) for i in risky],)))
    assert rows == [{"ref_id": str(risky[0]), "severity": "critical"}]
