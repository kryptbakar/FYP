"""An index made by an older version gains the new detection fields; nothing already mapped changes."""
import asyncio
import json
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage  # noqa: E402

PAYLOAD = storage._OS_INDEX_BODY["mappings"]["properties"]["payload"]["properties"]


def extend(existing: dict, status: int = 200) -> list[dict]:
    puts = []

    def server(req: httpx.Request) -> httpx.Response:
        if req.method == "PUT":
            puts.append(json.loads(req.content))
            return httpx.Response(200, json={"acknowledged": True})
        return httpx.Response(status, json={"telemetry-v1": {"mappings": {"properties": {"payload": {"properties": existing}}}}})

    async def go():
        s = storage.Storage("", "http://os", "telemetry-v1")
        s._http = httpx.AsyncClient(transport=httpx.MockTransport(server))
        await s._extend_mapping()
    asyncio.run(go())
    return puts


def test_only_missing_fields_are_added():
    old = {"cmdline": {"type": "text"}, "exe": {"type": "keyword"}}
    (put,) = extend(old)
    added = put["properties"]["payload"]["properties"]
    assert set(added) == set(PAYLOAD) - set(old)
    assert added["lineage"]["type"] == "keyword" and "argv" in added


def test_nothing_is_sent_when_the_index_is_current_or_unreadable():
    assert extend(PAYLOAD) == []
    assert extend({}, status=503) == []


def bulk(refuse):
    """Send two documents to an index that refuses what `refuse(payload)` names."""
    sent = []

    def server(req: httpx.Request) -> httpx.Response:
        lines = [json.loads(x) for x in req.content.decode().splitlines()]
        items = []
        for d in lines[1::2]:
            why = refuse(d["payload"])
            sent.append(d)
            items.append({"index": {"status": 400, "error": {"type": "mapper_parsing_exception", "reason": why}} if why
                          else {"status": 201}})
        return httpx.Response(200, json={"errors": any("error" in i["index"] for i in items), "items": items})

    async def go():
        s = storage.Storage("", "http://os", "telemetry-v1")
        s._http = httpx.AsyncClient(transport=httpx.MockTransport(server))
        return await s.write_opensearch([
            {"event_id": "a", "payload": {"exe": "/bin/sh", "uid": 0}},
            {"event_id": "b", "payload": {"log": "conn", "uid": "Ca2bda4", "id.orig_h": "10.0.0.9"}}])
    return asyncio.run(go()), sent


def test_a_field_of_another_type_does_not_cost_the_document():
    (bad, retry), sent = bulk(lambda p: "failed to parse field [payload.uid] of type [long]" if isinstance(p.get("uid"), str) else None)
    assert not bad and not retry
    assert sent[-1]["payload"] == {"log": "conn", "uid_raw": "Ca2bda4", "id.orig_h": "10.0.0.9"}
    assert len(sent) == 3                                    # the good one is not sent again


def test_a_dotted_name_is_found_by_the_part_the_index_names():
    (bad, _), sent = bulk(lambda p: "object mapping for [payload.id] tried to parse field [id] as object" if "id.orig_h" in p else None)
    assert not bad and sent[-1]["payload"]["id_orig_h_raw"] == "10.0.0.9"


def test_a_document_refused_for_another_reason_is_kept_as_text_and_a_hopeless_one_is_reported():
    (bad, _), sent = bulk(lambda p: "Limit of total fields [1000] has been exceeded" if "log" in p else None)
    assert not bad and "Ca2bda4" in sent[-1]["payload"]["raw"]
    (bad, _), _ = bulk(lambda p: "no" if p.get("log") or "raw" in p else None)
    assert list(bad) == [1]
