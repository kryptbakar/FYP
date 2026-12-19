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
