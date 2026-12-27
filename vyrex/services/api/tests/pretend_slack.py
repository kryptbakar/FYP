"""A pretend Slack: the few calls VYREX uses, with Slack's own limits, and a socket for what people do.

    python -m tests.pretend_slack 8900        # then SLACK_API=http://<this machine>:8900/api

It refuses what the real one refuses (docs.slack.dev, read 2026-12-27): a wrong token, a channel the
app is not in, blocks that are too long, an update of a message that is not there.
GET /_all shows every message; POST /_press, /_write and /_fault play the people and the bad days.
"""
from __future__ import annotations

import asyncio
import itertools
import sys
import time

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

BOT, APP, CHANNEL, ME = "xoxb-pretend-token", "xapp-pretend-token", "C0SOCALERTS", "U0VYREX"


def wrong(blocks: list) -> str | None:
    """The limits of Block Kit that VYREX could break."""
    if len(blocks) > 50:
        return "too many blocks"
    for b in blocks:
        t = b.get("type")
        texts = [b["text"]] if t == "section" and "text" in b else []
        if t == "section" and not (b.get("text") or b.get("fields")):
            return "a section needs text or fields"
        if any(not x["text"] or len(x["text"]) > 3000 for x in texts):
            return "section text must be 1 to 3000 characters"
        if len(b.get("fields", [])) > 10 or any(not f["text"] or len(f["text"]) > 2000 for f in b.get("fields", [])):
            return "at most 10 fields of 1 to 2000 characters"
        if t == "context" and not 1 <= len(b["elements"]) <= 10:
            return "a context needs 1 to 10 elements"
        if t == "actions":
            for e in b["elements"]:
                if len(e["text"]["text"]) > 75 or len(e.get("value", "")) > 2000 or len(e.get("url", "")) > 3000 or e["text"]["type"] != "plain_text":
                    return "a button is wrong"
            if len({e["action_id"] for e in b["elements"]}) != len(b["elements"]):
                return "two buttons with one action_id"
        if t not in ("section", "context", "actions", "divider", "header"):
            return f"unknown block {t}"
    return None


def make() -> FastAPI:
    app = FastAPI()
    s = app.state
    s.messages, s.whispers, s.sockets, s.fault, s.calls, s.acks, s.member = [], [], [], None, [], [], True
    count = itertools.count(1)

    @app.post("/api/{method}")
    async def api(method: str, request: Request):
        token, d = request.headers.get("authorization", "").removeprefix("Bearer "), await request.json()
        s.calls.append(method)
        if s.fault == "slow":
            return JSONResponse({"ok": False, "error": "ratelimited"}, 429, {"Retry-After": "2"})
        if token != (APP if method == "apps.connections.open" else BOT):
            return {"ok": False, "error": "invalid_auth"}
        if s.fault and method.startswith("chat."):
            return {"ok": False, "error": s.fault}
        if method == "auth.test":
            return {"ok": True, "team": "GIKI SOC", "user": "vyrex", "user_id": ME}
        if method == "apps.connections.open":
            return {"ok": True, "url": f"ws://{request.headers['host']}/link"}
        if d.get("channel") not in (CHANNEL, "#soc-alerts") and not str(d.get("channel")).startswith("D"):
            return {"ok": False, "error": "channel_not_found"}
        if not s.member:
            return {"ok": False, "error": "not_in_channel"}
        for a in [d, *d.get("attachments", [])]:
            if bad := wrong(a.get("blocks", [])):
                return {"ok": False, "error": "invalid_blocks", "response_metadata": {"messages": [bad]}}
        if method == "chat.postEphemeral":
            s.whispers.append(d)
            return {"ok": True}
        if method == "chat.update":
            for m in s.messages:
                if m["ts"] == d["ts"] and m["user"] == ME:
                    m.update({k: d.get(k) for k in ("text", "attachments", "blocks")}, edited=m.get("edited", 0) + 1)
                    return {"ok": True, "channel": CHANNEL, "ts": d["ts"]}
            return {"ok": False, "error": "message_not_found"}
        if method == "chat.postMessage":
            if not (d.get("text") or d.get("blocks") or d.get("attachments")):
                return {"ok": False, "error": "no_text"}
            m = {**d, "channel": d["channel"] if str(d["channel"]).startswith("D") else CHANNEL, "ts": f"{int(time.time())}.{next(count):06d}", "user": ME}
            s.messages.append(m)
            return {"ok": True, "channel": m["channel"], "ts": m["ts"], "message": m}
        return {"ok": False, "error": "unknown_method"}

    async def tell(kind: str, payload: dict) -> dict:
        if not s.sockets:
            return {"heard": False}
        i = f"env-{next(count)}"
        await s.sockets[-1].send_json({"envelope_id": i, "type": kind, "payload": payload, "accepts_response_payload": False})
        for _ in range(60):
            if i in s.acks:
                return {"heard": True}
            await asyncio.sleep(0.05)
        return {"heard": False}

    @app.websocket("/link")
    async def link(ws: WebSocket):
        await ws.accept()
        s.sockets.append(ws)
        await ws.send_json({"type": "hello", "num_connections": 1, "connection_info": {"app_id": "A0"}})
        try:
            while True:
                s.acks.append((await ws.receive_json()).get("envelope_id"))
        except WebSocketDisconnect:
            pass
        finally:
            s.sockets.remove(ws)

    @app.get("/_all")
    async def everything():
        return {"messages": s.messages, "whispers": s.whispers, "listening": len(s.sockets), "calls": len(s.calls)}

    @app.post("/_press")
    async def press(d: dict):
        """{"user", "value"}: somebody presses the button "I'm on it"."""
        m = next((m for m in s.messages if d["value"] in str(m)), s.messages[0])       # also a button that is gone meanwhile
        return await tell("interactive", {"type": "block_actions", "user": {"id": d["user"], "username": d["user"]}, "channel": {"id": CHANNEL}, "message": {"ts": m["ts"]},
                                          "container": {"type": "message", "channel_id": CHANNEL, "message_ts": m["ts"]}, "actions": [{"action_id": "take", "value": d["value"]}]})

    @app.post("/_write")
    async def write(d: dict):
        """{"user", "text", "direct"}: somebody writes to VYREX, in the channel or alone."""
        ts, direct, n = f"{int(time.time())}.{next(count):06d}", bool(d.get("direct")), 2 if d.get("twice") else 1
        ch = "D" + d["user"] if direct else CHANNEL
        s.messages.append({"user": d["user"], "text": d["text"], "ts": ts, "channel": ch, **({"thread_ts": d["thread"]} if d.get("thread") else {})})
        e = {"type": "message" if direct else "app_mention", "user": d["user"], "text": d["text"], "ts": ts, "channel": ch, **({"channel_type": "im"} if direct else {}), **({"thread_ts": d["thread"]} if d.get("thread") else {})}
        for _ in range(n):
            out = await tell("events_api", {"type": "event_callback", "event_id": "Ev" + ts, "event": e})
        return out

    @app.post("/_fault")
    async def fault(d: dict):
        """{"error": "slow" | an error of Slack | null, "member": false, "hang_up": true}"""
        s.fault, s.member = d.get("error"), d.get("member", True)
        if d.get("hang_up"):
            for ws in list(s.sockets):
                await ws.send_json({"type": "disconnect", "reason": "refresh_requested"})
        return {"ok": True}
    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(make(), host="0.0.0.0", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8900, log_level="warning")
