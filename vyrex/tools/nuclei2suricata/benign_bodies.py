"""Does a generated rule alert on ORDINARY requests to the endpoint it watches?

    python3 -I tools/nuclei2suricata/benign_bodies.py --rules <verified.rules> --run <work dir> --out <file.json> \
        [--plan-rules <the rules before tolerant.py>]

The recorded benign capture has 133 POSTs in 9,616 requests, so it says almost nothing about rules
that match a request body. Here each such rule's own path receives everyday bodies: a login form, a
contact form, JSON, SOAP, an XML-RPC call and a file upload. The path already fits the rule, so only
its body literals can keep it silent. These requests are made up by us; they are a floor, not a
sample of production traffic.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import variants as V  # noqa: E402

PART = b'--b7\r\nContent-Disposition: form-data; name="%s"%s\r\n\r\n%s\r\n'
BODIES = {
    "login-form": (b"application/x-www-form-urlencoded",
                   b"username=sara&password=Winter%2F2026&Login=Login&remember=1"),
    "contact-form": (b"application/x-www-form-urlencoded",
                     b"action=send&name=Sara+K&email=sara%40example.org&message=Is+the+lab+open%3F&page=2"),
    "json": (b"application/json", b'{"action": "update", "user": {"name": "sara", "id": 7}, "tags": ["a", "b"]}'),
    "soap": (b"text/xml", b'<?xml version="1.0" encoding="utf-8"?>\n<soapenv:Envelope xmlns:soapenv='
             b'"http://schemas.xmlsoap.org/soap/envelope/">\n  <soapenv:Header/>\n  <soapenv:Body>'
             b'<GetStatus><id>7</id></GetStatus></soapenv:Body>\n</soapenv:Envelope>'),
    "xml-rpc": (b"text/xml", b'<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName>'
                b'<params><param><value>1</value></param></params></methodCall>'),
    "upload": (b"multipart/form-data; boundary=b7", PART % (b"title", b"", b"holiday")
               + PART % (b"file", b'; filename="beach.jpg"\r\nContent-Type: image/jpeg', b"\xff\xd8\xff\xe0JFIF") + b"--b7--\r\n"),
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=pathlib.Path, required=True)
    ap.add_argument("--run", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    ap.add_argument("--plan-rules", type=pathlib.Path, help="build the paths and controls from these rules (same sids)")
    a = ap.parse_args()
    run = a.run.resolve()
    run.mkdir(parents=True, exist_ok=True)
    rules = [r for r in a.rules.read_text().splitlines() if r.startswith("alert ")]
    (run / "rules.rules").write_text("\n".join(rules) + "\n")
    sent, raws = [], []
    plan = [r for r in (a.plan_rules or a.rules).read_text().splitlines() if r.startswith("alert ")]
    for p in filter(None, map(V.parse_rule, plan)):
        if not p["parts"].get("http.request_body"):
            continue
        base = V.base_request(p)
        for name, body in [("attack (control)", None)] + list(BODIES.items()):
            r = base if body is None else dict(base, headers=[b"Content-Type: " + body[0]], body=body[1])
            sent.append((p["sid"], name))
            raws.append(V.render(r, V.FIRST_PORT + len(raws)))
    hits = V.replay(run, raws)
    own = {(sid, name) for i, (sid, name) in enumerate(sent) if (sid, V.FIRST_PORT + i) in hits}
    control = [s for s, n in sent if n.startswith("attack")]
    res = {"rules": str(a.rules), "body_rules": len(control),
           "controls_fired": sum((s, "attack (control)") in own for s in control),
           "ordinary_requests": len(sent) - len(control),
           "alerts_on_ordinary": [{"sid": s, "body": n} for s, n in sorted(own) if not n.startswith("attack")]}
    a.out.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
