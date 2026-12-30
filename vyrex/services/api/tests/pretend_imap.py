"""A mailbox for tests: it answers what VYREX asks and refuses every command that would change something."""
from __future__ import annotations

import re
import socketserver
import threading
from datetime import datetime, timezone

USER, PASSWORD = "report@site.example", 'pa ss"word\\1'


class Box:
    def __init__(self) -> None:
        self.mails: list[dict] = []        # uid, raw, seen
        self.valid, self.next, self.commands = 7, 1, []

    def add(self, raw: bytes | str, seen: bool = False) -> int:
        raw = raw.encode() if isinstance(raw, str) else raw
        self.mails.append({"uid": self.next, "raw": re.sub(rb"\r?\n", b"\r\n", raw), "seen": seen})
        self.next += 1
        return self.next - 1


class _Talk(socketserver.StreamRequestHandler):
    def say(self, *lines: str) -> None:
        self.wfile.write("".join(x + "\r\n" for x in lines).encode())

    def handle(self) -> None:
        box: Box = self.server.box
        self.say("* OK ready")
        while line := self.rfile.readline().decode().strip():
            tag, cmd, *rest = line.split(" ", 2)
            rest = rest[0] if rest else ""
            cmd = cmd.upper()
            box.commands.append((cmd + " " + rest) if cmd != "LOGIN" else cmd)
            if cmd == "CAPABILITY":
                self.say("* CAPABILITY IMAP4rev1", f"{tag} OK done")
            elif cmd == "LOGIN":
                user, password = (re.sub(r"\\(.)", r"\1", a or b) for a, b in re.findall(r'"((?:[^"\\]|\\.)*)"|(\S+)', rest))
                self.say(f"{tag} OK done" if (user, password) == (USER, PASSWORD) else f"{tag} NO wrong")
            elif cmd == "EXAMINE" and rest.strip('"') == "INBOX":
                self.say(f"* {len(box.mails)} EXISTS", f"* OK [UIDVALIDITY {box.valid}] x", f"* OK [UIDNEXT {box.next}] x", f"{tag} OK [READ-ONLY] done")
            elif cmd == "EXAMINE":
                self.say(f"{tag} NO no such folder")
            elif cmd == "UID" and rest.upper().startswith("SEARCH"):
                if m := re.search(r"UID (\d+):\*", rest):
                    top = max((x["uid"] for x in box.mails), default=0)
                    got = [x["uid"] for x in box.mails if x["uid"] >= int(m[1]) or x["uid"] == top]        # as the standard says
                else:
                    got = [x["uid"] for x in box.mails if "UNSEEN" not in rest or not x["seen"]]
                self.say("* SEARCH" + "".join(f" {u}" for u in got), f"{tag} OK done")
            elif cmd == "UID" and rest.upper().startswith("FETCH"):
                uid = int(rest.split()[1])
                x = next(x for x in box.mails if x["uid"] == uid)
                now = datetime.now(timezone.utc).strftime("%d-%b-%Y %H:%M:%S +0000")
                if "BODY" in rest:
                    raw = x["raw"].split(b"\r\n\r\n")[0] + b"\r\n\r\n" if "HEADER" in rest else x["raw"]
                    self.wfile.write(f"* {uid} FETCH (UID {uid} BODY[] {{{len(raw)}}}\r\n".encode() + raw + b")\r\n")
                else:
                    self.say(f'* {uid} FETCH (UID {uid} RFC822.SIZE {x.get("size", len(x["raw"]))} INTERNALDATE "{now}")')
                self.say(f"{tag} OK done")
            elif cmd == "LOGOUT":
                self.say("* BYE now", f"{tag} OK done")
                return
            else:
                self.say(f"{tag} NO this mailbox may only be read")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Talk)
        self.box = Box()
        threading.Thread(target=self.serve_forever, daemon=True).start()
