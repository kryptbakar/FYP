"""Benign traffic generator for the D2 false-positive test: READ-ONLY use of the VYREX lab.

    python benign_crawl.py --minutes 10

Runs on the compose network while benign_capture.sh records it. It logs in to the API (demo
account) and repeatedly GETs every parameter-free GET endpoint in the API's OpenAPI document,
the console's pages and assets, Grafana, OpenSearch and n8n health/search endpoints. Nothing
is written: no POST/PUT/PATCH/DELETE except the login itself, so the demo database is not
polluted. The capture also contains every service's own background HTTP traffic.
"""
from __future__ import annotations

import argparse
import json
import random
import time
import urllib.error
import urllib.request

API, CONSOLE, GRAFANA, OS, N8N = "http://api:8000", "http://console:80", "http://grafana:3000", \
    "http://opensearch:9200", "http://n8n:5678"


def get(url: str, headers: dict | None = None) -> int:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=10) as r:
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0


def login(user: str, pw: str) -> str | None:
    req = urllib.request.Request(f"{API}/auth/login", data=json.dumps({"username": user, "password": pw}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read()).get("token")
    except OSError:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=10)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="vyrex")
    a = ap.parse_args()
    token = login(a.user, a.password)
    auth = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with urllib.request.urlopen(f"{API}/openapi.json", timeout=10) as r:
            spec = json.loads(r.read())
    except OSError:
        spec = {"paths": {}}
    api_paths = [p for p, ops in spec.get("paths", {}).items() if "get" in ops and "{" not in p]
    console = ["/", "/index.html", "/assets/app.css", "/assets/app.js", "/assets/views.js", "/assets/ui.js",
               "/assets/api.js", "/assets/charts.js", "/api/health", "/api/findings?limit=50", "/api/risk/ranking"]
    other = [f"{GRAFANA}/api/health", f"{GRAFANA}/login", f"{OS}/_cluster/health", f"{OS}/_cat/indices?v",
             f"{OS}/_search?size=5", f"{N8N}/healthz"]
    end, n, codes = time.time() + 60 * a.minutes, 0, {}
    while time.time() < end:
        url = random.choice([f"{API}{p}" for p in api_paths] + [f"{CONSOLE}{p}" for p in console] + other)
        c = get(url, auth if url.startswith((API, CONSOLE)) else None)
        codes[c] = codes.get(c, 0) + 1
        n += 1
        time.sleep(random.uniform(0.02, 0.15))
    print(json.dumps({"requests": n, "api_paths": len(api_paths), "status_codes": codes}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
