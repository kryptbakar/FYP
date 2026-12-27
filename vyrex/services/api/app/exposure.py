"""Crown-jewel exposure paths (innovation A5): the graph logic, with no database in it.

An ATTACK STEP u -> v exists when two things are both true:
  1. the agents OBSERVED host u open a connection to a port on host v, and
  2. the software reachable on that port of v carries an open CVE that ranks high in the
     exploitation forecast (or is already known to be exploited).

Entry points are hosts exposed to the internet; crown jewels are hosts whose business
criticality is high. A PATH is a chain of steps from an entry point to a crown jewel, and it
starts with breaking into the entry host itself.

The useful question is not "how many paths" but "what is the least work that ends all of
them". A fix is one package upgrade on one host. Each (host, package) is a vertex that every
path using it must pass through, so the smallest set of fixes that cuts every path is a
minimum VERTEX cut, found by splitting each fix vertex into in -> out with capacity 1 and
running max-flow (Dinic's algorithm, below). Menger's theorem gives the proof with the
answer: the maximum flow equals the size of the cut, so no smaller set can exist in this
graph.

A step may be open through several packages. The attacker needs any one of them, the
defender must fix all of them: parallel vertices say exactly that.

A CVE with no fix yet cannot be cut by an upgrade. Its vertex gets a capacity larger than all
fixes together, so the cut uses it only when no set of upgrades could do the job, and it is
reported apart, as something to mitigate rather than patch.

What the numbers are not: a step's strength is a forecast RANK times a hand-set runtime
factor. It orders paths. It is not a probability, and nothing here says it is.
"""
from __future__ import annotations

import heapq
import ipaddress
import math
import random
from collections import defaultdict, deque
from dataclasses import dataclass, field

from . import decision_support as ds

ENTRY = "@entry"          # the attacker, outside every host
GOAL = "@crown-jewels"
EPHEMERAL = 32768         # Linux's default ip_local_port_range starts here

# How much a runtime tier counts when ORDERING paths. Chosen by hand, not fitted: a package
# whose process listens on the port the connection used is the direct case; "unknown" (the
# host sent no runtime snapshot) sits below it because unknown is neither safe nor proven.
TIER_FACTOR = {"listening": 1.0, "unknown": 0.6, "loaded": 0.3, "installed": 0.1}
TIER_LEVELS = {"listening": {"listening"}, "loaded": {"listening", "loaded"},
               "installed": {"listening", "loaded", "installed"}}
MIN_STRENGTH = 1e-6

LIMITS = [
    "Only connections the agents observed are in the graph. A route that was possible but not used "
    "during the window, or that an agent did not see, is missing: no path here is not proof of safety.",
    "Strengths are forecast ranks multiplied by a hand-set runtime factor. They order paths. They are "
    "not probabilities and must not be read as the chance of an attack.",
    "The agent's connection view is IPv4 TCP, sampled at intervals. Short connections between samples, "
    "UDP and IPv6 are missed, and hosts without an agent cannot be part of a path.",
    "Steps are software flaws only. Stolen passwords, misconfiguration and social engineering are not modelled.",
    "The cut is the smallest for this graph and these settings. New connections, findings or forecasts "
    "change it, so run it again after fixing.",
]


@dataclass(frozen=True)
class Settings:
    min_rank: float = 0.90            # forecast percentile a CVE needs to count as a usable step
    min_tier: str = "listening"       # listening | loaded | installed
    include_unknown: bool = True      # hosts with no runtime snapshot: count, and say so
    jewel_criticality: float = 0.8    # the labelling rubric's "critical asset"
    top_paths: int = 10
    max_steps: int = 20_000           # (client, server, port) steps analysed
    max_nodes_out: int = 300
    max_edges_out: int = 1_000

    def tiers(self) -> set[str]:
        return TIER_LEVELS[self.min_tier] | ({"unknown"} if self.include_unknown else set())


# ------------------------------------------------------------------ observed connections ---
def _ip(text) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(str(text or "").strip())
    except ValueError:
        return None


def ip_index(flows: list[dict], assets: list[dict]) -> tuple[dict[str, str], set[str]]:
    """address -> host, from the local side of each host's own sockets and the asset record.
    An address claimed by two hosts (a container bridge, a reused lease) names neither: such
    addresses are returned apart, never guessed."""
    claims: dict[str, set[str]] = defaultdict(set)
    for host, text in ([(f["host_id"], f.get("local_ip")) for f in flows]
                       + [(a["host_id"], a.get("ip")) for a in assets]):
        a = _ip(text)
        if a and not (a.is_loopback or a.is_unspecified or a.is_link_local or a.is_multicast):
            claims[str(a)].add(host)
    return ({ip: next(iter(h)) for ip, h in claims.items() if len(h) == 1},
            {ip for ip, h in claims.items() if len(h) > 1})


def is_listener(f: dict) -> bool:
    return f.get("direction") == "inbound" and not f.get("remote_port") and f.get("remote_ip") in (
        None, "", "0.0.0.0", "::")


def orient(f: dict, listeners: dict[str, set[int]], remote_host: str | None) -> tuple[str, int, str] | None:
    """Which end of a connection is the server: ("local"|"remote", service port, basis).

    The agent reads /proc/net/tcp, which does not record who connected, and labels every
    established socket "outbound", on the server's side too. Taking that label at face value
    would reverse the attack direction of every edge a server reports. So: a port with a
    listener behind it is the service; failing that, a label of "inbound" (other sensors do
    mean it); failing that, the ephemeral-port convention. None when nothing decides."""
    host, lp, rp = f["host_id"], f.get("local_port") or None, f.get("remote_port") or None
    if lp and lp in listeners.get(host, ()):
        return "local", lp, "listener"
    if remote_host and rp and rp in listeners.get(remote_host, ()):
        return "remote", rp, "listener"
    if f.get("direction") == "inbound" and lp:
        return "local", lp, "reported"
    l_eph, r_eph = lp is None or lp >= EPHEMERAL, rp is None or rp >= EPHEMERAL
    if l_eph != r_eph:
        return ("remote", rp, "port-range") if l_eph else ("local", lp, "port-range")
    if lp and rp and (lp < 1024) != (rp < 1024):
        return ("remote", rp, "port-range") if rp < 1024 else ("local", lp, "port-range")
    return None


@dataclass
class Observed:
    """What the flows say, after both ends of each connection have been merged."""
    edges: dict[tuple[str, str, int], dict] = field(default_factory=dict)   # (client, server, port)
    listeners: dict[str, set[int]] = field(default_factory=dict)
    loopback_only: dict[str, set[int]] = field(default_factory=dict)
    public_clients: dict[str, set[int]] = field(default_factory=dict)       # host -> ports reached from public IPs
    hosts: set[str] = field(default_factory=set)
    stats: dict[str, int] = field(default_factory=dict)


def observe(flows: list[dict], assets: list[dict], runtime_ports: dict[str, set[int]] | None = None) -> Observed:
    """flows: host_id, direction, local_ip, local_port, remote_ip, remote_port, proto, count,
    last_seen. A port may be None: the query folds client ports, which carry no meaning."""
    index, ambiguous = ip_index(flows, assets)
    listeners: dict[str, set[int]] = defaultdict(set)
    bound: dict[tuple[str, int], set[bool]] = defaultdict(set)
    for f in flows:
        if is_listener(f) and f.get("local_port"):
            listeners[f["host_id"]].add(f["local_port"])
            a = _ip(f.get("local_ip"))
            bound[(f["host_id"], f["local_port"])].add(bool(a and a.is_loopback))
    for h, ports in (runtime_ports or {}).items():
        listeners[h] |= set(ports)
    out = Observed(listeners=dict(listeners), hosts={f["host_id"] for f in flows})
    lo: dict[str, set[int]] = defaultdict(set)
    for (h, p), kinds in bound.items():
        if kinds == {True}:
            lo[h].add(p)
    out.loopback_only = dict(lo)
    public: dict[str, set[int]] = defaultdict(set)
    st = dict.fromkeys(("connections", "between_hosts", "unmanaged_peer", "ambiguous_address", "undirected"), 0)
    for f in flows:
        if is_listener(f):
            continue
        a = _ip(f.get("remote_ip"))
        if a is None or a.is_loopback or a.is_unspecified:
            continue
        host, peer = f["host_id"], index.get(str(a))
        if peer == host:
            continue
        st["connections"] += 1
        way = orient(f, listeners, peer)
        if way is None:
            st["undirected"] += 1
            continue
        side, port, basis = way
        if peer is None:
            st["ambiguous_address" if str(a) in ambiguous else "unmanaged_peer"] += 1
            if side == "local" and a.is_global:
                public[host].add(port)
            continue
        st["between_hosts"] += 1
        key = (peer, host, port) if side == "local" else (host, peer, port)
        e = out.edges.setdefault(key, {"observations": 0, "last_seen": None, "oriented_by": basis,
                                       "proto": f.get("proto") or "tcp"})
        e["observations"] += int(f.get("count") or 1)
        if basis == "listener":
            e["oriented_by"] = basis
        if f.get("last_seen") and (e["last_seen"] is None or f["last_seen"] > e["last_seen"]):
            e["last_seen"] = f["last_seen"]
    out.public_clients, out.stats = dict(public), st
    return out


# ------------------------------------------------------------------------- vulnerabilities ---
@dataclass(frozen=True, order=True)
class Fix:
    """One package on one host. fixable=False: an open CVE in it has no released fix."""
    host: str
    package: str
    fixable: bool = True


@dataclass
class Weakness:
    """One open CVE finding, reduced to what the graph needs."""
    fix: Fix
    cve: str
    rank: float | None
    kev: bool
    cvss: float | None
    tier: str                       # listening | loaded | installed | unknown
    ports: frozenset[int]
    binary: str
    fixed_version: str | None
    release: str
    restart: tuple[str, ...] = ()   # A1 ghost: fixed on disk, these processes still run the old code


def weakness(f: dict) -> Weakness:
    ev = f.get("evidence") or {}
    rt = ev.get("runtime") or {}
    ghost = bool(rt.get("ghost"))
    fixed, src, release = ds._fix(f)
    pkg = src or (ev.get("distro") or {}).get("source_package") or f.get("package_name")
    kev = bool(f.get("kev") or f.get("exploit_pred_basis") == "known_exploited")
    pct = f.get("exploit_pred_pct")
    ports = frozenset(int(p) for p in (rt.get("ports") or []))
    tier = f.get("runtime_tier") or "unknown"
    if f.get("port"):               # a network scanner reached the flaw on this port
        ports, tier = ports | {int(f["port"])}, "listening"
    comms = tuple(sorted({str(p.get("comm")) for p in rt.get("processes") or []
                          if isinstance(p, dict) and p.get("comm")})) if ghost else ()
    return Weakness(
        fix=Fix(f["asset_id"], pkg or f["cve_id"], bool(pkg and (fixed or ghost))), cve=f["cve_id"],
        rank=1.0 if kev else (float(pct) if pct is not None else None), kev=kev,
        cvss=float(f["cvss_score"]) if f.get("cvss_score") is not None else None,
        tier=tier if tier in TIER_FACTOR else "unknown", ports=ports,
        binary=f.get("package_name") or pkg or "", fixed_version=fixed, release=release, restart=comms)


def tier_on(w: Weakness, port: int | None, loopback: set[int] = frozenset()) -> str:
    """The weakness's tier as seen from ONE port. A library that listens on 443 is merely
    loaded when the connection goes to 22. port None = from outside, through any port the
    host opens to the network (one bound to loopback only is not open to anyone)."""
    if w.tier != "listening" or not w.ports:
        return w.tier
    if port is None:
        return "listening" if w.ports - loopback else "loaded"
    return "listening" if port in w.ports else "loaded"


# ------------------------------------------------------------------------------- max-flow ---
class MaxFlow:
    """Dinic's algorithm, iterative (a long chain of hosts must not hit the recursion limit)."""

    def __init__(self) -> None:
        self.ids: dict = {}
        self.adj: list[list[int]] = []
        self.to: list[int] = []
        self.cap: list[int] = []

    def node(self, key) -> int:
        i = self.ids.get(key)
        if i is None:
            i = self.ids[key] = len(self.adj)
            self.adj.append([])
        return i

    def arc(self, u, v, cap: int) -> None:
        a, b = self.node(u), self.node(v)
        self.adj[a].append(len(self.to)); self.to.append(b); self.cap.append(cap)
        self.adj[b].append(len(self.to)); self.to.append(a); self.cap.append(0)

    def _levels(self, s: int, t: int) -> list[int] | None:
        level = [-1] * len(self.adj)
        level[s] = 0
        q = deque([s])
        while q:
            u = q.popleft()
            for e in self.adj[u]:
                if self.cap[e] > 0 and level[self.to[e]] < 0:
                    level[self.to[e]] = level[u] + 1
                    q.append(self.to[e])
        return level if level[t] >= 0 else None

    def run(self, source, sink) -> int:
        s, t = self.node(source), self.node(sink)
        total = 0
        while (level := self._levels(s, t)) is not None:
            nxt = [0] * len(self.adj)
            path: list[int] = []            # arc indices from s to the current vertex
            u = s
            while True:
                if u == t:
                    push = min(self.cap[e] for e in path)
                    total += push
                    for e in path:
                        self.cap[e] -= push
                        self.cap[e ^ 1] += push
                    cut = next(i for i, e in enumerate(path) if self.cap[e] == 0)
                    u = self.to[path[cut] ^ 1]
                    del path[cut:]
                    continue
                while nxt[u] < len(self.adj[u]):
                    e = self.adj[u][nxt[u]]
                    if self.cap[e] > 0 and level[self.to[e]] == level[u] + 1:
                        break
                    nxt[u] += 1
                else:
                    if not path:
                        break
                    e = path.pop()
                    u = self.to[e ^ 1]
                    nxt[u] += 1
                    continue
                path.append(e)
                u = self.to[e]
        return total

    def side(self, key, reverse: bool = False) -> set:
        """Vertices reachable from `key` in the residual graph (reverse: that can reach it)."""
        seen = {self.node(key)}
        q = deque(seen)
        while q:
            u = q.popleft()
            for e in self.adj[u]:
                if self.cap[e ^ 1 if reverse else e] > 0 and self.to[e] not in seen:
                    seen.add(self.to[e])
                    q.append(self.to[e])
        return {k for k, i in self.ids.items() if i in seen}


# ------------------------------------------------------------------------- the attack graph ---
@dataclass
class Step:
    """Everything that opens one (client, server, port) step."""
    strength: float
    best: Weakness | None
    tier: str
    fixes: dict[Fix, float]


class AttackGraph:
    def __init__(self, edges, weaknesses: list[Weakness], exposed: set[str], jewels: set[str],
                 footholds: set[str] = frozenset(), loopback: dict[str, set[int]] | None = None,
                 cfg: Settings = Settings()) -> None:
        self.cfg, self.loopback = cfg, loopback or {}
        self.jewels = set(jewels) - set(footholds)       # a jewel the attacker starts on is already lost
        self.footholds = set(footholds)
        self.exposed = set(exposed) - self.footholds
        self.by_host: dict[str, list[Weakness]] = defaultdict(list)
        allowed = cfg.tiers()
        self.skipped = {"below_min_rank": 0, "unscored": 0, "tier": 0}
        for w in weaknesses:
            if w.rank is None:
                self.skipped["unscored"] += 1
            elif w.rank < cfg.min_rank:
                self.skipped["below_min_rank"] += 1
            elif w.tier not in allowed:
                self.skipped["tier"] += 1
            else:
                self.by_host[w.fix.host].append(w)
        self._open: dict[tuple[str, int | None], Step | None] = {}
        steps = {}
        for (u, v, p) in [(ENTRY, h, None) for h in sorted(self.exposed)] + sorted(edges):
            if u != v and (s := self._step(v, p)):
                steps[(u, v, p)] = s
        for h in sorted(self.footholds):
            steps[(ENTRY, h, None)] = Step(1.0, None, "foothold", {})
        self.usable = steps                                       # every open step, on a path or not
        fwd = self._sweep(steps, {ENTRY}, 0, 1)
        self.from_entry = fwd - {ENTRY}
        self.to_jewel = self._sweep(steps, self.jewels & fwd, 1, 0) - {ENTRY}
        live = (self.from_entry & self.to_jewel) | {ENTRY}
        on = {k: s for k, s in steps.items() if k[0] in live and k[1] in live}   # drops nothing a path could use
        self.steps_dropped = max(0, len(on) - cfg.max_steps)
        if self.steps_dropped:
            keep = sorted(on, key=lambda k: (k[0] != ENTRY, -on[k].strength, str(k)))[:cfg.max_steps]
            on = {k: on[k] for k in keep}
        self.steps = on
        self.adj: dict[str, dict[str, tuple[float, int | None]]] = defaultdict(dict)
        for (u, v, p), s in on.items():
            if v not in self.adj[u] or s.strength > self.adj[u][v][0]:
                self.adj[u][v] = (s.strength, p)

    def _step(self, host: str, port: int | None) -> Step | None:
        key = (host, port)
        if key not in self._open:
            allowed, fixes, best = self.cfg.tiers(), {}, None
            for w in self.by_host.get(host, ()):
                tier = tier_on(w, port, self.loopback.get(host, frozenset()))
                if tier not in allowed:
                    continue
                s = max(w.rank * TIER_FACTOR[tier], MIN_STRENGTH)
                fixes[w.fix] = max(fixes.get(w.fix, 0.0), s)
                if best is None or (s, w.cvss or 0, w.cve) > (best[0], best[1].cvss or 0, best[1].cve):
                    best = (s, w, tier)
            self._open[key] = Step(best[0], best[1], best[2], fixes) if best else None
        return self._open[key]

    @staticmethod
    def _sweep(steps, start: set[str], a: int, b: int) -> set[str]:
        nxt = defaultdict(set)
        for k in steps:
            nxt[k[a]].add(k[b])
        seen, q = set(start), deque(start)
        while q:
            for v in nxt[q.popleft()]:
                if v not in seen:
                    seen.add(v)
                    q.append(v)
        return seen

    def connected(self, removed: set[Fix] = frozenset()) -> bool:
        """Can the attacker still reach any crown jewel once `removed` is fixed?"""
        still = [k for k, s in self.steps.items() if s.best is None or any(f not in removed for f in s.fixes)]
        return bool(self._sweep(still, {ENTRY}, 0, 1) & self.jewels)

    def on_path_fixes(self) -> set[Fix]:
        return {f for s in self.steps.values() for f in s.fixes}

    # -- minimum cut --
    def min_cut(self) -> dict:
        """The fewest fixes that cut every path; {"fixes", "mitigate", "alternative", "flow"}.

        A cut is rarely unique. The one returned lies nearest the entry points, which also
        shields the hosts behind it; `alternative` is the equally small one nearest the crown
        jewels, when it differs (their owner may find it easier to schedule)."""
        units = self.on_path_fixes()
        heavy = sum(f.fixable for f in units) + 1
        inf = heavy * (len(units) + 1) + 1
        net = MaxFlow()
        doors: set[tuple] = set()
        for (u, v, p), s in self.steps.items():
            src = ENTRY if u == ENTRY else ("host", u)
            if s.best is None:
                net.arc(src, ("host", v), inf)
                continue
            net.arc(src, ("door", v, p), inf)
            if (v, p) not in doors:
                doors.add((v, p))
                for f in sorted(s.fixes):
                    net.arc(("door", v, p), ("in", f), inf)
        for f in sorted(units):
            net.arc(("in", f), ("out", f), 1 if f.fixable else heavy)
            net.arc(("out", f), ("host", f.host), inf)
        for j in sorted(self.jewels):
            net.arc(("host", j), GOAL, inf)
        flow = net.run(ENTRY, GOAL)
        near, far = net.side(ENTRY), net.side(GOAL, reverse=True)
        cut = {f for f in units if ("in", f) in near and ("out", f) not in near}
        alt = {f for f in units if ("out", f) in far and ("in", f) not in far}
        assert flow == sum(1 if f.fixable else heavy for f in cut), "max-flow must equal the cut"
        return {"fixes": sorted(f for f in cut if f.fixable), "mitigate": sorted(f for f in cut if not f.fixable),
                "alternative": sorted(alt) if alt != cut else None, "flow": flow}

    # -- most likely paths --
    def _dijkstra(self, src, dst, no_nodes=frozenset(), no_edges=frozenset()):
        """Strongest path = smallest sum of -log(strength); fewer hops, then names, break ties."""
        done, heap = set(), [(0.0, 0, (src,))]
        while heap:
            cost, hops, path = heapq.heappop(heap)
            u = path[-1]
            if u == dst:
                return cost, path
            if u in done:
                continue
            done.add(u)
            if dst == GOAL and u in self.jewels and (u, GOAL) not in no_edges:
                heapq.heappush(heap, (cost, hops, path + (GOAL,)))
            for v, (s, _) in self.adj.get(u, {}).items():
                if v not in done and v not in no_nodes and (u, v) not in no_edges:
                    heapq.heappush(heap, (cost - math.log(s), hops + 1, path + (v,)))
        return None

    def k_paths(self, src: str, dst: str, k: int) -> list[tuple[float, tuple[str, ...]]]:
        """Yen's algorithm: the k strongest loop-free host paths, strongest first."""
        first = self._dijkstra(src, dst)
        if not first:
            return []
        found, pool, queued = [first], [], {first[1]}
        while len(found) < k:
            last = found[-1][1]
            for i in range(len(last) - 1):
                root = last[:i + 1]
                banned = {(p[i], p[i + 1]) for _, p in found if len(p) > i + 1 and p[:i + 1] == root}
                spur = self._dijkstra(last[i], dst, frozenset(root[:-1]), banned)
                if spur:
                    path = root[:-1] + spur[1]
                    if path not in queued:
                        queued.add(path)
                        heapq.heappush(pool, (self._cost(path), len(path), path))
            if not pool:
                break
            cost, _, path = heapq.heappop(pool)
            found.append((cost, path))
        return found

    def _cost(self, path) -> float:
        return sum(-math.log(self.adj[u][v][0]) for u, v in zip(path, path[1:]) if v != GOAL)

    def through(self, host: str, k: int) -> list[tuple[float, tuple[str, ...]]]:
        """The strongest paths that pass through `host`: strongest ways in x strongest ways on."""
        if host not in self.adj and host not in self.jewels:
            return []
        ways_in, ways_on = self.k_paths(ENTRY, host, k), self.k_paths(host, GOAL, k)
        joined = {a[1] + b[1][1:]: a[0] + b[0] for a in ways_in for b in ways_on
                  if not set(a[1]) & set(b[1][1:])}
        return sorted(((c, p) for p, c in joined.items()), key=lambda x: (x[0], len(x[1]), x[1]))[:k]

    def describe(self, cost: float, path: tuple[str, ...]) -> dict:
        hosts = [h for h in path if h not in (ENTRY, GOAL)]
        hops = []
        for u, v in zip(path, path[1:]):
            if v == GOAL:
                continue
            strength, port = self.adj[u][v]
            s = self.steps[(u, v, port)]
            hop = {"from": None if u == ENTRY else u, "to": v, "port": port, "strength": round(strength, 4),
                   "tier": s.tier}
            if s.best:
                w = s.best
                hop |= {"cve_id": w.cve, "package": w.fix.package, "forecast_pct": round(w.rank, 4), "kev": w.kev,
                        "fix_available": w.fix.fixable, "other_packages_open": len(s.fixes) - 1}
            hops.append(hop)
        return {"entry": hosts[0], "crown_jewel": hosts[-1], "hosts": hosts, "strength": round(math.exp(-cost), 6),
                "hops": hops, "hops_on_unknown_runtime": sum(h["tier"] == "unknown" for h in hops)}


# ----------------------------------------------------------------- comparison with CVSS order ---
def fixes_until_cut(g: AttackGraph, order: list[Fix], already: set[Fix]) -> int | None:
    """How many fixes, applied in this order, until no path is left (None: never). Fixing more
    never re-opens a path, so the point is found by bisection."""
    if g.connected(already | set(order)):
        return None
    lo, hi = 0, len(order)
    while lo < hi:
        mid = (lo + hi) // 2
        if g.connected(already | set(order[:mid])):
            lo = mid + 1
        else:
            hi = mid
    return lo


def compare_orders(g: AttackGraph, cut: dict, weaknesses: list[Weakness], shuffles: int = 21) -> dict:
    """The minimum cut against working down a list. CVSS has many ties (dozens of 9.8s), and a
    lucky tie-break would flatter either side, so ties are shuffled (fixed seed) and the
    median, best and worst are reported. Steps no upgrade can close are taken as mitigated in
    every column, so only the ORDER of the patching differs."""
    cvss: dict[Fix, float] = {}
    rank: dict[Fix, float] = {}
    for w in weaknesses:
        if w.fix.fixable:
            cvss[w.fix] = max(cvss.get(w.fix, -1.0), w.cvss if w.cvss is not None else -1.0)
            rank[w.fix] = max(rank.get(w.fix, -1.0), w.rank if w.rank is not None else -1.0)
    on_path = {f for f in g.on_path_fixes() if f.fixable}
    done = set(cut["mitigate"])

    def run(pool: set[Fix], score: dict[Fix, float]) -> dict:
        rng, base, counts = random.Random(5), sorted(pool), []
        for _ in range(shuffles):
            rng.shuffle(base)
            counts.append(fixes_until_cut(g, sorted(base, key=lambda f: -score[f]), done))
        if None in counts:
            return {"fixes_until_cut": None, "best": None, "worst": None, "of": len(pool)}
        counts.sort()
        return {"fixes_until_cut": counts[len(counts) // 2], "best": counts[0], "worst": counts[-1], "of": len(pool)}

    return {"minimum_cut": len(cut["fixes"]),
            "cvss_order_all_findings": run(set(cvss), cvss),
            "cvss_order_on_path_only": run(on_path, cvss),
            "forecast_order_on_path_only": run(on_path, rank),
            "note": "One fix is one source package on one host. 'All findings' is a team patching the whole "
                    "estate highest CVSS first; 'on path only' already gives that team this graph. Ties are "
                    f"shuffled {shuffles} times: median, best and worst."}


# --------------------------------------------------------------------------------- the report ---
def describe_fix(f: Fix, weaknesses: list[Weakness], g: AttackGraph) -> dict:
    mine = [w for w in weaknesses if w.fix == f]
    used = sorted((w for w in g.by_host.get(f.host, ()) if w.fix == f), key=lambda w: (-w.rank, w.cve))
    upgrade = sorted({w.binary for w in mine if w.fixed_version})
    release = next((w.release for w in mine if w.release), "")
    restart = sorted({c for w in mine for c in w.restart})
    out = {"host_id": f.host, "package": f.package, "cves_on_path": [w.cve for w in used][:10],
           "cves_on_path_count": len({w.cve for w in used}), "kev": any(w.kev for w in used),
           "top_forecast_pct": round(max((w.rank for w in used), default=0.0), 4)}
    if not f.fixable:
        return out | {"action": "mitigate", "why": "No fixed version is recorded for at least one of these CVEs. "
                      "Restrict who can reach the service, or remove it, until one is."}
    return out | {"action": "upgrade" if upgrade else "restart",
                  "command": ds._command(release, upgrade) if upgrade else None,
                  "fixed_versions": sorted({w.fixed_version for w in mine if w.fixed_version}),
                  "restart_processes": restart,
                  "why": "The fixed package is on disk; the listed processes still run the old code." if not upgrade
                  else "Upgrade, then restart the services that use it: a running process keeps the old code."}


def analyse(assets: list[dict], flows: list[dict], findings: list[dict], cfg: Settings = Settings(),
            footholds: set[str] = frozenset(), runtime_ports: dict[str, set[int]] | None = None,
            host: str | None = None) -> dict:
    """The whole answer from plain rows. `host` asks for the paths through one host instead."""
    obs = observe(flows, assets, runtime_ports)
    info = {a["host_id"]: a for a in assets}
    weak = [weakness(f) for f in findings]
    jewels = {h for h, a in info.items() if a.get("criticality") is not None
              and float(a["criticality"]) >= cfg.jewel_criticality}
    declared = {h for h, a in info.items() if a.get("internet_exposed")}
    seen_public = set(obs.public_clients)
    footholds = set(footholds)
    g = AttackGraph(obs.edges, weak, declared | seen_public, jewels, footholds, obs.loopback_only, cfg)
    hosts = set(info) | obs.hosts | footholds
    scored = sum(w.rank is not None for w in weak)

    missing = []
    if not obs.edges:
        missing.append("no connection between two monitored hosts was observed in the window")
    if not jewels:
        missing.append(f"no asset has criticality >= {cfg.jewel_criticality} (set it under Assets, on the machine: how much it matters)")
    if not (declared or seen_public or footholds):
        missing.append("no entry point: no asset is marked internet_exposed, none was reached from a public "
                       "address, and no foothold was given (?foothold=<host_id>)")
    if not scored:
        missing.append("no open CVE finding has a forecast rank yet (run the exploit-score job)")
    found = bool(g.steps)
    status = "paths_found" if found else ("not_available" if missing else "no_path_found")

    def node(h: str) -> dict:
        a = info.get(h, {})
        roles = [r for r, yes in (("crown_jewel", h in jewels), ("entry", h in declared | seen_public | footholds)) if yes]
        return {"host_id": h, "hostname": a.get("hostname"), "roles": roles,
                "criticality": float(a["criticality"]) if a.get("criticality") is not None else None,
                "internet_exposed": a.get("internet_exposed"),
                "entry_basis": [b for b, yes in (("declared", h in declared), ("public client observed", h in seen_public),
                                                 ("assumed foothold", h in footholds)) if yes],
                "sends_connections": h in obs.hosts, "usable_cves": len({w.cve for w in g.by_host.get(h, ())}),
                "on_path": found and h in g.from_entry & g.to_jewel}

    coverage = {"hosts": len(hosts), "hosts_with_connection_data": len(obs.hosts),
                "hosts_without_connection_data": sorted(hosts - obs.hosts)[:20],
                "connections": obs.stats, "edges_between_hosts": len(obs.edges),
                "open_cve_findings": len(weak), "left_out": g.skipped,
                "exposure_conflicts": sorted(h for h in seen_public if info.get(h, {}).get("internet_exposed") is False),
                "exposure_unknown": sum(a.get("internet_exposed") is None for a in assets),
                "crown_jewels_used_as_foothold": sorted(jewels & footholds)}
    base = {"status": status, "missing": missing,
            "settings": {"min_rank": cfg.min_rank, "min_tier": cfg.min_tier, "include_unknown": cfg.include_unknown,
                         "crown_jewel_criticality": cfg.jewel_criticality, "tier_factors": TIER_FACTOR},
            "coverage": coverage, "limits": LIMITS}
    if status == "no_path_found":
        base["note"] = ("No path was found from an entry point to a crown jewel with these settings. That is not "
                        "proof that none exists: see limits and coverage.")
    cut = g.min_cut() if found else None
    in_cut = set(cut["fixes"]) | set(cut["mitigate"]) if cut else set()

    if host is not None:
        paths = [g.describe(c, p) for c, p in g.through(host, cfg.top_paths)] if found else []
        return base | {
            "host": node(host), "paths": paths, "paths_limit": cfg.top_paths,
            "reachable_from_entry": host in g.from_entry,
            "can_reach_crown_jewels": sorted(g._sweep(g.usable, {host}, 0, 1) & g.jewels - {host})[:50],
            "reached_by": sorted({u for (u, v, _) in g.usable if v == host and u != ENTRY})[:50],
            "steps_onward_to": sorted({v for (u, v, _) in g.usable if u == host})[:50],
            "fixes_here_in_minimum_cut": [describe_fix(f, weak, g) for f in sorted(in_cut) if f.host == host],
            "truncated": {"steps_not_analysed": g.steps_dropped}}

    paths = [g.describe(c, p) for c, p in g.k_paths(ENTRY, GOAL, cfg.top_paths)] if found else []
    best = {}
    if found:
        for j in sorted(g.jewels & g.from_entry)[:50]:
            p = g._dijkstra(ENTRY, j)
            if p:
                best[j] = {"strength": round(math.exp(-p[0]), 6), "hosts": list(p[1][1:])}
    nodes = sorted((node(h) for h in hosts), key=lambda n: (not n["on_path"], not n["roles"], n["host_id"]))
    edges = sorted(({"from": u, "to": v, "port": p, "proto": e["proto"], "observations": e["observations"],
                     "last_seen": e["last_seen"], "oriented_by": e["oriented_by"],
                     "usable": (u, v, p) in g.usable, "on_path": (u, v, p) in g.steps,
                     "strength": round(g.usable[(u, v, p)].strength, 4) if (u, v, p) in g.usable else None}
                    for (u, v, p), e in obs.edges.items()),
                   key=lambda e: (not e["on_path"], not e["usable"], -(e["strength"] or 0), e["from"], e["to"], e["port"]))
    return base | {
        "nodes": nodes[:cfg.max_nodes_out], "edges": edges[:cfg.max_edges_out],
        "crown_jewels": [{"host_id": j, "reachable": j in g.from_entry, "strongest_path": best.get(j)}
                         for j in sorted(jewels)][:cfg.max_nodes_out],
        "paths": paths,
        "minimum_cut": None if not cut else {
            "fixes": [describe_fix(f, weak, g) for f in cut["fixes"]],
            "mitigate": [describe_fix(f, weak, g) for f in cut["mitigate"]],
            "count": len(cut["fixes"]), "cuts_all_paths_by_upgrades_alone": not cut["mitigate"],
            "verified": not g.connected(in_cut),
            "minimal_for_this_graph": g.steps_dropped == 0,
            "equally_small_alternative": None if cut["alternative"] is None else [
                {"host_id": f.host, "package": f.package, "action": "fix" if f.fixable else "mitigate"}
                for f in cut["alternative"]],
            "rests_on_unknown_runtime": sum(all(w.tier == "unknown" for w in g.by_host[f.host] if w.fix == f)
                                            for f in in_cut)},
        "comparison": compare_orders(g, cut, weak) if cut else None,
        "truncated": {"nodes_not_shown": max(0, len(nodes) - cfg.max_nodes_out),
                      "edges_not_shown": max(0, len(edges) - cfg.max_edges_out),
                      "steps_not_analysed": g.steps_dropped,
                      "paths_limit": cfg.top_paths, "more_paths_may_exist": len(paths) == cfg.top_paths}}
