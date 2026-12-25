/* VYREX City, live: the same island, but every building is one computer in the running VYREX
   and every light above it is one open finding. Which computers those are depends on the
   database: a demo database also holds hosts that came from scan fixtures, so the page says
   "live from VYREX" and never "real computers".

   Rule (FR-WS-06): this view never shows made-up data. No answer from the API means it says
   so. When the answers stop, the last picture stays with the time it was read. There are no
   cars here, because VYREX does not count messages. Reads only; nothing is ever changed. */
'use strict';
(() => {
const { Show, h, V, COL } = VC, P = Show.prototype;
const SEV = { CRITICAL: [2.5, .17, .09], HIGH: [1.9, .62, .10], MEDIUM: [.95, .80, .30], LOW: [.28, .48, .95] }, CLOSED = new Set(['false_positive', 'risk_accepted', 'mitigated', 'resolved', 'closed']);
const num = x => x == null || x === '' || isNaN(+x) ? null : +x, sevOf = f => SEV[String(f.severity || '').toUpperCase()] ? String(f.severity).toUpperCase() : 'LOW';

const isOpen = f => (!f.status || f.status === 'open') && !CLOSED.has(f.triage_status);

/* what the API sent -> hosts with their open findings, most urgent first */
VC.twinModel = (assets, findings) => {
  const by = new Map(assets.map(a => [a.host_id, { id: a.host_id, name: a.hostname || a.host_id, os: a.os || '', exposed: a.internet_exposed === true, reach: a.internet_exposed, jewel: (num(a.criticality) ?? 0) >= .8, open: [], n: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 } }]));
  for (const f of findings) { const o = by.get(f.asset_id); if (!o || !isOpen(f)) continue; o.open.push(f); o.n[sevOf(f)]++; }
  const hosts = [...by.values()], most = Math.max(1, ...hosts.map(o => o.open.length)); for (const o of hosts) { o.open.sort((a, b) => (num(b.risk_score) ?? -1) - (num(a.risk_score) ?? -1)); o.size = Math.log1p(o.open.length) / Math.log1p(most); }
  hosts.sort((a, b) => b.open.length - a.open.length || (a.name < b.name ? -1 : 1));
  /* the same weakness in several packages of one computer is one thing to start with */
  const seen = new Set(), first = []; for (const f of hosts.flatMap(o => o.open.map(f => ({ f, o }))).filter(x => num(x.f.risk_score) != null).sort((a, b) => num(b.f.risk_score) - num(a.f.risk_score))) { const k = f.o.id + '|' + (f.f.cve_id || f.f.title); if (!seen.has(k) && first.length < 5) { seen.add(k); first.push(f); } }
  const total = findings.filter(isOpen).length; return { hosts, first, total, homeless: total - hosts.reduce((n, o) => n + o.open.length, 0) };
};

P.api = async function (path) { const c = new AbortController(), t = setTimeout(() => c.abort(), 12000); try { const k = localStorage.getItem('vyrex_token'), r = await fetch('/api' + path, { signal: c.signal, headers: { Accept: 'application/json', ...(k ? { Authorization: 'Bearer ' + k } : {}) } }); if (!r.ok) throw Object.assign(new Error('HTTP ' + r.status), { status: r.status }); return await r.json(); } finally { clearTimeout(t); } };
/* the button to the real city appears only where a running VYREX answers */
P.probe = async function () { if (!/^http/.test(location.protocol)) return false; try { const v = await this.api('/version'); this.liveOK = !!v && typeof v === 'object'; } catch { this.liveOK = false; } return this.liveOK; };
P.readAll = async function () { const [assets, actions] = await Promise.all([this.api('/assets'), this.api('/actions').catch(() => [])]), findings = []; for (let at = 0; at < 6000; at += 1000) { const part = await this.api('/findings?limit=1000&offset=' + at); findings.push(...part); if (part.length < 1000) break; } return { m: VC.twinModel(assets, findings), waiting: actions.filter(a => a.status === 'pending_approval').length, at: new Date() }; };

P.twin = function () {
  this.stopRun(); this.mode = 'twin'; this.sel = null; this.data = null; const T = this.T.twin, tag = document.querySelector('.sim'); tag.textContent = T.tag; tag.classList.add('live'); this.panel = h('aside', { class: 'twin' }); this.el.mid.replaceChildren(this.panel); this.view({ at: [0, 8, 0], dist: 112, yaw: 24, pitch: 27, spin: 1.6 });
  const run = this.run, load = async () => { let d; try { d = await this.readAll(); } catch (e) { if (run === this.run) { this.lost = e.status === 401 || e.status === 403 ? 'sign' : 'lost'; this.paintTwin(); } return; } if (run !== this.run) return; this.lost = null; this.arrive(d); };
  this.go(async () => { await load(); this.scan(); for (;;) { const end = this.t + 25; await this.until(() => this.t > end || this.idle > 150, 1e9); if (this.idle > 150) return this.attract(); await load(); } });
};
P.arrive = function (d) {
  const old = this.data, was = old && new Set(old.m.hosts.flatMap(o => o.open.map(f => f.id))), key = d.m.hosts.map(o => o.id + (o.exposed ? '!' : '') + (o.jewel ? '*' : '')).sort().join();
  if (key !== this.twinKey || !this.twinWorld) { const w = VC.makeWorld(d.m.hosts); if (this.twinGroups) this.e.unload(this.twinGroups); this.e.load(w.L); this.twinGroups = this.e.groups; this.twinWorld = w; this.twinKey = key; this.twinPlace = new Map(d.m.hosts.filter(o => o.b).map(o => [o.id, o.b])); } else for (const o of d.m.hosts) { o.b = this.twinPlace.get(o.id); if (o.b) o.b.host = o; }
  this.w = this.twinWorld; this.e.groups = this.twinGroups; this.data = d; this.lights = []; d.m.hosts.forEach(o => { if (!o.b) return; o.open.forEach((f, i) => { const u = (i + .5) / o.open.length, a = i * 2.39996, r = 1 + 2.7 * Math.sqrt((i * .618) % 1); this.lights.push({ o, f, a, r, y: o.b.h + 2.6 + u * Math.min(17, 1.5 + o.open.length * .034), c: SEV[sevOf(f)], s: .20 + .34 * Math.pow((num(f.risk_score) ?? 0) / 100, 2) + (sevOf(f) === 'CRITICAL' ? .10 : 0), born: was && !was.has(f.id) ? this.t : -9 }); }); });
  const fresh = this.lights.filter(l => l.born > 0); if (fresh.length) { this.snd.play('clue'); for (const l of fresh.slice(0, 6)) this.rings.push({ x: l.o.b.x, z: l.o.b.z, t: 0, speed: 14, max: 20, c: [1.4, .7, .15], s: 1 }); }
  if (this.sel) this.sel = d.m.hosts.find(o => o.id === this.sel.id && o.b) || null; this.paintTwin();
};
P.leaveTwin = function () { this.w = this.city; this.e.groups = this.cityGroups; this.lights = null; this.data = null; this.sel = null; this.hand.rest = 9; const tag = document.querySelector('.sim'); if (tag) { tag.textContent = this.T.sim; tag.classList.remove('live'); } };
P.pickHost = function (x, y) { if (!this.data) return; let best = null; for (const o of this.data.m.hosts) if (o.b) for (const t of [.15, .5, .95, 1.6]) { const q = this.e.project([o.b.x, o.b.h * t, o.b.z]); if (q) { const d = Math.hypot(q.x - x, q.y - y); if (d < 90 && (!best || d < best[0])) best = [d, o]; } } this.choose(best ? best[1] : null); };
P.choose = function (o) { this.sel = o; this.snd.play('tick'); if (o) this.view({ at: [o.b.x, o.b.h * .7 + 2, o.b.z], dist: 46, pitch: 20, yaw: Math.atan2(o.b.x, o.b.z) / Math.PI * 180 + 20, spin: 2.2 }); else this.view({ at: [0, 8, 0], dist: 112, yaw: this.cam.yaw, pitch: 27, spin: 1.6 }); this.hand.yaw = this.hand.pitch = 0; this.hand.zoom = 1; this.paintTwin(); };

P.paintTwin = function () {
  const T = this.T.twin, d = this.data, box = this.panel; this.untag(); if (!box) return; if (!d) { box.replaceChildren(h('p', { class: 'warn' }, this.lost === 'sign' ? T.sign : this.lost ? T.none : '…')); return; } const clock = d.at.toLocaleTimeString(this.lang === 'ur' ? 'en-GB' : [], { hour12: false }), { hosts, first, total, homeless } = d.m;
  for (const o of hosts) if (o.b && (!this.sel || this.sel === o)) this.tag([o.b.x, o.b.h * .5, o.b.z], o.name + '  ' + o.open.length, 'name host');
  const item = (f, o, i) => h('a', { class: 'todo', href: '/#f/' + encodeURIComponent(f.id), target: 'vyrex-console' }, h('i', { class: 's-' + sevOf(f) }), h('span', {}, h('b', { dir: 'auto' }, f.title || f.rule_id || '#' + f.id), h('small', {}, [o && T.on + ' ' + o.name, f.kev && T.known, f.patch_by && this.fill(T.by, { d: f.patch_by })].filter(Boolean).join(' · '))), h('em', {}, num(f.risk_score) == null ? '' : num(f.risk_score).toFixed(0)));
  const fill = (...k) => box.replaceChildren(...k.filter(Boolean));
  const legend = n => h('ul', { class: 'legend' }, ...Object.keys(SEV).map(k => h('li', {}, h('i', { class: 's-' + k }), T.sev[k] + ' ', h('b', {}, String(n[k]))))), sum = hosts.reduce((a, o) => { for (const k in a) a[k] += o.n[k]; return a; }, { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }), foot = [h('p', { class: this.lost ? 'warn' : 'stamp' }, this.fill(this.lost === 'sign' ? T.sign : this.lost ? T.lost : T.time, { t: clock }))], o = this.sel;
  if (!hosts.length) return fill(h('p', { class: 'warn' }, T.empty), ...foot);
  if (o) fill(h('button', { type: 'button', class: 'backto', on: { click: () => this.choose(null) } }, T.back), h('h2', { dir: 'auto' }, o.name), h('p', { class: 'line' }, [o.os, o.reach == null ? T.unknown : o.exposed ? T.exposed : T.inside, o.jewel && T.jewel].filter(Boolean).join(' · ')), legend(o.n), o.open.length ? h('h3', {}, T.top) : null, ...o.open.slice(0, 5).map(f => item(f, null)), ...foot);
  else { const left = hosts.filter(o => !o.b).length; fill(h('h2', {}, this.fill(T.head, { n: hosts.length })), h('p', { class: 'line' }, this.fill(T.sub, { m: total.toLocaleString('en') })), legend(sum), d.waiting ? h('p', { class: 'warn' }, this.fill(T.wait, { n: d.waiting })) : null, first.length ? h('h3', {}, T.first) : null, ...first.map(({ f, o }) => item(f, o)), left ? h('p', { class: 'stamp' }, this.fill(T.more, { n: left })) : null, homeless ? h('p', { class: 'stamp' }, this.fill(T.homeless, { n: homeless })) : null, ...foot); }
};
P.drawTwin = function (e) {
  if (this.mode !== 'twin' || !this.lights) return; const t = this.t, top = new Set((this.sel ? this.sel.open.slice(0, 5) : this.data.m.first.map(x => x.f)).map(f => f.id)), pulse = .75 + .25 * Math.sin(t * 3);
  for (const l of this.lights) { const b = l.o.b, age = t - l.born, fall = l.born > 0 ? Math.max(0, 1 - age / 1.6) : 0, a = l.a + t * (.10 + .05 * Math.sin(l.a)), hot = top.has(l.f.id), dim = this.sel && this.sel !== l.o ? .16 : 1, x = b.x + Math.cos(a) * l.r, z = b.z + Math.sin(a) * l.r, y = l.y + Math.sin(t * .7 + l.a) * .15 + fall * fall * 40; e.dot(x, y, z, l.s * (hot ? 5.5 * pulse : 2.3) + fall, l.c[0], l.c[1], l.c[2], (hot ? 1.5 : 1) * dim); if (hot && dim === 1) e.line([[0, this.w.named.vyrex.top, 0], [x * .5, Math.max(y, 30) + 5, z * .5], [x, y, z]].flatMap((p, i, q) => i ? [V.mix(q[i - 1], p, .5), p] : [p]), .12, COL.good, .5, 6); }
  for (const o of this.data.m.hosts) if (o.b && o.exposed) { const p = [[0, 1, 56], [o.b.x * .5, .9, (56 + o.b.z) / 2], [o.b.x, .9, o.b.z + 3.4]]; e.line(Array.from({ length: 15 }, (_, i) => { const u = i / 14, a = V.mix(p[0], p[1], u), b = V.mix(p[1], p[2], u); return V.mix(a, b, u); }), .22, [.45, .40, 1.5], this.sel && this.sel !== o ? .12 : .5, 4); }
};
VC.boot();
})();
