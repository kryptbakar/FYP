/* VYREX World: the show. One planet with a cyber city, twelve attacks at the same time, all day long.

   Each attack has its own clock: attack, VYREX sees it, two people decide, stopped, quiet, and then
   it starts again. The director only chooses which one is explained, and flies the camera there
   (shots.js). With ?one, or the key V, the camera stays on the whole planet.

   The rule of the product holds for every single attack: act() does nothing before two people said yes. */
'use strict';
(() => {
const { clamp, mix, ease, V, Q } = VC, { CITY } = VC.PLANET, TAU = Math.PI * 2, STOP = Symbol('stop'), NUM = new Intl.NumberFormat('en');
const GOOD = [.22, 1.15, 1.9], BAD = [2.4, .20, .12], GOLD = [2.2, 1.35, .42], CROWN = [0, 152, 0], STATE = 64;
const NEXT = { calm: 'attack', attack: 'seen', seen: 'ask', ask: 'stop', stop: 'calm' }, LAST = { attack: [9, 13], seen: [3, 4.5], ask: [3.2, 4.2], stop: [5, 6.5], calm: [1.5, 3.5] };
const SPOT = [0, 1.2, -1.2, 2.4, -2.4, 3.6, -3.6, 5, -5, 7, -7, 9.5, -9.5, -12, -15, -19, -23].flatMap(y => [0, 4, -4, 8, -8, 13, -13, 19, -19, 26].map(x => [x, y])).sort((a, b) => Math.abs(a[1]) + Math.abs(a[0]) * .7 - Math.abs(b[1]) - Math.abs(b[0]) * .7);
/* how much of the light each attack puts out. The quiet ones break nothing that anybody would notice */
const OUT = { ransom: .92, worm: .72, trojan: .78, thief: 0, phish: 0, remote: .62, hidden: .60, miner: .95, data: 0, web: .55, wipe: .80, guess: 0 };
const LINE = 'ransom wipe miner guess web phish remote trojan hidden data thief worm'.split(' ');
const visits = l => l.split(' ').map(k => ['visit', k]);
const SCRIPT = [['open'], ['wide'], ['ride'], ...visits('ransom guess trojan thief'), ['flood'], ['inside'], ['wall'], ['lap', 'day', 1], ...visits('worm web phish data'), ['lap', 'dusk', 0], ...visits('remote miner wipe hidden'), ['finale']];
const el = (tag, o = {}, ...kids) => { const e = document.createElement(tag); for (const k in o) k === 'class' ? e.className = o[k] : e.setAttribute(k, o[k]); e.append(...kids); return e; };
const svg = (p, w = 2, box = 24) => { const e = document.createElement('span'), t = document.createElement('template'); e.className = 'ic'; t.innerHTML = `<svg viewBox="0 0 ${box} ${box}" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`; e.append(t.content.firstChild); return e; };
const SHIELD = '<path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z"/><path d="m9 11.5 2 2 4-4.5"/>', MAN = '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-5 3.5-7.5 8-7.5s8 2.5 8 7.5"/>', YES = '<path d="m5 13 4.5 4.5L19 7"/>';
const to = (a, b, r, dt) => a + (b - a) * (1 - Math.exp(-r * dt)), arc = (a, b, u, h = .16) => { const p = V.mix(a, b, u); p[1] += Math.sin(Math.PI * u) * V.len(V.sub(b, a)) * h; return p; };

/* ---------------------------------------------------------------- one attack */
class Case {
  constructor(s, key) { this.s = s; this.key = key; this.d = s.w.place[key]; Object.assign(this, { state: 'calm', t: 0, age: 0, left: 1, yes: 0, hold: false, ping: 1, ring: [0, 0], lock: 0, sick: new Set(), well: new Set(), next: 0, dmg: 0, back: 0 }); }
  get T() { return this.s.titans[this.key]; }
  get on() { return this.state === 'attack' || this.state === 'seen' || this.state === 'ask'; }
  put(state) { const [a, b] = LAST[state]; this.state = state; this.t = 0; this.left = mix(a, b, this.s.rnd()); if (state === 'attack') { this.age = this.next = 0; this.yes = 0; this.heal(0); this.T.gone = this.T.tame = this.T.k = this.T.end = 0; this.dmg = this.back = 0; this.s.ring(this.d.x, this.d.z, BAD, { max: this.d.r * 1.5, speed: 60, w: 4 }); } if (state === 'seen') { this.yes = 0; this.s.look(this); } if (state === 'stop') this.s.act(this); if (state === 'calm') { this.heal(0); this.T.gone = 1; this.T.k = 0; this.dmg = 0; } this.s.row(this); }
  vote(n) { if (n <= this.yes) return; this.yes = n; this.s.row(this); this.s.voted(this, n); }
  /* what happens to a house: inf infected, dk dark, ds in pieces, hot */
  hit(b, o = { inf: 1 }) { if (!this.on) return; this.sick.add(b); this.s.paint(b, o); }
  heal(w) { for (const b of this.sick) this.s.paint(b, { inf: 0, dk: 0, ds: 0, hot: 0, sq: 0, heal: w }); if (!w) { this.sick.clear(); this.well.clear(); } }
  /* the light goes out street by street, and comes back as a wave from the middle when the attack is stopped */
  light(dt) { const r = this.d.r * 1.1; if (this.on) { if (OUT[this.key] && this.age > 4 && !(this.key === 'hidden' && this.state === 'attack')) this.dmg = Math.min(r, Math.max(this.dmg, 5) + dt * (this.quick > 1 ? 30 : 6.5)); } else if (this.state === 'stop' && this.t > .45) { this.back += dt * 27; for (const b of this.sick) if (!this.well.has(b) && Math.hypot(b.x - this.d.x, b.z - this.d.z) < this.back) { this.well.add(b); this.s.paint(b, { inf: 0, dk: 0, ds: 0, hot: 0, sq: 0, heal: 1 }); } if (this.back > r + 14) this.dmg = 0; } }
  get zone() { const u = this.state === 'stop' ? clamp(1 - this.back / (this.dmg + 1) * 1.25) : 1; return [this.d.x, this.d.z, this.state === 'stop' ? this.back : 0, this.dmg, OUT[this.key], 12, 1, u * clamp(this.dmg / 16)]; }
  tick(dt) {
    this.t += dt; if (this.state !== 'calm') this.age += dt * 1.6; const T = this.T, on = this.on; T.age = this.age; T.seen = to(T.seen, this.state === 'seen' || this.state === 'ask' ? 1 : 0, 2, dt); T.heat = to(T.heat, this.state === 'ask' ? .9 : this.state === 'seen' ? .5 : .15 + .15 * Math.sin(this.age * 1.3), 2, dt);
    if (on) { T.k = Math.min(1, T.k + dt * .40 * (this.quick || 1)); this.spread(dt); } else if (this.state === 'stop') { T.tame = Math.min(1, T.tame + dt * 3.2); if (this.t > .35) T.end = Math.min(1, T.end + dt / 1.7); if (this.t > 1.75) T.gone = Math.min(1, T.gone + dt * .5); } this.light(dt);
    for (const i of [0, 1]) this.ring[i] = to(this.ring[i], this.state === 'ask' || this.state === 'stop' ? (this.yes > i ? 1 : 0) : 0, 5, dt); this.lock = to(this.lock, this.state === 'seen' || this.state === 'ask' ? 1 : 0, 3, dt);
    if (on && (this.ping -= dt) < 0) { this.ping = .35 + this.s.rnd() * .7; this.s.alert(this); }
    if (this.hold) return; if (this.state === 'ask') this.vote(this.t > this.left * .72 ? 2 : this.t > this.left * .36 ? 1 : 0); if (this.t > this.left && this.s.room(this)) this.put(NEXT[this.state]);
  }
  /* the attack goes on: more and more houses of the district */
  spread(dt) {
    const L = this.d.list, a = this.age, T = this.T, s = this.s, every = (sec, f) => { if (a >= this.next) { this.next = a + sec; f(); } }, some = n => L[Math.floor(s.rnd() * Math.min(n, L.length))];
    ({ ransom: () => { if (a > 2.5) this.hit(this.d.hero, { sq: T.k * (.78 + .22 * Math.sin(this.s.s * 1.5)) }); L.slice(0, 26).forEach((b, i) => { if (a > 3 + i * 1.5 && !this.sick.has(b)) this.hit(b, { inf: 1, dk: i % 3 ? .55 : .85 }); }); },
      worm: () => { T.s += dt * .62; T.hit = p => { let l = L.filter(b => !this.sick.has(b)).sort((x, y) => Math.hypot(x.x - p[0], x.z - p[2]) - Math.hypot(y.x - p[0], y.z - p[2])).slice(0, 2); for (const b of l) this.hit(b); }; every(1.3, () => { if (a > 4 && this.sick.size < 26) this.hit(some(30)); }); },
      trojan: () => { if (a > 6) every(.7, () => { if (this.sick.size < 24) this.hit(L[(this.sick.size * 5 + 3) % L.length]); }); },
      thief: () => { T.reach = to(T.reach, this.state === 'attack' ? clamp((a - 5) / 8) * .82 : 1, 1.6, dt); T.touch = to(T.touch, this.state === 'attack' ? 0 : 1, 5, dt); every(2.6, () => { if (a > 3 && this.sick.size < 5) this.hit(some(12), { inf: .30, dk: .5 }); }); },
      phish: () => { every(.75, () => { if (a > 3 && this.sick.size < 24) this.hit(some(30)); }); },
      remote: () => { T.dolls.forEach(b => { if (a > 2) this.hit(b); }); },
      hidden: () => { T.wide = to(T.wide, this.state === 'attack' ? .12 + .10 * Math.sin(a * .9) : 1, 1.8, dt); if (this.state !== 'attack') every(.35, () => { if (this.sick.size < 26) this.hit(L[this.sick.size % L.length]); }); },
      miner: () => { this.hit(this.d.hero, { hot: 1 }); T.near.forEach((b, i) => this.hit(b, { hot: .55, dk: Math.sin(a * 5 + i * 2) > .55 ? .8 : .15 })); },
      data: () => { this.hit(this.d.hero, { inf: clamp(a / 14) * .9 }); every(3, () => { if (a > 6 && this.sick.size < 8) this.hit(L[this.sick.size]); }); },
      web: () => { this.hit(this.d.hero); every(1.8, () => { if (a > 5 && this.sick.size < 16) this.hit(L[this.sick.size]); }); },
      wipe: () => { if (T.k > .6) for (const b of L) if (Math.abs(b.x - this.d.x - T.x + b.z - this.d.z) < 9) this.hit(b, { ds: .45 + b.seed * .42, inf: .5 }); },
      guess: () => { every(2.4, () => { if (a > 12 && this.sick.size < 12) this.hit(L[this.sick.size]); }); } })[this.key]();
  }
}

/* ---------------------------------------------------------------- the show */
class World {
  constructor(canvas = document.getElementById('city')) {
    const q = new URLSearchParams(location.search); this.canvas = canvas; this.both = q.get('lang') === 'both'; this.lang = VC.worldWords[q.get('lang')] ? q.get('lang') : 'en'; this.w = VC.makePlanet(); this.rnd = VC.rng(99); this.snd = new VC.WorldScore(); this.cables = VC.cables(this.w.place);
    this.one = q.has('one'); document.body.classList.toggle('one', this.one); this.wide = true; this.ray = this.rayTo = 0; this.rayR = 0; this.homey = 1; this.low = 0; this.views = null; this.t = this.s = 0; this.days = 0; this.waits = []; this.run = 0; this.speed = this.pace = 1; this.fade = 0; this.fadeTo = 1; this.white = this.shake = this.pulse = this.ca = 0; this.dawn = this.dawnTo = 0; this.threat = this.threatTo = .25; this.net = this.netTo = 1; this.aur = this.aurTo = 0; this.threads = this.threadsTo = this.join = this.joinTo = 0; this.cap = this.capTo = 0; this.gold = this.goldTo = 0; this.near = this.nearTo = 0;
    this.sum = this.done = 0; this.pings = []; this.rings = []; this.beams = []; this.shields = []; this.shocks = []; this.looks = []; this.focus = null; this.pinsOn = true; this.quota = 0; this.gap = 2.4; this.hurry = 1; this.nextAt = 0; this.deck = null; this.feedAt = 0; this.now = 0; this.outTo = this.outR = this.lit = 0; this.hands = q.has('hands'); this.press = [0, 0];
    const n = this.w.houses.length; this.cur = new Float32Array(n * 6); this.want = new Float32Array(n * 6); for (const b of this.w.houses) b.lift = 0;
    this.build(this.auto = q.has('q') ? +q.get('q') : null); this.cases = Object.keys(VC.Titans).map(k => new Case(this, k)); this.by = Object.fromEntries(this.cases.map(c => [c.key, c])); this.ins = new VC.Inside(this); this.cut(() => VC.Shots.home(this)); this.ui(); this.keys();
  }
  /* the picture and the bodies; also after the graphics card lost its memory */
  build(q) { for (const b of this.w.houses) b.doll = false; this.e = new VC.Space(this.canvas, q); this.e.loadTown(this.w); this.titans = {}; for (const k in VC.Titans) this.titans[k] = new VC.Titans[k](this); this.folk = [0, 1].map(i => new VC.Person(this, i)); for (const b of this.w.houses) this.e.state[(((b.id / STATE | 0) * 2 + 1) * STATE + b.id % STATE) * 4 + 2] = VC.SAYS[b.own] || 0; this.e.seal(); this.fresh = true; if (this.ins) this.ins.w = this; }
  begin() { this.play(0); }
  get K() { return VC.worldWords[this.lang]; }
  get T() { return VC.dayWords[this.lang]; }
  get script() { return SCRIPT; }

  /* ------------------------------------------------------------ the page: texts only, nothing to press */
  ui() {
    const T = this.T, K = this.K, U = document.getElementById('ui'), num = (cls, label) => { const b = el('b', {}, '0'); return [b, el('div', { class: cls }, b, el('span', {}, label))]; }, [a, A] = num('n-alerts', K.alerts), [n, N] = num('n-now', K.active), [d, D] = num('n-done', K.stopped); document.documentElement.lang = this.lang; document.body.dir = T.dir; document.body.className = 'world ' + this.lang + (this.film ? ' film' : '');
    const map = svg('<circle cx="50" cy="50" r="47"/><circle cx="50" cy="50" r="2.4" class="t"/>' + this.cases.map(c => `<circle class="d" cx="${(50 + c.d.x / CITY * 47).toFixed(1)}" cy="${(50 + c.d.z / CITY * 47).toFixed(1)}" r="4"/>`).join('') + '<path class="eye" d="M0-6 4 5 0 2.6-4 5Z"/>', 1.2, 100); this.toolEl = el('div', { class: 'tools', 'aria-hidden': 'true' }); this.marks = new Map(); map.className = 'map'; this.mapDots = [...map.querySelectorAll('.d')]; this.mapEye = map.querySelector('.eye'); this.wallEl = el('div', { class: 'wall' });
    this.el = { say: el('section', { class: 'say' }), card: el('div', { class: 'card' }), count: el('div', { class: 'count' }), feed: el('ol', { class: 'feed' }), nA: a, nN: n, nD: d }; const mark = [[el('i')], [el('i')], [el('i', { class: 'p ok' }), el('i', { class: 'p' })], [svg(YES, 3)]];
    U.replaceChildren(el('header', {}, el('div', { class: 'brand' }, svg(SHIELD), el('b', {}, K.app), el('span', { class: 'sim' }, T.sim)), el('div', { class: 'stats' }, A, N, D)), el('ul', { class: 'key' }, ...K.legend.map((t, i) => el('li', { class: ['attack', 'seen', 'ask', 'stop'][i] }, el('em', {}, ...mark[i]), t))), map, this.wallEl, this.toolEl, this.el.say, el('section', { class: 'news' }, el('h4', {}, K.stream), this.el.feed), this.el.count, this.el.card, el('p', { class: 'keys', dir: 'ltr' }, VC.worldWords.en.keys));
    const box = document.getElementById('tags'); this.pins?.forEach(p => p.el.remove()); this.pins = this.cases.map(c => { const m = el('em'), l = el('span', { dir: 'auto' }, el('b', {}, K.kinds[c.key].name), m), x = el('div', { class: 'pin' }, l); box.append(x); return { c, el: x, label: l, mark: m, w: K.kinds[c.key].name.length, y: null, said: '' }; }); this.cases.forEach(c => this.row(c)); this.count();
  }
  keys() {
    const c = this.canvas; let hide = null; const wake = () => { this.snd.start(); document.body.classList.add('mouse'); clearTimeout(hide); hide = setTimeout(() => document.body.classList.remove('mouse'), 2500); };
    addEventListener('keydown', e => { if (e.metaKey || e.ctrlKey || e.altKey || e.repeat) return; this.snd.start(); const k = e.key.toLowerCase(); if (k === 'f') document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen?.().catch(() => {}); else if (k === 'm') this.snd.toggle(); else if (k === '+' || k === '=') this.snd.louder(.1); else if (k === '-') this.snd.louder(-.1); else if (k === 'u') { this.both = false; this.setLang(this.lang === 'en' ? 'ur' : 'en'); } else if (k === 'i') this.play(SCRIPT.findIndex(x => x[0] === 'inside')); else if (k === 'p') location.href = 'play.html'; else if (k === 'c') location.href = 'real.html'; else if (k === 'a' || k === 'l') this.press[this.right(k === 'l' ? 1 : 0)] = this.t; else if (k === 'h') { this.hands = !this.hands; this.note(this.K.say[this.hands ? 'handsOn' : 'handsOff']); } else if (k === 'v') { this.one = !this.one; if (this.one) { this.views = null; this.tidyWall(); this.shot(null); } } else if (k === ' ' || k === 'arrowright') { e.preventDefault(); this.jump(1); } else if (k === 'arrowleft') this.jump(-1); else if (k >= '0' && k <= '9') this.digit(+k); });
    for (const n of ['pointerdown', 'pointermove']) addEventListener(n, wake); addEventListener('contextmenu', e => e.preventDefault()); const lock = () => navigator.wakeLock?.request('screen').catch(() => {}); lock(); document.addEventListener?.('visibilitychange', () => { if (!document.hidden) lock(); });
    c.addEventListener('webglcontextlost', e => { e.preventDefault(); this.lost = true; }); c.addEventListener('webglcontextrestored', () => { const l = this.e.q; this.build(this.auto); this.e.q = l; this.lost = false; this.play(this.now); });
  }
  setLang(l) { this.lang = l; const say = [...this.el.say.children].length; this.ui(); if (say && this.focus && this.focus.on) this.about(this.focus, this.focus.state === 'attack' ? 'bad' : 'vyrex', this.K.kinds[this.focus.key][this.focus.state === 'attack' ? 'bad' : 'good']); }
  /* one line at the top for the team at the stall */
  note(t) { const x = el('div', { class: 'on' }, t); this.el.count.append(x); setTimeout(() => x.remove(), 3500); }
  jump(d) { const n = SCRIPT.length; this.play((this.now + d + n) % n); }
  digit(k) { const l = SCRIPT.map((x, i) => x[0] === 'visit' ? i : -1).filter(i => i >= 0); this.play(k ? l[k - 1] : 0); }
  fill(s, o = {}) { return s.replace(/{(\w)}/g, (m, k) => o[k] ?? m); }
  /* writes two lines and waits long enough to read them */
  tell(who, pair, o, name) { const [a, b] = pair.map(x => this.fill(x, o)); this.el.say.className = 'say ' + who; this.sayH = 0; this.el.say.replaceChildren(el('p', { class: 'who' }, name || this.T.who[who]), el('h2', {}, a), el('p', { class: 'line' }, b)); return this.wait(clamp(1.9 + (a.length + b.length) * .042, 3.2, 7)); }
  about(c, who, pair) { return this.tell(who, pair, {}, this.K.kinds[c.key].name); }
  row(c) { const p = this.pins?.find(p => p.c === c); if (!p) return; const on = c === this.focus, said = c.state + c.yes + on; if (said === p.said) return; p.said = said; p.el.className = 'pin ' + c.state + (on ? ' on' : ''); p.mark.replaceChildren(...(c.state === 'ask' ? [0, 1].map(i => el('i', { class: i < c.yes ? 'p ok' : 'p' })) : c.state === 'stop' ? [svg(YES, 3)] : [])); p.wide = 0; const d = this.mapDots[this.cases.indexOf(c)]; if (d) d.setAttribute('class', 'd ' + c.state + (on ? ' on' : '')); this.tile(c); this.count(); }
  count() { this.el.nA.textContent = NUM.format(this.sum); this.el.nN.textContent = String(this.cases.filter(c => c.on).length); this.el.nD.textContent = NUM.format(this.done); }
  look2(c) { const old = this.focus; this.focus = c; if (old) this.row(old); if (c) this.row(c); for (const l of this.el.feed.children) l.className = l.c === c ? 'on' : ''; }
  /* one alert: a point of light to the tower, and sometimes a line of text */
  alert(c, n = null) { this.sum += 3 + Math.floor(this.rnd() * 14); if (this.pings.length < 60) this.pings.push({ a: [c.d.x, Math.min(60, c.T.top * .5), c.d.z], t: 0 }); this.count(); if (n === null && (this.t < this.feedAt || this.last?.includes(c))) return; this.feedAt = this.t + 1.25; this.last = [c, ...(this.last || [])].slice(0, 4); const T = this.K.kinds[c.key], i = n ?? (c.state === 'attack' ? c.turn = 1 - (c.turn ?? 1) : 2); { const l = el('li', { class: c === this.focus ? 'on' : '' }, el('b', {}, T.name), el('span', {}, T.alerts[i])); l.c = c; this.el.feed.prepend(l); } while (this.el.feed.children.length > 3) [...this.el.feed.children].pop().remove(); }

  /* ------------------------------------------------------------ time */
  hold(o) { const p = new Promise((ok, no) => this.waits.push({ ...o, ok, no })); p.catch(() => {}); return p; }
  wait(sec) { return this.hold({ until: this.t + sec }); }
  stop() { this.run++; const w = this.waits; this.waits = []; w.forEach(x => x.no(STOP)); }
  go(f) { const r = this.run; Promise.resolve().then(() => { if (r !== this.run) throw STOP; return f(); }).catch(e => { if (e !== STOP) console.error('show: ' + (e.stack || e)); }); }
  play(i) { this.stop(); this.tidy(); this.go(async () => { for (let k = i; ; k = (k + 1) % SCRIPT.length) { if (k === 0) { this.days++; if (this.both) this.setLang(this.days % 2 ? 'en' : 'ur'); } this.now = k; const [name, ...a] = SCRIPT[k]; try { await this['to_' + name](...a); } catch (e) { if (e === STOP) throw e; console.error('show: ' + name + ' ' + (a[0] ?? '') + ': ' + (e.stack || e)); await this.wait(.5); } this.tidy(); } }); }
  tidy() { this.el.say.replaceChildren(); this.el.card.replaceChildren(); this.el.card.className = 'card'; this.el.count.replaceChildren(); this.dim(false); this.rayTo = 0; this.crowned = false; this.ins.close(); this.outTo = 0; for (const f of this.folk) if (!f.off) { f.here = f.yes = f.k = 0; } document.body.classList.remove('bare'); if (this.views) { this.views = null; this.tidyWall(); } this.cases.forEach(c => { c.hold = false; c.quick = 1; if (c.left > 90) c.left = c.t + 1; }); this.look2(null); this.fadeTo = 1; this.speed = 1; this.netTo = 1; this.threadsTo = this.joinTo = 0; this.capTo = this.nearTo = this.goldTo = 0; this.threatTo = .25; this.aurTo = 0; { const d = SCRIPT.slice(0, this.now + 1).reverse().find(x => x[0] === 'lap'); this.dawnTo = d && this.now < SCRIPT.length - 1 ? d[2] : 0; } }
  dim(on) { this.film = on; document.body.classList.toggle('film', on); }

  /* ------------------------------------------------------------ what VYREX does */
  /* at most two attacks end by themselves at the same moment, and at most three wait for people */
  /* a quiet place waits until the director lets the next attack in */
  room(c) { return c.state !== 'calm'; }
  paint(b, o) { const k = b.id * 6, W = this.want; if ('inf' in o) W[k] = o.inf; if ('dk' in o) W[k + 1] = o.dk; if ('ds' in o) W[k + 2] = o.ds; if ('heal' in o) W[k + 3] = o.heal; if ('sq' in o) W[k + 4] = o.sq; if ('hot' in o) W[k + 5] = o.hot; }
  ring(x, z, c, o = {}) { this.rings.push({ x, z, t: 0, speed: o.speed ?? 70, max: o.max ?? 120, c, s: o.s ?? 1, w: o.w ?? 4 }); if (this.rings.length > 24) this.rings.shift(); }
  /* sparks from one place in all directions */
  puff(p, n, c, v = 30, life = 1.2, size = 1.6) { for (let i = 0; i < n; i++) { const a = this.rnd() * TAU, u = this.rnd(), k = Math.sqrt(1 - u * u) * v * (.3 + .7 * this.rnd()), q = .5 + this.rnd() * .8; this.e.spark(p, [Math.cos(a) * k, u * v * (.5 + this.rnd()), Math.sin(a) * k], [c[0] * q, c[1] * q, c[2] * q], size * (.6 + this.rnd()), life * (.5 + .7 * this.rnd()), this.s); } }
  shock(p, k = 1) { const q = this.e.vp && this.e.project(p); if (!q) return; this.shocks.push({ x: q.x / this.canvas.clientWidth, y: 1 - q.y / this.canvas.clientHeight, t: 0, k }); if (this.shocks.length > 3) this.shocks.shift(); }
  hears(c) { return c === this.focus; }
  /* a place where the street is broken, for one picture */
  crack(x, z, r, k, c) { if (k > .02) this.cracks.push([x, z, r, k, ...c]); }
  /* VYREX has found it: a golden light from the tower, and a sight that turns round the attacker */
  look(c) { this.looks.push({ c, t: 0 }); this.pulse = Math.max(this.pulse, .5); this.ring(c.d.x, c.d.z, GOLD, { max: c.d.r * 1.3, speed: 46, w: 3 }); if (this.hears(c)) this.snd.play('scan'); }
  voted(c, n) { this.ring(c.d.x, c.d.z, n > 1 ? GOOD : GOLD, { max: c.d.r * 1.2, speed: 90, w: 2.5 }); }
  /* the tower acts, for one attack, and only after two people said yes */
  act(c) {
    if (c.yes < 2) return; this.done++; const T = c.T, p = [c.d.x, T.top * .52, c.d.z], loud = this.hears(c); this.pulse = Math.max(this.pulse, loud ? 1.5 : 1); this.beams.push({ c, p, t: 0, life: 2.0, k: loud ? 1.35 : 1 }); this.shields.push({ c, t: 0, on: 0, to: 1 }); this.ring(c.d.x, c.d.z, GOOD, { max: 170, speed: 105, w: 6, s: 1.2 }); this.ring(0, 0, GOOD, { max: 90, speed: 110, w: 3 }); this.puff(p, loud ? 160 : 90, [.7, 2., 3.], 74, 1.6, 2.2); this.puff(p, 50, [3, .8, .3], 52, 1.2, 1.8); this.shock(p, loud ? 1 : .6); this.shake = Math.min(1, this.shake + (loud ? .55 : .22)); this.ca = Math.max(this.ca, loud ? .8 : .4);
    if (loud) { this.snd.play('beam'); this.snd.play('shield', p); } else if (this.t > (this.softAt || 0)) { this.softAt = this.t + 7; this.snd.play('hit', p); }
  }
  /* every attack is running again */
  /* how full the city is: at most n attacks at the same time, gap seconds between two of them, and how
     fast they go. One attack after another keeps the picture clear; the one that is explained does not count. */
  crowd(n, gap = 2.4, hurry = 1, first = 0) { this.quota = n; this.gap = gap; this.hurry = hurry; this.nextAt = this.t + first; }
  launch() {
    if (!this.quota || this.t < this.nextAt) return; const near = this.cases.filter(c => c.on || (c.state === 'stop' && c.t < 2)); if (near.filter(c => c.on).length >= this.quota) return; if (!this.deck?.length) this.deck = [...this.cases].sort(() => this.rnd() - .5);
    /* the attack that is explained next waits, so everybody sees it begin */
    const soon = this.script.slice(this.now + 1, this.now + 3).map(x => x[1]), i = this.deck.findIndex(c => c.state === 'calm' && !c.hold && !soon.includes(c.key) && near.every(o => Math.hypot(o.d.x - c.d.x, o.d.z - c.d.z) > 118)); if (i < 0) { if (this.deck.length < 3) this.deck = null; return; } const [c] = this.deck.splice(i, 1); c.put('attack'); this.nextAt = this.t + this.gap;
  }

  /* ------------------------------------------------------------ one step of the clock */
  step(dt) {
    this.t += dt; this.pace = to(this.pace, this.speed, 5, dt); const ds = dt * this.pace; this.s += ds; const due = []; this.waits = this.waits.filter(w => { if (this.t >= w.until) { due.push(w); return false; } return true; }); due.forEach(w => w.ok());
    this.launch(); for (const c of this.cases) c.tick(ds * (c.hold ? 1 : this.hurry)); for (const [k, r] of [['dawn', .35], ['threat', .7], ['aur', .7], ['threads', 1.4], ['join', 1.6], ['cap', .7], ['near', .35]]) this[k] = to(this[k], this[k + 'To'], r, dt); this.gold = this.goldTo > this.gold ? Math.min(1, this.gold + dt / 10) : Math.max(this.goldTo, this.gold - dt / 3.5); this.net = this.netTo ? Math.min(1, this.net + ds * .7) : Math.max(0, this.net - ds * 1.1);
    this.fade = this.fadeTo > this.fade ? Math.min(1, this.fade + dt * .8) : Math.max(this.fadeTo, this.fade - dt * 1.2); this.white = to(this.white, 0, 2.4, dt); this.shake = to(this.shake, 0, 3, dt); this.pulse = to(this.pulse, 0, 1.1, dt); this.ca = to(this.ca, 0, 3, dt);
    for (const l of [this.pings, this.rings, this.beams, this.shocks, this.looks]) for (const x of l) x.t += ds; this.pings = this.pings.filter(x => x.t < 1.7); this.rings = this.rings.filter(x => x.t * x.speed < x.max); this.beams = this.beams.filter(x => x.t < x.life); this.shocks = this.shocks.filter(x => x.t < 1.1); this.looks = this.looks.filter(x => x.t < 2.4); for (const x of this.shields) { x.t += ds; if (x.c.state !== 'stop') x.to = 0; x.on = x.to ? Math.min(1, x.on + ds * .9) : Math.max(0, x.on - ds * .8); } this.shields = this.shields.filter(x => x.to || x.on > 0);
    /* the two people, and the night without light in the finale: the square round the tower always stays lit */
    for (const f of this.folk) { if (f.until && this.t > f.until) f.yes = f.until = 0; f.step(ds); } if (this.outTo) { this.outR = Math.min(345, Math.max(this.outR, 60) + ds * 150); this.lit = 56; } else if (this.outR) { this.lit += ds * 120; if (this.lit > this.outR + 10) this.outR = this.lit = 0; }
    this.ins.step(ds);
    /* the houses follow slowly */
    const C = this.cur, W = this.want, S = this.e.state, R = [1.5, 1.6, .9, 2.4, 2.2, 1.8].map(r => 1 - Math.exp(-r * ds)); let any = this.fresh; for (const b of this.w.houses) { const o = b.id * 6; let ch = this.fresh; for (let k = 0; k < 6; k++) if (C[o + k] !== W[o + k]) { const d = W[o + k] - C[o + k]; C[o + k] = Math.abs(d) < .004 ? W[o + k] : C[o + k] + d * R[k]; ch = true; } if (ch) { const p = ((b.id / STATE | 0) * 2 * STATE + b.id % STATE) * 4, q = p + STATE * 4; for (let k = 0; k < 4; k++) S[p + k] = C[o + k]; S[q + 1] = C[o + 5]; S[q + 3] = C[o + 4]; any = true; } }
    this.titans.remote.dolls.forEach((b, i) => { const v = this.titans.remote.on ? this.titans.remote.lift(i) : 0; b.lift = to(b.lift, v, 9, ds); const q = (((b.id / STATE | 0) * 2 + 1) * STATE + b.id % STATE) * 4; if (S[q] !== b.lift) { S[q] = b.lift; any = true; } }); if (any) { this.e.stateNew = true; this.e.pieces = this.w.houses.some(b => C[b.id * 6 + 2] > .004); } this.fresh = false;
    this.ray = to(this.ray, this.rayTo, this.rayTo ? 6 : 2.2, dt); this.rayR = this.rayTo ? Math.min(CITY + 60, this.rayR + ds * 210) : this.ray < .02 ? 0 : this.rayR; this.view(dt); this.snd.step({ eye: this.eye, f: this.e.f3 || [0, 0, -1] }, { day: 0, rain: 0, storm: this.threat });
  }
  /* ------------------------------------------------------------ the camera */
  /* a shot on the flat map becomes a place in space, with its own horizon */
  put(x) { if (x.eye) return x; const e = VC.bend(x.e), l = VC.bend(x.l), d = V.sub(x.l, x.e); return { eye: e, look: l, up: VC.upAt([x.e[0] + d[0] * .2, 0, x.e[2] + d[2] * .2]), fov: this.wide ? x.fov : Math.min(86, x.fov * 1.4), slow: x.slow }; }
  cut(f) { this.to = { f, t: 0 }; this.from = null; this.fly = 1; this.air = null; }
  /* flies to the next shot in sec seconds, over the roofs; null is the whole planet */
  shot(f, sec = 2.8) { if (this.one || !f) f = () => VC.Shots.home(this); this.from = this.to; this.to = { f, t: 0 }; this.fly = 0; this.side = null; /* a wide turn takes longer, so the picture never whips round */ const w = this.from ? this.between(this.put(this.from.f(this.from.t)), this.put(f(sec)))[1] : 0; this.sec = this.one ? 1.5 : Math.max(sec, w * 1.45); }
  /* the direction half way, and how wide the turn is. A wide turn goes past the middle of the city, otherwise a turn to the opposite side could tip over any way */
  between(a, b) { const p = V.norm(V.sub(a.look, a.eye)), q = V.norm(V.sub(b.look, b.eye)), w = Math.acos(clamp(V.dot(p, q), -1, 1)); return [V.norm(V.add(V.add(p, q), V.mul(V.norm(V.sub(VC.bend([0, 20, 0]), V.mix(a.eye, b.eye, .5))), clamp((w - 1.6) / 1.2)))), w]; }
  /* a flight keeps clear of the tower: a step to the side, on the ground of the planet */
  round(e, x, z) { if (!x && !z) return e; const p = VC.flat(e); if (Math.hypot(p[0], p[2]) > 190 || p[1] > 330) return e; const w = 1 - VC.Shots.soft(Math.max((Math.hypot(p[0], p[2]) - 60) / 130, (p[1] - 200) / 130)); if (p[1] < 40) return e; x *= clamp((p[1] - 40) / 30); z *= clamp((p[1] - 40) / 30); return VC.bend([p[0] + x * w, p[1], p[2] + z * w]); }
  /* turns evenly from one direction to the other */
  swing(a, b, k) { a = V.norm(a); b = V.norm(b); const w = Math.acos(clamp(V.dot(a, b), -1, 1)), s = Math.sin(w); return s < .02 ? V.norm(V.mix(a, b, k)) : V.add(V.mul(a, Math.sin((1 - k) * w) / s), V.mul(b, Math.sin(k * w) / s)); }
  view(dt = 0) {
    const S = VC.Shots, at = x => { x.t += dt; return this.put(x.f(x.t)); }; let c = at(this.to); if (this.from) { this.fly = Math.min(1, this.fly + dt / this.sec); const a = at(this.from), k = S.soft(this.fly), p = VC.flat(a.eye), q = VC.flat(c.eye), dx = q[0] - p[0], dz = q[2] - p[2], L = Math.hypot(dx, dz) || 1, miss = (p[0] * dz - p[2] * dx) / L; this.side ??= miss < 0 ? -1 : 1; const wide = Math.max(0, 62 - this.side * miss) * clamp(4.5 * k * (1 - k)), up = V.norm(V.mix(a.up, c.up, k)), far = V.len(V.sub(c.eye, a.eye)), h = Math.sin(Math.PI * k) * Math.min(130, far * .30); c = { eye: this.round(V.add(V.mix(a.eye, c.eye, k), V.mul(up, h)), this.side * wide * dz / L, -this.side * wide * dx / L), up, fov: mix(a.fov, c.fov, k), A: a, B: c }; const mid = this.between(a, c.B)[0]; c.look = V.add(c.eye, V.mul(this.swing(this.swing(V.sub(a.look, a.eye), mid, k), this.swing(mid, V.sub(c.B.look, c.B.eye), k), k), mix(V.len(V.sub(a.look, a.eye)), V.len(V.sub(c.B.look, c.B.eye)), k))); if (this.fly >= 1) this.from = null; }
    /* a camera has weight */
    if (!this.air || !dt) this.air = { ...c }; else { const k = 1 - Math.exp(-dt * 7); this.air = { eye: V.mix(this.air.eye, c.eye, k), look: V.mix(this.air.look, c.look, k), up: V.norm(V.mix(this.air.up, c.up, k)), fov: mix(this.air.fov, c.fov, k) }; }
    const A = this.air, h = VC.flat(A.eye)[1], q = this.shake * mix(.35, 2.2, clamp(h / 300)), n = this.t; this.high = h; this.low = 1 - S.soft((h - 120) / 190); const home = S.home(this); this.homey = clamp(1 - V.len(V.sub(A.eye, home.eye)) / 170); this.eye = [A.eye[0] + Math.sin(n * 33) * q, A.eye[1] + Math.sin(n * 39) * q, A.eye[2]]; this.lookAt = A.look; this.upAt = A.up; this.fov = A.fov * S.rad;
  }

  /* ------------------------------------------------------------ one picture */
  draw() {
    const e = this.e, t = this.s; this.wide = innerWidth > innerHeight * 1.25; e.begin(); e.camera(this.eye, this.lookAt, this.fov, this.upAt); this.cracks = []; const lights = [], dist = [], P = this.pulse, L0 = this.low, here = VC.flat(V.mix(this.eye, this.lookAt, .5));
    for (const c of this.cases) { const T = c.T; T.lean = T.tilt * this.homey; T.frame(t); T.always?.(e, t); const D = c.d, a = c.state === 'calm' ? .22 : 1, col = c.state === 'stop' ? GOOD : c.state === 'attack' ? BAD : c.state === 'calm' ? [.15, .5, .8] : GOLD; dist.push([D.x, D.z, D.r, c.state === 'seen' || c.state === 'ask' ? 1 : 0, ...col, a * .62]); const k = ease(T.k) * (1 - ease(T.gone)), l = V.mix(T.col, GOOD, T.tame); lights.push([D.x, Math.min(74, T.top * .55), D.z + 8, 165, ...V.mul(l, k * (.95 + .25 * T.tame) * (.9 + .1 * Math.sin(t * 5 + D.x)) * (T.lamp ?? 1))]);
      /* the sight, and the two yes that close round the attacker */
      const h = T.top, big = c === this.focus, y = c.lock * (1 - c.ring[0]); if (y > .01) for (let i = 0; i < 2; i++) { const u = .5 + .5 * Math.sin(t * .9 + i * Math.PI); e.glass(L0 > .3 ? 'thin' : 'ring', T.at(0, 8 + u * h * .8, 0), Q.mul(Q.axis([1, 0, 0], .34), Q.yaw((i ? -1 : 1) * t * .5)), D.r * mix(1.5, .98, y), GOLD, (big ? .8 : .42) * y * (1 - T.gone) * (1 - .3 * L0), 5, 0, 0, i * .5); } for (const i of [0, 1]) if (c.ring[i] > .02) e.glass(L0 > .3 ? 'ring' : big ? 'hoop' : 'ring', T.at(0, h * (.30 + i * .34), 0), Q.axis([1, 0, 0], .34), D.r * mix(1.9, .80, c.ring[i]), i ? GOOD : V.mix(GOLD, GOOD, c.ring[1]), .8 * c.ring[i] * (1 - T.gone) * (c.state === 'stop' ? Math.max(0, 1 - c.t * 1.2) : 1), 7); }
    this.ins.draw(e, t); for (const f of this.folk) f.frame(t);
    /* the tower */
    e.obj('tower', [0, 0, 0], Q.yaw(t * .04), 160, [.2, 1, 1.6], 6, P); e.dot(0, 152, 0, 92 + P * 46, .30, .85, 1.25, .50 + P * .22); e.dot(0, 152, 0, 26, .9, 1.4, 1.7, 1.); lights.push([0, 120, 0, 300, ...V.mul([.18, .62, 1.0], .55 + P * 1.1)]); e.glass('band', [0, 118, 0], Q.id, [21, 9, 21], [.3, 1.2, 1.9], .85 + P * .5, 2, 1, 3, 1); e.cloud({ kind: 3, c: [0, 152, 0, 1], par: [30, 0, 0, 0], col: [.3, 1.15, 1.8, .9], g: [0, 0, 1.2], n: 2400 }); if (P > .06) e.line([[0, 160, 0], [0, 560, 0]], 3 + P * 5, GOOD, u => (1 - u) * Math.min(1, P * .7), 0);
    this.trains(e, t);
    e.cloud({ kind: 4, c: [0, 0, 0, 1], col: [.35, .55, .8, .5 * (1 - ease(this.gold))], g: [0, 0, 1.0], n: 2600 });
    /* the cables of the internet over the rim of the planet */
    if (this.net > .01) for (const c of this.cables) { const k = this.by[c.key], on = k.on ? 1 : .25, n = Math.max(2, Math.ceil(c.P.length * this.net)); e.line(c.P.slice(0, n), .9, k.on ? [2.2, .30, .22] : [.2, .8, 1.3], u => .20 * on * Math.min(1, u * 5) + .05, 0); if (k.on) for (let i = 0; i < 3; i++) { const u = (t * .16 + c.s + i / 3) % 1; if (u > this.net) continue; const j = u * 30, a = Math.min(29, Math.floor(j)), p = V.mix(c.P[a], c.P[a + 1], j - a); e.dot(p[0], p[1], p[2], 9, 2.6, .5, .3, .9 * Math.min(1, u * 8)); } }
    for (const p of this.pings) { const u = p.t / 1.7, q = arc(p.a, CROWN, u), a = Math.min(1, u * 6, (1 - u) * 6); e.dot(q[0], q[1], q[2], 7.5, 1.9, 1.25, .5, a * .85); e.line([arc(p.a, CROWN, Math.max(0, u - .10)), arc(p.a, CROWN, Math.max(0, u - .05)), q], .9, GOLD, v => v * v * a * .55, 0); }
    if (this.threads > .01) for (const c of this.cases) if (c.on) { const L = [], a = [c.d.x, c.T.top * .55, c.d.z]; for (let i = 0; i <= 24; i++) L.push(arc(a, CROWN, i / 24)); e.line(L, 2.2, V.mix(GOLD, GOOD, this.join), this.threads, 2); }
    for (const l of this.looks) { const u = l.t / 2.4, a = Math.sin(Math.PI * Math.min(1, u * 1.15)), p = [l.c.d.x, l.c.T.top * .5, l.c.d.z], w = Math.sin(l.t * 7) * l.c.d.r * .4; const P = Array.from({ length: 9 }, (_, i) => V.mix(CROWN, V.add(p, [w, 0, 0]), i / 8)); /* the wide light fades before its end, so it has no edge */ e.line(P, q => 1 + q * 30, GOLD, q => a * .19 * (1.2 - q * .5) * clamp((1 - q) * 2.6), 0); e.line(P, 1.1, GOLD, q => a * .8 * clamp((1 - q) * 8), 0); }
    for (const b of this.beams) this.beam(e, b, t, lights); for (const s of this.shields) { const D = s.c.d, u = ease(s.on); e.glass('dome', [D.x, 0, D.z], Q.id, D.r * 1.08, GOOD, .7 * (s.to ? 1 : u) * (1 - this.cap * .75), 1, s.to ? s.on * 1.25 : 1.25, 13, D.x * .01); }
    if (this.cap > .01) e.glass('dome', [0, -70, 0], Q.id, [345, 330, 345], GOOD, .34 * this.cap, 1, this.cap * 1.3, 30, .5);
    /* a normal day stops with the sun behind the edge of the planet; only the last sunrise goes on */ const gold = ease(this.gold), sun = V.norm([-.56, mix(mix(-.60, -.335, ease(this.dawn)), .085, gold), -.80]); const near = x => 1 / (1 + L0 * Math.hypot(x[0] - here[0], x[2] - here[2]) / 55), fog = V.mix(V.mix(V.mix([.008, .012, .030], [.050, .013, .018], this.threat * .8), [.17, .095, .11], this.dawn * .75), [.150, .058, .062], gold); e.draw({ fog: [...fog, mix(.0030, .0012, gold) * L0], ray: [this.rayR, this.ray], mirror: this.views ? 0 : 1 - VC.Shots.soft((this.high - 24) / 38), zones: this.zones(), cracks: this.cracks.map(c => [c[3] * c[2] * near([c[0], 0, c[1]]), c]).sort((a, b) => b[0] - a[0]).map(c => c[1]), lens: [V.len(V.sub(this.lookAt, this.eye)), .34 * L0], views: this.cells(t), time: t, dawn: this.dawn, gold: gold, threat: this.threat, pulse: P, net: this.net, aurora: this.aur, sun, lights: lights.filter(l => l[4] + l[5] + l[6] > .012).sort((a, b) => b[3] * Math.max(b[4], b[5], b[6]) * near(b) - a[3] * Math.max(a[4], a[5], a[6]) * near(a)).slice(0, 14), rings: this.rings.slice(-8).map(r => { const q = r.t * r.speed; return [r.x, r.z, q, r.w, ...r.c, r.s * (1 - q / r.max)]; }), districts: dist, shocks: this.shocks.map(s => [s.x, s.y, s.t * .55, s.k * Math.pow(1 - s.t / 1.1, 2)]), fade: ease(this.fade), white: this.white, ca: this.ca }); this.place();
  }
  /* where the light is out: the whole city in the finale, and the three attacks that matter most */
  zones() { return [[0, 0, this.lit, this.outR, this.outR ? .95 : 0, 26, 0, 0], ...this.cases.filter(c => c.dmg > 0).sort((a, b) => (b === this.focus) - (a === this.focus) || b.dmg - a.dmg).slice(0, 3).map(c => c.zone)]; }
  /* three trains on the ring line, high over the streets */
  trains(e, t) { const R0 = VC.PLANET.R, a0 = VC.PLANET.RAIL / R0; for (const [h, c] of [[13, [.25, 1.1, 1.8]], [12.6, [.10, .14, .20]]]) e.obj('rail', [0, Math.cos(a0) * (R0 + h) - R0, 0], Q.id, Math.sin(a0) * (R0 + h), c, h > 12.8 ? 1 : 2); for (let k = 0; k < 3; k++) for (let j = 0; j < 8; j++) { const a = (k % 2 ? -1 : 1) * t * .075 + k * 2.1 - (k % 2 ? -1 : 1) * j * .0555, r = VC.PLANET.RAIL + (k % 2 ? 2.4 : -2.4) * 0; if (k === 1) continue; e.obj('box', [Math.cos(a) * r, 13.3, Math.sin(a) * r], Q.yaw(-a + Math.PI / 2), [9.8, 3.3, 2.7], k ? [1.6, .4, 1.2] : [.3, 1.2, 1.8], 10, 0, 0, j); } }
  /* the wall: twelve cameras in one picture */
  cells(t) { if (!this.views) return null; const w = 1 / 4, h = 1 / 3, g = .0022; return this.cases.map((c, i) => { const x = this.put(VC.Shots.cell(c.T, i)(t)), X = (document.body.dir === 'rtl' ? 3 - i % 4 : i % 4) * w; return { rect: [X + g, Math.floor(i / 4) * h + g * 1.6, w - g * 2, h - g * 3.2], eye: x.eye, look: x.look, up: x.up, fov: 50 * VC.Shots.rad, fog: [.012, .018, .044, .0022] }; }); }
  tile(c) { const d = this.wallEl?.children[this.cases.indexOf(c)]; if (d) { d.className = 'cell ' + c.state; d.children[0].children[1].replaceChildren(...(c.state === 'ask' ? [0, 1].map(i => el('i', { class: i < c.yes ? 'p ok' : 'p' })) : c.state === 'stop' ? [svg(YES, 3)] : [])); } }
  tidyWall() { document.body.classList.remove('grid'); this.wallEl.replaceChildren(); }
  /* the answer of the tower: one thick beam with threads that wind round it */
  beam(e, b, t, lights) {
    const L = ease(b.t / .28), a = clamp((b.life - b.t) * 1.6), k = b.k, p = V.mix(CROWN, b.p, L), fl = .85 + .15 * Math.sin(t * 60); e.line([CROWN, V.mix(CROWN, p, .5), p], 20 * k, [.08, .50, 1.0], a * .7 * fl, 0); e.line([CROWN, V.mix(CROWN, p, .5), p], 6.5 * k, [1.0, 2.1, 2.8], a * 1.2 * fl, 0); const d = V.norm(V.sub(b.p, CROWN)), s = V.norm(V.cross(d, [0, 1, 0])), u = V.cross(s, d); for (let j = 0; j < 3; j++) { const P = []; for (let i = 0; i <= 34; i++) { const q = i / 34, w = q * 15 - t * 13 + j * 2.094, r = (3 + 8 * Math.sin(q * Math.PI)) * k * (1 + b.t * .5), c = V.mix(CROWN, p, q); P.push([c[0] + (s[0] * Math.cos(w) + u[0] * Math.sin(w)) * r, c[1] + (s[1] * Math.cos(w) + u[1] * Math.sin(w)) * r, c[2] + (s[2] * Math.cos(w) + u[2] * Math.sin(w)) * r]); } e.line(P, 1.2, GOOD, a * .8, 0); }
    if (L >= 1) { const f = Math.exp(-(b.t - .28) * 3.2); e.dot(...b.p, 150 * k * (.7 + b.t * .3), .28, 1.0, 1.6, a * (.22 + .55 * f)); e.dot(...b.p, 46 * k, 1.6, 2.4, 2.9, a * (.35 + .65 * f)); lights.push([b.p[0], b.p[1] + 10, b.p[2], 240, ...V.mul([.5, 1.5, 2.2], a * 1.5)]); }
  }
  /* names in the air, for the floors behind VYREX */
  marksOn() { const L = this.ins.list, W = this.canvas.clientWidth, seen = new Set(); for (const m of L) { const q = this.e.project(m.p); if (!q || q.x < -200 || q.x > W + 200) continue; let x = this.marks.get(m.id); if (!x) { x = el('div', { class: 'mk' }, el('span', {}, el('b', { dir: 'auto' }), el('i', { dir: 'auto' }))); this.toolEl.append(x); this.marks.set(m.id, x); } seen.add(m.id); const [b, s] = x.children[0].children; if (b.textContent !== m.b) b.textContent = m.b; if (s.textContent !== m.s) s.textContent = m.s; const c = 'mk ' + m.cls; if (x.className !== c) x.className = c; x.style.opacity = m.a.toFixed(2); x.style.transform = `translate(${q.x.toFixed(1)}px,${q.y.toFixed(1)}px)`; } for (const [id, x] of this.marks) if (!seen.has(id)) { x.remove(); this.marks.delete(id); } }
  /* the names stand in front of each district; one that would cover another moves down or up a little */
  place() {
    this.marksOn();
    document.getElementById('tags').className = this.high > 150 && !this.views && !this.crowned ? '' : 'off'; { const p = VC.flat(this.eye), l = VC.flat(this.lookAt), k = Math.hypot(p[0], p[2]) > CITY * 1.12 ? CITY * 1.12 / Math.hypot(p[0], p[2]) : 1; this.mapEye.setAttribute('transform', `translate(${(50 + p[0] * k / CITY * 47).toFixed(1)} ${(50 + p[2] * k / CITY * 47).toFixed(1)}) rotate(${(Math.atan2(l[0] - p[0], -(l[2] - p[2])) * 57.3).toFixed(0)})`); }
    const W = this.canvas.clientWidth, H = this.canvas.clientHeight, u = Math.min(W / 100, H / 56.2), rtl = document.body.dir === 'rtl', done = [], side = (x0, x1, y0, y1) => rtl ? [W - x1, W - x0, y0, y1] : [x0, x1, y0, y1]; if (this.el.say.children.length) { this.sayH ||= this.el.say.offsetHeight || 12 * u; done.push(side(0, 47 * u, H - this.sayH - 3.4 * u, H)); } done.push(side(W - 36 * u, W, H - 13.6 * u, H)); const soft = this.cases.map(c => { const T = c.T, a = this.e.project(T.at(0, T.top * .18, 0)), b = this.e.project(T.at(0, T.top * .92, 0)); return c.state !== 'calm' && a && b ? [a.x - 5 * u, a.x + 5 * u, b.y, a.y] : null; }).concat(this.folk.map(f => { if (f.here < .1 || f.off) return null; const a = this.e.project([f.d.x, 0, f.d.z]), b = this.e.project([f.d.x, f.size * 88, f.d.z]), w = a && b ? (a.y - b.y) * .22 : 0; return w ? [a.x - w, a.x + w, b.y, a.y] : null; })).filter(Boolean), list = this.pins.filter(p => p.c.state !== 'calm').sort((a, b) => (b.c === this.focus) - (a.c === this.focus) || a.c.d.z - b.c.d.z);
    for (const p of this.pins) if (p.c.state === 'calm') { p.box = null; p.x = undefined; p.y = null; p.spot = undefined; }
    for (const p of list) { const d = p.c.d, q = this.e.project([d.x, 0, d.z + d.r * .9]); p.q = q; p.el.style.display = q ? '' : 'none'; if (!q) continue; if (!p.wide) p.wide = p.label.offsetWidth || (p.w * .94 + 3.8) * u * (p.c === this.focus ? 1.3 : 1); const w = p.wide, h = u * (p.c === this.focus ? 4.2 : 3.4), x = clamp(q.x, w / 2 + u, W - w / 2 - u); let best = null; SPOT.forEach(([dx, dy], n) => { const X = clamp(x + dx * u, w / 2 + u, W - w / 2 - u), y = q.y + dy * u, b = [X - w / 2, X + w / 2, y - h / 2, y + h / 2]; let bad = Math.abs(dy) + Math.abs(dx) * .7 + (p.spot !== undefined && n !== p.spot ? 2.6 : 0) + (b[3] > H - u ? 100 : 0); for (const o of done) if (b[0] < o[1] + u * .4 && b[1] > o[0] - u * .4 && b[2] < o[3] + u * .3 && b[3] > o[2] - u * .3) bad += 100; for (const o of soft) { const X2 = Math.min(b[1], o[1]) - Math.max(b[0], o[0]), Y2 = Math.min(b[3], o[3]) - Math.max(b[2], o[2]); if (X2 > 0 && Y2 > 0) bad += 5 * X2 * Y2 / (w * h); } if (!best || bad < best[0]) best = [bad, n, b, y, X]; }); p.spot = best[1]; done.push(best[2]); p.box = best[2]; p.x = p.x === undefined ? best[4] : p.x + (best[4] - p.x) * .16; p.y = p.y === null ? best[3] : p.y + (best[3] - p.y) * .16; p.el.style.transform = `translate(${p.x.toFixed(1)}px,${p.y.toFixed(1)}px)`; }
  }

  /* ------------------------------------------------------------ the director: words, sound and light */
  title(cls, ...x) { this.el.card.className = 'card ' + cls; this.el.card.replaceChildren(...x); }
  async to_open() { if (this.s > 14400) { this.fadeTo = 0; await this.wait(1.2); this.s = 0; this.e.sparks.data.fill(0); this.e.sparkNew = true; this.fadeTo = 1; } this.e.better(); this.snd.mood = 'dawn'; this.dim(true); this.dawnTo = 0; this.crowd(0, 2, 2); const T = this.K; if (this.one) this.shot(null); else { this.cut(VC.Shots.space); this.fade = 0; } await this.wait(1.4); this.snd.play('braam'); this.title('big', el('h1', {}, el('span', {}, T.title[0]), el('span', { class: 'late' }, T.title[1])), el('p', {}, T.sub)); await this.wait(6.6); this.el.card.classList.add('out'); await this.wait(.8); this.el.card.replaceChildren(); this.dim(false); }
  async to_wide() { this.snd.mood = 'attack'; this.threatTo = .45; this.shot(null, 3); this.crowd(1, 2.2, 1, .2); this.snd.play('alarm'); await this.tell('bad', this.K.say.wide); await this.wait(.8); }
  /* down into the city and along the boulevard to the tower */
  async to_ride() { document.body.classList.add('bare'); this.crowd(0, 2, 2.5); this.threatTo = .15; this.snd.mood = 'city'; this.shot(VC.Shots.ride, 3.6); await this.wait(2.2); await this.tell('city', this.K.say.ride); await this.wait(1.8); }
  /* twelve cameras at the same time */
  async to_wall() {
    this.snd.mood = 'attack'; this.shot(null, 2); this.deck = null; this.crowd(3, .8, 3.4, 1); await this.wait(.2); if (this.one) { await this.wait(6); return; } this.snd.play('scan'); this.wallEl.replaceChildren(...this.cases.map(c => el('div', { class: 'cell' }, el('span', { dir: 'auto' }, el('b', {}, this.K.kinds[c.key].name), el('em'))))); document.body.classList.add('grid'); this.views = true; this.cases.forEach(c => this.tile(c));
    await this.wait(1.6); await this.tell('vyrex', this.K.say.wall); await this.wait(9); this.views = null; this.tidyWall(); this.el.say.replaceChildren(); await this.wait(.4);
  }
  async to_visit(key) {
    /* only the city, a title and one line; the numbers come back in the wide views */
    document.body.classList.add('bare'); const c = this.by[key], T = this.K.kinds[key], F = VC.Shots.kinds[key](c.T); if (key === 'worm' && c.T.k < .05) { /* it comes up on the side where the camera is */ const p = VC.flat(this.eye); c.T.s = Math.atan2(p[2] - c.d.z, p[0] - c.d.x) + .75 - 1.9; } if (!c.on) c.put('attack'); else if (c.state !== 'attack') { c.state = 'attack'; c.yes = 0; this.row(c); } c.hold = true; this.crowd(0, 2, 3); this.look2(c); this.threatTo = .35; this.snd.mood = key === 'thief' || key === 'hidden' ? 'tense' : 'attack'; this.alert(c, 0); this.shot(F.bad); await this.wait(.5); this.snd.giant(key); await this.wait(.8); await this.about(c, 'bad', T.bad); await this.wait(.6);
    c.put('seen'); this.shot(F.good, 2.6); this.rayR = 0; this.rayTo = 1; const r = this.about(c, 'vyrex', T.good); this.el.say.append(el('p', { class: 'tech' }, el('b', {}, this.K.real + ': '), el('span', { dir: 'ltr' }, VC.worldWords.en.kinds[key].tech))); await this.wait(1.2); this.alert(c, 1); await this.wait(1.3); this.alert(c, 2); await r; await this.wait(.5);
    this.crowned = true; this.shot(VC.Shots.crown(c.T, this.turnSide = -(this.turnSide || -1)), 2.2); const both = await this.two(c); this.snd.mood = 'final'; this.rayTo = 0; c.put('stop'); this.el.say.replaceChildren(); await this.wait(.7); this.snd.saved(key); if (both) await this.tell('vyrex', this.K.say.both); await this.wait(both ? .8 : 4);
  }
  /* the two people stand left and right of the attacker, so that it is large between them; the first one is always on the left (in Urdu, which
     is read from the right, on the right).
     The camera looks past the tower on one side, so the person on that side stands a little further out */
  right(i) { return document.body.dir === 'rtl' ? 1 - i : i; }
  gather(c) { const d = c.d, l = Math.hypot(d.x, d.z), X = d.x / l, Z = d.z / l, s = this.turnSide || 1; this.folk.forEach((f, n) => { const i = this.right(n); if (this.one) return f.stand(d.x + (i ? 1 : -1) * (d.r * .95 + 26), d.z + 12, 1, [0, 700]); const free = (s > 0) === (i === 1), w = s * (free ? d.r * .55 + 38 : -(d.r * .55 + 27)); f.stand(d.x * .84 - Z * w, d.z * .84 + X * w, 1.22, [0, 0], i ? -1 : 1); }); }
  /* waits until somebody presses one of the two keys, or until the time is over */
  async pressed(sec, since, who = [0, 1]) { for (let t = 0; t < sec; t += .1) { const i = who.find(i => this.press[i] > since); if (i !== undefined) return i; await this.wait(.1); } return -1; }
  /* two people say yes. The camera arrives first, then each of them raises a hand, and their light goes to the
     tower. With ?hands (key H) two visitors do it, with the keys A and L. When nobody comes, the show goes on by itself.
     True when two visitors did it. */
  async two(c) {
    this.snd.mood = 'decide'; c.put('ask'); this.gather(c); const at = this.t, K = this.K.say, P = [0, 1].map(i => el('div', { class: 'who2' }, el('div', { class: 'dial' }, svg(MAN, 1.3), svg(YES, 2)), el('b', {}, this.T.yes[i]))), line = el('p', { class: 'line' }, this.hands ? K.hands : ''); this.el.say.className = 'say you'; this.sayH = 0; this.el.say.replaceChildren(el('p', { class: 'who' }, this.T.who.you), el('div', { class: 'pair' }, ...P), ...(this.hands ? [line] : []));
    for (let k = 0; k < 48 && this.from; k++) await this.wait(.1); await this.wait(.3);
    const yes = (i, n) => { P[i].classList.add('ok'); this.folk[i].yes = 1; c.vote(n); this.snd.play('yes'); this.pulse = Math.max(this.pulse, .4 + n * .4); };
    let a = await this.pressed(this.hands ? 7 : .7, at), real = a >= 0; if (a < 0) a = 0; const b = 1 - a; yes(a, 1); if (this.hands) line.textContent = real ? K.one : ''; const q = await this.pressed(this.hands && real ? 5 : 1.05, at, [b]); real = real && q >= 0; yes(b, 2); if (this.hands) line.textContent = '';
    await this.wait(.6); for (const f of this.folk) f.off = 1; await this.wait(1); return real;
  }
  /* thousands of alerts, and what is left when they are joined */
  async to_flood() { this.shot(null, 3); this.crowd(2, 1.6, 1, .1); this.snd.mood = 'tense'; this.threadsTo = 1; await this.wait(.6); this.snd.play('scan'); this.ring(0, 0, GOLD, { max: 340, speed: 120, w: 7 }); await this.tell('city', this.K.say.flood, { n: NUM.format(this.sum + 40) }); this.joinTo = 1; this.pulse = 1.2; this.ring(0, 0, GOOD, { max: 340, speed: 140, w: 8 }); this.snd.play('link'); await this.tell('vyrex', this.K.say.join); await this.wait(1); }
  /* behind VYREX: one alarm on its way through five floors, from ten tools to the real console */
  async to_inside() {
    if (this.one) return; document.body.classList.add('bare'); const T = this.K.inside, I = this.ins, say = async (i, more = 0) => { const r = this.tell(i === 3 ? 'city' : 'vyrex', T.say[i].slice(0, 2), {}, T.who); this.el.say.append(el('p', { class: 'tech' }, el('b', {}, this.K.real + ': '), el('span', { dir: 'ltr' }, VC.worldWords.en.inside.tech[i]))); await r; await this.wait(more); };
    this.crowned = true; this.crowd(0, 2, 3); this.snd.mood = 'city'; this.threatTo = .12; this.pulse = 1; this.snd.play('rise'); I.open(0); this.shot(I.shot(0), 3.6); await this.wait(2.6); const r = say(0, .6); await this.wait(3.6); I.alarm = .01; this.snd.play('alarm'); await r; await this.wait(1.2);
    this.snd.mood = 'tense'; I.open(1); this.shot(I.shot(1), 2.6); await this.wait(1.5); await say(1, 2.2);
    I.open(2); this.shot(I.shot(2), 2.4); await this.wait(1.2); const q = say(2, 1.4); for (let i = 0; i < 7; i++) { await this.wait(.42); this.snd.play('tick'); } await q;
    this.snd.mood = 'decide'; I.open(3); this.shot(I.shot(3), 2.4); await this.wait(1.3); await say(3, 2.6);
    this.snd.mood = 'final'; I.open(4); this.shot(I.shot(4), 2.8); this.folk.forEach((f, i) => f.stand((i ? 14.5 : 5.5) * I.side, -2 + i * 1.5, .19, [6 * I.side, -60], 0, VC.Inside.FLOOR[4])); await this.wait(1.2); this.snd.play('link'); await say(4, 1.6); this.folk.forEach(f => { f.yes = 1; }); this.snd.play('yes'); await this.wait(1.6); for (const f of this.folk) f.off = 1; await this.wait(.5);
  }
  /* the sun comes and goes while the attacks go on */
  async to_lap(text, day) { this.dawnTo = day; this.snd.mood = 'city'; this.crowd(1, 3, 1.2, 1); this.shot(VC.Shots.round(day ? .5 : -.4, day ? .075 : -.075), 3.4); await this.wait(2); await this.tell('city', this.K.say[text]); await this.wait(.8); }
  /* red night, no internet, and twelve decisions */
  async to_finale() {
    const K = this.K, N = this.cases; this.shot(null, 3.2); this.dawnTo = 0; this.threatTo = 1; this.nearTo = 1; this.snd.mood = 'attack'; this.snd.play('alarm'); this.crowd(2, 1.6, 1.4); await this.wait(3.6);
    const r = this.tell('bad', K.say.cut); await this.wait(2.2); this.snd.play('snap'); this.netTo = 0; this.outTo = 1; this.shake = .8; this.ca = 1; for (const c of this.cables) this.puff(c.P[12], 8, [3, 1.1, .4], 40, 1.4); this.el.count.replaceChildren(el('div', { class: 'off' }, this.T.cable)); await r; await this.wait(.3);
    this.crowd(0, 2, 3); this.pulse = 1.2; this.snd.play('rise'); this.ring(0, 0, GOOD, { max: 200, speed: 60, w: 7 }); this.shot(VC.Shots.head, 2.4); this.el.count.append(el('div', { class: 'on' }, this.T.cableOk)); await this.tell('vyrex', K.say.on); this.el.count.replaceChildren();
    /* twelve attacks in twenty seconds, one after another, each on another side of the city; for every one two people decide and the tower acts */
    this.snd.mood = 'decide'; this.shot(null, 2.6); this.joinTo = 1; this.folk.forEach((f, i) => f.stand(this.right(i) ? 84 : -84, 34, 1.42, [0, 700])); const nod = i => { const f = this.folk[i]; f.yes = 1; f.until = this.t + .62; }; this.tell('you', K.say.all).catch(() => {}); await this.wait(1.2); const all = LINE.map(async (k, i) => { const c = this.by[k]; await this.wait(i * 1.45); c.hold = true; if (c.state !== 'calm') c.put('calm'); c.quick = 2; c.put('attack'); await this.wait(2.3); c.put('seen'); await this.wait(.7); c.put('ask'); await this.wait(.35); c.vote(1); nod(0); this.snd.play('tick'); await this.wait(.4); c.vote(2); nod(1); this.snd.play('tick'); await this.wait(.3); if (i === 11) { for (const f of this.folk) { f.until = 0; f.yes = f.off = 1; } this.snd.play('beam'); this.snd.play('boom'); this.shake = 1; this.white = .16; this.ca = 1.4; } else this.snd.play('soft'); c.put('stop'); c.left = 99; c.quick = 1; });
    const end = Promise.all(all); end.catch(() => {}); await this.wait(8.2); this.el.say.replaceChildren(); this.snd.mood = 'final'; this.shot(VC.Shots.storm, 2.6); await end; this.capTo = 1; this.outTo = 0; this.snd.saved('all'); for (let i = 0; i < 3; i++) this.ring(0, 0, GOOD, { max: 420, speed: 150 - i * 28, w: 12 - i * 2, s: 1.6 }); this.threatTo = 0; this.speed = 1; this.netTo = 1; await this.wait(2.6);
    /* the blue shield has done its work and opens, and the sun comes up behind the tower. Its light runs over the city from the far side */
    this.shot(VC.Shots.sunrise, 4); document.body.classList.add('bare'); this.dawnTo = 1; await this.wait(1.6); this.goldTo = 1; this.capTo = 0; this.snd.mood = 'win'; this.snd.play('win'); await this.wait(1.2); N.forEach(c => { c.put('calm'); c.left = 1e3; }); this.rings.push({ x: -400, z: -575, t: 4.2, speed: 88, max: 1500, c: [2.6, 1.15, .36], s: 2.6, w: 11 });
    await this.tell('vyrex', K.say.quiet); await this.wait(2.4); this.el.say.replaceChildren(); this.dim(true); this.title('end', el('h1', {}, K.end[0]), el('p', { class: 'made' }, K.end[1]), el('p', { class: 'ask' }, K.end[2])); await this.wait(7); /* the night comes back before the camera leaves */ this.goldTo = this.dawnTo = 0; await this.wait(1.5); this.el.card.classList.add('out'); await this.wait(.8); this.el.card.replaceChildren(); this.dim(false); document.body.classList.remove('bare'); this.shot(null, 3.4);
    this.snd.mood = 'tense'; N.forEach(c => { c.hold = false; c.left = 0; }); this.crowd(1, 2.5, 1, .6); await this.tell('bad', K.say.again); await this.wait(1);
  }
  loop() { this.snd.start(); let last = performance.now(); const f = now => { const ms = Math.max(0, now - last); last = now; if (!document.hidden && !this.lost) try { this.e.pace(ms); this.step(Math.min(ms, 60) / 1000); this.draw(); this.bad = 0; } catch (e) { if (!this.bad) console.error('show: ' + (e.stack || e)); if (++this.bad > 20) { this.bad = 0; this.jump(1); } } requestAnimationFrame(f); }; requestAnimationFrame(f); }
  /* for tests: run the show forward without waiting for real time */
  async advance(sec, each) { for (let i = 0; i < sec * 30; i++) { this.step(1 / 30); for (let k = 0; k < 6; k++) await null; if (each?.()) break; } }
}
Object.assign(VC, { World, WORLD_SCRIPT: SCRIPT });
/* ?live and ?play belong to the touch version, ?tour and ?day to the realistic city */
VC.bootWorld = () => { const q = location.search; if (/[?&](live|play)\b/.test(q)) return location.replace('play.html' + q); if (/[?&](tour|day|scene)\b/.test(q)) return location.replace('real.html' + q); let s; try { s = VC.show = new World(); } catch (e) { console.error(e); document.getElementById('ui').textContent = 'This show needs WebGL 2. Please open it in Chrome, Edge, Firefox or Safari 15 or later. (' + String(e.message).slice(0, 200) + ')'; return; } s.begin(); if (!/[?&]hold\b/.test(q)) s.loop(); };
VC.bootWorld();
})();
