/* VYREX City, everything at the same time. Twelve attacks live in the city, each with its own clock:
   attack, VYREX sees it, two people decide, stopped, quiet, and then it starts again. None of them
   waits for another one and none of them needs the camera. The director below only decides where the
   visitors look: a flight without cuts from place to place, and now and then four cameras at once.

   The rule of the product holds for every single attack: act() does nothing before two people said yes. */
'use strict';
(() => {
const { clamp, mix, ease, V, Q, BIG } = VC, { el, svg, SHIELD, Truck, Thief, GOOD, BAD, GOLD, WHITE, NUM, STOP } = VC.kit;
const NEXT = { calm: 'attack', attack: 'seen', seen: 'ask', ask: 'stop', stop: 'calm' }, LAST = { attack: [30, 55], seen: [7, 11], ask: [5, 8], stop: [6, 8], calm: [1, 3] }, TONE = { calm: [.30, .36, .44], attack: BAD, seen: GOLD, ask: GOLD, stop: GOOD };
const near = (l, x, z) => [...l].sort((a, b) => Math.hypot(a.x - x, a.z - z) - Math.hypot(b.x - x, b.z - z));
/* the way of an alert to the top of the tower */
const arc = (a, b, u) => { const p = V.mix(a, b, u); p[1] += Math.sin(Math.PI * u) * V.len(V.sub(b, a)) * .10; return p; };

class Case {
  constructor(s, key, b) { this.s = s; this.key = key; this.b = b; this.pin = [b.x, b.h + 13, b.z]; Object.assign(this, { state: 'calm', t: 0, age: 0, left: 1, k: 0, yes: 0, hold: false, hurt: [], lines: [], walls: [], todo: [], ping: 1 }); }
  get on() { return this.state === 'attack' || this.state === 'seen' || this.state === 'ask'; }
  put(state) { const [a, b] = LAST[state]; this.state = state; this.t = 0; this.left = mix(a, b, this.s.rnd()); if (state === 'attack') { this.age = 0; this.yes = 0; this.free(); this.start?.(); } if (state === 'seen') this.yes = 0; if (state === 'stop') this.s.act(this); if (state === 'calm') this.free(); this.s.row(this); }
  vote(n) { if (n <= this.yes) return; this.yes = n; this.s.row(this); }
  /* what the attack does to a building, and how it is healthy again */
  hit(b, o = { inf: 1 }) { if (!this.on) return; if (!this.hurt.includes(b)) this.hurt.push(b); this.s.paint(b, o); }
  free() { for (const f of this.walls) f.to = 0; for (const b of this.hurt) this.s.paint(b, { inf: 0, al: 0, dk: 0, sh: 0 }); this.walls = []; this.hurt = []; this.todo = []; }
  cable(a, b, dur, then, o = {}) { const v = { P: this.s.cable(a, b), t: 0, dur, col: o.col || BAD, w: o.w ?? 1.5, a: 1 }; this.s.veins.push(v); this.lines.push(v); if (then) this.todo.push({ t: this.age + dur, f: then }); }
  tick(ds) {
    this.t += ds; if (this.state !== 'calm') this.age += ds; this.k = clamp(this.k + (this.on ? ds * .9 : -ds * .7));
    if (this.on) { const due = this.todo.filter(x => x.t <= this.age); this.todo = this.todo.filter(x => x.t > this.age); due.forEach(x => x.f()); } else { for (const v of this.lines) v.a = Math.max(0, v.a - ds * .6); this.lines = this.lines.filter(v => v.a > 0); }
    this.run?.(ds); if (this.on && (this.ping -= ds) < 0) { this.ping = .7 + this.s.rnd() * 1.3; this.s.alert(this); }
    if (this.hold) return; if (this.state === 'ask') this.vote(this.t > this.left * .75 ? 2 : this.t > this.left * .4 ? 1 : 0); if (this.t > this.left && this.s.room(this)) this.put(NEXT[this.state]);
  }
  goals() { return [this.b]; }
  draw() {}
  orb(d, yaw, pitch, o) { return this.s.orb([this.b.x, o?.y ?? 6, this.b.z], d, yaw, pitch, o); }
  /* the same, from a side with a free view */
  best(d, yaw, pitch, o) { const y = o?.y ?? 6; this.yaws ||= {}; return this.orb(d, this.yaws[d] ??= this.s.side(this.b, d, pitch * Math.PI / 180, y, yaw), pitch, o); }
}

/* an endless queue in front of the gate; whoever is turned away goes to the back */
class Guess extends Case {
  constructor(s) { super(s, 'guess', s.w.named.gate); this.pin = [0, 26, 512]; this.tries = 0; }
  start() { const L = this.s.life; if (!L.horde.length) L.army(56); L.creep = 0; this.lanes = [0, 1, 2, 3, 4, 5].map(i => ({ cars: L.horde.filter((_, k) => k % 6 === i).sort((a, b) => a.z - b.z), t: this.s.rnd() * 2 })); }
  run(ds) { const s = this.s, L = s.life, k = this.k; L.closed = L.away = k > .04; s.gate = clamp(s.gate + (k > .04 ? -ds : ds)); if (k <= .02 && L.horde.length) { L.horde = []; this.lanes = null; } if (!this.lanes) return;
    for (const l of this.lanes) { l.t -= ds; l.cars.forEach((h, j) => { const to = 524 + j * 6.7 + h.off; if (h.z > to) h.z = Math.max(to, h.z - Math.min(5, .6 + (h.z - to) * 1.6) * ds); h.lit = clamp(k * 2.2 - (this.on ? (h.z - 524) / 900 : 1 - (h.z - 524) / 420) - h.off * .15); }); const f = l.cars[0]; if (this.on && l.t < 0 && f.z < 526) { l.t = 1.6 + s.rnd() * 2.4; this.tries++; s.light([f.x, 5.5, 520], 14, [3.4, .20, .10], .5); s.hears(this, 200) && s.snd.play('nope', [f.x, 4, 512]); l.cars.shift(); f.z = l.cars[l.cars.length - 1].z + 7; l.cars.push(f); } } }
  goals() { return [{ x: 0, z: 521, w: 34, d: 1, h: 9, wall: { m: 0, h: 26 } }]; }
  close() { return this.s.rail([[-34, 27, 462], [-28, 19, 474]], [[0, 8, 670], [0, 7, 630]], 9, 34, 29); }
  far() { return this.s.rail([[-92, 52, 420], [-66, 40, 440]], [[0, 6, 610], [0, 6, 590]], 12, 42); }
}

/* from computer to computer, under the streets */
class Worm extends Case {
  constructor(s) { super(s, 'worm', s.pick(-440, 100, 1)[0]); this.area = s.town.filter(b => b.x < -290 && b.x > -640 && b.z > -170 && b.z < 270 && !s.taken.has(b)); }
  start() { this.hit(this.b); this.sick = [this.b]; this.wait = 1.2; }
  run(ds) { if (!this.on || (this.wait -= ds) > 0 || this.sick.length > 25) return; this.wait = .45 + this.s.rnd() * .7; const from = this.sick[Math.floor(this.s.rnd() * this.sick.length)], to = near(this.area.filter(b => !this.sick.includes(b)), from.x, from.z)[0]; if (!to) return; this.sick.push(to); this.cable(from, to, 1.3, () => this.hit(to)); }
  goals() { return [this.b, ...near(this.hurt, -400, 60).filter((b, i) => i % 7 === 3)].slice(0, 4); }
  close() { const b = this.b; return this.s.rail([[b.x + 74, 26, b.z + 104], [b.x + 104, 44, b.z + 88]], [[b.x, b.h * .5, b.z], [b.x - 20, 4, b.z]], 9, 44); }
  far() { return this.s.orb([-420, 0, 60], 420, 28, 44, { spin: 2.4, fov: 40 }); }
}

/* house after house goes dark */
class Ransom extends Case {
  constructor(s) { super(s, 'ransom', s.w.named.bank); this.row0 = near(s.town.filter(b => b.x > 30 && b.x < 520 && b.z < -120 && b.z > -520 && !s.taken.has(b)), 165, -220).slice(0, 36); }
  start() { this.n = 0; this.hit(this.b, { dk: 1, inf: .8 }); this.s.snd.play('power', [165, 50, -220]); }
  run() { const s = this.s; s.board.splice(0, 4, ...(this.k > .3 ? [this.age % 9 < 5.5 ? 9 : 10, 2.6, .13, .06] : [0, 0, 0, 0])); if (!this.on) return; const n = Math.min(this.row0.length, Math.floor(36 * Math.pow(clamp((this.age - 2) / 30), 1.2))); while (this.n < n) { const b = this.row0[this.n++]; this.hit(b, { dk: 1, inf: .8 }); if (this.n % 4 === 0 && s.hears(this, 420)) s.snd.play('lock', [b.x, b.h, b.z]); } }
  goals() { return [this.b, ...this.hurt.slice(-3)]; }
  close() { return this.s.rail([[112, 7, -112], [124, 12, -132]], [[165, 40, -205], [165, 40, -205]], 9, 48); }
  far() { return this.s.orb([190, 0, -250], 430, -24, 38, { spin: 2.4, fov: 42 }); }
}

/* nothing is broken, nothing is loud: the records of a hospital leave the city */
class Data extends Case {
  constructor(s) { const H = s.w.named.hospital; super(s, 'data', H); const P = [[H.x + 24, 1.2, 4], [-221, 1.2, 4], [-221, 1.2, 160], [-214, 1.2, 166], [-12, 1.2, 166], [-6, 1.2, 172], [-6, 1.2, 478], [-16, 5, 500]]; for (let z = 520; z < 930; z += 20) P.push([-16, VC.deck(z) + 4, z]); P.push([-16, 4, 940], [-10, 2, 1700]); this.F = { P, v: 46, n: 420, a: 0, from: 0, to: 0, col: [1, .74, .52] }; s.flows.push(this.F); }
  start() { Object.assign(this.F, { v: 46, to: 0, at: 0, back: null }); this.hit(this.b, { inf: .55 }); }
  run(ds) { const F = this.F; if (this.on) { F.to = Math.min(1900, F.to + ds * 130); F.a = this.k; } else { F.v = -150; F.a = this.state === 'stop' ? clamp(1.7 - this.t * .55) : 0; } }
  close() { return this.s.orb([-226, 5, 40], 130, 66, 20, { spin: 2.4, fov: 42 }); }
  far() { return this.s.orb([-215, 4, 70], 200, 62, 30, { spin: 2.6, fov: 42 }); }
}

/* a present on wheels */
class Trojan extends Case {
  constructor(s) { super(s, 'trojan', s.w.named.office); this.T = new Truck(); this.W = VC.way([[-5.4, 900], [-5.4, 277.4], [-150, 277.4], [-150, 240]]); this.at = this.W.len - 1; this.move(); this.near = near(s.town.filter(b => b !== this.b && !s.taken.has(b)), this.b.x, this.b.z).slice(0, 5); this.near.forEach(b => s.taken.add(b)); }
  move() { const p = VC.wayAt(this.W, this.at); this.T.p = [p[0], 0, p[1]]; this.T.yaw = p[2]; }
  start() { if (!this.s.hears(this, 260) || this.s.wall) this.at = this.W.len - 150; this.n = 0; }
  run(ds) { const s = this.s, T = this.T, left = this.W.len - 1 - this.at; if (left > .05) { this.at += Math.min(left, Math.min(13, .8 + left * .42) * ds); this.move(); } const o = this.on && left < .3 ? 1 : 0; if (o && !T.want) { T.want = 1; s.snd.play('creak', T.p); this.todo.push({ t: this.age + 1.6, f: () => { this.hit(this.b); s.hears(this, 300) && s.snd.play('boom', T.p); } }, ...this.near.map((b, i) => ({ t: this.age + 4 + i * 1.6, f: () => this.cable(this.b, b, 1.4, () => this.hit(b)) }))); } if (!this.on) T.want = 0; T.open = clamp(T.open + (o ? ds * .55 : -ds * .8)); T.al = T.open; }
  draw(e, t) { this.T.draw(e, t); }
  get light() { return this.T.light; }
  goals() { return [this.b, ...this.hurt.slice(1, 3)]; }
  close() { return this.s.rail([[-143, 3.4, 268], [-141, 4.4, 273], [-137, 7, 283]], [[-150, 3, 244], [-153, 10, 238]], 10, 46, 48, 1); }
  far() { return this.s.orb([-150, 24, 215], 260, 24, 32, { spin: 2.8, fov: 40 }); }
}

/* a building turns to glass, and somebody walks through it with a torch */
class Quiet extends Case {
  constructor(s) { const A = s.w.named.files; super(s, 'thief', A); this.T = new Thief(); this.T.on = 0; this.X = A.x - 2.6; this.y = 2 * A.fh + .25; this.gold = [A.x - 7.6, this.y + .80, A.z - A.d / 2 + 3.5 * A.d / 6 + 1]; this.T.p = [this.X, this.y, A.z - 24]; this.foot = 0; }
  start() { this.T.p = [this.X, this.y, this.b.z - 24]; this.s.gold = { p: this.gold, a: 0 }; }
  run(ds) { const s = this.s, T = this.T, k = this.k; s.open = ease(k); s.torch = k * (this.state === 'attack' ? 1 : .6); T.on = k > .3 ? 1 : 0; if (s.gold) { s.gold.a = k; s.gold.hit = this.state === 'attack' ? 0 : 1; if (k <= 0) s.gold = null; } if (!T.on) return; const goal = this.gold[2] - .6, d = goal - T.p[2], step = Math.sign(d) * Math.min(Math.abs(d), 2.7 * ds); if (Math.abs(d) > .02) { T.p = [this.X, this.y, T.p[2] + step]; T.w += Math.abs(step) * .62; T.yaw = d > 0 ? 0 : Math.PI; T.reach = 0; if ((this.foot -= ds) < 0) { this.foot = .6; s.hears(this, 80) && s.snd.play('step', T.p); } } else { T.yaw = -Math.PI / 2; T.reach = clamp(T.reach + ds); const x = this.gold[0] + 1; if (T.p[0] > x) T.p = [Math.max(x, T.p[0] - ds * 1.6), T.p[1], T.p[2]]; } }
  draw(e, t) { if (this.T.on) this.T.draw(e, t); }
  get torch() { return this.T.torch; }
  close() { const b = this.b, g = this.gold; return t => [[mix(b.x - 35, b.x - 27, ease(t / 9)), mix(10.4, 9.2, ease(t / 9)), mix(b.z - 14, b.z + 11, ease(t / 10))], [this.X, this.y + 1.15, mix(b.z - 18, g[2] - .6, ease(t / 9))], 38, 0, 1]; }
  far() { const b = this.b, g = this.gold; return this.s.rail([[b.x - 23, 10, b.z + 12.5], [b.x - 21, 9.5, b.z + 9.5]], [[b.x - 6.4, this.y + 1.0, g[2] - 1]], 11, 36, 30, 1); }
  out() { return this.orb(96, -62, 17, { y: 8, spin: 4, fov: 40, free: 1 }); }
}

/* the same letter to everybody; most people throw it away */
class Phish extends Case {
  constructor(s) { const l = s.pick(440, 330, 16); super(s, 'phish', l[0]); this.homes = l; this.mail = []; }
  start() { this.wait = 0; this.sent = 0; }
  run(ds) { const s = this.s; for (const m of this.mail) m.u += ds / 3.4; const there = this.mail.filter(m => m.u >= 1); this.mail = this.mail.filter(m => m.u < 1); for (const m of there) if (this.on) { const caught = this.sent > 9 && m.n % 5 === 0; this.hit(m.b, caught ? { inf: 1, al: 0 } : this.hurt.includes(m.b) ? {} : { al: .35 }); if (caught && s.hears(this, 420)) s.snd.play('hit', [m.b.x, m.b.h, m.b.z]); } if (this.on && (this.wait -= ds) < 0) { this.wait = .22; const b = this.homes[Math.floor(s.rnd() * this.homes.length)]; this.sent++; this.mail.push({ b, n: this.sent, u: 0, off: s.rnd() - .5 }); } }
  draw(e) { const D = V.len(V.sub(this.s.look, this.s.eye)), at = (m, u) => { const p = V.mix([m.off * 26, 14, 800], [m.b.x + m.off * m.b.w, m.b.h, m.b.z], u); p[1] += Math.sin(Math.PI * u) * 74; p[0] += Math.sin(Math.PI * u) * m.off * 90; return p; }; for (const m of this.mail) { const u = clamp(m.u), bad = m.n % 5 === 0 && this.sent > 9, a = Math.min(1, u * 8, (1 - u) * 8), c = bad ? [1, .32, .20] : [.86, .92, 1]; e.line([at(m, Math.max(0, u - .035)), at(m, Math.max(0, u - .017)), at(m, u)], Math.max(.4, D * .0016), c, x => x * a, 0); e.dot(...at(m, u), Math.max(2.4, D * .0085), ...c, a); } }
  goals() { const l = this.homes.filter(b => this.hurt.includes(b)); return [this.b, ...l.filter((b, i) => b !== this.b && i % 4 === 0)].slice(0, 4); }
  close() { return this.s.rail([[150, 74, 560], [236, 70, 500]], [[400, 26, 360], [430, 16, 335]], 9, 46); }
  far() { return this.s.orb([430, 0, 320], 330, -36, 36, { spin: 2.6, fov: 42 }); }
}

/* somebody else's program eats the electricity of a whole block */
class Miner extends Case {
  constructor(s) { super(s, 'miner', s.free1(-385, -250, 190, 28)); this.near = s.pick(this.b.x, this.b.z, 7); }
  start() { this.hit(this.b); this.wait = 0; this.near.forEach((b, i) => this.todo.push({ t: 1 + i * .5, f: () => this.cable(b, this.b, 1.6, () => {}, { col: [1.5, .62, .14], w: 1.9 }) })); }
  run(ds) { if (!this.on || (this.wait -= ds) > 0) return; this.wait = .9; for (const b of this.near) this.hit(b, { dk: this.s.rnd() < .45 ? .85 : 0, al: 0 }); }
  draw(e) { const k = this.k, b = this.b; if (k < .02) return; for (let i = 0; i < 26; i++) { const u = (this.s.s * .16 + i * .618) % 1, a = i * 2.4, r = (.2 + .6 * ((i * .37) % 1)); e.dot(b.x + Math.cos(a) * b.w * .4 * r, b.h + u * 34, b.z + Math.sin(a) * b.d * .4 * r, 5 + u * 13, 1, .36, .10, k * .10 * (1 - u) * Math.min(1, u * 5)); } }
  get light() { const b = this.b; return this.k > .02 ? [b.x, b.h + 9, b.z, 70, 2.6 * this.k, .85 * this.k, .22 * this.k] : null; }
  close() { return this.best(135, 34, 22, { y: this.b.h * .55, spin: 2.4, fov: 42 }); }
  far() { return this.best(260, 58, 38, { spin: 1.9, fov: 42 }); }
}

/* visitors go in clean and come out with something */
class Web extends Case {
  constructor(s) { super(s, 'web', s.pick(-165, -220, 1)[0]); const b = this.b; this.ways = [[-165, -520], [-420, -190], [-20, -110]].map(([x, z], i) => { const P = s.cable({ x, z }, b).map(p => [p[0], 2.4, p[2]]), F = { P, v: 34, n: 34, a: 0, from: 0, to: 2000, col: [.75, .88, 1] }, G = { P: [...P].reverse().map(p => [p[0] + 3, 2.4, p[2] + 3]), v: 34, n: 34, a: 0, from: 0, to: 2000, col: [1, .22, .12] }; s.flows.push(F, G); return [F, G]; }); }
  start() { this.hit(this.b, { inf: .7 }); this.s.snd.play('glitch', [-165, 34, -205]); }
  run() { const k = this.k; for (const [F, G] of this.ways) { F.a = k; G.a = k * clamp((this.age - 3) / 3) * (this.on ? 1 : k); } this.s.board.splice(8, 4, ...(k > .3 ? [15, 2.6, .13, .06] : [0, 0, 0, 0])); }
  close() { return this.s.rail([[-122, 9, -118], [-134, 15, -136]], [[-165, 36, -205], [-165, 36, -205]], 9, 48); }
  far() { return this.s.orb([-165, 14, -215], 250, 20, 30, { spin: 2.8, fov: 42 }); }
}

/* puppets: strings from the other side of the river */
class Remote extends Case {
  constructor(s) { const l = s.pick(500, -60, 6); super(s, 'remote', l[0]); this.dolls = l; this.hand = [430, 150, 1250]; this.ropes = l.map(b => { const a = this.hand, z = [b.x, b.h + 1, b.z]; return Array.from({ length: 29 }, (_, i) => { const u = i / 28, p = V.mix(a, z, u); p[1] -= Math.sin(Math.PI * u) * 26 * (1 - u * .4); return p; }); }); }
  start() { this.beat = 0; }
  run(ds) { if (!this.on || (this.beat -= ds) > 0) return; this.beat = .75; this.up = !this.up; for (const [i, b] of this.dolls.entries()) if (this.k > .5) this.hit(b, { inf: (i % 2 === 0) === this.up ? 1 : .3 }); }
  draw(e) { const k = this.k, D = V.len(V.sub(this.s.look, this.s.eye)); if (k < .01) return; this.ropes.forEach((P, i) => { e.line(P, Math.max(.55, D * .0026), [1.6, .32, .18], u => .9 * k * Math.min(1, u * 3), .5); const u = (this.s.s * .34 + i * .29) % 1, f = u * 28, j = Math.min(27, Math.floor(f)), p = V.mix(P[j], P[j + 1], f - j); e.dot(...p, Math.max(2.6, D * .011), 1, .46, .30, k * Math.min(1, u * 5)); }); }
  goals() { return this.dolls.slice(0, 4); }
  close() { return this.s.rail([[600, 26, -190], [566, 44, -206]], [[470, 40, 20], [470, 50, 120]], 9, 50); }
  far() { return this.s.orb([490, 10, -30], 330, 164, 26, { spin: -2.6, fov: 44 }); }
}

/* the diary of the computer flies away, page after page */
class Wipe extends Case {
  constructor(s) { super(s, 'wipe', s.free1(-430, 385, 160, 22)); }
  start() { this.hit(this.b, { inf: .55 }); }
  run() { if (this.on) this.hit(this.b, { inf: .55, dk: clamp(this.age / 24) * .85 }); }
  draw(e) { const k = this.k, b = this.b, t = this.s.s; if (k < .02) return; for (let i = 0; i < 90; i++) { const h = Math.sin(i * 91.7) * 43758.5, r = h - Math.floor(h), g = (r * 7.13) % 1, u = (t * (.055 + r * .035) + i * .618) % 1, a = i * 2.4 + u * 2.2, R = .5 + u * .9, sz = k * Math.min(1, u * 12) * (1 - Math.pow(u, 3)); if (sz < .03) continue; e.obj('box', [b.x + Math.cos(a) * b.w * .5 * R, b.h * (.25 + .75 * g) + u * 40, b.z + Math.sin(a) * b.d * .5 * R], Q.mul(Q.yaw(a + t), Q.axis([1, 0, 0], t * (1 + r) + i)), [1.5 * sz, .04, 2.1 * sz], [.80, .80, .78], 7, 0, .10 + .12 * this.s.vk); } }
  close() { return this.best(112, 38, 15, { y: this.b.h * .8, spin: 2.4, fov: 46 }); }
  far() { return this.best(200, 60, 27, { y: 16, spin: 1.9, fov: 42 }); }
}

/* it can only be seen in the VYREX view */
class Hidden extends Case {
  constructor(s) { super(s, 'hidden', s.w.named.uni); }
  start() { this.seen = -1; }
  run() { const v = this.on && this.s.looks(this) ? 1 : 0; if (v !== this.seen && this.on) { this.seen = v; this.hit(this.b, { inf: v }); } }
  close() { return this.s.orb([262, 10, 0], 118, -72, 9, { spin: -2, fov: 42 }); }
  far() { return this.s.orb([275, 6, 0], 210, -50, 30, { spin: 2.6, fov: 42 }); }
}

const KINDS = [Guess, Worm, Ransom, Data, Trojan, Quiet, Phish, Miner, Web, Remote, Wipe, Hidden];
/* what the visitors see, in this order, again and again */
const SCRIPT = [['open'], ['wide'], ['visit', 'guess'], ['visit', 'ransom'], ['visit', 'thief'], ['wall', 'wall1', 'worm', 'data', 'web', 'remote'], ['visit', 'data'], ['flood'],
  ['lap', 'day', 8.2, {}], ['visit', 'trojan'], ['visit', 'web'], ['visit', 'phish'], ['wall', 'wall2', 'trojan', 'phish', 'wipe', 'miner'], ['visit', 'worm'],
  ['lap', 'dusk', 18.6, { cloud: .5 }], ['visit', 'miner'], ['visit', 'wipe'], ['visit', 'remote'], ['visit', 'hidden'], ['finale']];

class Now extends VC.Day {
  /* called once, before the page is built */
  setup() {
    this.taken = new Set(Object.values(this.w.named)); this.cases = []; this.pings = []; this.sum = 0; this.done = 0; this.news = []; this.wall = null; this.turn = 0; this.threads = this.threadsTo = this.join = this.joinTo = 0; this.board = new Array(12).fill(0); this.hour = this.hourTo = 20.6; this.pinsOn = false; this.feedAt = 0;
    for (const K of KINDS) { const c = new K(this); this.taken.add(c.b); this.cases.push(c); } this.by = Object.fromEntries(this.cases.map(c => [c.key, c])); this.cast = [...this.cases, { draw: e => this.over3d(e) }];
  }
  get K() { return VC.nowWords[this.lang]; }
  begin() { this.play(0); }
  get script() { return SCRIPT; }
  /* does VYREX look at this place now? */
  looks() { return this.vk > .3; }
  /* the closest free buildings to a place; they belong to one attack from then on */
  pick(x, z, n) { const l = near(this.town.filter(b => !this.taken.has(b) && b.z < 480), x, z).slice(0, n); l.forEach(b => this.taken.add(b)); return l; }
  /* at most two attacks end by themselves at the same moment, and at most three wait for people */
  room(c) { const n = f => this.cases.filter(f).length; return c.state === 'ask' ? n(x => !x.on) < 2 : c.state === 'seen' ? n(x => x.state === 'ask') < 3 : c.state === 'attack' ? n(x => x.state === 'seen') < 3 : true; }
  /* the side from which nothing stands in front of a building */
  side(b, d, pitch, y, from) { let best = null; for (let k = 0; k < 24; k++) { const a = from + (k % 2 ? 1 : -1) * Math.ceil(k / 2) * 15, bad = [0, 12, 24, 36].reduce((n, x) => { const q = (a + x) * Math.PI / 180, e = [b.x + Math.sin(q) * d * Math.cos(pitch), y + Math.sin(pitch) * d, b.z + Math.cos(q) * d * Math.cos(pitch)]; return n + this.over(e) * 3 + this.see(e, [b.x, y, b.z]) + this.shade(e, b, y) * 60; }, 0) + k * 1.2; if (!best || bad < best[0]) best = [bad, a]; } return best[1]; }
  /* how much of the way to a building goes through other buildings */
  shade(e, b, y) { let n = 0; for (let i = 1; i < 60; i++) { const u = i / 60, x = mix(e[0], b.x, u), z = mix(e[2], b.z, u); if (Math.abs(x - b.x) < b.w / 2 + 2 && Math.abs(z - b.z) < b.d / 2 + 2) break; if (this.roof(x, z, 1) > mix(e[1], y, u)) n++; } return n; }
  /* a free building near a place that can be seen well from somewhere */
  free1(x, z, d, pitch) { const l = near(this.town.filter(b => !this.taken.has(b) && b.z < 480 && b.h > 16 && b.h < 60), x, z).slice(0, 14), P = pitch * Math.PI / 180, bad = b => { let m = 99; for (let a = 0; a < 360; a += 15) { const q = a * Math.PI / 180; m = Math.min(m, this.shade([b.x + Math.sin(q) * d * Math.cos(P), b.h * .4 + Math.sin(P) * d, b.z + Math.cos(q) * d * Math.cos(P)], b, b.h * .4)); } return m; }, best = l.map((b, i) => [bad(b) + i * .1, b]).sort((a, b) => a[0] - b[0])[0][1]; this.taken.add(best); return best; }
  hears(c, d) { return !this.wall && Math.hypot(this.eye[0] - c.b.x, this.eye[2] - c.b.z) < d; }

  /* ------------------------------------------------------------ the page */
  ui() {
    super.ui(); const K = this.K, num = (cls, label) => { const b = el('b', {}, '0'); return [b, el('div', { class: cls }, b, el('span', {}, label))]; }, [a, A] = num('n-alerts', K.alerts), [n, N] = num('n-now', K.active), [d, D] = num('n-done', K.stopped); document.body.classList.add('now'); const top = el('div', { class: 'stats' }, A, N, D); this.el.trail.replaceWith(top); this.el.trail = top; Object.assign(this.el, { nA: a, nN: n, nD: d });
    this.rows = {}; const list = el('ol', { class: 'cases' }, ...this.cases.map(c => { const s = el('span', { class: 'st' }), li = el('li', {}, el('i'), el('b', {}, K.kinds[c.key].name), s); this.rows[c.key] = { li, s }; return li; })); this.el.feed = el('ol', { class: 'feed' }); this.el.split = el('div', { class: 'split' }); const U = document.getElementById('ui'); U.prepend(this.el.split); U.append(el('aside', { class: 'list' }, list), el('section', { class: 'news' }, el('h4', {}, K.stream), this.el.feed)); const keys = U.querySelector?.('.keys'); if (keys) keys.textContent = VC.nowWords.en.keys;
    const box = document.getElementById('tags'); this.pins?.forEach(p => p.el.remove()); this.pins = this.cases.map(c => { const x = el('div', { class: 'pin' }, el('i'), el('span', { dir: 'auto' }, K.kinds[c.key].name)); box.append(x); return { c, el: x, w: K.kinds[c.key].name.length }; }); this.cases.forEach(c => this.row(c)); this.count();
  }
  mark(n) { this.now = n; }
  row(c) { const r = this.rows?.[c.key]; if (!r) return; r.li.className = c.state + (c === this.focus ? ' on' : ''); r.s.replaceChildren(...(c.state === 'ask' ? [0, 1].map(i => el('i', { class: i < c.yes ? 'p ok' : 'p' })) : [this.K.state[c.state]])); const p = this.pins?.find(p => p.c === c); if (p) p.el.className = 'pin ' + c.state; this.count(); }
  count() { if (!this.el.nA) return; this.el.nA.textContent = NUM.format(this.sum); this.el.nN.textContent = String(this.cases.filter(c => c.on).length); this.el.nD.textContent = NUM.format(this.done); }
  look2(c) { const old = this.focus; this.focus = c; if (old) this.row(old); if (c) this.row(c); }
  /* one alert: a point of light to the tower, and sometimes a line of text */
  alert(c, n = null) { this.sum += 1 + Math.floor(this.rnd() * 9); if (this.pings.length < 60) this.pings.push({ a: c.pin, t: 0 }); this.count(); if (n === null && (this.t < this.feedAt || this.last?.includes(c))) return; this.feedAt = this.t + 1.15; this.last = [c, ...(this.last || [])].slice(0, 4); const T = this.K.kinds[c.key], i = n ?? (c.state === 'attack' ? c.turn = 1 - (c.turn ?? 1) : 2); this.el.feed.prepend(el('li', { class: c === this.focus ? 'on' : '' }, el('time', {}, this.clock || ''), el('b', {}, T.name), el('span', {}, T.alerts[i]))); while (this.el.feed.children.length > 5) [...this.el.feed.children].pop().remove(); }

  /* ------------------------------------------------------------ the tower acts, for one attack */
  act(c) { if (c.yes < 2) return; const loud = c === this.focus; this.done++; for (const [i, b] of c.goals().entries()) { const p = [b.x, Math.min(b.h, 200), b.z]; if (loud) { this.strike(b, b.wall); c.walls.push(this.fences[this.fences.length - 1]); } else { this.beam(this.top, p, GOOD, { w: 1.2, life: 1.2 }); c.walls.push(this.fence(b, { ...b.wall, str: .8 })); if (!i && this.hears(c, 500)) this.snd.play('shield', p); } } for (const b of c.hurt) this.paint(b, { inf: 0, al: 0, dk: 0, sh: .6 }); }
  /* every attack is running again */
  again(within = 4) { for (const c of this.cases) if (!c.on) { c.state = 'calm'; c.free(); c.t = 0; c.left = this.rnd() * within; } else if (c.state !== 'attack') { c.state = 'attack'; c.yes = 0; c.t = 0; c.left = 24 + this.rnd() * 20; this.row(c); } else c.left = Math.max(c.left, c.t + 16 + this.rnd() * 14); }

  step(dt) {
    if (this.flow) this.hourTo += dt * .008; super.step(dt); const ds = dt * this.pace, to = (a, b, r) => a + (b - a) * (1 - Math.exp(-r * dt)); for (const c of this.cases) c.tick(ds); for (const p of this.pings) p.t += ds; this.pings = this.pings.filter(p => p.t < 1.7); this.threads = to(this.threads, this.threadsTo, 1.4); this.join = to(this.join, this.joinTo, 1.6);
    if (this.wall) for (const w of this.wall) { w.t += dt; const [e, l, fov = 40, , free = 0] = w.f(w.t); w.up = free ? 0 : Math.max(this.over(e), this.see(e, l)); w.lift = w.lift == null ? w.up : to(w.lift, w.up, 1.2); w.eye = [e[0], e[1] + w.lift, e[2]]; w.look = l; w.fov = fov; }
  }
  /* the stem of every pin, the alerts on their way, and the threads between the attacks and the tower */
  over3d(e) {
    const D = V.len(V.sub(this.look, this.eye)), top = this.top; if (this.pinsOn) for (const c of this.cases) { if (c.state === 'calm') continue; const p = c.pin; e.line([[p[0], p[1] - 12, p[2]], [p[0], p[1] + D * .020, p[2]]], Math.max(.25, D * .0011), TONE[c.state], u => .25 + .75 * u, 0); }
    for (const p of this.pings) { const u = p.t / 1.7, a = Math.min(1, u * 6, (1 - u) * 6); e.dot(...arc(p.a, top, u), Math.max(1.8, D * .0058), 1, .78, .36, a * (.45 + .4 * this.vk)); }
    if (this.threads > .01) for (const c of this.cases) if (c.on) { const P = []; for (let i = 0; i <= 26; i++) P.push(arc(c.pin, top, i / 26)); e.line(P, Math.max(.8, D * .0024), V.mix(GOLD, [.5, 1.2, 1.7], this.join), this.threads, .9); }
  }
  draw() {
    const e = this.e; if (!this.wall) { e.part = 0; super.draw(); this.place(); return; }
    /* four cameras: two of them get a new picture every time, so each one runs at half the speed */
    const keep = [this.eye, this.look, this.fov, this.up, this.vk, this.vr], all = !e.part; e.part = 1; this.up = 0; for (const i of all ? [0, 1, 2, 3] : this.turn++ % 2 ? [0, 3] : [1, 2]) { const w = this.wall[i]; if (!w.eye) continue; this.eye = w.eye; this.look = w.look; this.fov = w.fov; if (w.vk) { this.vk = 1; this.vr = 9000; } else { this.vk = keep[4]; this.vr = keep[5]; } e.pane = i; super.draw(); } [this.eye, this.look, this.fov, this.up, this.vk, this.vr] = keep; e.compose(); this.place();
  }
  /* names over the city; where two would cover each other only the point stays */
  place() { const W = this.e.canvas.clientWidth, H = this.e.canvas.clientHeight, D = V.len(V.sub(this.look, this.eye)), used = [], u = Math.min(W / 100, H / 56.2), names = document.body.classList.contains('names'); for (const p of this.pins) { const c = p.c, q = this.pinsOn && !this.wall && c.state !== 'calm' ? this.e.project([c.pin[0], c.pin[1] + D * .020, c.pin[2]]) : null, side = document.body.dir === 'rtl' ? W - (q?.x ?? 0) : q?.x, on = q && side > 4 * u && side < W - 4 * u && q.y > 8.6 * u && q.y < H - 4 * u && !(side < 40 * u && q.y < 25 * u) && (names || !(side > W - 32 * u && q.y < 41 * u)) && !(this.el.say.children.length && side < 62 * u && q.y > H - 17 * u); p.el.style.display = on ? '' : 'none'; if (!on) continue; p.el.style.transform = `translate(${q.x.toFixed(1)}px,${q.y.toFixed(1)}px)`; const w = (p.w * .62 + 3) * u, hit = used.some(o => Math.abs(o.x - q.x) < (o.w + w) / 2 && Math.abs(o.y - q.y) < 2.6 * u); p.el.classList.toggle('dot', hit); if (!hit) used.push({ x: q.x, y: q.y, w }); } }

  /* ------------------------------------------------------------ the director */
  play(i) { this.stop(); this.tidy(); const S = this.script; if (i) { const l = S.slice(0, i).filter(x => x[0] === 'lap').pop(), h = S[i][0] === 'lap' ? S[i][2] - 2 : l ? l[2] : 20.9; if (Math.abs(this.hour - h) > 1.3) this.clockTo(h, h); this.sky(l?.[3]); } this.go(async () => { for (let k = i; ; k = (k + 1) % S.length) { if (k === 0) { this.days++; if (this.both) this.setLang(this.days % 2 ? 'en' : 'ur'); } this.mark(k); const [name, ...a] = S[k]; this.flow = name === 'visit' || name === 'wall' || name === 'flood'; try { await this['to_' + name](...a); } catch (e) { if (e === STOP) throw e; console.error('show: ' + name + ' ' + (a[0] ?? '') + ': ' + (e.stack || e)); await this.wait(.5); } this.tidy(); } }); }
  tidy() { this.hush(); this.el.card.replaceChildren(); this.el.tip.replaceChildren(); this.el.card.classList.remove('low'); this.el.split.replaceChildren(); document.body.classList.remove('film', 'bare', 'four', 'names'); this.wall = null; this.cases.forEach(c => { c.hold = false; }); this.look2(null); this.fadeTo = 1; this.speed = 1; this.cutTo = 0; this.vkTo = 0; this.threadsTo = this.joinTo = 0; this.pinsOn = false; }
  walls() { this.play(this.now >= 5 && this.now < 12 ? 12 : 5); }
  jump(d) { const n = this.script.length; this.play((this.now + d + n) % n); }
  digit(k) { const l = this.script.map((x, i) => x[0] === 'visit' ? i : -1).filter(i => i >= 0); this.play(k ? l[k - 1] : 0); }
  /* a flight from where the camera is, longer and higher when it is far */
  fly(f) { const d = V.len(V.sub(f(0)[0], this.eye)); this.shot(f, clamp(d / 170, 1.5, 3.4)); this.old.arc = clamp(d * .14 - 16, 0, 80); }
  sky(o = {}) { Object.assign(this.airTo, { storm: 0, fog: 0, rain: 0, wet: 0, cloud: 0, threat: .12 }, o); }
  async to_open() { this.e.better(); this.clockTo(20.6, 20.9); this.sky(); this.fade = 0; this.snd.mood = 'dawn'; document.body.classList.add('film'); this.again(7); const T = this.K; this.shot(this.rail([[-760, 150, 620], [-600, 176, 610], [-430, 206, 590]], [[0, 60, 40], [0, 50, 0]], 13, 38)); await this.wait(1.2); this.snd.play('braam'); this.el.card.replaceChildren(el('h1', { class: 'big' }, el('span', {}, T.title[0]), el('span', { class: 'late' }, T.title[1])), el('p', { class: 'late2' }, T.sub)); await this.wait(7.4); this.el.card.replaceChildren(); document.body.classList.remove('film'); }
  /* The three wide shots look from the side where most of the twelve names have room.
     With 'names' the list steps back and every attack carries its name over the city */
  async to_wide() { this.snd.mood = 'attack'; this.pinsOn = true; document.body.classList.add('names'); this.again(1); this.snd.play('alarm'); this.fly(this.orb([-10, 0, 10], 1100, 126, 42, { spin: 2, push: -6, fov: 44 })); await this.tell('bad', this.K.say.wide); this.el.say.replaceChildren(); await this.wait(3); }
  /* one attack from close by: what it does, what VYREX sees, two people, and the end of it */
  async to_visit(key) {
    const c = this.by[key], T = this.K.kinds[key]; if (!c.on) c.put('attack'); else if (c.state !== 'attack') { c.state = 'attack'; c.yes = 0; this.row(c); } c.hold = true; this.look2(c); this.snd.mood = key === 'thief' || key === 'hidden' ? 'tense' : 'attack'; this.fly(c.close()); this.alert(c, 0); await this.wait(.9); await this.tell('bad', T.bad); await this.wait(.4);
    c.put('seen'); this.fly(c.far()); this.scan(); const r = this.tell('vyrex', T.good); this.el.say.append(el('p', { class: 'tech' }, el('b', {}, this.K.real + ': '), el('span', { dir: 'ltr' }, VC.nowWords.en.kinds[key].tech))); await this.wait(1.2); this.alert(c, 1); await this.wait(1.3); this.alert(c, 2); await r; await this.wait(1);
    await this.two(c); this.snd.mood = 'final'; c.put('stop'); this.el.say.replaceChildren(); if (c.out) this.fly(c.out()); await this.wait(1.5); this.real(); await this.wait(1.5);
  }
  /* two people say yes, small, at the bottom of the picture */
  async two(c) { this.snd.mood = 'decide'; c.put('ask'); const man = '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-5 3.500-7.500 8-7.500s8 2.500 8 7.500"/>', P = [0, 1].map(i => el('div', { class: 'who2' }, el('div', { class: 'dial' }, svg(man, 1.3), svg('<path d="m5 13 4.500 4.500L19 7"/>', 2)), el('b', {}, this.T.yes[i]))); this.el.say.className = 'say you'; this.el.say.replaceChildren(el('p', { class: 'who' }, this.T.who.you), el('div', { class: 'pair' }, ...P)); for (const i of [0, 1]) { await this.wait(.95); P[i].classList.add('ok'); c.vote(i + 1); this.snd.play('yes'); this.charge = .5 + i * .8; } await this.wait(.75); }
  async to_wall(text, ...keys) { this.e.better(); this.again(1); document.body.classList.add('four'); this.snd.mood = 'attack'; this.snd.play('hit'); this.wall = keys.map((k, i) => ({ c: this.by[k], f: i === 3 ? this.by[k].far() : this.by[k].close(), t: 0, vk: i === 1 })); this.el.split.replaceChildren(...keys.map(k => el('div', { class: 'cam' }, el('i'), el('b', {}, this.K.kinds[k].name)))); const r = this.tell('bad', this.K.say[text]); await r; this.el.say.replaceChildren(); await this.wait(5); this.wall = null; this.snd.play('hit'); }
  /* thousands of alerts, and what is left when they are joined */
  async to_flood() { this.pinsOn = true; document.body.classList.add('names'); this.again(1); this.snd.mood = 'tense'; this.fly(this.orb([-10, 20, 10], 960, 128, 38, { spin: 2.4, push: -8, fov: 44 })); this.threadsTo = 1; await this.wait(1.2); this.scan(); const n = NUM.format(this.sum + 40); await this.tell('city', this.K.say.flood, { n }); document.body.classList.remove('names'); this.joinTo = 1; this.charge = 1.4; this.snd.play('link'); await this.tell('vyrex', this.K.say.join); await this.wait(1.2); this.real(); }
  /* hours pass while the attacks go on */
  async to_lap(text, hour, air) { this.sky(air); this.hourTo = hour; this.snd.mood = 'city'; document.body.classList.add('bare'); this.fly(this.rail(text === 'day' ? [[-330, 150, 560], [-180, 176, 610], [10, 190, 620]] : [[540, 150, 420], [420, 170, 520], [240, 180, 600]], [[0, 50, -40], [0, 60, -60]], 12, 42)); await this.wait(1.5); await this.tell('city', this.K.say[text]); await this.wait(1.6); }
  /* a storm, no internet, and twelve decisions */
  async to_finale() {
    const K = this.K, N = this.cases; this.hourTo = 23.4; this.sky({ cloud: .8, rain: .8, storm: .8, fog: .05 }); this.storming(26); this.snd.mood = 'attack'; this.pinsOn = true; document.body.classList.add('names'); this.again(1); this.cases.forEach(c => { if (!c.on) c.put('attack'); c.hold = true; }); this.fly(this.orb([0, 0, 110], 1080, 144, 34, { spin: 2.4, fov: 44 })); await this.wait(4.4);
    this.pinsOn = false; document.body.classList.remove('names'); this.fly(this.rail([[-190, 58, 470], [-150, 66, 500]], [[30, 34, 900], [60, 40, 1100]], 9, 42)); const r = this.tell('bad', K.say.cut); await this.wait(2.6); this.snd.play('snap'); this.cutTo = 1; this.snd.duck?.(.05, 2.4); this.el.count.replaceChildren(el('div', { class: 'off' }, this.T.cable)); await r; await this.wait(.5);
    this.fly(this.rail([[-150, 60, 330], [-96, 78, 290]], [[0, 110, 0], [0, 122, 0]], 9, 48)); this.charge = 1.2; this.snd.play('rise'); this.el.count.append(el('div', { class: 'on' }, this.T.cableOk)); await this.tell('vyrex', K.say.on); this.el.count.replaceChildren();
    this.snd.mood = 'decide'; this.pinsOn = true; this.fly(this.orb([0, 20, 0], 700, -14, 34, { spin: 3, fov: 46 })); this.threadsTo = this.joinTo = 1; this.scan(); const r2 = this.tell('you', K.say.all); await this.wait(1.6); for (const c of N) { if (!c.on) c.put('attack'); c.put('ask'); } for (const c of N) { c.vote(1); this.snd.play('tick'); await this.wait(.17); c.vote(2); this.snd.play('clue'); await this.wait(.17); } await r2;
    this.el.say.replaceChildren(); this.snd.mood = 'final'; this.charge = 2.4; this.threadsTo = 0; this.snd.play('beam'); this.snd.play('boom'); this.jolt(.3); this.white = .10; this.speed = .75; for (const c of N) { c.put('stop'); c.left = 99; await this.wait(.10); } await this.wait(.8); this.heal(240); this.hourTo = 6.3; this.sky({ wet: .6, threat: 0 }); await this.wait(2.2); this.real(); this.speed = 1; this.cutTo = 0; await this.wait(1.2); this.pinsOn = false; this.snd.mood = 'win'; this.snd.play('win'); document.body.classList.add('bare');
    this.fly(this.rail([[-660, 128, 262], [-560, 124, 226], [-470, 118, 196]], [[0, 96, 16], [0, 100, 10]], 26, 38, 34)); this.cases.forEach(c => { c.put('calm'); c.left = 1e3; }); await this.wait(1.2); await this.tell('vyrex', K.say.quiet); await this.wait(.6);
    this.snd.mood = 'tense'; this.cases.forEach((c, i) => { c.hold = false; c.t = 0; c.left = .4 + i * .55; }); this.pinsOn = true; await this.tell('bad', K.say.again); this.el.say.replaceChildren(); this.pinsOn = false; document.body.classList.add('film'); this.el.card.classList.add('low'); this.el.card.replaceChildren(el('h1', {}, K.end[0]), el('p', { class: 'made' }, K.end[1]), el('p', { class: 'ask' }, K.end[2])); await this.wait(8); await this.dark();
  }
}
Object.assign(VC, { Now, NOW_SCRIPT: SCRIPT });
})();
