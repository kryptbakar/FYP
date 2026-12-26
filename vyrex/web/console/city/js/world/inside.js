/* VYREX World: behind VYREX. Five floors of light stand over the tower, and one alarm is followed through them:
     1. ten tools and VYREX's own agent see something       4. five helpers bring proof, one AI explains
     2. three alarms turn out to be one story               5. the real console, and two people in front of it
     3. eight questions add up to 81 of 100
   The numbers are the ones of a real finding in the test data (number 9206: cvss 19.6, exposure 17.4 and so on).
   The floors are planned in straight space, with y = height over the tower's square; P() turns that into a place of the map. */
'use strict';
(() => {
const { V, Q, clamp, mix, ease } = VC, TAU = Math.PI * 2, { sin, cos, PI, abs } = Math, up = u => ease(clamp(u)), P = (x, y, z) => VC.flat([x, y, z]), to = (a, b, r, dt) => a + (b - a) * (1 - Math.exp(-r * dt));
const FLOOR = [330, 398, 466, 534, 604], RED = [2.5, .24, .14], GOLD = [2.2, 1.35, .42], BLUE = [.22, 1.1, 1.85], VIO = [.80, .50, 1.9], TEAL = [.14, 1.35, 1.05], ICE = [.75, 1.15, 1.5];
/* the tools in their order round the floor, with the colour of their kind: network, computer, software, knowledge */
const TOOLS = [['misp', VIO], ['suricata', BLUE], ['zeek', BLUE], ['falco', TEAL], ['wazuh', TEAL], ['osquery', TEAL], ['trivy', ICE], ['nuclei', ICE], ['opencti', VIO], ['sigma', VIO]], SEES = { misp: 1, sigma: 1 };
/* points that each question gives, as VYREX stored them for that finding; together 81.1 */
const POINTS = [['cvss', 19.6], ['exposure', 17.4], ['threat_intel', 14.5], ['consensus', 13.0], ['attack_ctx', 9.1], ['criticality', 4.6], ['compliance_impact', 2.9], ['age', 0.0]];
const HELP = ['asset', 'attack', 'intel', 'agree', 'history'], RAD = 46;

class Inside {
  constructor(w) { this.w = w; this.lv = -1; this.k = [0, 0, 0, 0, 0]; this.b = [0, 0, 0, 0, 0]; this.age = [0, 0, 0, 0, 0]; this.alarm = 0; this.list = []; this.side = 1; }
  get on() { return this.k.some(k => k > .004); }
  /* goes to a floor; the floors below stay there, but quieter */
  open(i) { this.lv = i; this.age[i] = 0; if (!i) this.alarm = 0; }
  close() { this.lv = -1; }
  /* the text stands left in English and right in Urdu, so the picture steps to the other side */
  shot(i) { const m = this.side = document.body.dir === 'rtl' ? -1 : 1, f = VC.Shots.inside[i], n = m < 0 ? m * [1.45, 1.2, 1.65, 1.1, 1][i] : 1; /* Urdu lines are wider */ return t => { const c = f(t); return { ...c, eye: [c.eye[0] * m, c.eye[1], c.eye[2]], look: [c.look[0] * n, c.look[1] - (m < 0 ? [7, 3, 0, 0, 0][i] : 0), c.look[2]] }; }; }
  step(dt) { for (let i = 0; i < 5; i++) { this.k[i] = Math.abs(this.k[i] - (i <= this.lv)) < .004 ? +(i <= this.lv) : to(this.k[i], i <= this.lv ? 1 : 0, this.lv < 0 ? 2.6 : 1.7, dt); this.b[i] = to(this.b[i], i === this.lv ? 1 : i < this.lv ? .22 : 0, 1.8, dt); this.age[i] += dt; } if (this.alarm) this.alarm += dt; }
  /* a colour with the light of its floor */
  c(c, m = 1) { const b = this.B * m; return [c[0] * b, c[1] * b, c[2] * b]; }
  say(p, b, s, o = {}) { if (this.B > .5 && (o.a ?? 1) > .02) this.list.push({ p, b, s, a: (o.a ?? 1) * clamp((this.B - .5) * 3), y: o.y ?? 0, cls: o.cls || '', id: o.id || b }); }
  draw(e, t) {
    this.list = []; if (!this.on) return; this.yaw = Math.atan2(this.w.eye[0], this.w.eye[2]); const T = this.w.K.inside, D = [this.tools, this.fusion, this.score, this.helpers, this.console];
    /* the shaft of light through all floors */
    const top = this.lv > 3 ? FLOOR[4] - 12 : FLOOR[Math.max(0, this.lv)] + 24, a = this.k[0]; for (let j = 0; j < 6; j++) { const w = j / 6 * TAU + t * .05, x = cos(w) * 5.5, z = sin(w) * 5.5; e.line([P(x, 175, z), P(x, FLOOR[0], z), P(x, mix(FLOOR[0], top, .5), z), P(x, top, z)], .22, BLUE, u => .30 * a * Math.min(1, u * 4) * (1 - u * .6), 6); }
    D.forEach((f, i) => { if (this.k[i] < .004) return; this.B = this.b[i]; this.A = up(this.k[i]); this.G = 1 - this.A; this.F = FLOOR[i]; this.base(e, t, i); f.call(this, e, t, T, this.age[i]); });
  }
  base(e, t, i) { const y = this.F, r = [66, 42, 62, 52, 60][i] * mix(.6, 1, this.A); if (i === 4) return; e.glass('thin', P(0, y, 0), Q.id, r, this.c(BLUE), .55 * this.A, 7); e.glass('thin', P(0, y, 0), Q.yaw(t * .1), r * 1.06, this.c(BLUE), .5 * this.A, 5); e.glass('thin', P(0, y, 0), Q.id, 7, this.c(BLUE), .6 * this.A, 7); }
  box(e, C, q, o, s, c, kind = 9, glow = 0) { e.obj('box', P(...V.add(C, Q.turn(q, o))), q, s, c, kind, glow, this.G); }

  /* ------------------------------------------------------------ 1. ten tools */
  tools(e, t, T, age) {
    const y = this.F, hot = up((this.alarm - .9) / .8); TOOLS.forEach(([key, col], i) => {
      const a = i / 10 * TAU + PI / 10, C = [sin(a) * RAD, y, cos(a) * RAD], q = Q.yaw(a), s = up((age - .5 - i * .16) / .8) * this.A, at = (x, h, z) => V.add(C, Q.turn(q, [x * s, h * s, z * s])), red = SEES[key] ? hot : 0, c = this.c(V.mix(col, RED, red)), dim = this.c(V.mix(col, RED, red), .45); if (s < .01) return;
      e.glass('ring', P(...C), Q.id, 9.5 * s, c, .75 * s, 7); e.glass('thin', P(...C), Q.yaw(-t * .3 + i), 11.5 * s, c, .5 * s, 5); e.dot(...P(...at(0, 9, 0)), 30 * s, c[0], c[1], c[2], .07 + red * .10);
      this[key](e, t, at, q, c, dim, s);
      /* what it sees runs to the middle */
      const M = [0, y + 2, 0], L = []; for (let j = 0; j <= 10; j++) { const u = j / 10, p = V.mix(at(0, 3, 0), M, u); p[1] += sin(u * PI) * 5; L.push(P(...p)); } e.line(L, .55 + red * .7, c, (.30 + red * .6) * s, 3);
      const f = cos(a - this.yaw), r = sin(a - this.yaw), side = abs(r) > .72 && f > -.4 ? (r > 0 ? 'right' : 'left') : f < 0 ? 'back' : 'front', o = side === 'right' ? 12 : side === 'left' ? -12 : 0; this.say(P(...V.add(C, [cos(this.yaw) * o * s, (side === 'back' ? 24 : o ? 6 - 9 * f : 0) * s, -sin(this.yaw) * o * s])), T.tools[key][0], T.tools[key][1], { a: clamp((age - 1.6 - i * .12) * 2) * (f < 0 ? .84 : 1), id: key, cls: 'tool ' + side + (red > .5 ? ' red' : '') });
    });
    /* our own agent: its alarm comes up from the city */
    if (this.alarm) { const u = up(this.alarm / 1.3), L = []; for (let j = 0; j <= 12; j++) L.push(P(0, mix(170, mix(170, y + 2, u), j / 12), 0)); e.line(L, 1.4, this.c(RED), .9, 3); const q = P(0, mix(170, y + 3, u), 0); e.dot(...q, 13, ...this.c(RED), .9); }
    e.obj('ball', P(0, y + 3, 0), Q.id, (2.2 + .3 * sin(t * 3)) * this.A, this.c(V.mix(BLUE, RED, hot)), 1, .3, this.G); e.dot(...P(0, y + 3, 0), 17, ...this.c(V.mix(BLUE, RED, hot)), .7);
  }
  /* a gate that all traffic goes through */
  suricata(e, t, at, q, c, dim, s) { const h = Q.mul(q, Q.axis([0, 0, 1], PI / 2)); for (const x of [-2.6, 2.6]) e.obj('hoop', P(...at(x, 9, 0)), h, 6.4 * s, c, 2, .3, this.G); for (let j = 0; j < 9; j++) { const u = (t * .22 + j / 9) % 1, bad = j % 5 === 2 && u > .5, p = P(...at(mix(-13, 13, u), 9 + sin(j * 2.4) * 2.6, cos(j * 3.1) * 2.6)); if (bad && u > .62) continue; e.dot(...p, 3 * s, ...(bad ? this.c(RED, 1.2) : c), Math.min(1, u * 5, (1 - u) * 5)); } }
  /* a pile of written pages that never ends */
  zeek(e, t, at, q, c, dim, s) { for (let j = 0; j < 6; j++) { const u = (t * .10 + j / 6) % 1, k = Math.min(1, u * 6, (1 - u) * 6); if (k > .05) e.obj('page', P(...at((u - .5) * 5, 2.5 + u * 15, (.5 - u) * 7)), Q.mul(q, Q.axis([1, 0, 0], -.95)), [9.5 * s * k, 7.5 * s * k, 6 * s], c, 7, .15, this.G); } }
  /* programs at work: bars that go up and down, and one that does something else */
  falco(e, t, at, q, c, dim, s) { for (let j = 0; j < 6; j++) { const odd = j === 4 && sin(t * .9) > .2, h = 4 + 9 * (.5 + .5 * sin(t * (1.1 + j * .27) + j * 1.9)) + (odd ? 4 : 0), p = at((j - 2.5) * 2.7, 0, 0); e.obj('box', P(...p), q, [1.9 * s, h * s, 1.9 * s], odd ? this.c(GOLD) : c, 9, odd ? .6 : .1, this.G); } }
  /* one computer under a shield */
  wazuh(e, t, at, q, c, dim, s) { e.obj('box', P(...at(0, 1, 0)), Q.mul(q, Q.yaw(t * .2)), [7 * s, 8 * s, 7 * s], c, 9, .2, this.G); e.glass('dome', P(...at(0, .4, 0)), q, 10.2 * s, c, .85, 1, 1.3, 8, .2); }
  /* a wall of computers that are asked one after another */
  osquery(e, t, at, q, c, dim, s) { const n = Math.floor(t * 2.2) % 9; for (let j = 0; j < 9; j++) { const on = j === n; e.obj('box', P(...at((j % 3 - 1) * 5, 1.5 + Math.floor(j / 3) * 5, 0)), q, [4 * s, 4 * s, 3 * s], on ? this.c(GOLD) : dim, 9, on ? .8 : 0, this.G); if (on) e.dot(...P(...at((j % 3 - 1) * 5, 3.5 + Math.floor(j / 3) * 5, 2)), 9 * s, ...this.c(GOLD), .5); } }
  /* a parcel of software that is looked through from top to bottom */
  trivy(e, t, at, q, c, dim, s) { const u = .5 + .5 * sin(t * 1.3); e.obj('box', P(...at(0, 2, 0)), Q.mul(q, Q.yaw(.6)), 9.5 * s, dim, 9, .1, this.G); for (const d of [0, .5]) e.glass('ring', P(...at(0, 1.6 + u * 10 + d, 0)), Q.id, 8.6 * s, c, .9, 7); if (cos(t * 1.3) > 0) e.dot(...P(...at(2.2, 7.5, 5)), 9 * s, ...this.c(RED), .8 * up(1 - abs(u - .55) * 4)); }
  /* it tries many small keys on a door */
  nuclei(e, t, at, q, c, dim, s) { e.obj('ball', P(...at(0, 9, 0)), Q.id, 2.5 * s, c, 1, .2, this.G); for (let j = 0; j < 3; j++) { const o = Q.mul(q, Q.mul(Q.axis([0, 0, 1], j * PI / 3), Q.axis([1, 0, 0], .18))), w = t * (1.5 + j * .3) + j * 2; e.glass('thin', P(...at(0, 9, 0)), o, 7.6 * s, c, .9, 7); e.dot(...P(...V.add(at(0, 9, 0), Q.turn(o, [cos(w) * 7.6 * s, 0, sin(w) * 7.6 * s]))), 4.4 * s, ...c, 1); } }
  /* addresses that belong together */
  misp(e, t, at, q, c, dim, s) { const N = [[0, 9, 0], [-6, 13, 1], [5, 15, -2], [7, 7, 2], [-5, 5, -2], [1, 3, 3], [-1, 17, 2]], W = N.map(([x, h, z], j) => P(...at(x + sin(t * .7 + j) * .6, h + cos(t * .6 + j * 2) * .6, z))); for (const [i, j] of [[0, 1], [0, 2], [0, 3], [0, 4], [3, 5], [4, 5], [1, 6], [2, 6]]) e.line([W[i], W[j]], .30, c, .55 * s, 0); W.forEach((p, j) => e.dot(...p, (j ? 3.6 : 6) * s, ...c, .95)); }
  /* a globe with places on it */
  opencti(e, t, at, q, c, dim, s) { const C = at(0, 9, 0), o = Q.mul(q, Q.mul(Q.axis([0, 0, 1], .38), Q.yaw(t * .5))); e.obj('ball', P(...C), o, 5.6 * s, dim, 2, 0, this.G); for (let j = 0; j < 3; j++) e.glass('thin', P(...C), Q.mul(o, Q.mul(Q.yaw(j * PI / 3), Q.axis([1, 0, 0], PI / 2))), 6.4 * s, c, .8, 7); e.glass('thin', P(...C), o, 6.4 * s, c, .8, 7); for (let j = 0; j < 6; j++) { const n = V.norm([sin(j * 2.4), sin(j * 1.7) * .7, cos(j * 2.4)]); e.dot(...P(...V.add(C, Q.turn(o, V.mul(n, 6.5 * s)))), 3 * s, ...this.c(GOLD), .8); } }
  /* the letter it is named after */
  sigma(e, t, at, q, c, dim, s) { const o = Q.mul(q, Q.yaw(sin(t * .6) * .35)), bar = (x, h, l, r) => e.obj('box', P(...V.add(at(0, 0, 0), Q.turn(o, [x * s, h * s, 0]))), Q.mul(o, Q.axis([0, 0, 1], r)), [l * s, 1.5 * s, 1.7 * s], c, 1, .1, this.G); bar(.6, 15, 9.4, 0); bar(.6, 2, 9.4, 0); bar(-1.3, 11.8, 8.4, -.86); bar(-1.3, 5.2, 8.4, .86); }

  /* ------------------------------------------------------------ 2. three alarms, one story */
  fusion(e, t, T, age) {
    const y = this.F, u = clamp((age - 1.4) / 3.6), one = up((age - 5) / .5), C = [0, y + 17, 0], who = ['agent', 'misp', 'sigma'];
    e.cloud({ kind: 1, c: [...P(0, y, 0), 1], par: [27, 15, 17, t], col: [...this.c(V.mix(BLUE, GOLD, one * .5)), .9 * this.A], g: [0, 0, 1.15], n: 5200 });
    if (one < 1) for (let j = 0; j < 3; j++) { const way = v => { const w = j * TAU / 3 + .5 + v * v * 6.2, r = 31 * Math.pow(1 - v, .85); return P(cos(w) * r, mix(y + 12 + j * 7, C[1], v * v), sin(w) * r); }, L = []; for (let i = 0; i <= 12; i++) L.push(way(Math.max(0, u - (12 - i) * .016))); e.line(L, v => .3 + v * 1.3, this.c(RED), v => v * .9 * this.A, 0); const p = way(u); e.dot(...p, 9, ...this.c(RED), 1 - one); e.obj('ball', p, Q.id, 1.7 * this.A, this.c(RED), 1, .3, one); this.say(p, T.tools[who[j]]?.[0] || T.agent, '', { a: clamp(age * 1.5) * clamp((.86 - u) * 8), id: 'f' + j, cls: 'red over' }); }
    if (one > .01) { const p = P(...C), f = Math.exp(-Math.max(0, age - 5.1) * 2.2); if (!this.met && this.lv === 1) { this.met = true; this.w.puff(p, 70, [2.4, 1.3, .5], 34, 1.3, 1.3); this.w.pulse = Math.max(this.w.pulse, .9); this.w.snd.play('link'); } e.obj('ball', p, Q.yaw(t), 3.8 * one, this.c(GOLD), 1, .3 + f, this.G); e.dot(...p, (22 + 40 * f) * one, ...this.c(GOLD), .75); for (let j = 0; j < 2; j++) e.glass('ring', p, Q.mul(Q.axis([1, 0, .3], .5 + j * .9), Q.yaw(t)), (8 + j * 2.4) * one, this.c(GOLD), .8, 7); this.say(P(0, y + 32, 0), T.one, '', { a: up((age - 5.3) * 2), id: 'one', cls: 'gold' }); }
    if (age < 1) this.met = false;
  }

  /* ------------------------------------------------------------ 3. eight questions, 81 points */
  score(e, t, T, age) {
    const y = this.F; let sum = 0; POINTS.forEach(([key, v], i) => {
      const u = up((age - 1.0 - i * .42) / .7), x = (i - 3.5) * 13.4, z = x * x * .0045, h = Math.max(.5, v * 1.22 * u), c = this.c(V.mix(V.mix(BLUE, GOLD, clamp(v / 12)), RED, clamp((v - 12) / 9))), q = Q.yaw(-x * .009); sum += v * u; e.obj('box', P(x, y, z), q, [7.4, h, 5], c, 9, .25 + .2 * sin(t * 2 + i), this.G); e.line([P(x, y, z), P(x, y + h, z)], 3.2, c, .34 * u, .8); e.dot(...P(x, y + h, z), 11 * u, ...c, .35); e.glass('thin', P(x, y, z), Q.id, 6.4, c, .5 * this.A, 7);
      this.say(P(x, y + h + 3, z), v.toFixed(1), '', { a: u, id: 'v' + i, cls: 'val' }); this.say(P(x, y - 4.5, z), '', T.points[key], { a: clamp((age - .5 - i * .2) * 2), id: 'q' + i, cls: 'ask' });
      if (u > .02 && v) e.line([P(x, y + h, z), P(x * .5, y + h * .5 + 23, z - 6), P(0, y + 38, -8)], .5, c, .5 * u, 2.5);
    });
    this.say(P(0, y + 37, -8), String(Math.round(sum)), T.of, { a: clamp((age - 1) * 2), id: 'sum', cls: 'sum' });
  }

  /* ------------------------------------------------------------ 4. five helpers and one AI */
  helpers(e, t, T, age) {
    const y = this.F, m = this.side, C = [-2 * m, y + 9, 0], fin = up((age - 4.4) / 1.2), sheet = [41 * m, y - 1, 14], qs = Q.mul(Q.yaw(-.32 * m), Q.axis([1, 0, 0], -.05)), row = j => V.add(sheet, Q.turn(qs, [-7.2, 5.9 - j * 2.95, .6]));
    HELP.forEach((key, j) => {
      const a = [2.86, 2.22, 1.57, .92, .28][j], H = [cos(a) * 45 - 2 * m, y + 11 + sin(a) * 22, -6 + abs(cos(a)) * 6], s = up((age - .4 - j * .25) / .7) * this.A, q = Q.yaw(-cos(a) * .3), c = this.c([BLUE, RED, VIO, GOLD, TEAL][j], j === 1 ? .7 : 1), at = (x, h, z = 0) => V.add(H, Q.turn(q, [x * s, h * s, z * s])); if (s < .01) return;
      e.obj('hoop', P(...H), Q.mul(q, Q.axis([1, 0, 0], PI / 2)), 6.4 * s, c, 2, .35, this.G);
      if (key === 'asset') e.obj('box', P(...at(0, -2.6)), Q.mul(q, Q.yaw(t * .5)), [4.4 * s, 5.4 * s, 4.4 * s], c, 9, .3, this.G); else if (key === 'attack') for (let i = 0; i < 4; i++) e.obj('box', P(...at((i - 1.5) * 2, -3)), q, [1.6 * s, (1.5 + i * 1.5) * s, 1.6 * s], c, 9, .3, this.G); else if (key === 'intel') { const W = [[0, 0], [-3, 2], [2.6, 2.6], [3, -2], [-2.4, -2.8]].map(([x, h]) => P(...at(x, h))); W.slice(1).forEach(p => e.line([W[0], p], .25, c, .8, 0)); W.forEach(p => e.dot(...p, 2.6 * s, ...c, 1)); } else if (key === 'agree') for (const [x, h] of [[-2.2, -1.3], [2.2, -1.3], [0, 2.2]]) e.obj('ball', P(...at(x, h)), Q.id, 1.7 * s, c, 1, 0, this.G); else for (let i = 0; i < 3; i++) e.obj('page', P(...at((i - 1) * 1.7, (i - 1) * .9, i * 1.1)), q, [4 * s, 5.2 * s, 4 * s], c, 7, .2, this.G);
      this.say(P(...at(0, 9.4)), T.helpers[key], '', { a: clamp((age - .9 - j * .25) * 2), id: 'h' + j });
      /* its proof goes to the AI, page after page */
      for (let i = 0; i < 2; i++) { const u = ((age - 1.6 - j * .25) * .34 + i * .5), f = u % 1; if (u < 0 || (fin > .5 && f < .1)) continue; const p = V.mix(H, C, ease(f)); p[1] += sin(f * PI) * 4; const k = Math.min(1, f * 6, (1 - f) * 5) * s; if (k > .05) e.obj('page', P(...p), Q.mul(q, Q.axis([.4, 1, 0], sin(f * 5 + j) * .5)), [3 * k, 3.9 * k, 3 * k], c, 7, .5, this.G); }
      e.line([P(...V.mix(H, C, .15)), P(...V.mix(H, C, .5)), P(...V.mix(H, C, .82))], .35, c, .30 * s, 2);
      /* and every line of its answer is tied to that proof */
      if (fin > .02) { const r = row(j), n = P(...r), L = []; for (let i = 0; i <= 12; i++) { const u = i / 12 * up(fin * 1.6 - j * .12), p = V.mix(r, H, u); p[1] += sin(u * PI) * (j < 3 ? 7 : 2); p[2] += sin(u * PI) * 9; L.push(P(...p)); } e.line(L, .42, c, .75 * fin, 2); e.dot(...n, 3, ...c, fin); e.line([n, P(...V.add(r, Q.turn(qs, [13.4 * up(fin * 1.5 - j * .1), 0, 0])))], 1.0, this.c(ICE), .85 * fin, 0); }
    });
    const w = up((age - .2) / .9) * this.A, g = .5 + .5 * sin(t * 2.4), c = this.c([.55, 1.2, 1.7]); e.obj('ball', P(...C), Q.yaw(t * .3), 7.2 * w, this.c([.12, .55, .9]), 2, .1 + .2 * g, this.G); for (const [r, n] of [[8.6, 16], [11, 9]]) { e.glass('dome', P(...C), Q.yaw(t * .15), r * w, c, .75, 1, 1.3, n, .4); e.glass('dome', P(...C), Q.mul(Q.yaw(-t * .15), Q.axis([1, 0, 0], PI)), r * w, c, .75, 1, 1.3, n, .7); } e.cloud({ kind: 3, c: [...P(...C), 1], par: [14 * w, 0, 0, 0], col: [...c, .5 * w], g: [0, 0, .8], n: 1500 }); e.dot(...P(...C), 40, ...c, .16 + .08 * g);
    this.say(P(C[0], C[1] - 15.5, C[2]), T.ai[0], T.ai[1], { a: clamp((age - 1.2) * 2), id: 'ai', cls: 'gold' });
    if (fin > .01) { e.obj('page', P(...V.add(sheet, [0, (1 - fin) * -6, 0])), qs, [17 * fin, 19 * fin, 14], this.c(ICE), 14, .1, Math.max(this.G, 1 - fin)); this.say(P(sheet[0] + 1, sheet[1] - 13, sheet[2]), T.report, '', { a: fin, id: 'rep' }); }
  }

  /* ------------------------------------------------------------ 5. the real console */
  console(e, t, T, age) {
    const y = this.F, s = up((age - .3) / 1.6), k = this.k[4]; [['triage', -56, 12, 44, .66, .5], ['sensors', 56, 12, 44, -.66, .8], ['overview', 0, -4, 66, 0, 0]].forEach(([n, x, z, w, yaw, late]) => e.panes.push({ pic: n, at: P(x, y + (w > 50 ? 5 : 8), z - 30), w, h: w * .625, yaw, curve: 170, show: up((age - .3 - late) / 1.3) * k }));
    e.glass('thin', P(0, y, -14), Q.id, 58, this.c(BLUE), .5 * s, 7); e.glass('thin', P(0, y, -14), Q.yaw(t * .08), 62, this.c(BLUE), .45 * s, 5); e.dot(...P(0, y + 26, -150), 260, ...this.c(BLUE), .16 * s);
    this.say(P(0, y + 50.5, -34), T.real, '', { a: s, id: 'real', cls: 'cap' });
  }
}
VC.Inside = Object.assign(Inside, { FLOOR, TOOLS: TOOLS.map(x => x[0]), POINTS, HELP });

/* where the camera stands on every floor: straight space again */
const S = u => { u = clamp(u); return u * u * u * (u * (u * 6 - 15) + 10); }, go = (t, sec) => 1 - Math.exp(-t / sec * 2.2), shot = (e, l, fov) => ({ eye: e, look: l, up: [0, 1, 0], fov });
VC.Shots.inside = [
  t => { const a = -.30 + .042 * t, r = mix(176, 158, go(t, 8)), y = FLOOR[0]; return shot([sin(a) * r, y + mix(62, 54, go(t, 8)), cos(a) * r], [-cos(a) * 15, y - 1, sin(a) * 15], 39); },
  t => { const a = .30 - .04 * t, r = mix(108, 94, go(t, 7)), y = FLOOR[1]; return shot([sin(a) * r, y + 32, cos(a) * r], [-cos(a) * 14, y + 9, sin(a) * 14], 42); },
  t => { const u = go(t, 8), y = FLOOR[2]; return shot([mix(2, -16, u), y + mix(24, 21, u), 118], [-13, y + 5, 0], 46); },
  t => { const u = go(t, 8), y = FLOOR[3]; return shot([mix(-28, -4, u), y + mix(28, 22, u), mix(116, 106, u)], [-9, y + 9, 0], 46); },
  t => { const u = S((t - 1.5) / 7), y = FLOOR[4]; return shot([mix(16, -4, u), y + mix(34, 27, u), mix(92, 56, u)], [mix(-8, -4, u), y + mix(17, 21, u), -34], 46); },
];
})();
