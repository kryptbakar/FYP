/* VYREX World: the twelve attackers, one over each district. Each shows what the attack does:
   arms that lock a bank, a worm that spreads, a horse with something inside, a whirl that sucks up
   records. A body is a set of tubes; every frame the spines are bent into a new shape here, and the
   engine draws dark glass and dust of light round them.

   k     how much of it is there (0..1), it grows when the attack starts
   gone  how much of it has flown away into the tower (0..1), after two people said yes
   tame  1 when VYREX holds it: red turns to blue
   seen  1 while VYREX looks at it
   end   its own way to lose (0..1), before its light flies into the tower: arms let go, strings are cut,
         the whirl runs backwards and brings the records home */
'use strict';
(() => {
const { V, Q, clamp, mix, ease } = VC, { SEG } = VC.PLANET, TAU = Math.PI * 2, { sin, cos, abs, pow, sqrt, PI } = Math, B = [0, 0, 0, 0], up = u => ease(clamp(u));
const RED = [2.3, .16, .10], HOT = [2.4, .62, .14], GOLD = [2.2, 1.35, .45];
const fr = x => ((x % 1) + 1) % 1, wob = (t, s) => sin(t * 1.3 + s) * .6 + sin(t * 2.1 + s * 2.7) * .4;

class Titan {
  constructor(w, key, yaw = null) { this.e = w.e; this.w = w; this.d = w.w.place[key]; this.key = key; this.tubes = []; this.k = this.tame = this.seen = this.heat = this.age = this.end = this.flow = this.was_ = 0; this.gone = 1; const d = this.d; this.lean = this.tilt = d.z > 90 ? .34 : d.z > 0 ? .16 : 0; this.setYaw(yaw ?? Math.atan2(-d.x, 760 - d.z) * .8); this.top = 80; this.col = RED; }
  setYaw(y) { this.yaw = y; this.cy = cos(y); this.sy = sin(y); }
  tube(o) { const t = { row: this.e.slot(o.pts ?? 260), col: o.col || this.col, kind: o.kind ?? 2, ref: o.ref || [0, 0, 1], a: o.a ?? 1, L: 1, turn: true, heat: 0 }; this.tubes.push(t); return t; }
  /* from the attacker's own space (z looks where it looks) to the map */
  at(x, y, z) { const n = this.thin || 1; x *= n; z *= n; return [this.d.x + x * this.cy + z * this.sy, y + (this.base || 0), this.d.z - x * this.sy + z * this.cy - y * this.lean]; }
  /* f(u) writes x, y, z and the radius into B */
  fill(t, f) { const S = this.e.spine, n = this.thin || 1, cy = this.cy * n, sy = this.sy * n, X = this.d.x, Z = this.d.z; let o = t.row * (SEG + 1) * 4, L = 0, px, py, pz; for (let i = 0; i <= SEG; i++) { f(i / SEG, i); const x = X + B[0] * cy + B[2] * sy, y = B[1] + (this.base || 0), z = Z - B[0] * sy + B[2] * cy - y * this.lean; S[o++] = x; S[o++] = y; S[o++] = z; S[o++] = Math.max(0, B[3]); if (i) L += Math.hypot(x - px, y - py, z - pz); px = x; py = y; pz = z; } t.L = L; }
  get fin() { return ease(clamp(this.end)); }
  /* a clock that slows down when the attacker loses, and then runs backwards */
  clock(t, back = 3) { this.flow += clamp(t - this.was_, 0, .1) * (1 - (1 + back) * this.fin); this.was_ = t; return this.flow; }
  get on() { return this.k > .003 && this.gone < 1; }
  frame(t) { if (this.on) this.pose?.(t); const T = this.e.tube; for (const b of this.tubes) { let o = b.row * 16; const c = b.col, r = b.ref; T[o] = c[0]; T[o + 1] = c[1]; T[o + 2] = c[2]; T[o + 3] = this.on ? b.a * clamp(this.k * 5) : 0; T[o + 4] = this.gone; T[o + 5] = b.kind; T[o + 6] = this.tame; T[o + 7] = clamp(this.heat + b.heat, 0, 2); if (b.turn) { T[o + 8] = r[0] * this.cy + r[2] * this.sy; T[o + 9] = r[1]; T[o + 10] = -r[0] * this.sy + r[2] * this.cy; } else { T[o + 8] = r[0]; T[o + 9] = r[1]; T[o + 10] = r[2]; } T[o + 11] = b.L; T[o + 12] = b.flat ?? 1; T[o + 13] = (this.rise ?? 1e6) + (this.base || 0); T[o + 14] = this.dust ?? 1; } if (this.on) this.extra?.(this.e, t); }
  /* a colour that turns blue when VYREX has it, and disappears with the body */
  c(c, m = 1) { const g = (1 - this.gone) * m, k = this.tame; return [mix(c[0], .16, k) * g, mix(c[1], 1.1, k) * g, mix(c[2], 1.75, k) * g]; }
  glow(p, size, c, a) { const q = this.c(c); this.e.dot(p[0], p[1], p[2], size, q[0], q[1], q[2], a * clamp(this.k * 2)); }
  get heart() { return this.at(0, this.top * .5, 0); }
}

/* 1. ransomware: arms out of the ground hold the bank and squeeze */
class Kraken extends Titan {
  constructor(w) { super(w, 'ransom'); this.col = [2.0, .10, .16]; this.top = 128; this.arms = Array.from({ length: 10 }, (_, i) => this.tube({ kind: 0, pts: 620, ref: i < 5 ? [0, 1, 0] : [0, 0, 1] })); this.head = this.tube({ kind: 0, pts: 1500, ref: [0, 0, 1] }); this.locks = this.d.list.slice(0, 7); }
  pose(t) {
    const k = up(this.k), H = this.d.hero.h, sq_ = this.w.cur?.[this.d.hero.id * 6 + 4] || 0, W = this.d.hero.w * .62, sq = .5 + .5 * sin(t * 1.5), lose = this.fin;
    this.arms.forEach((a, i) => {
      if (i < 5) { const a0 = i / 5 * TAU + .4, dir = i % 2 ? 1 : -1, turns = 1.05 + i % 3 * .16; this.fill(a, u => { const g = u * k, w = a0 + dir * g * turns * TAU * (1 - .72 * lose), tip = clamp((g - .84) / .16), rr = 6.4 * pow(1 - u * .93, .72) * (1 + .13 * pow(.5 + .5 * sin(u * 16 - t * 2.4 + i), 5)), rad = mix(mix(47 + 5 * sin(i * 3), W * (1 - .24 * sq_ * sin(PI * clamp(pow(g, .82) * 1.05))) + rr * .72 - sq * .7, up(g / .30)) + tip * (11 + 7 * sin(t * 1.4 + i)), 40 + g * 34, lose); B[0] = cos(w) * rad; B[1] = -9 + (pow(g, .82) * (H * .98 + 14 + i % 3 * 9) + tip * 7) * (1 - .86 * lose) + sin(g * PI) * 16 * lose; B[2] = sin(w) * rad; B[3] = rr; }); return; }
      const j = i - 5, w = [-2.5, -.62, .30, 2.85, 3.75][j], R0 = 48, L = [104, 96, 84, 88, 112][j] * k * (1 - .55 * lose) / SEG, ox = cos(w), oz = sin(w); a.ref = [-oz, 0, ox]; let x = ox * R0, y = -8, z = oz * R0;
      this.fill(a, u => { const f = -.12 + .62 * sin(t * .62 + j * 1.9) * u + (1.0 + .5 * sin(t * .8 + j)) * u * u * u * 2.3 * (j % 2 ? 1 : -1), s = .50 * sin(t * .95 + j * 2.1 + u * 4.2) * u; B[0] = x; B[1] = y; B[2] = z; B[3] = 7.2 * pow(1 - u * .95, .75) * (1 + .12 * pow(.5 + .5 * sin(u * 14 - t * 2 + j), 5)); const o = sin(f) * cos(s), q = sin(s); x += (ox * o - oz * q) * L; y += cos(f) * cos(s) * L; z += (oz * o + ox * q) * L; });
    });
    const by = mix(-70, 40, k) - lose * 92 + sin(t * .8) * 2.4; this.fill(this.head, u => { const y = u * 98; B[0] = sin(t * .5) * 4 * u; B[1] = by + y; B[2] = -50 - u * u * 26; B[3] = 36 * pow(sin(PI * clamp(.10 + u * .90)), .55) * (1 + .05 * sin(t * 1.6 + u * 5)) * (u > .985 ? .2 : 1); });
    this.eyes = [-1, 1].map(s => this.at(s * 21 + sin(t * .5) * 2, by + 42, -50 + 25));
  }
  extra(e, t) {
    const a = 1 - this.gone; for (const p of this.eyes) { e.obj('ball', p, Q.mul(Q.yaw(this.yaw + sin(t * .4) * .3), Q.axis([1, 0, 0], .22)), [8, 8 * (.25 + .75 * clamp(abs(sin(t * .31)) * 12)), 8], this.c([2.4, .7, .2]), 4, sin(t * .7) * .3, this.gone); this.glow(p, 44, HOT, .55); }
    const br = up(this.k * 1.4) * a * (1 - .8 * this.fin); for (let j = 0; j < 5; j++) { const w = [-2.5, -.62, .30, 2.85, 3.75][j], p = this.at(cos(w) * 48, 0, sin(w) * 48); this.w.crack(p[0], p[2], 25, br, this.c([1.5, .16, .10])); } this.w.crack(...this.at(0, 0, -50).filter((_, i) => i !== 1), 48, br, this.c([1.5, .16, .10]));
    /* a lock on every building it has taken */
    this.locks.forEach((b, i) => { const f = this.fin, s = up((this.age - 3 - i * 2.2) / .5) * up(this.k) * (1 - f * f); if (s < .01) return; const y = (b === this.d.hero ? b.h + 17 : b.h + 9) + f * 34, z = b === this.d.hero ? 17 : 8.6; e.obj('lock', [b.x, y + sin(t * 1.6 + i) * .8, b.z], Q.yaw(sin(t * .8 + i * 2) * .5 + this.yaw), z * s, this.c([2.4, .22, .12]), 8, .35 + .3 * sin(t * 4 + i), this.gone, i * .1); });
  }
}

/* 2. the worm: through the ground and over the roofs, again and again */
class Worm extends Titan {
  constructor(w) { super(w, 'worm', 0); this.col = [.55, 2.0, .26]; this.top = 74; this.body = [0, 1, 2, 3].map(() => this.tube({ kind: 1, pts: 200, ref: [0, 1, 0] })); this.jaw = Array.from({ length: 6 }, () => this.tube({ kind: 4, pts: 30, col: [.9, 2.3, .4] })); this.s = 0; this.was = []; }
  way(a) { return [cos(a) * 52 + sin(a * 2) * 5, 40 * sin(a * 3 + .6) + 7 + 7 * sin(a), sin(a) * 45]; }
  pose(t) {
    const k = up(this.k), len = 3.9 * k, h = this.s, z = this.fin; this.body.forEach((b, j) => this.fill(b, (u, n) => { const v = (j + u) / 4, p = this.way(h - v * len), cut = mix(1, pow(abs(sin(v * PI * 12)), .55), clamp(z * 2)); B[0] = p[0]; B[1] = p[1] > 3 ? mix(p[1], 5, z * z) : p[1]; B[2] = p[2]; B[3] = 10.2 * pow(1 - v * .96, .5) * [1, 1.05, 1.02, .97][n % 4] * (1 + .035 * sin(v * 26 - t * 5) * (1 - z)) * cut * (1 - .4 * z); }));
    const p = this.at(...this.way(h)), q = this.at(...this.way(h + .02)), T = V.norm(V.sub(q, p)), S = V.norm(V.cross(T, [0, 1, 0])), U = V.cross(S, T), open = (.30 + .42 * (.5 + .5 * sin(t * 3.4))) * (1 - z), drop = p[1] > 3 ? mix(p[1], 5, z * z) - p[1] : 0; p[1] += drop; this.mouth = V.add(p, V.mul(T, 3)); this.T = T;
    this.jaw.forEach((b, i) => { const a = i / 6 * TAU, D = V.add(V.mul(S, cos(a)), V.mul(U, sin(a))); b.turn = false; b.ref = V.norm(V.cross(T, D)); this.world(b, u => { const f = u * (1.2 - .35 * u) * 19, o = 7.6 + sin(u * PI * .8) * 13 * open - u * u * 6 * (1 - open); B[0] = p[0] + T[0] * f + D[0] * o; B[1] = p[1] + T[1] * f + D[1] * o; B[2] = p[2] + T[2] * f + D[2] * o; B[3] = 3.3 * pow(1 - u, .8); }); });
  }
  world(b, f) { const S = this.e.spine; let o = b.row * (SEG + 1) * 4; for (let i = 0; i <= SEG; i++) { f(i / SEG); S[o++] = B[0]; S[o++] = B[1]; S[o++] = B[2]; S[o++] = Math.max(0, B[3]); } b.L = 20; }
  extra(e, t) {
    this.glow(this.mouth, 46, [1.4, 2.3, .2], .8); e.obj('ball', this.mouth, Q.id, 5.4 * up(this.k) * (1 - this.fin), this.c([2.2, 3.4, .4]), 1, 0, this.gone);
    /* the ground breaks where it dives and where it comes up */
    const len = 3.9 * up(this.k); for (let i = 0; i < 6; i++) { const a0 = (i * PI - .6) / 3 + (i % 2 ? .06 : -.06), u = ((this.s - a0) % TAU + TAU) % TAU; if (u > len || this.end > .2) continue; const p = this.at(...this.way(a0)); { /* a hole in the street, with its pieces standing round it */ const o = clamp(u * 9) * clamp((len - u) * 5), g = this.c([.75, 1.75, .12]); this.w.crack(p[0], p[2], 27, o * (1 - this.gone), g); for (let j = 0; j < 8; j++) { const w = j * .785 + i, r = 11.5 + j * 5 % 3, s = 3.4 + j * 7 % 3; e.obj('box', [p[0] + cos(w) * r, -1.4 * (1 - o) - .6, p[2] + sin(w) * r], Q.mul(Q.yaw(-w), Q.axis([0, 0, 1], (.55 + .1 * (j % 3)) * o)), [s * 1.5, 1.1, s * 1.3], g, 13, 0, this.gone, j * .1); } } this.glow([p[0], 1.5, p[2]], 40, [1.0, 2.0, .15], .45); if (this.gone <= 0 && this.w.rnd() < .5) this.w.puff([p[0], 1, p[2]], 2, [1.4, 2.2, .3], 24, 1.1); if (u < .05 && this.was[i] !== 1) { this.was[i] = 1; this.w.ring(p[0], p[2], [1.0, 2.0, .15], { max: 46, speed: 38, w: 2.2, s: .9 }); this.hit?.(p); } if (u > .3) this.was[i] = 0; }
  }
}

/* 3. the horse: a present on wheels */
class Horse extends Titan {
  constructor(w) { super(w, 'trojan', 1.02); this.col = [2.3, .46, .12]; this.top = 92; const T = (pts, kind = 2, col) => this.tube({ kind, pts, ref: [1, 0, 0], col }); this.body = T(1700); this.neck = T(700); this.head = T(520); this.legs = [0, 1, 2, 3].map(() => T(300)); this.tail = T(260, 0); this.mane = Array.from({ length: 7 }, () => T(110, 0, [2.5, .8, .2])); this.ears = [T(40), T(40)]; }
  pose(t) {
    const k = up(this.k), in_ = (1 - k) * -105, s = .35 + .65 * k, z_ = this.fin, y0 = 10, sway = sin(t * 1.4) * .8, nod = sin(t * .9) * .5 + sin(t * 2.3) * .2, P = (x, y, z, r) => { B[0] = x * s; B[1] = y0 + (y - 10) * s * (1 - .46 * z_); B[2] = z * s + in_; B[3] = r * s; }; this.P0 = P; this.in = in_; this.sc = s;
    this.fill(this.body, u => P(sway * .3, 45 + sin(u * PI) * -1.5 + (u > .7 ? (u - .7) * 9 : 0), mix(-25, 25, u), 13.4 * pow(sin(PI * clamp(.03 + u * .94)), .42) * (1 - .15 * sin(PI * u))));
    const nx = z => z, hz = 34 + nod * 2 + z_ * 9, hy = 83 + nod * 1.5 - z_ * 34; this.fill(this.neck, u => P(sway * u, mix(48, hy, u) + sin(u * PI) * 3, mix(19, hz - 3, pow(u, 1.3)), mix(11.5, 5.6, pow(u, .7)) * (u > .97 ? .6 : 1)));
    this.fill(this.head, u => { const prof = u < .3 ? mix(3.4, 6.4, u / .3) : u < .72 ? mix(6.4, 3.7, (u - .3) / .42) : u < .92 ? 3.9 : mix(3.9, .6, (u - .92) / .08); P(sway, hy + 3 - u * (19 + nod * 4), hz - 6 + u * 25, prof); });
    this.legs.forEach((b, i) => { const f = i < 2, x = (i % 2 ? 1 : -1) * 7.2, z0 = f ? 17 : -18, lift = f && i === 0 ? pow(clamp(sin(t * .8) * 1.4), 2) * 13 : 0; this.fill(b, u => { const kn = f ? sin(u * PI) * 2.4 + lift * sin(u * PI * .8) * .9 : -sin(u * PI) * (4.8 - u * 3) + (u > .5 ? 1.2 : 0), r = u < .5 ? mix(6.4, 2.9, u / .5) : u < .9 ? 2.5 : mix(2.6, 4.2, (u - .9) / .08); P(x + sway * .2, mix(41, 10, u) + lift * u, z0 + kn, u > .985 ? 3 : r); }); });
    this.fill(this.tail, u => P(sin(t * 1.5 + u * 3) * 5 * u, 50 + sin(u * PI * .8) * 7 - u * u * 33, -26 - sin(u * PI * .62) * 15 - u * 3, 1.4 + 4.2 * sin(PI * pow(u, .8)) * (1 - u * .4)));
    this.mane.forEach((b, i) => { const v = i / 6, y = mix(56, hy + 5, v), z = mix(17, hz - 7, pow(v, 1.3)); this.fill(b, u => P(sway * v + sin(t * 2.2 + i + u * 4) * 3 * u, y + 3 + sin(u * PI) * 3 - u * 7, z - 7 - u * 14, 2.6 * pow(1 - u, .7))); });
    this.ears.forEach((b, i) => { const x = i ? 3.2 : -3.2; this.fill(b, u => P(x * (1 + u * .5) + sway, hy + 5 + u * 10, hz - 4 - u * 1.5, 2.1 * (1 - u))); }); this.eye = [-1, 1].map(q => { P(q * 5.4 + sway, hy - 2, hz + 3, 0); return this.at(B[0], B[1], B[2]); });
  }
  extra(e, t) {
    const s = this.sc, z = this.in, q = Q.yaw(this.yaw), c = this.c([2.2, .55, .16]); e.obj('box', this.at(0, 4.5 * s, z), q, [27 * s, 5 * s, 66 * s], c, 9, .2, this.gone); this.roll = t * .4 + z * .12; for (const x of [-1, 1]) for (const w of [-22, 22]) { const p = this.at(x * 16.5 * s, 7.5 * s, w * s + z), o = Q.mul(q, Q.mul(Q.axis([0, 0, 1], PI / 2), Q.yaw(this.roll))); e.obj('hoop', p, o, 7.5 * s, this.c([2.8, 1., .3]), 1, 0, this.gone); for (let i = 0; i < 3; i++) e.obj('box', p, Q.mul(o, Q.yaw(i * PI / 3)), [14 * s, .8, 1.1], c, 1, 0, this.gone); }
    for (const p of this.eye) { e.obj('ball', p, Q.id, 1.5 * s, this.c([5, 1.4, .3]), 1, 0, this.gone); this.glow(p, 22, HOT, .8); }
    /* the belly opens and what was inside runs to the computers around */
    const open = up((this.age - 4) / 2) * up(this.k) * (1 - this.fin), b = this.at(0, 32 * s, z); if (open > .01) { this.glow(b, 60, RED, open * .9); const L = this.d.list; for (let i = 0; i < 9; i++) { const h = L[(i * 5 + 3) % L.length], g = clamp(open * 1.5 - i * .05), P = []; for (let j = 0; j <= 14; j++) { const u = j / 14 * g; P.push([mix(b[0], h.x, u), mix(b[1], h.h * .7, u) + sin(u * PI) * 16 - sin(PI * pow(u, .5)) * 14, mix(b[2], h.z, u)]); } e.line(P, 1.5, this.c([2.6, .3, .12]), .85 * open, 3); } }
  }
}

/* 4. the quiet thief: a tall shape in a hood, and a file that is a trap */
class Ghost extends Titan {
  constructor(w) { super(w, 'thief', .12); this.col = [1.25, .16, 1.55]; this.top = 92; this.cloak = this.tube({ kind: 3, pts: 1500, ref: [0, 0, 1] }); this.hood = this.tube({ kind: 3, pts: 500, ref: [1, 0, 0] }); this.arm = [0, 1].map(() => this.tube({ kind: 3, pts: 200, ref: [0, 1, 0] })); this.fing = Array.from({ length: 4 }, () => this.tube({ kind: 2, pts: 40, ref: [0, 0, 1], col: [1.6, .3, 1.8] })); this.touch = 0; this.reach = 0; }
  pose(t) {
    const z = this.fin, k0 = up(this.k), k = k0 * (1 - .93 * z * z), a = (1 - k0) * 46, x0 = -a * .8 - 5, z0 = -a * .5, r = this.reach * (1 - z), F = this.file = [25, 27, 13]; this.x0 = x0; this.z0 = z0;
    this.fill(this.cloak, u => { const v = pow(u, .85); B[0] = x0 + sin(t * .7 + u * 3) * 3.4 * (1 - u) + r * 5 * u * u; B[1] = u * 63 * k + 1; B[2] = z0 + u * u * 6; B[3] = (mix(25, 12.5, v) + 1.6 * sin(u * 9 - t * 1.1) * (1 - u)) * (u > .9 ? mix(1, .5, (u - .9) / .1) : 1) * (1 + .45 * z); });
    const hx = x0 + r * 7, hy = 60 * k; this.fill(this.hood, u => { const w = u * 1.9; B[0] = hx + sin(w * .5) * -1; B[1] = hy + (u * 27 - (u > .8 ? (u - .8) * 14 : 0)) * (1 - .8 * z); B[2] = z0 + 5 + sin(w) * 4 - u * u * 9; B[3] = 12.6 * pow(sin(PI * clamp(.17 + u * .83)), .75); });
    const hand = [mix(x0 + 16, F[0] - 7, r), mix(35, F[1] + 3 + sin(t * 2) * .8, r) * (1 - .92 * z * z), mix(z0 + 14, F[2] + 1, r)]; this.fill(this.arm[0], u => { B[0] = mix(x0 + 8, hand[0], u); B[1] = mix(54 * k, hand[1], u) - sin(u * PI) * 6; B[2] = mix(z0 + 7, hand[2], u); B[3] = mix(6.2, 3.8, u) * (1 + .4 * sin(u * PI)); }); this.fill(this.arm[1], u => { B[0] = x0 - 9 - sin(u * PI) * 5 + u * 6; B[1] = mix(54 * k, 32 * (1 - .92 * z * z), u); B[2] = z0 + 5 + u * 14; B[3] = mix(6, 3.4, u) * (1 + .4 * sin(u * PI)); });
    this.fing.forEach((b, i) => this.fill(b, u => { B[0] = hand[0] + u * 8; B[1] = hand[1] + (1.5 - i) * 1.1 - u * u * 3 + sin(u * PI) * 2; B[2] = hand[2] + (i - 1.5) * 1.6; B[3] = 1.15 * (1 - u * .85); })); this.eyes = [-1, 1].map(s => this.at(hx + s * 3.7 + 1, hy + 13.5 * (1 - .8 * z), z0 + 23.4)); this.face = this.at(hx + .6, hy + 12 * (1 - .8 * z), z0 + 17);
  }
  extra(e, t) {
    e.obj('ball', this.face, Q.yaw(this.yaw), [8.2, 9.6 * (1 - .7 * this.fin), 6.6], [0, 0, 0], 1, 0, this.gone); const l = clamp(1 - this.end * 2.2); if (l > .01) for (const p of this.eyes) { e.obj('ball', p, Q.id, [1.5, .75 * l, .8], this.c([3.6, .8, 4.2]), 1, 0, this.gone); this.glow(p, 9, [1.8, .3, 2.2], .8 * l); }
  }
  /* the trap stands there all the time, also when nobody comes */
  always(e, t) { const p = this.at(25, 27, 13), g = 1 + this.touch * 2.4, b = this.at(25, 0, 13), q = Q.yaw(t * .7); e.obj('box', b, Q.yaw(this.yaw), [11, 17, 11], [1.6, .95, .25], 9, .2); e.obj('page', p, q, [9, 12, 9], [GOLD[0] * g * .7, GOLD[1] * g * .7, GOLD[2] * g * .7], 7, .4); e.dot(p[0], p[1], p[2], 34 + this.touch * 30, 1.6, 1., .35, .42 * g * (1 - .85 * (e.f0?.gold || 0))); /* one sun is enough in the last picture */ e.glass('ring', [p[0], 18, p[2]], Q.id, 11 + this.touch * 3 * (.5 + .5 * sin(t * 9)), GOLD, .5 * g, 7); }
}

/* 5. fake messages: a hook from the sky with a letter on it */
class Hook extends Titan {
  constructor(w) { super(w, 'phish', 0); this.col = [2.3, .20, .34]; this.top = 104; this.hook = this.tube({ kind: 4, pts: 900 }); this.barb = this.tube({ kind: 4, pts: 90 }); this.mail = Array.from({ length: 46 }, (_, i) => ({ s: (i * .618) % 1, a: i * 2.4, v: .10 + (i * 37 % 100) / 1400, r: 12 + i * 53 % 44, i })); }
  pose(t) {
    const k = up(this.k), z = this.end * this.end, dy = mix(170, 20, k) + sin(t * .55) * 5 - z * 62, sw = sin(t * .75) * .10 + z * .95, c = cos(sw), s = sin(sw), top = 104, P = (x, y, r) => { const q = y - top; B[0] = x * c - q * s; B[1] = top + x * s + q * c + dy; B[2] = 0; B[3] = r; }; this.P1 = P;
    this.fill(this.hook, u => { if (u < .52) P(-15, mix(92, 32, u / .52), 3.9); else { const a = PI + (u - .52) / .48 * PI * 1.22; P(cos(a) * 15, 32 + sin(a) * 15, 3.9 * (u > .86 ? pow((1 - u) / .14, .8) : 1)); } }); this.fill(this.barb, u => P(14.4 - u * 7.5, 38 - u * 5 + u * u * 1, 2 * (1 - u))); P(-15, 97, 0); this.eyeAt = this.at(B[0], B[1], B[2]); P(4, 34, 0); this.bait = this.at(B[0], B[1], B[2] - 8); this.sw = sw;
  }
  extra(e, t) {
    const E = this.eyeAt, c = this.c(this.col), k = up(this.k); e.obj('hoop', E, Q.axis([1, 0, 0], PI / 2), 6, c, 2, .4, this.gone); const up_ = this.end > .02 ? 30 + this.end * 330 : 0; if (up_ < 330) e.line([V.add(E, [0, up_, 0]), V.add(E, [sin(t * .4) * 4 * (up_ ? 0 : 1), 90 + up_ * .8, 0]), V.add(E, [0, 420, -40])], .9, this.c([2.4, .3, .4]), .9 * k * (1 - this.gone), 0);
    const b = Q.mul(Q.yaw(sin(t * .6) * .35), Q.axis([0, 0, 1], this.sw + sin(t * .9) * .05)); e.obj('letter', this.bait, b, [35, 23, 24], this.c([1.9, .42, .34]), 7, .2 + .2 * sin(t * 3), this.gone); this.glow(this.bait, 60, [1.6, .4, .3], .16);
    /* hundreds of letters fall on the houses around */
    const L = this.d.list; const T = this.clock(t, 5); if (this.gone < .6) for (const m of this.mail) { const u = fr(m.s + T * m.v), h = L[(((m.i * 7 + Math.floor(m.s + T * m.v) * 3) % L.length) + L.length) % L.length], f = ease(u), a = m.a + u * 5, r = m.r * (1 - f), p = [mix(this.d.x, h.x, f) + cos(a) * r, mix(150, h.h + 1, u) + sin(u * 20 + m.a) * 1.5, mix(this.d.z, h.z, f) + sin(a) * r], s = 5.2 * up(u * 8) * up((1 - u) * 12) * k * (1 - this.gone); if (s > .1) e.obj('letter', p, Q.mul(Q.yaw(a), Q.axis([1, 0, .4], sin(t * 2 + m.a) * .7)), [s, s * .66, s], this.c([2.2, .55, .45]), 7, .1); }
  }
}

/* 6. remote control: a hand over the towers, with a string to each of them */
class Hand extends Titan {
  constructor(w) { super(w, 'remote', -.10); this.col = [1.9, .14, .95]; this.top = 150; const T = (pts, kind = 2) => this.tube({ kind, pts, ref: [1, 0, 0] }); this.fore = T(900, 6); this.palm = [0, 1, 2, 3].map(() => T(340)); this.fing = [0, 1, 2, 3, 4].map(() => T(260)); this.tips = [0, 1, 2, 3, 4].map(() => [0, 0, 0]); this.pull = [0, 0, 0, 0, 0]; const L = this.d.list.filter(b => b.h > 16); this.dolls = [[-26, 6], [-10, 20], [8, 22], [25, 12], [30, -14]].map(([x, z]) => { const p = this.at(x, 0, z); let b = null; for (const h of L) { const q = Math.hypot(h.x - p[0], h.z - p[2]); if (!h.doll && (!b || q < b[0])) b = [q, h]; } b[1].doll = true; return b[1]; }); }
  pose(t) {
    const k = up(this.k), lose = this.fin, dy = mix(170, 0, k) + sin(t * .7) * 2.5 + lose * lose * 34, tilt = sin(t * .5) * 2; this.fill(this.fore, u => { B[0] = mix(14, 0, u) + sin(u * 3) * 2; B[1] = mix(262, 128, pow(u, .85)) + dy; B[2] = mix(-140, -22, u); B[3] = mix(13, 8.6, pow(u, .6)) * (u > .97 ? .8 : 1); });
    this.palm.forEach((b, i) => { const x = (i - 1.5) * 9.4; this.fill(b, u => { B[0] = mix(x * .36, x, up(u * 1.2)); B[1] = 128 - u * 5 + sin(u * PI) * 3.6 + dy + (i - 1.5) * tilt * .3; B[2] = mix(-24, 8, u); B[3] = 6.4 * (.72 + .36 * sin(u * PI * .9)) * (u > .96 ? .8 : 1); }); });
    this.fing.forEach((b, i) => { const th = i === 4, w = .5 + .5 * sin(t * 1.9 + i * 1.35), x0 = th ? 17 : (i - 1.5) * 9.4, L = (th ? 27 : [30, 36, 37, 31][i]) / SEG; this.pull[i] = w; let x = x0, y = (th ? 124 : 123) + dy, z = th ? -10 : 8; const sp = th ? .62 : (i - 1.5) * .10; this.fill(b, u => { const f = (.20 + u * (1.15 + .55 * w) + w * .20) * (1 - .8 * lose); B[0] = x; B[1] = y; B[2] = z; B[3] = (th ? 4.6 : 4.4) * (1 - u * .34) * (1 + .10 * pow(cos(u * PI * 3), 2)) * (u > .9 ? sqrt(Math.max(0, 1 - ((u - .9) / .1) ** 2)) : 1); x += sin(sp) * L; y -= sin(f) * L; z += cos(f) * cos(sp) * L; }); this.tips[i] = this.at(B[0], B[1], B[2]); });
  }
  extra(e, t) { const k = up(this.k * 1.6 - .6); this.dolls.forEach((b, i) => { const a = this.tips[i], h = [b.x, b.h + b.lift + 1, b.z], c = this.c([2.4, .3, 1.2]); const z = this.fin; if (z < .02) e.line([a, V.add(V.mix(a, h, .5), [sin(t * 3 + i) * .8, 0, 0]), h], .55, c, .95 * k * (1 - this.gone), 2.5); else if (z < .98) { /* two loose ends */ const m = .46 * (1 - z), w = sin(t * 9 + i) * 5 * z; e.line([a, V.add(V.mix(a, h, m * .5), [w, 0, 0]), V.add(V.mix(a, h, m), [-w, 0, 0])], .55, c, .95 * k, 0); e.line([h, V.add(V.mix(h, a, m * .5), [-w, 0, 0]), V.add(V.mix(h, a, m), [w * 1.6, -z * 8, 0])], .55, c, .95 * k, 0); if (z < .5) e.dot(...V.mix(a, h, .5), 16, 1.4, 2.2, 2.8, 1 - z * 2); } this.glow(a, 10, [2.2, .3, 1.2], .8); this.glow(h, 14, [2.2, .3, 1.2], .8 * k); }); }
  lift(i) { return up(this.k * 1.6 - .6) * (1 - pow(clamp(this.end * 1.8), 2)) * (1 - up(this.gone * 3)) * (2 + 9 * (1 - this.pull[i])); }
}

/* 7. the hidden program: roots under the city, and an eye that opens when VYREX looks */
class Eye extends Titan {
  constructor(w) { super(w, 'hidden'); this.col = [2.2, .10, .30]; this.top = 84; this.claw = Array.from({ length: 7 }, (_, i) => this.tube({ kind: 0, pts: 260, ref: [-sin(i / 7 * TAU), 0, cos(i / 7 * TAU)] })); this.root = Array.from({ length: 9 }, () => this.tube({ kind: 5, pts: 200, ref: [0, 1, 0] })); this.wide = 0; }
  pose(t) {
    const k = up(this.k), w = this.wide * (1 - this.fin), out = mix(.22, 1, w) * k * (1 - .6 * this.fin); this.claw.forEach((b, i) => { const a = i / 7 * TAU + .2, c = cos(a), s = sin(a), op = mix(-10, 9, w) + 2.5 * sin(t * 1.1 + i); this.fill(b, u => { const r = 25 + sin(u * PI * .9) * (7 + w * 6) + u * u * op - u * 8; B[0] = c * r; B[1] = -6 + u * 78 * out; B[2] = s * r; B[3] = 4.9 * pow(1 - u, .62) * (.6 + .4 * out); }); });
    this.root.forEach((b, i) => { const a0 = i / 9 * TAU + sin(i * 7) * .2, len = (44 + (i * 29 % 30)) * mix(.5, 1, w) * k; this.fill(b, u => { const a = a0 + sin(u * 4.6 + i * 2) * .34 * u, r = 22 + u * len; B[0] = cos(a) * r; B[1] = .6 + abs(sin(u * 8 + i)) * 2.6 * (1 - u) + w * 1.2; B[2] = sin(a) * r; B[3] = 3.0 * pow(1 - u, .8) + .1; }); }); this.y = mix(-24, 41, out) + sin(t * .9) * 1.4 * w;
  }
  extra(e, t) { this.w.crack(this.d.x, this.d.z, 62, up(this.k) * (.25 + .75 * this.wide) * (1 - this.fin) * (1 - this.gone), this.c([1.5, .12, .22])); const p = this.at(0, this.y, 0), w = this.wide * (1 - this.fin), a = sin(t * .55) * .55 + sin(t * 1.7) * .12, b = .18 + sin(t * .8) * .16, bl = Math.min(clamp(abs(sin(t * .27 + 1)) * 14, .06, 1), 1 - .94 * this.fin); e.obj('ball', p, Q.mul(Q.yaw(this.yaw + a * mix(.2, 1, w)), Q.axis([1, 0, 0], b)), [18.5, 18.5 * mix(.7, 1, bl), 18.5], this.c([2.4, .16, .24]), 4, sin(t * .6), this.gone); this.glow(p, 78, [2.2, .2, .2], .25 + .4 * w); }
}

/* 8. stolen power: a machine that eats the electricity of its neighbours */
class Reactor extends Titan {
  constructor(w) { super(w, 'miner'); this.col = [2.4, 1.0, .16]; this.top = 116; this.near = this.d.list.slice(1, 9); this.coin = Array.from({ length: 30 }, (_, i) => ({ s: i * .618 % 1, a: i * 2.4, v: .13 + (i * 31 % 100) / 1300 })); }
  extra(e, t) {
    const z = this.fin, T = this.clock(t), k = up(this.k), y = 66, p = [this.d.x, mix(20, y, k), this.d.z], beat = .5 + .5 * sin(t * 4.2), c = this.c(this.col, .6); e.obj('ball', p, Q.axis([.3, 1, .2], t), (15 + beat * .9) * k * (1 - .82 * z), this.c([2.6, .95, .14], .7 + beat * .4), 11, beat * .35, this.gone); this.w.crack(this.d.x, this.d.z, 50, k * (.75 + .25 * beat) * (1 - z) * (1 - this.gone), this.c([1.7, .62, .10])); this.glow(p, 124 + beat * 14, [2.4, .85, .16], .26); this.glow(p, 52, [3, 1.2, .3], .22);
    for (const [r, ax, v, s] of [[38, [1, .2, 0], .9, 'hoop'], [31, [.2, .3, 1], -1.25, 'hoop'], [24, [1, 0, 1], 1.7, 'hoop'], [45, [.1, 1, .25], .35, 'ring']]) e.obj(s, p, Q.mul(Q.axis(ax, T * v), Q.axis([0, 0, 1], .5)), r * k * (1 + .35 * z), this.c(this.col), 12, .25, this.gone, r);
    for (const m of this.coin) { const u = fr(m.s + T * m.v), a = m.a + u * 2.2, r = 12 + u * 44, q = [p[0] + cos(a) * r, p[1] + 44 * u - 104 * u * u, p[2] + sin(a) * r], s = 4.3 * up(u * 6) * up((1 - u) * 8) * k * (1 - z * .7); e.obj('coin', q, Q.mul(Q.axis([1, 0, .3], t * 3 + m.a), Q.yaw(t)), s, this.c([1.7, .8, .16]), 5, .2, this.gone); }
    /* power runs from the neighbours into the machine */
    if (this.gone <= .02) this.near.forEach((b, i) => { const a = [b.x, b.h, b.z], P = []; for (let j = 0; j <= 14; j++) { const u = j / 14, g = sin(u * PI); P.push([mix(a[0], p[0], u) + wob(t * 5 + i, u * 19) * 2.2 * g, mix(a[1], p[1], u) + g * 9 + wob(t * 6, u * 23 + i) * 2.2 * g, mix(a[2], p[2], u)]); } if (z > .05) P.reverse(); e.line(P, 1.5 + z, this.c([2.6, 1.5, .5]), .8 * k, 2.5); this.glow(a, 20, [2.4, 1.2, .3], .6); });
  }
}

/* 9. data theft: a whirl over the hospital that takes every record */
class Whirl extends Titan {
  constructor(w) { super(w, 'data', 0); this.col = [2.2, .20, .62]; this.top = 136; }
  extra(e, t) { const z = this.fin, k = up(this.k) * (1 - z * z * z), y = 118, p = [this.d.x, y, this.d.z], h = this.d.hero.h, T = this.clock(t, 6); e.cloud({ kind: 1, c: [this.d.x, h, this.d.z, 1], par: [9, 35, y - h, T], col: [...V.mix(this.col, [.16, 1.1, 1.75], this.tame), k], g: [0, 0, 1.5 + z * .5], n: 12000 }); e.obj('ball', p, Q.id, 12.5 * k * (1 - z), [0, 0, 0], 3, 0, this.gone); e.glass('disc', p, Q.mul(Q.axis([0, 0, 1], -.22), Q.axis([1, 0, 0], .594)), 41 * k * (1 - .8 * z), this.c(this.col), .85 * (1 - z), 6); this.glow(p, 110, this.col, .16); this.glow([this.d.x, h + 3, this.d.z], 50 + z * 60, [.5, .9, 1.5], .25 * (1 - this.tame) + z * .5); }
}

/* 10. the hacked website: a face over the screen of the building */
class Skull extends Titan {
  constructor(w) { super(w, 'web'); this.col = [2.4, .24, .16]; this.top = 146; this.shape = VC.Figures.skull(44); this.turnTo = 0; }
  /* it looks at whoever comes near */
  pose() { const p = this.w.eye ? VC.flat(this.w.eye) : [0, 0, 700], a = Math.atan2(p[0] - this.d.x, p[2] - this.d.z), d = Math.atan2(sin(a - this.turnTo), cos(a - this.turnTo)); this.turnTo += d * .05; }
  extra(e, t) { const h = this.d.hero.h, k = up(this.k), y = h + 63 + sin(t * .8) * 2, z = this.end, j = pow(.5 + .5 * sin(t * 1.1), 3) * (.5 + .5 * abs(sin(t * 7))) * (1 - z); e.cloud({ kind: 0, c: [this.d.x, y, this.d.z, 44], par: [j, this.tame ? 0 : .8, this.turnTo + sin(t * .45) * .28, z], col: [...V.mix(this.col, [.16, 1.1, 1.75], this.tame), this.k], g: [this.gone, 0, 1.55], shape: this.shape }); e.obj('ball', [this.d.x, y + 6, this.d.z], Q.yaw(this.turnTo), [27 * k, 30 * k, 24 * k], [.0, .0, .0], 1, 0, z > .04 ? 1 : 0); this.glow([this.d.x, y, this.d.z + 12], 130, this.col, .08); if (z > .5 && z < 1) e.dot(this.d.x, y, this.d.z, 60 * (1 - z) * 2 + 20, .8, 1.8, 2.6, 1); if (z < .1) for (const s of [-1, 1]) this.glow(V.add([this.d.x, y + 1, this.d.z], Q.turn(Q.yaw(this.turnTo + sin(t * .45) * .28), [s * 15.2, -1, 33])), 11, [2.6, .7, .15], .5);
    e.glass('band', [this.d.x, h + 5, this.d.z], Q.yaw(0), [40 * k, 13, 40 * k], this.c([2.6, .22, .14]), .95 * k, 2, 0, 5, 1); e.glass('cone', [this.d.x, h, this.d.z], Q.id, [26, 44 * k, 26], this.c([1.6, .16, .10]), .7 * k, 3); }
}

/* 11. deleted traces: a wall of light goes through the houses and what it touches turns to dust */
class Eraser extends Titan {
  constructor(w) { super(w, 'wipe', 0); this.col = [1.75, 1.45, 1.35]; this.top = 92; this.page = Array.from({ length: 30 }, (_, i) => ({ s: i * .618 % 1, a: i * 2.4, v: .06 + (i * 43 % 100) / 1800, r: 14 + i * 29 % 32 })); this.x = 0; }
  extra(e, t) {
    const z = this.fin, T = this.clock(t, 6), k = up(this.k), D = this.d; if (!z) this.x = this.x0 = sin(this.age * .42 - 1.2) * 40; else this.x = mix(this.x0, this.x0 > 0 ? -48 : 48, z); e.glass('wall', [D.x + this.x, 0, D.z], Q.yaw(PI / 4), [84, 62 * k, 1], this.c(this.col), .95 * k * (1 - this.gone), 4); this.glow([D.x + this.x, 4, D.z], 70, this.col, .25); e.cloud({ kind: 2, c: [D.x, 4, D.z, 1], par: [40, 1, 74, 4], col: [...V.mix(this.col, [.16, 1.1, 1.75], this.tame), k], g: [this.gone, 0, 1.25], n: 5000 });
    for (const m of this.page) { const u = fr(m.s + T * m.v), a = m.a + u * 7 + T * .15, r = m.r * (1 - .55 * u) + 5, s = 5.6 * up(u * 6) * up((1 - u) * 5) * k; e.obj('page', [D.x + cos(a) * r, 10 + u * 66, D.z + sin(a) * r], Q.mul(Q.yaw(-a), Q.axis([1, .3, .2], t * 1.4 + m.a)), [s, s * 1.36, s], this.c([1.6, 1.25, 1.1]), 7, .1, this.gone + u * u * .7); }
  }
}

/* 12. password guessing: a stream of keys against one lock */
class Keys extends Titan {
  constructor(w) { super(w, 'guess', -.16); this.col = [2.4, .24, .12]; this.lamp = .1; this.top = 88; this.key = Array.from({ length: 96 }, (_, i) => ({ s: i * .618 % 1, a: i * 2.4, v: .15 + (i * 23 % 100) / 1500, r: .35 + (i * 41 % 100) / 150, was: 0 })); this.shake = 0; this.open = 0; }
  extra(e, t) {
    const T = this.clock(t, 0), D = this.d, k = up(this.k), y = 43, H = this.at(0, y + 2, 9), from = this.at(196, 104, 62), S = this.shake *= .9; for (const m of this.key) { const u = fr(m.s + T * m.v); if (u < m.was && this.k > .5 && this.gone <= 0) { this.shake = Math.min(1, this.shake + .16); this.w.puff(H, 3, [2.6, .7, .2], 26, .6); } m.was = u; const f = pow(u, 1.25), o = sin(u * PI), P = q => [mix(from[0], H[0], q) + cos(m.a + q * 4) * 26 * m.r * sin(q * PI), mix(from[1], H[1], q) + sin(m.a + q * 4) * 24 * m.r * sin(q * PI) + sin(q * PI) * 26, mix(from[2], H[2], q) + sin(m.a * 2) * 16 * m.r * sin(q * PI)], p = P(f), n = P(Math.min(1, f + .02)), s = 11.5 * up(u * 7) * k; if (this.end > 0) p[1] = Math.max(2.5, p[1] - 90 * this.end * this.end * (1 + m.r)); if (this.gone < 1 && s > .1) e.obj('key', p, Q.mul(Q.up(V.sub(p, n)), Q.yaw(t * 4 + m.a)), s, this.c([2.6, .34, .14]), 2, .5, this.gone); }
    this.glow(H, 34, HOT, .22 + S * .5);
  }
  /* the lock belongs to the city: it is always there */
  always(e, t) { const S = this.shake, b = 1 - clamp(this.k) * (1 - this.tame), c = V.mix([2.0, .30, .16], [.22, 1.1, 1.8], b); e.obj('lock', this.at(sin(t * 47) * S * 1.4, 41 + sin(t * 53) * S, 0), Q.mul(Q.yaw(this.yaw), Q.axis([0, 0, 1], sin(t * 41) * S * .05)), 50, c, 8, .25 + S * .8); }
}

/* the two people who decide, as tall as the houses: a dark body, and threads of light that flow along it. They stand
   like people do, with the weight on one leg. arm: 0 hangs down, 1 raised for a yes, with an open hand.
   Gold while they think, blue after their yes; then their light flies into the tower, and the tower acts */
const NJ = 52;
class Person extends Titan {
  constructor(w, side) {
    super(w, 'ransom', 0); this.d = { x: 0, z: 0, r: 20 }; this.side = side; this.lean = this.tilt = 0; this.size = 1; this.top = 88; this.col = [2.0, 1.25, .40]; this.arm = 0; this.here = this.yes = this.off = 0; this.rise = 0; this.J = new Float32Array(NJ * 4); this.aside = 0; this.palm = [0, 0, 0];
    /* the body itself is drawn in one piece (FS_MAN in gl.js); these six carry the dust of light that flows over it */
    const T = (pts, flat = 1) => Object.assign(this.tube({ kind: 7, pts, ref: [1, 0, 0] }), { flat }); this.trunk = T(620, .66); this.skull = T(200, 1.2); this.leg = [T(330), T(330)]; this.arms = [T(210), T(210)];
  }
  /* aside: where the attacker stands, seen from this person: -1 left, 1 right */
  stand(x, z, size, look = [0, 0], aside = 0, base = 0) { this.base = base; /* on a floor in the sky the map is wider than the ground below it */ this.thin = 1 / (1 + base / VC.PLANET.R); this.d.x = x; this.d.z = z; this.size = size; this.dust = Math.min(1, size); this.aside = aside; this.setYaw(Math.atan2(look[0] - x, look[1] - z)); this.here = 1; this.yes = this.off = this.k = this.gone = this.tame = this.arm = this.end = 0; }
  step(dt) { const go = (a, b, r) => a + (b - a) * (1 - Math.exp(-r * dt)); this.age += dt; if (this.here) this.k = Math.min(1, this.k + dt * .85); this.arm = go(this.arm, this.yes, 3.6); this.tame = go(this.tame, this.yes ? 1 : 0, 5); if (this.off && this.gone < 1) { this.gone = Math.min(1, this.gone + dt * .55); if (this.gone >= 1) { this.k = 0; this.here = this.off = 0; } } }
  pose(t) {
    const s = this.size, m = this.side ? 1 : -1, w = this.side ? .93 : 1, br = sin(t * 1.15 + this.side * 2), sw = sin(t * .43 + this.side * 1.7) * .5, qf = up(this.arm * 1.25), qu = up((this.arm - .08) / .90), { add, mul, norm, cross } = V, J = this.J, set = (i, p, r = 0) => { i *= 4; J[i] = p[0]; J[i + 1] = p[1]; J[i + 2] = p[2]; J[i + 3] = r; }, P = (p, r) => { B[0] = p[0] * s; B[1] = p[1] * s; B[2] = p[2] * s; B[3] = r * s; };
    this.rise = up(this.k) * 116 * s; const hx = -m * 1.3 + sw * .35, cx = sw * .8 - m * .25, tilt = m * (.05 + qu * .06);
    /* hips and chest lean against each other, as they do when the weight is on one leg */
    set(0, [hx - 2.9, 45.2 - m * .5, 0], 5.0 * w); set(1, [hx + 2.9, 45.2 + m * .5 * -1, 0], 5.0 * w); set(2, [hx, 48, .2], 6.1 * w); set(3, [cx, 60, .6], (6.7 + br * .06) * w); for (const x of [-1, 1]) { set(4.5 + x * .5, [cx + x * 3.0, 63.2 + x * tilt * 3 + br * .14, .2], (5.9 + br * .07) * w); set(6.5 + x * .5, [cx + x * 7.3 * w, 67.9 + x * tilt * 7.3 + br * .18, -.5], 2.75); }
    set(8, [cx, 70.2 + br * .16, -.6], 3.75); set(9, [cx - m * .3, 75.2 + br * .16, .3]);
    /* the head: first it looks at the attacker, with the yes at the tower */
    const a = this.aside * .62 * (1 - qf) + sin(t * .61 + this.side) * .06; this.hd = [a, -.10 * qf + .03 * sin(t * .8 + this.side * 3)];
    for (const x of [-1, 1]) { const free = x === m, o = x < 0 ? 10 : 15, hip = [x * 3.9 + hx, free ? 44.0 : 45.2, 0], knee = free ? [m * 6.0 + hx * .4, 24.4, 3.4] : [-m * 4.1 + hx * .7, 24.9, .5], ank = free ? [m * 7.2, 4.4, .6] : [-m * 3.9, 4.4, -1.0], f = free ? [m * .36, 0, .93] : [-m * .13, 0, .99]; set(o, hip, 4.6); set(o + 1, knee, 3.35); set(o + 2, ank, 2.55); set(o + 3, [ank[0] - f[0] * 1.7, 1.75, ank[2] - f[2] * 1.7], 1.75); set(o + 4, [ank[0] + f[0] * 6.4, 1.35, ank[2] + f[2] * 6.4], 1.35); this.fill(this.leg[x < 0 ? 0 : 1], u => { const v = u < .5 ? u * 2 : u * 2 - 1; P(u < .5 ? V.mix(ank, knee, v) : V.mix(knee, hip, v), u < .5 ? mix(2.5, 3.4, v) : mix(3.4, 4.8, v)); }); }
    for (const x of [-1, 1]) {
      const r = x === m, f = r ? qf : 0, o = r ? qu : 0, n0 = r ? 20 : 36, S = [cx + x * 8.1 * w, 67.6 + x * tilt * 8 + o * 1.7 + br * .18, -.5], dir = (el, az) => [x * cos(el) * cos(az), sin(el), cos(el) * sin(az)], D1 = dir(mix(-1.36 + br * .012, .62, o), mix(-.25, .40, o)), D2 = dir(mix(-1.25, 1.40, f), mix(1.75, .35, f)), E = add(S, mul(D1, 14.6)), H = add(E, mul(D2, 12.8)); set(n0, S, 3.05); set(n0 + 1, E, 2.45); set(n0 + 2, H, 1.95);
      this.fill(this.arms[x < 0 ? 0 : 1], u => { const v = u < .5 ? u * 2 : u * 2 - 1; P(u < .5 ? V.mix(S, E, v) : V.mix(E, H, v), mix(3, 2, u)); });
      /* the hand: which way it points, where its thumb is, and what its palm looks at */
      const h = norm(V.mix(add(D2, [0, -.25, 0]), [x * .10, 1, .05], f)), th = norm(V.mix([-x * .25, 0, 1], [-x, .05, .10], f)), tm = norm(add(th, mul(h, -V.dot(th, h)))), n = mul(cross(tm, h), x), z = 1.16, W = add(H, mul(h, .9)), at = (A, C, D = 0) => [0, 1, 2].map(j => W[j] + (h[j] * A + tm[j] * C + n[j] * D) * z), curl = mix(1, .14, f), q = n0 + 3;
      set(q, W, 1.05); set(q + 1, at(4.7, 1.7), .98); set(q + 2, at(4.4, -1.75), .88);
      /* fingers: a joint in the middle, more bent when the hand hangs */
      [[1.95, 1.9, .15], [2.2, 2.05, .04], [2.05, 1.9, -.07], [1.6, 1.55, -.21]].forEach(([l1, l2, sp], j) => { const c0 = mix(1.7, -1.75, j / 3), g = sp * mix(.25, 1, f), b1 = curl * (.42 + j * .07), b2 = b1 + curl * .62, A = 4.65 - j * .08; const M = [A + cos(b1) * l1 * 1.12, c0 + g * l1, sin(b1) * l1], T_ = [M[0] + cos(b2) * l2 * 1.12, M[1] + g * l2, M[2] + sin(b2) * l2]; set(q + 9 + j, at(...M)); set(q + 3 + j, at(...T_), .52); });
      set(q + 8, at(1.1, 1.0, .2), 1.05); set(q + 7, at(3.9 + f * .2, 2.5 + f * 1.5, .9 - f * .5), .62); if (r) { P(at(6, 0, .8), 0); this.palm = this.at(B[0], B[1], B[2]); }
    }
    this.fill(this.trunk, u => P([mix(hx, cx, up(u)), 41 + u * 31, 0], u < .12 ? 7.4 : u < .45 ? mix(7.4, 6.4, (u - .12) / .33) : u < .85 ? mix(6.4, 8.6, (u - .45) / .4) : mix(8.6, 3, (u - .85) / .15))); this.fill(this.skull, u => P([cx, 77 + u * 11.6, .5], 4.1 * pow(sin(PI * clamp(.10 + u * .86)), .6)));
  }
  extra(e, t) {
    const s = this.size, a = clamp(this.k * 2) * (1 - this.gone), c = this.c([1.8, 1.1, .35]), u = this.k, b = this.tame; const y0 = this.base || 0; e.men.push({ base: y0, at: [this.d.x, this.d.z, s, this.yaw], mv: [this.rise / s, this.gone, this.side, b], mc: [...V.mix(this.col, [.16, 1.1, 1.75], b), 1], hd: this.hd, j: this.J });
    e.glass('ring', [this.d.x, y0 + 1.2 * s, this.d.z], Q.id, 15 * s, c, .45 * a, 7); e.glass('thin', [this.d.x, y0 + 1.2 * s, this.d.z], Q.id, 19 * s, c, .4 * a, 5, 0, 0, this.side * .3); e.dot(this.d.x, y0 + 48 * s, this.d.z, 120 * s, c[0], c[1], c[2], .08); if (u < 1) e.glass('ring', [this.d.x, y0 + this.rise, this.d.z], Q.id, 13 * s * (1 - u * .5), c, .8 * sin(PI * u), 7);
    /* the yes: light in the raised hand, and from there to the tower */
    const y = up(this.arm); if (y > .02) { this.glow(this.palm, 24 * s, [2, 1.3, .4], y * .6); if (y0) return; const L = []; for (let i = 0; i <= 20; i++) { const u = i / 20 * y, p = V.mix(this.palm, [0, 152, 0], u); p[1] += sin(PI * u) * 26; L.push(p); } e.line(L, 1.5, [.35, 1.35, 2.1], .85 * a, 3); }
  }
}
VC.Person = Person;
VC.Titans = { ransom: Kraken, worm: Worm, trojan: Horse, thief: Ghost, phish: Hook, remote: Hand, hidden: Eye, miner: Reactor, data: Whirl, web: Skull, wipe: Eraser, guess: Keys };
})();
