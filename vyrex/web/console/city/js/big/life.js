/* VYREX City: the light of the day and the traffic. */
'use strict';
(() => {
const { clamp, mix, ease, V, BIG } = VC, RAD = Math.PI / 180;

/* the day in steps: hour, sun height and direction in degrees (90 is east), sunlight, light of the sky,
   colour at the horizon and above, glow around the sun, how dark it is, how many windows are lit,
   exposure of the camera, and mist. At night the light comes from the moon. */
const M = [28, 318], DAY = [
  [0, ...M, [.036, .048, .072], [.040, .052, .084], [.040, .046, .066], [.0050, .0102, .0255], [0, 0, 0], 1, .20, 2.65, .0002],
  [4, ...M, [.034, .046, .072], [.040, .053, .088], [.042, .050, .072], [.0056, .0115, .0285], [0, 0, 0], 1, .14, 2.65, .0006],
  [5.1, -4, 74, [0, 0, 0], [.068, .090, .145], [.16, .165, .21], [.020, .040, .100], [.75, .32, .16], .85, .20, 2.2, .0008],
  [5.9, 2, 78, [1.0, .46, .22], [.15, .18, .26], [.40, .33, .31], [.055, .120, .28], [2.2, .90, .34], .30, .24, 1.28, .0004],
  [6.8, 10, 84, [2.5, 1.50, .84], [.26, .31, .41], [.58, .55, .53], [.100, .205, .44], [2.0, 1.10, .54], .06, .18, 1.08, .0003],
  [8.5, 27, 102, [4.0, 3.15, 2.28], [.34, .43, .57], [.62, .71, .80], [.115, .260, .54], [.95, .80, .62], 0, .10, 1.02, .0004],
  [12, 54, 176, [4.1, 3.72, 3.22], [.40, .51, .67], [.62, .75, .88], [.105, .250, .56], [.75, .70, .64], 0, .10, .94, .0002],
  [16, 30, 244, [4.0, 3.18, 2.28], [.35, .44, .58], [.63, .72, .80], [.115, .250, .53], [1.0, .82, .60], 0, .14, .94, .0003],
  [17.6, 9, 270, [2.9, 1.62, .82], [.27, .32, .44], [.66, .57, .48], [.115, .215, .44], [2.0, 1.12, .54], .05, .22, 1.12, .0004],
  [18.5, 1.5, 281, [1.25, .50, .21], [.140, .165, .255], [.44, .34, .31], [.055, .100, .225], [2.1, .85, .33], .42, .40, 1.55, .0005],
  [19.2, -3, 288, [0, 0, 0], [.074, .100, .168], [.135, .142, .195], [.021, .042, .102], [.60, .24, .12], .82, .48, 2.1, .0004],
  [20.5, ...M, [.036, .048, .072], [.042, .055, .090], [.046, .050, .070], [.0056, .0112, .0275], [0, 0, 0], 1, .42, 2.5, .0003],
  [23, ...M, [.036, .048, .072], [.040, .053, .086], [.042, .047, .067], [.0052, .0105, .0260], [0, 0, 0], 1, .28, 2.6, .0002],
  [24, ...M, [.036, .048, .072], [.040, .052, .084], [.040, .046, .066], [.0050, .0102, .0255], [0, 0, 0], 1, .20, 2.65, .0002]];
VC.sky = (hour, o = {}) => {
  const h = ((hour % 24) + 24) % 24; let i = 0; while (i < DAY.length - 2 && DAY[i + 1][0] <= h) i++; const a = DAY[i], b = DAY[i + 1], u = clamp((h - a[0]) / (b[0] - a[0])), s = ease(u), N = k => mix(a[k], b[k], s), T = k => V.mix(a[k], b[k], s);
  /* sun and moon change places while both are dark */
  let el, az; if (a[1] === M[0] && b[1] === M[0]) [el, az] = M; else if (a[1] === M[0]) [el, az] = [b[1], b[2]]; else if (b[1] === M[0]) [el, az] = M; else { el = N(1); az = N(2); }
  const day = Math.min(1, Math.max(...T(3)) / .1), k = o.cloud || 0, st = o.storm || 0, e = Math.max(el, 2.5) * RAD, z = az * RAD, sun = V.norm([Math.sin(z) * Math.cos(e), Math.sin(e), -Math.cos(z) * Math.cos(e)]), grey = c => { const l = (c[0] + c[1] + c[2]) / 3; return [l * .94, l, l * 1.06]; };
  let sunc = T(3), amb = T(4), hz = T(5), zn = T(6), glow = T(7); if (a[1] === M[0] && b[1] !== M[0]) sunc = V.mul(b[3], s); const night = N(8), c = Math.max(k, st * .9); sunc = V.mul(sunc, 1 - .88 * c); glow = V.mul(glow, 1 - .8 * c); amb = V.mix(amb, V.mul(grey(amb), .92 - .12 * st), c * .8); hz = V.mix(hz, V.mul(grey(hz), .74 - .22 * st), c); zn = V.mix(zn, V.mul(grey(hz), .85), c * .85);
  return { sun, sunc, amb, hz, zn, glow, night, lit: Math.min(.8, N(9) + .30 * c * (1 - night)), exp: N(10) * (1 + .22 * c * (1 - night) - .10 * c * night), fog: .00016 + .00030 * (o.fog || 0) + .00020 * (o.rain || 0) * (1 - .65 * night) + .00006 * c, mist: N(11) * .6 + .0022 * (o.fog || 0) + .0004 * (o.rain || 0) * (1 - .8 * night), wet: o.rain > .02 ? Math.min(1, o.rain * 1.6) : (o.wet || 0), rain: o.rain || 0, storm: st, cloud: clamp(.24 - .16 * night + (.76 + .16 * night) * c), day };
};

/* ---- traffic: every car follows a way, keeps its distance and stops at a red light ---- */
const PAINT = [[.62, .62, .60], [.62, .62, .60], [.66, .66, .65], [.34, .35, .36], [.34, .35, .36], [.10, .10, .11], [.020, .021, .024], [.020, .021, .024], [.030, .055, .13], [.24, .022, .018], [.38, .33, .25]];
VC.PAINT = PAINT;
/* a way as points two metres apart, with round corners: [x, z, direction] */
function way(P, r = 8) { const Q = [P[0]]; for (let i = 1; i < P.length - 1; i++) { const a = V.norm([P[i - 1][0] - P[i][0], 0, P[i - 1][1] - P[i][1]]), b = V.norm([P[i + 1][0] - P[i][0], 0, P[i + 1][1] - P[i][1]]); for (let k = 0; k <= 6; k++) { const u = k / 6, w = [(1 - u) * (1 - u), 2 * u * (1 - u), u * u]; Q.push([w[0] * (P[i][0] + a[0] * r) + w[1] * P[i][0] + w[2] * (P[i][0] + b[0] * r), w[0] * (P[i][1] + a[2] * r) + w[1] * P[i][1] + w[2] * (P[i][1] + b[2] * r)]); } } Q.push(P[P.length - 1]);
  const S = []; let left = 0; for (let i = 1; i < Q.length; i++) { const [x0, z0] = Q[i - 1], [x1, z1] = Q[i], L = Math.hypot(x1 - x0, z1 - z0); let d = left; for (; d < L; d += 2) S.push([x0 + (x1 - x0) * d / L, z0 + (z1 - z0) * d / L]); left = d - L; } const n = S.length, o = new Float32Array(n * 3); for (let i = 0; i < n; i++) { const a = S[Math.max(0, i - 1)], b = S[Math.min(n - 1, i + 1)]; o[i * 3] = S[i][0]; o[i * 3 + 1] = S[i][1]; o[i * 3 + 2] = Math.atan2(b[0] - a[0], b[1] - a[1]); } return { o, n, len: (n - 1) * 2 }; }
const at = (w, s) => { const f = clamp(s / 2, 0, w.n - 1.001), i = Math.floor(f), u = f - i, o = w.o, k = i * 3; let d = o[k + 5] - o[k + 2]; if (d > 3.2) d -= 6.2832; if (d < -3.2) d += 6.2832; return [o[k] + (o[k + 3] - o[k]) * u, o[k + 1] + (o[k + 4] - o[k + 1]) * u, o[k + 2] + d * u]; };
VC.way = way; VC.wayAt = at; const deck = z => z > BIG.BR0 && z < BIG.BR0 + BIG.BRL ? VC.bridgeY(z) : 0; VC.deck = deck;

VC.Life = class {
  constructor(w) { this.w = w; const r = this.rnd = VC.rng(31); this.ways = []; this.t = 0; this.busy = 1; this.closed = false; this.away = false; this.horde = [];
    const add = (P, gap, tag = '') => { const W = way(P), cars = []; let s = r() * 30; while (s < W.len - 10) { cars.push({ s, v: 9, v0: 10.5 + r() * 4, col: PAINT[Math.floor(r() * PAINT.length)], rank: r(), on: true, brake: 0 }); s += gap * (.45 + r() * 1.3); } const stops = []; for (let i = 0; i < W.n - 1; i++) { const x = W.o[i * 3], z = W.o[i * 3 + 1], x2 = W.o[i * 3 + 3], z2 = W.o[i * 3 + 4]; if (Math.abs(z2 - z) > 1.5 && z < 470) { const d = Math.sign(z2 - z), q = z + d * 14, q2 = z2 + d * 14, k = Math.floor((q - 55) / 110 + (d > 0 ? 0 : 0)), k2 = Math.floor((q2 - 55) / 110); if (k !== k2) stops.push([i * 2, Math.round(x / 110), Math.max(k, k2), 0]); } else if (Math.abs(x2 - x) > 1.5) { const d = Math.sign(x2 - x), q = x + d * 14, q2 = x2 + d * 14, k = Math.floor(q / 110), k2 = Math.floor(q2 / 110); if (k !== k2) stops.push([i * 2, Math.max(k, k2), Math.round((z - 55) / 110), 1]); } } this.ways.push({ W, cars, stops, tag }); };
    const A = 1500, o = 2.4; for (let i = -6; i <= 6; i++) { const x = i * 110; if (Math.abs(x) > 200) { add([[x - o, 486], [x - o, -A]], 62); add([[x + o, -A], [x + o, 486]], 62); } }
    for (let j = -7; j <= 4; j++) { const z = 55 + j * 110; if (Math.abs(z) < 60) { for (const e of [-1, 1]) { add([[e * A, z + e * o], [e * 222.4, z + e * o], [e * 222.4, e * A]], 170); } continue; } add([[A, z + o], [-A, z + o]], z === 165 ? 120 : 58); add([[-A, z - o], [A, z - o]], 58); }
    for (const l of [5.4, 10]) { add([[-l, 2400], [-l, 165 + (l > 6 ? 5.6 : o)], [-A, 165 + (l > 6 ? 5.6 : o)]], 46, 'in'); add([[A, 165 + (l > 6 ? 5.6 : o)], [l, 165 + (l > 6 ? 5.6 : o)], [l, 2400]], 46, 'out'); }
    /* parked cars */
    this.parked = []; for (let i = -6; i <= 6; i++) for (let k = -46; k <= 32; k++) { const z = k * 14.5, x = i * 110; if (Math.abs((((z + 55) % 110) + 110) % 110 - 0) < 0 || x === 0 || (Math.abs(x) < 215 && Math.abs(z) < 172)) continue; const m = Math.abs((((z - 55) % 110) + 165) % 110 - 55); if (m < 20 || z > 474) continue; for (const e of [-1, 1]) if (r() < .42) this.parked.push([x + e * 5.7, z + r() * 3, e > 0 ? 0 : Math.PI, PAINT[Math.floor(r() * PAINT.length)]]); }
    for (let j = -6; j <= 4; j++) for (let k = -44; k <= 44; k++) { const x = k * 14.5, z = 55 + j * 110, m = Math.abs((((x) % 110) + 165) % 110 - 55); if (m < 22 || (Math.abs(x) < 215 && Math.abs(z) < 172)) continue; for (const e of [-1, 1]) if (r() < .38) this.parked.push([x + r() * 3, z + e * 5.7, e > 0 ? -Math.PI / 2 : Math.PI / 2, PAINT[Math.floor(r() * PAINT.length)]]); }
  }
  /* people walk round the blocks and through the park; fewer at night and in the rain */
  crowd() { const r = this.rnd, C = [[.30, .30, .31], [.06, .07, .09], [.45, .43, .40], [.10, .13, .20], [.28, .08, .07], [.50, .48, .44], [.12, .15, .11], [.03, .03, .035]]; this.men = []; for (let i = -5; i <= 4; i++) for (let j = -4; j <= 4; j++) { const x = 55 + i * 110, z = j * 110; if (Math.abs(x) < 215 && Math.abs(z) < 165) continue; const n = Math.hypot(x, z) < 380 ? 7 : 3; for (let k = 0; k < n; k++) this.men.push({ x, z, h: 45.4 - r() * 2.6, s: r() * 360, v: (r() < .5 ? -1 : 1) * (1.15 + r() * .5), col: C[Math.floor(r() * 8)], rank: r() }); } for (let k = 0; k < 90; k++) this.men.push({ r: k < 60 ? 104 + (r() - .5) * 4.5 : 59 + (r() - .5) * 7, s: r() * 700, v: (r() < .5 ? -1 : 1) * (1.0 + r() * .5), col: C[Math.floor(r() * 8)], rank: r() }); }
  walk(e, env) { if (!this.men) this.crowd(); const eye = e.eye, f = e.f, many = (1 - .72 * env.night) * (1 - .65 * env.rain) * (.35 + .65 * this.busy); for (const m of this.men) { if (m.rank > many) continue; const s = m.s + this.t * m.v; let x, z, yaw; if (m.r) { const a = s / m.r; x = Math.sin(a) * m.r; z = Math.cos(a) * m.r; yaw = a + (m.v > 0 ? Math.PI / 2 : -Math.PI / 2); } else { const L = m.h * 2, u = ((s % (L * 4)) + L * 4) % (L * 4), k = Math.floor(u / L), q = u - k * L - m.h; [x, z, yaw] = k === 0 ? [q, -m.h, Math.PI / 2] : k === 1 ? [m.h, q, 0] : k === 2 ? [-q, m.h, -Math.PI / 2] : [-m.h, -q, Math.PI]; x += m.x; z += m.z; if (m.v < 0) yaw += Math.PI; } const a = x - eye[0], b = z - eye[2], d = Math.hypot(a, b); if (d > 460 || (d > 20 && a * f[0] + b * f[2] < 0)) continue; e.man(x, 0, z, yaw, m.col, Math.abs(s)); } }
  /* green light: both directions take turns, and every crossing starts at another moment */
  green(i, j, axis) { const u = ((this.t / 26 + i * .37 + j * .21) % 1 + 1) % 1; return axis ? u > .52 && u < .93 : u < .43; }
  /* the queue at the gate: thousands of machines that all want to come in */
  army(n) { this.horde = []; for (let k = 0; k < n; k++) for (const x of [-11, -7.6, -4.4, 4.4, 7.6, 11]) this.horde.push({ x: x + (this.rnd() - .5) * .4, z: 524 + k * 6.6 + this.rnd() * 1.1, off: this.rnd(), lit: 1 }); this.creep = 0; }
  step(ds, eye) { this.t += ds; const busy = this.busy;
    for (const { W, cars, stops, tag } of this.ways) { const n = cars.length; for (let i = 0; i < n; i++) { const c = cars[i], want = tag && this.away ? false : c.rank < busy; if (c.on !== want) { const p = at(W, c.s); if (Math.hypot(p[0] - eye[0], p[1] - eye[2]) > 420 || !this.t0) c.on = want; } if (!c.on) continue; let gap = 1e3, dv = 0; for (let k = 1; k < n; k++) { const l = cars[(i + k) % n]; if (!l.on) continue; let d = l.s - c.s; if (d <= 0) d += W.len; gap = d - 5; dv = c.v - l.v; break; }
        for (const s of stops) { const d = s[0] - c.s; if (d > -.5 && d < 70) { if (!this.green(s[1], s[2], s[3]) && d < gap && d > c.v * c.v / 9 - 1) { gap = Math.max(.1, d); dv = c.v; } break; } } if (tag && this.closed) { const z = at(W, c.s)[1], d = tag === 'in' ? z - 530 : 494 - z; if (d > 0 && d < 60 && d < gap) { gap = Math.max(.1, d); dv = c.v; } }
        const g = 2 + Math.max(0, c.v * 1.3 + c.v * dv / 4.2), a = 1.9 * (1 - Math.pow(c.v / c.v0, 4) - (g / Math.max(gap, .3)) ** 2); c.v = clamp(c.v + Math.max(a, -7) * ds, 0, 20); c.brake = a < -.6 || c.v < .3 ? .9 : 0; c.s += c.v * ds; if (c.s > W.len) c.s -= W.len; }
      cars.sort((a, b) => a.s - b.s); } this.t0 = 1;
    for (const h of this.horde) h.z = h.z - (this.creep || 0) * ds; }
  draw(e, env) { const eye = e.eye, f = e.f, night = env.night, lamp = (x, y, z, yaw, k = 1) => { if (night < .12) return; const fx = Math.sin(yaw), fz = Math.cos(yaw), d = (eye[0] - x) * fx + (eye[2] - z) * fz, l = Math.hypot(eye[0] - x, eye[1] - y, eye[2] - z) || 1, c = d / l; if (l > 1500) return; const near = l < 120; if (c > -.1) { const b = Math.max(0, c); if (near) for (const s of [-.6, .6]) e.dot(x + fx * 2.35 + fz * s, y + .64, z + fz * 2.35 - fx * s, .75 + 1.1 * b, 1, .92, .78, night * k * (.10 + .55 * b ** 3)); else e.dot(x + fx * 2.4, y + .65, z + fz * 2.4, 2.4 + 1.8 * b, 1, .90, .74, night * k * (.16 + .50 * b ** 3)); } else if (near) for (const s of [-.6, .6]) e.dot(x - fx * 2.3 + fz * s, y + .74, z - fz * 2.3 - fx * s, .8, 1, .07, .04, night * k * .55); else e.dot(x - fx * 2.4, y + .7, z - fz * 2.4, 2.0, 1, .07, .04, night * k * .70); };
    const seen = (x, z) => { const a = x - eye[0], b = z - eye[2], l = Math.hypot(a, b); return l < 1500 && l > 7.5 && (l < 60 || (a * f[0] + b * f[2]) > -30); };
    for (const { W, cars } of this.ways) for (const c of cars) { if (!c.on) continue; const p = at(W, c.s); if (!seen(p[0], p[1])) continue; const y = deck(p[1]); e.car(p[0], y, p[1], p[2], c.col, c.brake); lamp(p[0], y, p[1], p[2]); }
    this.walk(e, env); for (const p of this.parked) if (seen(p[0], p[1]) && Math.hypot(p[0] - eye[0], p[1] - eye[2]) < 700) e.car(p[0], 0, p[1], p[2], p[3]);
    for (const h of this.horde) { if (h.lit < .02) continue; const y = deck(h.z); e.car(h.x, y, h.z, Math.PI, [.012, .012, .014], 0, 2); if (h.lit > .02) lamp(h.x, y, h.z, Math.PI, 1.1 * h.lit); } }
};
})();
