/* VYREX World: the plan of the city on top of the planet. One street every 17 metres, a tower in
   the middle and twelve districts around it. Each district belongs to one kind of attack, and there
   is dark, low ground between them, so that every attacker can be seen from the one place where
   the camera stands. Height is high at the back and low in front for the same reason. A boulevard
   leads from the front to the tower, and a ring line with trains runs high over the streets. */
'use strict';
(() => {
const { CITY, GRID } = VC.PLANET, { clamp, mix, ease } = VC, TAU = Math.PI * 2;
/* x, z, radius, free ground in the middle */
const PLACE = {
  miner: [-234, -84, 50, 0], data: [-176, -156, 48, 0], web: [-98, -212, 48, 0], ransom: [86, -214, 58, 0], remote: [204, -146, 54, 0],
  worm: [-106, 66, 52, 14], thief: [150, -34, 46, 20], hidden: [116, 82, 46, 31],
  trojan: [-204, 112, 58, 34], wipe: [-64, 194, 46, 0], phish: [56, 214, 46, 26], guess: [196, 122, 54, 28],
};
/* the one building everybody should notice: width, depth, height, look */
const RAIL = VC.PLANET.RAIL = 190, WORD = { bank: 5, hospital: 6, school: 7, library: 8, shop: 9, post: 10, metro: 11, cafe: 12, data: 13, hall: 14, cinema: 15 };
const NEON = [[.25, 1.2, 1.9], [2.0, .35, 1.3], [.4, 1.7, 1.1], [1.9, 1.05, .35], [1.0, .55, 2.0]];
const HERO = { ransom: [23, 23, 92, 2], web: [22, 20, 46, 2], miner: [20, 20, 40, 2], data: [31, 23, 25, 1], wipe: [15, 15, 50, 2] };

VC.makePlanet = () => {
  const rnd = VC.rng(2027), houses = [], boxes = [], signs = [], lamps = [], place = {}; for (const k in PLACE) { const [x, z, r, free] = PLACE[k]; place[k] = { key: k, x, z, r, free, list: [] }; }
  /* what a building looks like. Every part: how wide and deep (1 = the whole ground), from which to which height, and its form */
  const build = b => {
    const { x, z, w, d, h, seed } = b, r = VC.rng(Math.floor(seed * 1e6) + 7), part = (kw, kd, y0, y1, style, o = {}) => boxes.push({ x: x + (o.x || 0) * w, z: z + (o.z || 0) * d, w: w * kw, d: d * kd, h: y1 - y0, y: y0, top: y1, seed, id: b.id, style, cut: o.cut ?? .35, taper: o.taper || 1, t0: o.t0 || 0, t1: o.t1 || 0, roof: o.roof || 0, hue: b.hue }), roof = 1 + Math.floor(r() * 3), look = b.style;
    if (h < 14) { b.kind = 'chip'; part(1, 1, 0, h, r() < .45 ? 4 : look, { cut: .3 + r() * .9, roof }); if (roof === 1) part(.40, .40, h, h + .7, 5, { cut: .15, roof: 1 }); else if (r() < .4) part(.30, .24, h, h + 1.5, 0, { x: (r() - .5) * .5, z: (r() - .5) * .5, cut: .1 }); return; }
    const kind = b.kind = b.hero ? b.hero : h > 34 && r() < .34 ? 'twist' : ['rack', 'glass', 'round', 'twin', 'steps', 'rack', 'glass'][Math.floor(r() * 7)], foot = Math.min(4.6, h * .2);
    ({ rack: () => { part(1, 1, 0, h * .94, 4, { cut: .45 }); part(.84, .84, h * .94, h, 4, { cut: .45, roof: 2 }); },
      glass: () => { part(1.06, 1.06, 0, foot, 1, { cut: .5 }); part(1, 1, foot, h * .86, 2, { cut: 1.35 }); part(.70, .70, h * .86, h, 2, { cut: 1.2, roof }); },
      round: () => { part(1.04, 1.04, 0, foot, 1, { cut: 1.2 }); part(1, 1, foot, h * .72, 1, { cut: Math.min(w, d) * .29 }); part(.92, .92, h * .72, h * .76, 5, { cut: w * .26 }); part(1, 1, h * .76, h * .95, 1, { cut: Math.min(w, d) * .29, roof: 2 }); part(.55, .55, h * .95, h, 5, { cut: w * .16 }); },
      twin: () => { for (const s of [-1, 1]) part(.40, 1, 0, s > 0 ? h : h * .90, 4, { x: s * .30, cut: .3, roof: 3 }); part(.20, .70, 0, h * .96, 5, { cut: .1 }); },
      steps: () => { const s = r() < .5 ? 1 : -1; part(1, 1, 0, h * .66, 1, { cut: .4, roof: 3 }); part(.74, .78, h * .66, h * .86, 2, { x: s * .12, z: -.10, cut: .4, roof }); part(.48, .52, h * .86, h, 2, { x: s * .22, z: -.18, cut: .4, roof: 1 }); },
      twist: () => { const t = (r() < .5 ? 1 : -1) * (.55 + r() * .35); part(1.04, 1.04, 0, foot, 1, { cut: .8 }); part(.88, .88, foot, h * .97, 2, { cut: .8, taper: .80, t1: t }); part(.56, .56, h * .97, h, 5, { cut: .8, t0: t, t1: t }); },
      /* the bank, the data centre and the other buildings that everybody should notice */
      bank: () => { part(1.10, 1.10, 0, 6, 1, { cut: 1 }); part(1, 1, 6, h * .52, 2, { cut: 1.3, roof: 3 }); part(.78, .78, h * .52, h * .82, 2, { cut: 1.3, roof: 3 }); part(.55, .55, h * .82, h * .97, 2, { cut: 1.3, roof: 1 }); part(.30, .30, h * .97, h, 5, { cut: .8 }); },
      centre: () => { for (const s of [-1, 1]) part(.42, 1, 0, h * .94, 4, { x: s * .29, cut: .5, roof: 2 }); part(.18, .84, 0, h, 5, { cut: .2 }); part(1.08, 1.08, 0, 4, 1, { cut: .8 }); },
      wide: () => { part(1, 1, 0, h * .84, look, { cut: .8, roof: 3 }); part(.62, .62, h * .84, h, 2, { cut: .8, roof: 1 }); } })[kind](); };
  const add = (x, z, w, d, h, style, own, hero) => { const b = { id: houses.length, x, z, w, d, h, seed: rnd(), style, own, hero }; { /* neighbours share a colour: blue, violet or green */ const s = Math.sin(x * .021 + 1.3) + Math.sin(z * .017 + x * .009 + 4.1) + Math.sin((x - z) * .012 + 2.2) + (b.seed - .5) * .5; b.hue = s > 1.05 ? 1 : s < -1.15 ? 2 : 0; } houses.push(b); build(b); if (own) place[own].list.push(b); return b; };
  for (const k in HERO) { const p = place[k], [w, d, h, s] = HERO[k]; p.hero = add(p.x, p.z, w, d, h, s, k, { ransom: 'bank', miner: 'centre' }[k] || 'wide'); }
  const n = Math.ceil(CITY / GRID); for (let j = -n; j < n; j++) for (let i = -n; i < n; i++) {
    const x = (i + .5) * GRID, z = (j + .5) * GRID, r = Math.hypot(x, z); if (r > CITY - 11 || r < 54 || Math.abs(r - RAIL) < 9.5 || (Math.abs(x) < 12 && z > 0)) continue; let best = null; for (const k in place) { const p = place[k], q = Math.hypot(x - p.x, z - p.z) / p.r; if (!best || q < best[0]) best = [q, p]; }
    const [q, p] = best, dist = q * p.r; if (p.hero && Math.abs(x - p.x) < p.hero.w / 2 + 9 && Math.abs(z - p.z) < p.hero.d / 2 + 9) continue; if (dist < p.free) continue; const back = mix(1.25, .62, (z + 300) / 600), front = z > p.z + 6 && q < 1 ? .62 : 1; let h, w = mix(8.4, 11.8, rnd()), d = mix(8.4, 11.8, rnd()), s = 0;
    if (q < 1) { h = (13 + 34 * Math.pow(1 - q, .8) * (.45 + .75 * rnd()) + (rnd() < .16 ? 15 : 0)) * back * front; s = h > 34 ? 2 : rnd() < .5 ? 1 : 0; } else if (z > 40 && Math.abs(x) < 30) { h = mix(34, 17, clamp((z - 60) / 230)) * (.62 + .6 * rnd()); s = rnd() < .5 ? 2 : 1; w = 11.6; d = 11.8; } else { if (rnd() < .10) continue; h = (4.5 + 8 * rnd() * rnd() + (rnd() < .05 ? 14 : 0)) * back; s = rnd() < .10 ? 1 : 0; }
    add(x, z, w, d, h, s, q < 1.02 ? p.key : null);
  }
  for (const k in place) { const p = place[k]; p.list.sort((a, b) => Math.hypot(a.x - p.x, a.z - p.z) - Math.hypot(b.x - p.x, b.z - p.z)); }

  /* signs and screens: x, y, z, turn, width, height, word, kind, colour, house */
  const sign = (b, x, y, z, yaw, w, h, row, kind, c) => signs.push(x, y, z, yaw, w, h, row, kind, ...c, b.id), wide = row => VC.SIGNS[row].length * .56 + .5, names = Object.values(WORD), pick = l => l[Math.floor(rnd() * l.length)];
  const board = (b, row, h, y, c) => { const w = Math.min(wide(row) * h, 40); for (const s of [1, -1]) sign(b, b.x, y, b.z + s * (b.d / 2 + .35), s > 0 ? 0 : Math.PI, w, w / wide(row), row, 1, c); };
  for (const [k, row] of [['ransom', WORD.bank], ['data', WORD.hospital], ['miner', WORD.data], ['wipe', WORD.library], ['web', WORD.cinema]]) { const b = place[k].hero; board(b, row, k === 'ransom' ? 7 : 5.4, k === 'ransom' ? b.h * .44 : b.h - 6, NEON[k === 'data' ? 0 : k === 'ransom' ? 3 : 1]); if (k === 'web') for (const s of [1, -1]) sign(b, b.x, b.h * .40, b.z + s * (b.d / 2 + .3), s > 0 ? 0 : Math.PI, b.w * .84, b.h * .46, 1, 2, NEON[0]); }
  for (const [k, row] of [['trojan', WORD.school], ['phish', WORD.post], ['guess', WORD.hall], ['thief', WORD.metro], ['remote', WORD.data], ['worm', WORD.shop]]) { const b = [...place[k].list].sort((a, c) => (c.h - Math.hypot(c.x - place[k].x, c.z - place[k].z) * .3) - (a.h - Math.hypot(a.x - place[k].x, a.z - place[k].z) * .3))[0]; board(b, row, 2.6, Math.max(6, b.h * .72), pick(NEON)); }
  for (const b of houses) { if (Object.values(place).some(p => p.hero === b)) continue; const c = NEON[Math.floor(b.seed * 97) % 5], q = rnd(), alley = Math.abs(b.x) < 30 && b.z > 40; if (b.kind !== 'twist' && b.kind !== 'round' && b.h > 9 && q < (alley ? .8 : .30)) { const row = pick(names), w = 1.9 + rnd() * .8, h = Math.min(wide(row) * w, b.h * .8), s = alley ? -Math.sign(b.x) : rnd() < .5 ? 1 : -1; sign(b, b.x + s * (b.w / 2 + w / 2 + .25), Math.max(h / 2 + 4.5, b.h * .62 - h * .1), b.z + b.d * (rnd() - .5) * .7, 0, h / wide(row), h, row, 0, c); }
    if (b.kind !== 'twist' && b.kind !== 'round' && b.h > 14 && rnd() < (alley ? .7 : .20)) { const w = b.w * .78, h = Math.min(b.h * .42, w * 1.3), row = pick(names); if (alley) sign(b, b.x - Math.sign(b.x) * (b.w / 2 + .3), b.h * .56, b.z, -Math.sign(b.x) * Math.PI / 2, b.d * .78, h, row, 2, c); else for (const s of [1, -1]) sign(b, b.x, b.h * .56, b.z + s * (b.d / 2 + .3), s > 0 ? 0 : Math.PI, w, h, row, 2, c); }
    if (b.h > 16 && b.h < 60 && rnd() < .10) sign(b, b.x, b.h + 5.4, b.z, rnd() * 6, 8.5, 8.5, pick(names), 3, c); if (b.h > 32 && rnd() < .7) { const m = 6 + rnd() * 7, x = b.x + (rnd() - .5) * 3, z = b.z + (rnd() - .5) * 3; boxes.push({ x, z, w: .45, d: .45, h: m, y: b.h, top: b.h + m, seed: b.seed, id: b.id, style: 3 }); lamps.push(x, b.h + m + .3, z, 2); } }
  /* pictures of light along the boulevard, street lamps, and the pillars of the ring line */
  for (const z of [92, 143, 228, 278]) for (const s of [-1, 1]) { const b = houses.reduce((a, c) => Math.hypot(c.x - s * 26, c.z - z) < Math.hypot(a.x - s * 26, a.z - z) ? c : a); sign(b, s * 11.5, 9.5, z, s, 9, 9, pick(names), 3, NEON[(z + s + 5) % 5 | 0]); }
  for (let j = -n; j <= n; j++) for (let i = -n; i <= n; i++) { const x = i * GRID, z = j * GRID, r = Math.hypot(x, z); if (r > CITY - 7 || r < 50 || (i === 0 && j > 0)) continue; lamps.push(x + 2.7, 5.4, z + 2.7, (i * 7 + j * 3) % 5 ? 0 : 1); } for (let z = 56; z < CITY - 8; z += 8.5) for (const s of [-1, 1]) lamps.push(s * 7.4, 6.4, z, 1);
  for (let i = 0; i < 64; i++) { const a = i / 64 * TAU, x = Math.cos(a) * RAIL, z = Math.sin(a) * RAIL; if (Math.abs(x) < 9 && z > 0) continue; boxes.push({ x, z, w: 1.1, d: 1.1, h: 12.6, y: 0, top: 12.6, seed: .1, id: 0, style: 3 }); }

  /* a small soft picture of the city from above: red = something stands here, green and blue = light on the streets */
  const N = 256, S = CITY * 2 + 40, m = [0, 1, 2].map(() => new Float32Array(N * N)), to = v => (v / S + .5) * N; for (const b of houses) for (let j = Math.floor(to(b.z - b.d / 2)); j <= to(b.z + b.d / 2); j++) for (let i = Math.floor(to(b.x - b.w / 2)); i <= to(b.x + b.w / 2); i++) { const o = j * N + i, l = clamp(b.h / 45, .12, 1.2); m[0][o] = 1; m[1][o] = l * (b.seed < .6 ? 1 : .5); m[2][o] = l * (b.seed < .6 ? .35 : 1); }
  const blur = (a, r) => { const t = new Float32Array(N * N); for (const [p, q] of [[1, N], [N, 1]]) { for (let l = 0; l < N; l++) { let s = 0; for (let i = -r; i < N; i++) { if (i + r < N) s += a[l * q + (i + r) * p]; if (i - r - 1 >= 0) s -= a[l * q + (i - r - 1) * p]; if (i >= 0) t[l * q + i * p] = s / (2 * r + 1); } } a.set(t); } }; blur(m[0], 1); for (const a of [m[1], m[2]]) { blur(a, 3); blur(a, 4); }
  const soft = new Uint8Array(N * N * 4); for (let i = 0; i < N * N; i++) { soft[i * 4] = clamp(m[0][i]) * 255; soft[i * 4 + 1] = clamp(m[1][i] * 1.6) * 255; soft[i * 4 + 2] = clamp(m[2][i] * 1.6) * 255; soft[i * 4 + 3] = 255; }

  /* cars: each one has a street, a length and a speed; the graphics card moves them */
  const cars = [], way = (x, z, dx, dz, len) => { if (len < 40) return; const c = Math.round(len / 15); for (let i = 0; i < c; i++) { const back = rnd() < .5, o = back ? -1 : 1, X = x + dz * o * 1.1, Z = z + dx * o * 1.1, v = 11 + rnd() * 15; if (back) cars.push(X + dx * len, Z + dz * len, -dx, -dz, len, v, rnd(), 1); else cars.push(X, Z, dx, dz, len, v, rnd(), rnd() < .12 ? 2 : 0); } };
  for (let i = -n + 1; i < n; i++) { const c = i * GRID, h = Math.sqrt(Math.max(0, (CITY - 8) ** 2 - c * c)), gap = Math.abs(c) < 48 ? Math.sqrt(48 * 48 - c * c) : 0; for (const flip of [0, 1]) for (const s of gap ? [-1, 1] : [0]) { if (flip && !i) { for (const l of [2.0, 5.0]) for (const q of [-1, 1]) for (const [zs, ds] of [[CITY - 8, -1]]) for (let e = 0; e < 7; e++) { const v = 13 + rnd() * 9, L = CITY - 58; q < 0 ? cars.push(-l, 50, 0, 1, L, v, rnd(), 0) : cars.push(l, zs, 0, ds, L, v, rnd(), 1); } if (s === 1) continue; } const a = s === 1 ? gap : -h, len = s ? h - gap : 2 * h; flip ? way(c, a, 0, 1, len) : way(a, c, 1, 0, len); } }
  return { houses, boxes, signs, lamps, place, soft, softSize: N, cars };
};

/* the cables of the internet: high arcs that come over the rim of the planet to the districts */
VC.cables = place => { const rnd = VC.rng(5), L = []; for (const k in place) for (let i = 0; i < 2; i++) { const p = place[k], a = Math.atan2(p.z, p.x) + (rnd() - .5) * .9, far = 760 + rnd() * 240, P = []; for (let j = 0; j <= 30; j++) { const u = j / 30, e = ease(u); P.push([mix(Math.cos(a) * far, p.x, e), Math.sin(Math.PI * u) * (90 + 70 * rnd() * 0 + i * 46) + 1, mix(Math.sin(a) * far, p.z, e)]); } L.push({ key: k, P, s: rnd() }); } return L; };

/* ---------------------------------------------------------------- figures made of points: [x, y, z, mark] */
const N = 14000, fill = (f, n = N) => { const o = new Float32Array(n * 4); for (let i = 0; i < n; i++) o.set(f(i, Math.random), i * 4); return o; };
VC.Figures = {
  /* a skull. mark below 1: bone, 1.2: upper tooth, 1.5 to 2.9: the jaw (the higher, the more it moves), 3: a burning eye, 4: lower tooth */
  skull: R => fill((i, r) => { for (;;) { if (r() < .02) { const a = r() * TAU, q = Math.sqrt(r()) * .085, s = r() < .5 ? -1 : 1; return [(s * .36 + Math.cos(a) * q) * R, (.02 + Math.sin(a) * q) * R, .70 * R, 3]; }
    const f = r(); if (f < .13) { const a = r() * TAU, s = r() < .5 ? -1 : 1, k = 1 + r() * r() * .30, x = s * (.36 + .225 * k * Math.cos(a)), y = .02 + .185 * k * Math.sin(a) + Math.cos(a) * .085, z = .94 * Math.sqrt(Math.max(.02, 1 - (x / .8) ** 2 - ((y - .2) / .86) ** 2)); return [x * R, y * R, (z + r() * .05) * R, r()]; } if (f < .17) { const q = r(), s = r() < .5 ? -1 : 1, y = -.13 - q * .22, x = s * .13 * q; return [x * R, y * R, .93 * R, r()]; }
    if (r() < .14) { const n = Math.floor(r() * 8), low = r() < .45, x0 = (n - 3.5) * .098, h = low ? .13 : .17, e = r(), y = e < .5 ? r() : e < .75 ? 0 : 1, x = x0 + (e < .5 ? (r() < .5 ? -1 : 1) : r() * 2 - 1) * .036, top = low ? -.69 : -.45; return [x * R, (top - y * h) * R, (.80 - x * x * 1.1 - (low ? .06 : 0)) * R, low ? 4 : 1.2]; }
    if (r() < .10) { const y = r(), s = r() < .5 ? -1 : 1, w = (r() - .5) * .22; return [s * (.61 - .10 * y) * R, (-.22 - y * .55) * R, (.12 + .10 * y + w) * R, 1.52 + y * 1.36]; }
    if (r() < .24) { const a = (r() - .5) * 2.5, y = -.66 - r() * .34, w = .56 - (y + .66) * -.35, x = Math.sin(a) * w, z = Math.cos(a) * w * .95 + .06; if (y > -.78 && Math.abs(Math.sin(x * 26)) < .28 && z > .3) continue; return [x * R, y * R, z * R, 2.88]; }
    const u = r() * 2 - 1, a = r() * TAU, k = Math.sqrt(1 - u * u); let x = Math.cos(a) * k * .80, y = u * .86 + .20, z = Math.sin(a) * k * .94; if (z < 0 && r() < .62) continue; if (y < -.18) { const n = (-.18 - y) / .5; x *= 1 - n * .38; z *= 1 - n * .10; } if (y < -.62) continue;
    if (z > .12) { const ex = (Math.abs(x) - .36) / .22, ey = (y - .02 - (Math.abs(x) - .36) * .36) / .185; if (ex * ex + ey * ey < 1) continue; if (Math.abs(x) < .10 * (1 + (-.20 - y) * 2) && y < -.14 && y > -.34) continue; if (y < -.44 && Math.abs(Math.sin(x * 26)) < .30) continue; z += Math.exp(-(((y - .24) / .05) ** 2)) * .07; } return [x * R, y * R, z * R, r()]; } }, 26000),
};
})();
