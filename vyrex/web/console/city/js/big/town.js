/* VYREX City: the plan of the town, in metres. The VYREX tower stands in a large park. Around it are
   the few places the show talks about, and a calm modern city with wide streets and many trees.
   In the south is a river, and one bridge: the internet. On the other bank is the rest of the world.
   The same seed always builds the same town, so every camera position keeps working. */
'use strict';
(() => {
const { BIG } = VC, P = BIG.PITCH, C = { stone: [.60, .56, .49], white: [.72, .71, .68], concrete: [.47, .46, .44], dark: [.15, .16, .18], brick: [.33, .19, .14], sand: [.58, .49, .38], steel: [.55, .57, .60], grey: [.33, .33, .34], roof: [.26, .26, .27], green: [.062, .086, .033] };
VC.TOWER = 250;

VC.makeBig = () => {
  const rnd = VC.rng(2026), R = (a, b) => a + (b - a) * rnd(), pick = a => a[Math.floor(rnd() * a.length)], L = { box: [], box2: [], pillar: [], tree: [], bush2: [], tower: [] }, buildings = [], named = {}, map = new Uint8Array(64 * 64 * 4), warn = [];
  const box = (l, x, y, z, sx, sy, sz, kind, col, extra = 0, seed = rnd(), q) => { L[l].push({ x, y, z, sx, sy, sz, kind, col, extra, seed, q }); }, plain = (x, y, z, sx, sy, sz, col, kind = 11) => box('box', x, y, z, sx, sy, sz, kind, col);
  const rod = (l, a, b, r, col, kind, extra = 0) => { const d = VC.V.sub(b, a); L[l].push({ x: a[0], y: a[1], z: a[2], sx: r * 2, sy: VC.V.len(d), sz: r * 2, q: VC.Q.up(d), kind, col, extra, seed: rnd() }); };
  const tree = (x, z, h = R(7, 12)) => L.tree.push({ x, z, y: 0, sx: h * R(.85, 1.1), sy: h, sz: h * R(.85, 1.1), rot: R(0, 6.28), kind: 5, col: [C.green[0] * R(.75, 1.35), C.green[1] * R(.8, 1.2), C.green[2] * R(.7, 1.2)], seed: rnd() });
  const land = (i, j, t) => { if (i + 32 >= 0 && i + 32 < 64 && j + 32 >= 0 && j + 32 < 64) map[((j + 32) * 64 + i + 32) * 4] = t; };
  const fit = (w, s) => { const c = [1.5, 3.4, 3, 1.7, 4.2][s] || 1; return Math.max(c * 3, Math.round(w / c) * c); }, floor = h => Math.max(1, Math.round((h - 4.6) / 3.6)) * 3.6;

  /* one building: walls of a type, a roof with its machines, and what makes that type look real */
  function house(x, z, w, d, h, s, col, o = {}) {
    w = fit(w, s); d = fit(d, s); const seed = rnd(), up = o.y0 || 0, H = up ? floor(h - up) : 4.6 + floor(h), top = up + H, kind = o.kind || 0;
    if (!up) box('box', x, 0, z, w - .5, 4.6, d - .5, 0, o.base || C.dark, 0, seed); box('box', x, up || 4.6, z, w, up ? H : H - 4.6, d, kind, col, s, seed);
    plain(x, top, z, w + .5, 1.1, d + .5, s === 0 ? C.steel : col, 2); plain(x, top + .35, z, w - .9, .8, d - .9, C.roof);
    if (s === 1 && !o.simple) for (let k = 0; k <= Math.round(w / 6.8); k++) for (const e of [-1, 1]) plain(x - w / 2 + k * w / Math.round(w / 6.8), up || .1, z + e * (d / 2 + .22), .75, H, .5, col, 2);
    if (s === 4 && !o.simple) for (let y = 4.6; y < top - 2; y += 3.6) for (const e of [-1, 1]) plain(x, y - .12, z + e * (d / 2 + .75), w - .8, .24, 1.6, C.white, 2);
    if (s === 3 && !o.simple) for (const e of [-1, 1]) w >= d ? plain(x + e * (w / 2 + .1), up || 4.6, z, .5, up ? H : H - 4.6, d + .7, C.white, 2) : plain(x, up || 4.6, z + e * (d / 2 + .1), w + .7, up ? H : H - 4.6, .5, C.white, 2);
    if (!o.bare) { for (let k = 0, n = 2 + Math.floor(rnd() * 3); k < n; k++) plain(x + R(-.3, .3) * w, top + 1, z + R(-.28, .28) * d, R(2.5, 7), R(1.4, 3.4), R(2.5, 6), pick([C.grey, C.concrete, C.steel])); if (h > 75) { const a = x + w * .2; rod('pillar', [a, top + 1, z], [a, top + R(9, 18), z], .22, C.steel, 2); warn.push([x - w / 2 + .6, top + 1.6, z - d / 2 + .6], [x + w / 2 - .6, top + 1.6, z + d / 2 - .6]); } }
    return top;
  }
  const place = (key, x, z, w, d, h, more = {}) => { const b = { x, z, w, d, h, key, ...more }; buildings.push(b); if (key) named[key] = b; return b; };
  /* a tall building: a wide foot, and one or two steps back on the way up */
  function high(x, z, w, d, h, s, col) { const step = rnd() < .6; let y = 0; if (rnd() < .6) y = house(x, z, w + 14, d + 10, R(9, 14), pick([0, 1]), pick([C.stone, C.concrete, C.white]), { bare: true }) + .8; y = house(x, z, w, d, step ? h * .74 : h, s, col, { y0: y, bare: step }) + .8; if (step) y = house(x + R(-2, 2), z, w * .68, d * .74, h, s, col, { y0: y }); return place(null, x, z, w + 14, d + 10, y); }

  /* ---- the VYREX tower, its square and the pool ---- */
  L.tower.push({ x: 0, y: .6, z: 0, sx: 40, sy: VC.TOWER, sz: 40, kind: 4, col: [.7, .9, 1], seed: .5 }); L.pillar.push({ x: 0, y: 0, z: 0, sx: 52, sy: .6, sz: 52, kind: 11, col: C.white, seed: .1 }); place('vyrex', 0, 0, 34, 34, VC.TOWER, { top: VC.TOWER });

  /* ---- places with a name ---- */
  const words = (x, y, z, w, h, row, col, rot = 0) => box('box', x, y, z, w, h, .3, 13, col, row, .5, VC.Q.yaw(rot)), W8 = [1.2, 1.25, 1.3], screen = (x, y, z, sx, sy, sz, row) => { box('box', x, y, z, sx, sy, sz, 10, [1, 1, 1], row); };
  { const x = -275; house(x - 8, 0, 34, 74, 36, 3, C.white); house(x + 18, -26, 30, 16, 18, 1, C.white); house(x + 18, 26, 30, 16, 18, 1, C.white); plain(x + 20, 4.6, 0, 18, .5, 20, C.white, 2); for (const e of [-8, 8]) plain(x + 28, 0, e, .6, 4.6, .6, C.white, 2); words(x + 9.6, 30.2, 0, 34, 4.6, 2, [.55, 1.35, 1.15], Math.PI / 2); place('hospital', x, 0, 54, 74, 36); }
  { const x = 275; house(x + 14, 0, 26, 78, 24, 2, C.sand); house(x - 8, -30, 26, 18, 16, 2, C.sand); house(x - 8, 30, 26, 18, 16, 2, C.sand); for (let k = -3; k <= 3; k++) L.pillar.push({ x: x - .5, y: 0, z: k * 4.4, sx: 1.3, sy: 13, sz: 1.3, kind: 11, col: C.stone, seed: rnd() }); plain(x + .5, 13, 0, 5, 2.4, 32, C.stone); words(x - 2.4, 13.4, 0, 22, 1.8, 3, [1.3, 1.1, .8], -Math.PI / 2); place('uni', x, 0, 54, 78, 24); }
  { const x = 165, z = -220; house(x, z, 58, 40, 14, 1, C.stone, { bare: true }); house(x, z, 38, 30, 118, 0, C.steel, { y0: 15 }); words(x, 108, z + 15.4, 20, 5.5, 4, [1.3, 1.15, .85]); screen(x, 26, z + 15.5, 30, 17, .8, 12); place('bank', x, z, 58, 40, 118); }
  { const x = -165, z = 220; house(x, z, 42, 27, 88, 0, C.steel); words(x, 81, z - 13.9, 19, 4.6, 6, W8, Math.PI); screen(x + 21.4, 24, z, .8, 13, 23, 13); place('office', x, z, 42, 27, 88); }
  { const x = -165, z = -220; high(x, z, 40, 30, 96, 3, C.white); screen(x, 34, z + 15.6, 30, 17, .8, 0); }
  /* the archive can be opened: it has real floors, walls, shelves and desks inside */
  { const x = 275, z = 110, w = 20, d = 58, fh = 3.6, n = 5, h = n * fh; box('box', x, 0, z, w, h, d, 12, C.brick, 2, .31); plain(x, h, z, w + .5, 1, d + .5, C.brick, 2); const inn = (a, b, c, sx, sy, sz, col, glow = 0) => box('box', a, b, c, sx, sy, sz, 7, col, glow);
    inn(x + w / 2 - .5, .1, z, .3, h - .2, d - .8, [.40, .41, .43], .02); for (let f = 0; f < n; f++) { const y = f * fh; inn(x, y + .02, z, w - .6, .22, d - .6, [.30, .29, .28], .015); inn(x + 2.2, y + .24, z, .16, fh - .3, d - .8, [.46, .46, .47], .012); for (let r = 0; r < 6; r++) { const a = z - d / 2 + (r + .5) * d / 6; if (r) inn(x + 6, y + .24, a - d / 12, 7.2, fh - .3, .16, [.42, .42, .43], .012); inn(x + 2.08, y + .24, a + 2.6, .1, 2.2, 1.1, [.12, .09, .07], .03); inn(x + 1.5, y + .24, a - 2.6, .9, 2.1, 3.4, [.10, .11, .13], .03); inn(x - 7.6, y + .24, a + 1, 1.1, .75, 2.2, [.34, .26, .18], .03); } }
    place('files', x, z, w, d, h, { fh, floors: n }); words(x - w / 2 - .2, h + 1.4, z, 17, 2.6, 5, W8, -Math.PI / 2); land(2, 1, 1); }
  const taken = new Set(['-3,0', '2,0', '1,-2', '-2,2', '-2,-2', '2,1']);

  /* ---- the other blocks of the inner city ---- */
  const tones = [C.stone, C.white, C.concrete, C.sand, C.brick, C.white];
  for (let i = -6; i <= 5; i++) for (let j = -6; j <= 4; j++) {
    const x = 55 + i * P, z = j * P, key = i + ',' + j; if (Math.abs(x) < 220 && Math.abs(z) < 165) { land(i, j, 3); continue; } const by = Math.abs(x) < 60 && z > 165, ax = by ? Math.sign(x) * 5 : 0, near = Math.hypot(x, z), north = z < -165 && Math.abs(x) < 460; if (taken.has(key)) { if (key !== '2,1') land(i, j, key === '-3,0' || key === '2,0' ? 1 : 0); for (const [a, b] of [[-38, -38], [38, -38], [-38, 38], [38, 38], [-38, 0], [38, 12]]) if (key !== '-2,2' || b < 0) tree(x + a, z + b); continue; }
    const r = rnd(); if (r < .15) { land(i, j, 1); for (let k = 0; k < 16; k++) tree(x + ax + R(-36, 36), z + R(-36, 36)); continue; } land(i, j, r < .5 ? 1 : 0);
    if (north && r < .62) { const h = R(62, 150) * (z < -300 ? 1 : .72), s = pick([0, 0, 1, 3]); high(x + ax, z, R(26, 34), R(24, 30), h, s, s === 0 ? C.steel : pick([C.white, C.stone, C.concrete])); }
    else if (r < .50) { const s = pick([1, 2, 4, 3]), h = R(17, z > 165 ? 32 : 44), w = R(46, 58), d = R(18, 23); house(x + ax, z - 16, w, d, h, s, pick(tones)); place(null, x + ax, z - 16, w + 1, d + 1, h); if (rnd() < .5) { const h2 = R(12, 22); house(x + ax, z + 22, w * .6, 16, h2, s, pick(tones)); place(null, x + ax, z + 22, w * .6 + 1, 17, h2); } }
    else { const s = pick([4, 2, 1, 3, 0]), c = s === 0 ? C.steel : pick(tones); for (const e of [-1, 1]) { const h = R(16, z > 165 ? 36 : 52), w = R(18, 24), d = R(34, 52); house(x + ax + e * 21, z, w, d, h, s, c); place(null, x + ax + e * 21, z, w + 1, d + 1, h); } }
    for (let k = 0; k < 7; k++) { const a = R(-39, 39), b = pick([-1, 1]) * R(33, 39); if (!by || Math.abs(x + a) > 24) tree(x + a, z + b, R(6, 10)); }
  }
  /* ---- trees along the streets, and in the park ---- */
  for (let z = 176; z < 486; z += 13) if (Math.abs((z % P) - 55) > 14) for (const e of [-1, 1]) { tree(e * 17.2, z, R(8.5, 11)); } for (let z = 172; z < 490; z += 15) if (Math.abs((z % P) - 55) > 12) tree(0, z, R(6, 7.5));
  for (let i = -6; i <= 5; i++) for (let j = -6; j <= 4; j++) for (const k of [-1, 0, 1]) if (rnd() < .55) { const x = 55 + i * P + k * 27, z = j * P; if (Math.abs(x) < 212 && Math.abs(z) < 150) continue; tree(x, z + 55 - 10.6, R(6, 9)); if (rnd() < .6 && Math.abs(55 + i * P + k * 27) > 24) tree(x, z - 55 + 10.6, R(6, 9)); }
  for (let k = 0; k < 420; k++) { const x = R(-208, 208), z = R(-154, 154), r = Math.hypot(x, z); if (r < 72 || Math.abs(x) < 11 || Math.abs(z) < 11 || Math.abs(r - 104) < 7 || Math.abs(Math.abs(x) - Math.abs(z) * 1.24) < 7) continue; if (VC.bigGrove(x, z)) tree(x, z, R(8, 14)); } for (let k = 0; k < 40; k++) { const a = k / 40 * 6.283 + .078; if (Math.min(Math.abs(Math.cos(a)), Math.abs(Math.sin(a))) > .12) tree(Math.cos(a) * 111, Math.sin(a) * 111, R(7, 8.5)); }
  for (let x = -640; x <= 640; x += 14) if (Math.abs(x) > 26) tree(x, 508, R(6, 9));

  /* ---- street lamps: three on every side of a block ---- */
  const lamp = (x, z, dx, dz) => { plain(x, 0, z, .16, 8.4, .16, C.dark, 2); plain(x + dx * 1.1, 8.3, z + dz * 1.1, .14 + Math.abs(dx) * 2.2, .12, .14 + Math.abs(dz) * 2.2, C.dark, 2); box('box', x + dx * 2, 8.16, z + dz * 2, .5 + Math.abs(dx) * .5, .14, .5 + Math.abs(dz) * .5, 1, [9, 6.2, 3.6], 1); };
  for (let i = -6; i <= 6; i++) for (let k = -18; k <= 13; k++) { const x = i * P, z = k * 36.667, hw = x === 0 && z > 165 ? 13.5 : 7; if (Math.abs(x) < 215 && Math.abs(z) < 160) continue; for (const e of [-1, 1]) if (!(Math.abs(x) === 220 && Math.abs(z) < 160 && e === -Math.sign(x) && k % 2)) lamp(x + e * (hw + 1), z, -e, 0); }
  for (let j = -6; j <= 4; j++) for (let i = -6; i <= 5; i++) for (const k of [-36.667, 0, 36.667]) { const z = 55 + j * P, x = 55 + i * P + k; if (Math.abs(x) < 215 && Math.abs(z) < 160) continue; for (const e of [-1, 1]) lamp(x, z + e * 8, 0, -e); }
  for (let k = 0; k < 24; k++) { const a = k / 24 * 6.283; for (const r of [104, 60]) { if (r === 60 && k % 2) continue; const x = Math.cos(a) * (r + 4.4), z = Math.sin(a) * (r + 4.4); if (Math.min(Math.abs(x), Math.abs(z)) < 6) continue; plain(x, 0, z, .12, 4.2, .12, C.dark, 2); box('box', x, 4.1, z, .42, .30, .42, 1, [7, 4.9, 2.9], 1); } }

  /* ---- the river, the bridge and the gate ---- */
  for (const [z, e] of [[BIG.SHORE, 1], [BIG.FAR, -1]]) { plain(0, BIG.RIVER - 4, z, 5200, 4.6 - BIG.RIVER, 1.6, C.concrete); plain(0, .6, z - e * .2, 5200, .5, .5, C.white, 2); }
  const Y = VC.bridgeY, z0 = BIG.BR0 + 18, z1 = BIG.BR0 + BIG.BRL - 14, step = 8; for (let z = z0; z < z1; z += step) { const a = Y(z), b = Y(z + step), t = Math.atan2(a - b, step), q = VC.Q.axis([1, 0, 0], t), m = (a + b) / 2; box('box', 0, m - 1.55, z + step / 2, 28, 1.6, step + .06, 14, [1, 1, 1], 0, .5, q); for (const e of [-1, 1]) { box('box', e * 13.9, m - .1, z + step / 2, .25, 1.15, step + .06, 3, C.white, 0, .5, q); } if (Math.round((z - z0) / step) % 5 === 2) for (const e of [-1, 1]) { plain(e * 13.2, m, z, .16, 8.2, .16, C.dark, 2); plain(e * 12.2, m + 8.1, z, 2, .12, .14, C.dark, 2); box('box', e * 11.3, m + 7.98, z, 1, .14, .5, 1, [9, 6.6, 4.2], 2); } }
  for (const pz of [625, 795]) { const y = Y(pz); for (const e of [-1, 1]) { rod('box', [e * 17.5, -8, pz], [e * 12.6, 96, pz], 1.75, C.white, 3, .9); for (let k = 1; k <= 12; k++) for (const s of [-1, 1]) { const z = pz + s * (6 + k * 6.6), h = 52 + k * 3.4, t = (h + 8) / 104; rod('pillar', [e * (17.5 - 4.9 * t), h, pz], [e * 13.6, Y(z) + .3, z], .13, C.white, 3, 1); } box('box', e * 12.6, 96, pz, .8, .8, .8, 1, [7, .35, .25], 3, .2); } plain(0, 88, pz, 25.5, 3, 3, C.white, 3); plain(0, 50, pz, 28, 2.4, 2.6, C.white, 3); plain(0, y - 5.5, pz, 40, 3.8, 5, C.concrete); }
  /* the gate: whoever comes in from the internet has to stop here */
  { const z = 512; plain(0, 7.2, z, 46, 1.1, 15, C.white, 2); for (const e of [-1, 1]) for (const a of [3.1, 14.6, 21.8]) { plain(e * a, 0, z, 1.1, 7.3, 1.6, C.white, 2); if (a < 20) { box('box', e * a, .1, z + 4.4, 1.9, 3, 3.4, 0, C.dark, 0); } } box('box', 0, 7.06, z, 40, .14, .6, 1, [3.2, 3.3, 3.4], 1); words(0, 8.7, z + 7.2, 25, 3.1, 1, W8); words(0, 8.7, z - 7.2, 25, 3.1, 1, W8, Math.PI); named.gate = { x: 0, z, w: 46, d: 15, h: 9 }; }
  for (const [x, y, z] of warn) box('box', x, y, z, .7, .7, .7, 1, [7, .30, .20], 3, rnd());

  /* ---- the outer town, and the other bank of the river: the rest of the world ---- */
  const low = (x, z, far) => { const s = pick([2, 4, 2, 1]), h = far ? R(9, 26) : R(6, 15), w = fit(R(11, 20), s), d = fit(R(10, 17), s), H = 4.6 + floor(h); box('box2', x, 0, z, w, H, d, 0, pick(tones), s); box('box2', x, H, z, w + .4, .7, d + .4, 2, C.roof); };
  for (let i = -21; i <= 20; i++) for (let j = -21; j <= 4; j++) { if (i >= -6 && i <= 5 && j >= -6) continue; const x = 55 + i * P, z = j * P, d = Math.hypot(x, z); land(i, j, 1); if (rnd() < .12) { for (let k = 0; k < 9; k++) L.bush2.push({ x: x + R(-38, 38), z: z + R(-38, 38), sx: R(7, 12), sy: R(8, 12), sz: R(7, 12), kind: 5, col: C.green, seed: rnd() }); continue; }
    for (const a of [-27, 0, 27]) for (const b of [-24, 24]) { if (rnd() < (d > 1600 ? .45 : .22)) continue; low(x + a + R(-3, 3), z + b + R(-6, 6)); } for (let k = 0; k < (d > 1500 ? 3 : 7); k++) L.bush2.push({ x: x + R(-42, 42), z: z + pick([-1, 0, 1]) * 41 + R(-3, 3), sx: R(6, 10), sy: R(7, 11), sz: R(6, 10), kind: 5, col: C.green, seed: rnd() }); }
  for (let i = -21; i <= 20; i++) for (let j = 9; j <= 20; j++) { const x = 55 + i * P, z = j * P; land(i, j, 0); const mid = Math.exp(-Math.pow((x - 120) / 620, 2)) * Math.exp(-(j - 9) / 6); if (rnd() < mid * .85) { const s = pick([0, 0, 1, 3]), w = fit(R(26, 36), s), d = fit(R(24, 32), s), h = 4.6 + floor(R(50, 90) + R(20, 130) * mid); box('box2', x + R(-8, 8), 0, z + R(-8, 8), w, h, d, 0, s ? pick(tones) : C.steel, s); if (rnd() < .5) low(x + 30, z + 24, true); } else for (const a of [-26, 22]) for (const b of [-22, 24]) if (rnd() < .7) low(x + a, z + b, true); }
  return { L, buildings, named, map };
};
/* where groups of trees stand in the park, so that the lawns between them stay open */
VC.bigGrove = (x, z) => Math.sin(x * .031 + 1.3) + Math.sin(z * .043 - .6) + Math.sin((x - z) * .022) > .35;
})();
