/* VYREX City: the town plan. Every building stands for one computer, every road for a cable,
   the cars for messages and the light bridge for the internet. The plan comes from a fixed
   seed, so the city looks the same at every start.

   Blocks are 10 apart with their middles at 5, 15, 25..., so the roads run at 0, 10, 20... */
'use strict';
(() => {
const R = 57, ROAD = 1.45;
const C = VC.COL = { good: [.16, .92, 1.15], bad: [2.4, .16, .08], amber: [1.7, .85, .18], gold: [1.6, 1.0, .35], white: [1.1, 1.2, 1.35] };
VC.bridgeY = z => { const s = VC.clamp((z - 57) / 150); return 15 * s * s * (3 - 2 * s); };

/* the buildings a story can name; block = middle of the block they own */
const NAMED = { web: [5, 35], mail: [-5, 35], staff: [-25, 15], files: [25, 15], vault: [5, -25], bait: [-15, -25] };

/* without hosts: the show city. With hosts (twin.js): only the computers in the running VYREX,
   one building each, with parks between them, so nothing on the island is made up. */
VC.makeWorld = hosts => {
  const rnd = VC.rng(20261), L = { box: [], pillar: [], taper: [], roof: [], tree: [], ball: [], ring: [], rim: [], gem: [], virus: [], disc: [], rock: [] }, buildings = [], named = {};
  const put = (shape, x, y, z, sx, sy, sz, col, kind, more = {}) => { const o = { x, y, z, sx, sy, sz, col, kind, seed: rnd(), ...more }; L[shape].push(o); if (more.of) more.of.parts.push(o); return o; };
  const house = (x, z, w, d, h, key) => { const b = { id: buildings.length, x, z, w, d, h, key, parts: [], inf: 0, sh: 0, al: 0, dk: 0, want: { inf: 0, sh: 0, al: 0, dk: 0 } }; buildings.push(b); if (key) named[key] = b; return b; };
  const SIGN = [[1.5, .75, .22], [.75, .42, 1.7], [1.1, 1.05, .95], [.28, 1.05, .55], [1.5, .75, .22]];
  const TONE = [[.10, .115, .16], [.13, .12, .14], [.085, .105, .15], [.15, .135, .13], [.09, .12, .13]];

  put('disc', 0, 0, 0, 1, 1, 1, [1, 1, 1], 0); put('rock', 0, -.02, 0, 1, 1, 1, [1, 1, 1], 7);
  put('rim', 0, .25, 0, 56.6, 56, 56.6, [.55, .95, 1.4], 1); put('rim', 0, .12, 0, 54.4, 30, 54.4, [.16, .28, .42], 1);

  /* ordinary blocks */
  const taken = new Set(Object.values(NAMED).map(String)), park = (bx, bz, n) => { for (let i = 0; i < n; i++) tree(bx + (rnd() - .5) * 6.4, bz + (rnd() - .5) * 6.4, .7 + rnd() * .7); };
  if (hosts) plan(hosts);
  for (let bx = -45; bx <= 45; bx += 10) for (let bz = -45; bz <= 45; bz += 10) {
    const r = Math.hypot(bx, bz); if (hosts || r > 50 || r < 8 || taken.has(String([bx, bz]))) continue;
    const near = VC.clamp(1 - Math.abs(r - 21) / 26), dice = rnd(), s = 3.25;
    if (dice < .11) { park(bx, bz, 9); continue; }
    const cells = dice < .34 ? [[0, 0, 5.7, 5.7]] : dice < .62 ? [[-1.6, 0, 2.8, 5.8], [1.6, 0, 2.7, 5.8]] : [[-1.6, -1.6, 2.8, 2.8], [1.6, -1.6, 2.7, 2.8], [-1.6, 1.6, 2.8, 2.7], [1.6, 1.6, 2.7, 2.7]];
    for (const [ox, oz, w, d] of cells) { if (cells.length > 2 && rnd() < .12) { tree(bx + ox, bz + oz, 1.1); continue; }
      const h = 1.8 + rnd() * 2.4 + near * near * (3.2 + rnd() * 6.2) * (cells.length === 1 ? 1.15 : 1), b = house(bx + ox, bz + oz, w, d, h), t = TONE[Math.floor(rnd() * TONE.length)];
      const tall = h > 6.2 && rnd() < .75, h1 = tall ? h * (.55 + rnd() * .15) : h; put('box', b.x, 0, b.z, w, h1, d, t, 0, { of: b });
      if (tall) { const k = .74; put('box', b.x, h1, b.z, w * k, h - h1, d * k, t, 0, { of: b }); }
      if (h > 5 && rnd() < .55) { const c = SIGN[Math.floor(rnd() * SIGN.length)], q = tall ? .74 : 1, e = .06; for (const s of [-1, 1]) { put('box', b.x, h - .02, b.z + s * d * q / 2, w * q + e, e, e, c, 1); put('box', b.x + s * w * q / 2, h - .02, b.z, e, e, d * q + e, c, 1); } if (rnd() < .6) { const s = rnd() < .5 ? -1 : 1, y0 = 1.2 + rnd(); put('box', b.x + s * (w / 2 + .1), y0, b.z + d * .3 * (rnd() < .5 ? -1 : 1), .12, Math.min(h1 - y0 - .4, 2.6 + rnd() * 2), .5, c.map(v => v * .9), 1); } }
      const k = tall ? .7 : 1; if (rnd() < .7) put('box', b.x + (rnd() - .5) * w * .35 * k, h, b.z + (rnd() - .5) * d * .35 * k, .7, .35, .6, [.07, .08, .10], 2, { of: b });
      if (h > 7 && rnd() < .7) { put('box', b.x, h, b.z, .07, 1.7, .07, [.12, .13, .16], 2, { of: b }); put('ball', b.x, h + 1.75, b.z, .09, .09, .09, [2.4, 2.2, 1.7], 1); }
      else if (h < 3.4 && w < 3 && rnd() < .5) put('roof', b.x, h, b.z, w * 1.04, .9, d * 1.04, [.12, .07, .06], 2, { of: b }); }
  }
  function tree(x, z, s) { put('pillar', x, 0, z, .14, .5 * s, .14, [.08, .06, .05], 2); put('tree', x, .35 * s, z, 1.1 * s, 1.7 * s, 1.1 * s, [.035, .10 + rnd() * .03, .065], 6); }

  function plan(list) {
    const all = []; for (let x = -45; x <= 45; x += 10) for (let z = -45; z <= 45; z += 10) { const r = Math.hypot(x, z); if (r < 50 && r > 8) all.push([x, z]); }
    const roomy = all.filter(([x, z]) => (Math.abs(x) - 15) % 20 === 0 && (Math.abs(z) - 15) % 20 === 0 && Math.hypot(x, z) < 46), slots = (list.length <= roomy.length ? roomy : all).slice();
    /* computers open to the internet stand on the side of the bridge */
    for (const o of list) { if (!slots.length) break; slots.sort((a, b) => (Math.hypot(...a) - (o.exposed ? a[1] : -a[1]) * 1.1) - (Math.hypot(...b) - (o.exposed ? b[1] : -b[1]) * 1.1)); const [x, z] = slots.shift(), b = house(x, z, 5.6, 5.6, 3.4 + 8 * o.size, null), t = TONE[1]; taken.add(String([x, z])); b.host = o; o.b = b;
      put('box', x, 0, z, 6.4, .5, 6.4, [.10, .11, .14], 2); put('box', x, .5, z, 5.6, b.h * .62, 5.6, t, 0, { of: b }); put('box', x, .5 + b.h * .62, z, 4.4, b.h * .38 - .5, 4.4, t, 0, { of: b }); const c = o.jewel ? C.gold : [.55, .75, 1]; for (const s of [-1, 1]) { put('box', x, b.h - .02, z + s * 2.2, 4.46, .09, .09, c, 1); put('box', x + s * 2.2, b.h - .02, z, .09, .09, 4.46, c, 1); } if (o.jewel) put('roof', x, b.h, z, 3.4, 1.5, 3.4, [.8, .42, .12], 3, { of: b }); }
    for (const [x, z] of all) if (!taken.has(String([x, z]))) park(x, z, 1 + Math.floor(rnd() * 3));
  }

  /* named buildings */
  if (!hosts) {
  { const [x, z] = NAMED.web, b = house(x, z, 6, 6, 7.4, 'web'); put('box', x, 0, z, 6.2, 1.6, 6.2, [.12, .13, .17], 0, { of: b }); put('box', x, 1.6, z, 5.2, 5.8, 5.2, [.10, .13, .19], 0, { of: b });
    for (const s of [-1, 1]) put('box', x + s * 0, 4.1, z + s * 2.72, 3.9, 2.2, .12, [.42, .62, 1.25], 1); put('box', x - 2.72, 4.1, z, .12, 2.2, 3.9, [.42, .62, 1.25], 1); put('box', x, 7.4, z, 3.2, .5, 3.2, [.08, .09, .12], 2, { of: b }); }
  { const [x, z] = NAMED.mail, b = house(x, z, 6, 6, 8.6, 'mail'); put('box', x, 0, z, 6.2, 2.7, 5, [.16, .12, .11], 0, { of: b }); put('roof', x, 2.7, z, 6.6, 1.5, 5.4, [.16, .07, .06], 2, { of: b }); put('box', x + 1.7, 0, z + 1.5, 1.7, 7, 1.7, [.17, .13, .12], 0, { of: b }); put('roof', x + 1.7, 7, z + 1.5, 2.1, 1.9, 2.1, [.18, .07, .06], 2, { of: b });
    for (const [a, c, r] of [[0, .88, 0], [.88, 0, Math.PI / 2]]) for (const s of [-1, 1]) put('pillar', x + 1.7 + a * s, 5.6, z + 1.5 + c * s, a ? .06 : 1, 1, a ? 1 : .06, [1.5, 1.25, .8], 1); }
  { const [x, z] = NAMED.staff, b = house(x, z, 7, 7, 3.4, 'staff'); for (const ox of [-2.3, 0, 2.3]) for (const oz of [-1.8, 1.8]) { const h = 1.7 + rnd() * .5; put('box', x + ox, 0, z + oz, 1.9, h, 2.4, [.17, .14, .12], 0, { of: b }); put('roof', x + ox, h, z + oz, 2.2, 1.1, 2.7, [.17, .075, .055], 2, { of: b }); } }
  { const [x, z] = NAMED.files, b = house(x, z, 6, 6, 7.6, 'files'); for (let i = 0; i < 5; i++) { put('box', x, .25 + i * 1.5, z, 5.8, 1.12, 4.6, [.10, .115, .15], 0, { of: b }); put('box', x, i * 1.5, z, 5.1, .3, 3.9, [.20, .75, .55], 1); } put('box', x, 7.35, z, 6, .25, 4.8, [.08, .09, .11], 2, { of: b }); }
  for (const key of ['vault', 'bait']) { const [x, z] = NAMED[key], b = house(x, z, 6.4, 6.4, 6.6, key), kind = key === 'vault' ? 3 : 5; put('pillar', x, 0, z, 6.8, .5, 6.8, [.5, .35, .15], kind, { of: b }); put('pillar', x, .5, z, 4.6, 3.6, 4.6, [1, .7, .3], kind, { of: b }); put('pillar', x, 4.1, z, 6.3, .5, 6.3, [1, .7, .3], kind, { of: b }); put('ball', x, 4.5, z, 2.3, 1.9, 2.3, [1, .7, .3], kind, { of: b });
    for (let i = 0; i < 10; i++) { const a = i / 10 * 6.2832; put('pillar', x + Math.cos(a) * 2.8, .5, z + Math.sin(a) * 2.8, .42, 3.6, .42, [1, .7, .3], kind, { of: b }); } }

  }
  /* the VYREX tower */
  const T = named.vyrex = house(0, 0, 8, 8, 27, 'vyrex'); let y = 0, r = 7.4; for (const [h, k] of [[.7, 1], [.6, .84]]) { put('pillar', 0, y, 0, r, h, r, [.07, .09, .12], 2, { of: T }); y += h; r *= k; }
  for (const h of [5.4, 5, 4.6, 4.2]) { r *= .74; put('taper', 0, y, 0, r / .74 * .8, h, r / .74 * .8, C.good.map(v => v * .8), 4, { of: T }); y += h; r *= 1.08; put('pillar', 0, y - .05, 0, r * 1.02, .16, r * 1.02, C.white.map(v => v * 1.1), 1); }
  T.top = y + 2.6; put('taper', 0, y, 0, .5, 1.4, .5, C.good, 4, { of: T });
  for (let i = 0; i < 4; i++) { const a = i / 4 * 6.2832 + .785; put('box', Math.cos(a) * 9.4, 0, Math.sin(a) * 9.4, .5, 3.4, .5, [.10, .12, .16], 2); put('gem', Math.cos(a) * 9.4, 4, Math.sin(a) * 9.4, .34, .5, .34, C.good, 1); }

  /* the gate where the bridge lands */
  for (const s of [-1, 1]) { put('box', s * 3.3, 0, 55, 1.3, 6.4, 1.3, [.12, .13, .17], 0); put('gem', s * 3.3, 7.1, 55, .4, .6, .4, C.white, 1); for (let i = 1; i < 7; i++) { const a = Math.asin((3.3 + i * 3.3) / 55.4) * s; put('box', Math.sin(a) * 55.4, 0, Math.cos(a) * 55.4, 3.4, 2, .5, [.10, .11, .15], 2, { rot: a }); } } put('box', 0, 5.7, 55, 6, .35, .35, C.white.map(v => v * .8), 1);
  /* street lights at the crossings */
  for (let i = -5; i <= 5; i++) for (let j = -5; j <= 5; j++) { const x = i * 10, z = j * 10; if (Math.hypot(x, z) > 52 || (!i && !j)) continue; const o = i === 0 ? 2.5 : 1.8; put('box', x + o, 0, z + 1.8, .07, 1.5, .07, [.10, .10, .12], 2); put('box', x + o, 1.5, z + 1.8, .24, .09, .24, [2.6, 1.7, .8], 1); }
  put('box', 9999, 0, 0, 1, 1, 1, [0, 0, 0], 1); for (const k in L) if (!L[k].length) put(k, 0, -500, 0, .01, .01, .01, [0, 0, 0], 2);

  /* cars: [start x, z, direction x, z, speed, phase, length, 0, r, g, b, on the bridge] */
  const cars = [], paint = () => { const d = rnd(); return d < .55 ? [1.5, 1.25, .85] : d < .85 ? [.65, .95, 1.7] : [1.7, .75, .30]; }, lane = (x, z, dx, dz, len, n, br) => { for (let i = 0; i < n; i++) cars.push([x, z, dx, dz, 3.2 + rnd() * 2.6, rnd(), len, 0, ...paint(), br ? 1 : 0]); };
  for (let k = -5; k <= 5; k++) { const e = Math.sqrt(Math.max(0, 53.5 * 53.5 - k * k * 100)), o = k ? .62 : .95; if (k) { const n = Math.round(e / 11); lane(k * 10 - o, -e, 0, 1, 2 * e, n); lane(k * 10 + o, e, 0, -1, 2 * e, n); lane(-e, k * 10 + o, 1, 0, 2 * e, n); lane(e, k * 10 - o, -1, 0, 2 * e, n); }
    else for (const s of [-1, 1]) { lane(s * .95, s * 12, 0, s, 41, 4); lane(-s * .95, s * 53, 0, -s, 41, 4); lane(s * 12, -s * .62, s, 0, 41, 3); lane(s * 53, s * .62, -s, 0, 41, 3); } }
  lane(.95, 57, 0, 1, 146, 26, true); lane(-.95, 203, 0, -1, 146, 26, true);
  for (const b of buildings) b.lift = b.h;
  return { L, cars, buildings, named, R };
};

/* the way along the streets between two points; the tower's square is walked around */
VC.route = (from, to) => {
  const G = 5, key = (a, b) => a + ',' + b, ok = (a, b) => Math.hypot(a, b) * 10 <= 53 && !(a === 0 && b === 0), snap = p => { let best = null; for (let a = -G; a <= G; a++) for (let b = -G; b <= G; b++) if (ok(a, b)) { const d = Math.hypot(a * 10 - p[0], b * 10 - p[1]); if (!best || d < best[0]) best = [d, a, b]; } return [best[1], best[2]]; };
  const s = snap(from), e = snap(to), seen = { [key(...s)]: null }, q = [s]; while (q.length) { const c = q.shift(); if (c[0] === e[0] && c[1] === e[1]) break; for (const [dx, dz] of [[0, -1], [1, 0], [-1, 0], [0, 1]]) { const n = [c[0] + dx, c[1] + dz]; if (ok(...n) && !(key(...n) in seen)) { seen[key(...n)] = c; q.push(n); } } }
  const out = []; for (let c = e; c; c = seen[key(...c)]) out.unshift([c[0] * 10, c[1] * 10]); return out;
};
})();
