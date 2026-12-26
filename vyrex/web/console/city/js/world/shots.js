/* VYREX World: where the cameras stand. A shot is a function of the seconds since it began; it gives
   the place of the eye (e) and what it looks at (l) on the flat map, and how wide the lens is.
   Between two shots the camera flies; it never cuts, except to the wall with twelve pictures. */
'use strict';
(() => {
const { V, clamp, mix } = VC, { GRID, CITY } = VC.PLANET, TAU = Math.PI * 2, { sin, cos, min, max } = Math, soft = u => { u = clamp(u); return u * u * u * (u * (u * 6 - 15) + 10); }, go = (t, sec) => 1 - Math.exp(-t / sec * 2.2);
const lane = v => Math.round(v / GRID) * GRID, rad = Math.PI / 180;
/* round an attacker: from angle a, turning w per second, r away, at height h, looking at height l */
const orbit = (T, a, w, r, h, l, fov = 46, dr = 0) => t => ({ e: [T.d.x + sin(a + w * t) * (r + dr * go(t, 7)), h, T.d.z + cos(a + w * t) * (r + dr * go(t, 7))], l: [T.d.x, l, T.d.z], fov });
/* in the street in front of it, near the ground: the houses are walls left and right */
const street = (T, from, to, l, fov = 60, y = 3.4) => t => { const u = go(t, 7); return { e: [lane(T.d.x), mix(y, y + 3, u), T.d.z + mix(from, to, u)], l: [mix(lane(T.d.x), T.d.x, .6 + .4 * u), mix(l * .55, l, u), T.d.z], fov }; };
const near = (T, a, b, sec, l, fov = 60) => t => { const u = go(t, sec); return { e: T.at(mix(a[0], b[0], u), mix(a[1], b[1], u), mix(a[2], b[2], u)), l: T.at(l[0], l[1], l[2]), fov }; };

VC.Shots = {
  /* the whole planet */
  home(s) { const a = s.t / 160 * TAU, yaw = .155 * sin(a), p = .435 + .02 * sin(a * 1.7 + 1), d = mix(742, 700, soft(s.near)) + 10 * sin(a * 1.3), at = [0, -3, -8]; return { eye: [at[0] + sin(yaw) * cos(p) * d, at[1] + sin(p) * d, at[2] + cos(yaw) * cos(p) * d], look: at, up: [0, 1, 0], fov: s.wide ? 39 : 58 }; },
  /* out of deep space down to the planet */
  space: t => { const u = go(t, 8.5); return { eye: [mix(-900, 0, u), mix(1150, 330, u), mix(2300, 672, u)], look: [0, mix(-420, -3, u), -8], up: [0, 1, 0], fov: mix(30, 39, u) }; },
/* the last picture: from the dark side of the city, over the roofs to the tower, and the sun comes up behind it */
  sunrise: t => { const u = soft(t / 16), a = .25 + .11 * u, r = mix(296, 262, u); return { e: [sin(a) * r, mix(98, 140, u), cos(a) * r], l: [-sin(a) * 30, mix(78, 96, u), -cos(a) * 30], fov: 50 }; },
  /* along the boulevard to the tower, between the giants */
  ride: t => { const u = clamp(t / 11), v = u * u * (3 - 2 * u) * .55 + u * .45; return { e: [sin(u * 5) * 1.6, mix(3.2, 8, v), mix(CITY - 14, 74, v)], l: [0, mix(26, 92, v), 0], fov: 64 }; },
  /* low round the city, the sun behind it */
  round: (a0, w) => t => { const a = a0 + w * t; return { e: [sin(a) * 330, 128 + 12 * sin(t * .4), cos(a) * 330], l: [sin(a + .5) * 40, 46, cos(a + .5) * 40], fov: 52 }; },
  /* close to the head of the tower, and round it while all twelve beams fire */
  head: t => { const u = go(t, 5), a = .5 - .06 * t; return { e: [sin(a) * mix(110, 88, u), mix(120, 134, u), cos(a) * mix(110, 88, u)], l: [0, 140, 0], fov: 56 }; },
  storm: t => { const a = -.5 + .24 * t, u = go(t, 6), r = mix(150, 205, u); return { e: [sin(a) * r, mix(176, 226, u), cos(a) * r], l: [0, mix(108, 70, u), 0], fov: 60 }; },
  /* over the shoulder of the tower, when it acts */
  crown: (T, side) => t => { const l = Math.hypot(T.d.x, T.d.z), x = T.d.x / l, z = T.d.z / l, u = go(t, 6), b = mix(62, 74, u), q = side * mix(52, 66, u) * (1 + .5 * clamp((185 - l) / 80)); return { e: [-x * b - z * q, 186 + 14 * u, -z * b + x * q], l: [T.d.x * .78, mix(88, 66, u), T.d.z * .78], fov: 47 }; },
  /* what each attack looks like when it attacks (bad) and while VYREX looks at it (good) */
  kinds: {
    ransom: T => ({ bad: street(T, 118, 88, 76, 60, 33), good: orbit(T, .95, -.055, 122, 78, 66) }),
    guess: T => ({ bad: t => { const u = clamp(.10 + t / 9 * .62), H = T.at(0, 45, 9), F = T.at(196, 104, 62), p = V.mix(F, H, u); p[1] += sin(u * Math.PI) * 24 + 30; p[0] -= 16; p[2] += 26; return { e: p, l: V.add(H, [0, mix(6, -1, u), 0]), fov: 58 }; }, good: orbit(T, -.55, .06, 104, 50, 40) }),
    trojan: T => ({ bad: orbit(T, -.62, .05, 112, 30, 46, 52, -16), good: orbit(T, 1.75, -.07, 118, 66, 46) }),
    thief: T => ({ bad: near(T, [82, 56, 74], [58, 48, 58], 7, [8, 42, 4], 56), good: near(T, [-66, 92, -34], [-54, 84, -42], 7, [14, 36, 8], 54) }),
    worm: T => ({ bad: t => { const h = T.at(...T.way(T.s + .1)), a = T.s - .75, k = mix(112, 92, go(t, 6)); return { e: [T.d.x + cos(a) * k, 62 + 6 * sin(t * .8), T.d.z + sin(a) * k], l: [mix(T.d.x, h[0], .5), 22, mix(T.d.z, h[2], .5)], fov: 58 }; }, good: orbit(T, -.7, .08, 98, 66, 18) }),
    web: T => ({ bad: t => { const u = go(t, 7); return { e: [T.d.x + mix(56, 26, u), mix(74, 92, u), T.d.z + mix(140, 104, u)], l: [T.d.x, 100, T.d.z], fov: 50 }; }, good: street(T, 112, 88, 88, 60, 36) }),
    phish: T => ({ bad: t => { const u = soft(t / 7); return { e: [T.d.x + mix(26, 46, u), mix(128, 40, u), T.d.z + mix(62, 74, u)], l: [T.d.x, mix(92, 46, u), T.d.z - 6], fov: 56 }; }, good: orbit(T, -.9, .07, 92, 56, 42) }),
    data: T => ({ bad: t => { const u = go(t, 7); return { e: [T.d.x + mix(46, 12, u), mix(212, 172, u), T.d.z + mix(84, 58, u)], l: [T.d.x, 114, T.d.z], fov: 58 }; }, good: orbit(T, .55, -.06, 126, 74, 78, 52) }),
    remote: T => ({ bad: near(T, [-30, 52, 66], [-16, 56, 52], 7, [2, 104, 0], 66), good: orbit(T, .8, -.07, 120, 116, 88) }),
    miner: T => ({ bad: orbit(T, .2, .16, 88, 80, 64, 54, -8), good: orbit(T, -.75, .07, 112, 38, 58, 50) }),
    wipe: T => ({ bad: t => { const u = go(t, 7); return { e: [T.d.x + mix(104, 86, u), mix(66, 52, u), T.d.z + mix(76, 62, u)], l: [T.d.x - 4, 30, T.d.z - 4], fov: 54 }; }, good: orbit(T, .15, .08, 122, 74, 28, 50) }),
    hidden: T => ({ bad: near(T, [-34, 44, 96], [-22, 36, 70], 7, [0, 16, 0], 52), good: t => { const u = go(t, 7); return { e: [T.d.x + mix(30, -20, u), mix(150, 104, u), T.d.z + mix(96, 78, u)], l: [T.d.x, 14, T.d.z], fov: 50 }; } }),
  },
  /* one picture of the wall */
  cell: (T, i) => t => orbit(T, .35 * sin(t * .11 + i), 0, T.top * .9 + 62, T.top * .56 + 24, T.top * .47, 50)(t),
  soft, rad,
};
})();
