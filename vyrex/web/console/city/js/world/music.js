/* VYREX World: the music. One slow piece for piano, strings and bass in a large hall. Nothing is
   recorded or downloaded: the instruments are computed when the show starts, and the piano part is
   made up while it plays, so it can run for a whole day without a loop.
   The music tells the same story as the picture. Every mood uses the notes of D major: dark chords
   while an attack runs, chords that wait while two people decide, and the way home when VYREX acts.
   All other sounds are notes of the chord that is playing. No sirens, no ticking, no buzzing. */
'use strict';
(() => {
const hz = n => 440 * Math.pow(2, (n - 69) / 12), { PI, sin, cos, exp, floor, sqrt } = Math, TAU = PI * 2, BEAT = 60 / 66, HALF = BEAT / 2;
const SCALE = [1, 2, 4, 6, 7, 9, 11], inScale = n => SCALE.includes(((n % 12) + 12) % 12);
/* chords: the bass, then the strings. The other numbers say how much each player does */
const D = [38, [57, 62, 66, 69]], Dhi = [38, [57, 62, 66, 73]], A = [37, [57, 61, 64, 69]], Asus = [45, [57, 62, 64, 69]], Bm = [35, [54, 62, 66, 69]], Bm9 = [35, [54, 61, 62, 66]], G = [43, [55, 62, 66, 71]], G2 = [31, [55, 59, 62, 69]], Em = [40, [55, 59, 66, 67]], Fm = [42, [54, 57, 64, 69]];
const MOOD = {
  dawn: { ch: [Dhi, G, Bm, Asus], strings: .75, high: .30, piano: .45, left: .55, bass: .55, from: 66, to: 83 },
  city: { ch: [D, A, Bm, G, D, Fm, G, Asus], strings: .65, high: .20, piano: .75, left: .80, bass: .60, from: 64, to: 81 },
  attack: { ch: [Bm9, G2, Em, Fm], strings: .85, high: 0, piano: .40, left: 0, bass: .85, pulse: .60, from: 54, to: 71 },
  tense: { ch: [Bm9, Em, Bm, G2], strings: .70, high: 0, piano: .30, left: 0, bass: .70, pulse: .30, from: 59, to: 74 },
  decide: { ch: [Em, Asus], strings: .80, high: .20, piano: .30, left: 0, bass: .60, pulse: .35, from: 62, to: 74 },
  final: { ch: [D, A, Bm, G], strings: 1, high: .75, piano: .75, left: .70, bass: .95, drum: .55, from: 66, to: 85 },
  win: { ch: [G, D, Asus, Dhi], strings: .95, high: .65, piano: .85, left: .80, bass: .80, from: 66, to: 86 },
};
const FIGURE = [[0, 3, 6, 8, 11], [0, 2, 3, 8], [0, 6, 8, 14], [2, 3, 6, 10], [0, 4, 7, 8, 12], [0, 8], [3, 4, 6, 11]];

/* every attacker has its own few notes. [who plays, the notes, seconds between them, how loud]. When the attack is
   stopped the same rhythm comes back with the notes of the home chord, so everybody hears that it is over */
const GIANT = {
  ransom: ['key', [35, 38, 37, 35], .62, .38], worm: ['pulse', [47, 49, 50, 52, 50, 49, 47, 45, 47], .13, .23], trojan: ['drum', [50, 50, 50], .42, .31], thief: ['bell', [81, 78, 73], .85, .17], phish: ['bell', [90, 86, 83, 81, 78, 74], .13, .17], remote: ['key', [50, 57, 62, 69, 74], .17, .26],
  hidden: ['key', [42, 35, 37], .95, .34], miner: ['pulse', [43, 43, 43, 43, 43, 43, 43, 43, 43], .16, .28], data: ['key', [54, 59, 62, 66, 71, 74, 78], .11, .23], web: ['key', [55, 61, 54, 61], .30, .30], wipe: ['bell', [86, 83, 79, 76, 73], .22, .19], guess: ['bell', [74, 74, 74, 74, 74, 74, 74, 73], .15, .13],
}, HOME = [62, 66, 69, 74, 78, 81, 86];

/* a struck string: partials that ring out one after the other, two strings a little apart */
function string(rate, midi) {
  const f = hz(midi), len = midi < 50 ? 6.5 : midi < 66 ? 5 : 3.6, N = floor(rate * len), o = new Float32Array(N), B = .00032 * Math.pow(2, (midi - 60) / 14), tau = 2.5 * Math.pow(2, -(midi - 50) / 24);
  for (let k = 1; k <= 14; k++) { const fk = f * k * sqrt(1 + B * k * k); if (fk > 6200) break; const amp = Math.pow(k, -1.25) * exp(-fk / 2300) * (.35 + Math.abs(sin(PI * k * .13)));
    for (const [cents, part, slow] of [[.9997, .42, 1], [1.0004, .34, 1.15], [1, .24, 3]]) { const w = TAU * fk * cents / rate, d = exp(-1 / (rate * tau * slow / (1 + .32 * (k - 1)))), c = 2 * cos(w) * d, e = d * d; let a = 0, b = -sin(w) * amp * part / d; for (let i = 0; i < N; i++) { const y = c * a - e * b; b = a; a = y; o[i] += y; } } }
  /* the felt of the hammer, and an end without a click */
  let z = 0; for (let i = 0; i < rate * .03; i++) { z += (Math.random() * 2 - 1 - z) * .06; o[i] += z * .20 * exp(-i / (rate * .006)); } const up = rate * .005, off = rate * .4; let e = 0; for (let i = 0; i < N; i++) { if (i < up) o[i] *= .5 - .5 * cos(PI * i / up); if (i > N - off) o[i] *= (N - i) / off; if (i < rate * .4) e += o[i] * o[i]; } const g = .16 / sqrt(e / (rate * .4)); for (let i = 0; i < N; i++) o[i] *= g; return o;
}
/* a small glass bell */
function glass(rate, f = hz(74)) { const N = floor(rate * 3.4), o = new Float32Array(N); for (const [k, a, t] of [[1, 1, 1.1], [2.003, .20, .55], [3.01, .16, .22], [4.21, .07, .10]]) { const w = TAU * f * k / rate; for (let i = 0; i < N; i++) o[i] += a * sin(w * i) * exp(-i / (rate * t)); } const up = rate * .008; for (let i = 0; i < N; i++) o[i] *= .32 * Math.min(1, i / up) * Math.min(1, (N - i) / (rate * .3)); return o; }
/* the hall: the longer a sound stays in it, the softer and darker it gets */
function hall(ac) { const R = ac.sampleRate, N = floor(R * 4.4), b = ac.createBuffer(2, N, R); for (let c = 0; c < 2; c++) { const d = b.getChannelData(c), pre = floor(R * (.021 + c * .004)); let y = 0, z = 0; for (let i = pre; i < N; i++) { const t = (i - pre) / R, k = 1 - exp(-TAU * (700 + 5200 * exp(-t * 1.7)) / R); y += (Math.random() * 2 - 1 - y) * k; z += (y - z) * k; d[i] = z * exp(-t * 1.55) * Math.min(1, t / .012); } } return b; }

VC.WorldScore = class {
  constructor() { this.on = true; this.level = .8; this.mood = 'dawn'; this.was = ''; this.n = 0; this.zero = 0; this.turn = 0; this.last = 69; this.fig = FIGURE[0]; this.votes = 0; this.piano = new Map(); this.count = {}; let s = 7; this.rnd = () => { s = (s * 16807) % 2147483647; return s / 2147483647; }; }
  /* browsers only allow sound after the first key or touch */
  start() { if (this.ac) { if (this.ac.state === 'suspended') this.ac.resume?.(); return; } const K = globalThis.AudioContext || globalThis.webkitAudioContext; if (!K || !this.on) return; try { this.open(new K()); const L = [...this.list]; const f = () => { if (L.length) { this.tune(L.shift()); setTimeout(f, 30); } }; f(); } catch { this.ac = null; } }
  open(ac) {
    const G = (v, to) => { const g = ac.createGain(); g.gain.value = v; g.connect(to); return g; }, F = (type, f, to, gain = 0) => { const b = ac.createBiquadFilter(); b.type = type; b.frequency.value = f; b.gain.value = gain; b.Q.value = .5; b.connect(to); return b; }, C = (thr, ratio, a, r, to) => { const c = ac.createDynamicsCompressor(); c.threshold.value = thr; c.ratio.value = ratio; c.attack.value = a; c.release.value = r; c.knee.value = 12; c.connect(to); return c; };
    this.ac = ac; this.out = G(this.on ? this.level : 0, ac.destination); const end = C(-5, 14, .003, .16, this.out), glue = C(-16, 1.8, .04, .45, end); this.all = F('lowpass', 15000, F('highshelf', 4200, F('highpass', 28, glue), -5)); this.bed = G(.9, this.all);
    const room = ac.createConvolver(); room.buffer = hall(ac); room.connect(G(.62, this.all)); this.hall = F('lowpass', 5200, F('highpass', 170, room));
    /* an echo that goes from one side to the other */
    const l = ac.createDelay(2), r = ac.createDelay(2), dark = F('lowpass', 1700, l), back = G(.34, dark), pl = ac.createStereoPanner(), pr = ac.createStereoPanner(); l.delayTime.value = BEAT * .75; r.delayTime.value = BEAT * .75; pl.pan.value = -.6; pr.pan.value = .6; l.connect(pl); l.connect(r); r.connect(pr); r.connect(back); pl.connect(this.all); pr.connect(this.all); pl.connect(this.hall); this.echo = G(.30, dark);
    /* bowed strings: a soft row of partials; their pitch drifts a little, as with people */
    const N = 14, im = new Float32Array(N), re = new Float32Array(N); for (let i = 1; i < N; i++) im[i] = Math.pow(i, -1.55) * (i % 2 ? 1 : .8); this.bow = ac.createPeriodicWave(re, im); this.drift = []; for (const [f, a] of [[.17, 5], [.23, -5], [4.7, 2.5]]) { const o = ac.createOscillator(), g = ac.createGain(); o.frequency.value = f; g.gain.value = a; o.connect(g); o.start(); this.drift.push(g); }
    const nb = this.nb = ac.createBuffer(1, ac.sampleRate * 3, ac.sampleRate), q = nb.getChannelData(0); let z = 0; for (let i = 0; i < q.length; i++) { z += (Math.random() * 2 - 1 - z) * .25; q[i] = z; }
    const g = this.glass = ac.createBuffer(1, floor(ac.sampleRate * 3.4), ac.sampleRate); g.getChannelData(0).set(glass(ac.sampleRate)); this.list = [66, 58, 74, 50, 82, 42, 62, 70, 54, 78, 46, 38, 34, 86]; this.next = ac.currentTime + .15;
  }
  tune(m) { const d = string(this.ac.sampleRate, m), b = this.ac.createBuffer(1, d.length, this.ac.sampleRate); b.getChannelData(0).set(d); this.piano.set(m, b); }
  toggle() { this.on = !this.on; if (this.on) this.start(); this.turnTo(); return this.on; }
  louder(by) { this.level = Math.max(0, Math.min(1, this.level + by)); this.turnTo(); }
  turnTo() { if (this.ac) this.out.gain.setTargetAtTime(this.on ? this.level * this.level * 1.25 : 0, this.ac.currentTime, .12); }

  /* ---- the players. t is the time on the clock of the sound card ---- */
  send(node, pan, wet, echo = 0, to = this.bed) { const p = this.ac.createStereoPanner(), w = this.ac.createGain(); p.pan.value = pan; w.gain.value = wet; node.connect(p); p.connect(to); p.connect(w); w.connect(this.hall); if (echo) { const e = this.ac.createGain(); e.gain.value = echo; p.connect(e); e.connect(this.echo); } }
  key(t, n, v, { wet = .55, echo = .5, pan = (n - 66) / 46, to } = {}) { let best = null; for (const m of this.piano.keys()) if (best === null || Math.abs(m - n) < Math.abs(best - n)) best = m; if (best === null) return; const A = this.ac, s = A.createBufferSource(), g = A.createGain(), f = A.createBiquadFilter(); s.buffer = this.piano.get(best); s.playbackRate.value = Math.pow(2, (n - best) / 12); f.type = 'lowpass'; f.Q.value = .4; f.frequency.value = 900 + 3800 * v; g.gain.value = v * 1.35; s.connect(f); f.connect(g); this.send(g, Math.max(-.6, Math.min(.6, pan)), wet, echo, to); s.start(Math.max(t, A.currentTime)); }
  bell(t, n, v, pan = 0, wet = .9) { const A = this.ac, s = A.createBufferSource(), g = A.createGain(); s.buffer = this.glass; s.playbackRate.value = Math.pow(2, (n - 74) / 12); g.gain.value = v; s.connect(g); this.send(g, pan, wet, .35); s.start(Math.max(t, A.currentTime)); }
  strings(t, notes, v, rise = 2.2, dark = 900) { const A = this.ac, env = A.createGain(), off = A.createGain(), f = A.createBiquadFilter(), osc = []; f.type = 'lowpass'; f.Q.value = .3; f.frequency.setValueAtTime(dark * .55, t); f.frequency.linearRampToValueAtTime(dark, t + rise * 1.4); f.frequency.setTargetAtTime(dark * .72, t + rise * 1.6, 3); env.gain.setValueAtTime(0, t); env.gain.linearRampToValueAtTime(v, t + rise); f.connect(env); env.connect(off); this.send(off, 0, .75);
    notes.forEach((n, i) => { for (let k = 0; k < 3; k++) { const o = A.createOscillator(), g = A.createGain(), p = A.createStereoPanner(); o.setPeriodicWave(this.bow); o.frequency.value = hz(n); o.detune.value = [-6, .5, 7][k] + i; this.drift[k].connect(o.detune); g.gain.value = .0130 * (n > 70 ? .62 : 1); p.pan.value = [-.55, 0, .55][(k + i) % 3]; o.connect(g); g.connect(p); p.connect(f); o.start(t); osc.push(o); } }); return { off, osc }; }
  leave(x, t, sec = 1.1) { if (!x) return; x.off.gain.setTargetAtTime(0, t, sec); for (const o of x.osc) o.stop(t + sec * 7); }
  low(t, n, v, len) { const A = this.ac, g = A.createGain(); g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(v, t + .5); g.gain.setValueAtTime(v, t + len * .55); g.gain.linearRampToValueAtTime(0, t + len); for (const [k, a] of [[1, .044], [2, .026], [3, .009]]) { const o = A.createOscillator(), h = A.createGain(); o.frequency.value = hz(n < 36 ? n + 12 : n) * k; h.gain.value = a; o.connect(h); h.connect(g); o.start(t); o.stop(t + len + .05); } g.connect(this.bed); }
  pulse(t, n, v) { const A = this.ac, o = A.createOscillator(), f = A.createBiquadFilter(), g = A.createGain(); o.setPeriodicWave(this.bow); o.frequency.value = hz(n); f.type = 'lowpass'; f.Q.value = .5; f.frequency.setValueAtTime(520, t); f.frequency.exponentialRampToValueAtTime(150, t + .34); g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(v, t + .018); g.gain.setTargetAtTime(0, t + .05, .11); o.connect(f); f.connect(g); this.send(g, n % 2 ? .18 : -.18, .25); o.start(t); o.stop(t + 1); }
  drum(t, v, f = 62) { const A = this.ac, o = A.createOscillator(), g = A.createGain(); o.frequency.setValueAtTime(f * 1.5, t); o.frequency.exponentialRampToValueAtTime(f * .72, t + .16); g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(v, t + .012); g.gain.setTargetAtTime(0, t + .03, .22); o.connect(g); this.send(g, 0, .55); o.start(t); o.stop(t + 1.8); this.wind(t, .35, v * .35, 420, 160, .01); }
  wind(t, len, v, from, to, rise = .45, pan = 0) { const A = this.ac, s = A.createBufferSource(), f = A.createBiquadFilter(), g = A.createGain(); s.buffer = this.nb; s.loop = true; f.type = 'bandpass'; f.Q.value = .6; f.frequency.setValueAtTime(from, t); f.frequency.exponentialRampToValueAtTime(to, t + len); g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(v, t + len * rise); g.gain.linearRampToValueAtTime(0, t + len); s.connect(f); f.connect(g); this.send(g, pan, .7); s.start(t, this.rnd() * 2); s.stop(t + len + .05); }

  /* ---- the piece: called for every half beat ---- */
  half(t, n) {
    if (this.mood !== this.was && (n % 2 === 0 || this.mood === 'final')) { this.was = this.mood; this.zero = n; this.turn = 0; } const m = MOOD[this.was] || MOOD.dawn, k = (n - this.zero) % 16, R = this.rnd;
    if (k === 0) { const [b, c] = this.chord = m.ch[this.turn++ % m.ch.length]; this.leave(this.pad, t); this.leave(this.top, t); this.pad = this.strings(t, c, m.strings, 1.9, 700 + 500 * m.strings); this.top = m.high ? this.strings(t + .3, [c[1] + 12, c[3] + 12], m.high * .8, 3, 1500) : null; this.low(t, b, m.bass, BEAT * 8.4); if (R() > .5) this.fig = FIGURE[floor(R() * FIGURE.length)]; this.rest = R() > m.piano + .35; }
    const [b, c] = this.chord, soft = () => .85 + R() * .3, late = R() * .022;
    if (!this.rest && this.fig.includes(k) && R() < m.piano + .25) { const strong = k % 8 === 0, tones = c.flatMap(x => [x - 12, x, x + 12, x + 24]).filter(x => x >= m.from && x <= m.to); let to; if (strong || R() < .35) to = tones.sort((x, y) => Math.abs(x - this.last) - Math.abs(y - this.last))[floor(R() * 2.4)] ?? this.last; else { to = this.last; const d = this.last > m.to - 5 ? -1 : this.last < m.from + 5 ? 1 : R() < .5 ? -1 : 1; do to += d; while (!inScale(to)); } this.last = to; this.key(t + late, to, (strong ? .46 : .32) * soft() * (.6 + .5 * m.piano)); }
    if (m.left && k % 2 === 0) { const i = k / 2, x = [b + (b < 38 ? 12 : 0), c[0], c[1], c[2], c[0], c[1], c[2], c[1]][i]; this.key(t + late, x, (i ? .13 : .22) * m.left * soft(), { echo: .1, wet: .45 }); }
    if (m.pulse) this.pulse(t, (b < 38 ? b + 12 : b) + (k % 8 === 6 ? 7 : 0), .12 * m.pulse * (k % 4 === 0 ? 1 : k % 2 ? .45 : .7) * soft());
    if (m.drum && [0, 6, 8, 14].includes(k)) this.drum(t, .30 * m.drum * (k % 8 ? .5 : 1));
  }

  /* ---- sounds that belong to what happens. p: where it is in the world ---- */
  play(name, p) {
    if (!this.ac || !this.on || !this.chord) return; const t = this.ac.currentTime + .01, c = this.chord[1], up = n => c[n % c.length] + 12 * (1 + floor(n / c.length)), soon = this.count[name] || 0; if (t < soon) return; this.count[name] = t + ({ hit: 7, scan: 1.2, alarm: 6 }[name] || .05); const pan = p && this.side ? Math.max(-.7, Math.min(.7, ((p[0] - this.side.eye[0]) * this.side.r[0] + (p[2] - this.side.eye[2]) * this.side.r[2]) / 220)) : 0;
    ({ braam: () => { this.drum(t, .5, 50); this.wind(t, 4.5, .10, 180, 700, .5); [62, 69, 74, 78, 81].forEach((n, i) => this.bell(t + .25 + i * .20, n, .13 - i * .012, i * .2 - .4)); },
      alarm: () => { this.drum(t, .42, 48); this.key(t, 35, .55, { echo: .2 }); this.key(t + .02, 47, .40, { echo: .2 }); this.key(t + BEAT, 54, .28); this.wind(t, 3.2, .06, 240, 120, .3); },
      scan: () => { [2, 3, 4, 6, 7].forEach((n, i) => this.bell(t + i * .13, up(n), .050 - i * .005, i * .28 - .56)); this.wind(t, 1.8, .035, 500, 1300, .5); },
      link: () => [0, 1, 2, 3, 5].forEach((n, i) => this.key(t + i * .12, up(n), .26 + i * .02)), clue: () => this.bell(t, up(3), .07),
      tick: () => this.bell(t, [74, 76, 78, 81, 83, 86][floor(this.votes++ / 2) % 6], .045, (this.votes % 5) * .25 - .5),
      yes: () => { const two = this.votes++ % 2; (two ? [50, 62, 66, 69] : [45, 57, 64]).forEach((n, i) => this.key(t + i * .03, n, two ? .32 : .27)); this.bell(t + .05, two ? 86 : 81, .07); },
      beam: () => { this.votes = 0; this.drum(t, .52, 48); this.wind(t, 2.6, .16, 260, 900, .12); [38, 50, 57].forEach(n => this.key(t, n, .55, { echo: .15 })); }, soft: () => { this.drum(t, .26, 52); this.bell(t, up(3 + this.votes / 2 % 4 | 0), .06, (this.votes % 3 - 1) * .4); this.wind(t, 1.2, .05, 320, 800, .15); }, boom: () => this.drum(t + .04, .45, 44),
      shield: () => [74, 78, 81, 86, 90].forEach((n, i) => this.bell(t + .1 + i * .09, n, .085 - i * .009, pan + i * .16 - .32)), hit: () => this.bell(t, up(4), .035, pan),
      /* the internet is cut: the music goes under water and comes back */
      snap: () => { const f = this.all.frequency; f.cancelScheduledValues(t); f.setValueAtTime(15000, t); f.exponentialRampToValueAtTime(260, t + .25); f.setValueAtTime(260, t + 2.6); f.exponentialRampToValueAtTime(15000, t + 6); this.drum(t, .6, 44); },
      rise: () => { this.wind(t, 3.4, .09, 220, 1500, .85); [0, 1, 2, 3, 4, 5, 6].forEach((n, i) => this.bell(t + .4 + i * .26, up(n), .03 + i * .008, i * .15 - .45)); },
      win: () => { this.drum(t, .5, 50); [50, 57, 62, 66, 69, 74, 78, 81].forEach((n, i) => this.key(t + i * .10, n, .40 - i * .015)); [86, 90, 93].forEach((n, i) => this.bell(t + 1 + i * .22, n, .05, i * .3 - .3)); } })[name]?.();
  }
  /* an attacker comes, and an attack is over */
  giant(k) { const g = GIANT[k]; if (!g || !this.ac || !this.on || !this.chord) return; const t = this.ac.currentTime + .02, [by, notes, gap, v] = g; notes.forEach((n, i) => by === 'drum' ? this.drum(t + i * gap, v, n) : by === 'pulse' ? this.pulse(t + i * gap, n, v * (.7 + .3 * i / notes.length)) : by === 'bell' ? this.bell(t + i * gap, n, v, i * .22 - .5) : this.key(t + i * gap, n, v)); if (k === 'trojan') [54, 59].forEach((n, i) => this.key(t + 1.35 + i * .3, n, .32)); if (k === 'wipe' || k === 'data' || k === 'hidden') this.wind(t, 2.6, .07, k === 'data' ? 260 : 900, k === 'data' ? 1100 : 240, .5); }
  saved(k) { if (!this.ac || !this.on || !this.chord) return; const g = GIANT[k] || GIANT.data, t = this.ac.currentTime + .02, n = Math.min(5, g[1].length), gap = Math.max(.12, Math.min(.26, g[2])); for (let i = 0; i < n; i++) this.key(t + i * gap, HOME[i], .32 - i * .02, { wet: .7 }); [50, 57].forEach(x => this.key(t + n * gap, x, .28)); this.bell(t + n * gap, HOME[n], .07); this.bell(t + n * gap + .3, HOME[n] + 12 > 90 ? HOME[n] : HOME[n] + 12, .035, .4); this.leave(this.strings(t, [57, 62, 66, 69], .8, 1.2, 1500), t + 2.6, .9); }
  /* e: the camera, so that a sound comes from the right side */
  step(e) { const A = this.ac; if (!A) return; if (e?.eye) this.side = { eye: e.eye, r: [-(e.f[2]), 0, e.f[0]] }; const T = A.currentTime; if (this.next < T - .5) this.next = T + .1; while (this.next < T + .30) { if (this.on || !this.pad) this.half(this.next, this.n); this.n++; this.next += HALF; } }
};
VC.WorldScore.MOOD = MOOD; VC.WorldScore.GIANT = GIANT;
})();
