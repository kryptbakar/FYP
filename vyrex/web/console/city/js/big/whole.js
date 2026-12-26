/* VYREX City, the whole city in one picture. Nobody changes the camera: it hangs over the river and
   sways a little, the texts stand on the dark water at the bottom, and everything happens in front of
   it. Twelve attacks run at the same time. Where VYREX looks closer a round lens opens in the city, the
   attack carries the two votes on its name, and the tower stops it, in several places at once. One
   attack at a time is explained at the bottom, and a legend at the top says what the colours mean.

   The attacks and their rules are those of now.js; this file only shows them in another way. */
'use strict';
(() => {
const { clamp, mix, ease, V, BIG } = VC, { el, svg, GOOD, BAD, GOLD } = VC.kit;
const visits = l => l.split(' ').map(k => ['visit', k]);
const SCRIPT = [['open'], ['wide'], ...visits('guess ransom thief data'), ['flood'], ['lap', 'day', 8.2, {}], ...visits('trojan web phish worm'), ['lap', 'dusk', 18.6, { cloud: .5 }], ...visits('miner wipe remote hidden'), ['finale']];
/* the lens of every attack: middle and radius in metres */
const LENS = { guess: [0, 560, 74], worm: [-440, 50, 170], ransom: [240, -300, 185], data: [null, null, 72], trojan: [null, null, 88], thief: [null, null, 48], phish: [440, 330, 135], miner: [null, null, 92], web: [null, null, 74], remote: [500, -60, 118], wipe: [null, null, 54], hidden: [null, null, 76] };
/* the spots for a name, in hundredths of the width: up from its place, and to the side */
const UP = [2.6, 3.5, 4.4, 5.3, 6.2, 7.1, 8, 9.2, 10.4, 11.7, 13, 16, -4, -5, -6, -7, -8], ASIDE = [0, -2.5, 2.5, -5, 5, -7.5, 7.5, -10, 10, -12.5, 12.5, -15, 15, -20, 20];
const YES = '<path d="m5 13 4.500 4.500L19 7"/>';

class Whole extends VC.Now {
  setup() { super.setup(); this.lens = new Float32Array(36); this.lensn = 12; this.shine = .62; this.haze = .45; this.pinsOn = true; for (const c of this.cases) { const [x, z, r] = LENS[c.key]; c.lens = [x ?? c.b.x, z ?? c.b.z, r]; c.eyeOn = c.th = 0; } }
  get script() { return SCRIPT; }

  /* ------------------------------------------------------------ one view for the whole show */
  view() { const a = this.t / 150 * 6.283; return this.orb([14, 0, 226], 1112, -3 + 6 * Math.sin(a), 39 + Math.sin(a * 1.7), { fov: 45, free: 1 })(0); }
  shot() { if (this.placed) return; this.placed = true; super.shot(() => this.view()); }
  fly() { this.shot(); }
  async dark() { await this.wait(.5); }
  walls() {}
  /* the places are far away, so only the attack that is being explained is heard */
  hears(c) { return c === this.focus; }
  looks(c) { return c.eyeOn > .5 || this.vk > .3; }

  /* ------------------------------------------------------------ the page */
  ui() {
    super.ui(); document.body.classList.add('whole'); this.boxes = null; this.planAt = 0;
    const mark = [[el('i')], [el('i')], [el('i', { class: 'p ok' }), el('i', { class: 'p' })], [svg(YES, 3)]]; document.getElementById('ui').append(el('ul', { class: 'key' }, ...this.K.legend.map((t, i) => el('li', { class: ['attack', 'seen', 'ask', 'stop'][i] }, el('em', {}, ...mark[i]), t))));
    for (const p of this.pins) { p.el.replaceChildren(p.dot = el('i'), p.stem = el('u'), p.label = el('span', { dir: 'auto' }, el('b', {}, this.K.kinds[p.c.key].name), p.mark = el('em'))); Object.assign(p, { said: '', dx: 0, dy: 3, x: 0, y: 0, fresh: true }); } this.cases.forEach(c => this.row(c));
  }
  row(c) {
    super.row(c); const p = this.pins?.find(p => p.c === c); if (!p?.mark) return; const on = c === this.focus; if (on !== p.big) { p.big = on; p.el.classList.toggle('on', on); this.planAt = 0; } const said = c.state + c.yes; if (said === p.said) return; p.said = said;
    p.mark.replaceChildren(...(c.state === 'ask' ? [0, 1].map(i => el('i', { class: i < c.yes ? 'p ok' : 'p' })) : c.state === 'stop' ? [svg(YES, 3)] : [])); this.planAt = 0;
  }
  /* where the names stand: above their place, moved aside when they would cover each other or a text */
  plan(W, H, u) {
    const rtl = document.body.dir === 'rtl', side = (x0, x1, y0, y1) => rtl ? [W - x1, W - x0, y0, y1] : [x0, x1, y0, y1], block = [side(0, 22 * u, 0, 6 * u), side(0, 17.5 * u, 6 * u, 14 * u), side(W - 56 * u, W, 0, 6 * u), side(W - 41 * u, W, H - 15.5 * u, H)];
    if (this.el.say.children.length) block.push(side(0, 45 * u, H - 16 * u, H)); if (this.el.count.children.length) block.push(side(W - 27 * u, W, 5 * u, 19 * u)); if (this.el.tip.children.length) block.push([0, W, H - 14 * u, H]);
    const hit = (a, b, m) => a[0] < b[1] + m && a[1] > b[0] - m && a[2] < b[3] + m && a[3] > b[2] - m;
    /* one name after the other takes the best free spot; when the last ones find none, another order is tried */
    const lay = order => { const done = [], put = []; let sum = 0, worst = 0; for (const p of order) { const big = p.c === this.focus ? 1.3 : 1, w = p.label.offsetWidth || (p.w * .74 + 3) * u * big, h = p.label.offsetHeight || 2.6 * u * big; let best = null;
      for (const dy of UP) for (const dx of ASIDE) { const x = clamp(p.q.x + dx * u, w / 2 + u, W - w / 2 - u), y = p.q.y - dy * u, box = [x - w / 2, x + w / 2, y - h, y]; let bad = Math.abs(dy) + Math.abs(x - p.q.x) / u * .7 + (Math.abs(dx - p.dx) + Math.abs(dy - p.dy) > .1 ? 1.6 : 0); if (best && bad >= best[0]) continue; if (box[2] < 0 || box[3] > H - u) bad += 400; for (const b of block) if (hit(box, b, .3 * u)) bad += 200; for (const b of done) if (hit(box, b, .5 * u)) bad += 120; for (const o of this.pins) if (o !== p && o.q && hit(box, [o.q.x, o.q.x, o.q.y, o.q.y], .7 * u)) bad += 9; if (!best || bad < best[0]) best = [bad, dx, dy, box, x - p.q.x]; }
      done.push(best[3]); put.push([p, best]); sum += best[0]; worst = Math.max(worst, best[0]); } return { put, sum, worst }; };
    const all = this.pins.filter(p => p.q), low = [...all].sort((a, b) => (b.c === this.focus) - (a.c === this.focus) || b.q.y - a.q.y); let use = lay(low);
    for (let k = 0; k < 4 && use.worst > 100; k++) { const late = use.put.filter(x => x[1][0] > 100).map(x => x[0]), t = lay(k ? [...late, ...use.put.map(x => x[0]).filter(p => !late.includes(p))] : [...low].reverse()); if (t.sum < use.sum) use = t; else if (k > 1) break; }
    for (const [p, b] of use.put) { p.dx = b[1]; p.dy = b[2]; p.ox = b[4]; }
  }
  place() {
    const W = this.e.canvas.clientWidth, H = this.e.canvas.clientHeight, D = V.len(V.sub(this.look, this.eye)), u = Math.min(W / 100, H / 56.2); for (const p of this.pins) { const c = p.c.pin; p.q = this.e.project([c[0], c[1] + D * .012, c[2]]); }
    if (this.t >= this.planAt) { this.planAt = this.t + 1; this.plan(W, H, u); }
    for (const p of this.pins) { p.el.style.display = p.q ? '' : 'none'; if (!p.q) continue; const k = p.fresh ? 1 : .14, gx = p.ox ?? 0, gy = -p.dy * u; p.fresh = false; p.x += (gx - p.x) * k; p.y += (gy - p.y) * k; p.el.style.transform = `translate(${p.q.x.toFixed(1)}px,${p.q.y.toFixed(1)}px)`; p.label.style.transform = `translate(${p.x.toFixed(1)}px,${p.y.toFixed(1)}px) translate(-50%,-100%)`; const L = Math.hypot(p.x, p.y); p.stem.style.transform = `rotate(${Math.atan2(p.y, p.x).toFixed(3)}rad) scaleX(${L.toFixed(1)})`; }
  }

  /* ------------------------------------------------------------ what can be seen from far away */
  act(c) { if (c.yes < 2) return; const loud = c === this.focus, [x, z, r] = c.lens; this.done++; for (const [i, b] of c.goals().entries()) { const p = [b.x, Math.min(b.h, 200), b.z]; this.beam(this.top, p, GOOD, { w: loud ? 7 : 5, life: loud ? 2.4 : 1.9 }); this.light([b.x, p[1] + 6, b.z], 120, [1.6, 3, 3.8], 1.2); c.walls.push(this.fence(b, { ...b.wall, h: Math.max(30, Math.min(b.h, 200) * .8), m: 12 })); if (!i && loud) { this.snd.play('beam', p); this.snd.play('shield', p); } } this.charge = Math.max(this.charge, loud ? 1.4 : .5); this.ring(x, z, [.42, .85, 1.1], { speed: r * .9, max: r * 1.5, s: loud ? 1 : .6, w: 6 }); for (const b of c.hurt) this.paint(b, { inf: 0, al: 0, dk: 0, sh: .6 }); }
  step(dt) {
    super.step(dt); this.up = .06; const to = (a, b, r) => a + (b - a) * (1 - Math.exp(-r * dt)), next = this.script[(this.now + 1) % this.script.length][1];
    this.cases.forEach((c, i) => { const look = c.state === 'seen' || c.state === 'ask' || (c.state === 'stop' && c.t < 2.6), [x, z, r] = c.lens; c.eyeOn = to(c.eyeOn, look ? 1 : 0, look ? 2.6 : 3.4); c.th = to(c.th, c.state === 'seen' || c.state === 'ask' ? 1 : 0, 2.4); const k = i * 3; this.lens[k] = x; this.lens[k + 1] = z; this.lens[k + 2] = c.eyeOn < .02 ? 0 : r * c.eyeOn; if (c.key === 'thief' && look && c.on && !c.hurt.length) c.hit(c.b); if (c.key === next && c.state === 'attack' && c !== this.focus) c.hold = true; });
    if (this.focus?.state === 'attack' && (this.beat = (this.beat ?? 0) - dt) < 0) { this.beat = 1.7; const [x, z, r] = this.focus.lens; this.ring(x, z, [1.1, .20, .12], { speed: r * .75, max: r * 1.25, s: .8, w: 5 }); }
  }
  /* a line from every place VYREX is looking at to the tower: gold while it asks, blue with the votes */
  over3d(e) { super.over3d(e); const D = V.len(V.sub(this.look, this.eye)); for (const c of this.cases) { const a = c.th * (1 - this.threads); if (a < .02) continue; const p = c.pin, q = this.top, P = []; for (let i = 0; i <= 26; i++) { const u = i / 26, x = V.mix(p, q, u); x[1] += Math.sin(Math.PI * u) * V.len(V.sub(q, p)) * .10; P.push(x); } e.line(P, Math.max(.8, D * .0021), V.mix(GOLD, [.5, 1.2, 1.7], c.yes / 2), a * .9, .9); } }

  /* ------------------------------------------------------------ the director: only words, sound and light */
  about(c, who, pair) { const r = this.tell(who, pair); this.el.say.children[0]?.replaceChildren(this.K.kinds[c.key].name); return r; }
  async to_open() {
    const first = !this.begun, T = this.K; this.begun = true; this.e.better(); if (first) { this.fade = 0; this.hour = 20.6; } this.hourTo = 20.9; this.sky(); this.snd.mood = 'dawn'; document.body.classList.add('film'); this.again(5); this.shot(); await this.wait(1.2);
    this.snd.play('braam'); this.el.card.replaceChildren(el('h1', { class: 'big' }, el('span', {}, T.title[0]), el('span', { class: 'late' }, T.title[1])), el('p', { class: 'late2' }, T.sub)); await this.wait(7); this.el.card.replaceChildren(); document.body.classList.remove('film');
  }
  async to_wide() { this.snd.mood = 'attack'; this.again(1); this.snd.play('alarm'); await this.tell('bad', this.K.say.wide); await this.wait(.8); }
  async to_visit(key) {
    const c = this.by[key], T = this.K.kinds[key]; if (!c.on) c.put('attack'); else if (c.state !== 'attack') { c.state = 'attack'; c.yes = 0; this.row(c); } c.hold = true; this.look2(c); this.beat = 0; this.snd.mood = key === 'thief' || key === 'hidden' ? 'tense' : 'attack'; this.alert(c, 0); await this.about(c, 'bad', T.bad); await this.wait(.3);
    c.put('seen'); this.snd.play('scan'); this.charge = Math.max(this.charge, .8); const r = this.about(c, 'vyrex', T.good); this.el.say.append(el('p', { class: 'tech' }, el('b', {}, this.K.real + ': '), el('span', { dir: 'ltr' }, VC.nowWords.en.kinds[key].tech))); await this.wait(1.2); this.alert(c, 1); await this.wait(1.3); this.alert(c, 2); await r; await this.wait(.5);
    await this.two(c); this.snd.mood = 'final'; c.put('stop'); this.el.say.replaceChildren(); await this.wait(2.4);
  }
  async to_lap(text, hour, air) { this.sky(air); this.hourTo = hour; this.snd.mood = 'city'; await this.wait(1); await this.tell('city', this.K.say[text]); await this.wait(.8); }
  tidy() { super.tidy(); this.pinsOn = true; }
}
Object.assign(VC, { Whole, WHOLE_SCRIPT: SCRIPT });
})();
