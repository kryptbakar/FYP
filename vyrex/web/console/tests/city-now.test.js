/* VYREX City, the realistic show that runs by itself (web/console/city/real.html): twelve attacks at the same
   time, in one view of the whole city, and the same attacks with camera flights (?tour). Its words, and
   whole rounds of both played from start to end with nobody touching anything.
   Run: node web/console/tests/city-now.test.js
   The slow parts do not depend on each other, so they run side by side; with the name of a part
   (words, whole, tour, urdu, keys) only that part runs. */
'use strict';
const { stage, read, JS } = require('./city-stage.js'), { spawn } = require('child_process');
let pass = 0, fail = 0; const check = (name, ok, more = '') => { ok ? pass++ : fail++; console.log((ok ? '  PASS  ' : '  FAIL  ') + name + (ok ? '' : '  ' + more)); };
const KEYS = 'guess worm ransom data trojan thief phish miner web remote wipe hidden'.split(' ').sort().join();

async function rounds(query) {
  const A = stage(query), { s, ids, errors } = A, SCRIPT = s.script, whole = !!s.lens, eyes = [], away = {}, over = [], late = []; let cut = 0, old = null, looks = 0, plans = 0;
  { const seen = [], early = [], flashes = [], few = [], low = {}, states = {}, sizes = [], length = []; let last = -1, prev = 0, acts = 0, simul = true, lines = 0, at = 0, most = 0, backwards = 0, hour = s.hour;
    const act = s.act.bind(s); s.act = c => { if (c.yes < 2) early.push(c.key); else acts++; act(c); };
    const done = await A.run(1500, () => { if (s.now !== last) { if (s.now === 0) { length.push(+(s.t - at).toFixed(0)); at = s.t; } last = s.now; seen.push(last); }
      const v = s.white + s.flash; if (v > .22 && prev <= .22) flashes.push(s.t); prev = v; const n = s.cases.filter(c => c.on).length, name = SCRIPT[s.now][0]; most = Math.max(most, n); if (name !== 'finale' && name !== 'open' && n < 9 && s.t - at > 12) few.push(SCRIPT[s.now].slice(0, 2).join(' ') + ' ' + n); low[name] = Math.min(low[name] ?? 99, n); for (const c of s.cases) (states[c.key] ||= new Set()).add(c.state);
      const d = ((s.hour - hour) % 24 + 36) % 24 - 12; if (d < -.01 && SCRIPT[s.now][0] !== 'open') backwards++; hour = s.hour;
      if (whole && s.pins[0].q) { if (old) cut = Math.max(cut, Math.hypot(...s.eye.map((x, i) => x - old[i]))); old = [...s.eye]; eyes.push(old); for (const c of s.cases) if (c.eyeOn > .5) { looks++; if (c.state === 'attack' || c.state === 'calm') late.push(c.key + ' ' + c.state); }
        if (s.t > (s.checked || 0)) { s.checked = s.t + .7; plans++; const W = 1600, H = 900, u = 16, box = p => { const w = (p.w * .74 + 3) * u * (p.c === s.focus ? 1.3 : 1), h = 2.6 * u * (p.c === s.focus ? 1.3 : 1); return [p.q.x + p.ox - w / 2, p.q.x + p.ox + w / 2, p.q.y - p.dy * u - h, p.q.y - p.dy * u]; }, B = s.pins.map(p => [p.c.key, box(p), p.q]); for (const [k, b, q] of B) { if (q.x < 0 || q.x > W || q.y < 0 || q.y > H || b[0] < 0 || b[1] > W || b[2] < -4 || b[3] > H) away[k] = (away[k] || 0) + 1; for (const [l, o] of B) if (k < l && b[0] < o[1] && b[1] > o[0] && b[2] < o[3] && b[3] > o[2]) over.push(k + '+' + l + ' at ' + s.t.toFixed(0)); } } }
      if (!ids.ui.all(e => /\bsimul|\bsim\b/.test(e.className || '') || /Simulation/.test(e.textContent || '')).length) simul = false; lines = Math.max(lines, s.el.feed.children.length); if (s.now === 0 && s.days > sizes.length) sizes.push([s.tweens.length, s.beams.length, s.fences.length, s.veins.length + s.flows.length, s.waves.length, s.pings.length, s.cast.length, s.cases.reduce((n, c) => n + c.hurt.length + c.lines.length + c.walls.length + c.todo.length, 0), ids.ui.all(() => true).length + ids.tags.children.length]); return s.days === 3; });
    const order = SCRIPT.map((_, i) => i); check('two whole rounds run by themselves and a third one starts', done && s.days === 3, 'rounds ' + s.days); check('every round shows all parts in the right order', JSON.stringify(seen) === JSON.stringify([...order, ...order, 0]), seen.join()); check('no error anywhere', !errors.length, errors.slice(0, 3).join(' | ').slice(0, 400));
    check('all twelve attacks run at the same moment', most === 12, most); check('never fewer than nine attacks at once, except in the finale', !few.length, [...new Set(few)].join()); check('every attack goes through all its states', s.cases.every(c => ['attack', 'seen', 'ask', 'stop'].every(x => states[c.key].has(x))));
    check('nothing is closed before two people said yes', acts >= 60 && !early.length, acts + ' ' + early.join()); { const c = s.cases[0]; c.yes = 1; const n = s.done; act(c); check('one yes is not enough', s.done === n); }
    const fast = flashes.filter((t, i) => flashes[i + 3] - t < 1); check('never more than three flashes in one second', flashes.length > 1 && !fast.length, flashes.length + ' ' + fast.join()); check('the clock never runs backwards', !backwards, backwards); check('the word Simulation is always on the page', simul); check('the alert list never has more than five lines', lines === 5, lines);
    const [a, b] = sizes.slice(-2); check('nothing piles up from round to round', sizes.length === 3 && a.every((x, i) => Math.abs(x - b[i]) <= 14), JSON.stringify(sizes)); check('a round lasts between six and ten minutes', length.slice(1).every(x => x > 360 && x < 600), length.join()); console.log('        round: ' + length.slice(1).join(' s, ') + ' s, fewest attacks ' + JSON.stringify(low)); if (!whole) { check('four pictures are put together for the split screen', s.e.shown > 20, s.e.shown); return; }
    const far = k => Math.max(...eyes.map(e => e[k])) - Math.min(...eyes.map(e => e[k])); check('the camera never jumps and never leaves its place', cut > 0 && cut < 1 && far(0) < 260 && far(1) < 80 && far(2) < 80, [cut.toFixed(2), far(0), far(1), far(2)].join()); check('all twelve places and names are in the picture all the time', plans > 800 && !Object.keys(away).length, JSON.stringify(away)); check('a legend says what the colours mean', ids.ui.all(e => e.className === 'key').length === 1 && ids.ui.all(e => e.className === 'key')[0].children.length === 4 && s.K.legend.every(t => ids.ui.all(e => e.className === 'key')[0].textContent.includes(t))); check('the names do not cover each other', over.length < plans * .02, over.length + ' of ' + plans + ': ' + over.slice(0, 6).join(', ')); check('a lens is only open where VYREX looks at an attack', looks > 1000 && late.length < looks * .03, late.length + ' of ' + looks); }
}

const PARTS = {
words() {
  const { VC, s } = stage(), { en, ur } = VC.nowWords, SCRIPT = VC.NOW_SCRIPT;
  check('the page starts with the whole city in one view', s instanceof VC.Whole && ['big/now', 'big/now-words', 'big/whole'].every(f => JS.includes(f)));
  check('twelve different attacks, each with its own texts', s.cases.length === 12 && s.cases.map(c => c.key).sort().join() === KEYS && Object.keys(en.kinds).sort().join() === KEYS);
  check('every attack has its own building', new Set(s.cases.map(c => c.b)).size === 12);

  /* ---- the words ---- */
  { const gaps = [], dash = [], long = [], walk = (a, b, p) => { for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) { if (k === 'tech') continue; if (a[k] == null || b[k] == null) gaps.push(p + k); else if (typeof a[k] === 'object') walk(a[k], b[k], p + k + '.'); else for (const t of [a[k], b[k]]) if (/\u2014/.test(t)) dash.push(p + k); } }; walk(en, ur, '');
    for (const [l, W] of [['en', en], ['ur', ur]]) { for (const [k, x] of [...Object.entries(W.say), ...Object.entries(W.kinds).flatMap(([k, v]) => [[k + '.bad', v.bad], [k + '.good', v.good]])]) if (x.length !== 2 || x[0].length > 44 || x[1].length > 98) long.push(l + ' ' + k); for (const [k, v] of Object.entries(W.kinds)) if (v.alerts.length !== 3 || v.name.length > 22 || v.alerts.some(t => t.length > 40)) long.push(l + ' ' + k); }
    check('every text exists in English and in Urdu', !gaps.length, gaps.join()); check('no long dashes', !dash.length, dash.join()); check('titles, lines and alerts are short enough for the screen', !long.length, long.join());
    const code = read('js/big/now.js'), used = new Set([...code.matchAll(/K\.say\.(\w+)/g)].map(m => m[1])); SCRIPT.forEach(x => { if (x[0] === 'wall' || x[0] === 'lap') used.add(x[1]); }); check('every general text is used and every used text exists', Object.keys(en.say).every(k => used.has(k)) && [...used].every(k => en.say[k]), [...used].join());
    check('the show says what VYREX does not do', /does not read e-mail/.test(en.kinds.phish.tech)); check('every attack that is not about e-mail names a rule of the real VYREX', Object.entries(en.kinds).every(([k, v]) => k === 'phish' || /T1\d{3}/.test(v.tech))); }
  for (const [n, S] of [['', VC.WHOLE_SCRIPT], [' with camera flights', SCRIPT]]) { const told = S.flatMap(x => x[0] === 'visit' ? [x[1]] : []); check('every attack is explained once in a round' + n, told.length === 12 && [...told].sort().join() === KEYS); }
},

/* ---- two whole rounds, untouched ---- */
async whole() { await rounds('?hold'); },
async tour() { await rounds('?tour&hold'); },

/* ---- a presenter at the keyboard, and things that go wrong ---- */
async keys() {
  const SCRIPT = stage('?tour&hold').s.script;
  { const { s, run, key, errors } = stage('?tour&hold'), at = SCRIPT.map((x, i) => x[0] === 'visit' ? i : -1).filter(i => i >= 0); await run(3); for (let k = 9; k >= 1; k--) { key(String(k)); await run(5); if (s.now !== at[k - 1]) errors.push('jump ' + k); } key('0'); await run(2); if (s.now !== 0) errors.push('jump 0'); key('ArrowRight'); await run(1); if (s.now !== 1) errors.push('right'); key('ArrowLeft'); await run(1); key('ArrowLeft'); await run(1); if (s.now !== SCRIPT.length - 1) errors.push('left ' + s.now); key('0'); await run(16); const names = () => s.pins.filter(p => p.el.style.display === '').length; if (!names()) errors.push('no names over the city'); key('w'); await run(2); if (!s.wall || SCRIPT[s.now][0] !== 'wall' || names()) errors.push('w ' + names()); key('w'); await run(2); if (!s.wall) errors.push('w again'); check('the keys jump to every part', !errors.length, errors.join().slice(0, 300)); }
  { const { s, run, key, errors, ctx } = stage(); await run(3); key('u'); await run(4); const l = s.lang; key('u'); await run(4); check('U changes the language and the show goes on', l === 'ur' && s.lang === 'en' && !errors.length, errors.join().slice(0, 300)); key('d'); check('D opens the older show', /\?day/.test(String(ctx.location.href)), ctx.location.href); key('c'); check('C opens the camera flights', /\?tour/.test(String(ctx.location.href)), ctx.location.href); }
  { const { s, run, key, errors } = stage(), at = s.script.map((x, i) => x[0] === 'visit' ? i : -1).filter(i => i >= 0); await run(3); for (let k = 9; k >= 1; k--) { key(String(k)); await run(4); if (s.now !== at[k - 1] || s.cases.indexOf(s.focus) < 0) errors.push('jump ' + k); } key('w'); await run(1); if (s.wall) errors.push('w'); check('the keys work in the one view too', !errors.length, errors.join().slice(0, 300)); }
  { const { s, run, errors } = stage(); s.play(s.script.length - 1); await run(4); const n = s.cases.filter(c => c.on).length; check('the finale has all twelve attacks, also when a key opens it first', n === 12 && !errors.length, n); }
  { const { s, run, errors } = stage(); const real = s.to_visit; s.to_visit = async function (k) { if (k === 'ransom') throw new Error('test'); return real.call(this, k); }; s.play(3); await run(12, () => s.now === 4); check('a part that breaks is skipped, and the error is written down', s.now === 4 && errors.length === 1 && /visit ransom.*test/.test(errors[0]), errors.join().slice(0, 300)); }
  { const { s, ids, VC, run, errors } = stage('?tour&hold'); s.play(5); await run(8); const n = VC.Big.made; ids.city.fire('webglcontextlost'); const lost = s.lost; ids.city.fire('webglcontextrestored'); await run(5); check('when the graphics card loses its memory the show builds a new picture, even in the split screen', lost && !s.lost && VC.Big.made === n + 1 && !errors.length, errors.join().slice(0, 300)); }
  { const s = stage('?day&hold').s, t = stage('?hold&scene=worm').s; check('?day and ?scene still open the older show', s.constructor.name === 'Day' && t.constructor.name === 'Day' && stage('?tour&hold').s.constructor.name === 'Now' && !s.cases && !t.cases); }
},

async urdu() {
  { const { s, run, errors } = stage('?hold&lang=ur'); await run(600, () => s.days === 2); check('a whole round in Urdu', s.days === 2 && s.lang === 'ur' && !errors.length, errors.join().slice(0, 300)); }
}
};

(async () => {
  const part = process.argv[2]; if (part) { await PARTS[part](); console.log(`${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0); }
  const all = await Promise.all(Object.keys(PARTS).map(p => new Promise(done => { let out = ''; const c = spawn(process.execPath, [__filename, p]); c.stdout.on('data', d => { out += d; }); c.stderr.on('data', d => { out += d; }); c.on('close', code => done({ p, out, code })); })));
  for (const { p, out, code } of all) { const m = out.match(/(\d+) passed, (\d+) failed\s*$/); console.log(out.replace(/\d+ passed, \d+ failed\s*$/, '').trimEnd()); if (m) { pass += +m[1]; fail += +m[2]; } if (!m || (code && !+m[2])) check('the part "' + p + '" runs to its end', false, 'code ' + code); }
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
