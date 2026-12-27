/* VYREX in Slack: messages are shown as Slack shows them, and text from a machine stays text.
   Run: node web/console/tests/slack.test.js */
const fs = require('fs'), vm = require('vm'), path = require('path');
const A = path.join(__dirname, '../assets'), read = f => fs.readFileSync(path.join(A, f), 'utf8');
let pass = 0, fail = 0;
const check = (n, ok) => { ok ? pass++ : fail++; console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${n}`); };
class El { constructor(tag, at) { this.tag = tag; this.at = at || {}; this.kids = []; }
  append(...k) { k.flat(9).forEach(x => x != null && x !== false && this.kids.push(x)); } replaceWith() {}
  get text() { return this.kids.map(k => k instanceof El ? (k.tag === 'br' ? '\n' : k.text) : String(k)).join(''); }
  all(f, out = []) { this.kids.forEach(k => { if (k instanceof El) { if (f(k)) out.push(k); k.all(f, out); } }); return out; }
  set innerHTML(v) { if (v) throw new Error('markup'); this.kids = []; } }
const h = (t, a, ...k) => { const e = new El(t, a); e.append(...k); return e; };
const box = vm.createContext({ window: {}, console });
const FIX = vm.runInContext(read('fixtures.js') + '\n;FIX', box);
const said = [];
const ctx = { h, console, navigator: { clipboard: { writeText: async t => said.push(t) } }, document: {}, confirm: () => true, go: r => said.push('go ' + r), toast: t => said.push(t), ago: () => '1 min ago', loading: () => h('i'),
  chip: t => h('span', {}, t), severity: t => h('span', {}, t), pageNote: t => h('p', {}, t), pageHead: (a, b, c) => h('div', {}, a, ' ', b, ' ', c), pagePanel: (a, b, c) => h('section', {}, a, ' ', b, ' ', c),
  pageTable: (hd, rows) => h('table', {}, hd, rows), API: {} };
vm.createContext(ctx); vm.runInContext(read('slack.js') + '\n;globalThis.viewSlack = viewSlack; globalThis.slkMessage = slkMessage; globalThis.slkText = slkText;', ctx);
const page = async (s, ch = []) => { ctx.API = { slack: async () => ({ ...FIX.slack, ...s }), alertChannels: async () => ch, testChannel: async () => ({ status: 'failed', detail: 'why' }), slackLink: async () => ({ code: '12345678', minutes: 10 }) }; const r = h('div'); await ctx.viewSlack(r); return r; };
(async () => {
  const t = h('div', {}, ...ctx.slkText('*a &lt;!channel&gt; b* \u200b*c\u200b* <http://x/#case/1|#1> <!channel> :red_circle: `x`\nz'));
  check('what somebody wrote stays text, Slack\'s own signs become elements', t.text === 'a <!channel> b *c* #1 @channel 🔴 x\nz' && t.all(e => e.tag === 'b').length === 1);
  const m = ctx.slkMessage(FIX.slack.examples[0].message, FIX.slack.examples[0].thread);
  check('the critical example has its machine, its button and its thread', /lab-pc-2/.test(m.text) && /I'm on it/.test(m.text) && /@channel/.test(m.text) && /3 replies/.test(m.text) && !/undefined|\[object/.test(m.text));
  let r = await page({});
  check('not set up: says so and how to begin', /Not set up/.test(r.text) && /Copy the app manifest/.test(r.text) && /make slack/.test(r.text) && !/Send a test message/.test(r.text));
  await r.all(e => e.at.onclick && /Copy the app manifest/.test(e.text))[0].at.onclick();
  check('the copied manifest is the real one', JSON.parse(said[0]).settings.socket_mode_enabled === true && said[1] === 'The app manifest copied');
  r = await page({ ready: true, two_way: true, ok: false, channel: 'C1', error: 'VYREX is not in the channel yet.' }, [{ id: 7, type: 'slack_app', enabled: true }]);
  check('refused by Slack: the reason stands on top', /cannot write there: VYREX is not in the channel yet/.test(r.text) && /not working/.test(r.text));
  await r.all(e => e.at.onclick && /Send a test message/.test(e.text))[0].at.onclick();
  check('a test that did not arrive says so', said.includes('It did not arrive: why'));
  r = await page({ ready: true, two_way: true, ok: true, channel: 'C1', listening: false });
  check('it writes but does not hear: said', /does not hear you right now/.test(r.text));
  r = await page({ ready: true, ok: true, channel: 'C1' }, [{ id: 7, type: 'slack_app', enabled: false }]);
  check('switched off in Alerting: said', /Switched off/.test(r.text) && / off/.test(r.text));
  check('every level has its rule', ['critical', 'high', 'medium', 'low'].every((l, i) => FIX.slack.levels[i].level === l && r.text.includes(FIX.slack.levels[i].told)));
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})();
