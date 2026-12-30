/* Reported e-mails: what a stranger wrote stays text, nothing can be clicked, and a decision says what it does.
   Run: node web/console/tests/reported.test.js */
const fs = require('fs'), vm = require('vm'), path = require('path');
const A = path.join(__dirname, '../assets'), read = f => fs.readFileSync(path.join(A, f), 'utf8');
let pass = 0, fail = 0;
const check = (n, ok) => { ok ? pass++ : fail++; console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${n}`); };
class El { constructor(tag, at) { this.tag = tag; this.at = at || {}; this.kids = []; this.checked = !!this.at.checked; this.value = ''; }
  append(...k) { k.flat(9).forEach(x => x != null && x !== false && this.kids.push(x)); }
  get text() { return this.kids.map(k => k instanceof El ? k.text : String(k)).join(''); }
  all(f, out = []) { this.kids.forEach(k => { if (k instanceof El) { if (f(k)) out.push(k); k.all(f, out); } }); return out; }
  set innerHTML(v) { if (v) throw new Error('markup'); this.kids = []; } }
const h = (t, a, ...k) => { const e = new El(t, a); e.append(...k); return e; };
const box = vm.createContext({ window: {}, console }), FIX = vm.runInContext(read('fixtures.js') + '\n;FIX', box);
const said = [], sent = [], asked = [];
const ctx = { h, console, confirm: t => { asked.push(t); return true; }, go: r => said.push('go ' + r), toast: t => said.push(t), ago: () => '1 min ago', loading: () => h('i'), openCase: c => said.push('case ' + c.id), mgIn: () => h('input'),
  chip: t => h('span', { chip: t }, t), pageNote: t => h('p', {}, t), pageHead: (a, b, ...c) => h('div', {}, a, ' ', b, ' ', ...c), pagePanel: (a, b, c) => h('section', {}, a, ' ', b, ' ', c), pageTable: (hd, rows) => h('table', {}, hd, rows),
  TK_SIGN: { strong: ['critical', 'strong sign'], weak: ['warning', 'weak sign'], good: ['success', 'speaks for it'], note: ['faint', 'only noted'] }, tkSafe: u => String(u || '').replace(/^http/i, 'hxxp').replace(/\./g, '[.]'), API: {} };
vm.createContext(ctx); vm.runInContext(read('reported.js') + '\n;globalThis.viewReported = viewReported; globalThis.rptOne = rptOne;', ctx);
const list = async s => { ctx.API = { mailReports: async () => ({ ...FIX.mailReports, ...s }), mailReadNow: async () => ({ read: 2 }), mailReport: async () => FIX.mailReport }; const r = h('div'); await ctx.viewReported(r); return r; };
const one = async s => { ctx.API = { mailReport: async () => ({ ...FIX.mailReport, ...s }), mailDecide: async (id, b) => { sent.push([id, b]); return { watching: b.watch, case_closed: b.decision === 'harmless' }; } }; const r = h('div'); await ctx.rptOne(r, 2); return r; };
const press = (r, t) => r.all(e => e.tag === 'button' && e.text === t)[0].at.onclick({ target: {} });
(async () => {
  let r = await list({});
  check('the list says what it is, who reported it and where it was opened', /DANGEROUS|dangerous/.test(r.text) && /5 people/.test(r.text) && /lab-pc-2/.test(r.text) && /please decide/.test(r.text) && /said analyst/.test(r.text));
  check('how fast, and what was not used', /within 34 seconds/.test(r.text) && /1 had no e-mail inside/.test(r.text));
  await press(r, 'Look now'); check('looking now says what came', said.includes('2 new'));
  r = await list({ ready: false, missing: ['REPORT_IMAP_HOST'], mails: [], address: null });
  check('not set up: says so and how', /Not set up/.test(r.text) && /REPORT_IMAP_HOST/.test(r.text) && /Set it up/.test(r.text) && !/Look now/.test(r.text));
  r = await list({ error: 'the mail server refuses the user name or the password' });
  check('a mailbox that cannot be read is on top', /cannot read the mailbox: the mail server refuses/.test(r.text) && /not working/.test(r.text));
  r = await list({ answers: false, why_no_answers: 'no mail server to send with is set (SMTP_HOST)' });
  check('nobody is answered: it says why', /Nobody gets an answer: no mail server/.test(r.text));
  check('nothing yet: how to try it', /Forward an e-mail to report@example.edu.pk/.test((await list({ mails: [] })).text));

  r = await one({ subject: '<img src=x onerror=alert(1)>', links: [{ url: 'http://evil.top/a', shown: 'https://bank.example' }] });
  check('a stranger\'s text stays text, and no link can be opened', r.text.includes('<img src=x') && !r.all(e => e.tag === 'a' || e.at.href).length && r.text.includes('hxxp://evil[.]top/a') && !r.text.includes('http://evil.top'));
  check('somebody opened it: said on top', /lab-pc-2 met an address/.test(r.text));
  await press(r, 'It is phishing');
  check('phishing: asks first, then sends the chosen addresses', /told something else get a new answer/.test(asked[0]) && sent[0][1].decision === 'phishing' && sent[0][1].watch.join() === 'examp1e-mail.top');
  r = await one({}); r.all(e => e.at.type === 'checkbox')[0].checked = false; await press(r, 'It is phishing');
  check('an address that was taken out is not watched', sent[1][1].watch.length === 0 && said.some(t => /Nothing from it is watched/.test(t)));
  await press(await one({}), 'It is harmless'); check('harmless: closes the case and says so', sent[2][1].decision === 'harmless' && said.some(t => /The case is closed/.test(t)));
  r = await one({ complete: false }); check('forwarded as text: says what could not be checked', /The sender could not be checked/.test(r.text));
  r = await one({ reports: [{ reporter: 'a@x', arrived_at: '', told: null, why_not: 'connection refused' }] }); check('an answer that did not go out shows why', /nothing yet/.test(r.text) && /connection refused/.test(r.text));
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})();
