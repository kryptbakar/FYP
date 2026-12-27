/* The analyst's tools and the coverage page: does the page say what the server said, and nothing more?
   Run: node web/console/tests/tools.test.js */
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm');
const A = f => fs.readFileSync(path.join(__dirname, '..', 'assets', f), 'utf8');

class El {
  constructor(tag, attrs, kids) { this.tag = tag; this.attrs = attrs || {}; this.kids = []; this.value = ''; this.append(...kids); }
  append(...k) { k.flat(9).forEach(x => { if (x != null && x !== false) this.kids.push(x); }); }
  set innerHTML(v) { if (v !== '') throw new Error('markup set from a page'); this.kids = []; } set textContent(v) { this.kids = [String(v)]; } get textContent() { return this.text; }
  get text() { return this.kids.map(k => k instanceof El ? k.text : String(k)).join(' '); }
  all(tag) { return this.kids.filter(k => k instanceof El).flatMap(k => [...(k.tag === tag ? [k] : []), ...k.all(tag)]); }
  get children() { return this.kids.filter(k => k instanceof El); }
  addEventListener() {} focus() {} click() {} remove() {} scrollIntoView() {}
}
const h = (tag, attrs, ...kids) => new El(tag, attrs, kids);
const said = [], sent = [];
const ctx = { console, JSON, STATE: {}, h, setTimeout, chip: t => h('span', {}, t), severity: t => h('span', {}, String(t)), loading: () => h('div', {}, 'loading'), toast: t => said.push(t),
  bento: (...k) => h('div', {}, k), statTile: (_n, t, v, _d, s) => h('div', {}, t, v, s), animateCounts() {}, trendChart: () => null, ago: () => 'just now', eAsset: t => h('b', {}, t), attackName: t => t,
  n0: String, n1: String, band: () => 'x', pct: v => Math.round(v * 100) + '%', block: (t, b) => h('div', {}, t, b), openFinding() {}, go: r => said.push('go ' + r), API: { role: 'admin' },
  tkHero: (t, s) => h('div', {}, t, s), tkTextarea: (id, ph) => h('textarea', { id, placeholder: ph }) };
vm.createContext(ctx);
const views = A('views.js'), cut = (from, to) => views.slice(views.indexOf(from), views.indexOf(to));
vm.runInContext(A('toolkit.js') + cut('const COV', 'function trendChart') + cut('/* ---- Port Scanner', '/* ---- ' + (views.split('/* ---- Port Scanner')[1].match(/\/\* ---- (\w+)/) || ['', 'zzz'])[1])
  + ';Object.assign(globalThis, { viewLogScan, viewPhishing, viewCveLookup, viewIrPlaybook, viewPortScan, viewCoverage, cveFacts, tkPlaybook });', ctx);

let pass = 0, fail = 0;
const check = (name, ok) => { ok ? pass++ : fail++; console.log((ok ? '  PASS  ' : '  FAIL  ') + name); };
const page = async (view, api) => { ctx.API = { role: 'admin', ...api }; const root = h('div', {}); await ctx[view](root); return root; };
const click = async (el, label) => { await el.all('button').find(b => b.text.includes(label)).attrs.onclick(); for (let i = 0; i < 9; i++) await new Promise(r => setTimeout(r, 0)); };
const ioc = (o = {}) => ({ type: 'domain', value: 'evil.top', where: 'link', listed: [], met: { events: 3, hosts: ['pc-7'], last: '2027-01-01' }, ...o });
const mail = (o = {}) => ({ verdict: 'phishing', text: 'Treat this as phishing.', headers: true, from: 'x', signs: [{ weight: 'strong', title: '<b>t</b>', proof: 'p' }], links: [{ url: 'http://evil.top/a', shown: 'giki.edu.pk' }],
  attachments: [], iocs: [ioc()], searched: true, listed_total: 5, ...o });

(async () => {
  let r = await page('viewPhishing', { checkEmail: async raw => { sent.push(raw); return mail(); }, addWatch: async b => sent.push(b),
    createIncident: async b => { sent.push(b); return { id: 9 }; }, addObservable: async (id, b) => sent.push([id, b]), addTask: async (id, b) => sent.push([id, b]) });
  r.all('textarea')[0].value = 'RAW'; await click(r, 'Check the e-mail');
  check('e-mail: the text goes to the server and the verdict is shown', sent[0] === 'RAW' && /Treat this as phishing/.test(r.text) && r.text.includes('<b>t</b>'));
  check('e-mail: links cannot be clicked, the machine that met them is named', r.text.includes('hxxp://evil[.]top/a') && !r.text.includes('http://evil.top') && /Look at pc-7/.test(r.text));
  await click(r, 'Watch for it');
  check('e-mail: watch list gets the address', sent[1].value === 'evil.top' && /30 days/.test(said.pop()));
  await click(r, 'Open a case');
  check('e-mail: the case carries the address as an indicator and the steps', sent[2].severity === 'high' && sent[3][0] === 9 && sent[3][1].is_ioc && sent.slice(4).every(x => x[1].title) && sent.length > 6 && /Case #9 opened/.test(r.text));
  ctx.API = { role: 'viewer', checkEmail: async () => mail({ searched: false, listed_total: 0 }) }; await click(r, 'Check the e-mail');
  check('e-mail: a viewer gets no writing buttons', !r.all('button').some(b => /Open a case|Watch for it/.test(b.text)));
  check('e-mail: "nobody looked" and empty lists are said', /nobody looked/.test(r.text) && /not known/.test(r.text) && /lists on this server are empty/.test(r.text));
  ctx.API.checkEmail = async () => { throw new Error('the server is down'); }; await click(r, 'Check the e-mail');
  check('e-mail: no answer is not "no sign"', /the server is down/.test(r.text) && !/No sign/.test(r.text));

  const f = { severity: 'critical', title: 'Password guessing that worked: root', why: 'w', do: 'd', attack: 'T1110', count: 30, first: 'a', last: 'b', lines: [{ no: 31, text: '<i>Accepted' }] };
  r = await page('viewLogScan', { checkLog: async () => ({ lines: 40, read: 31, unread: 9, unread_examples: [{ no: 2, text: 'odd' }], severity: 'critical', text: 'x', findings: [f], iocs: [], searched: true }) });
  r.all('textarea')[0].value = 'L'; await click(r, 'Check the lines');
  check('logs: lines that were not read are counted and shown', /31 of 40 lines read, 9 in a format/.test(r.text) && /Not read/.test(r.text) && r.text.includes('<i>Accepted'));

  const t = d => h('div', {}, ctx.cveFacts(d)).text;
  check('CVE: an unknown number is not described', /No list on this server mentions CVE-1/.test(t({ cve_id: 'CVE-1', known: false, catalogue: 400000 })) && /says little/.test(t({ cve_id: 'CVE-1', known: false, catalogue: 40 })));
  const c = t({ known: true, meta: { description: 'D' }, affected_assets: [], how: { needs: 'N.', can: ['read all data', 'stop the service'] }, fixes: [{ distro: 'debian', release: 'trixie', package: 'glibc', status: 'open' }], products: [], rules: [] });
  check('CVE: says who has it, what it allows and that there is no fix', /No machine that reports/.test(c) && /read all data and stop the service/.test(c) && /no fix yet/.test(c) && /No list here says that it is being used/.test(c));

  r = await page('viewPortScan', { portScan: async () => ({ resolved_ip: '10.9.9.9', scanned: 22, open: [], answers: { silent: 22 }, assessment: { posture: 'UNKNOWN', summary: 'Nothing can be said about it.', notes: [] } }) });
  r.all('input')[0].value = '10.9.9.9'; await click(r, 'Start scan');
  check('ports: silence is shown as no answer, not as safe', /no answer/.test(r.text) && /Nothing can be said/.test(r.text) && !/LOW/.test(r.text) && /22 silent/.test(r.text));

  sent.length = 0;
  r = await page('viewIrPlaybook', { incidents: async () => [{ id: 3, title: 'old', status: 'open' }], createIncident: async b => { sent.push(b); return { id: 4 }; }, addTask: async (id, b) => sent.push([id, b]) });
  r.all('textarea')[0].value = 'files encrypted by ransomware after phishing'; await click(r, 'Make the plan');
  check('plan: says why this kind was chosen and what else fits', /because of "files encrypted"/.test(r.text) && /also fits Phishing/.test(r.text));
  await click(r, 'Put the steps into');
  check('plan: the steps become tasks of a case', sent[0].severity === 'critical' && sent.slice(1).length >= 10 && sent.slice(1).every(x => x[0] === 4));

  const tech = o => ({ technique: 'T1053', name: 'Scheduled Task', tactic: 'execution', state: 'seen', seen: 2, possible: 0, rules: 7, findings: 2, hosts: 1, tools: ['sigma'], rule_names: ['a'], ...o });
  r = await page('viewCoverage', { postureTrends: async () => [], attackCoverage: async () => ({ detector_running: true, watched: 94, of: 227, rules: 357, seen: 1, possible: 1, blind: 1, tactics: ['execution', 'initial-access'], tactic_names: { execution: 'Execution' },
    techniques: [tech(), tech({ technique: 'T1190', name: 'Exploit', tactic: 'initial-access', state: 'blind', seen: 0, possible: 5, rules: 0, findings: 5 }), tech({ technique: 'T1547', name: 'Autostart', state: 'watched', seen: 0, findings: 0 })] }) });
  check('coverage: seen, possible and unwatched are told apart', /seen 2x/.test(r.text) && /5 weaknesses/.test(r.text) && /no rule/.test(r.text) && !/T1547/.test(r.text));
  await click(r, 'Everything watched');
  check('coverage: the full list has what is only watched', /T1547/.test(r.text));
  r.all('div').find(d => d.attrs.role === 'button' && /T1190/.test(d.text)).attrs.onclick(); await click(r, 'Show 5 findings');
  check('coverage: the findings button searches for the technique', ctx.STATE.q === 'T1190' && said.pop() === 'go search');
  r = await page('viewCoverage', { postureTrends: async () => [], attackCoverage: async () => ({ detector_running: false, why_not: 'the detector is not running', watched: 0, techniques: [], tactics: [] }) });
  check('coverage: a detector that is off watches nothing, and it says so', /Nothing is watched right now/.test(r.text));
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
