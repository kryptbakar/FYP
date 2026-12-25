/* The pages in pages.js: right wording for each state, every Ask line opens its row, and
   nothing the API sends is used as markup. Run: node web/console/tests/pages.test.js */
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm');
const A = f => fs.readFileSync(path.join(__dirname, '..', 'assets', f), 'utf8');

class El {
  constructor(tag, attrs, kids) { this.tag = tag; this.attrs = attrs || {}; this.kids = []; this.append(...kids); }
  append(...k) { k.flat(9).forEach(x => { if (x != null && x !== false) this.kids.push(x); }); }
  set innerHTML(v) { if (v !== '') throw new Error('markup set from a page'); this.kids = []; }
  get text() { return this.kids.map(k => k instanceof El ? k.text : String(k)).join(' '); }
  all(tag) { return this.kids.filter(k => k instanceof El).flatMap(k => [...(k.tag === tag ? [k] : []), ...k.all(tag)]); }
}
const h = (tag, attrs, ...kids) => new El(tag, attrs, kids);
const calls = [];
const ctx = { console, JSON, STATE: {}, h, csvBtn: () => null, chip: t => h('span', {}, t), loading: () => h('div', {}, 'loading'), toast: t => calls.push(['toast', t]),
  bento: (...k) => h('div', {}, k), statTile: (_n, t, v, _d, s) => h('div', {}, t, v, s),
  openFinding: id => calls.push(['finding', id]), openAsset: id => calls.push(['host', id]), go: r => calls.push(['go', r]), API: {} };
vm.createContext(ctx);
vm.runInContext(A('pages.js') + ';Object.assign(globalThis, { viewAsk, viewFixPlan, dependentsBlock, decoysPanel, viewExposure, viewReceipts, viewSharing, viewChanges });', ctx);

let pass = 0, fail = 0;
const check = (name, ok) => { ok ? pass++ : fail++; console.log((ok ? '  PASS  ' : '  FAIL  ') + name); };
const page = async (view, api) => { ctx.API = api; const root = h('div', {}); await ctx[view](root); return root; };
const click = async (el, label) => { await el.all('button').find(b => b.text.includes(label)).attrs.onclick(); await new Promise(r => setTimeout(r, 0)); };

// A tile shows a change only against a day that was really seen (ui.js kpiDelta).
{
  const mem = {}, k = { API: { mode: 'live' }, localStorage: { getItem: n => mem[n] || null, setItem: (n, v) => { mem[n] = v; } } };
  const src = A('ui.js'); vm.createContext(k);
  vm.runInContext(src.slice(src.indexOf('function kpiDelta'), src.indexOf('/* ---- inline SVG charts')), k);
  const day = n => new Date(2027, 0, n, 12);
  check('no change is shown on the first day', k.kpiDelta('x', 5, 'down', day(1)) === null && k.kpiDelta('x', 9, 'down', day(1)) === null);
  const d = k.kpiDelta('x', 7, 'down', day(3));
  check('a later day compares with the last value of the earlier day', d.text === '-2' && d.vs === 'since 2027-01-01');
  k.API.mode = 'demo';
  check('demo data shows no change', k.kpiDelta('x', 1, 'down', day(4)) === null);
}

(async () => {
  let r = await page('viewAsk', { askQuestions: async () => [{ example: 'what is wrong' }],
    ask: async () => ({ status: 'answered', answer: '1 finding.', source: '/findings', total: 3, shown: 1, read_as: { vuln1: 'vuln' },
      lines: [{ text: '<img src=x onerror=1>', cite: { type: 'finding', id: 7 } }] }) });
  await click(r, 'what is wrong');
  check('Ask shows the answer, the source and what was left out', /1 finding\./.test(r.text) && /Showing 1 of 3/.test(r.text) && /from \/findings/.test(r.text));
  check('Ask says how a misspelt word was read', r.text.includes('"vuln1" as "vuln"'));
  check('API text stays text', r.text.includes('<img src=x onerror=1>'));
  await click(r, 'finding 7');
  check('an answer line opens its row', calls.some(c => c[0] === 'finding' && c[1] === 7));

  r = await page('viewExposure', { exposurePaths: async () => ({ status: 'not_available', missing: ['no asset is critical'], paths: [], limits: ['x'] }) });
  check('attack paths: missing data is not shown as safe', /Cannot be worked out yet/.test(r.text) && /no asset is critical/.test(r.text));
  r = await page('viewExposure', { exposurePaths: async () => ({ status: 'no_path_found', note: 'not proof that none exists', paths: [], limits: [] }) });
  check('attack paths: no path found is not proof', /not proof/.test(r.text));
  const fix = { host_id: 'w1', package: 'ssl', action: 'upgrade', cves_on_path_count: 2, command: 'apt install ssl' };
  r = await page('viewExposure', { exposurePaths: async () => ({ status: 'paths_found', window_days: 7, limits: [], crown_jewels: [{ reachable: true }],
    paths: [{ strength: 0.5, hops: [{ from: null, to: 'w1', port: 443, cve_id: 'CVE-1', kev: true }, { from: 'w1', to: 'db', port: 5432 }] }],
    minimum_cut: { count: 1, verified: true, fixes: [fix], mitigate: [] }, comparison: { cvss_order_all_findings: { fixes_until_cut: 9 } } }) });
  check('attack paths: hops, fix and comparison are shown', /w1:443/.test(r.text) && /db:5432/.test(r.text) && /apt install ssl/.test(r.text) && / 9 /.test(r.text));

  r = await page('viewFixPlan', { siteFixPlan: async () => ({ jobs_total: 1, jobs_for_80pct: 1, removable_risk: 2, not_removable_risk: 1, note: 'n',
    host_changes_for_80pct: { this_order: 2, highest_cvss_first: 7 }, jobs: [{ source_package: 'openssl', host_count: 1, share: 1, cumulative: 1,
      hosts: [{ host_id: 'h9', command: 'apt-get install openssl', risk: 2 }] }] }) });
  check('fix plan: job, host, command and the CVSS comparison', /1\. openssl/.test(r.text) && /h9/.test(r.text) && /apt-get install openssl/.test(r.text) && /needs 7/.test(r.text));
  ctx.API = { dependents: async () => ({ available: true, host_sends_connections: false, used_by: [], limits: 'does not prove' }) };
  r = ctx.dependentsBlock('x'); await new Promise(z => setTimeout(z, 0));
  check('dependents: a host without data is not shown as unused', /sends no connection data/.test(r.text) && /does not prove/.test(r.text));

  ctx.API = { decoys: async () => [{ state: 'not confirmed', name: 'phantom Postgres' }, { id: 1, state: 'tripped', host_id: 'w', path: '/a', tripped_by: '/bin/cat as bob', reads_watched: false }] };
  r = await ctx.decoysPanel();
  check('decoys: only confirmed ones are listed, with who touched them', !/phantom/.test(r.text) && /TOUCHED/.test(r.text) && /cat as bob/.test(r.text) && /only changes/.test(r.text));

  let sent;
  const item = { metric: 'm', label: 'Open', unit: '', value: 4, rows: 4, receipt: { a: 1 } };
  r = await page('viewReceipts', { receiptSet: async () => ({ kid: 'abc', items: [item, { metric: 'n', label: 'Secret', value: null, receipt: null, reason: 'admin role required' }] }),
    verifyReceipts: async b => { sent = b; return { results: [{ verdict: 'tampered', reason: 'bad' }] }; } });
  await click(r, 'Check all now');
  check('receipts: the shown value is what gets compared', sent.length === 1 && sent[0].shown === 4 && sent[0].compare_shown);
  check('receipts: a bad verdict and a missing receipt are visible', /TAMPERED/.test(r.text) && /admin role required/.test(r.text));

  r = await page('viewSharing', { sharingExchanges: async () => ({ configured: true, records: [] }), sharingMatches: async () => ({ available: true, total: 0, indicators: [] }) });
  check('sharing: nothing in common is not shown as clean', /does not show either site is clean/.test(r.text));

  const app = A('app.js'), html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  check('every page is routed, in a hub and loaded before app.js', ['Ask', 'Exposure', 'Receipts', 'Sharing'].every(v => app.includes('view: view' + v))
    && ["'ask'", "'exposure'", "'receipts'", "'sharing'"].every(k => new RegExp('children: \\[[^\\]]*' + k).test(app))
    && html.indexOf('pages.js') > html.indexOf('views.js') && html.indexOf('pages.js') < html.indexOf('assets/app.js'));
  const ev = (kind, important) => ({ at: '2027-01-01T00:00:00Z', kind, text: '<b>x</b>', ref: { type: 'finding', id: 7 }, host: 'h', who: null, important });
  r = await page('viewChanges', { changes: async () => ({ events: [ev('finding_new', true), ev('triage', false)], counts: { finding_new: 300, triage: 1, feed: 0 }, not_collected: ['feed'], capped: ['finding_new'] }) });
  check('what changed: true counts, important first, gaps named', /300 new findings/.test(r.text) && r.text.indexOf('Look at these first') < r.text.indexOf('Everything else') && /Not collected on this system: feed updates/.test(r.text) && !/0 feed/.test(r.text));
  r = await page('viewChanges', { changes: async () => { throw new Error('down'); } });
  check('what changed: no answer is not "nothing changed"', /not known/.test(r.text) && !/Nothing changed/.test(r.text));
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
