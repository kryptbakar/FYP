/* The Autonomous defense page: it must say what is true, offer each person only what they may do, and
   never use what the API sends as markup. Run: node web/console/tests/autonomous.test.js */
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm');
const A = f => fs.readFileSync(path.join(__dirname, '..', 'assets', f), 'utf8');

class El {
  constructor(tag, attrs, kids) { this.tag = tag; this.attrs = attrs || {}; this.dataset = {}; this.kids = []; this.hidden = false; this.append(...kids);
    if (this.attrs['data-until']) this.dataset.until = this.attrs['data-until']; }
  append(...k) { k.flat(9).forEach(x => { if (x != null && x !== false && x !== '') this.kids.push(x); }); }
  set innerHTML(v) { if (v !== '') throw new Error('markup set from a page'); this.kids = []; }
  set textContent(v) { this.kids = [v]; }
  get value() { const o = this.kids[0]; return this._v ?? (o instanceof El ? o.attrs.value : ''); }
  set value(v) { this._v = v; }
  get text() { return this.kids.map(k => k instanceof El ? k.text : String(k)).join(' '); }
  all(tag) { return this.kids.filter(k => k instanceof El).flatMap(k => [...(k.tag === tag ? [k] : []), ...k.all(tag)]); }
  querySelectorAll() { return this.all('span').filter(e => e.dataset.until); }
}
const h = (tag, attrs, ...kids) => new El(tag, attrs, kids);
let timers = [], toasts = [], pass = 0, fail = 0;
const check = (name, ok) => { ok ? pass++ : fail++; console.log((ok ? '  PASS  ' : '  FAIL  ') + name); };
const ctx = { console, JSON, Date, Math, Promise, h, chip: t => h('span', {}, t), toast: (t, ok) => toasts.push([t, ok]), eAsset: x => h('span', {}, x), ago: () => 'just now',
  setTimeout: f => timers.push(f), clearTimeout() {}, setInterval: f => { ctx.poll = ctx.poll || f; return 1; }, clearInterval: () => { ctx.cleared = true; }, go() {}, STATE: {}, csvBtn: () => null };
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(A('pages.js') + A('autonomous.js') + ';Object.assign(globalThis, { viewAutonomous, DF_DEMO, dfLeft });', ctx);

const D = ctx.DF_DEMO, soon = () => new Date(Date.now() + 90500).toISOString();
const quiet = () => ({ ...D.health(), works: false, acts_alone: [], summary: 'The chain is broken: nothing would happen.', agents: [], checks: [{ name: 'Detection is running', ok: false, needed: true, text: 'it has never run' }, { name: 'Standing orders', ok: false, needed: false, text: 'none' }] });
const api = (over = {}) => ({ mode: 'live', user: 'ann', role: 'admin', defenseHealth: async () => D.health(), defensePolicy: async () => ({ ...D.policy(), pending: null }), defenseInForce: async () => [], actions: async () => [],
  defenseDrills: async () => [], defenseDecisions: async () => [], defenseRecord: async () => D.record(), remediations: async () => [], decoys: async () => [], ...over });
const page = async over => { ctx.API = api(over); ctx.poll = null; ctx._viewCleanup = null; toasts = []; const r = h('div', {}); await ctx.viewAutonomous(r); await new Promise(x => setTimeout(x, 0)); return r; };
const button = (r, label) => r.all('button').find(b => b.text.includes(label));
const press = async (r, label) => { await button(r, label).attrs.onclick(); await new Promise(x => setTimeout(x, 0)); };

(async () => {
  let r = await page({ defenseHealth: async () => quiet() });
  check('a broken chain is said first, with the reason', /nothing would happen/.test(r.text) && /✗ Detection is running/.test(r.text) && /it has never run/.test(r.text));
  check('what is only recommended is not shown as broken', /– Standing orders/.test(r.text));
  check('with no host listening there is no drill and no standing order to ask for', !button(r, 'Start a drill') && /nobody to drill with/.test(r.text) && !r.all('div').some(d => !d.hidden && d.attrs.class === 'panel' && /Standing orders/.test(d.text) && button(d, 'Ask for it')));
  check('live data carries no demonstration note', !/Demonstration data/.test(r.text));

  r = await page({ mode: 'demo' });
  check('demonstration data says so', /Demonstration data\. .*nothing here is real/.test(r.text));

  const calls = [];
  const act = { id: 5, action_type: 'ip_block', target: '<img src=x onerror=1>', agent_id: 'a', asset_id: 'w1', origin: 'engine', state: 'in force', ends_at: soon(), ends_early_with: 'one person', reason: '<b>why</b>' };
  r = await page({ defenseInForce: async () => [act, { ...act, id: 6, action_type: 'network_isolate', ends_at: null, ends_early_with: 'two people', target: 'the whole host' }], undoDefense: async id => calls.push(['undo', id]) });
  check('what is in force shows when it ends and text stays text', /1:3\d|1:2\d/.test(r.text) && r.text.includes('<img src=x onerror=1>') && r.text.includes('<b>why</b>'));
  check('only what one person may end has a button', r.all('button').filter(b => b.text === 'End now').length === 1 && /when two people reverse it/.test(r.text));
  await press(r, 'End now');
  check('ending one early names it', calls[0][1] === 5);
  const order = { ...act, id: 7, action_type: 'reflex_arm', target: 'decoy_touched', origin: 'person', reason: null, params: { trigger: 'decoy_touched', do: ['session_pause', 'ip_block'], minutes: 5 } };
  const o7 = await page({ defenseInForce: async () => [order, { ...order, id: 8, params: {} }] });
  check('a standing order in force says what it does', /Decoy opened: freeze login session, block address, 5 min/.test(o7.text) && !/undefined/.test(o7.text));

  const req = { id: 9, status: 'pending_approval', agent_id: 'a', action_type: 'file_rollback', params: { path: '/etc/sudoers', reason: 'changed' }, requested_by: 'vyrex-sentinel', approvals: [{ approver: 'bob' }] };
  for (const [who, role, yes, no] of [['ann', 'admin', false, true], ['carol', 'approver', true, true], ['bob', 'approver', false, true], ['vic', 'analyst', false, false]]) {
    r = await page({ user: who, role, actions: async () => [req, { ...req, id: 10, status: 'completed' }] });
    check(`${who} (${role}) is offered exactly what they may decide`, !!button(r, 'Yes') === yes && !!button(r, 'No') === no && /1 of 2/.test(r.text));
  }

  const pending = { id: 3, level: 'full', hours: 168, requested_by: 'ann' };
  r = await page({ defensePolicy: async () => ({ ...D.policy(), level: 'advisory', why_advisory: 'stopped by bob', stopped: true, pending }) });
  check('the one who asked cannot confirm', !button(r, 'I agree') && /Someone else has to confirm/.test(r.text) && /because stopped by bob/.test(r.text));
  check('no stop button when it is stopped already', !button(r, 'Emergency stop'));
  r = await page({ user: 'ben', defensePolicy: async () => ({ ...D.policy(), pending }), confirmDefenseLevel: async id => { calls.push(['confirm', id]); return { level: 'full' }; } });
  await press(r, 'I agree');
  check('a second person can', calls.some(c => c[0] === 'confirm' && c[1] === 3));
  r = await page({ setDefensePolicy: async l => ({ ...D.policy(), level: 'reversible', pending: { level: l } }) });
  await press(r, 'Block and freeze');
  check('asking for a higher level is not reported as done', /Asked\. A second person/.test(toasts[0][0]) && !toasts[0][1]);

  let stops = 0;
  r = await page({ defenseStop: async () => { stops++; return { ending: 2, withdrawn: 1, orders_called_back: 1, not_reached_yet: ['web-1'] }; } });
  await press(r, 'Emergency stop');
  check('one click does not stop anything', stops === 0);
  await press(r, 'Click again');
  check('the second click does, and says who was not reached', stops === 1 && /Not reached yet: web-1/.test(toasts[0][0]));

  const stage = (s, at) => ({ stage: s, text: s, at, after_s: at ? 1.2 : null });
  r = await page({ defenseDrills: async () => [{ id: 1, agent_id: 'a', started_at: soon(), passed: false, problem: 'detection did not find it', event_to_action_s: null, stages: [stage('sent', 'x'), stage('detected', null)] }] });
  check('a failed drill says where it broke', /failed/.test(r.text) && /detection did not find it/.test(r.text));
  r = await page({ defenseDecisions: async () => [{ mode: 'autonomous', action_type: 'ip_block', target: '1.2.3.4', state: 'sent, no answer yet', executed: false, latency_ms: 400, reason: 'x' }] });
  check('no time is shown before the agent has confirmed', /sent, no answer yet/.test(r.text) && !/0\.4 s/.test(r.text));

  r = await page({ defenseRequest: async (...a) => { calls.push(['order', ...a]); } });
  await press(r, 'Ask for it');
  const o = calls.find(c => c[0] === 'order');
  check('a standing order asks for what the form says', o[1] === 'web-prod-03' && o[2] === 'reflex_arm' && JSON.stringify(o[3]) === '{"trigger":"decoy_touched","do":["session_pause","ip_block"],"minutes":5,"days":1}');

  r = await page();
  ctx.API.defenseHealth = async () => { throw new Error('down'); };
  await ctx.poll(); await new Promise(x => setTimeout(x, 0));
  check('a server that goes away is said, and old data is called old', /stopped answering/.test(r.text) && /last known state/.test(r.text));
  ctx._viewCleanup();
  check('leaving the page stops its timers', ctx.cleared === true);

  // A read the role may not make is not an outage: the page around it must live on.
  const a = { localStorage: { getItem: () => null }, location: { search: '', protocol: 'http:', hostname: 'soc.internal' }, document: { querySelector: () => null }, console,
    fetch: async () => ({ ok: false, status: 403, json: async () => ({ detail: 'admin role required' }) }) };
  a.window = a; vm.createContext(a); vm.runInContext(A('api.js') + ';globalThis.API = API;', a);
  const e = await a.API.defenseStats().catch(x => x);
  check('a refused read is not an outage', e.refused && !e.unavailable && e.message === 'admin role required' && a.API.mode === 'live');
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
