/* =====================================================================
   VYREX - Autonomous defense.

   One page that answers, from the live API: would it act right now, what may it do alone, what is in
   force and until when, what it did and why, and what waits for two people. Nothing on it is scripted.
   Where there is no server (the static demo, Storyline Mode), DF_DEMO stands in and the page says so.

   Everything the API sends goes into the page as text, never as markup.
   Uses ui.js (h, chip, toast, eAsset, ago) and pages.js (pageTable, decoysPanel).
   ===================================================================== */
'use strict';

const DF_LEVELS = {
  advisory: ['Only ask', 'It does nothing alone. Everything waits for two people.'],
  reversible: ['Block addresses', 'It blocks an attacking address by itself, for minutes. Everything else waits for two people.'],
  full: ['Block and freeze', 'It also freezes the login session of whoever is attacking, for minutes. Everything that cannot undo itself still waits for two people.'],
};
const DF_WHAT = { ip_block: 'Block address', session_pause: 'Freeze login session', network_isolate: 'Cut the host off', file_quarantine: 'Quarantine file',
  file_rollback: 'Put back the good copy', rollback_undo: 'Undo a file repair', baseline_accept: 'Accept a changed file', reflex_arm: 'Standing order',
  user_disable: 'Disable user', process_kill: 'Stop process', service_restart: 'Restart service', none: 'Nothing' };
const DF_WHY = { decoy_touched: 'Decoy opened', sensor_tamper: 'Recorder attacked', password_guessing: 'Password guessing', known_bad_address: 'Known bad address',
  malware_file: 'Malware pattern', protected_file_changed: 'Protected file changed', critical_detection: 'Critical detection', drill: 'Fire drill' };
const DF_MODE = { autonomous: ['acted alone', 'consensus'], reflex: ['standing order', 'intel'], two_person_queued: ['asked two people', 'warn'], held: ['did nothing', 'mono'] };
const DF_TONE = { 'in force': 'ok', done: 'ok', ended: 'mono', 'ended early': 'mono', replaced: 'mono', failed: 'kev', 'refused by the agent': 'kev',
  'waiting for two people': 'warn', 'nothing was done': 'mono' };

const dfSecs = s => s == null ? '—' : s < 10 ? s.toFixed(1) + ' s' : s < 120 ? Math.round(s) + ' s' : Math.round(s / 60) + ' min';
const dfLeft = (until, now = Date.now()) => { const s = Math.max(0, Math.round((new Date(until) - now) / 1000));
  return s >= 86400 ? Math.round(s / 86400) + ' days' : s >= 3600 ? Math.floor(s / 3600) + ' h ' + Math.floor(s % 3600 / 60) + ' min' : Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
const dfState = s => chip(s, DF_TONE[s] || 'warn');
const dfFill = (box, ...kids) => { box.innerHTML = ''; box.append(...kids.flat().filter(Boolean)); };
const dfHead = (title, sub, ...right) => h('div', { class: 'panel-h' }, h('h2', {}, title), sub ? h('span', { class: 'sub' }, '· ' + sub) : null, h('span', { style: 'flex:1' }), ...right);
const dfEmpty = text => h('div', { class: 'pad faint' }, text);

/* A button that needs a second click within four seconds, for what should never happen by accident. */
function dfTwice(label, sure, cls, run) {
  let armed = null;
  const b = h('button', { class: 'btn ' + cls, onclick: async () => {
    if (!armed) { b.textContent = sure; armed = setTimeout(() => { armed = null; b.textContent = label; }, 4000); return; }
    clearTimeout(armed); armed = null; b.textContent = label; b.disabled = true;
    try { await run(); } finally { b.disabled = false; }
  } }, label);
  return b;
}

/* An analyst reads this page; the server refuses the rest, so the buttons are not offered. */
const dfMay = what => !API.role || API.role === 'admin' || (API.role === 'approver' && what === 'stop');

/* ---- would it act right now? ---------------------------------------- */
function dfHealth(d, act) {
  const s = d.health, tone = !s.works || d.policy.stopped ? 'bad' : s.acts_alone.length ? 'good' : 'ask';
  return h('div', { class: 'panel pad df-status ' + tone },
    h('div', { class: 'df-top' }, h('div', { class: 'df-sum' }, s.summary),
      d.policy.stopped || !dfMay('stop') ? null : dfTwice('Emergency stop', 'Click again to stop everything', 'danger', () => act(async () => {
        const r = await API.defenseStop('from the console');
        toast(`Stopped. ${r.ending} action(s) being ended, ${r.withdrawn} withdrawn, ${r.orders_called_back} standing order(s) called back`
          + (r.not_reached_yet.length ? `. Not reached yet: ${r.not_reached_yet.join(', ')}` : ''), true);
      }))),
    h('ul', { class: 'df-checks' }, s.checks.map(c => h('li', { class: c.ok === null ? 'na' : c.ok ? 'ok' : c.needed ? 'bad' : 'na' },
      h('b', {}, (c.ok === null ? '– ' : c.ok ? '✓ ' : c.needed ? '✗ ' : '– ') + c.name), h('span', { class: 'faint' }, c.text)))));
}

/* ---- the level ------------------------------------------------------- */
function dfLevel(p, act) {
  const ask = level => act(async () => {
    const r = await API.setDefensePolicy(level);
    toast(r.pending ? 'Asked. A second person has to confirm it within an hour' : 'Level is now: ' + DF_LEVELS[r.level][0], !r.pending);
  });
  return h('div', { class: 'panel pad' }, h('div', { class: 'row', style: 'gap:var(--s-3);flex-wrap:wrap' },
    h('div', { style: 'flex:1;min-width:240px' }, h('div', { class: 'sec-label' }, 'What it may do alone'),
      h('div', { style: 'margin-top:4px' }, DF_LEVELS[p.level][1]),
      p.why_advisory ? h('div', { class: 'df-warn' }, 'It only asks, because ' + p.why_advisory + '.') : null,
      p.level !== 'advisory' && p.lapses_at ? h('div', { class: 'faint df-small' }, `Agreed by ${p.updated_by} and ${p.confirmed_by}. Lapses in ${dfLeft(p.lapses_at)}, then it only asks again.`) : null),
    h('div', { class: 'autlevel', role: 'group', 'aria-label': 'What it may do alone' }, Object.entries(DF_LEVELS).map(([k, v]) =>
      h('button', { class: 'al-opt' + (p.level === k && !p.stopped ? ' on' : ''), 'aria-pressed': String(p.level === k && !p.stopped), title: v[1], disabled: dfMay('level') ? null : true, onclick: () => ask(k) }, v[0])))),
  p.pending ? h('div', { class: 'callout', style: 'margin-top:12px' }, h('span', {}, `${p.pending.requested_by} asked for "${DF_LEVELS[p.pending.level][0]}" for ${p.pending.hours} hours. `),
    p.pending.requested_by === API.user || !dfMay('stop') ? 'Someone else has to confirm it.' : h('button', { class: 'btn sm primary', onclick: () => act(async () => {
      const r = await API.confirmDefenseLevel(p.pending.id); toast('Confirmed. Level is now: ' + DF_LEVELS[r.level][0], true); }) }, 'I agree')) : null);
}

/* ---- in force, and waiting for people --------------------------------- */
function dfInForce(rows, act) {
  return h('div', { class: 'panel' }, dfHead('In force now', rows.length ? 'each one ends by itself unless it says otherwise' : null),
    rows.length ? pageTable(['What', 'Host', 'Why', 'Started by', 'Ends', ''], rows.map(r => h('tr', {},
      h('td', {}, DF_WHAT[r.action_type] || r.action_type, h('div', { class: 'mono faint df-small' }, r.action_type === 'reflex_arm' ? dfTarget(r) : r.target)), h('td', { class: 'df-btns' }, eAsset(r.asset_id || r.agent_id)),
      h('td', {}, r.reason || (r.params || {}).reason || (r.action_type === 'reflex_arm' ? 'agreed beforehand; the host acts by itself if it happens' : '—')),
      h('td', {}, r.origin === 'engine' ? 'the engine, alone' : r.origin === 'reflex' ? 'the host itself, by standing order' : r.origin === 'asked' ? 'two people, asked by the engine' : r.requested_by),
      h('td', { class: 'mono df-btns' }, r.state !== 'in force' ? dfState(r.state) : r.ends_at ? h('span', { 'data-until': r.ends_at }, dfLeft(r.ends_at)) : 'when two people reverse it'),
      h('td', { class: 'df-btns' }, r.ending ? chip('ending', 'warn') : r.ends_early_with === 'one person' && dfMay('stop') ? h('button', { class: 'btn sm', onclick: () => act(async () => {
        await API.undoDefense(r.id); toast('Sent: ending it now', true); }) }, 'End now') : null))))
      : dfEmpty('Nothing is blocked, frozen or cut off.'));
}

function dfWaiting(rows, act) {
  if (!rows.length) return null;
  const mine = r => r.requested_by === API.user || (r.approvals || []).some(a => a.approver === API.user);
  const one = (label, cls, fn, r) => h('button', { class: 'btn sm ' + cls, onclick: () => act(async () => { const x = await fn(r.id); toast(x.status === 'approved' ? 'Second yes: signed and on its way' : label + ': recorded', true); }) }, label);
  return h('div', { class: 'panel' }, dfHead('Waiting for two people', 'each request closes by itself after a few hours'),
    pageTable(['Request', 'Host', 'Why', 'Asked by', 'Yes so far', ''], rows.map(r => h('tr', {},
      h('td', {}, DF_WHAT[r.action_type] || r.action_type, h('div', { class: 'mono faint df-small' }, dfTarget(r))), h('td', {}, eAsset(r.agent_id)),
      h('td', {}, (r.params || {}).reason || '—'), h('td', {}, r.requested_by === 'vyrex-sentinel' ? 'the engine' : r.requested_by),
      h('td', { class: 'mono' }, `${(r.approvals || []).length} of 2`),
      h('td', { class: 'df-btns' }, API.role === 'approver' && !mine(r) ? one('Yes', 'primary', API.approveAction, r) : null, ['approver', 'admin'].includes(API.role) ? one('No', '', API.rejectAction, r) : null)))));
}
const dfTarget = r => { const p = r.params || {}; return r.action_type === 'session_pause' ? `${p.user} (session ${p.session})`
  : r.action_type === 'reflex_arm' ? (p.do ? `${DF_WHY[p.trigger] || p.trigger}: ${p.do.map(x => (DF_WHAT[x] || x).toLowerCase()).join(', ')}, ${p.minutes} min` : r.target || '') : p.address || p.path || p.user || ''; };

/* ---- fire drill ------------------------------------------------------- */
function dfDrill(d, act) {
  const here = (d.health.agents || []).filter(a => a.here), last = d.drills[0];
  const pick = h('select', { class: 'txt', 'aria-label': 'Host for the drill' }, here.map(a => h('option', { value: a.agent_id }, a.agent_id)));
  return h('div', { class: 'panel' }, dfHead('Fire drill', 'proof on a real host, with a harmless marker', here.length && dfMay('drill') ? pick : null,
    here.length && dfMay('drill') ? h('button', { class: 'btn sm primary', onclick: () => act(async () => { await API.startDrill(pick.value); toast('Drill started on ' + pick.value, true); }) }, 'Start a drill') : null),
  h('div', { class: 'pad' }, h('div', { class: 'faint df-small', style: 'margin-bottom:10px' }, 'The host reports a marker, detection has to find it, the engine has to decide, and the host has to block '
    + 'an address that belongs to nobody (192.0.2.x) for one minute: the same path and the same firewall as in a real attack.'),
  last ? h('div', {}, h('div', { class: 'row', style: 'gap:8px;margin-bottom:8px;flex-wrap:wrap' }, eAsset(last.agent_id), h('span', { class: 'faint' }, ago(last.started_at)),
    chip(last.passed ? 'passed' : last.passed === false ? 'failed' : 'running', last.passed ? 'ok' : last.passed === false ? 'kev' : 'warn'),
    last.event_to_action_s != null ? h('b', {}, dfSecs(last.event_to_action_s) + ' from event to action') : null, last.problem ? h('span', { class: 'df-warn' }, last.problem) : null),
  h('ol', { class: 'df-stages' }, last.stages.map(s => h('li', { class: s.at ? 'ok' : '' }, h('span', {}, s.text), h('b', { class: 'mono' }, s.after_s == null ? '' : dfSecs(s.after_s))))))
    : h('div', { class: 'faint' }, here.length ? 'No drill has been done yet.' : 'No host is listening for commands, so there is nobody to drill with.')));
}

/* ---- what it did ------------------------------------------------------ */
function dfLog(rows) {
  return h('div', { class: 'panel' }, dfHead('What it decided', rows.length ? 'newest first' : null), rows.length ? h('div', { class: 'dlog pad' }, rows.map(d => {
    const [mode, tone] = DF_MODE[d.mode] || [d.mode, 'mono'];
    return h('div', { class: 'dlrow' }, h('span', { class: 'chip ' + tone, style: 'min-width:112px;justify-content:center;flex:none' }, mode),
      h('div', { style: 'flex:1;min-width:0' }, h('div', { class: 'dl-t' }, `${DF_WHAT[d.action_type] || d.action_type}${d.target ? ': ' + d.target : ''}`),
        h('div', { class: 'faint df-small' }, d.reason),
        h('div', { class: 'wrap', style: 'gap:6px;margin-top:4px' }, eAsset(d.asset_id), d.trigger ? chip(DF_WHY[d.trigger] || d.trigger, 'mono') : null, dfState(d.state || 'nothing was done'))),
      h('div', { style: 'text-align:right;flex:none' }, d.latency_ms != null && d.executed ? h('div', { class: 'mono', style: 'color:var(--success-text)', title: 'from the event on the host to the agent confirming' }, dfSecs(d.latency_ms / 1000)) : null,
        h('div', { class: 'faint mono df-small' }, ago(d.created_at))));
  })) : dfEmpty('No decision yet. The engine writes one down each time a finding names an attacker, a login session or a file.'));
}

function dfRecord(r) {
  const auto = r.rows.filter(x => x.confirmed && ['autonomous', 'reflex'].includes(x.mode));
  return h('div', { class: 'panel' }, dfHead('Track record', `last ${r.days} days`), auto.length ? h('div', {}, pageTable(['Reason', 'Action', 'Confirmed', 'Half within', '95% within', 'Failed', 'Ended early by a person'],
    auto.map(x => h('tr', {}, h('td', {}, DF_WHY[x.trigger] || x.trigger), h('td', {}, DF_WHAT[x.action_type] || x.action_type), h('td', { class: 'mono' }, String(x.confirmed)),
      h('td', { class: 'mono' }, dfSecs(x.median_ms / 1000)), h('td', { class: 'mono' }, dfSecs(x.p95_ms / 1000)), h('td', { class: 'mono' }, String(x.failed)), h('td', { class: 'mono' }, String(x.ended_by_people))))),
  h('div', { class: 'pad faint df-small' }, r.note)) : dfEmpty('It has not acted alone yet, so there is nothing to measure.'));
}

/* ---- standing orders -------------------------------------------------- */
function dfOrder(act) {
  const host = h('select', { class: 'txt', 'aria-label': 'Host' }), sel = (label, opts) => h('select', { class: 'txt', 'aria-label': label }, opts.map(([v, t]) => h('option', { value: v }, t)));
  const trigger = sel('When', [['decoy_touched', 'when a decoy is opened'], ['sensor_tamper', 'when someone attacks the recorder']]);
  const what = sel('Do', [['session_pause,ip_block', 'freeze the session and block its address'], ['session_pause', 'freeze the session'], ['ip_block', 'block the address']]);
  const minutes = sel('For', [['5', 'for 5 minutes'], ['15', 'for 15 minutes'], ['60', 'for an hour']]), days = sel('Valid', [['1', 'valid 1 day'], ['7', 'valid 7 days'], ['30', 'valid 30 days']]);
  const box = h('div', { class: 'panel' }, dfHead('Standing orders', 'agreed beforehand, carried out by the host itself'),
    h('div', { class: 'pad' }, h('div', { class: 'faint df-small', style: 'margin-bottom:10px' }, 'Two people approve the order now. If it happens, the host acts at once, even when this server is down or cut off. It undoes itself, works at most three times an hour, and can be called back above.'),
      h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' }, host, trigger, what, minutes, days, h('button', { class: 'btn sm primary', onclick: () => act(async () => {
        await API.defenseRequest(host.value, 'reflex_arm', { trigger: trigger.value, do: what.value.split(','), minutes: Number(minutes.value), days: Number(days.value) });
        toast('Asked. Two approvers have to agree', true); }) }, 'Ask for it'))));
  return { box, hosts: names => { if (names.join() !== host.dataset.names) { host.dataset.names = names.join(); dfFill(host, names.map(n => h('option', { value: n }, n))); } box.hidden = !names.length; } };
}

/* ---- file repairs and rule coverage ------------------------------------ */
function dfRepairs(rows) {
  return rows.length ? h('div', { class: 'panel' }, dfHead('File repairs'), pageTable(['File', 'Host', 'State', 'What the agent said', ''], rows.map(r => h('tr', {},
    h('td', { class: 'mono' }, r.target), h('td', {}, eAsset(r.asset_id)), h('td', {}, dfState(r.state)), h('td', {}, r.output || '—'), h('td', { class: 'faint' }, ago(r.created_at)))))) : null;
}
function dfCoverage() {
  const out = h('div', { class: 'pad faint' }, 'Looks up which attack techniques have a rule that really runs. No attack is carried out.');
  return h('div', { class: 'panel' }, dfHead('Rule coverage', 'a look-up, not a test', h('button', { class: 'btn sm', onclick: async () => {
    const r = await API.defenseEmulate();
    dfFill(out, h('div', { class: 'basgrid' }, r.results.map(x => h('div', { class: 'bascell ' + (x.coverage === 'covered' ? 'blocked' : 'open') }, h('div', { class: 'bc-tac faint' }, x.tactic),
      h('div', { class: 'bc-tech mono' }, x.technique), h('div', { class: 'bc-r' }, x.coverage === 'covered' ? 'a rule covers it' : x.coverage === 'observed' ? 'seen, but no rule' : 'no rule')))),
    h('div', { class: 'df-small', style: 'margin-top:10px' }, 'Counted from ' + (r.counted_from || 'the rule list') + '.'));
  } }, 'Look up')), out);
}

/* ---- the page ---------------------------------------------------------- */
async function viewAutonomous(root) {
  if (window._viewCleanup) { try { window._viewCleanup(); } catch {} }
  root.innerHTML = '';
  const slot = () => h('div', { class: 'df-slot' }), s = { demo: slot(), health: slot(), level: slot(), force: slot(), wait: slot(), drill: slot(), log: slot(), record: slot(), repairs: slot(), decoys: slot() };
  const seen = {}, show = (name, data, make) => { const key = JSON.stringify(data); if (seen[name] !== key) { seen[name] = key; dfFill(s[name], make()); } };
  let busy = false, gone = false;
  const act = async fn => { try { await fn(); } finally { await refresh(); } };      // app.js shows a refusal with the server's reason
  const order = dfOrder(act);

  async function refresh() {
    if (busy || gone) return;
    busy = true;
    try {
      const [health, policy, force, actions, drills, log, record, repairs] = await Promise.all([API.defenseHealth(), API.defensePolicy(), API.defenseInForce(), API.actions(),
        API.defenseDrills(), API.defenseDecisions(40), API.defenseRecord(), API.remediations()]);
      if (gone) return;
      const waiting = (actions || []).filter(a => a.status === 'pending_approval');
      show('demo', API.mode === 'demo', () => API.mode === 'demo' ? h('div', { class: 'sim-notice', role: 'note' }, h('b', {}, 'Demonstration data. '), 'No VYREX server is connected, so nothing here is real and the buttons do nothing.') : null);
      show('health', [health, policy.stopped], () => dfHealth({ health, policy }, act));
      show('level', [policy, API.user], () => dfLevel(policy, act));
      show('force', force, () => dfInForce(force, act));
      show('wait', waiting, () => dfWaiting(waiting, act));
      show('drill', [drills[0], (health.agents || []).filter(a => a.here).map(a => a.agent_id)], () => dfDrill({ health, drills }, act));
      show('log', log, () => dfLog(log));
      show('record', record, () => dfRecord(record));
      show('repairs', repairs, () => dfRepairs(repairs));
      order.hosts((health.agents || []).filter(a => a.here).map(a => a.agent_id));
    } finally { busy = false; }
  }
  await refresh();                                  // a server that does not answer shows the usual "unavailable" page
  root.append(...[s.demo, s.health, s.level, s.force, s.wait, s.drill, s.log, s.record, order.box, s.repairs, s.decoys, dfCoverage()]);
  decoysPanel().then(p => dfFill(s.decoys, p)).catch(() => dfFill(s.decoys, pageNote('Decoy files: the API did not answer.')));
  const poll = setInterval(() => refresh().catch(() => dfFill(s.demo, h('div', { class: 'sim-notice', role: 'alert' }, h('b', {}, 'The server stopped answering. '), 'What you see below is the last known state, not the present.'), (seen.demo = null, ''))), 3000);
  const tick = setInterval(() => root.querySelectorAll('[data-until]').forEach(e => { e.textContent = dfLeft(e.dataset.until); }), 1000);
  window._viewCleanup = () => { gone = true; clearInterval(poll); clearInterval(tick); };
}

/* ---- stand-in data where no server exists ------------------------------ */
const dfAt = s => new Date(Date.now() + s * 1000).toISOString();
const DF_DEMO = {
  policy: () => ({ level: 'reversible', chosen: 'reversible', why_advisory: null, stopped: false, updated_by: 'admin', confirmed_by: 'approver', lapses_at: dfAt(5 * 86400), acts_alone: ['ip_block'], pending: null }),
  health: () => ({ works: true, acts_alone: ['ip_block'], level: 'reversible', summary: 'Working, and it acts alone on: blocking an address.', agents: [{ agent_id: 'web-prod-03', here: true }], checks: [
    { name: 'The engine is running', ok: true, needed: true, text: 'looks every 2 s' }, { name: 'Detection is running', ok: true, needed: true, text: 'every 10 s' },
    { name: 'Commands can be signed', ok: true, needed: true, text: 'the signing key is readable' }, { name: 'Hosts are listening', ok: true, needed: true, text: '1 of 1 agent(s) asked for commands in the last minute' },
    { name: 'Standing orders', ok: false, needed: false, text: 'none: a host cut off from this server can do nothing by itself' }, { name: 'Last fire drill', ok: null, needed: false, text: 'never done' }] }),
  inForce: () => [{ id: 1, action_type: 'ip_block', target: '203.0.113.9', asset_id: 'web-prod-03', agent_id: 'web-prod-03', origin: 'engine', state: 'in force', ends_at: dfAt(700), ends_early_with: 'one person',
    reason: '203.0.113.9 failed to log in on 14 separate connections in 10 minutes' }],
  decisions: () => [{ id: 1, mode: 'autonomous', action_type: 'ip_block', target: '203.0.113.9', asset_id: 'web-prod-03', trigger: 'password_guessing', state: 'in force', executed: true, latency_ms: null, created_at: dfAt(-200),
    verdict: 'CONTAIN', reason: '203.0.113.9 failed to log in on 14 separate connections in 10 minutes' },
  { id: 2, mode: 'two_person_queued', action_type: 'file_rollback', target: '/etc/sudoers', asset_id: 'mail-gw-01', trigger: 'protected_file_changed', state: 'waiting for two people', executed: false, created_at: dfAt(-1500),
    verdict: 'CONTAIN', reason: '/etc/sudoers was modified; the agent keeps a good copy. Two people decide: this cannot undo itself, so two people always decide' }],
  record: () => ({ days: 30, rows: [], automatic: 0, failed: 0, ended_by_people: 0, note: '' }),
};
