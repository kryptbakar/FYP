/* =====================================================================
   Router, keyboard navigation, live/demo indicator, boot.
   Keys: 1–4 switch views · / focus search · j/k move selection · Enter open · Esc back.
   ===================================================================== */
'use strict';

/* theme (light/dark) — applied before paint; toggled from the topbar, persisted locally */
try { if (localStorage.getItem('vyrex_theme') === 'light') document.body.classList.add('theme-light'); } catch {}
(function wireTheme() {
  const b = document.getElementById('theme'); if (!b) return;
  if (document.body.classList.contains('theme-light')) b.classList.add('on');
  b.addEventListener('click', () => {
    const light = document.body.classList.toggle('theme-light');
    try { localStorage.setItem('vyrex_theme', light ? 'light' : 'dark'); } catch {}
    b.classList.toggle('on', light);
    if (typeof toast === 'function') toast(light ? 'Light theme' : 'Dark theme', true);
  });
})();

const ROUTES = {
  overview:   { title: 'Overview', crumb: 'Security posture at a glance', icon: 'overview', key: '1', sec: 'Monitor', view: viewOverview },
  command:    { title: 'Command deck', crumb: 'The whole platform, live', icon: 'dash', key: '', sec: 'Monitor', view: viewCommandDeck },
  triage:     { title: 'Triage', crumb: 'Ranked decisions', icon: 'triage', key: '2', sec: 'Monitor', view: viewTriage },
  hunt:       { title: 'Hunt', crumb: 'Search raw telemetry', icon: 'hunt', key: '3', sec: 'Monitor', view: viewHunt },
  coverage:   { title: 'Coverage', crumb: 'ATT&CK coverage & posture trend', icon: 'matrix', key: '', sec: 'Monitor', view: viewCoverage },
  ask:        { title: 'Ask', crumb: 'Plain questions, answers that cite their rows', icon: 'hunt', key: '', sec: 'Monitor', view: viewAsk },
  fixplan:    { title: 'Fix plan', crumb: 'Patch jobs for the whole site, most risk removed first', icon: 'rules', key: '', sec: 'Monitor', view: viewFixPlan },
  exposure:   { title: 'Attack paths', crumb: 'Likely ways to critical hosts, and the fewest fixes that cut them', icon: 'target', key: '', sec: 'Investigate', view: viewExposure },
  changes:    { title: 'What changed', crumb: 'Everything new since you last looked', icon: 'report', key: '', sec: 'Monitor', view: viewChanges },
  receipts:   { title: 'Receipts', crumb: 'Where every number comes from, signed', icon: 'shieldcheck', key: '', sec: 'Assure', view: viewReceipts },
  sharing:    { title: 'Sharing', crumb: 'Indicators also seen at another organisation', icon: 'intel', key: '', sec: 'Investigate', view: viewSharing },
  blindspots: { title: 'Blind spots', crumb: 'Likely-to-be-exploited CVEs no deployed rule would detect', icon: 'target', key: '', sec: 'Monitor', view: viewBlindspots },
  cases:      { title: 'Cases', crumb: 'Incidents, correlation & signed audit', icon: 'cases', key: '4', sec: 'Investigate', view: viewIncidents },
  reported:   { title: 'Reported e-mails', crumb: 'What people here forwarded, what VYREX told them, and your decision', icon: 'alert', key: '', sec: 'Investigate', view: viewReported },
  assets:     { title: 'Assets', crumb: 'Inventory & host detail', icon: 'assets', key: '5', sec: 'Investigate', view: viewAssets },
  livehunt:   { title: 'Live Hunt', crumb: 'Fleet artifact collection', icon: 'target', key: '', sec: 'Investigate', view: viewLiveHunt },
  intel:      { title: 'Threat Intel', crumb: 'Attribution, IOCs & fusion clusters', icon: 'intel', key: '', sec: 'Investigate', view: viewIntel },
  compliance: { title: 'Compliance', crumb: 'CIS posture & hash-chained evidence', icon: 'shield', key: '6', sec: 'Assure', view: viewCompliance },
  trust:      { title: 'Trust Center', crumb: 'Audit integrity & air-gap assurance', icon: 'shieldcheck', key: '7', sec: 'Assure', view: viewTrust },
  fusion:     { title: 'Sensors & Fusion', crumb: 'Pipeline health & integrated tools', icon: 'fusion', key: '8', sec: 'Operate', view: viewFusion },
  manager:    { title: 'Operations', crumb: 'Queue health, SLA & analyst workload', icon: 'manager', key: '9', sec: 'Operate', view: viewManager },
  watch:      { title: 'Watch list', crumb: 'Addresses, domains and files this site looks out for', icon: 'target', key: '', sec: 'Investigate', view: viewWatch },
  duty:       { title: 'By itself', crumb: 'What VYREX does without being asked, and whether it works', icon: 'activity', key: '', sec: 'Operate', view: viewDuty },
  detections: { title: 'Detections', crumb: 'The rules that run, and writing your own', icon: 'rules', key: '', sec: 'Operate', view: viewDetections },
  alerting:   { title: 'Alerting', crumb: 'Channels, routing & delivery', icon: 'alert', key: '', sec: 'Operate', view: viewAlerting },
  slack:      { title: 'VYREX in Slack', crumb: 'What the SOC\u2019s channel is told', icon: 'alert', key: '', sec: 'Operate', view: viewSlack },
  playbooks:  { title: 'Playbooks', crumb: 'SOAR automation', icon: 'fusion', key: '', sec: 'Operate', view: viewPlaybooks },
  investigations: { title: 'Investigations', crumb: 'Evidence-grounded LangGraph investigations', icon: 'model', key: '', sec: 'Operate', view: viewInvestigations },
  agent:      { title: 'AI Analyst', crumb: 'Queue investigations for the riskiest findings', icon: 'model', key: '', sec: 'Operate', view: viewAgent },
  automation: { title: 'Automation', crumb: 'n8n engine — status & workflows', icon: 'activity', key: '', sec: 'Operate', view: viewAutomation },
  defense:    { title: 'Autonomous Defense', crumb: 'Would it act now, what is in force, and why; what cannot undo itself always needs two people', icon: 'shieldcheck', key: '', sec: 'Operate', view: viewAutonomous },
  reports:    { title: 'Reports', crumb: 'Posture, compliance & executive reports', icon: 'report', key: '', sec: 'Operate', view: viewReports },
  dashboards: { title: 'Dashboards', crumb: 'Grafana metrics & trends', icon: 'dash', key: '', sec: 'Operate', view: viewDashboards },
  model:      { title: 'Model', crumb: 'Risk model card & transparency', icon: 'model', key: '', sec: 'Operate', view: viewModel },
  account:    { title: 'Your account', crumb: 'Password, second factor and signing out', icon: 'shieldcheck', key: '', sec: 'Operate', view: viewAccount },
  people:     { title: 'People', crumb: 'Who may sign in, and what each may do', icon: 'manager', key: '', sec: 'Operate', view: viewPeople },
  settings:   { title: 'Settings', crumb: 'Identity, integrations & retention', icon: 'gear', key: '', sec: 'Operate', view: viewSettings },
  vitals:     { title: 'Node Vitals', crumb: 'Appliance node telemetry (live /proc)', icon: 'activity', key: '', sec: 'Toolkit', view: viewVitals },
  news:       { title: 'Threat News', crumb: 'New in the feeds of this site, and whom it concerns', icon: 'globe', key: '', sec: 'Toolkit', view: viewNews },
  loganalyzer:{ title: 'Log check', crumb: 'What pasted log lines show, source by source', icon: 'rules', key: '', sec: 'Toolkit', view: viewLogScan },
  phishing:   { title: 'E-mail check', crumb: 'Signs of phishing, with the evidence', icon: 'alert', key: '', sec: 'Toolkit', view: viewPhishing },
  cvelookup:  { title: 'CVE Lookup', crumb: 'What the stored lists say about a vulnerability', icon: 'score', key: '', sec: 'Toolkit', view: viewCveLookup },
  irplaybook: { title: 'Response plan', crumb: 'Steps for an incident, NIST SP 800-61', icon: 'report', key: '', sec: 'Toolkit', view: viewIrPlaybook },
  portscan:   { title: 'Port Scanner', crumb: 'Open doors of a machine on this site', icon: 'target', key: '', sec: 'Toolkit', view: viewPortScan },
  assistant:  { title: 'Assistant', crumb: 'Terms, first steps and questions about this site', icon: 'fusion', key: '', sec: 'Toolkit', view: viewAssistant },
  search:     { title: 'Search', crumb: 'Global results', icon: 'hunt', key: '', sec: '_hidden', view: viewSearch },
};
/* ---- hub-based information architecture ---------------------------------
   6 primary destinations (+ Settings). Each hub owns an ordered set of child
   routes surfaced as a sub-nav tab strip; tools are launched from a grid, not
   the rail. Route keys are unchanged, so deep-links + ⌘K still resolve. */
const HUBS = {
  home:        { title: 'Home',        icon: 'overview', key: '1', children: ['overview', 'changes', 'ask'] },
  // Its own destination rather than a child of Home: Home answers "what needs my
  // attention now", the deck answers "what IS this system, and is all of it working".
  // Different questions deserve different doors.
  deck:        { title: 'Dashboard',   icon: 'dash',     key: '2', children: ['command'] },
  triage:      { title: 'Triage',      icon: 'triage',   key: '3', children: ['triage', 'fixplan'] },
  investigate: { title: 'Investigate', icon: 'hunt',     key: '4', children: ['cases', 'reported', 'assets', 'hunt', 'intel', 'watch', 'livehunt', 'coverage', 'blindspots', 'exposure', 'sharing'] },
  automate:    { title: 'Automate',    icon: 'model',    key: '5', children: ['duty', 'investigations', 'agent', 'defense', 'automation', 'playbooks', 'alerting', 'slack'] },
  assurance:   { title: 'Assurance',   icon: 'shield',   key: '6', children: ['compliance', 'trust', 'receipts', 'reports', 'model'] },
  operations:  { title: 'Operations',  icon: 'manager',  key: '7', children: ['fusion', 'manager', 'detections', 'dashboards'] },
  settings:    { title: 'Settings',    icon: 'gear',     key: '',  children: ['settings', 'account', 'people'] },
};
const PRIMARY = ['home', 'deck', 'triage', 'investigate', 'automate', 'assurance', 'operations'];
const TOOLSET = ['vitals', 'news', 'loganalyzer', 'phishing', 'cvelookup', 'irplaybook', 'portscan', 'assistant'];
const ROUTE_HUB = {};
for (const [hk, hub] of Object.entries(HUBS)) for (const c of hub.children) ROUTE_HUB[c] = hk;
let current = 'overview', selIdx = -1;

/* last-visited child per hub (re-entering a hub returns you where you were) + palette recents */
let _hubLast = {}; try { _hubLast = JSON.parse(localStorage.getItem('vyrex_hublast') || '{}'); } catch {}
let _recent = []; try { _recent = JSON.parse(localStorage.getItem('vyrex_recent') || '[]'); } catch {}

function navItem(hk) {
  const hub = HUBS[hk];
  return h('a', { 'data-hub': hk, tabindex: '0', onclick: () => goHub(hk),
    onkeydown: e => { if (e.key === 'Enter') goHub(hk); },
    html: ic(hub.icon) + `<span>${hub.title}</span>` + (hub.key ? `<span class="key">${hub.key}</span>` : '') });
}
function buildNav() {
  const nav = $('#nav'); nav.innerHTML = '';
  PRIMARY.forEach(hk => nav.append(navItem(hk)));
  nav.append(h('div', { class: 'nav-div' }));
  nav.append(h('a', { 'data-tools': '1', tabindex: '0', onclick: openTools,
    onkeydown: e => { if (e.key === 'Enter') openTools(); },
    html: ic('layers') + '<span>Tools</span>' + '<span class="key">T</span>' }));
  nav.append(navItem('settings'));
}
function goHub(hk) {
  const hub = HUBS[hk]; if (!hub) return;
  const last = _hubLast[hk];
  go(last && hub.children.includes(last) ? last : hub.children[0]);
}
function buildTabs(route) {
  const strip = $('#tabs'); if (!strip) return;
  const hub = HUBS[ROUTE_HUB[route]];
  if (!hub || hub.children.length < 2) { strip.hidden = true; strip.innerHTML = ''; return; }
  strip.hidden = false; strip.innerHTML = '';
  hub.children.forEach(ck => {
    const r = ROUTES[ck]; if (!r) return;
    strip.append(h('a', { 'data-tab': ck, class: ck === route ? 'active' : '', tabindex: '0',
      onclick: () => go(ck), onkeydown: e => { if (e.key === 'Enter') go(ck); },
      html: ic(r.icon) + `<span>${r.title}</span>` }));
  });
}
function moveTab(d) {
  const hub = HUBS[ROUTE_HUB[current]]; if (!hub || hub.children.length < 2) return;
  let i = hub.children.indexOf(current); if (i < 0) i = 0;
  go(hub.children[(i + d + hub.children.length) % hub.children.length]);
}
function pushRecent(route) {
  if (!ROUTES[route] || route === 'search') return;
  _recent = [route, ..._recent.filter(r => r !== route)].slice(0, 6);
  try { localStorage.setItem('vyrex_recent', JSON.stringify(_recent)); } catch {}
}

/* ---- Tools launcher (app-grid) — standalone analyzers, off the rail ---- */
function openTools() {
  if ($('#login') && !$('#login').hidden) return;
  if ($('#tools')) return;
  const box = h('div', { class: 'tools-modal', id: 'tools', onclick: e => { if (e.target === box) closeTools(); } },
    h('div', { class: 'tools-card' },
      h('div', { class: 'tools-h' }, h('strong', { style: 'font-size:14px' }, 'Tools'),
        h('span', { class: 'faint', style: 'font-size:12px' }, 'Standalone analyzers & utilities'),
        h('span', { class: 'spring', style: 'flex:1' }),
        h('button', { class: 'sc-x', title: 'Close (Esc)', onclick: closeTools, html: ic('x') })),
      h('div', { class: 'tools-grid' }, TOOLSET.map(k => {
        const r = ROUTES[k]; if (!r) return null;
        return h('button', { class: 'tool-tile', onclick: () => { closeTools(); go(k); } },
          h('span', { class: 'tt-ic', html: ic(r.icon) }),
          h('span', { class: 'tt-t' }, r.title),
          h('span', { class: 'tt-d' }, r.crumb));
      }))));
  document.body.append(box);
}
function closeTools() { const b = $('#tools'); if (b) b.remove(); }
function go(route) {
  if (!ROUTES[route]) route = 'overview';
  // tear down any per-view timers (e.g. the Overview live ticker) before switching
  if (window._viewCleanup) { try { window._viewCleanup(); } catch {} window._viewCleanup = null; }
  current = route; selIdx = -1; location.hash = route;
  const r = ROUTES[route];
  $('#title').textContent = r.title; $('#crumb').textContent = r.crumb;
  const hk = ROUTE_HUB[route];
  if (hk) { _hubLast[hk] = route; try { localStorage.setItem('vyrex_hublast', JSON.stringify(_hubLast)); } catch {} }
  $$('#nav a[data-hub]').forEach(a => a.classList.toggle('active', a.dataset.hub === hk));
  buildTabs(route); pushRecent(route);
  closeDrawer();
  const root = $('#view'); root.innerHTML = '';
  $('#scroll').scrollTop = 0;
  r.view(root).catch(e => {
    root.innerHTML = '';
    root.append(e && e.unavailable
      ? h('div', { class: 'empty unavailable', 'data-state': 'unavailable' }, h('strong', {}, 'Unavailable'),
          h('div', { class: 'faint', style: 'margin-top:6px' }, 'The VYREX API did not answer, so nothing is shown rather than numbers that could be wrong. Retry once the API is back.'))
      : e && e.status === 403
        ? h('div', { class: 'empty' }, h('strong', {}, 'Not part of your role'),
            h('div', { class: 'faint', style: 'margin-top:6px' }, `You are signed in as ${API.user || 'somebody'} (${API.role || 'no role'}). ${e.message}.`))
        : h('div', { class: 'empty' }, 'Error: ' + e.message));
  });
}

/* keyboard list selection (cards in Triage, rows elsewhere) */
function selectables() { return $$('#view .card, #view .tbl tbody tr'); }
function moveSel(d) {
  const els = selectables(); if (!els.length) return;
  selIdx = Math.max(0, Math.min(els.length - 1, selIdx + d));
  els.forEach((e, i) => e.classList.toggle('sel', i === selIdx));
  els[selIdx].scrollIntoView({ block: 'nearest' });
}
function openSel() { const els = selectables(); if (selIdx >= 0 && els[selIdx]) els[selIdx].click(); }

// Entity-chip pivot: filter the Triage queue by the clicked entity (asset/CVE/tool/IP).
window.pivot = function (val) {
  STATE.q = String(val); const q = $('#q'); if (q) q.value = STATE.q;
  closeDrawer();
  if (current !== 'triage') go('triage'); else if (window._renderCards) window._renderCards();
};

function updateLive(mode) {
  const el = $('#live'), lbl = $('#live-label');
  el.className = 'live ' + (mode === 'live' ? 'live' : mode === 'demo' ? 'demo' : mode === 'unavailable' ? 'down' : '');
  lbl.textContent = mode === 'live' ? 'LIVE /api' : mode === 'demo' ? 'DEMO DATA' : mode === 'unavailable' ? 'API UNAVAILABLE' : 'connecting…';
  // make the offline/demo state self-explanatory rather than silently swapping data
  el.title = mode === 'live' ? 'Connected to /api — live data'
    : mode === 'unavailable' ? 'The VYREX API is not answering: panels show "unavailable", never sample data'
    : mode === 'demo' ? (API._story ? 'Storyline Mode — showing scripted demo data' : 'API unreachable — showing bundled offline demo data')
    : 'Connecting to /api…';
}

/* Cinematic vault-unlock loading screen — plays on explicit sign-in while the app boots
   behind it. The vault HOLDS in a "securing" loop (doors shut, mechanism working) until the
   API is connected and the core data is ready — then the doors open. It dwells for at least
   MIN (so the unlock reads as deliberate, not a flicker) and never traps the user past MAX
   even if the API never answers. boot() calls window._vaultReady() when data is ready.
   Honours prefers-reduced-motion (skips the cover entirely). */
const VAULT_MIN_MS = 10000, VAULT_MAX_MS = 20000;
function runVault() {
  const v = document.getElementById('vault');
  if (!v) { window._vaultReady = () => {}; return; }
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) { window._vaultReady = () => {}; return; }
  v.hidden = false; v._opened = false;
  void v.offsetWidth;                 // reflow so the hold animations start cleanly
  v.classList.add('holding');         // locked + mechanism turning while we wait

  const start = performance.now();
  let dataReady = false;
  const open = () => {
    if (v._opened) return; v._opened = true;
    clearTimeout(maxT);
    v.classList.remove('holding');
    void v.offsetWidth;
    v.classList.add('run');           // play the definitive securing → granted → doors-open
    setTimeout(() => { v.classList.remove('run'); v.hidden = true; }, 3300);
  };
  const tryOpen = () => { if (dataReady) setTimeout(open, Math.max(0, VAULT_MIN_MS - (performance.now() - start))); };
  // boot() signals this once the API is connected and the landing data has loaded
  window._vaultReady = () => { dataReady = true; tryOpen(); };
  // failsafe: open anyway after MAX so a slow/unreachable API never strands the user
  const maxT = setTimeout(open, VAULT_MAX_MS);
}

async function boot() {
  buildNav();
  API._onmode = updateLive;
  updateLive(API.mode);   // gate() already called /auth/me, which set the mode before this listener existed
  $('#scrim').addEventListener('click', closeDrawer);
  const q = $('#q');
  q.addEventListener('input', () => { STATE.q = q.value; if (current === 'triage' && window._renderCards) window._renderCards(); });

  document.addEventListener('keydown', e => {
    // Command palette (⌘K / Ctrl+K) works from anywhere, even inside inputs.
    if ((e.metaKey || e.ctrlKey) && (e.key === 'k' || e.key === 'K')) { e.preventDefault(); openPalette(); return; }
    const tag = (e.target.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      if (e.target === q) {
        if (e.key === 'Escape') q.blur();
        if (e.key === 'Enter' && q.value.trim()) { STATE.q = q.value; go('search'); q.blur(); }
      } else if (e.key === 'Escape') { e.target.blur(); }
      return; // don't fire single-key shortcuts while typing
    }
    if (e.key === '/') { e.preventDefault(); q.focus(); return; }
    if (e.key === '?') { e.preventDefault(); toggleShortcuts(); return; }
    if (e.key === 'Escape') { const sh = $('#shortcuts'); if (sh) { sh.remove(); return; } if ($('#tools')) { closeTools(); return; } closePalette(); closeAlerts(); closeDrawer(); return; }
    if (e.key === 'j') { moveSel(1); return; }
    if (e.key === 'k') { moveSel(-1); return; }
    if (e.key === 'Enter') { openSel(); return; }
    if (e.key === 't' || e.key === 'T') { openTools(); return; }
    if (e.key === '[' || e.key === ']') { moveTab(e.key === ']' ? 1 : -1); return; }
    const hub = Object.keys(HUBS).find(k => HUBS[k].key && HUBS[k].key === e.key);
    if (hub) goHub(hub);
  });

  // footer / status
  let ver, ready, chain;
  try {
    [ver, ready, chain] = await Promise.all([API.version(), API.ready().catch(() => ({ status: 'not_ready' })), API.chain()]);  // 503 = a store is down, not the API
  } catch (e) {
    $('#store-dot').className = 'statdot warn'; $('#store-stat').textContent = 'API unavailable';
    $('#chain-stat').textContent = 'unavailable'; $('#api-ver').textContent = '—';
    if (window._vaultReady) window._vaultReady();
    return;
  }
  $('#api-ver').textContent = (ver.version || '—');
  $('#chain-stat').innerHTML = chain.ok ? 'intact ✓' : 'check';
  const ok = ready.status === 'ready' || ready.status === 'ok';
  $('#store-dot').className = 'statdot ' + (ok ? 'active' : 'warn');
  $('#store-stat').textContent = ok ? 'stores healthy' : 'stores degraded';
  // agent clocks (NFR-SEC-05): a skewed agent refuses signed commands, so say so here
  try {
    const ck = await API.fleetClock();
    const el = $('#clock-stat'), bad = (ck.flagged || []).length;
    el.textContent = !(ck.agents || []).length ? 'no agents' : bad ? `${bad} skewed` : 'in sync ✓';
    if (bad) { el.style.color = 'var(--bad, #b42318)'; el.parentNode.title = `Clock more than ${ck.limit_s}s off: ${ck.flagged.join(', ')}. Point these hosts at the site NTP server.`; }
  } catch {}
  // what is known about the air gap, not what we would like it to be
  try {
    const g = (await API.platform()).air_gap || {}, el = $('#gap-stat');
    el.textContent = { sealed: g.way_to_slack ? 'sealed, but for Slack' : 'air gap checked ✓', open: 'not sealed' }[g.state] || 'air gap not checked'; el.parentNode.title = g.why || '';
  } catch {}
  // model version (best-effort from a finding explanation)
  try { const rk = await API.ranking(); if (rk[0]) { const ex = await API.explain(rk[0].id); $('#model-ver').textContent = ((ex.ml_explanation || {}).model_version || '—').replace('xgb-', ''); } } catch {}

  // API is connected and the ranking data is in — let the vault open (after its min dwell)
  if (window._vaultReady) window._vaultReady();

  // signed-in user (local session) → topbar chip with sign-out
  const uc = $('#userchip');
  if (uc && API.user) {
    uc.innerHTML = '';
    uc.append(h('span', { class: 'av' }, (API.user[0] || '?').toUpperCase()),
      h('div', { class: 'ui' }, h('div', { class: 'un' }, API.user), h('div', { class: 'rl' }, API.role || 'viewer')));
    uc.title = 'Your account: password, second factor, sign out';
    uc.style.cursor = 'pointer'; uc.tabIndex = 0; uc.setAttribute('role', 'button');
    uc.onclick = () => go('account'); uc.onkeydown = e => { if (e.key === 'Enter') go('account'); };
  }

  // organization chip (multi-tenancy foundation)
  try { const orgs = await API.tenants(); const oc = $('#orgchip'); if (oc && orgs && orgs.length) { oc.textContent = orgs[0].name; oc.title = orgs.map(o => o.name).join(' · '); } } catch {}

  // ⌘K omni affordance in the search bar → open the command palette
  const omniBtn = $('#omnik'); if (omniBtn) omniBtn.addEventListener('click', e => { e.preventDefault(); openPalette(); });

  // table density toggle (topbar)
  const db = $('#density'); if (db) { db.addEventListener('click', toggleDensity); if (document.body.classList.contains('compact')) db.classList.add('on'); }

  // alerts inbox (topbar bell)
  const bell = $('#bell'); if (bell) bell.addEventListener('click', e => { e.stopPropagation(); toggleAlerts(); });
  document.addEventListener('click', e => { const pop = $('#alerts-pop'); if (pop && !pop.hidden && !pop.contains(e.target) && e.target !== bell && !bell.contains(e.target)) pop.hidden = true; });
  try { await loadAlerts(); } catch {}

  routeFromHash(true);
}
// Hash routing, incl. deep links: #f/<id> opens a finding, #case/<id> a case.
function routeFromHash(initial) {
  const hash = location.hash.slice(1);
  if (hash.startsWith('f/')) { if (current !== 'triage' || initial) go('triage'); openFinding(hash.slice(2)); return; }
  if (/^case\/\d+$/.test(hash)) { go('incidents'); location.hash = hash; openCase({ id: Number(hash.slice(5)) }); return; }   // the links in Slack messages
  if (ROUTES[hash]) { if (hash !== current || initial) go(hash); return; }
  if (hash) { showNotFound(hash); return; }   // unknown, non-empty hash → designed 404
  if (initial) go('overview');
}
function showNotFound(hash) {
  current = '';
  if (window._viewCleanup) { try { window._viewCleanup(); } catch {} window._viewCleanup = null; }
  $('#title').textContent = 'Not found';
  $('#crumb').textContent = '#' + hash;
  $$('#nav a').forEach(a => a.classList.remove('active'));
  closeDrawer();
  const root = $('#view'); root.innerHTML = ''; $('#scroll').scrollTop = 0;
  root.append(emptyState('That screen doesn’t exist',
    `No view is registered for "#${hash}". Press ⌘K to jump to a page, or head back to the Overview.`,
    'shield2', h('button', { class: 'btn primary', onclick: () => go('overview') }, 'Back to Overview')));
}
window.addEventListener('hashchange', () => routeFromHash(false));

/* ---- failed writes must be visible -----------------------------------.
   API._write throws when a mutation doesn't reach the server or is refused.
   Handlers are inline async onclick arrows, so that rejection is unhandled by
   design — the throw's job is to stop the caller's optimistic "done!" toast
   from running. We catch it here and tell the analyst what actually happened,
   instead of the old behaviour where a failed write returned a fixture and the
   UI cheerfully reported success. */
window.addEventListener('unhandledrejection', (e) => {
  const msg = (e.reason && e.reason.message) || String(e.reason || 'request failed');
  if (typeof toast === 'function') toast(msg, false);
  e.preventDefault();                    // already surfaced; keep the console clean
});

/* ---- keyboard shortcuts cheat-sheet (press ?) ------------------------ */
function toggleShortcuts() {
  const existing = $('#shortcuts');
  if (existing) { existing.remove(); return; }
  const K = (k) => h('kbd', { class: 'kkey' }, k);
  const row = (keys, desc) => h('div', { class: 'shorts-row' },
    h('div', { class: 'shorts-keys' }, keys), h('div', { class: 'shorts-d' }, desc));
  const box = h('div', { class: 'shorts', id: 'shortcuts', onclick: e => { if (e.target.id === 'shortcuts') box.remove(); } },
    h('div', { class: 'shorts-card' },
      h('div', { class: 'shorts-h' }, h('strong', {}, 'Keyboard shortcuts'),
        h('span', { class: 'spring', style: 'flex:1' }),
        h('button', { class: 'sc-x', title: 'Close (Esc)', onclick: () => box.remove(), html: ic('x') })),
      h('div', { class: 'shorts-b' },
        row([K('⌘'), K('K')], 'Command palette — jump to a page or run an action'),
        row([K('/')], 'Focus the search bar'),
        row([K('1'), h('span', { class: 'kdash' }, '–'), K('6')], 'Jump to a hub (Home · Triage · Investigate · …)'),
        row([K('['), K(']')], 'Previous / next tab within the hub'),
        row([K('T')], 'Open the Tools launcher'),
        row([K('j'), K('k')], 'Move selection down / up'),
        row([K('↵')], 'Open the selected item'),
        row([K('Esc')], 'Close drawer · palette · this overlay'),
        row([K('?')], 'Show this help'))));
  document.body.append(box);
}

/* ---- command palette (⌘K / Ctrl+K) — jump to any page ---------------- */
let _cmdkItems = [], _cmdkSel = 0, _cmdkWired = false;
function openPalette() {
  const box = $('#cmdk'); if (!box || $('#login') && !$('#login').hidden) return; // not before login
  box.hidden = false;
  const input = $('#cmdk-input');
  if (!_cmdkWired) {
    input.addEventListener('input', () => renderPalette(input.value));
    input.addEventListener('keydown', e => {
      if (e.key === 'ArrowDown') { e.preventDefault(); paletteNav(1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); paletteNav(-1); }
      else if (e.key === 'Enter') { e.preventDefault(); paletteEnter(); }
      else if (e.key === 'Escape') { e.preventDefault(); closePalette(); }
    });
    box.addEventListener('click', e => { if (e.target === box) closePalette(); });
    _cmdkWired = true;
  }
  input.value = ''; renderPalette(''); input.focus();
}
function closePalette() { const box = $('#cmdk'); if (box) box.hidden = true; }
// Deep actions — run a workflow straight from the palette, not just navigate. Writes are
// RBAC-gated via requireAct() so viewers get the read-only toast instead of a failed call.
const CMDK_ACTIONS = [
  { title: 'Run Demo Storyline', sec: 'Action', icon: 'target', run: () => { if (typeof startStory === 'function') startStory(); } },
  { title: 'Correlate incidents now', sec: 'Action', icon: 'cases', run: async () => {
      if (!requireAct()) return; toast('Correlating findings…');
      const r = await API.correlate(); toast(`Correlation complete — ${(r.created || []).length || r.correlated_groups || 0} incident(s)`, true); go('cases'); } },
  { title: 'Generate posture report', sec: 'Action', icon: 'report', run: async () => {
      if (!requireAct()) return; toast('Generating posture report…'); await API.generateReport('posture'); toast('Posture report generated', true); go('reports'); } },
  { title: 'Generate compliance report', sec: 'Action', icon: 'report', run: async () => {
      if (!requireAct()) return; toast('Generating compliance report…'); await API.generateReport('compliance'); toast('Compliance report generated', true); go('reports'); } },
  { title: 'Dispatch pending alerts', sec: 'Action', icon: 'alert', run: async () => {
      if (!requireAct()) return; toast('Dispatching…'); const r = await API.dispatchAlerts(); toast(`Dispatched ${r.deliveries || 0} alert(s)`, true); } },
  { title: 'VYREX City: the open house show, runs by itself', sec: 'Action', icon: 'globe', run: () => window.open('/city/', 'vyrex-city') },
  { title: 'VYREX City: touch version with stories and game', sec: 'Action', icon: 'globe', run: () => window.open('/city/play.html', 'vyrex-city') },
  { title: 'VYREX City: live 3D view of the hosts', sec: 'Action', icon: 'globe', run: () => window.open('/city/play.html?live', 'vyrex-city') },
  { title: 'Toggle table density', sec: 'Action', icon: 'gear', run: () => toggleDensity() },
  { title: 'Sign out', sec: 'Action', icon: 'gear', run: async () => { await API.logout(); location.reload(); } },
];
// Palette items are grouped: Recent (empty query only) · Actions · then pages by hub.
function groupOf(k) { return HUBS[ROUTE_HUB[k]] ? HUBS[ROUTE_HUB[k]].title : (TOOLSET.includes(k) ? 'Tools' : 'Pages'); }
function paletteSource(ql) {
  const items = [];
  if (!ql) _recent.forEach(k => { const r = ROUTES[k]; if (r) items.push({ key: k, title: r.title, icon: r.icon, group: 'Recent' }); });
  CMDK_ACTIONS.filter(a => `${a.title} ${a.sec}`.toLowerCase().includes(ql))
    .forEach(a => items.push({ title: a.title, icon: a.icon, run: a.run, group: 'Actions' }));
  Object.entries(ROUTES)
    .filter(([k, r]) => r.sec !== '_hidden' && `${r.title} ${r.sec} ${r.crumb}`.toLowerCase().includes(ql))
    .forEach(([k, r]) => items.push({ key: k, title: r.title, icon: r.icon, group: groupOf(k) }));
  return items;
}
function renderPalette(query) {
  const list = $('#cmdk-list');
  _cmdkItems = paletteSource((query || '').toLowerCase());
  _cmdkSel = 0; list.innerHTML = '';
  if (!_cmdkItems.length) { list.append(h('div', { class: 'faint', style: 'padding:16px;text-align:center;font-size:12px' }, 'No match.')); return; }
  let lastGroup = null, i = 0;
  _cmdkItems.forEach((it) => {
    if (it.group !== lastGroup) { list.append(h('div', { class: 'cmdk-group' }, it.group)); lastGroup = it.group; }
    const sel = i === 0; i++;
    list.append(h('div', { class: 'cmdk-item' + (sel ? ' sel' : ''), onclick: () => runPaletteItem(it) },
      h('span', { html: ic(it.icon), style: 'width:15px;height:15px;color:var(--muted);display:inline-flex' }),
      h('span', { style: 'flex:1' }, it.title),
      h('span', { class: it.run ? 'cmdk-tag' : 'faint', style: 'font-size:10.5px' }, it.run ? '↵ run' : it.group)));
  });
}
function paletteNav(d) {
  if (!_cmdkItems.length) return;
  _cmdkSel = (_cmdkSel + d + _cmdkItems.length) % _cmdkItems.length;
  const els = $$('#cmdk-list .cmdk-item');
  els.forEach((el, i) => el.classList.toggle('sel', i === _cmdkSel));
  if (els[_cmdkSel]) els[_cmdkSel].scrollIntoView({ block: 'nearest' });
}
function runPaletteItem(it) { closePalette(); if (it.run) it.run(); else go(it.key); }
function paletteEnter() { const it = _cmdkItems[_cmdkSel]; if (it) runPaletteItem(it); }

/* ---- table density toggle + click-to-sort (shared across every .tbl) ---- */
function toggleDensity() {
  const compact = document.body.classList.toggle('compact');
  localStorage.setItem('vyrex_density', compact ? 'compact' : 'comfortable');
  const b = $('#density'); if (b) b.classList.toggle('on', compact);
  toast(compact ? 'Compact rows' : 'Comfortable rows', true);
}
if (localStorage.getItem('vyrex_density') === 'compact') document.body.classList.add('compact');

// One delegated handler makes every table (current and future) sortable by clicking a header.
// Sorts the existing <tr> nodes in place (preserves their click handlers) by visible cell text,
// auto-detecting numeric columns; skips blank/action headers.
document.addEventListener('click', e => {
  const th = e.target.closest && e.target.closest('table.tbl thead th');
  if (th) sortTable(th);
});
function sortTable(th) {
  const headRow = th.parentNode, table = th.closest('table'), tbody = table.tBodies[0];
  if (!tbody || !th.textContent.trim() || th.classList.contains('nosort')) return;
  const idx = Array.prototype.indexOf.call(headRow.children, th);
  const rows = Array.prototype.slice.call(tbody.rows).filter(r => r.cells.length > idx);
  if (rows.length < 2) return;
  const dir = th.dataset.sort === 'asc' ? 'desc' : 'asc';
  Array.prototype.forEach.call(headRow.children, c => { delete c.dataset.sort; c.classList.remove('sorted'); });
  const val = r => (r.cells[idx] ? r.cells[idx].textContent.trim() : '');
  const num = s => { const m = String(s).replace(/[,%$\s]/g, '').match(/-?\d+(\.\d+)?/); return m ? parseFloat(m[0]) : null; };
  const allNum = rows.every(r => val(r) !== '' && num(val(r)) !== null);
  rows.sort((a, b) => {
    const x = val(a), y = val(b);
    const c = allNum ? num(x) - num(y) : x.localeCompare(y, undefined, { numeric: true, sensitivity: 'base' });
    return dir === 'asc' ? c : -c;
  });
  rows.forEach(r => tbody.appendChild(r));
  th.dataset.sort = dir; th.classList.add('sorted');
}

/* ---- auth gate: require login before the app boots ------------------- */
window.canAct = () => API.role !== 'viewer';   // viewer = read-only
function requireAct() { if (!window.canAct()) { toast('Read-only (viewer role) — sign in as analyst/admin to act', false); return false; } return true; }
async function gate() {
  if (API.token) {
    const me = await API.me();
    if (me && me.authenticated) {
      API.role = me.role || API.role; API.user = me.user || API.user;
      document.body.classList.add('role-' + (API.role || 'viewer'));
      boot(); return;
    }
    API.token = null; localStorage.removeItem('vyrex_token'); // stale/expired session
  }
  showLogin();
}
function showLogin() {
  const login = $('#login'); login.hidden = false;
  const form = $('#login-form'), err = $('#login-err'), btn = $('#login-go');
  form.onsubmit = async (e) => {
    e.preventDefault(); err.textContent = ''; btn.disabled = true; btn.textContent = 'Signing in…';
    try {
      const otpIn = $('#login-otp');
      const r = await API.login($('#login-user').value.trim(), $('#login-pass').value, otpIn ? otpIn.value.trim() : '');
      if (r && r.needOtp) { const row = $('#login-otp-row'); if (row) { row.hidden = false; otpIn.focus(); } }
      if (r && (r.setup || r.newPassword)) { btn.disabled = false; btn.textContent = 'Sign in'; signInStep(r, form, err); return; }
      if (r && r.token) {
        API._setSession(r); document.body.classList.add('role-' + (r.role || 'viewer'));
        login.hidden = true; runVault(); boot(); return;   // cinematic vault-unlock cover while the app boots behind it
      }
      err.textContent = (r && r.error) || 'login failed';
    } catch (ex) {
      // never leave the button stuck — surface the error (e.g. stale cached api.js)
      err.textContent = 'login error: ' + ((ex && ex.message) || ex) + ' — try a hard refresh (Ctrl+Shift+R)';
    }
    btn.disabled = false; btn.textContent = 'Sign in';
    // Keep the password while asking for a code; clear it after any other failure.
    if (!($('#login-otp-row') && !$('#login-otp-row').hidden)) $('#login-pass').value = '';
    if ($('#login-otp')) $('#login-otp').value = '';
  };
  // caps-lock hint on the password field (a small thing premium tools get right)
  const pass = $('#login-pass');
  if (pass && !$('#login-caps')) {
    const caps = h('div', { class: 'login-caps', id: 'login-caps', hidden: true }, '⚠ Caps Lock is on');
    err.before(caps);
    const check = e => { caps.hidden = !(e.getModifierState && e.getModifierState('CapsLock')); };
    pass.addEventListener('keydown', check); pass.addEventListener('keyup', check);
  }
  let said = ''; try { said = sessionStorage.getItem('vyrex_said') || ''; sessionStorage.removeItem('vyrex_said'); } catch {}
  if (said) loginSay(said);
  // The demo accounts are named only while their well-known password still opens them.
  API.signInHint().then(x => { const el = $('#login-hint'); if (el) el.hidden = !x.demo; }).catch(() => {});
  $('#login-user').focus();
}
function loginSay(text) {
  const err = $('#login-err'); let el = $('#login-said');
  if (!el) { el = h('div', { id: 'login-said', role: 'status', class: 'login-said' }); err.before(el); }
  el.textContent = text; el.hidden = !text;
}
/* The right password, and still something missing: a second factor to set up, or a password that has to go. */
async function signInStep(r, form, err) {
  const user = $('#login-user').value.trim(), pass = $('#login-pass').value;
  const step = h('div', { class: 'login-step' }), back = (text) => { step.remove(); form.classList.remove('stepping'); err.textContent = ''; loginSay(text); };
  if ($('.login-step')) $('.login-step').remove();
  err.textContent = '';
  try {
    if (r.setup) {
      const got = await API.mfaEnroll({ username: user, password: pass });
      step.append(h('b', {}, 'Your role needs a second factor'), mfaSetup(got, { username: user, password: pass }, () => {
        back('The second factor is on. Now sign in with the next code your app shows; the one you just used works only once.');
        $('#login-otp-row').hidden = false; $('#login-otp').value = ''; $('#login-otp').focus(); }));
    } else {
      const n1 = acPass('New password', { autocomplete: 'new-password' }), n2 = acPass('New password again', { autocomplete: 'new-password' }), say = acSay();
      step.append(h('b', {}, 'This password is known to everybody. Choose your own.'), n1, n2, acButton('Change it', 'primary', say, async () => {
        if (n1.value !== n2.value) throw new Error('The two new passwords are not the same.');
        await API.changePassword({ username: user, old_password: pass, new_password: n1.value });
        $('#login-pass').value = ''; back('Your password is changed. Sign in with the new one.'); $('#login-pass').focus(); }), say);
    }
    form.classList.add('stepping'); form.append(step);
  } catch (e) { err.textContent = acWhy(e); }
}
gate();
