/* =====================================================================
   Same-origin API client (fetch '/api/...' via the nginx reverse proxy — no CORS).
   Every call falls back to embedded fixtures when /api is unreachable, so the
   console renders fully offline. `API.mode` drives the LIVE/DEMO indicator.
   ===================================================================== */
'use strict';

const API = {
  mode: 'connecting',           // 'live' | 'demo' | 'connecting'
  _onmode: null,
  _story: false,                // Storyline Mode: force deterministic fixtures (never live tools)
  token: localStorage.getItem('vyrex_token') || null,
  role: localStorage.getItem('vyrex_role') || null,
  user: localStorage.getItem('vyrex_user') || null,

  _h(base) { const h = Object.assign({}, base); if (this.token) h.Authorization = 'Bearer ' + this.token; return h; },

  // FR-WS-06: bundled demonstration data is shown ONLY where it is the point: Storyline Mode,
  // the static demo site (GitHub Pages / a file), or an explicit ?demo=1. A console served by
  // VYREX whose API fails must say "unavailable", never show plausible numbers an analyst could
  // act on. The read throws an error marked `unavailable`; the view renderer shows the state.
  demoAllowed() {
    return this._story || /[?&]demo=1\b/.test(location.search) || location.protocol === 'file:'
      || /github\.io$/.test(location.hostname) || !!document.querySelector('meta[name="vyrex-demo"]');
  },
  _unavailable(path) {
    const e = new Error('unavailable: the VYREX API did not answer (' + path + ')');
    e.unavailable = true;
    return e;
  },

  async _get(path, fallback) {
    // Storyline Mode reads must be bit-for-bit identical every run — short-circuit to fixtures.
    if (this._story) { this._set('demo'); return typeof fallback === 'function' ? fallback() : fallback; }
    let refused = null;
    try {
      const r = await fetch('/api' + path, { headers: this._h({ Accept: 'application/json' }) });
      // The one answer that is meant to be read with an error status: which store is down.
      if (path === '/health/ready' && r.status === 503) { this._set('live'); return await r.json(); }
      // "Not for your role", "no such thing" and "not finished yet" are answers, not an outage: only
      // this panel is missing, and it says why. One of them used to blank the whole page.
      if (r.status >= 400 && r.status < 500 && !this.demoAllowed()) {
        let why = ''; try { why = (await r.json()).detail; } catch {}
        refused = Object.assign(new Error(typeof why === 'string' && why ? why : 'HTTP ' + r.status), { status: r.status, refused: true });
        throw refused;
      }
      if (!r.ok) throw new Error(r.status);
      this._set('live');
      return await r.json();
    } catch {
      if (refused) { this._set('live'); throw refused; }
      if (!this.demoAllowed()) { this._set('unavailable'); throw this._unavailable(path); }
      this._set('demo');
      return typeof fallback === 'function' ? fallback() : fallback;
    }
  },
  // Mutations must NEVER fake success. A read falling back to a fixture is harmless
  // (the console still renders offline); a write that reports "done" while nothing
  // happened is not — an analyst would believe a finding was escalated when it wasn't.
  // So writes always hit the network and THROW on failure: the throw short-circuits the
  // caller's optimistic toast, and app.js turns the rejection into a visible error.
  // Storyline Mode stays deterministic-by-design and keeps its fixtures.
  async _write(method, path, body, simulated) {
    if (this._story) return simulated;
    let r;
    try {
      r = await fetch('/api' + path, { method, headers: this._h({ 'Content-Type': 'application/json' }), body: JSON.stringify(body) });
    } catch {
      this._set('demo');                    // genuinely unreachable
      throw new Error(`${method} ${path} — server unreachable`);
    }
    this._set('live');                      // the server answered, even if it refused us
    if (!r.ok) {
      // Carry the server's reason: "the requester cannot approve their own action" tells the
      // analyst what to do; "HTTP 403" does not.
      let why = '';
      try { const j = await r.json(); why = typeof j.detail === 'string' ? j.detail : (j.detail ? JSON.stringify(j.detail) : ''); } catch {}
      const e = new Error(`${method} ${path} — HTTP ${r.status}${why ? ': ' + why : ''}`);
      e.status = r.status; e.detail = why;
      throw e;
    }
    return r.status === 204 ? simulated : await r.json();
  },
  _post(path, body, simulated) { return this._write('POST', path, body, simulated); },
  _send(method, path, body, simulated) { return this._write(method, path, body, simulated); },
  _set(m) { if (this.mode !== m) { this.mode = m; this._onmode && this._onmode(m); } },

  // --- auth (console login gate) ---
  async login(u, p, otp) {
    try {
      const body = { username: u, password: p };
      if (otp) body.otp = otp;      // FR-SEC-04: second factor for admins and approvers
      const r = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      if (r.status === 401) {
        // Say WHICH factor failed: "needs a code" and "wrong password" call for different actions.
        const d = await r.json().catch(() => ({}));
        const detail = String(d.detail || '');
        const setup = /is required for this account/i.test(detail);
        return { error: detail || 'invalid username or password', setup, needOtp: !setup && /authenticator|second factor/i.test(detail) };
      }
      // Locked for a while, switched off, a password that has to be changed: answers, not an outage.
      if (r.status >= 400 && r.status < 500) {
        const d = await r.json().catch(() => ({})), detail = typeof d.detail === 'string' ? d.detail : 'refused (' + r.status + ')';
        return { error: detail, newPassword: /set a new one first/.test(detail) };
      }
      if (!r.ok) throw new Error(r.status);
      this._set('live');
      return await r.json();
    } catch {
      if (!this.demoAllowed()) { this._set('unavailable'); return { error: 'the VYREX API is unavailable' }; }
      this._set('demo');
      return FIX.login(u, p);
    }
  },
  async me() {
    if (!this.token) return { authenticated: false };
    try {
      const r = await fetch('/api/auth/me', { headers: this._h({ Accept: 'application/json' }) });
      if (!r.ok) throw new Error(r.status);
      this._set('live');
      return await r.json();
    } catch {
      this._set('demo');
      return { authenticated: true, user: this.user, role: this.role }; // offline: trust stored session
    }
  },
  signInHint: () => API._get('/auth/hint', () => ({ demo: true, password_min: 12 })),
  changePassword: (body) => API._post('/auth/password', body, { ok: true }),
  mfaEnroll: (body) => API._post('/auth/mfa/enroll', body, { secret: '', qr: [] }),
  mfaConfirm: (body) => API._post('/auth/mfa/confirm', body, { ok: true }),
  mfaOff: (body) => API._post('/auth/mfa/off', body, { ok: true }),
  users: () => API._get('/users', () => FIX.users),
  addUser: (body) => API._post('/users', body, { username: body.username, role: 'viewer' }),
  disableUser: (u) => API._post(`/users/${encodeURIComponent(u)}/disable`, {}, {}),
  enableUser: (u) => API._post(`/users/${encodeURIComponent(u)}/enable`, {}, {}),
  roleRules: () => API._get('/roles', () => FIX.roleRules),
  roleRequests: () => API._get('/role-requests', () => FIX.roleRequests),
  requestRole: (u, body) => API._post(`/users/${encodeURIComponent(u)}/role-requests`, body, {}),
  approveRole: (id) => API._post(`/role-requests/${id}/approve`, {}, {}),
  rejectRole: (id) => API._post(`/role-requests/${id}/reject`, {}, {}),
  async logout() { try { await fetch('/api/auth/logout', { method: 'POST', headers: this._h({}) }); } catch {}
    this.token = this.role = this.user = null; localStorage.removeItem('vyrex_token'); localStorage.removeItem('vyrex_role'); localStorage.removeItem('vyrex_user'); },
  _setSession(s) { this.token = s.token; this.role = s.role; this.user = s.user; localStorage.setItem('vyrex_token', s.token); localStorage.setItem('vyrex_role', s.role); localStorage.setItem('vyrex_user', s.user); },

  // reads
  version: () => API._get('/version', () => FIX.version),
  ready: () => API._get('/health/ready', () => FIX.ready),
  ranking: (n = 150) => API._get('/risk/ranking?limit=' + n, () => FIX.ranking),
  explain: (id) => API._get(`/findings/${id}/explain`, () => FIX.explain(id)),
  finding: (id) => API._get(`/findings/${id}`, () => FIX.findingDetail(id)),
  stats: () => API._get('/stats/summary', () => FIX.stats),
  // The API says internet_exposed: true, false or null (nobody has said). null stays blank.
  assets: async () => ((await API._get('/assets', () => FIX.assets)) || []).map(a => ({ ...a, exposure: a.exposure || (a.internet_exposed == null ? null : a.internet_exposed ? 'internet' : 'internal') })),
  compSummary: () => API._get('/compliance/summary', () => FIX.compSummary),
  compResults: () => API._get('/compliance/results?limit=300', () => FIX.compResults),
  compEvidence: () => API._get('/compliance/evidence?limit=60', () => FIX.compEvidence),
  chain: () => API._get('/compliance/evidence/verify', () => FIX.chain),
  incidents: () => API._get('/incidents?limit=200', () => FIX.incidents),
  actions: () => API._get('/actions', () => FIX.actions),
  auditVerify: () => API._get('/response/audit/verify', () => FIX.auditVerify),
  fleetClock: () => API._get('/fleet/clock', () => ({ limit_s: 60, flagged: [], agents: [] })),
  // ---- Autonomous defense (autonomous.js; DF_DEMO only where demo data is the point) ----
  defenseHealth: () => API._get('/defense/health', () => DF_DEMO.health()),
  defensePolicy: () => API._get('/defense/policy', () => DF_DEMO.policy()),
  setDefensePolicy: (level, hours) => API._send('PUT', '/defense/policy', hours ? { level, hours } : { level }, DF_DEMO.policy()),
  confirmDefenseLevel: (id) => API._post(`/defense/policy/requests/${id}/confirm`, {}, DF_DEMO.policy()),
  defenseStop: (reason) => API._post('/defense/stop', { reason }, { ending: 0, withdrawn: 0, orders_called_back: 0, not_reached_yet: [] }),
  defenseInForce: () => API._get('/defense/in-force', () => DF_DEMO.inForce()),
  undoDefense: (id) => API._post(`/defense/actions/${id}/undo`, {}, {}),
  defenseDecisions: (n = 40) => API._get(`/defense/decisions?limit=${n}`, () => DF_DEMO.decisions()),
  defenseStats: () => API._get('/defense/stats', () => ({})),
  defenseRecord: () => API._get('/defense/record', () => DF_DEMO.record()),
  defenseDrills: () => API._get('/defense/drills?limit=5', () => []),
  startDrill: (agent_id) => API._post('/defense/drill', { agent_id }, {}),
  defenseRequest: (agent_id, action_type, params) => API._post('/defense/requests', { agent_id, action_type, params }, {}),
  remediations: () => API._get('/defense/remediations', () => []),
  decoys: () => API._get('/defense/decoys', () => []),
  rearmDecoy: (id) => API._post(`/defense/decoys/${id}/rearm`, {}, { state: 'armed' }),
  defenseEmulate: () => API._post('/defense/emulate', {}, { results: [] }),

  // surfaced backend intelligence (Sprint-1 exposure work)
  modelCard: () => API._get('/risk/model/metadata', () => FIX.modelCard),
  recent: (n = 30) => API._get(`/detections/recent?limit=${n}`, () => FIX.recent),
  clusters: () => API._get('/fusion/clusters', () => FIX.clusters),
  auditEvents: (n = 40) => API._get(`/response/audit/events?limit=${n}`, () => FIX.auditEvents),
  logs: (q = '', kind = '', minutes = 1440, host = '', offset = 0) =>
    API._get(`/logs/search?q=${encodeURIComponent(q)}${kind ? '&kind=' + encodeURIComponent(kind) : ''}${host ? '&host=' + encodeURIComponent(host) : ''}&minutes=${minutes}&size=80&offset=${offset}`,
      () => FIX.logSearch(q, kind)),
  asset: (id) => API._get(`/assets/${encodeURIComponent(id)}`, () => FIX.assetDetail(id)),
  // FR-RSP-05 decision support: fix-first plan per host; blast radius of an action.
  fixPlan: (id) => API._get(`/assets/${encodeURIComponent(id)}/fix-plan`, () => ({ host_id: id, commands: [], removable_risk: 0, not_removable: { risk: 0, cves: 0 }, unscored_cves: [], demo: true })),
  actionBlast: (actionId) => API._get(`/actions/${actionId}/blast-radius`, () => ({ complete: false, note: 'Demo mode: no telemetry to preview from.' })),
  hostBlast: (id, type, q) => API._get(`/assets/${encodeURIComponent(id)}/blast-radius?action_type=${encodeURIComponent(type)}` + Object.entries(q || {}).map(([k, v]) => `&${k}=${encodeURIComponent(v)}`).join(''), () => ({ complete: false, note: 'Demo mode: no telemetry to preview from.' })),
  findingsBy: (assetId) => API._get(`/findings?asset_id=${encodeURIComponent(assetId)}&limit=200`, () => FIX.findingsBy(assetId)),
  compResultsBy: (assetId) => API._get(`/compliance/results?asset_id=${encodeURIComponent(assetId)}&limit=200`, () => FIX.compResultsBy(assetId)),
  feedbackStats: () => API._get('/analysts/feedback-stats', () => FIX.feedbackStats),
  detections: () => API._get('/detections', () => FIX.detections),
  whoami: () => API._get('/whoami', () => FIX.whoami),
  patchAsset: (id, body) => API._send('PATCH', `/assets/${encodeURIComponent(id)}`, body, { host_id: id, ...body, simulated: true }),
  // what VYREX does by itself, and what people hand in (manage.js)
  duty: () => API._get('/automation/duty', () => FIX.duty),
  platform: () => API._get('/platform', () => FIX.platform),
  selfCheck: () => API._get('/self-check', () => FIX.selfCheck),
  watchlist: () => API._get('/intel/watchlist', () => []),
  addWatch: (body) => API._post('/intel/watchlist', body, { ...body, simulated: true }),
  removeWatch: (value) => API._send('DELETE', `/intel/watchlist/${encodeURIComponent(value)}`, {}, { value, simulated: true }),
  scans: () => API._get('/scans', () => []),
  addScan: (body) => API._post('/scans', body, { id: 0, status: 'waiting', simulated: true }),
  alertSetup: () => API._get('/alert-channels/setup', () => ({ email: { ready: false, why_not: 'demonstration data' }, public_allowed: false })),
  patchAlertRule: (id, enabled) => API._send('PATCH', `/alert-rules/${id}`, { enabled }, { id, enabled, simulated: true }),
  patchPlaybook: (id, body) => API._send('PATCH', `/playbooks/${encodeURIComponent(id)}`, body, { id, ...body, simulated: true }),
  checkRule: (body) => API._post('/detection-rules/check', body, { sigma: '(demonstration)' }),
  patchShippedRule: (body) => API._send('PATCH', '/detection-rules/shipped', body, { ...body, simulated: true }),
  deleteRule: (id) => API._send('DELETE', `/detection-rules/${id}`, {}, { id, simulated: true }),
  notifications: () => API._get('/notifications', () => FIX.notifications),
  notificationsRefresh: () => API._post('/notifications/refresh', {}, { created: 0, simulated: true }),
  ackNotification: (id) => API._post(`/notifications/${id}/ack`, {}, { id, acknowledged: true, simulated: true }),
  accessAudit: (n = 50) => API._get(`/access/audit?limit=${n}`, () => FIX.accessAudit),
  tenants: () => API._get('/tenants', () => FIX.tenants),
  triage: (id, body) => API._post(`/findings/${id}/triage`, body, { id, triage_status: body.status, simulated: true }),
  correlate: (body) => API._post('/incidents/correlate', body || { min_score: 60, window_hours: 24 }, { correlated_groups: 1, created: [{ incident_id: 99, findings: 3 }], simulated: true }),
  // casework (TheHive)
  tasks: (incId) => API._get(`/incidents/${incId}/tasks`, () => FIX.tasks(incId)),
  addTask: (incId, body) => API._post(`/incidents/${incId}/tasks`, body, { id: Date.now(), title: body.title, status: 'todo', simulated: true }),
  patchTask: (taskId, body) => API._send('PATCH', `/tasks/${taskId}`, body, { id: taskId, status: body.status, simulated: true }),
  observables: (incId) => API._get(`/incidents/${incId}/observables`, () => FIX.observables(incId)),
  addObservable: (incId, body) => API._post(`/incidents/${incId}/observables`, body, { id: Date.now(), ...body, simulated: true }),
  removeObservable: (incId, id) => API._send('DELETE', `/incidents/${incId}/observables/${id}`, {}, { id, removed: true, simulated: true }),
  autoObservables: (incId) => API._post(`/incidents/${incId}/observables/auto`, {}, { seeded: 3, simulated: true }),
  // SOAR (n8n/Shuffle)
  playbooks: () => API._get('/playbooks', () => FIX.playbooks),
  playbookRuns: () => API._get('/playbook-runs', () => FIX.playbookRuns),
  runPlaybook: (id, body) => API._post(`/playbooks/${id}/run`, body || {}, FIX.runPlaybook(id)),
  // threat intel (OpenCTI / MISP)
  intelGraph: (fid) => API._get(`/findings/${fid}/intel-graph`, () => FIX.intelGraph(fid)),
  attribution: () => API._get('/intel/attribution', () => FIX.attribution),
  sightings: () => API._get('/intel/sightings', () => FIX.sightings),
  // live hunt (Velociraptor)
  hunts: () => API._get('/hunts', () => FIX.hunts),
  hunt: (id) => API._get(`/hunts/${id}`, () => FIX.huntDetail(id)),
  createHunt: (body) => API._post('/hunts', body, FIX.createHunt(body)),
  // global search + entity pages
  search: (q) => API._get(`/search?q=${encodeURIComponent(q)}&limit=50`, () => FIX.searchResults(q)),
  entityCve: (id) => API._get(`/entity/cve/${encodeURIComponent(id)}`, () => FIX.entityCve(id)),
  entityIp: (ip) => API._get(`/entity/ip/${encodeURIComponent(ip)}`, () => FIX.entityIp(ip)),
  // reports
  reports: () => API._get('/reports', () => FIX.reports),
  report: (id) => API._get(`/reports/${id}`, () => FIX.reportDetail(id)),
  generateReport: (type) => API._post('/reports', { type }, FIX.generateReport(type)),
  // analytics
  attackCoverage: () => API._get('/attack/coverage', () => FIX.attackCoverage),
  attackTechniques: () => API._get('/attack/techniques', () => null),
  postureTrends: () => API._get('/posture/trends', () => FIX.postureTrends),
  // detection rules
  detectionRules: () => API._get('/detection-rules', () => FIX.detectionRules),
  freshness: () => API._get('/intel/freshness', () => null),
  news: () => API._get('/intel/news', () => null),
  // D2: compiler-generated rules; approving needs two distinct analysts (server-enforced).
  generatedRules: () => API._get('/detections/generated', () => []),
  approveGenerated: (sid) => API._post(`/detections/generated/${sid}/approve`, {}, null),
  rejectGenerated: (sid) => API._post(`/detections/generated/${sid}/reject`, {}, null),
  // D3 has no invented demo fallback: offline, the panel says the data is unavailable.
  blindspots: () => API._get('/blindspots?limit=200', () => ({ available: false, cves: [], summary: null,
    reason: 'Live API unreachable: blind spots are computed from live exposure and synced detection content only.' })),
  ruleStats: () => API._get('/detection-rules/stats', () => FIX.ruleStats),
  createRule: (body) => API._post('/detection-rules', body, { id: Date.now(), ...body, enabled: true, simulated: true }),
  patchRule: (id, body) => API._send('PATCH', `/detection-rules/${id}`, body, { id, ...body, simulated: true }),
  // alerting
  mailReports: () => API._get('/mail-reports', () => FIX.mailReports),
  mailReport: (id) => API._get(`/mail-reports/${id}`, () => FIX.mailReport),
  mailReadNow: () => API._post('/mail-reports/read-now', {}, { read: 0, error: null }),
  mailDecide: (id, body) => API._post(`/mail-reports/${id}/decision`, body, { id, decision: body.decision, watching: body.watch, case_closed: body.decision === 'harmless', simulated: true }),
  slack: () => API._get('/slack', () => FIX.slack),
  slackLink: () => API._post('/slack/link', {}, { detail: 'demonstration data: no code' }),
  slackUnlink: () => API._send('DELETE', '/slack/link', {}, { removed: false, simulated: true }),
  alertChannels: () => API._get('/alert-channels', () => FIX.alertChannels),
  alertRules: () => API._get('/alert-rules', () => FIX.alertRules),
  alertDeliveries: () => API._get('/alert-deliveries', () => FIX.alertDeliveries),
  addChannel: (body) => API._post('/alert-channels', body, { id: Date.now(), ...body, enabled: true, simulated: true }),
  patchChannel: (id, enabled) => API._send('PATCH', `/alert-channels/${id}`, { enabled }, { id, enabled, simulated: true }),
  testChannel: (id) => API._post(`/alert-channels/${id}/test`, {}, { channel: 'channel', status: 'delivered', detail: 'HTTP 200 (demo)' }),
  addAlertRule: (body) => API._post('/alert-rules', body, { id: Date.now(), ...body, enabled: true, simulated: true }),
  dispatchAlerts: () => API._post('/alerts/dispatch', {}, { notifications: 1, deliveries: 1, results: [{ channel: 'SOC webhook', status: 'delivered' }], simulated: true }),

  // analyst toolkit (capabilities ported from A.R.I.S.) — the server reads vitals, ports, e-mails and logs
  nodeVitals: () => API._get('/node/vitals', () => FIX.nodeVitals),
  checkEmail: (raw) => API._post('/toolkit/email', { raw }, FIX.checkEmail()),
  checkLog: (text) => API._post('/toolkit/log', { text }, FIX.checkLog()),
  weaknesses: () => API._get('/weaknesses', () => ({})),
  portScan: (target, mode) => API._post('/toolkit/port-scan', { target, mode }, FIX.portScan(target, mode)),

  // automation engine (n8n) status
  automationStatus: () => API._get('/automation/status', () => FIX.automationStatus),

  // agentic AI analyst (self-hosted Ollama LLM)
  agentStatus: () => API._get('/agent/status', () => FIX.agentStatus),
  agentRuns: () => API._get('/agent/runs', () => FIX.agentRuns),
  triageQueue: (limit) => API._post('/investigations/triage', { limit: limit || 8 }, { queued: [], considered: 0, left_for_later: 0, simulated: true }),
  incidentInvestigations: (id) => API._get(`/incidents/${id}/investigations`, () => []),

  // investigation orchestrator — the async job API that supersedes /agent/*.
  // Creation returns 202 immediately and the graph runs out of band, so the console
  // polls rather than holding a request open past nginx's 30s proxy ceiling.
  investigations: (n = 30, review = null) => API._get(`/investigations?limit=${n}${review ? '&review=' + review : ''}`,
    () => FIX.investigations),
  reviewCounts: () => API._get('/investigations/review-counts', () => FIX.reviewCounts),
  investigation: (id) => API._get(`/investigations/${id}`, () => FIX.investigation),
  investigationSteps: (id) => API._get(`/investigations/${id}/steps`, () => FIX.investigationSteps),
  investigationEvidence: (id) => API._get(`/investigations/${id}/evidence`, () => FIX.investigationEvidence),
  // 409 while the graph is still running is EXPECTED, not an error — _get's fallback
  // returns null so the poller can distinguish "not ready" from "no such investigation".
  investigationReport: (id) => API._get(`/investigations/${id}/report`, () => null),
  investigationsFor: (findingId) => API._get(`/findings/${findingId}/investigations`, () => []),
  orchestratorStatus: () => API._get('/orchestrator/status', () => FIX.orchestratorStatus),
  startInvestigation: (subjectId, subjectType = 'finding') =>
    API._post('/investigations', { subject_type: subjectType, subject_id: subjectId },
              { investigation_id: 'demo-investigation', status: 'queued', simulated: true }),
  cancelInvestigation: (id) => API._post(`/investigations/${id}/cancel`, {}, { status: 'cancelled', simulated: true }),
  reviewInvestigation: (id, body) => API._post(`/investigations/${id}/review`, body, { ok: true, simulated: true }),

  // Ask, attack paths, receipts, sharing (pages.js). In demo mode they say there is no live data.
  ask: (question) => API._post('/ask', { question }, { status: 'no_data', answer: 'Ask needs a live API.', lines: [] }),
  askQuestions: () => API._get('/ask/questions', () => []),
  exposurePaths: () => API._get('/exposure/paths', () => ({ status: 'not_available', missing: ['the live API is not reachable'], paths: [], limits: [] })),
  changes: (q) => API._get('/changes?' + q, () => ({ events: [], counts: {}, not_collected: ['the live API is not reachable'], capped: [] })),
  async incidentReport(id) {                          // a file to keep: never a stand-in
    const r = await fetch(`/api/incidents/${id}/report`, { headers: API._h({}) });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || `HTTP ${r.status}`);
    return r.blob();
  },
  modelDrift: () => API._get('/risk/model/drift', () => ({ available: false, reason: 'The live API is not reachable.', note: '' })),
  siteFixPlan: () => API._get('/fix-plan', () => ({ jobs: [], host_changes_for_80pct: {}, demo: true })),
  dependents: (id, days = 7) => API._get(`/assets/${encodeURIComponent(id)}/dependents?days=${days}`, () => ({ available: false, reason: 'The live API is not reachable.' })),
  receiptSet: (name) => API._get('/receipts/sets/' + name, () => ({ kid: '', items: [] })),
  verifyReceipts: (list) => API._post('/receipts/verify', list, { results: [] }),
  sharingExchanges: () => API._get('/sharing/exchanges', () => ({ configured: false, records: [] })),
  sharingMatches: () => API._get('/sharing/matches', () => ({ available: false, reason: 'The live API is not reachable.', total: null, indicators: [] })),
  importSharing: (body) => API._post('/sharing/records', body, { imported: false }),

  // writes
  feedback: (id, body) => API._post(`/findings/${id}/feedback`, body, { ok: true, simulated: true }),
  createIncident: (body) => API._post('/incidents', body, { id: Date.now(), ...body, simulated: true }),
  actionAudit: (actionId) => API._get(`/response/actions/${actionId}/audit`, () => []),
  requestAction: (incidentId, body) => API._post(`/incidents/${incidentId}/actions`, body, { id: Date.now(), status: 'proposed', simulated: true }),
  approveAction: (actionId, body) => API._post(`/actions/${actionId}/approve`, body || {}, { ok: true, simulated: true }),
  rejectAction: (actionId, body) => API._post(`/actions/${actionId}/reject`, body || {}, { ok: true, simulated: true }),
};
