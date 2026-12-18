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
    try {
      const r = await fetch('/api' + path, { headers: this._h({ Accept: 'application/json' }) });
      if (!r.ok) throw new Error(r.status);
      this._set('live');
      return await r.json();
    } catch {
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
        return { error: detail || 'invalid username or password', needOtp: /authenticator|second factor/i.test(detail) };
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
  async logout() { try { await fetch('/api/auth/logout', { method: 'POST', headers: this._h({}) }); } catch {}
    this.token = this.role = this.user = null; localStorage.removeItem('vyrex_token'); localStorage.removeItem('vyrex_role'); localStorage.removeItem('vyrex_user'); },
  _setSession(s) { this.token = s.token; this.role = s.role; this.user = s.user; localStorage.setItem('vyrex_token', s.token); localStorage.setItem('vyrex_role', s.role); localStorage.setItem('vyrex_user', s.user); },

  // reads
  version: () => API._get('/version', () => FIX.version),
  ready: () => API._get('/health/ready', () => FIX.ready),
  ranking: () => API._get('/risk/ranking?limit=150', () => FIX.ranking),
  explain: (id) => API._get(`/findings/${id}/explain`, () => FIX.explain(id)),
  finding: (id) => API._get(`/findings/${id}`, () => FIX.findingDetail(id)),
  stats: () => API._get('/stats/summary', () => FIX.stats),
  assets: () => API._get('/assets', () => FIX.assets),
  compSummary: () => API._get('/compliance/summary', () => FIX.compSummary),
  compResults: () => API._get('/compliance/results?limit=300', () => FIX.compResults),
  compEvidence: () => API._get('/compliance/evidence?limit=60', () => FIX.compEvidence),
  chain: () => API._get('/compliance/evidence/verify', () => FIX.chain),
  incidents: () => API._get('/incidents?limit=200', () => FIX.incidents),
  actions: () => API._get('/actions', () => FIX.actions),
  auditVerify: () => API._get('/response/audit/verify', () => FIX.auditVerify),
  fleetClock: () => API._get('/fleet/clock', () => ({ limit_s: 60, flagged: [], agents: [] })),
  // ---- Autonomous Defense (Sentinel · Decoy · Mend · Forge) ----
  defensePolicy: () => API._get('/defense/policy', () => ({ level: 'advisory' })),
  setDefensePolicy: (level) => API._send('PUT', '/defense/policy', { level }, { level }),
  defenseEvaluate: () => API._post('/defense/evaluate', {}, { evaluated: 0, decisions: [] }),
  defenseDecisions: (n = 40) => API._get(`/defense/decisions?limit=${n}`, () => []),
  defenseStats: () => API._get('/defense/stats', () => ({})),
  decoys: () => API._get('/defense/decoys', () => []),
  tripDecoy: (id) => API._post(`/defense/decoys/${id}/trip`, { source: 'sim-attacker' }, { state: 'tripped' }),
  defenseHeal: (target, asset_id, action) => API._post('/defense/heal', { target, asset_id, action }, { status: 'not_executed', executed: false }),
  defenseEmulate: () => API._post('/defense/emulate', {}, { results: [] }),
  defenseHarden: () => API._post('/defense/harden', {}, { hardened: 0 }),

  // surfaced backend intelligence (Sprint-1 exposure work)
  modelCard: () => API._get('/risk/model/metadata', () => FIX.modelCard),
  recent: (n = 30) => API._get(`/detections/recent?limit=${n}`, () => FIX.recent),
  clusters: () => API._get('/fusion/clusters', () => FIX.clusters),
  auditEvents: (n = 40) => API._get(`/response/audit/events?limit=${n}`, () => FIX.auditEvents),
  logs: (q = '', kind = '', minutes = 1440) =>
    API._get(`/logs/search?q=${encodeURIComponent(q)}${kind ? '&kind=' + encodeURIComponent(kind) : ''}&minutes=${minutes}&size=80`,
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
  patchAsset: (id, criticality) =>
    API._send('PATCH', `/assets/${encodeURIComponent(id)}`, { criticality }, { host_id: id, criticality, simulated: true }),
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
  search: (q) => API._get(`/search?q=${encodeURIComponent(q)}`, () => FIX.searchResults(q)),
  entityCve: (id) => API._get(`/entity/cve/${encodeURIComponent(id)}`, () => FIX.entityCve(id)),
  entityIp: (ip) => API._get(`/entity/ip/${encodeURIComponent(ip)}`, () => FIX.entityIp(ip)),
  // reports
  reports: () => API._get('/reports', () => FIX.reports),
  report: (id) => API._get(`/reports/${id}`, () => FIX.reportDetail(id)),
  generateReport: (type) => API._post('/reports', { type }, FIX.generateReport(type)),
  // analytics
  attackCoverage: () => API._get('/attack/coverage', () => FIX.attackCoverage),
  postureTrends: () => API._get('/posture/trends', () => FIX.postureTrends),
  // detection rules
  detectionRules: () => API._get('/detection-rules', () => FIX.detectionRules),
  freshness: () => API._get('/intel/freshness', () => null),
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
  alertChannels: () => API._get('/alert-channels', () => FIX.alertChannels),
  alertRules: () => API._get('/alert-rules', () => FIX.alertRules),
  alertDeliveries: () => API._get('/alert-deliveries', () => FIX.alertDeliveries),
  addChannel: (body) => API._post('/alert-channels', body, { id: Date.now(), ...body, enabled: true, simulated: true }),
  patchChannel: (id, enabled) => API._send('PATCH', `/alert-channels/${id}`, { enabled }, { id, enabled, simulated: true }),
  testChannel: (id) => API._post(`/alert-channels/${id}/test`, {}, { channel: 'channel', status: 'delivered', detail: 'HTTP 200 (demo)' }),
  addAlertRule: (body) => API._post('/alert-rules', body, { id: Date.now(), ...body, enabled: true, simulated: true }),
  dispatchAlerts: () => API._post('/alerts/dispatch', {}, { notifications: 1, deliveries: 1, results: [{ channel: 'SOC webhook', status: 'delivered' }], simulated: true }),

  // analyst toolkit (capabilities ported from A.R.I.S.) — only vitals + port-scan need the server
  nodeVitals: () => API._get('/node/vitals', () => FIX.nodeVitals),
  portScan: (target, mode) => API._post('/toolkit/port-scan', { target, mode }, FIX.portScan(target, mode)),

  // automation engine (n8n) status
  automationStatus: () => API._get('/automation/status', () => FIX.automationStatus),

  // agentic AI analyst (self-hosted Ollama LLM)
  agentStatus: () => API._get('/agent/status', () => FIX.agentStatus),
  agentRuns: () => API._get('/agent/runs', () => FIX.agentRuns),
  agentTriage: (limit) => API._post('/agent/triage', { limit: limit || 8 }, FIX.agentTriage),
  agentInvestigate: (incidentId) => API._post('/agent/investigate', { incident_id: incidentId }, FIX.agentInvestigate),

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

  // writes
  feedback: (id, body) => API._post(`/findings/${id}/feedback`, body, { ok: true, simulated: true }),
  createIncident: (body) => API._post('/incidents', body, { id: Date.now(), ...body, simulated: true }),
  actionAudit: (actionId) => API._get(`/response/actions/${actionId}/audit`, () => []),
  requestAction: (incidentId, body) => API._post(`/incidents/${incidentId}/actions`, body, { id: Date.now(), status: 'proposed', simulated: true }),
  approveAction: (actionId, body) => API._post(`/actions/${actionId}/approve`, body || {}, { ok: true, simulated: true }),
  rejectAction: (actionId, body) => API._post(`/actions/${actionId}/reject`, body || {}, { ok: true, simulated: true }),
};
