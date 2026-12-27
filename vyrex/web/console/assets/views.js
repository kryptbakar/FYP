/* =====================================================================
   The five views + the finding-detail drawer (the hero/XAI view).
   State is preserved across view switches so opening a finding and going
   back never loses the queue's filters or scroll.
   ===================================================================== */
'use strict';

const STATE = { ranking: [], assets: {}, filters: { domain: '', severity: '', tool: '', kev: false, sort: 'risk' }, q: '', selected: new Set() };
// triaged-away lifecycle states that leave the active queue (DefectDojo pattern)
const CLOSED_STATES = new Set(['false_positive', 'risk_accepted', 'mitigated', 'resolved']);

/* Counts of everything open, from the database (/stats/summary). The loaded list stops at a
   number of rows, so counting it said "150" on a site with 600. Older server: count the list. */
function openTotals(ranking, stats) {
  if (stats && stats.open) return stats.open;
  const t = { n: ranking.length, clusters: new Set(ranking.map(f => (f.consensus && f.consensus.primary) || f.id)).size, kev: 0, agreed: 0, bands: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, by_tool: {}, by_asset: {} };
  ranking.forEach(r => {
    const k = r.source_tool || 'agent', c = r.consensus || {}, a = t.by_asset[r.asset_id] = t.by_asset[r.asset_id] || { n: 0, top: 0 };
    t.bands[band(r.risk_score)]++; t.by_tool[k] = (t.by_tool[k] || 0) + 1; if (r.kev) t.kev++; if ((c.n_sources ?? c.n_tools ?? 1) > 1) t.agreed++;
    a.n++; a.top = Math.max(a.top, +r.risk_score || 0);
  });
  return t;
}
/* Every investigation ever made, from the database (the list a page loads stops at 50). One that was
   "running" when the analyst was switched off is not in flight: it goes on when the analyst is back. */
function invTotals(status, list) {
  const told = (status || {}).investigations || {}, n = Object.keys(told).length ? told : null, of = k => n ? n[k] || 0 : (list || []).filter(i => i.status === k).length;
  const live = INV_LIVE_STATES.reduce((s, k) => s + of(k), 0), up = !status || !status.analyst || status.analyst.up;
  return { n: n ? Object.values(n).reduce((a, b) => a + b, 0) : (list || []).length, live: up ? live : 0, waiting: up ? 0 : live };
}
function assetMeta(id) { return STATE.assets[id] || { hostname: id }; }
function exposureOf(id) { const a = assetMeta(id); return a.exposure || null; }

/* ---- 4.1 Triage ------------------------------------------------------ */
async function viewTriage(root) {
  root.append(loading('Loading ranked decisions…'));
  const [ranking, assets, stats] = await Promise.all([API.ranking(1000), API.assets(), API.stats()]);
  STATE.ranking = ranking; STATE.assets = {}; (assets || []).forEach(a => STATE.assets[a.host_id] = a);
  root.innerHTML = '';
  const all = openTotals(ranking, stats), total = all.n; let shown = 100;

  STATE.selected = new Set();
  const tools = [...new Set(ranking.map(f => f.source_tool || 'agent'))].sort();
  const SEVRANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  const bar = h('div', { class: 'panel-h' },
    h('h2', {}, 'Decision queue'), h('span', { class: 'sub' }, total > ranking.length ? `· the ${ranking.length} riskiest of ${total}` : `· ${total} ranked by risk`, all.unscored ? ` · ${all.unscored} more have no score yet` : ''), h('span', { class: 'spring' }),
    h('div', { class: 'filters', id: 'filters' },
      sortSel(),
      sel('domain', ['', 'application', 'system', 'network', 'endpoint'], STATE.filters.domain, 'domain'),
      sel('severity', ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], STATE.filters.severity, 'severity'),
      sel('tool', ['', ...tools], STATE.filters.tool, 'source_tool'),
      toggleBtn('KEV only', STATE.filters.kev, () => { STATE.filters.kev = !STATE.filters.kev; renderCards(); })));
  const bulk = h('div', { class: 'bulkbar', id: 'bulkbar', hidden: true });
  const list = h('div', { class: 'cards', id: 'cards' });
  root.append(h('div', { class: 'panel fade' }, bar, bulk, h('div', { style: 'padding:14px 16px' }, list)));
  renderCards();

  function filteredRows() {
    const f = STATE.filters, q = STATE.q.toLowerCase();
    let rows = STATE.ranking.filter(r =>
      !CLOSED_STATES.has(r.triage_status || 'open') &&
      (!f.domain || r.domain === f.domain) &&
      (!f.severity || (r.severity || '').toUpperCase() === f.severity) &&
      (!f.tool || (r.source_tool || 'agent') === f.tool) &&
      (!f.kev || r.kev) &&
      (!q || `${r.title} ${r.asset_id} ${r.cve_id || ''} ${r.attack || ''}`.toLowerCase().includes(q)));
    const s = f.sort || 'risk';
    rows = rows.slice().sort((a, b) =>
      s === 'cvss' ? (+b.cvss_score || 0) - (+a.cvss_score || 0) :
      s === 'epss' ? (+b.epss || 0) - (+a.epss || 0) :
      s === 'asset' ? String(a.asset_id).localeCompare(String(b.asset_id)) :
      s === 'severity' ? (SEVRANK[(b.severity || '').toUpperCase()] || 0) - (SEVRANK[(a.severity || '').toUpperCase()] || 0) :
      (+b.risk_score || 0) - (+a.risk_score || 0));
    return rows;
  }
  function renderCards() {
    $$('.toggle', bar).forEach(t => t.classList.toggle('on', t.textContent === 'KEV only' && STATE.filters.kev));
    const rows = filteredRows();
    list.innerHTML = '';
    if (!rows.length) { list.append(emptyState('No findings match the current filters', 'Try clearing the search box or widening the severity / source-tool filters above.', 'triage')); renderBulk(); return; }
    rows.slice(0, shown).forEach(r => list.append(decisionCard(r)));
    if (rows.length > shown) list.append(h('button', { class: 'btn', style: 'align-self:center', onclick: () => { shown += 200; renderCards(); } }, `Show more (${rows.length - shown} left)`));
    renderBulk();
  }
  function renderBulk() {
    const n = STATE.selected.size;
    bulk.hidden = n === 0;
    if (!n) return;
    bulk.innerHTML = '';
    bulk.append(h('span', { class: 'bk-n' }, `${n} selected`),
      h('span', { class: 'spring', style: 'flex:1' }),
      h('button', { class: 'btn sm', onclick: () => bulkAct('escalate') }, 'Escalate'),
      h('button', { class: 'btn sm', onclick: () => bulkTriage('false_positive') }, 'False positive'),
      h('button', { class: 'btn sm', onclick: () => bulkTriage('resolved') }, 'Resolve'),
      h('button', { class: 'btn sm', onclick: () => { STATE.selected.clear(); renderCards(); } }, 'Clear'));
  }
  async function bulkAct(action) {
    const ids = [...STATE.selected];
    for (const id of ids) { try { await API.feedback(id, { analyst: 'analyst', action, comment: 'bulk action' }); } catch {} }
    toast(`${ids.length} finding(s) — ${action.replace('_', ' ')} submitted`, true);
    STATE.selected.clear(); renderCards();
  }
  async function bulkTriage(status) {
    const ids = [...STATE.selected];
    for (const id of ids) { try { await API.triage(id, { status }); } catch {} const r = STATE.ranking.find(x => x.id === id); if (r) r.triage_status = status; }
    toast(`${ids.length} finding(s) — ${status.replace('_', ' ')}`, true);
    STATE.selected.clear(); renderCards();
  }
  function sortSel() {
    return h('select', { onchange: e => { STATE.filters.sort = e.target.value; renderCards(); } },
      [['risk', 'sort: risk'], ['severity', 'sort: severity'], ['cvss', 'sort: CVSS'], ['epss', 'sort: EPSS'], ['asset', 'sort: asset']]
        .map(([v, l]) => h('option', { value: v, selected: (STATE.filters.sort || 'risk') === v ? 'selected' : null }, l)));
  }
  function sel(id, opts, val, label) {
    const s = h('select', { onchange: e => { STATE.filters[id] = e.target.value; renderCards(); } },
      opts.map(o => h('option', { value: o, selected: o === val ? 'selected' : null }, o || `all ${label}`)));
    return s;
  }
  window._renderCards = renderCards;
  window._renderBulk = renderBulk;
}
function selCheck(r) {
  return h('input', { type: 'checkbox', class: 'cbx', title: 'select', checked: STATE.selected.has(r.id) ? 'checked' : null,
    onclick: e => e.stopPropagation(),
    onchange: e => { if (e.target.checked) STATE.selected.add(r.id); else STATE.selected.delete(r.id); if (window._renderBulk) window._renderBulk(); } });
}
function toggleBtn(label, on, onclick) { return h('span', { class: 'toggle' + (on ? ' on' : ''), onclick }, label); }

function decisionCard(r) {
  const c = band(r.risk_score);
  const host = assetMeta(r.asset_id).hostname || r.asset_id;
  const meta = h('div', { class: 'meta' },
    eAsset(host),
    exposureOf(r.asset_id) ? chip(exposureOf(r.asset_id) + '-exposed', exposureOf(r.asset_id) === 'internet' ? 'warn' : '') : null,
    r.cve_id ? eCode(r.cve_id) : null,
    consensusChip(r.consensus),
    r.kev ? chip('KEV', 'kev') : null,
    exploitChip(r),
    patchByChip(r),
    cweChip(r),
    r.epss ? chip('EPSS ' + pct(r.epss), '') : null,
    predictedChip(r),
    r.attack ? chip(r.attack, 'attack') : null,
    r.threat_intel ? chip('Live IOC', 'intel') : null,
    triageChip(r.triage_status));
  return h('div', { class: 'card', tabindex: '0', onclick: () => openFinding(r.id),
    onkeydown: e => { if (e.key === 'Enter') openFinding(r.id); } },
    h('div', { class: 'body' }, h('div', { class: 'row', style: 'margin-bottom:var(--s-2)' }, selCheck(r), severity(r.severity)),
      h('div', { class: 'concl' }, r.title), meta),
    h('div', { class: 'scorebox' }, h('div', { class: 'v ' + c }, n0(r.risk_score)), h('div', { class: 'lb' }, 'risk')));
}

/* ---- 4.2 Finding detail (hero) -------------------------------------- */
async function openFinding(id) {
  loadCwe();
  const drawer = $('#drawer'), inner = $('#drawer-inner');
  $('#scrim').classList.add('show'); drawer.classList.add('show');
  inner.innerHTML = ''; inner.append(h('div', { class: 'drawer-b' },
    sk('55%', '28px', 'var(--r-md)'), h('div', { style: 'height:16px' }),
    skLines(['88%', '74%', '92%']), h('div', { style: 'height:18px' }), skPanel(['85%', '60%'])));
  const [data, detail] = await Promise.all([API.explain(id), API.finding(id)]);
  // /explain.finding lacks asset_id/cve_id/cvss/epss/kev — /findings/{id} fills them in.
  const f = Object.assign({}, detail || {}, data.finding || {});
  if (f.exploit_available == null) f.exploit_available = !!(f.kev || f.source_tool === 'nuclei');
  if (!f.id && !f.title) {
    inner.innerHTML = '';
    inner.append(h('div', { class: 'drawer-h' }, h('div', { style: 'font-size:var(--t-md);font-weight:600' }, 'Finding not found'),
      h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })),
      h('div', { class: 'drawer-b' }, h('div', { class: 'empty' }, `No finding #${id} — it may have been resolved or not yet scored.`)));
    return;
  }
  const ml = data.ml_explanation || {}, comp = data.composite_components || {}, con = data.consensus || f.consensus || { n_tools: 1, weight: 0, tools: [f.source_tool || 'agent'] };
  const c = band(f.risk_score);
  inner.innerHTML = '';

  inner.append(h('div', { class: 'drawer-h' },
    h('div', { style: 'min-width:0' },
      h('div', { class: 'wrap', style: 'margin-bottom:9px' }, severity(f.severity), chip(f.source_tool || 'agent', 'tool'), consensusChip(con),
        f.kev ? chip('KEV', 'kev') : null, exploitChip(f), patchByChip(f), runtimeChip(f), f.threat_intel ? chip('live IOC', 'intel') : null, triageChip(f.triage_status)),
      h('div', { style: 'font-size:17px;font-weight:600;line-height:1.35' }, f.title),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `${f.domain} · ${assetMeta(f.asset_id).hostname || f.asset_id} · finding #${f.id}`)),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));

  const b = h('div', { class: 'drawer-b' }); inner.append(b);

  // big score
  b.append(h('div', { class: 'hero' }, h('div', { class: 'big ' + c }, n0(f.risk_score)), h('div', { class: 'of' }, '/ 100 composite'),
    h('span', { style: 'flex:1' }), h('div', { style: 'text-align:right' },
      h('div', { class: 'mono', style: 'font-size:var(--t-md)' }, n1(f.ml_risk_score)),
      h('div', { class: 'linklike', style: 'font-size:var(--t-3xs)', title: 'open the model card', onclick: () => go('model') }, 'XGBoost re-ranker ›'))));

  // stat chips
  b.append(statChips(f, con));

  // conclusion-first summary with entity highlighting
  b.append(findingSummary(f, con));

  // two columns: score factors | consensus.
  // The big number above is the COMPOSITE, so the factors shown by default must be the
  // composite's own contributions (they sum to it). This panel used to show the XGBoost
  // re-ranker's SHAP values here and hide the composite in an expander; the C3 audit
  // (docs/RISK-VALIDATION.md, ml/shap_faithfulness.py) measured that the two disagree:
  // same band for only 30% of findings, same top-3 factors 57% of the time. SHAP is still
  // shown, labelled as what it is: the explanation of the re-ranker's separate score.
  const left = h('div', {},
    h('div', { class: 'sec-label', style: 'margin-bottom:4px' }, 'Score factors (composite)'),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:11px' },
      'Points each weighted factor contributes; they sum to the score above. ',
      h('span', { class: 'linklike', onclick: () => go('model') }, 'Model card ›')));
  // FR-RSK-07: say when the score itself is weakly supported, and which input it hangs on.
  const conf = data.composite_confidence || {};
  if (conf.low) {
    left.append(h('div', { class: 'chip warn', style: 'display:block;white-space:normal;margin-bottom:10px;font-size:var(--t-2xs)', title: (conf.reasons || []).join('\n') },
      '⚠ Low-confidence score: ' + (conf.reasons || []).slice(0, 2).join('; ') + ((conf.reasons || []).length > 2 ? '; …' : '')));
  }
  if (conf.max_swing && Math.abs(conf.max_swing.points) >= 1) {
    left.append(h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:8px' },
      `Hangs most on ${conf.max_swing.factor}: removing it would move the score ${conf.max_swing.points > 0 ? '+' : ''}${conf.max_swing.points} points.`));
  }
  if (Object.keys(comp).length) {
    left.append(factorBars(comp, data.composite_inapplicable),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' },
        'A factor this KIND of finding cannot evidence (EPSS on an IP address, say) is excluded '
        + 'from the weight rather than scored zero, and shown as n/a with the reason.'));
  } else if (ml.shap) {
    // not scored by the composite yet: the re-ranker's view is all there is
    left.append(scoreFactorBars(ml.shap));
  }
  // FR-RSK-06: for a CVE, explain the exploitation percentile with the production model's own
  // exact TreeSHAP, in place of the re-ranker's panel (whose score is a secondary signal).
  const xe = data.exploit_explanation;
  if (xe && xe.contributions) {
    const top = f.exploit_pred_pct != null ? `top ${Math.max(1, Math.round((1 - f.exploit_pred_pct) * 100))}%` : '';
    left.append(h('div', { class: 'sec-label', style: 'margin:14px 0 4px' }, `Exploitation likelihood ${top ? '· ' + top + ' of unexploited CVEs' : ''}`),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:8px' },
        `Why: exact TreeSHAP of the production model (${xe.n_members} members), in log-odds; base ${n1(xe.base)} + contributions = ${n1(xe.score_margin)}. `
        + `The percentile ranks this evidence among all CVEs${xe.blend_epss_a < 1 ? ', blended with EPSS rank' : ''}.`),
      scoreFactorBars(xe.contributions, 8));
  }
  if (ml.shap && Object.keys(comp).length && !(xe && xe.contributions)) {
    left.append(h('details', { class: 'expander' },
      h('summary', {}, `ML re-ranker (XGBoost) — SHAP explanation of its score ${n1(f.ml_risk_score)}`),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:var(--s-2)' },
        'This explains the re-ranker\'s own score, not the composite above. The re-ranker is trained on '
        + 'synthetic labels and is a secondary signal (see the Model card).'),
      scoreFactorBars(ml.shap),
      Array.isArray(ml.waterfall) && ml.waterfall.length ? waterfall(ml.waterfall) : null,
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' },
        'Base → each factor → final ML score. Risk-raising right; risk-lowering left.')));
  }
  const right = h('div', {}, h('div', { class: 'sec-label', style: 'margin-bottom:11px' }, 'Multi-tool consensus'), consensusPanel(con));
  b.append(h('div', { class: 'cols2' }, left, right));

  // ATT&CK + threat intel
  const ctx = h('div', { class: 'kv' });
  if (f.attack) ctx.append(h('div', { class: 'k' }, 'ATT&CK'), h('div', {}, eCode(f.attack), ' · ', attackName(f.attack)));
  if (f.cwe) ctx.append(h('div', { class: 'k' }, 'CWE'), h('div', {}, eCode(f.cwe), ' · ', cweName(f.cwe)));
  if (f.cvss_score) ctx.append(h('div', { class: 'k' }, 'CVSS'), h('div', { class: 'mono' }, n1(f.cvss_score)));
  else if (f.cvss_predicted) ctx.append(h('div', { class: 'k' }, 'CVSS'), h('div', {}, chip('predicted', 'warn'), ' severity estimated from description'));
  if (f.epss) ctx.append(h('div', { class: 'k' }, 'EPSS'), h('div', {}, h('span', { class: 'mono' }, pct(f.epss)), ' exploitation probability'));
  if (f.patch_by) {
    const cv = f.exploit_curve || {};
    const curve = Object.keys(cv).length
      ? ' · P(exploited within) ' + ['7', '30', '90', '180'].filter(k => cv[k] != null).map(k => `${k}d ${pct(cv[k])}`).join(' · ')
      : (f.patch_by_basis === 'known_exploited' ? ' · already exploited (KEV)' : '');
    ctx.append(h('div', { class: 'k' }, 'Patch by'), h('div', {}, h('span', { class: 'mono' }, f.patch_by), curve));
  }
  if (f.exploit_refs && f.exploit_refs.length) ctx.append(h('div', { class: 'k' }, 'Public exploit'),
    h('div', { class: 'wrap' }, f.exploit_refs.slice(0, 4).map(r => chip(`${r.source}: ${r.ref}`, 'mono'))));
  if (f.threat_intel) { const ti = f.threat_intel; ctx.append(h('div', { class: 'k' }, 'MISP IOC'), h('div', {}, eNet(ti.indicator || 'indicator'), ti.type ? ` · ${ti.type}` : '', ti.confidence ? ` · confidence ${ti.confidence}` : '')); }
  if (ctx.children.length) b.append(block('ATT&CK & threat intel', ctx));

  // threat attribution + knowledge graph (OpenCTI)
  if (f.threat_intel || f.attack) {
    const gbox = h('div', {}, loading('Building graph…'));
    b.append(block('Attribution & knowledge graph', gbox));
    API.intelGraph(f.id).then(g => { gbox.innerHTML = ''; gbox.append(intelGraphView(g)); })
      .catch(() => { gbox.innerHTML = ''; gbox.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No attribution available.')); });
  }

  // automation (SOAR playbooks)
  b.append(block('Automation (SOAR)', playbookRunner(f)));

  // counterfactuals
  if (Array.isArray(ml.counterfactuals) && ml.counterfactuals.length)
    b.append(block('What-if (counterfactuals)', counterfactuals(ml.counterfactuals)));

  // provenance
  b.append(block('Evidence & provenance', provenance(detail || f)));

  // containment
  const destructive = f.domain === 'network' || c === 'critical';
  const proposed = { id: 'act-' + f.id, action: destructive ? 'isolate_host' : 'apply_patch', target: assetMeta(f.asset_id).hostname || f.asset_id, host_id: f.asset_id, status: 'proposed', approvals: [] };
  // Live: the real request/approve flow. The simulated gate only where demo data is the point.
  const liveGate = API.mode === 'live' && !API._story && f.asset_id;
  b.append(block('Response — containment', liveGate ? liveContainment(f) : approvalGate(proposed, {})));

  // lifecycle / risk acceptance (DefectDojo pattern)
  b.append(block('Lifecycle & risk acceptance', lifecyclePanel(f)));

  // feedback
  b.append(block('Analyst feedback', feedbackForm(f.id)));
}
function lifecyclePanel(f) {
  const cur = f.triage_status || 'open';
  const wrap = h('div', { class: 'stack', style: 'gap:11px' });
  const state = h('div', { class: 'row' }, h('span', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'Current: '),
    triageChip(cur) || chip('open', ''));
  const seg = h('div', { class: 'seg' });
  const opts = [['investigating', 'Investigating'], ['mitigated', 'Mitigated'], ['resolved', 'Resolved'], ['false_positive', 'False positive']];
  opts.forEach(([v, l]) => seg.append(h('button', { class: cur === v ? 'sel' : '', onclick: () => setStatus(v) }, l)));
  // risk acceptance with expiry
  const until = h('input', { class: 'txt', type: 'date', style: 'max-width:170px' });
  const raRow = h('div', { class: 'row', style: 'gap:var(--s-2)' },
    h('span', { class: 'faint', style: 'font-size:var(--t-xs);flex:1' }, 'Accept risk until'),
    until, h('button', { class: 'btn sm', onclick: () => { if (!until.value) { toast('Pick an expiry date', false); return; } setStatus('risk_accepted', until.value); } }, 'Accept risk'));
  // Hand the finding to the investigation orchestrator. Returns 202 immediately - the
  // graph runs out of band, so this button must never wait on the LLM.
  const investigate = h('button', { class: 'btn sm primary', onclick: async () => {
    if (typeof requireAct === 'function' && !requireAct()) return;
    investigate.disabled = true; investigate.textContent = 'Queueing...';
    try {
      const r = await API.startInvestigation(f.id);
      toast(r.existing
        ? 'An investigation for this finding is already running'
        : 'Investigation queued - evidence collection starts immediately', true);
      go('investigations');
    } catch (e) {
      investigate.disabled = false; investigate.textContent = 'Investigate';
    }
  } }, 'Investigate');
  wrap.append(state, seg, raRow,
    h('div', { class: 'row', style: 'gap:var(--s-2);align-items:center' }, investigate,
      h('span', { class: 'faint', style: 'font-size:var(--t-2xs);flex:1' },
        'Runs the evidence graph and produces a cited verdict. Proposal only.')),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'Triaged-away findings (false positive / risk accepted / mitigated / resolved) leave the active queue.'));
  async function setStatus(status, rau) {
    await API.triage(f.id, { status, risk_accepted_until: rau || null, note: null });
    f.triage_status = status;
    toast(`Finding marked ${TRIAGE_LABEL[status] || status}`, true);
    state.innerHTML = ''; state.append(h('span', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'Current: '), triageChip(status) || chip('open', ''));
    $$('button', seg).forEach(btn => btn.classList.toggle('sel', btn.textContent.toLowerCase().replace(' ', '_') === status));
    if (STATE.ranking) { const row = STATE.ranking.find(x => x.id === f.id); if (row) row.triage_status = status; if (window._renderCards) window._renderCards(); }
  }
  return wrap;
}
function block(label, body) { return h('div', { class: 'block' }, h('div', { class: 'sec-label' }, label), body); }
/* Composite breakdown. `comp` maps factor -> points, where **null means the factor
   could not be evidenced by this KIND of finding** (D-063) — an IP address has no
   CVE, so EPSS and KEV are undefined for it rather than zero. `why` carries the
   reason, persisted by the scorer so this view never re-derives the rule.

   A null is rendered as its reason, not as a bar of length zero. Those are
   different claims: "we asked and the answer is no" costs the finding points,
   "this question cannot be asked" is excluded from the weight entirely. Showing
   both as an empty bar would hide the one thing an analyst needs to know — whether
   a blank is a data-quality gap worth chasing or nothing at all. */
function factorBars(comp, why) {
  why = why || {};
  const max = Math.max(1, ...Object.values(comp).filter(v => v != null).map(Number));
  // Weighed factors first, largest contribution down; then the inapplicable ones.
  // An excluded factor is not "the smallest contributor" — it is a different kind
  // of statement, and sorting it among the numbers implies it competed with them.
  const entries = Object.entries(comp).sort((a, b) => {
    const na = a[1] == null, nb = b[1] == null;
    if (na !== nb) return na ? 1 : -1;
    return (+b[1]) - (+a[1]);
  });
  return h('div', { class: 'compbars' }, entries.map(([k, v]) => {
    if (v == null) {
      const full = why[k] || 'not applicable to this finding';
      return h('div', { class: 'wfr is-na', style: 'grid-template-columns:128px 1fr 44px', title: full },
        h('div', { class: 'k' }, k),
        h('div', { class: 'wfna' }, full.split(' — ')[0]),
        h('div', { class: 'c' }, 'n/a'));
    }
    return h('div', { class: 'wfr', style: 'grid-template-columns:128px 1fr 44px' },
      h('div', { class: 'k' }, k),
      h('div', { class: 'wftrack' }, h('div', { class: 'wfbar pos', style: `left:0;width:${(+v / max) * 100}%` })),
      h('div', { class: 'c' }, n1(v)));
  }));
}
function feedbackForm(id) {
  let action = 'confirm_tp', priority = 70;
  const seg = h('div', { class: 'seg' });
  [['confirm_tp', 'Confirm TP'], ['mark_fp', 'Mark FP'], ['escalate', 'Escalate'], ['adjust', 'Adjust severity']].forEach(([v, l], i) => {
    const btn = h('button', { class: i === 0 ? 'sel' : '', onclick: () => { action = v; $$('button', seg).forEach(x => x.classList.remove('sel')); btn.classList.add('sel'); } }, l);
    seg.append(btn);
  });
  const note = h('textarea', { rows: '2', placeholder: 'Rationale…' });
  const submit = h('button', { class: 'btn primary', onclick: async () => {
    submit.disabled = true; submit.textContent = 'Saving…';
    await API.feedback(id, { analyst: 'analyst', action, label_priority: priority, comment: note.value || null });
    toast('Feedback captured — weighted 5× in the monthly XGBoost retrain', true); note.value = ''; submit.disabled = false; submit.textContent = 'Submit';
  } }, 'Submit');
  return h('div', { class: 'stack', style: 'gap:11px' }, seg, note,
    h('div', { class: 'row' }, h('span', { class: 'faint', style: 'font-size:var(--t-2xs);flex:1' }, 'Feedback is weighted 5× and feeds the monthly retraining loop.'), submit));
}
function closeDrawer() { $('#scrim').classList.remove('show'); $('#drawer').classList.remove('show'); }

/* ---- 4.3 Compliance -------------------------------------------------- */
async function viewCompliance(root) {
  root.append(loading('Loading compliance posture…'));
  const [summary, results, chain, evidence] = await Promise.all([API.compSummary(), API.compResults(), API.chain(), API.compEvidence()]);
  root.innerHTML = '';
  const by = {}; (summary.by_status || []).forEach(s => by[s.status] = s.count);
  const graded = (by.pass || 0) + (by.fail || 0) + (by.partial || 0) || 1;
  const score = Math.round(((by.pass || 0) / graded) * 100);
  const regressed = (summary.per_asset || []).filter(a => +a.score_pct < 50).length;

  const scoreBand = score < 50 ? 'critical' : score < 75 ? 'high' : 'info';
  root.append(bento(
    tile({ span: 4, hero: true, title: 'CIS posture', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n ' + scoreBand }, score + '%'),
        h('div', {}, h('div', { class: 'hero-of' }, 'controls passing'),
          h('div', { class: 'hero-sub' }, `${by.fail || 0} failing across the estate`))),
      h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' },
        chip('chain ' + (chain.ok ? 'verified ✓' : 'BROKEN ✗'), chain.ok ? 'ok' : 'kev'),
        chip(`${chain.length ?? 0} evidence records`, 'mono')),
      h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, 'head ' + (chain.head_hash || '—').slice(0, 16))),
    tile({ span: 4, title: 'Control outcomes', sub: `· ${graded} graded`, cls: 'fade' },
      donut([
        { label: 'Pass', value: by.pass || 0, color: 'var(--success)' },
        { label: 'Fail', value: by.fail || 0, color: 'var(--critical)' },
        { label: 'Partial', value: by.partial || 0, color: 'var(--warning)' },
        { label: 'N/A', value: by.not_applicable || 0, color: 'var(--faint)' }],
        { centerValue: score + '%', centerLabel: 'pass', size: 140 })),
    statTile(2, 'Failing', String(by.fail || 0), kpiDelta('cis_fail', by.fail || 0), 'need remediation', (by.fail || 0) ? 'crit' : 'ok'),
    statTile(2, 'At-risk hosts', String(regressed), kpiDelta('cis_hosts', regressed), 'below 50%', regressed ? 'warn' : 'ok')));
  root.append(h('div', { class: 'stack fade' }, compTable(results), evidencePanel(evidence)));
  animateCounts(root);
}
function evidencePanel(evidence) {
  return h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Evidence records'),
    h('span', { class: 'sub' }, '· hash-chained, tamper-evident'), h('span', { class: 'spring', style: 'flex:1' }),
    csvBtn('CSV', 'vyrex-compliance-evidence.csv', () => [['id', 'rule', 'asset', 'status', 'recorded', 'hash'],
      ...(evidence || []).map(e => [e.seq ?? e.id, e.rule_id, e.asset_id, e.status, e.created_at || e.recorded_at, e.hash])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['#', 'Control', 'Host', 'Status', 'Recorded', 'Hash (chain)'].map(t => h('th', {}, t)))),
      h('tbody', {}, (evidence || []).length ? evidence.map(e => h('tr', {},
        h('td', { class: 'mono' }, String(e.seq ?? e.id)),
        h('td', { class: 'mono' }, e.rule_id),
        h('td', { class: 'mono' }, e.asset_id),
        h('td', {}, statusChip(e.status)),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(e.created_at || e.recorded_at)),
        h('td', {}, h('span', { class: 'faint mono', style: 'font-size:var(--t-3xs)' }, (e.hash || '').slice(0, 18) + '…'))))
        : [h('tr', {}, h('td', { colspan: '6', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No evidence records yet.'))]))));
}
function compTable(results) {
  const byHost = {}; (results || []).forEach(r => { (byHost[r.asset_id] = byHost[r.asset_id] || []).push(r); });
  const tbl = h('table', { class: 'tbl' },
    h('thead', {}, h('tr', {}, ['Control', 'Title', 'Status', 'Host', 'Evidence'].map(t => h('th', {}, t)))),
    h('tbody', {}, (results || []).map(r => h('tr', {},
      h('td', { class: 'mono' }, r.rule_id),
      h('td', {}, r.title || '—'),
      h('td', {}, statusChip(r.status)),
      h('td', { class: 'mono' }, r.asset_id),
      h('td', {}, h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, 'hash-linked'))))));
  return h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', {}, 'CIS controls'), h('span', { class: 'sub' }, `· ${(results || []).length} evaluated`),
    h('span', { class: 'spring', style: 'flex:1' }),
    pdfBtn('PDF'),
    csvBtn('CSV', 'soc-compliance.csv', () => [['control', 'title', 'status', 'host'],
      ...(results || []).map(r => [r.rule_id, r.title || '', r.status, r.asset_id])])),
    h('div', { style: 'overflow-x:auto' }, tbl));
}
const statusChip = (s) => s === 'pass' ? chip('pass', 'ok') : s === 'fail' ? chip('fail', 'kev') : s === 'partial' ? chip('partial', 'warn') : chip(s || 'n/a');

/* ---- 4.4 Incidents --------------------------------------------------- */
const KCOLS = [
  ['New', ['open', 'new']],
  ['In progress', ['in_progress', 'triaged', 'investigating', 'acknowledged']],
  ['Contained', ['contained']],
  ['Remediated', ['resolved', 'closed', 'remediated']],
];
async function viewIncidents(root) {
  root.append(loading('Loading cases…'));
  const [incidents, actions, audit] = await Promise.all([API.incidents(), API.actions(), API.auditVerify()]);
  root.innerHTML = '';
  const colOf = (st) => { st = (st || '').toLowerCase(); const i = KCOLS.findIndex(c => c[1].includes(st)); return i < 0 ? 0 : i; };
  const counts = KCOLS.map((_, ci) => incidents.filter(i => colOf(i.status) === ci).length);
  const breaches = incidents.filter(i => i.sla_breached).length;
  const sevDist = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  incidents.forEach(i => { sevDist[sevClass(i.severity)] = (sevDist[sevClass(i.severity)] || 0) + 1; });
  const openTotal = counts[0] + counts[1] + counts[2];
  root.append(bento(
    tile({ span: 4, hero: true, title: 'Active cases', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n ' + (breaches ? 'critical' : 'info') }, String(openTotal)),
        h('div', {}, h('div', { class: 'hero-of' }, 'open incidents'),
          h('div', { class: 'hero-sub' }, `${incidents.length} total · audit ${audit.ok ? 'verified ✓' : 'check'}`))),
      h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, `${counts[0]} new · ${counts[1]} in progress · ${counts[2]} contained · ${counts[3]} remediated`)),
    tile({ span: 4, title: 'Cases by severity', sub: `· ${incidents.length}`, cls: 'fade' },
      donut([
        { label: 'Critical', value: sevDist.critical, color: 'var(--critical)' },
        { label: 'High', value: sevDist.high, color: 'var(--warning)' },
        { label: 'Medium', value: sevDist.medium, color: 'var(--muted)' },
        { label: 'Low', value: sevDist.low, color: 'var(--faint)' }],
        { centerValue: incidents.length, centerLabel: 'cases', size: 140 })),
    statTile(2, 'SLA breaches', String(breaches), kpiDelta('inc_sla', breaches), breaches ? 'attention required' : 'within SLA', breaches ? 'crit' : 'ok'),
    statTile(2, 'Contained', String(counts[2] + counts[3]), null, 'contained + remediated', 'ok')));
  animateCounts(root);
  root.append(h('div', { class: 'panel-h', style: 'border:none;padding:0 2px 14px' },
    h('h2', {}, 'Cases'), h('span', { class: 'sub' }, `· ${openTotal} open · audit chain ${audit.ok ? 'verified ✓' : 'needs check'}`),
    h('span', { class: 'spring', style: 'flex:1' }),
    h('button', { class: 'btn sm primary', title: 'group correlated high-risk findings into incidents',
      onclick: async (e) => { const btn = e.target.closest('button'); btn.disabled = true; btn.textContent = 'Correlating…';
        const r = await API.correlate({ min_score: 60, window_hours: 24 });
        toast(`${r.correlated_groups || 0} correlated case(s) created`, true); go('cases'); } }, 'Correlate findings')));
  const board = h('div', { class: 'kanban fade' });
  KCOLS.forEach((col, ci) => {
    const items = incidents.filter(i => colOf(i.status) === ci);
    const kc = h('div', { class: 'kcol' }, h('h3', {}, col[0], h('span', { class: 'ct' }, String(items.length))));
    if (items.length) items.forEach(i => kc.append(kanbanCard(i, actions)));
    else kc.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs);padding:4px 2px' }, 'None'));
    board.append(kc);
  });
  root.append(board);
}
function kanbanCard(i, actions) {
  return h('div', { class: 'kcard', tabindex: '0', onclick: () => openIncident(i, actions),
    onkeydown: e => { if (e.key === 'Enter') openIncident(i, actions); } },
    h('div', { class: 'row', style: 'justify-content:space-between' }, severity(i.severity),
      h('div', { class: 'row', style: 'gap:6px' }, i.auto_created ? chip('auto-correlated', 'consensus') : null, h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, '#' + i.id))),
    h('div', { class: 't' }, i.title),
    h('div', { class: 'row', style: 'gap:7px' }, i.sla_breached ? chip('SLA breached', 'kev') : chip('On track', 'ok'),
      h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, `${i.finding_count ?? 0} findings`)));
}
function openIncident(inc, actions) {
  const inner = $('#drawer-inner'); $('#scrim').classList.add('show'); $('#drawer').classList.add('show');
  const acts = (actions || []).filter(a => a.incident_id === inc.id);
  const evidence = (STATE.ranking || []).filter(r => r.asset_id === inc.asset_id);
  inner.innerHTML = '';
  inner.append(h('div', { class: 'drawer-h' },
    h('div', {}, h('div', { class: 'wrap', style: 'margin-bottom:9px' }, severity(inc.severity), chip(inc.status, 'warn'),
      inc.asset_id ? eAsset(assetMeta(inc.asset_id).hostname || inc.asset_id) : null),
      h('div', { style: 'font-size:17px;font-weight:600' }, inc.title),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `case #${inc.id} · owner ${inc.assignee || inc.created_by || '—'} · opened ${ago(inc.created_at)}`)),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
  const b = h('div', { class: 'drawer-b' }); inner.append(b);

  b.append(block('SLA', h('div', { class: 'row' }, inc.sla_breached ? chip('breached', 'kev') : chip('on track', 'ok'),
    h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, 'due ' + (inc.sla_due || '—')))));

  b.append(h('button', { class: 'btn sm', onclick: () => saveIncidentReport(inc.id) }, 'Save signed report'));

  // AI investigation: the same engine, evidence and checks as for a finding
  const aiBox = h('div', {});
  b.append(block('AI investigation', h('div', {},
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' },
      h('button', { class: 'btn primary sm', onclick: runInvestigate, html: ic('model') + '<span style="margin-left:6px">Investigate</span>' }),
      h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'Runs in the background. Every claim must cite evidence.')),
    aiBox)));
  API.incidentInvestigations(inc.id).then(list => { if (list && list.length) openInvestigation(list[0].investigation_id, aiBox); }).catch(() => {});
  async function runInvestigate() {
    const r = await API.startInvestigation(inc.id, 'incident').catch(e => ({ error: e.message || 'request failed' }));
    if (!r.investigation_id || r.simulated) { aiBox.innerHTML = ''; aiBox.append(h('div', { class: 'callout', style: 'margin-top:var(--s-2)' }, r.error || 'No live API: nothing was started.')); return; }
    openInvestigation(r.investigation_id, aiBox);
  }

  // attack chain (kill-chain order over the linked findings' ATT&CK techniques)
  const chainAt = h('div', {});
  b.append(chainAt);
  loadAttack().then(() => { const c = killChain(evidence); if (c) chainAt.append(block('What was seen, by ATT&CK tactic', c)); });

  // linked evidence
  b.append(block(`Linked evidence (${evidence.length})`, evidence.length
    ? h('div', {}, evidence.map(r => h('div', { class: 'evrow', tabindex: '0', onclick: () => openFinding(r.id), onkeydown: e => { if (e.key === 'Enter') openFinding(r.id); } },
        h('span', { class: 'sc ' + band(r.risk_score) }, n0(r.risk_score)),
        h('span', { style: 'flex:1;min-width:0' }, r.title),
        r.cve_id ? eCode(r.cve_id) : null, r.attack ? chip(r.attack, 'attack') : null)))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No findings linked to this case yet.')));

  b.append(block('Response & audit timeline (hash-chained)', acts.length ? h('div', {}, acts.map(a =>
    h('div', { class: 'cf', title: a.closed_reason || '' }, h('span', {}, h('span', { class: 'mono' }, a.action_type || a.action), ` → ${a.agent_id || a.target || ''}`),
      h('span', { class: 'chip ' + (/(complet|contain|approved|dispatched)/.test(a.status || '') ? 'ok' : /(expired|rejected|fail)/.test(a.status || '') ? 'kev' : 'warn') },
        (a.status || 'proposed').replace('_', ' ') + (a.closed_reason ? ' · ' + a.closed_reason.replace(/^expired: /, '') : '')))))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No actions recorded for this case.')));

  // case tasks + observables (TheHive)
  const tasksBox = h('div', {}, loading('Loading tasks…')); b.append(block('Tasks', tasksBox));
  const obsBox = h('div', {}, loading('Loading observables…')); b.append(block('Observables', obsBox));
  loadCasework(inc.id, tasksBox, obsBox);
}
const TASK_NEXT = { todo: 'in_progress', in_progress: 'done', done: 'todo' };
async function loadCasework(incId, tasksBox, obsBox) {
  renderTasks(incId, tasksBox, await API.tasks(incId).catch(() => []));
  renderObs(incId, obsBox, await API.observables(incId).catch(() => []));
}
function renderTasks(incId, box, tasks) {
  box.innerHTML = '';
  (tasks || []).forEach(t => box.append(h('div', { class: 'task' },
    h('span', { class: 'tk ' + t.status, title: 'cycle status', onclick: async () => {
      const ns = TASK_NEXT[t.status] || 'todo'; await API.patchTask(t.id, { status: ns }); t.status = ns; renderTasks(incId, box, tasks); } },
      t.status === 'done' ? '✓' : t.status === 'in_progress' ? '◐' : ''),
    h('span', { class: 'tl' + (t.status === 'done' ? ' done' : '') }, t.title),
    t.assignee ? chip(t.assignee, '') : h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'unassigned'))));
  const inp = h('input', { class: 'txt', placeholder: 'Add a task…', onkeydown: async e => {
    if (e.key === 'Enter' && inp.value.trim()) { const t = await API.addTask(incId, { title: inp.value.trim() }); tasks.push({ id: t.id, title: inp.value.trim(), status: 'todo' }); inp.value = ''; renderTasks(incId, box, tasks); } } });
  box.append(h('div', { class: 'row', style: 'margin-top:var(--s-2)' }, inp));
}
/* An address, domain or hash marked "watched" here is compared with everything every machine reports, until 90 days after the case is closed. */
const OBS_WATCH = ['ip', 'domain', 'hash'];
function renderObs(incId, box, obs) {
  box.innerHTML = '';
  const TYPECLS = { ip: 'net', domain: 'net', url: 'net', host: 'asset', cve: 'code', hash: 'code' };
  const again = async () => renderObs(incId, box, await API.observables(incId).catch(() => obs));
  if (obs && obs.length) box.append(h('div', { class: 'wrap' }, obs.map(o =>
    h('span', { class: 'obs', title: o.note || null }, chip(o.type, ''), entityChip(o.value, TYPECLS[o.type] || 'code'),
      OBS_WATCH.includes(o.type) ? h('button', { class: 'chip ' + (o.is_ioc ? 'kev' : ''), title: o.is_ioc ? 'VYREX looks for this on every machine. Click to stop.' : 'Click to look for this on every machine',
        onclick: async () => { await API.addObservable(incId, { type: o.type, value: o.value, is_ioc: !o.is_ioc, tlp: o.tlp || 'amber' });
          toast(o.is_ioc ? 'No longer watched because of this case' : `Watching for ${o.value} on every machine`, true); await again(); } }, o.is_ioc ? 'watched' : 'watch') : null,
      o.tlp ? chip('TLP:' + o.tlp, 'mono') : null,
      h('button', { class: 'chip', title: 'Take it off this case', 'aria-label': `Take ${o.value} off this case`, onclick: async () => { await API.removeObservable(incId, o.id); await again(); } }, '×')))));
  else box.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No observables yet.'));
  const inp = h('input', { class: 'txt', placeholder: 'Address, domain, hash, link, account…', 'aria-label': 'Add an observable', onkeydown: e => { if (e.key === 'Enter') return add(); } });
  const watch = h('input', { type: 'checkbox', id: 'obswatch' });
  async function add() {
    const value = inp.value.trim();
    if (!value) return;
    const o = await API.addObservable(incId, { value, is_ioc: watch.checked });
    toast(o.is_ioc ? `${o.value} is on the case, and watched on every machine` : `${o.value} is on the case`, true); await again();
  }
  box.append(h('div', { class: 'row', style: 'margin-top:10px;gap:var(--s-2);flex-wrap:wrap' }, inp,
    h('label', { for: 'obswatch', class: 'row', style: 'gap:6px;font-size:var(--t-xs)' }, watch, 'watch for it on every machine'),
    h('button', { class: 'btn sm primary', onclick: add }, 'Add'),
    h('button', { class: 'btn sm', onclick: async () => { const r = await API.autoObservables(incId); toast(r.seeded ? `${r.seeded} added from the findings` : 'The findings name nothing new', true); await again(); } }, 'Take from the findings')));
}

/* What was seen on the machine, in the order of ATT&CK's tactics. A weakness is not a step of an attack:
   one that only could be used is left out. */
const happened = (f) => ['sigma', 'misp', 'watchlist', 'falco', 'suricata'].includes(f.source_tool) || /^(auth\.|dev\.|net\.suspicious_egress)/.test(f.rule_id || '');
function killChain(findings) {
  const T = ATTACK_TABLE, by = new Map();
  if (!T) return null;
  (findings || []).filter(f => f.attack && happened(f)).forEach(f => {
    const t = attackNow(f.attack), tac = ((T.techniques[t] || [])[1] || [])[0];
    if (tac) by.set(tac, (by.get(tac) || new Set()).add(t));
  });
  const phases = T.tactics.filter(([k]) => by.has(k));
  if (!phases.length) return null;
  const row = h('div', { class: 'killchain' });
  phases.forEach(([k, name], i) => {
    row.append(h('div', { class: 'kphase' }, h('div', { class: 'pn' }, name),
      h('div', { class: 'pt' }, [...by.get(k)].map(t => { const c = chip(t, 'attack'); c.title = attackName(t); return c; }))));
    if (i < phases.length - 1) row.append(h('div', { class: 'karr', html: ic('chevron') }));
  });
  return row;
}

/* ---- 4.5 Sensors & Fusion ------------------------------------------- */
async function viewFusion(root) {
  root.append(skPanel(['90%', '80%']), h('div', { style: 'height:14px' }), skPanel());
  const [ranking, plat] = await Promise.all([API.ranking(), API.platform()]);
  // the finding most tools agree on, with its real score: nothing here is an example
  const best = ranking.filter(f => f.consensus && f.consensus.n_tools > 1).sort((a, b) => b.consensus.n_tools - a.consensus.n_tools || b.risk_score - a.risk_score)[0];
  const ex = best || ranking[0] ? await API.explain((best || ranking[0]).id) : null;
  const modelVer = (ex && ((ex.ml_explanation || {}).model_version || (ex.finding || {}).model_version)) || '—';
  root.innerHTML = '';
  const STAGE = { on: ['working', 'active'], off: ['not working', 'crit'], part: ['incomplete', 'warn'] };
  const n = st => (plat.stages || []).filter(s => st.includes(s.state)).length, bad = n(['off']), open = n(['part', 'unknown']);
  root.append(h('div', { class: 'stack fade' },
    h('div', { class: 'panel pad' }, h('div', { class: 'row', style: 'margin-bottom:var(--s-3)' }, h('div', { class: 'sec-label' }, 'The way of an event, as it is now'),
      h('span', { class: 'spring', style: 'flex:1' }), chip(bad ? `${bad} not working` : open ? `${open} of ${plat.stages.length} not complete` : 'all working', bad ? 'kev' : open ? 'warn' : 'ok')),
      h('div', { class: 'pipe' }, (plat.stages || []).map(s => h('div', { class: 'stage' },
        h('div', { class: 'nm' }, h('span', { class: 'statdot ' + (STAGE[s.state] || [0, 'optional'])[1] }), s.name),
        h('div', { class: 'mv', style: s.state === 'off' ? 'color:var(--sev-crit)' : null }, (STAGE[s.state] || ['not known'])[0]),
        h('div', { class: 'ds' }, s.now), h('div', { class: 'ds faint' }, s.role))))),
    consensusReveal(best, ex),
    h('div', { class: 'panel pad' }, h('div', { class: 'row', style: 'margin-bottom:var(--s-3)' }, h('div', { class: 'sec-label' }, 'Tools and what they last sent'),
      h('span', { class: 'spring', style: 'flex:1' }), h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, 'model ' + modelVer)),
      sensorsGrid(plat.tools))));
}
/* The finding most independent tools agree on (animated by Storyline Mode, which resets and plays it). */
function consensusReveal(f, ex) {
  if (!f) return h('div', { class: 'panel pad' }, h('div', { class: 'sec-label' }, 'Several tools, one finding'),
    h('div', { class: 'faint', style: 'margin-top:var(--s-2)' }, 'No open finding was seen by two tools yet. When a second tool reports the same thing on the same machine, it appears here and its score rises.'));
  const c = f.consensus, w = +c.weight || 0, pts = +((ex && ex.composite_components) || {}).consensus || 0, alone = f.risk_score - pts;
  return h('div', { class: 'panel pad consensus-reveal' },
    h('div', { class: 'row', style: 'margin-bottom:3px' }, h('div', { class: 'sec-label' }, 'Several tools, one finding'),
      h('span', { class: 'spring', style: 'flex:1' }), h('button', { class: 'btn sm', onclick: () => openFinding(f.id) }, 'Open it')),
    h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-bottom:var(--s-4)' }, `${f.title} · ${f.asset_id}`),
    h('div', { class: 'cr-tools' }, c.tools.map(t => h('div', { class: 'cr-tool on', 'data-tool': t },
      h('div', { class: 'cr-ring' }, h('span', { html: ic('shieldcheck') })),
      h('div', { class: 'cr-tn mono' }, t), h('div', { class: 'cr-td faint' }, 'reported it')))),
    h('div', { class: 'cr-meterwrap' },
      h('div', { class: 'cr-meter' }, h('i', { class: 'cr-fill', style: `width:${Math.round(w * 100)}%` })),
      h('div', { class: 'cr-ticks' }, ['0', '0.5', '1.0'].map(x => h('span', {}, x)))),
    h('div', { class: 'cr-weight' }, 'agreement ', h('b', { class: 'mono cr-w' }, w.toFixed(1)),
      h('span', { class: 'faint', style: 'margin-left:var(--s-2);font-size:var(--t-2xs)' }, `· ${c.n_tools} tools on the same machine`)),
    pts ? h('div', { class: 'cf cr-cf show' }, h('span', {}, 'without the agreement the score would be'),
      h('span', { class: 'd down' }, `${n0(alone)} instead of ${n0(f.risk_score)}`)) : null);
}
function sensorsGrid(tools) {
  const SAY = { on: ['active', 'reporting'], part: ['monitoring', 'partly'], off: ['crit', 'silent'], none: ['optional', 'not connected'], unknown: ['optional', 'not known'] };
  return h('div', { class: 'sensors' }, (tools || []).map(t => {
    const [dot, word] = SAY[t.state] || SAY.unknown;
    return h('div', { class: 'sensor', 'data-state': t.state },
      h('div', { class: 'top' }, h('div', {}, h('div', { class: 'nm' }, t.name), h('div', { class: 'role' }, t.role))),
      h('div', { class: 'stat' }, h('span', { class: 'statdot ' + dot }), word,
        h('span', { style: 'flex:1' }), h('span', { class: 'mono faint' }, t.findings ? `${t.findings} findings` : '')),
      h('div', { class: 'faint', style: 'font-size:var(--t-3xs);margin-top:7px' }, t.now));
  }));
}

/* ---- 4.6 Overview (executive landing — the default route) ------------ */
async function viewOverview(root) {
  root.append(skKpis(), h('div', { style: 'height:14px' }), skPanel(), h('div', { style: 'height:14px' }), skPanel(['90%', '70%']));
  const [ranking, stats, comp, incidents, chain, recent, trends] = await Promise.all([
    API.ranking(), API.stats(), API.compSummary(), API.incidents(), API.chain(), API.recent(30), API.postureTrends()]);
  STATE.ranking = ranking;
  const assets = await API.assets(); STATE.assets = {}; (assets || []).forEach(a => STATE.assets[a.host_id] = a);
  root.innerHTML = '';

  const all = openTotals(ranking, stats), bands = all.bands, kev = all.kev;
  const openInc = incidents.filter(i => !/resolved|closed|remediated/i.test(i.status || '')).length;
  const breaches = incidents.filter(i => i.sla_breached).length;
  const by = {}; (comp.by_status || []).forEach(s => by[s.status] = s.count);
  const graded = (by.pass || 0) + (by.fail || 0) + (by.partial || 0) || 1;
  const cis = Math.round(((by.pass || 0) / graded) * 100);
  const techniques = [...new Set(ranking.map(r => r.attack).filter(Boolean))];

  const toolCount = Object.keys(all.by_tool).length;
  const top = ranking[0] || {};
  const peakBand = top.risk_score != null ? band(top.risk_score) : 'info';
  const peakHost = top.asset_id ? (assetMeta(top.asset_id).hostname || top.asset_id) : null;

  // ---- cinematic command-center hero (login design language: radar/grid backdrop,
  //      floating live tool widgets, big display type + live stats, scrolling ticker) ----
  root.append(cmdHero({ ranking, all, bands, kev, openInc, breaches, cis, toolCount, chain, recent, top, peakBand, peakHost }));

  // ---- live pipeline: the whole platform as one connected picture ----
  // Investigations are fetched separately and tolerated as empty: the orchestrator runs
  // behind the `agentic` profile, so on a core-only stack this panel must still render
  // rather than take the whole Overview down with it.
  const invs = invTotals(await API.orchestratorStatus().catch(() => null));
  root.append(systemFlowPanel({
    tools: Object.entries(all.by_tool).map(([name, n]) => ({ name, n })).sort((a, b) => b.n - a.n),
    findings: all.n,
    clusters: all.clusters,
    corroborated: all.agreed,
    scored: all.n,
    investigations: invs.n,
    inflight: invs.live,
  }));

  // ---- bento row 1: KPI deltas (entry points) ----
  const tCrit = statTile(3, 'Critical exposure', String(bands.critical), kpiDelta('crit', bands.critical), `${bands.high} high open`, bands.critical ? 'crit' : 'ok');
  const tKev = statTile(3, 'Known-exploited', String(kev), kpiDelta('kev', kev), 'CISA KEV-listed', kev ? 'warn' : 'ok');
  const tInc = statTile(3, 'Active incidents', String(openInc), kpiDelta('inc', openInc), breaches ? `${breaches} SLA breached` : 'within SLA', breaches ? 'crit' : 'ok');
  const tCis = statTile(3, 'CIS posture', cis + '%', kpiDelta('cis', cis, 'up'), `${by.fail || 0} controls failing`, cis < 60 ? 'warn' : 'ok');
  // Tiles are entry points: jump to the screen that explains the number.
  navTile(tCrit, () => { STATE.filters.severity = 'CRITICAL'; STATE.filters.kev = false; go('triage'); });
  navTile(tKev, () => { STATE.filters.kev = true; STATE.filters.severity = ''; go('triage'); });
  navTile(tInc, () => go('cases'));
  navTile(tCis, () => go('compliance'));
  root.append(bento(tCrit, tKev, tInc, tCis));

  // ---- bento row 2: charts — donut distribution + posture trend + ATT&CK ----
  const donutSegs = [
    { label: 'Critical', value: bands.critical, color: 'var(--critical)' },
    { label: 'High', value: bands.high, color: 'var(--warning)' },
    { label: 'Medium', value: bands.medium, color: 'var(--muted)' },
    { label: 'Low', value: bands.low, color: 'var(--faint)' },
    { label: 'Info', value: bands.info, color: 'var(--neutral-3)' }];
  const trendData = (trends || []).map(t => ({ v: +t.avg_risk || 0, label: (t.snap_date || '').slice(5) }));
  const trendSub = `· average risk of the open findings · ${trendData.length} day${trendData.length === 1 ? '' : 's'}`;
  const oneDay = trendData.length < 2;
  const tDist = tile({ span: 4, title: 'Risk distribution', sub: `· ${all.n} findings`, cls: 'fade' },
    donut(donutSegs, { centerValue: all.n, centerLabel: 'ranked', size: 150 }));
  const tTrend = tile({ span: 4, title: 'Posture trend', sub: trendSub, cls: 'fade' },
    oneDay ? h('div', { class: 'faint', style: 'font-size:var(--t-sm)' }, 'One day of history so far. The line starts tomorrow.') : areaChart(trendData, { height: 150, labels: true, color: 'var(--accent)' }));
  const tRadar = tile({ span: 4, title: 'Threat radar', sub: '· live · by severity', cls: 'fade' },
    h('div', { class: 'row', style: 'gap:14px;align-items:center;justify-content:center' },
      threatRadar(ranking, { size: 156 }),
      h('div', { class: 'chart-legend', style: 'min-width:92px' },
        h('div', { class: 'cl-row' }, h('span', { class: 'cl-dot', style: 'background:var(--critical)' }), h('span', { class: 'cl-l' }, 'Critical'), h('span', { class: 'cl-v' }, String(bands.critical))),
        h('div', { class: 'cl-row' }, h('span', { class: 'cl-dot', style: 'background:var(--warning)' }), h('span', { class: 'cl-l' }, 'High'), h('span', { class: 'cl-v' }, String(bands.high))),
        h('div', { class: 'cl-row' }, h('span', { class: 'cl-dot', style: 'background:var(--text-2)' }), h('span', { class: 'cl-l' }, 'Medium'), h('span', { class: 'cl-v' }, String(bands.medium))),
        h('div', { class: 'cl-row' }, h('span', { class: 'cl-dot', style: 'background:var(--muted)' }), h('span', { class: 'cl-l' }, 'Low/Info'), h('span', { class: 'cl-v' }, String(bands.low + bands.info))))));
  navTile(tDist, () => go('triage'));
  navTile(tRadar, () => go('triage'));
  root.append(bento(tDist, tTrend, tRadar));

  // ---- bento row 2: master list (top risks) + live detections feed ----
  const feed = h('div', {});
  root.append(bento(
    tile({ span: 8, pad0: true, title: 'Top risks now', sub: '· click to investigate', cls: 'fade',
      actions: h('div', { class: 'row', style: 'gap:7px' }, pdfBtn('PDF'),
        csvBtn('CSV', 'soc-top-risks.csv', () => [['rank', 'score', 'severity', 'asset', 'cve', 'title', 'attack'],
          ...ranking.map((r, i) => [i + 1, r.risk_score, r.severity, assetMeta(r.asset_id).hostname || r.asset_id, r.cve_id || '', r.title, r.attack || ''])])) },
      ranking.length ? h('div', {}, ranking.slice(0, 8).map(r => overviewRiskRow(r)))
        : emptyState('No ranked risks yet', 'Nothing scored — run a scan or wait for live telemetry.', 'overview')),
    tile({ span: 4, pad0: true, title: 'Live detections', cls: 'fade',
      actions: h('div', { class: 'row', style: 'gap:7px' }, h('span', { class: 'live-dot' }),
        h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'polling')) },
      feed)));
  const seen = new Set();
  const paint = (items) => { feed.innerHTML = ''; (items || []).slice(0, 14).forEach(d => feed.append(detectionRow(d, seen))); };
  paint(recent);
  animateCounts(root);
  const t = setInterval(async () => { try { paint(await API.recent(30)); } catch {} }, 6000);
  window._viewCleanup = () => clearInterval(t);
}

/* Cinematic command-center hero — brings the sign-in screen's design language to the Home
   landing: animated radar/grid backdrop, floating LIVE tool widgets, big display type with a
   live posture score + headline stats, and a scrolling event ticker fed by real detections.
   Self-contained (overflow-clipped) so the working pages below stay calm and legible. */
function cmdHero(o) {
  const top = o.top || {}, peak = o.ranking.length ? n0(top.risk_score) : '—';
  const wrap = h('div', { class: 'cmd-hero fade' });

  // animated backdrop (radar sweep + perspective grid + scanline) — decorative
  wrap.append(h('div', { class: 'ch-bg', 'aria-hidden': 'true' },
    h('div', { class: 'ch-grid' }), h('div', { class: 'ch-radar' }), h('div', { class: 'ch-scan' })));

  // floating widgets — confined to the right-side radar zone so they never collide with the
  // left-aligned content; live numbers, not static labels.
  const SPOT = [['67%', '12%', '1.1s'], ['88%', '30%', '1.7s'], ['71%', '31%', '0s'], ['75%', '52%', '.6s'], ['67%', '70%', '2.2s'], ['90%', '40%', '3s'], ['79%', '40%', '.3s']];
  const widgets = [[`KEV ${o.kev}`, '84%', '14%', '1.4s'], [`CIS ${o.cis}%`, '87%', '50%', '1s'], [`${o.toolCount} tools`, '83%', '68%', '2.6s'],
    ...Object.entries(o.all.by_tool).sort((x, y) => y[1] - x[1]).slice(0, SPOT.length).map(([t, n], i) => [`${t} ${n}`, ...SPOT[i]])];
  const wbox = h('div', { class: 'ch-widgets', 'aria-hidden': 'true' });
  widgets.forEach(([t, x, y, d]) => wbox.append(h('span', { class: 'ch-w', style: `--x:${x};--y:${y};--d:${d}` }, h('i'), t)));
  wrap.append(wbox);

  // foreground — display type + live peak + stats + trust chips + actions
  const stat = (v, l, tone) => h('div', { class: tone || '' }, h('b', {}, String(v)), h('span', {}, l));
  wrap.append(h('div', { class: 'ch-main' },
    h('div', { class: 'ch-kicker' }, 'Security operations · runs without internet'),
    h('div', { class: 'ch-title' },
      h('span', { class: 'ch-name' }, 'VYREX'),
      h('span', { class: 'ch-peak' }, h('b', { class: 'hero-n ' + o.peakBand }, peak), h('span', {}, '/ 100 peak risk'))),
    h('div', { class: 'ch-sub' }, o.peakHost && o.ranking.length
      ? h('span', {}, 'Top exposure ', eAsset(o.peakHost), ' — ', top.title || 'ranked #1')
      : 'Live exposure across the estate, ranked and explained — the one decision that matters, right now.'),
    h('div', { class: 'ch-stats' },
      stat(o.all.n, 'ranked'),
      stat(o.bands.critical, 'critical', o.bands.critical ? 'crit' : ''),
      stat(o.kev, 'KEV', o.kev ? 'warn' : ''),
      stat(o.openInc, 'incidents', o.breaches ? 'crit' : ''),
      stat(o.cis + '%', 'CIS', o.cis < 60 ? 'warn' : 'ok'),
      stat(o.toolCount, 'tools fused')),
    h('div', { class: 'ch-trust wrap' },
      chip(o.chain.ok ? 'Evidence chain intact' : 'Evidence check', o.chain.ok ? 'ok' : 'kev'),
      chip('Explainable scoring', 'intel'),
      chip('Ed25519-signed actions', 'consensus')),
    h('div', { class: 'ch-actions' },
      h('button', { class: 'btn primary', onclick: () => { if (typeof startStory === 'function') startStory(); },
        html: ic('target') + '<span style="margin-left:7px">Run guided demo</span>' }),
      h('button', { class: 'btn', onclick: () => go('triage') }, 'Open triage queue'))));

  // scrolling ticker: real recent detections, or a plain statement that there are none
  const beats = (o.recent || []).slice(0, 10).map(d => ({ tool: d.source_tool || 'agent', txt: d.title }));
  const list = beats.length ? beats : [{ tool: 'detections', txt: 'none recorded recently' }];
  const track = h('div', { class: 'lt-track' });
  [...list, ...list].forEach(b => track.append(h('span', {}, '● ', h('b', {}, b.tool), ' ' + b.txt)));
  wrap.append(h('div', { class: 'ch-ticker' }, track));
  return wrap;
}
function kpiCard(label, value, sub, tone) {
  return h('div', { class: 'kpi ' + (tone || '') },
    h('div', { class: 'lb' }, label), h('div', { class: 'vv' }, value), h('div', { class: 'sb' }, sub));
}
function riskBandBar(bands, total) {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const t = total || order.reduce((a, k) => a + bands[k], 0) || 1;
  const bar = h('div', { class: 'rbar' }, order.filter(k => bands[k]).map(k =>
    h('div', { class: 'seg ' + k, style: `width:${(bands[k] / t) * 100}%`, title: `${SEVLABEL[k]}: ${bands[k]}` })));
  const legend = h('div', { class: 'rlegend' }, order.map(k =>
    h('span', {}, h('i', { class: 'ldot ' + k }), `${SEVLABEL[k]} `, h('b', { class: 'mono' }, String(bands[k])))));
  return h('div', {}, bar, legend);
}
function overviewRiskRow(r) {
  const c = band(r.risk_score);
  return h('div', { class: 'orow', tabindex: '0', onclick: () => openFinding(r.id), onkeydown: e => { if (e.key === 'Enter') openFinding(r.id); } },
    h('div', { class: 'sc ' + c }, n0(r.risk_score)),
    h('div', { style: 'min-width:0;flex:1' }, h('div', { class: 'tt' }, r.title),
      h('div', { class: 'wrap', style: 'margin-top:5px' }, severity(r.severity), eAsset(assetMeta(r.asset_id).hostname || r.asset_id),
        r.cve_id ? eCode(r.cve_id) : null, r.kev ? chip('KEV', 'kev') : null, exploitChip(r), runtimeChip(r), consensusChip(r.consensus), triageChip(r.triage_status))));
}
function detectionRow(d, seen) {
  const isNew = seen && !seen.has(d.id); if (seen) seen.add(d.id);
  const c = band(d.risk_score);
  return h('div', { class: 'drow' + (isNew ? ' new' : ''), tabindex: '0', onclick: () => openFinding(d.id), onkeydown: e => { if (e.key === 'Enter') openFinding(d.id); } },
    h('span', { class: 'tm mono' }, ago(d.observed_at)),
    h('span', { class: 'tl mono' }, d.source_tool || 'agent'),
    severity(d.severity),
    h('span', { class: 'tx' }, d.title),
    h('span', { class: 'sc ' + c }, n0(d.risk_score)));
}

/* ---- 4.7 Hunt (full-text search over raw telemetry) ------------------ */
const HUNT_KINDS = { process_event: 'programs', audit_event: 'sign-ins and rights', network_flow: 'connections', fim_event: 'file changes', ids_alert: 'network alerts', runtime_alert: 'container alerts', traffic_metadata: 'network traffic',
  osquery_result: 'inventory', scan_finding: 'scan results', system_info: 'machine data', device_event: 'devices', agent_health: 'agent health' };
const HUNT_TRY = [['a program', 'payload.exe:*nc'], ['a command', '"curl" AND "sh"'], ['an address', 'payload.remote_ip:10.0.0.5'], ['a wrong password', 'kind:audit_event AND failed']];
async function viewHunt(root) {
  root.innerHTML = '';
  const S = { q: STATE.huntQ || '', kind: '', host: '', minutes: STATE.huntQ ? 43200 : 1440, rows: [] }; STATE.huntQ = '';
  const input = h('input', { class: 'txt', 'aria-label': 'Search events', placeholder: 'words, or a field: payload.remote_port:4444', onkeydown: e => { if (e.key === 'Enter') find(); } }); input.value = S.q;
  const timeSel = h('select', { 'aria-label': 'Time', onchange: e => { S.minutes = +e.target.value; run(); } },
    [['60', 'last hour'], ['1440', 'last 24 hours'], ['10080', 'last 7 days'], ['43200', 'last 30 days']].map(([v, l]) => h('option', { value: v, selected: v === String(S.minutes) ? 'selected' : null }, l)));
  const count = h('span', { class: 'sub' }), facets = h('div', { class: 'hunt-facets' }), chart = h('div', { class: 'hunt-time' }), results = h('div', { class: 'stack', style: 'gap:var(--s-2)' }), more = h('div', { style: 'text-align:center;padding:10px' });
  root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Search everything the machines sent'),
    h('div', { class: 'huntbar' }, input, timeSel, h('button', { class: 'btn primary', onclick: () => find() }, 'Search')),
    h('div', { class: 'row', style: 'gap:8px;margin-top:10px;flex-wrap:wrap;font-size:var(--t-2xs)' }, h('span', { class: 'faint' }, 'Try:'), HUNT_TRY.map(([t, q]) => h('button', { class: 'btn sm', title: q, onclick: () => { input.value = q; find(); } }, t)))),
    h('div', { class: 'panel', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Events'), count, h('span', { style: 'margin-left:auto' }, csvBtn('Save these as CSV', 'vyrex-events.csv', () => S.rows.map(x => ({ time: x.ingested_at, host: x.hostname, kind: x.kind, what: logLine(x), event: JSON.stringify(x.payload) }))))),
      chart, facets, h('div', { style: 'padding:var(--s-2) 14px 4px' }, results), more));
  function find() { S.q = input.value.trim(); S.kind = ''; S.host = ''; return run(); }
  const pick = (key, v) => { S[key] = S[key] === v ? '' : v; run(); };
  async function run(next) {
    if (!next) { S.rows = []; results.innerHTML = ''; results.append(loading('Searching…')); chart.innerHTML = ''; }
    more.innerHTML = '';
    let r; try { r = await API.logs(S.q, S.kind, S.minutes, S.host, S.rows.length); } catch (e) { results.innerHTML = ''; facets.innerHTML = ''; count.textContent = ''; results.append(h('div', { class: 'callout' }, e.message)); return; }
    if (!next) { results.innerHTML = ''; facets.innerHTML = ''; }
    if (r.available === false) { count.textContent = ''; results.append(h('div', { class: 'callout' }, 'The event store does not answer, so nothing can be said about events now.')); return; }
    S.rows.push(...r.hits);
    count.textContent = `· ${r.total.toLocaleString()} event${r.total === 1 ? '' : 's'}` + (S.kind ? `, only ${HUNT_KINDS[S.kind] || S.kind}` : '') + (S.host ? `, only ${S.host}` : '');
    if (!next) {
      const chips = (key, list, name) => list.length > 1 || S[key] ? h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' }, list.slice(0, 14).map(x => h('button', { class: 'btn sm' + (S[key] === x.name ? ' primary' : ''), title: x.name, onclick: () => pick(key, x.name) }, `${name(x.name)} ${x.n.toLocaleString()}`))) : null;
      facets.append(...[chips('kind', r.kinds || [], k => HUNT_KINDS[k] || k), chips('host', r.hosts || [], x => x)].filter(Boolean));
      const top = Math.max(1, ...(r.time || []).map(t => t.n));
      if ((r.time || []).length > 1) chart.append(...r.time.map(t => h('i', { title: `${tkWhen(t.at)}: ${t.n}`, style: `height:${t.n ? Math.max(4, Math.round(44 * t.n / top)) : 1}px` })));
    }
    if (!S.rows.length) { results.append(emptyState('No event matches', S.q ? 'Try fewer words or a longer time. Words are searched whole; use * for a part of a word (curl*).' : 'No machine sent anything in this time.', 'hunt')); return; }
    r.hits.forEach(hit => results.append(logRow(hit)));
    if (S.rows.length < r.total) more.append(S.rows.length < 9800 ? h('button', { class: 'btn sm', onclick: () => run(true) }, `Show more (${S.rows.length} of ${r.total.toLocaleString()})`) : h('span', { class: 'faint' }, 'Narrow the search to see older ones.'));
  }
  await run();
}
function logRow(hit) {
  const box = h('div', { class: 'prov' });
  const body = h('div', { class: 'prov-b' }, h('pre', {}, JSON.stringify(hit.payload || {}, null, 2)));
  const head = h('div', { class: 'prov-h', onclick: () => box.classList.toggle('open') },
    h('span', { html: ic('chevron'), style: 'width:13px;height:13px;color:var(--faint)' }),
    h('span', { class: 'mono faint', style: 'font-size:var(--t-2xs);min-width:64px' }, ago(hit.ingested_at)),
    chip(hit.kind || 'event', 'tool'),
    hit.hostname ? eAsset(hit.hostname) : null,
    h('span', { class: 'logline' }, logLine(hit)));
  box.append(head, body); return box;
}
function logLine(hit) {
  const p = hit.payload || {};
  if (hit.kind === 'process_event') return `${p.user ? p.user + ': ' : ''}${p.cmdline || p.exe || p.name || ''}${p.parent_name || p.parent_exe ? `   from ${p.parent_name || String(p.parent_exe).split('/').pop()}` : ''}`;
  if (hit.kind === 'audit_event') return [String(p.action || p.type || 'event').replace(/_/g, ' '), p.user || p.account, p.remote_ip ? 'from ' + p.remote_ip : null, p.path || p.cmdline || p.service || p.target].filter(Boolean).join(' · ');
  if (hit.kind === 'ids_alert') return `${p.signature || 'alert'} — ${p.src_ip || ''}→${p.dest_ip || ''}:${p.dest_port || ''}`;
  if (hit.kind === 'network_flow') return `${p.direction || ''} ${p.local_ip || ''}:${p.local_port || ''} → ${p.remote_ip || ''}:${p.remote_port || ''}`;
  if (hit.kind === 'fim_event') return `${p.change || ''} ${p.path || ''}`;
  if (hit.kind === 'runtime_alert') return `${p.rule || ''} ${p.proc || ''}`;
  if (hit.kind === 'traffic_metadata') return `${p.service || ''} ${p['ssl.server_name'] || p['id.resp_h'] || ''}`;
  if (hit.kind === 'scan_finding') return `${p.check || p.policy || ''} — ${p.result || ''}`;
  return JSON.stringify(p).slice(0, 140);
}

/* ---- 4.8 Trust Center (audit integrity + air-gap assurance) ---------- */
async function viewTrust(root) {
  root.append(skKpis(), h('div', { style: 'height:14px' }), skPanel(['85%', '70%', '90%']));
  const [resp, comp, events, actions, access, plat] = await Promise.all([API.auditVerify(), API.chain(), API.auditEvents(40), API.actions(), API.accessAudit(50), API.platform()]);
  root.innerHTML = '';

  const gap = plat.air_gap || { state: 'unknown', why: 'This server does not say.' }, sealed = gap.sealed || [], leaks = gap.open || [];
  const WORD = { sealed: ['SEALED', 'ok'], open: ['OPEN', 'high'], unknown: ['NOT CHECKED', ''] }[gap.state] || ['NOT CHECKED', ''];
  root.append(bento(
    tile({ span: 6, hero: true, title: 'Can this installation reach the internet?', cls: 'fade' },
      h('div', { class: 'hero-n ' + WORD[1], style: 'font-size:34px' }, WORD[0]),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);line-height:var(--lh-base)' }, gap.why)),
    integrityTile(3, 'Response audit chain', resp),
    integrityTile(3, 'Compliance evidence chain', comp)));
  animateCounts(root);
  const rows = [...leaks.map(x => [x.service, x.why, 'kev', 'can reach out']), ...sealed.map(x => [x, 'closed network only', 'ok', 'sealed'])];
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Programs and their way out'), h('span', { class: 'sub' }, gap.checked_at ? `· checked ${ago(gap.checked_at)} with make airgap-verify` : '· never checked on this installation')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl egress' },
      h('thead', {}, h('tr', {}, ['Program', 'Network', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.length ? rows.map(([n, why, tone, word]) => h('tr', {}, h('td', { class: 'mono' }, n), h('td', {}, why), h('td', {}, chip(word, tone))))
        : [h('tr', {}, h('td', { colspan: '3', class: 'faint', style: 'padding:var(--s-4)' }, `Start VYREX with docker-compose.airgap.yml and run make airgap-verify: it tries to get out, looks at every running program and writes the result here. Only ${(gap.allowed || ['feed-sync']).join(' and ')} may reach the internet, and only while a person runs them.`))])))));

  root.append(intelAgePanel(await API.freshness()));

  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'sec-label', style: 'margin-bottom:14px' }, 'Response-action audit timeline (hash-chained)'),
    events.length ? h('div', { class: 'timeline' }, events.map(e => auditEventRow(e, actions)))
      : h('div', { class: 'empty' }, 'No response actions recorded.')));

  // access audit — who viewed/changed what
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Access audit'), h('span', { class: 'sub' }, '· who viewed or changed what'),
      h('span', { class: 'spring', style: 'flex:1' }),
      csvBtn('Export', 'soc-access-audit.csv', () => [['time', 'actor', 'role', 'tenant', 'method', 'path', 'status'],
        ...(access || []).map(a => [a.created_at, a.actor, a.role || '', a.tenant || '', a.method, a.path, a.status])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Time', 'Actor', 'Role', 'Method', 'Path', 'Status'].map(t => h('th', {}, t)))),
      h('tbody', {}, (access || []).length ? access.map(a => h('tr', {},
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(a.created_at)),
        h('td', {}, a.actor === 'anonymous' ? h('span', { class: 'faint' }, 'anonymous') : eAsset(a.actor)),
        h('td', {}, a.role ? chip(a.role, '') : '—'),
        h('td', { class: 'mono' }, a.method),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, a.path),
        h('td', {}, chip(String(a.status), String(a.status).startsWith('2') ? 'ok' : 'warn'))))
        : [h('tr', {}, h('td', { colspan: '6', class: 'faint', style: 'padding:20px;text-align:center' }, 'No access recorded yet.'))])))));
}
function integrityCard(label, v) {
  const ok = v && v.ok;
  return h('div', { class: 'kpi ' + (ok ? 'ok' : 'crit') },
    h('div', { class: 'lb' }, label),
    h('div', { class: 'vv', style: 'font-size:20px' }, ok ? 'intact ✓' : 'check ✗'),
    h('div', { class: 'sb mono' }, `${v && v.length != null ? v.length : '—'} records · head ${((v && v.head_hash) || '—').slice(0, 12)}`));
}
/* bento variant of integrityCard — a tile with a reusable hero number */
function integrityTile(span, label, v) {
  const ok = v && v.ok;
  return tile({ span, title: label, cls: 'fade' },
    h('div', { class: 'hero', style: 'align-items:flex-end;gap:8px' },
      h('div', { class: 'hero-n ' + (ok ? 'info' : 'critical'), style: 'font-size:30px' }, ok ? 'intact ✓' : 'check ✗'),
      h('div', {}, h('div', { class: 'hero-of' }, `${v && v.length != null ? v.length : '—'} records`))),
    h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, 'head ' + ((v && v.head_hash) || '—').slice(0, 16)));
}
function auditEventRow(e, actions) {
  const act = (actions || []).find(a => a.id === e.action_id);
  const rec = e.record || {};
  const detail = rec.target ? `${rec.action_type || ''} → ${rec.target}`
    : (rec.reason || rec.output || (rec.approvals != null ? `${rec.approvals} approval(s)` : (rec.pubkey || '')));
  const tone = /(completed|signed|contained)/.test(e.event) ? 'ok' : /reject|fail|expired|refused/.test(e.event) ? 'bad' : '';
  return h('div', { class: 'tl-row' },
    h('span', { class: 'tl-dot ' + tone }),
    h('div', { style: 'flex:1;min-width:0' },
      h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('span', { class: 'tl-ev' }, e.event), chip('action #' + e.action_id, 'mono'),
        act ? h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, act.target || '') : null),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:2px' }, detail)),
    h('div', { style: 'text-align:right' }, h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, e.actor || ''),
      h('div', { class: 'faint mono', style: 'font-size:var(--t-3xs)' }, ago(e.created_at))));
}

/* ---- 4.9 Model card (risk-model transparency) ------------------------ */
async function viewModel(root) {
  root.append(loading('Loading model card…'));
  const m = await API.modelCard();
  root.innerHTML = '';

  root.append(h('div', { class: 'panel pad fade' },
    h('div', { class: 'row', style: 'gap:10px;margin-bottom:6px' }, h('h2', { style: 'font-size:16px;font-weight:560' }, 'Risk model'),
      h('span', { class: 'spring', style: 'flex:1' }), chip(m.honest_status || 're-ranker', 'consensus')),
    h('div', { class: 'kv', style: 'margin-top:10px' },
      h('div', { class: 'k' }, 'Version'), h('div', { class: 'mono' }, m.model_version || '—'),
      h('div', { class: 'k' }, 'Algorithm'), h('div', {}, m.algorithm || '—'),
      h('div', { class: 'k' }, 'Explainer'), h('div', {}, m.explainer || '—'),
      h('div', { class: 'k' }, 'Primary signal'), h('div', {}, m.primary_signal || '—'))));

  const w = m.composite_weights || {};
  const maxW = Math.max(0.001, ...Object.values(w).map(Number));
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'sec-label', style: 'margin-bottom:4px' }, 'Composite weights — the primary, defensible signal'),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:var(--s-3)' }, 'Hand-set, sum to 1.0. The ML layer re-ranks over these same factors.'),
    h('div', { class: 'sfbars' }, Object.entries(w).sort((a, b) => b[1] - a[1]).map(([k, v]) =>
      h('div', { class: 'sfbar' }, h('div', { class: 'k' }, k),
        h('div', { class: 'tr' }, h('i', { class: 'pos', style: `left:0;width:${(v / maxW) * 100}%;background:var(--accent)` })),
        h('div', { class: 'c' }, (+v).toFixed(2)))))));

  const sc = m.scope || {};
  root.append(h('div', { style: 'height:14px' }), bento(
    statTile(4, 'Findings scored (ML)', String(sc.findings_scored_by_ml ?? '—'), null, 'by the XGBoost re-ranker'),
    statTile(4, 'Findings scored (composite)', String(sc.findings_scored_by_composite ?? '—'), null, 'by the weighted formula'),
    statTile(4, 'Analyst labels', String(sc.analyst_labels_captured ?? 0), null, 'weighted 5× in retrain', sc.analyst_labels_captured ? 'ok' : 'warn')));

  const lims = m.limitations || [];
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'sec-label', style: 'margin-bottom:10px' }, 'Training provenance & known limitations'),
    h('div', { class: 'kv', style: 'margin-bottom:var(--s-3)' },
      h('div', { class: 'k' }, 'Label source'), h('div', {}, (m.training || {}).label_source || '—'),
      h('div', { class: 'k' }, 'Bootstrap'), h('div', {}, (m.training || {}).bootstrap || '—'),
      h('div', { class: 'k' }, 'Retrain'), h('div', {}, (m.training || {}).retrain_cadence || '—')),
    h('div', { class: 'callout' }, h('strong', {}, 'Stated honestly: '),
      lims.length ? h('ul', { class: 'lims' }, lims.map(l => h('li', {}, l))) : 'No limitations recorded.')));
  driftPanel().then(p => root.append(p)).catch(() => root.append(pageNote('Forecast input: the API did not answer.')));
}

/* ---- 4.10 Assets (inventory + host detail) --------------------------- */
async function viewAssets(root) {
  root.append(loading('Loading asset inventory…'));
  const [assets, ranking, stats] = await Promise.all([API.assets(), API.ranking(), API.stats()]);
  STATE.ranking = ranking; STATE.assets = {}; (assets || []).forEach(a => STATE.assets[a.host_id] = a);
  root.innerHTML = '';
  const all = openTotals(ranking, stats), cnt = {}, top = {};
  Object.entries(all.by_asset).forEach(([k, v]) => { cnt[k] = v.n; top[k] = v.top; });

  const intExposed = (assets || []).filter(a => a.exposure === 'internet').length;
  const peak = Math.max(0, ...Object.values(top));
  root.append(bento(
    tile({ span: 4, hero: true, title: 'Estate', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n info' }, String((assets || []).length)),
        h('div', {}, h('div', { class: 'hero-of' }, 'hosts monitored'),
          h('div', { class: 'hero-sub' }, `${intExposed} internet-exposed`)))),
    statTile(3, 'Internet-exposed', String(intExposed), kpiDelta('as_int', intExposed), 'attack surface', intExposed ? 'warn' : 'ok'),
    statTile(3, 'Open findings', String(all.n), kpiDelta('as_find', all.n), 'across all hosts', all.n ? 'warn' : 'ok'),
    statTile(2, 'Peak risk', peak ? n0(peak) : '—', null, 'highest host', peak >= 80 ? 'crit' : peak >= 60 ? 'warn' : 'ok')));

  const tbl = h('table', { class: 'tbl' },
    h('thead', {}, h('tr', {}, ['Host', 'OS', 'IP', 'Exposure', 'Criticality', 'Findings', 'Top risk'].map(t => h('th', {}, t)))),
    h('tbody', {}, (assets || []).map(a => h('tr', { tabindex: '0', onclick: () => openAsset(a.host_id), onkeydown: e => { if (e.key === 'Enter') openAsset(a.host_id); } },
      h('td', {}, eAsset(a.hostname || a.host_id)),
      h('td', {}, a.os || '—'),
      h('td', { class: 'mono' }, a.ip || '—'),
      h('td', {}, a.exposure ? chip(a.exposure, a.exposure === 'internet' ? 'warn' : '') : h('span', { class: 'faint' }, 'not recorded')),
      h('td', {}, critBar(a.criticality)),
      h('td', { class: 'mono' }, String(cnt[a.host_id] || 0)),
      h('td', {}, top[a.host_id] ? h('span', { class: 'sc ' + band(top[a.host_id]), style: 'font-family:var(--mono)' }, n0(top[a.host_id])) : '—')))));
  root.append(h('div', { class: 'panel fade' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Asset inventory'),
    h('span', { class: 'sub' }, `· ${(assets || []).length} hosts`), h('span', { class: 'spring', style: 'flex:1' }),
    csvBtn('Export', 'soc-assets.csv', () => [['host', 'os', 'ip', 'exposure', 'criticality', 'findings'],
      ...(assets || []).map(a => [a.hostname || a.host_id, a.os || '', a.ip || '', a.exposure || '', a.criticality, cnt[a.host_id] || 0])])),
    h('div', { style: 'overflow-x:auto' }, tbl)));
  scansPanel(assets).then(p => root.append(p)).catch(e => root.append(pageNote('Scanner reports: ' + e.message)));
}
function critBar(v) {
  const n = v == null ? 0.5 : +v;
  return h('span', { class: 'crit' }, h('span', { class: 'cbar' }, h('i', { style: `width:${n * 100}%` })), h('span', { class: 'mono faint', style: 'font-size:var(--t-2xs)' }, n.toFixed(2)));
}
async function openAsset(id) {
  const inner = $('#drawer-inner'); $('#scrim').classList.add('show'); $('#drawer').classList.add('show');
  inner.innerHTML = ''; inner.append(loading('Loading host…'));
  const [data, flows] = await Promise.all([API.asset(id), API.logs(`host.host_id:${id} OR host.hostname:${id}`, 'network_flow', 10080)]);
  const a = (data && data.asset) || { host_id: id, hostname: id }; const findings = (data && data.findings) || []; const comp = (data && data.compliance) || [];
  inner.innerHTML = '';
  inner.append(h('div', { class: 'drawer-h' },
    h('div', {}, h('div', { style: 'font-size:17px;font-weight:600' }, a.hostname || a.host_id),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `${a.os || '—'} · ${a.ip || '—'} · ${a.internet_exposed == null ? 'internet exposure not stated' : a.internet_exposed ? 'reachable from the internet' : 'not reachable from the internet'}`)),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
  const b = h('div', { class: 'drawer-b' }); inner.append(b);

  b.append(assetWorthBlock(a));

  b.append(block(`Findings (${findings.length})`, findings.length
    ? h('div', {}, findings.map(r => h('div', { class: 'evrow', tabindex: '0', onclick: () => openFinding(r.id), onkeydown: e => { if (e.key === 'Enter') openFinding(r.id); } },
        h('span', { class: 'sc ' + band(r.risk_score) }, n0(r.risk_score)),
        h('span', { style: 'flex:1;min-width:0' }, r.title),
        r.cve_id ? eCode(r.cve_id) : null, r.kev ? chip('KEV', 'kev') : null)))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No findings on this host.')));

  b.append(fixPlanBlock(id));
  b.append(dependentsBlock(id));

  const flist = (flows && flows.hits) || [];
  b.append(block(`Network flows (${flist.length})`, flist.length
    ? h('div', {}, flist.map(hit => h('div', { class: 'cf' }, h('span', { class: 'mono', style: 'font-size:var(--t-xs)' }, logLine(hit)),
        h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, ago(hit.ingested_at)))))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No recent flows recorded.')));

  b.append(block(`Compliance (${comp.length})`, comp.length
    ? h('table', { class: 'tbl' }, h('tbody', {}, comp.slice(0, 30).map(c => h('tr', {},
        h('td', { class: 'mono' }, c.rule_id), h('td', {}, c.title || ''), h('td', {}, statusChip(c.status))))))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No compliance results.')));
}

// FR-RSP-05 (a): the fewest upgrade commands that remove the most predicted exploitation
// risk on this host, each with its share of the removable risk (the shares sum to 100%).
function fixPlanBlock(id) {
  const box = h('div', {}, loading('Building the fix-first plan…'));
  API.fixPlan(id).then(p => {
    box.innerHTML = '';
    const cmds = (p && p.commands) || [];
    if (!cmds.length) { box.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No open CVE finding on this host has a distro fix.')); return; }
    const nr = p.not_removable || {};
    box.append(h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:var(--s-2)' },
      `${p.commands_for_80pct} of ${cmds.length} command(s) remove 80% of the removable predicted risk.`
      + (nr.cves ? ` ${nr.cves} CVE(s) have no fix yet (${Math.round((nr.share_of_all_risk || 0) * 100)}% of all predicted risk): no command removes them.` : '')),
      h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Share', 'Cum.', 'Command', 'CVEs'].map(t => h('th', {}, t)))),
        h('tbody', {}, cmds.slice(0, 15).map(c => h('tr', {},
          h('td', { class: 'mono' }, Math.round(c.share * 1000) / 10 + '%'),
          h('td', { class: 'mono faint' }, Math.round(c.cumulative * 100) + '%'),
          h('td', { class: 'mono', style: 'font-size:var(--t-2xs)', title: 'fixed in ' + c.fixed_versions.join(', ') }, c.command),
          h('td', {}, String(c.cves), c.kev_cves ? chip(c.kev_cves + ' KEV', 'kev') : null))))));
  }).catch(() => { box.innerHTML = ''; box.append(h('div', { class: 'faint' }, 'Fix-first plan unavailable.')); });
  return block('Fix-first plan', box);
}

/* ---- 4.11 Operations (SOC-manager view) ------------------------------ */
async function viewManager(root) {
  root.append(loading('Loading operations…'));
  const [ranking, incidents, stats] = await Promise.all([API.ranking(), API.incidents(), API.stats()]);
  root.innerHTML = '';
  const all = openTotals(ranking, stats), bands = all.bands;
  const open = incidents.filter(i => !/resolved|closed|remediated/i.test(i.status || ''));
  const breaches = incidents.filter(i => i.sla_breached);

  root.append(bento(
    tile({ span: 4, hero: true, title: 'Decision queue', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n ' + (bands.critical ? 'critical' : 'info') }, String(all.n)),
        h('div', {}, h('div', { class: 'hero-of' }, 'findings ranked'),
          h('div', { class: 'hero-sub' }, `${bands.critical} critical · ${bands.high} high`))),
      h('div', { style: 'margin-top:2px' }, riskBandBar(bands, all.n))),
    statTile(3, 'Open incidents', String(open.length), kpiDelta('mgr_open', open.length), `${incidents.length} total`, open.length ? 'warn' : 'ok'),
    statTile(3, 'SLA breaches', String(breaches.length), kpiDelta('mgr_sla', breaches.length), breaches.length ? 'attention required' : 'within SLA', breaches.length ? 'crit' : 'ok'),
    statTile(2, 'Assets', String(stats.assets ?? '—'), kpiDelta('mgr_assets', stats.assets || 0, 'up'), 'monitored', 'ok')));

  // analyst workload
  const byAssignee = {}; incidents.forEach(i => { const k = i.assignee || 'unassigned'; byAssignee[k] = byAssignee[k] || { open: 0, total: 0 }; byAssignee[k].total++; if (!/resolved|closed|remediated/i.test(i.status || '')) byAssignee[k].open++; });
  const workload = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Analyst workload')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Analyst', 'Open', 'Total'].map(t => h('th', {}, t)))),
      h('tbody', {}, Object.entries(byAssignee).map(([k, v]) => h('tr', {},
        h('td', {}, k === 'unassigned' ? h('span', { class: 'faint' }, 'unassigned') : eAsset(k)),
        h('td', { class: 'mono' }, String(v.open)), h('td', { class: 'mono' }, String(v.total))))))));

  // detection coverage by tool
  const byTool = all.by_tool;
  const maxT = Math.max(1, ...Object.values(byTool));
  const coverage = h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Open findings by tool'),
    h('div', { class: 'sfbars' }, Object.entries(byTool).sort((a, b) => b[1] - a[1]).map(([k, v]) =>
      h('div', { class: 'sfbar' }, h('div', { class: 'k' }, k),
        h('div', { class: 'tr' }, h('i', { class: 'pos', style: `left:0;width:${(v / maxT) * 100}%;background:var(--accent)` })),
        h('div', { class: 'c' }, String(v))))));
  root.append(h('div', { class: 'cols2 fade', style: 'align-items:start' }, workload, coverage));

  // SLA table
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'SLA tracking'),
    h('span', { class: 'spring', style: 'flex:1' }), csvBtn('Export', 'soc-sla.csv', () => [['case', 'title', 'severity', 'status', 'assignee', 'due', 'breached'],
      ...incidents.map(i => [i.id, i.title, i.severity, i.status, i.assignee || '', i.sla_due || '', i.sla_breached ? 'yes' : 'no'])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Case', 'Severity', 'Status', 'Owner', 'Due', 'SLA'].map(t => h('th', {}, t)))),
      h('tbody', {}, incidents.map(i => h('tr', {},
        h('td', {}, h('span', { class: 'mono' }, '#' + i.id), ' ', i.title),
        h('td', {}, severity(i.severity)), h('td', {}, chip(i.status, 'warn')),
        h('td', {}, i.assignee || h('span', { class: 'faint' }, 'unassigned')),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, (i.sla_due || '—').slice(0, 16).replace('T', ' ')),
        h('td', {}, i.sla_breached ? chip('breached', 'kev') : chip('on track', 'ok')))))))));
}

/* ---- 4.12 Settings (identity, integrations, retention, model loop) --- */
async function viewSettings(root) {
  root.append(loading('Loading settings…'));
  const [me, fb, dets, plat] = await Promise.all([API.whoami(), API.feedbackStats(), API.detections(), API.platform()]);
  root.innerHTML = '';

  // identity & access
  // the rules of app/auth_guard.py in words; an administrator cannot approve
  const ROLES = [['admin', 'People, agents, rules and the defense level. Can ask for and refuse containment, never approve it'],
    ['approver', 'One of the two people who say yes to containment. Can undo an action and stop the defense'],
    ['analyst', 'Triage, cases, investigations, hunts, and asking for containment'],
    ['viewer', 'Looks, changes nothing'],
    ['automation', 'n8n. Opens cases and asks for containment, cannot approve or change settings']];
  root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Who is signed in'),
    h('div', { class: 'kv' },
      h('div', { class: 'k' }, 'Signed in as'), h('div', {}, me.user ? eAsset(me.user) : h('span', { class: 'faint' }, 'nobody: sign-in is not required here')),
      h('div', { class: 'k' }, 'Role'), h('div', {}, me.role ? chip(me.role, 'consensus') : h('span', { class: 'faint' }, 'none')),
      h('div', { class: 'k' }, 'Email'), h('div', { class: 'mono' }, me.email || '—'),
      h('div', { class: 'k' }, 'Signed in through'), h('div', {}, me.sso || 'none'),
      ...(me.mfa == null ? [] : [h('div', { class: 'k' }, 'Second factor'), h('div', {}, me.mfa ? 'used' : 'not used')])),
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:var(--s-3)' }, h('button', { class: 'btn sm', onclick: () => go('account') }, 'Password and second factor'),
      me.role === 'admin' ? h('button', { class: 'btn sm', onclick: () => go('people') }, 'People and roles') : null),
    h('div', { class: 'sec-label', style: 'margin:18px 0 10px' }, 'Roles'),
    h('table', { class: 'tbl' }, h('tbody', {}, ROLES.map(([r, d]) => h('tr', {},
      h('td', {}, chip(r, me.role === r ? 'consensus' : '')), h('td', {}, d)))))));

  // integrations health
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Tools and what they last sent'),
    sensorsGrid(plat.tools)));

  // detection catalog
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Detection catalog'),
    h('span', { class: 'sub' }, '· sources & rules with hit counts'), h('span', { class: 'spring', style: 'flex:1' }),
    csvBtn('Export', 'soc-detections.csv', () => [['source_tool', 'domain', 'hits', 'kev_hits'], ...dets.map(d => [d.source_tool, d.domain, d.hits, d.kev_hits])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Source', 'Domain', 'Hits', 'KEV', 'Top risk'].map(t => h('th', {}, t)))),
      h('tbody', {}, dets.map(d => h('tr', {},
        h('td', {}, chip(d.source_tool, 'tool')), h('td', {}, d.domain),
        h('td', { class: 'mono' }, String(d.hits)), h('td', { class: 'mono' }, String(d.kev_hits || 0)),
        h('td', {}, d.top_risk_score ? h('span', { class: 'sc ' + band(d.top_risk_score), style: 'font-family:var(--mono)' }, n0(d.top_risk_score)) : '—'))))))));

  // model feedback loop
  root.append(h('div', { class: 'cols2 fade', style: 'margin-top:14px;align-items:start' },
    h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Analyst feedback loop'),
      h('div', { class: 'kv' },
        h('div', { class: 'k' }, 'Total labels'), h('div', { class: 'mono' }, String(fb.total ?? 0)),
        ...(fb.by_action || []).flatMap(x => [h('div', { class: 'k' }, x.action), h('div', { class: 'mono' }, String(x.n))])),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:10px' }, 'Folded into: ' + ((fb.incorporated_in_models || []).join(', ') || '—'))),
    h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'How long it is kept'),
      h('div', { class: 'kv' },
        ...(plat.keeping || []).flatMap(x => [h('div', { class: 'k' }, x.what), h('div', {}, x.how)])))));
}

/* ---- 4.13 Alerts inbox (topbar bell) -------------------------------- */
let ALERTS = [];
async function loadAlerts() {
  try { await API.notificationsRefresh(); } catch {}
  try { ALERTS = await API.notifications(); } catch { ALERTS = []; }
  const un = (ALERTS || []).filter(a => !a.acknowledged).length;
  const badge = $('#bell-badge');
  if (badge) { badge.textContent = String(un); badge.hidden = !un; }
}
function toggleAlerts() {
  const pop = $('#alerts-pop'); if (!pop) return;
  if (!pop.hidden) { pop.hidden = true; return; }
  renderAlerts(pop); pop.hidden = false;
}
function closeAlerts() { const p = $('#alerts-pop'); if (p) p.hidden = true; }
function renderAlerts(pop) {
  pop.innerHTML = '';
  pop.append(h('div', { class: 'ap-h' }, h('span', { style: 'font-weight:500' }, 'Alerts'), h('span', { class: 'spring', style: 'flex:1' }),
    h('span', { class: 'linklike', style: 'font-size:var(--t-2xs)', onclick: async () => { for (const a of (ALERTS || []).filter(x => !x.acknowledged)) { try { await API.ackNotification(a.id); } catch {} } await loadAlerts(); renderAlerts(pop); } }, 'Mark all read')));
  if (!ALERTS || !ALERTS.length) { pop.append(h('div', { class: 'empty', style: 'padding:var(--s-5)' }, 'No alerts.')); return; }
  ALERTS.slice(0, 14).forEach(a => pop.append(alertRow(a, pop)));
}
function alertRow(a, pop) {
  const sev = a.severity === 'critical' ? 'critical' : a.severity === 'high' ? 'high' : 'medium';
  return h('div', { class: 'ap-row' + (a.acknowledged ? ' ack' : ''), onclick: () => { closeAlerts(); if (a.ref_type === 'finding') openFinding(a.ref_id); else go('cases'); } },
    h('span', { class: 'gl s-' + sev, style: 'margin-top:5px;flex:none' }),
    h('div', { style: 'flex:1;min-width:0' }, h('div', { class: 'ap-t' }, a.title), h('div', { class: 'ap-b' }, a.body || ''),
      h('div', { class: 'faint mono', style: 'font-size:var(--t-3xs);margin-top:3px' }, ago(a.created_at))),
    a.acknowledged ? null : h('button', { class: 'btn sm', onclick: async (e) => { e.stopPropagation(); try { await API.ackNotification(a.id); } catch {} await loadAlerts(); renderAlerts(pop); } }, 'Ack'));
}

/* ---- threat attribution + knowledge graph (OpenCTI) ----------------- */
function intelGraphView(g) {
  const a = g.attribution || {};
  const chain = h('div', { class: 'wrap', style: 'gap:6px' });
  const parts = [['indicator', a.indicator, 'net'], ['technique', a.technique, 'code'],
    ['malware', a.malware, null], ['actor', a.actor, null], ['campaign', a.campaign, null]].filter(p => p[1]);
  parts.forEach((p, i) => { chain.append(p[2] ? entityChip(p[1], p[2]) : chip(p[1], 'attack')); if (i < parts.length - 1) chain.append(h('span', { class: 'faint', style: 'font-size:var(--t-xs)' }, '→')); });
  const nodes = h('div', { class: 'wrap', style: 'margin-top:6px' }, (g.nodes || []).map(n =>
    chip(`${n.type}: ${n.label}`, (n.type === 'actor' || n.type === 'malware') ? 'kev' : '')));
  return h('div', { class: 'stack', style: 'gap:var(--s-2)' },
    parts.length ? h('div', {}, h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:6px' }, 'Attribution chain'), chain) : null,
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, `${(g.nodes || []).length} entities · ${(g.edges || []).length} relations`), nodes);
}

/* ---- SOAR playbook runner (in the finding drawer) ------------------- */
function playbookRunner(f) {
  const box = h('div', { class: 'stack', style: 'gap:var(--s-2)' });
  const sel = h('select', {});
  API.playbooks().then(pbs => (pbs || []).forEach(p => sel.append(h('option', { value: p.id }, p.name)))).catch(() => {});
  const out = h('div', {});
  const run = h('button', { class: 'btn primary sm', onclick: async () => {
    if (!sel.value) return; run.disabled = true; run.textContent = 'Running…';
    const r = await API.runPlaybook(sel.value, { finding_id: f.id });
    out.innerHTML = '';
    out.append(h('div', { class: 'stack', style: 'gap:5px;margin-top:4px' }, (r.steps || []).map(s =>
      h('div', { class: 'row', style: 'gap:var(--s-2)' }, chip(s.ok ? '✓' : '✗', s.ok ? 'ok' : 'kev'),
        h('span', { class: 'mono', style: 'font-size:var(--t-2xs)' }, s.action), h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, s.detail || '')))));
    toast('Playbook run complete', true); run.disabled = false; run.textContent = 'Run playbook';
  } }, 'Run playbook');
  box.append(h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'Containment-safe automation; destructive steps only ever propose (two-person approval).'),
    h('div', { class: 'row', style: 'gap:var(--s-2)' }, sel, run), out);
  return box;
}

/* B2: how old is our intelligence, and what does that age cost? (ml/staleness.py) */
function intelAgePanel(f) {
  if (!f || !f.feeds) return h('div', {});
  const lag = f.forecast_lag_days;
  const years = Object.entries(f.cost || {});
  const costLine = lag == null ? 'No feed sync recorded yet.'
    : years.some(([, c]) => c.at_this_age == null)
      ? `Mirror is ${lag.toFixed(1)} days old: beyond the ${f.measured_up_to_days}-day range the replay measured.`
      : years.map(([y, c]) => `${y} replay: recall ${c.at_this_age.toFixed(3)} vs ${c.fresh.toFixed(3)} fresh (−${c.lost_points} pts; fresh EPSS ${c.fresh_epss_baseline.toFixed(3)})`).join(' · ');
  const tone = f.sample || f.partial ? 'warn' : lag == null ? '' : lag <= 7 ? 'ok' : lag <= 30 ? 'warn' : 'kev';
  return h('div', { class: 'panel fade', style: 'margin-top:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Intelligence age: the price of the air gap'),
      h('span', { class: 'sub' }, lag == null ? '' : `· forecast inputs ${lag.toFixed(1)} days old (oldest: ${f.oldest_forecast_feed})`),
      h('span', { class: 'spring', style: 'flex:1' }), lag == null ? null : chip(f.sample ? 'samples' : f.partial ? 'incomplete' : lag <= 7 ? 'weekly cadence' : lag <= 30 ? 'stale' : 'very stale', tone)),
    h('div', { class: 'pad', style: 'font-size:var(--t-xs)' }, f.sample ? 'These are the few sample rows that ship with VYREX, not the real lists: most vulnerabilities are not known here. Load the real ones with make feeds-sync FULL=1 on a machine with internet.'
      : f.partial ? `Only ${Number(f.cves).toLocaleString('en')} CVEs are loaded, the ones that changed lately. Older weaknesses have no severity here until the whole list is loaded once: make feeds-sync FULL=1.` : costLine),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Feed', 'Rows', 'Mode', 'Loaded here', 'Data from', 'Age'].map(t => h('th', {}, t)))),
      h('tbody', {}, f.feeds.map(r => h('tr', {},
        h('td', { class: 'mono' }, r.feed), h('td', { class: 'mono' }, String(r.rows ?? '—')), h('td', {}, chip(r.mode || '—', 'mono')),
        h('td', { class: 'mono faint' }, String(r.synced_at || '').slice(0, 16).replace('T', ' ')),
        h('td', { class: 'mono faint' }, r.mode === 'seed' ? 'samples' : String(r.as_of || r.synced_at || '').slice(0, 10)),
        h('td', { class: 'mono' }, r.age_days == null ? '—' : `${r.age_days.toFixed(1)} d`)))))),
    h('div', { class: 'faint pad', style: 'font-size:var(--t-2xs)' }, `${f.method}. ${f.note}.`));
}

/* ---- Blind spots (D3: predicted-but-blind) ---------------------------- */
const COVERAGE_TONE = { deployed: 'ok', available: 'warn', 'probe-only': 'intel', blind: 'kev' };
const COVERAGE_TEXT = {
  deployed: 'deployed rule',
  available: 'rule exists upstream, not deployed',
  'probe-only': 'probe only (rule queue)',
  blind: 'nothing references it',
};
async function viewBlindspots(root) {
  root.append(loading('Joining exposure, forecast and detection content…'));
  const out = await API.blindspots();
  root.innerHTML = '';
  if (!out || !out.available) {
    root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'sec-label' }, 'Predicted-but-blind'),
      h('p', { class: 'faint' }, (out && out.reason) || 'Detection content is not synced yet.')));
    return;
  }
  const s = out.summary, L = s.likely_by_coverage, A = s.all_by_coverage;
  root.append(bento(
    tile({ span: 4, hero: true, title: 'Likely to be exploited, no deployed rule', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n ' + (s.likely_without_deployed_rule ? 'crit' : 'info') }, String(s.likely_without_deployed_rule)),
        h('div', {}, h('div', { class: 'hero-of' }, `of ${s.likely} likely CVEs on our hosts`),
          h('div', { class: 'hero-sub' }, s.likely_definition))),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, s.headline)),
    tile({ span: 4, title: 'Likely CVEs by coverage', cls: 'fade' },
      donut([
        { label: 'Deployed rule', value: L.deployed, color: 'var(--success)' },
        { label: 'Available upstream', value: L.available, color: 'var(--warning)' },
        { label: 'Probe only', value: L['probe-only'], color: 'var(--accent)' },
        { label: 'Blind', value: L.blind, color: 'var(--critical)' }],
        { centerValue: String(s.likely), centerLabel: 'likely', size: 140 })),
    statTile(2, 'Rule queue', String(s.d2_queue), null, 'probe, no rule'),
    statTile(2, 'All CVEs on hosts', String(s.cves_on_hosts), null, `${A.blind} blind · ${A.deployed} covered`)));
  animateCounts(root);
  const rows = out.cves || [];
  const body = h('tbody', {}, rows.map(r => h('tr', { class: r.likely ? '' : 'dim' },
    h('td', {}, h('span', { class: 'mono', role: 'button', tabindex: '0', style: 'cursor:pointer',
      onclick: () => { STATE.q = r.cve_id; go('search'); } }, r.cve_id)),
    h('td', { class: 'mono' }, String(r.hosts)),
    h('td', { class: 'mono' }, r.kev ? chip('KEV', 'kev') : (r.forecast_pct == null ? '—' : `top ${Math.max(0.01, (1 - r.forecast_pct) * 100).toFixed(2)}%`)),
    h('td', {}, chip(COVERAGE_TEXT[r.coverage] || r.coverage, COVERAGE_TONE[r.coverage] || ''),
      r.generated_approved ? chip('generated rule approved', 'ok') : r.generated_offered ? chip('verified rule offered', 'warn') : null),
    h('td', { class: 'mono faint', style: 'font-size:var(--t-3xs);max-width:340px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis',
      title: (r.refs || []).join('\n') }, (r.refs || []).join(' · ') || (r.disabled_rules ? `${r.disabled_rules} rule(s) shipped disabled` : '—')))));
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'CVEs on our hosts: forecast vs detection'), h('span', { class: 'sub' }, `· ${rows.length} shown`),
      h('span', { class: 'spring', style: 'flex:1' }),
      csvBtn('CSV', 'vyrex-blindspots.csv', () => [['cve_id', 'hosts', 'kev', 'forecast_pct', 'coverage', 'deployed_rules', 'upstream_rules', 'probes'],
        ...rows.map(r => [r.cve_id, r.hosts, r.kev, r.forecast_pct, r.coverage, r.deployed_rules, r.upstream_rules, r.probes])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['CVE', 'Hosts', 'Likelihood', 'Detection coverage', 'Content referencing it'].map(t => h('th', {}, t)))),
      body)),
    h('div', { class: 'faint pad', style: 'font-size:var(--t-2xs)' },
      s.limit + (out.synced ? ` Detection content from ${String(out.synced.synced_at).slice(0, 16).replace('T', ' ')} (${out.synced.mode}).` : ''))));
}

/* D2: rules compiled from Nuclei templates, verified by the harness, deployed only after two approvals */
async function generatedRulesPanel() {
  const rows = await API.generatedRules();
  const wrap = h('div', { class: 'panel fade', style: 'margin-top:14px' });
  const counts = { offered: 0, approved: 0, rejected: 0 };
  (rows || []).forEach(r => { counts[r.status] = (counts[r.status] || 0) + 1; });
  const act = (fn, sid, label) => h('button', { class: 'btn', onclick: async () => {
    try { const r = await fn(sid); toast(r && r.status === 'approved' ? 'Second approval: rule approved for deployment' : label, true); go('detections'); }
    catch (e) { toast(String(e.message || e), false); }
  } }, label);
  wrap.append(h('div', { class: 'panel-h' }, h('h2', {}, 'Generated rules (Nuclei → Suricata)'),
    h('span', { class: 'sub' }, `· ${counts.offered} offered · ${counts.approved} approved · ${counts.rejected} rejected`)),
    h('div', { class: 'faint pad', style: 'font-size:var(--t-2xs)' },
      'Each rule fired on its own template\'s traffic and stayed silent on the benign captures. Deployment needs two different analysts; the importer cannot approve. `make deploy-generated-rules` then writes the approved set where Suricata loads it.'),
    rows && rows.length ? h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['CVE', 'Verified by', 'Rule', 'Approvals', 'Status', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.slice(0, 200).map(r => h('tr', { class: r.status === 'rejected' ? 'dim' : '' },
        h('td', {}, eCode(r.cve_id)),
        h('td', {}, chip(((r.verification || {}).fired_by) || 'harness', 'mono')),
        h('td', { class: 'mono faint', style: 'font-size:var(--t-3xs);max-width:420px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis', title: r.rule }, r.rule),
        h('td', { class: 'mono' }, String((r.approvals || []).filter(a => a.approver).length) + '/2'),
        h('td', {}, chip(r.status, r.status === 'approved' ? 'ok' : r.status === 'rejected' ? 'kev' : 'warn')),
        h('td', {}, r.status === 'offered' ? h('div', { class: 'row', style: 'gap:6px' },
          act(API.approveGenerated, r.sid, 'Approve'), act(API.rejectGenerated, r.sid, 'Reject')) : null)))))) :
      h('div', { class: 'faint pad' }, 'No generated rules offered yet (make d2-verify && make d2-offer).'));
  return wrap;
}

/* ---- 4.20 Coverage (ATT&CK matrix + posture trend) ------------------ */
const COV = { seen: ['seen here', 'A detector reported this technique on a machine here.'],
  blind: ['possible, nobody watches', 'An open weakness here could be used this way, and no running rule names the technique.'],
  possible: ['possible, watched', 'An open weakness here could be used this way. A running rule names the technique.'],
  watched: ['watched', 'A running rule names this technique. Nothing was seen.'] };
async function viewCoverage(root) {
  root.append(loading('Loading coverage…'));
  const [cov, trends] = await Promise.all([API.attackCoverage(), API.postureTrends()]);
  const all = cov.techniques || [], names = cov.tactic_names || {};
  root.innerHTML = '';
  if (!cov.detector_running) root.append(h('div', { class: 'callout fade', style: 'margin-bottom:14px' }, `Nothing is watched right now: ${cov.why_not || 'the detector is not running'}. What was seen before is still shown.`));
  root.append(bento(
    statTile(3, 'Watched', String(cov.watched || 0), null, `of ${cov.of || 0} techniques, by ${cov.rules || 0} running rules`),
    statTile(3, 'Seen here', String(cov.seen || 0), null, 'reported by a detector', cov.seen ? 'warn' : ''),
    statTile(3, 'Possible here', String(cov.possible || 0), null, 'an open weakness allows it'),
    statTile(3, 'Possible, nobody watches', String(cov.blind || 0), null, 'write a rule for these first', cov.blind ? 'crit' : '')));
  animateCounts(root);
  let show = 'here';
  const box = h('div', {}), detail = h('div', {});
  const buttons = h('div', { class: 'row', style: 'gap:8px' });
  const draw = () => {
    buttons.innerHTML = ''; box.innerHTML = ''; detail.innerHTML = '';
    [['here', 'What concerns this site'], ['all', 'Everything watched']].forEach(([k, t]) => buttons.append(h('button', { class: 'btn sm' + (show === k ? ' primary' : ''), onclick: () => { show = k; draw(); } }, t)));
    const list = all.filter(t => show === 'all' || t.state !== 'watched');
    const cols = (cov.tactics || []).filter(k => list.some(t => t.tactic === k));
    if (!list.length) { box.append(h('div', { class: 'faint', style: 'font-size:var(--t-sm)' }, 'No technique was seen here and no open weakness points to one.')); return; }
    box.append(h('div', { class: 'attackmx' }, cols.map(k => h('div', { class: 'attcol' }, h('div', { class: 'atth' }, names[k] || String(k).replace(/-/g, ' ')),
      list.filter(t => t.tactic === k).map(t => attCell(t, () => { detail.innerHTML = ''; detail.append(attDetail(t)); detail.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }))))));
  };
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'margin-bottom:var(--s-3);gap:12px;flex-wrap:wrap' }, h('div', { class: 'sec-label' }, 'Techniques by tactic'), buttons, h('span', { class: 'spring', style: 'flex:1' }),
      Object.entries(COV).map(([k, [t, tip]]) => h('span', { class: 'attkey', title: tip }, h('i', { class: 'st-' + k }), t))),
    box, detail,
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-3)' }, `${cov.method || ''} ATT&CK ${cov.attack_version || ''}. ${cov.notice || ''}`)));
  draw();
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'row', style: 'margin-bottom:var(--s-3)' },
    h('div', { class: 'sec-label' }, 'Risk posture trend'), h('span', { class: 'spring', style: 'flex:1' }),
    h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, (trends || []).length === 1 ? '1 day' : `${(trends || []).length} days`)),
    trendChart(trends)));
}
function attCell(t, onclick) {
  const what = t.state === 'watched' ? `${t.rules} rule${t.rules === 1 ? '' : 's'}`
    : [t.seen ? `seen ${t.seen}x` : null, t.possible ? `${t.possible} weakness${t.possible === 1 ? '' : 'es'}` : null, t.rules ? `${t.rules} rule${t.rules === 1 ? '' : 's'}` : 'no rule'].filter(Boolean).join(' · ');
  return h('div', { class: 'attcell st-' + t.state, tabindex: '0', role: 'button', title: `${t.technique} ${t.name}: ${(COV[t.state] || [''])[0]}`, onclick, onkeydown: e => { if (e.key === 'Enter') onclick(); } },
    h('div', { class: 'tn' }, t.technique), h('div', { class: 'td' }, t.name), h('div', { class: 'tm' }, what));
}
function attDetail(t) {
  return h('div', { class: 'attdetail' },
    h('div', { class: 'row', style: 'gap:10px;flex-wrap:wrap' }, h('b', {}, `${t.technique} ${t.name}`), chip((COV[t.state] || [t.state])[0], t.state === 'blind' ? 'kev' : t.state === 'seen' ? 'warn' : t.state === 'watched' ? 'ok' : ''),
      h('span', { class: 'spring', style: 'flex:1' }),
      t.findings ? h('button', { class: 'btn sm', onclick: () => { STATE.q = ((t.filed_as || [])[0] || t.technique).split('.')[0]; go('search'); } }, `Show ${t.findings} finding${t.findings === 1 ? '' : 's'}`) : null,
      t.rules ? null : h('button', { class: 'btn sm primary', onclick: () => go('detections') }, 'Write a rule')),
    h('div', { style: 'font-size:var(--t-sm);margin-top:6px' }, (COV[t.state] || ['', ''])[1], t.hosts ? ` On ${t.hosts} machine${t.hosts === 1 ? '' : 's'}, from ${(t.tools || []).join(', ')}.` : ''),
    (t.rule_names || []).length ? h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:6px' }, `Rules: ${t.rule_names.join('; ')}${t.rules > t.rule_names.length ? ` and ${t.rules - t.rule_names.length} more` : ''}.`) : null);
}
function trendChart(series) {
  series = series || [];
  if (series.length < 2) return h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, series.length === 1 ? 'One snapshot so far — the trend builds as daily snapshots accumulate.' : 'No snapshots yet.');
  const W = 900, H = 120, pad = 8;
  const xs = series.map((_, i) => pad + i * ((W - 2 * pad) / (series.length - 1)));
  const vals = series.map(s => +s.avg_risk || 0);
  const max = Math.max(10, ...vals), min = Math.min(...vals, 0);
  const y = v => H - pad - ((v - min) / ((max - min) || 1)) * (H - 2 * pad);
  const pts = series.map((s, i) => `${xs[i].toFixed(1)},${y(vals[i]).toFixed(1)}`).join(' ');
  const area = `M${xs[0]},${H - pad} L${pts.split(' ').join(' L')} L${xs[xs.length - 1]},${H - pad} Z`;
  const dots = series.map((s, i) => `<circle cx="${xs[i].toFixed(1)}" cy="${y(vals[i]).toFixed(1)}" r="2.5" fill="var(--accent-text)"/>`).join('');
  const wrap = h('div', {});
  wrap.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="width:100%;height:140px">`
    + `<path d="${area}" fill="var(--accent-soft)"/>`
    + `<polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="1.6" vector-effect="non-scaling-stroke"/>`
    + dots + `</svg>`;
  const labels = h('div', { class: 'trendx' }, series.map(s => h('span', {}, s.snap_date.slice(5))));
  const latest = series[series.length - 1];
  const legend = h('div', { class: 'row', style: 'gap:14px;margin-top:var(--s-2);font-size:var(--t-xs)' },
    h('span', { class: 'faint' }, 'avg composite risk · latest'), h('span', { class: 'mono' }, n1(latest.avg_risk)),
    h('span', { class: 'faint' }, '· KEV'), h('span', { class: 'mono' }, String(latest.kev)),
    h('span', { class: 'faint' }, '· compliance'), h('span', { class: 'mono' }, latest.compliance_pct + '%'));
  return h('div', {}, wrap, labels, legend);
}

/* ---- 4.19 Reports Center -------------------------------------------- */
async function viewReports(root) {
  root.append(loading('Loading reports…'));
  const list = await API.reports();
  root.innerHTML = '';
  const gen = async (type) => { const r = await API.generateReport(type); toast(`${type} report generated`, true); go('reports'); openReport(r.id, r); };
  root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Generate a report'),
    h('div', { class: 'row', style: 'gap:10px;flex-wrap:wrap' },
      h('button', { class: 'btn primary', onclick: () => gen('posture') }, 'Security posture'),
      h('button', { class: 'btn', onclick: () => gen('compliance') }, 'Compliance'),
      h('button', { class: 'btn', onclick: () => gen('executive') }, 'Executive summary')),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' }, 'Computed from live data, stored as a reproducible snapshot; open one to export PDF/CSV.')));
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Generated reports'), h('span', { class: 'sub' }, `· ${(list || []).length}`)),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Report', 'Type', 'By', 'When'].map(t => h('th', {}, t)))),
      h('tbody', {}, (list || []).length ? list.map(r => h('tr', { tabindex: '0', onclick: () => openReport(r.id), onkeydown: e => { if (e.key === 'Enter') openReport(r.id); } },
        h('td', {}, r.title), h('td', {}, chip(r.type, r.type === 'executive' ? 'consensus' : 'mono')), h('td', {}, r.generated_by || '—'), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(r.created_at))))
        : [h('tr', {}, h('td', { colspan: '4', class: 'faint', style: 'padding:18px;text-align:center' }, 'No reports yet — generate one above.'))])))));
}
async function openReport(id, preloaded) {
  const inner = $('#drawer-inner'); $('#scrim').classList.add('show'); $('#drawer').classList.add('show');
  inner.innerHTML = ''; inner.append(loading('Loading report…'));
  const r = preloaded && preloaded.content ? preloaded : await API.report(id);
  const c = r.content || {};
  inner.innerHTML = '';
  inner.append(h('div', { class: 'drawer-h' }, h('div', {}, h('div', { class: 'wrap', style: 'margin-bottom:9px' }, chip(r.type || 'report', 'consensus')),
    h('div', { style: 'font-size:17px;font-weight:600' }, r.title || ('Report #' + id))),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
  const b = h('div', { class: 'drawer-b', id: 'report-body' }); inner.append(b);

  if (c.kpis) {
    const k = c.kpis;
    b.append(block('Posture', h('div', { class: 'kpis', style: 'grid-template-columns:repeat(2,1fr)' },
      kpiCard('Open findings', String(k.open_findings ?? '—'), `${k.critical || 0} critical · ${k.high || 0} high`, k.critical ? 'crit' : 'ok'),
      kpiCard('KEV-listed', String(k.kev ?? '—'), `${k.exploit_available || 0} with exploits`, k.kev ? 'warn' : 'ok'),
      kpiCard('Avg composite risk', String(k.avg_risk ?? '—'), 'across findings', ''),
      kpiCard('Assets', String(k.assets ?? '—'), 'monitored', ''))));
  }
  if (c.posture_score != null) b.append(block('Executive metrics', h('div', { class: 'kv' },
    h('div', { class: 'k' }, 'Posture score'), h('div', { class: 'mono' }, String(c.posture_score)),
    h('div', { class: 'k' }, 'Compliance'), h('div', { class: 'mono' }, (c.compliance_score ?? '—') + '%'),
    h('div', { class: 'k' }, 'Open incidents'), h('div', { class: 'mono' }, String(c.open_incidents ?? 0)),
    h('div', { class: 'k' }, 'SLA breaches'), h('div', { class: 'mono' }, String(c.sla_breaches ?? 0)))));
  if (c.summary) b.append(block('Compliance', h('div', { class: 'kv' },
    h('div', { class: 'k' }, 'Score'), h('div', { class: 'mono' }, (c.summary.score_pct ?? '—') + '%'),
    h('div', { class: 'k' }, 'Pass'), h('div', { class: 'mono' }, String(c.summary.pass ?? 0)),
    h('div', { class: 'k' }, 'Fail'), h('div', { class: 'mono' }, String(c.summary.fail ?? 0)),
    h('div', { class: 'k' }, 'Evidence chain'), h('div', {}, chip((c.evidence_chain && c.evidence_chain.ok) ? 'intact ✓' : 'check', (c.evidence_chain && c.evidence_chain.ok) ? 'ok' : 'warn')))));
  const tr = c.top_risks || [];
  if (tr.length) b.append(block('Top risks', h('div', {}, tr.map(x => h('div', { class: 'evrow' },
    h('span', { class: 'sc ' + band(x.risk) }, n0(x.risk)), h('span', { style: 'flex:1;min-width:0' }, x.title),
    eAsset(x.asset_id), x.kev ? chip('KEV', 'kev') : null)))));
  const bt = c.by_tool || [];
  if (bt.length) { const max = Math.max(1, ...bt.map(t => t.n));
    b.append(block('Detections by tool', h('div', { class: 'sfbars' }, bt.map(t =>
      h('div', { class: 'sfbar' }, h('div', { class: 'k' }, t.tool),
        h('div', { class: 'tr' }, h('i', { class: 'pos', style: `left:0;width:${(t.n / max) * 100}%;background:var(--accent)` })),
        h('div', { class: 'c' }, String(t.n))))))); }

  b.append(h('div', { class: 'row noprint', style: 'gap:var(--s-2);margin-top:6px' }, pdfBtn('Export PDF'),
    csvBtn('Export CSV', `vyrex-${r.type || 'report'}.csv`, () => [['metric', 'value'],
      ...Object.entries(c.kpis || {}).map(([k2, v]) => [k2, v]), ...(c.top_risks || []).map(x => ['top_risk', `${x.title} (${x.risk})`])])));
}

/* ---- 4.18 Global search results ------------------------------------- */
async function viewSearch(root) {
  const q = STATE.q || '';
  root.innerHTML = '';
  if (!q.trim()) { root.append(emptyState('Search across findings, assets, CVEs & IOCs', 'Type a query in the top search bar and press Enter — or press / to focus it.', 'hunt')); return; }
  root.append(loading(`Searching "${q}"…`));
  const r = await API.search(q);
  root.innerHTML = '';
  const T = r.totals || {}, times = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  root.append(h('div', { class: 'panel-h', style: 'border:none;padding:0 2px 14px' }, h('h2', {}, `Results for "${q}"`), h('span', { class: 'sub' }, `· ${times(r.total, 'match').replace('matchs', 'matches')}`),
    r.events ? h('button', { class: 'btn sm', style: 'margin-left:auto', onclick: () => { STATE.huntQ = `"${q}"`; go('hunt'); } }, `${times(r.events, 'event')} in the last 30 days`)
      : h('span', { class: 'sub', style: 'margin-left:auto' }, r.events === 0 ? 'no event of the last 30 days contains it' : r.events === null ? 'the event store did not answer' : '')));
  const sect = (title, rows, render, key) => rows && rows.length ? h('div', { class: 'panel fade', style: 'margin-bottom:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, title), h('span', { class: 'sub' }, T[key] > rows.length ? `· the first ${rows.length} of ${T[key]}` : `· ${rows.length}`)),
    h('div', {}, rows.map(render))) : null;
  [
    sect('Findings', r.findings, f => h('div', { class: 'orow', tabindex: '0', onclick: () => openFinding(f.id), onkeydown: e => { if (e.key === 'Enter') openFinding(f.id); } },
      h('div', { class: 'sc ' + band(f.risk_score) }, n0(f.risk_score)),
      h('div', { style: 'flex:1;min-width:0' }, h('div', { class: 'tt' }, f.title),
        h('div', { class: 'wrap', style: 'margin-top:5px' }, severity(f.severity), eAsset(f.asset_id), f.cve_id ? eCode(f.cve_id) : null, f.kev ? chip('KEV', 'kev') : null, f.attack ? chip(f.attack, 'attack') : null, f.triage_status && f.triage_status !== 'open' ? chip(f.triage_status.replace(/_/g, ' '), 'mono') : null))), 'findings'),
    sect('Cases', r.cases, c => h('div', { class: 'orow', tabindex: '0', onclick: () => openCase(c), onkeydown: e => { if (e.key === 'Enter') openCase(c); } },
      h('div', { style: 'flex:1;min-width:0' }, h('div', { class: 'tt' }, `#${c.id} ${c.title}`), h('div', { class: 'wrap', style: 'margin-top:5px' }, severity(c.severity), chip(String(c.status).replace(/_/g, ' '), 'mono'), h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, ago(c.created_at))))), 'cases'),
    sect('Assets', r.assets, a => h('div', { class: 'orow', tabindex: '0', onclick: () => openAsset(a.host_id), onkeydown: e => { if (e.key === 'Enter') openAsset(a.host_id); } },
      h('span', { html: ic('assets'), style: 'width:18px;height:18px;color:var(--muted)' }),
      h('div', { style: 'flex:1' }, h('div', { class: 'tt' }, a.hostname || a.host_id),
        h('div', { class: 'wrap', style: 'margin-top:5px' }, chip(a.os || '—', 'mono'), a.ip ? eNet(a.ip) : null, a.exposure ? chip(a.exposure, a.exposure === 'internet' ? 'warn' : '') : null))), 'assets'),
    sect('CVEs', r.cves, c => h('div', { class: 'orow', tabindex: '0', onclick: () => openCve(c.cve_id), onkeydown: e => { if (e.key === 'Enter') openCve(c.cve_id); } },
      h('div', { style: 'flex:1' }, h('div', { class: 'wrap' }, eCode(c.cve_id), c.cwe ? chip(c.cwe, 'mono') : null, c.kev ? chip('KEV', 'kev') : null, c.cvss_score ? chip('CVSS ' + n1(c.cvss_score), '') : null, h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, c.occurrences ? `${c.occurrences} finding${c.occurrences === 1 ? '' : 's'} here` : 'in the catalogue, not found on a machine here')))), 'cves'),
    sect('Indicators', r.iocs, i => h('div', { class: 'orow', tabindex: '0', onclick: () => openIp(i.indicator), onkeydown: e => { if (e.key === 'Enter') openIp(i.indicator); } },
      h('div', { style: 'flex:1' }, h('div', { class: 'wrap' }, eNet(i.indicator), chip(i.type || 'ioc', 'mono'), i.source ? chip(`on the ${i.source}`, 'mono') : null, i.sightings ? h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, `seen ${i.sightings} time${i.sightings === 1 ? '' : 's'}`) : null))), 'iocs'),
  ].filter(Boolean).forEach(s => root.append(s));
  if (!r.total) root.append(h('div', { class: 'empty' }, 'No matches.'));
}

/* A case found by the search: the drawer needs the whole row and its actions. */
async function openCase(c) {
  const [l, acts] = await Promise.all([API.incidents().catch(() => []), API.actions().catch(() => [])]);
  openIncident(l.find(x => x.id === c.id) || c, acts);
}

/* ---- CVE entity page (drawer) --------------------------------------- */
async function openCve(cveId) {
  const inner = $('#drawer-inner'); $('#scrim').classList.add('show'); $('#drawer').classList.add('show');
  inner.innerHTML = ''; inner.append(loading('Loading CVE…'));
  const d = await API.entityCve(cveId); const m = d.meta || {};
  inner.innerHTML = '';
  inner.append(h('div', { class: 'drawer-h' }, h('div', {}, h('div', { class: 'wrap', style: 'margin-bottom:9px' },
    m.cvss_severity ? severity(m.cvss_severity) : null, d.kev ? chip('KEV', 'kev') : null, (d.exploits || []).length ? chip('exploit', 'exploit') : null),
    h('div', { style: 'font-size:var(--t-lg);font-weight:600' }, cveId),
    h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `${(d.affected_assets || []).length} affected asset(s) · ${(d.findings || []).length} finding(s)`)),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
  const b = h('div', { class: 'drawer-b' }); inner.append(b);
  cveFacts(d).forEach(x => b.append(x));
}

/* ---- IP / indicator entity page (drawer) ---------------------------- */
async function openIp(ip) {
  const inner = $('#drawer-inner'); $('#scrim').classList.add('show'); $('#drawer').classList.add('show');
  inner.innerHTML = ''; inner.append(loading('Loading indicator…'));
  const d = await API.entityIp(ip);
  inner.innerHTML = '';
  inner.append(h('div', { class: 'drawer-h' }, h('div', {}, h('div', { class: 'wrap', style: 'margin-bottom:9px' }, chip('indicator', 'mono'), (d.findings || []).length ? chip('active', 'kev') : null),
    h('div', { style: 'font-size:var(--t-lg);font-weight:600;font-family:var(--mono)' }, ip),
    h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `${(d.sightings || []).length} sighting(s) · ${(d.findings || []).length} finding(s)`)),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
  const b = h('div', { class: 'drawer-b' }); inner.append(b);
  b.append(block(`Sightings (${(d.sightings || []).length})`, (d.sightings || []).length
    ? h('div', {}, d.sightings.map(s => h('div', { class: 'cf' }, h('span', {}, eAsset(s.asset_id || '—'), ` · ${s.source || ''}`), h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, ago(s.seen_at)))))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No sightings recorded.')));
  b.append(block(`Findings (${(d.findings || []).length})`, (d.findings || []).length
    ? h('div', {}, d.findings.map(f => h('div', { class: 'evrow', tabindex: '0', onclick: () => openFinding(f.id), onkeydown: e => { if (e.key === 'Enter') openFinding(f.id); } },
        h('span', { class: 'sc ' + band(f.risk_score) }, n0(f.risk_score)), h('span', { style: 'flex:1;min-width:0' }, f.title), f.attack ? chip(f.attack, 'attack') : null)))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No findings reference this indicator.')));
}

/* ---- 4.17 Threat Intelligence Center (attribution + IOC sightings + fusion clusters) -- */
async function viewIntel(root) {
  root.append(loading('Loading threat intelligence…'));
  const [attr, sight, clusters] = await Promise.all([API.attribution(), API.sightings(), API.clusters()]);
  root.innerHTML = '';
  const actors = attr.actors || [], malware = attr.malware || [];
  root.append(bento(
    statTile(3, 'Threat actors', String(actors.length), null, actors[0] ? 'top: ' + actors[0].name : 'the feed names none', actors.length ? 'crit' : 'ok'),
    statTile(3, 'Malware families', String(malware.length), null, malware[0] ? 'top: ' + malware[0].name : 'none seen', malware.length ? 'warn' : 'ok'),
    statTile(3, 'IOC sightings', String((sight || []).length), kpiDelta('intel_ioc', (sight || []).length, 'up'), 'observed indicators', (sight || []).length ? 'warn' : 'ok'),
    statTile(3, 'Fusion clusters', String((clusters || []).length), null, 'multi-tool corroboration', 'ok')));

  const actorsTbl = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Threat actors'), h('span', { class: 'sub' }, '· by attributed findings')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Actor', 'Findings'].map(t => h('th', {}, t)))),
      h('tbody', {}, actors.length ? actors.map(a => h('tr', {}, h('td', {}, chip(a.name, 'kev')), h('td', { class: 'mono' }, String(a.findings))))
        : [h('tr', {}, h('td', { colspan: '2', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No indicator seen here names an actor. VYREX does not guess one.'))]))));
  const malTbl = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Malware'), h('span', { class: 'sub' }, '· families seen')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Malware', 'Findings'].map(t => h('th', {}, t)))),
      h('tbody', {}, malware.length ? malware.map(m => h('tr', {}, h('td', {}, chip(m.name, 'warn')), h('td', { class: 'mono' }, String(m.findings))))
        : [h('tr', {}, h('td', { colspan: '2', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No malware seen.'))]))));
  root.append(h('div', { class: 'cols2 fade', style: 'align-items:start' }, actorsTbl, malTbl));

  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Fusion clusters'), h('span', { class: 'sub' }, '· issues independent tools corroborate')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Severity', 'Title', 'Asset', 'Tools', 'Top risk', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, (clusters || []).length ? clusters.map(c => h('tr', { tabindex: '0', onclick: () => openFinding(c.primary_id), onkeydown: e => { if (e.key === 'Enter') openFinding(c.primary_id); } },
        h('td', {}, severity(c.severity)),
        h('td', {}, c.title),
        h('td', {}, eAsset(c.asset_id)),
        h('td', {}, h('div', { class: 'wrap', style: 'gap:4px' }, (c.tools || []).map(t => chip(t, 'mono')), chip((c.n_tools || 0) + ' agree', 'consensus'))),
        h('td', {}, h('span', { class: 'sc ' + band(c.top_risk_score), style: 'font-family:var(--mono)' }, n0(c.top_risk_score))),
        h('td', {}, h('span', { class: 'linklike', style: 'font-size:var(--t-2xs)' }, 'investigate ›'))))
        : [h('tr', {}, h('td', { colspan: '6', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No multi-tool clusters yet.'))])))));

  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'IOC sightings'), h('span', { class: 'sub' }, '· where indicators were observed'),
    h('span', { class: 'spring', style: 'flex:1' }), csvBtn('CSV', 'vyrex-sightings.csv', () => [['indicator', 'type', 'asset', 'source', 'seen'], ...(sight || []).map(s => [s.indicator, s.type || '', s.asset_id || '', s.source || '', s.seen_at])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Indicator', 'Type', 'Asset', 'Source', 'Seen'].map(t => h('th', {}, t)))),
      h('tbody', {}, (sight || []).length ? sight.map(s => h('tr', {},
        h('td', {}, eNet(s.indicator)),
        h('td', { class: 'mono' }, s.type || '—'),
        h('td', {}, s.asset_id ? eAsset(s.asset_id) : '—'),
        h('td', {}, chip(s.source || '—', 'mono')),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(s.seen_at))))
        : [h('tr', {}, h('td', { colspan: '5', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No sightings recorded.'))])))));
}

/* ---- 4.14 Dashboards (embedded Grafana) ----------------------------- */
async function viewDashboards(root) {
  root.innerHTML = '';
  const base = location.protocol + '//' + location.hostname + ':' + (window.GRAFANA_PORT || 3000);
  const DASH = [
    ['SOC overview', '/d/soc-overview', 'findings, risk bands & compliance — from PostgreSQL'],
    ['API metrics', '/d/soc-api-metrics', 'request rate, latency & errors — from Prometheus'],
  ];
  root.append(h('div', { class: 'panel pad fade' },
    h('div', { class: 'row', style: 'margin-bottom:var(--s-3)' }, h('div', { class: 'sec-label' }, 'Grafana dashboards'),
      h('span', { class: 'spring', style: 'flex:1' }),
      h('a', { class: 'btn sm', href: base, target: '_blank', rel: 'noopener', html: ic('hunt') + '<span style="margin-left:6px">Open Grafana</span>' })),
    h('div', { class: 'dashgrid' }, DASH.map(([t, p, d]) => h('a', { class: 'dashcard', href: base + p, target: '_blank', rel: 'noopener' },
      h('div', { class: 'dt' }, t), h('div', { class: 'dd' }, d), h('div', { class: 'linklike', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' }, 'Open ›'))))));
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Embedded preview'), h('span', { class: 'sub' }, '· live Grafana — needs GF_SECURITY_ALLOW_EMBEDDING')),
    h('iframe', { class: 'gframe', src: base + '/d/soc-overview?theme=dark&kiosk', loading: 'lazy', referrerpolicy: 'no-referrer' })));
}

/* ---- AI Analyst (agentic, self-hosted LLM) -------------------------- */
async function viewAgent(root) {
  root.append(skPanel(['70%', '50%']));
  const s = await API.agentStatus();
  root.innerHTML = '';
  const ready = s.reachable && s.model_ready;
  root.append(h('div', { class: 'panel pad fade' },
    h('div', { class: 'row', style: 'gap:var(--s-3);align-items:flex-start' },
      h('span', { html: ic('model'), style: 'width:24px;height:24px;color:var(--accent);flex:none' }),
      h('div', { style: 'flex:1;min-width:0' },
        h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('div', { style: 'font-weight:560;font-size:var(--t-md)' }, 'AI analyst'),
          h('span', { class: 'live ' + (ready ? 'live' : 'demo') }, h('span', { class: 'dot' }), ready ? 'LLM ready' : (s.reachable ? 'model not pulled' : 'LLM offline'))),
        h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:2px;line-height:var(--lh-base)' },
          'Queues a full investigation for each of the highest-risk open findings that has no recent report. The model (' + (s.model || 'self-hosted') + ') runs on this site, must cite evidence, and only proposes. Containment still needs two people.')),
      h('button', { class: 'btn primary', disabled: ready ? null : 'disabled', onclick: run, html: ic('model') + '<span style="margin-left:6px">Run AI triage</span>' })),
    !ready ? h('div', { class: 'callout', style: 'margin-top:var(--s-3)' }, 'Self-hosted LLM not ready. Pull the model once: ',
      h('span', { class: 'mono', style: 'font-size:var(--t-2xs)' }, 'docker exec vyrex-ollama ollama pull ' + (s.model || 'llama3.2:3b'))) : null));
  const out = h('div', { id: 'agent-out' }); root.append(out);
  const runs = await API.agentRuns().catch(() => []);
  const runsBox = h('div', {}); if ((runs || []).length) runsBox.append(agentRunsPanel(runs)); root.append(runsBox);

  async function run() {
    out.innerHTML = ''; out.append(loading('Queueing investigations…'));
    const r = await API.triageQueue(8).catch(e => ({ error: e.message || 'request failed' }));
    out.innerHTML = '';
    out.append(r.error || r.simulated
      ? h('div', { class: 'callout', style: 'margin-top:14px' }, r.error || 'No live API: nothing was queued.')
      : triageQueuedPanel(r));
  }
}
function triageQueuedPanel(r) {
  const q = r.queued || [];
  return h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' }, h('div', { style: 'font-weight:560' }, 'Queued'),
      chip(q.length + ' investigations', 'mono'), r.left_for_later ? chip(r.left_for_later + ' left for later', 'warn') : null,
      h('span', { style: 'flex:1' }), h('button', { class: 'btn sm', onclick: () => go('investigations') }, 'Open investigations')),
    r.stopped_by ? h('div', { class: 'callout', style: 'margin-top:var(--s-2)' }, r.stopped_by) : null,
    q.length ? h('div', { style: 'overflow-x:auto;margin-top:var(--s-3)' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Finding', 'Asset', 'Severity', 'Risk'].map(t => h('th', {}, t)))),
      h('tbody', {}, q.map(f => h('tr', { onclick: () => openFinding(f.id) },
        h('td', {}, f.title || ('#' + f.id)), h('td', { class: 'mono' }, f.asset_id || '—'),
        h('td', {}, f.severity || '—'), h('td', { class: 'mono' }, n0(f.risk_score)))))))
      : h('div', { class: 'faint', style: 'margin-top:var(--s-2)' }, 'Every high-risk open finding already has a recent report or a run in progress.'));
}
function agentRunsPanel(runs) {
  return h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Earlier one-shot runs'), h('span', { class: 'sub' }, '· kept as history')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Run', 'Model', 'Considered', 'Escalated', 'Summary', 'When'].map(t => h('th', {}, t)))),
      h('tbody', {}, runs.map(r => h('tr', {},
        h('td', { class: 'mono' }, '#' + r.id), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, r.model || '—'),
        h('td', {}, String(r.considered)), h('td', {}, chip(String(r.escalated), r.escalated ? 'exploit' : 'ok')),
        h('td', { class: 'prose', style: 'font-size:var(--t-xs);max-width:320px' }, (r.summary || '').slice(0, 120)),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(r.created_at))))))));
}

/* ---- Automation (n8n engine status) --------------------------------- */
async function viewAutomation(root) {
  root.append(skPanel(['80%', '60%']), h('div', { style: 'height:14px' }), skPanel());
  const s = await API.automationStatus();
  root.innerHTML = '';

  root.append(h('div', { class: 'panel pad fade' },
    h('div', { class: 'row', style: 'gap:var(--s-3);align-items:flex-start' },
      h('span', { html: ic('fusion'), style: 'width:24px;height:24px;color:var(--accent);flex:none' }),
      h('div', { style: 'flex:1;min-width:0' },
        h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('div', { style: 'font-weight:560;font-size:var(--t-md)' }, 'Automation engine — n8n'),
          h('span', { class: 'live ' + (s.reachable ? 'live' : 'demo') }, h('span', { class: 'dot' }), s.reachable ? 'reachable' : 'unreachable')),
        h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:2px;line-height:var(--lh-base)' },
          'Runs on this site. VYREX feeds n8n from playbook hand-offs and the alert channel; n8n calls back into the API to triage, alert & report. Containment still needs two-person approval.')),
      h('a', { class: 'btn sm', href: location.protocol + '//' + location.hostname + ':5678', target: '_blank', rel: 'noopener',
        html: ic('globe') + '<span style="margin-left:6px">Open n8n</span>' })),
    h('div', { class: 'kv', style: 'margin-top:var(--s-3)' },
      h('div', { class: 'k' }, 'Webhook'), h('div', { class: 'mono', style: 'font-size:var(--t-2xs)' }, s.webhook_url || '—'),
      h('div', { class: 'k' }, 'Alert channel'), h('div', {}, s.channel ? (h('span', { class: 'mono', style: 'font-size:var(--t-2xs)' }, s.channel.target) ) : chip('not configured', 'warn')),
      h('div', { class: 'k' }, 'Live status'), h('div', {}, s.api_key_configured ? chip('n8n API linked', 'ok') : chip('VYREX-side activity', 'mono')))));

  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Workflows'), h('span', { class: 'sub' }, '· ' + (s.workflows || []).length + ' bundled')),
    h('div', { class: 'pbgrid', style: 'padding:var(--s-4)' }, (s.workflows || []).map(w => h('div', { class: 'pbcard' },
      h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('div', { class: 'pbn' }, w.name),
        h('span', { class: 'spring', style: 'flex:1' }), chip(w.trigger, w.kind === 'webhook' ? 'attack' : 'mono')),
      h('div', { class: 'pbd' }, w.does))))));

  if ((s.executions || []).length) root.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'n8n executions'), h('span', { class: 'sub' }, '· live from the n8n API')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Workflow', 'Status', 'Mode', 'Started'].map(t => h('th', {}, t)))),
      h('tbody', {}, s.executions.map(e => h('tr', {},
        h('td', {}, e.workflow || '—'), h('td', {}, chip(e.status || '—', e.status === 'success' ? 'ok' : e.status === 'error' ? 'kev' : 'warn')),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, e.mode || '—'), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(e.started)))))))));

  const dtbl = (title, sub, rows, cols, rowfn) => h('div', { class: 'panel', style: 'overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, title), h('span', { class: 'sub' }, sub)),
    rows.length ? h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, cols.map(t => h('th', {}, t)))), h('tbody', {}, rows.map(rowfn))))
      : emptyState('Nothing yet', 'Run a playbook hand-off or dispatch alerts to see activity flow to n8n.', 'fusion'));

  root.append(h('div', { class: 'cols2 fade', style: 'margin-top:14px;align-items:start' },
    dtbl('Alerts → n8n', '· delivered to the n8n channel', s.deliveries || [], ['Subject', 'Status', 'When'], d =>
      h('tr', {}, h('td', {}, d.subject || '—'), h('td', {}, chip(d.status || '—', d.status === 'delivered' ? 'ok' : 'kev')),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(d.created_at)))),
    dtbl('Playbook hand-offs → n8n', '· pb-n8n-automation runs', s.handoffs || [], ['Run', 'Trigger', 'Status', 'When'], r =>
      h('tr', {}, h('td', { class: 'mono' }, '#' + r.id), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, r.trigger_ref || '—'),
        h('td', {}, chip(r.status || '—', r.status === 'completed' ? 'ok' : 'warn')), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(r.created_at))))));
}

/* ===================================================================== *
   ANALYST TOOLKIT  (capabilities ported from A.R.I.S., air-gap-adapted)
   Engines live in toolkit.js (deterministic, offline). These are the views.
 * ===================================================================== */

function tkHero(title, sub) {
  return h('div', { class: 'tk-hero' },
    h('div', {}, h('div', { class: 'sec-label', style: 'letter-spacing:.6px;text-transform:uppercase;font-size:var(--t-2xs)' }, 'Analyst toolkit'),
      h('h2', { style: 'font-size:17px;font-weight:560;margin-top:3px' }, title),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:2px' }, sub)),
    chip('works offline', 'consensus'));
}
function tkMeter(pct, sevCls) { // 0..100 horizontal meter
  return h('div', { class: 'tk-meter' }, h('i', { class: 'fill ' + (sevCls || ''), style: `width:${Math.max(2, Math.min(100, pct))}%` }));
}
function tkTextarea(id, ph, rows) { return h('textarea', { id, class: 'tk-area', rows: String(rows || 9), placeholder: ph, spellcheck: 'false' }); }

/* ---- Node Vitals ---------------------------------------------------- */
async function viewVitals(root) {
  let timer = null;
  async function paint() {
    const v = await API.nodeVitals();
    root.innerHTML = '';
    root.append(tkHero('Appliance node vitals', (v.os && v.os.note) || 'Local node telemetry — read from /proc, nothing egresses'));
    const cpu = v.cpu || {}, ram = v.ram || {}, disk = v.disk || {}, os = v.os || {};
    const tone = p => p == null ? '' : p >= 90 ? 'critical' : p >= 75 ? 'high' : p >= 50 ? 'warn' : 'ok';
    const gcolor = p => p == null ? 'var(--accent)' : p >= 90 ? 'var(--critical)' : p >= 75 ? 'var(--warning)' : 'var(--accent)';
    const gcell = (pct, lab, sub) => h('div', { class: 'gauge-cell' }, gaugeRing(pct, { color: gcolor(pct), label: lab }), h('div', { class: 'gc-l' }, sub));
    root.append(bento(
      tile({ span: 8, title: 'Resource utilisation', sub: '· live from /proc', cls: 'fade' },
        h('div', { class: 'gauge-grid' },
          gcell(cpu.total_pct, 'CPU', `${cpu.logical || '—'} cores · ${n1(cpu.load1)}`),
          gcell(ram.percent, 'Memory', `${ram.used_h || '—'} / ${ram.total_h || '—'}`),
          gcell(disk.percent, 'Disk', `${disk.used_h || '—'} / ${disk.total_h || '—'}`),
          gcell(ram.swap_percent || 0, 'Swap', 'swap in use'))),
      statTile(4, 'Uptime', os.uptime || '—', null, 'since ' + (os.boot_time || '—'), 'ok')));

    const cores = (cpu.per_core || []);
    if (cores.length) root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Per-core utilisation'),
      h('div', { class: 'tk-cores' }, cores.map((c, i) =>
        h('div', { class: 'tk-core' }, h('div', { class: 'lb' }, 'c' + i),
          h('div', { class: 'gbar' }, h('i', { class: c >= 85 ? 'critical' : c >= 60 ? 'high' : '', style: `height:${Math.max(3, c || 0)}%` })),
          h('div', { class: 'vv mono' }, (c == null ? '—' : Math.round(c))))))));

    root.append(h('div', { class: 'tk-grid2 fade', style: 'margin-top:14px' },
      h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:10px' }, 'Resource usage'),
        h('div', { class: 'tk-usage' }, h('div', { class: 'k' }, 'Memory'), tkMeter(ram.percent || 0, tone(ram.percent)), h('div', { class: 'mono v' }, (ram.percent ?? '—') + '%')),
        h('div', { class: 'tk-usage' }, h('div', { class: 'k' }, 'Disk'), tkMeter(disk.percent || 0, tone(disk.percent)), h('div', { class: 'mono v' }, (disk.percent ?? '—') + '%')),
        h('div', { class: 'tk-usage' }, h('div', { class: 'k' }, 'Swap'), tkMeter(ram.swap_percent || 0, tone(ram.swap_percent)), h('div', { class: 'mono v' }, (ram.swap_percent ?? 0) + '%'))),
      h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:10px' }, 'System'),
        h('div', { class: 'kv' },
          h('div', { class: 'k' }, 'Host'), h('div', { class: 'mono' }, os.node || '—'),
          h('div', { class: 'k' }, 'OS'), h('div', {}, `${os.system || '—'} ${os.release || ''}`),
          h('div', { class: 'k' }, 'Arch'), h('div', { class: 'mono' }, os.machine || '—'),
          h('div', { class: 'k' }, 'Python'), h('div', { class: 'mono' }, os.python || '—'),
          h('div', { class: 'k' }, 'Captured'), h('div', { class: 'mono' }, ago(v.captured))))));
  }
  root.append(loading('Reading node telemetry…'));
  await paint();
  timer = setInterval(paint, 6000);
  window._viewCleanup = () => clearInterval(timer);
}

/* ---- Threat News ---------------------------------------------------- */
async function viewNews(root) {
  root.append(tkHero('Threat news', 'What is new in this site\'s own feeds: CISA KEV, exploit lists, EPSS and MISP. Nothing is fetched from the internet'));
  const wait = loading('Reading the feeds…'); root.append(wait);
  const d = await API.news(); wait.remove();
  if (!d) { root.append(emptyState('No answer', 'VYREX could not read its feeds.')); return; }
  const n = d.here;
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { style: 'font-size:var(--t-md);font-weight:560' }, !d.looked_at ? 'No feed has been imported yet'
      : n ? `${n} of ${d.looked_at} items concern machines on this site` : `None of the ${d.looked_at} items concerns a machine on this site`),
    h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:3px' }, (d.feeds || []).length
      ? 'Feeds read: ' + d.feeds.map(f => `${f.feed} ${String(f.synced_at || 'never').slice(0, 10)}`).join(', ') + '.' : 'Run make feeds-sync on a connected machine and carry the signed cache in.'),
    d.sample_only ? h('div', { class: 'callout', style: 'margin-top:10px' }, 'Only the small sample that ships with VYREX is loaded. Import the full feeds to see what is really new.') : null));
  const row = it => h('div', { class: 'panel pad tk-news' }, h('div', { class: 'row', style: 'gap:10px;align-items:flex-start' }, severity(it.severity),
    h('div', { style: 'flex:1;min-width:0' }, h('div', { style: 'font-weight:520;font-size:14px' }, it.title),
      h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-top:4px' }, it.text),
      h('div', { class: 'wrap', style: 'margin-top:var(--s-2)' }, it.cve_id ? chip(it.cve_id, 'mono') : null,
        it.hosts ? it.names.map(x => h('button', { class: 'btn sm mono', onclick: () => openAsset(x) }, x)) : h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'no machine here'),
        it.hosts > it.names.length ? h('span', { class: 'faint' }, `and ${it.hosts - it.names.length} more`) : null)),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);text-align:right;white-space:nowrap' }, h('div', {}, it.source), h('div', { class: 'mono', style: 'margin-top:3px' }, it.date || 'no date'))));
  const part = (title, items) => items.length ? h('div', { style: 'margin-top:18px' }, h('div', { class: 'sec-label' }, title), h('div', { class: 'stack fade', style: 'margin-top:8px' }, items.map(row))) : null;
  root.append(h('div', {}, part('Concerns this site', d.items.filter(i => i.hosts)), part('Everything else, newest first', d.items.filter(i => !i.hosts))));
}

/* ---- Port Scanner --------------------------------------------------- */
async function viewPortScan(root) {
  root.append(tkHero('Port scanner', 'Which doors of a machine are open, seen from this server. Private addresses only'));
  const inp = h('input', { id: 'tk-scan-target', class: 'tk-input mono', placeholder: 'address, or the name of a machine VYREX knows', spellcheck: 'false' });
  const mode = h('select', { id: 'tk-scan-mode', class: 'tk-input', style: 'max-width:200px' },
    h('option', { value: 'quick' }, 'Quick, 22 common ports'),
    h('option', { value: 'attack' }, 'Often attacked, 21 ports'),
    h('option', { value: 'top100' }, 'Top 100'),
    h('option', { value: 'full' }, 'Full, 1 to 1024'));
  const out = h('div', { id: 'tk-scan-out' });
  const btn = h('button', { class: 'btn primary', onclick: run }, 'Start scan');
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' }, inp, mode, btn),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' }, 'Scan only machines you may test. The server refuses public addresses.')));
  root.append(out);
  async function run() {
    if (!inp.value.trim()) { inp.focus(); return; }
    btn.disabled = true; btn.textContent = 'Scanning…';
    out.innerHTML = ''; out.append(loading('Scanning ' + inp.value + '…'));
    const r = await API.portScan(inp.value.trim(), mode.value).catch(() => ({ error: 'scan failed' }));
    btn.disabled = false; btn.textContent = 'Start scan';
    out.innerHTML = '';
    if (r.error) { out.append(h('div', { class: 'callout', style: 'margin-top:14px' }, r.error)); return; }
    const a = r.assessment || {};
    const posture = a.posture === 'MODERATE' ? 'MEDIUM' : (a.posture || 'LOW'), said = r.answers || {};
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px;display:flex;gap:var(--s-3);align-items:center' },
      posture === 'UNKNOWN' ? chip('no answer', 'mono') : severity(posture),
      h('div', { style: 'flex:1' }, h('div', { style: 'font-weight:520' }, a.summary),
        r.note ? h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-top:4px' }, r.note) : null,
        h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs);margin-top:3px' }, [r.resolved_ip, r.host && r.host !== r.target ? r.host : null, `${r.scanned} ports asked`,
          ...['open', 'closed', 'silent', 'unreachable'].filter(k => said[k]).map(k => `${said[k]} ${k}`)].filter(Boolean).join(' · ')))));
    if ((r.open || []).length) out.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
      h('div', { class: 'panel-h' }, h('h2', {}, 'Open ports'), h('span', { class: 'sub' }, '· ' + r.open.length)),
      h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
        h('thead', {}, h('tr', {}, ['Port', 'Service', 'Risk', 'Banner'].map(t => h('th', {}, t)))),
        h('tbody', {}, r.open.map(p => h('tr', {},
          h('td', { class: 'mono' }, String(p.port)), h('td', {}, p.service), h('td', {}, severity(p.risk)),
          h('td', { class: 'mono', style: 'font-size:var(--t-2xs);color:var(--muted)' }, p.banner || '—'))))))));
    if ((a.notes || []).length) out.append(h('div', { class: 'callout', style: 'margin-top:14px' }, h('strong', {}, 'What to do: '),
      h('ul', { class: 'lims' }, a.notes.map(nn => h('li', {}, nn)))));
  }
}

/* ---- Security Assistant --------------------------------------------- */
async function viewAssistant(root) {
  root.append(tkHero('Security assistant', 'Explains terms from a glossary written by people, and answers questions about this site from its database. No AI, no internet'));
  const log = h('div', { class: 'tk-chat', id: 'tk-chat', 'aria-live': 'polite' });
  const inp = h('input', { id: 'tk-chat-in', class: 'tk-input', maxlength: '300', 'aria-label': 'Your question', placeholder: 'What is a reverse shell? Are we under attack?', autocomplete: 'off' });
  function bubble(who, ...what) { log.append(h('div', { class: 'tk-msg ' + who }, h('div', { class: 'b' }, ...what))); log.scrollTop = log.scrollHeight; }
  async function send(q) {
    q = String(q || inp.value).trim(); if (!q) return;
    bubble('me', q); inp.value = '';
    const r = await API.ask(q).catch(e => ({ status: 'refused', answer: 'The question was not sent: ' + e.message, lines: [] }));
    bubble('ai', r.answer, (r.lines || []).length ? h('ul', { style: 'margin:6px 0 0;padding-left:18px' }, r.lines.slice(0, 6).map(l => h('li', {}, l.text))) : null,
      r.total > 6 ? h('div', { class: 'faint', style: 'margin-top:4px' }, `The first 6 of ${r.total}. The Ask page shows more, with links.`) : null,
      r.status === 'refused' && (r.try || []).length ? h('div', { class: 'wrap', style: 'margin-top:8px' }, r.try.slice(0, 4).map(t => h('button', { class: 'chip tool', onclick: () => send(t) }, t))) : null);
  }
  inp.addEventListener('keydown', e => { if (e.key === 'Enter') send(); });
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' }, log,
    h('div', { class: 'tk-chatbar' }, inp, h('button', { class: 'btn primary', onclick: () => send() }, 'Ask'))));
  bubble('ai', 'Ask me what a word means, what to do first in an attack, or how this site is doing.');
  root.append(h('div', { class: 'wrap fade', style: 'margin-top:10px' },
    ['What is a reverse shell?', 'KEV vs EPSS?', 'How do I handle ransomware?', 'Are we under attack?', 'Is VYREX ok?', 'What should I fix first?'].map(s =>
      h('button', { class: 'chip tool', onclick: () => send(s) }, s))));
}


/* ==== Investigation workspace (orchestrator) =========================
   Shows what the LangGraph investigation actually DID: which nodes ran,
   what evidence each one froze, and whether every claim in the verdict
   resolves to that evidence. Citations are clickable - that is the whole
   point, since "grounded" is a claim the analyst must be able to check
   rather than take on trust.
   ==================================================================== */
const INV_NODES = ['load_subject', 'route', 'asset_context', 'attack_context',
                   'intel_context', 'fusion_context', 'historical_context',
                   'synthesize', 'validate'];
const INV_SPECIALISTS = ['asset_context', 'attack_context', 'intel_context',
                         'fusion_context', 'historical_context'];
const INV_STATUS_CLS = { succeeded: 'ok', running: 'warn', queued: 'mono',
                         skipped: 'mono', failed: 'kev', cancelled: 'mono',
                         completed: 'ok', partial: 'warn' };

function invChip(s) { return chip(s || '-', INV_STATUS_CLS[s] || 'mono'); }

// The disagreement queue: reports an analyst should look at, read from each report's
// rubric_check (model vs rubric rules, floor raised, DISMISS withheld, single-item verdict).
let INV_REVIEW = null;
const INV_QUEUES = [
  [null, 'All'],
  ['any', 'Needs an analyst'],
  ['disagree', 'Model and rules disagree'],
  ['floor', 'Raised by the rules'],
  ['withheld', 'DISMISS withheld'],
  ['single', 'Rests on one item'],
];

function invQueueTabs(counts) {
  return h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap;margin-top:var(--s-3)' },
    INV_QUEUES.map(([key, label]) => {
      const n = key && counts && counts[key] ? counts[key].pending : null;
      const b = h('button', { class: 'btn sm' + (INV_REVIEW === key ? ' primary' : ''),
        onclick: () => { INV_REVIEW = key; go('investigations'); } },
        h('span', {}, label + (n != null ? ' (' + n + ')' : '')));
      if (key) b.title = 'Awaiting review: ' + n + ' of ' + ((counts && counts[key]) ? counts[key].total : 0) + ' reports';
      return b;
    }));
}

const INV_VERDICT = { ESCALATE: ['act now', 'exploit'], MONITOR: ['keep an eye on it', 'warn'], DISMISS: ['close it', 'ok'], INSUFFICIENT_EVIDENCE: ['not enough evidence', 'mono'] };
const verdictChip = v => { const [text, tone] = INV_VERDICT[v] || [v, 'mono']; return chip(text, tone); };
async function viewInvestigations(root) {
  root.append(skPanel(['60%', '40%']));
  const [list, status, counts] = await Promise.all([
    API.investigations(30, INV_REVIEW).catch(() => []),
    API.orchestratorStatus().catch(() => ({})),
    API.reviewCounts().catch(() => null),
  ]);
  root.innerHTML = '';

  const pending = (status && status.pending_outbox) || 0;
  root.append(h('div', { class: 'panel pad fade' },
    h('div', { class: 'row', style: 'gap:var(--s-3);align-items:flex-start' },
      h('span', { html: ic('model'), style: 'width:24px;height:24px;color:var(--accent);flex:none' }),
      h('div', { style: 'flex:1;min-width:0' },
        h('div', { style: 'font-weight:560;font-size:var(--t-md)' }, 'Investigations'),
        h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:2px;line-height:var(--lh-base)' },
          'Five deterministic evidence specialists run in parallel, then one LLM synthesis step. '
          + 'Every claim must cite evidence the graph actually collected; claims citing anything else '
          + 'are dropped and the report is marked partial.')),
      h('div', { class: 'row', style: 'gap:var(--s-2);flex:none' },
        chip(pending + ' queued', pending ? 'warn' : 'mono'),
        h('button', { class: 'btn', onclick: () => go('investigations') },
          h('span', {}, 'Refresh')))),
    invOrchestratorStrip(status, list || []),
    invQueueTabs(counts),
    !(list || []).length
      ? h('div', { class: 'callout', style: 'margin-top:var(--s-3)' },
          INV_REVIEW
            ? 'Nothing in this queue awaits an analyst. Reviewed reports leave it.'
            : 'No investigations yet. They start by themselves when an attack is seen, or open a finding in Triage and choose "Investigate".')
      : null));

  if (!(list || []).length) return;

  const detail = h('div', { id: 'inv-detail' });
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Recent investigations'),
      h('span', { class: 'sub' }, '- click one to inspect its execution')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Status', 'Subject', 'Verdict', 'Started', 'Model', 'Took', 'When']
        .concat(INV_REVIEW ? ['Model says', 'Rules say', 'Published'] : []).map(t => h('th', {}, t)))),
      h('tbody', {}, list.map(iv => h('tr', {
        style: 'cursor:pointer',
        onclick: () => openInvestigation(iv.investigation_id, detail),
      },
        h('td', {}, invChip(iv.status)),
        h('td', {}, iv.subject_title || '', h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, `${iv.subject_type || 'finding'} #${iv.subject_id}${iv.subject_host ? ' on ' + iv.subject_host : ''}`)),
        h('td', {}, iv.recommended_disposition ? verdictChip(iv.recommended_disposition) : iv.status === 'failed' ? 'none' : ''),
        h('td', {}, chip(iv.trigger_type === 'automatic' ? 'by itself' : 'asked by ' + (iv.requested_by || 'a person'), 'mono')),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, iv.model_name || '-'),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' },
          iv.duration_ms ? invDur(iv.duration_ms) : '-'),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(iv.created_at)),
        INV_REVIEW ? h('td', {}, chip(iv.model_disposition || '-', 'mono')) : null,
        INV_REVIEW ? h('td', { title: iv.rules_rule || '' }, chip(iv.rules_disposition || '-', 'mono')) : null,
        INV_REVIEW ? h('td', {}, chip(iv.recommended_disposition || '-',
          iv.recommended_disposition === 'ESCALATE' ? 'exploit' : 'mono')) : null)))))));
  root.append(detail);
  openInvestigation(list[0].investigation_id, detail);
}

/* =====================================================================
   SYSTEM FLOW — the whole platform as one connected picture.

   The point of VYREX is that ten tools, a fusion engine, a scoring model and an
   investigation graph work as ONE pipeline. That was previously only assertable in prose;
   this draws it, and drives every node and every moving dot from real counts.

   Deliberately NOT a decorative particle field. Each source tool emits dots in proportion
   to how many findings it actually contributed, the dots CONVERGE at fusion because that
   is literally what fusion does (many tool findings -> fewer corroborated clusters), and
   the chain stops at a gated Response node because containment requires two humans. If an
   examiner asks "is any of that real?", every number on screen answers yes.

   Inline SVG, no library, no CDN (D-044). Flat surfaces and :root tokens only, per the
   locked design language — depth comes from layout and hierarchy, not from glows.
   ===================================================================== */
function systemFlowPanel(d) {
  const W = 1000, H = 300, midY = 150;
  const tools = d.tools.slice(0, 6);
  const maxTool = Math.max(1, ...tools.map(t => t.n));

  // Columns. The gap before Response is wider on purpose: it is the one boundary the
  // pipeline does not cross by itself.
  const X = { tool: 96, ingest: 300, fuse: 452, score: 604, invest: 760, resp: 934 };
  const gap = 42;
  const toolY = (i) => midY + (i - (tools.length - 1) / 2) * gap;

  const curve = (x1, y1, x2, y2) => {
    const dx = (x2 - x1) * 0.45;
    return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
  };

  const edges = [];
  tools.forEach((t, i) => edges.push({
    id: 'sf-t' + i, d: curve(X.tool + 46, toolY(i), X.ingest - 40, midY),
    // Dot count tracks each tool's real share of findings, so a tool that contributed
    // one finding does not look as busy as one that contributed thirty.
    dots: Math.max(1, Math.round((t.n / maxTool) * 3)), live: t.n > 0,
  }));
  edges.push({ id: 'sf-if', d: curve(X.ingest + 40, midY, X.fuse - 38, midY), dots: 3, live: true });
  // After fusion the stream is genuinely thinner: clusters, not raw findings.
  edges.push({ id: 'sf-fs', d: curve(X.fuse + 38, midY, X.score - 42, midY),
    dots: Math.max(1, Math.min(3, Math.round(d.clusters / Math.max(1, d.findings) * 4))), live: true });
  edges.push({ id: 'sf-si', d: curve(X.score + 42, midY, X.invest - 44, midY),
    dots: d.investigations ? 2 : 0, live: !!d.investigations });
  edges.push({ id: 'sf-ir', d: curve(X.invest + 44, midY, X.resp - 34, midY), dots: 0, live: false, gated: true });

  const defs = sv('defs', null, ...edges.map(e => sv('path', { id: e.id, d: e.d, fill: 'none' })));
  const paths = edges.map(e => sv('path', {
    class: 'sf-edge' + (e.gated ? ' is-gated' : e.live ? ' is-live' : ' is-idle'), d: e.d, fill: 'none',
  }));

  const flows = [];
  edges.forEach((e, ei) => {
    for (let k = 0; k < e.dots; k++) {
      flows.push(sv('circle', { class: 'sf-dot', r: 2.6 },
        sv('animateMotion', {
          dur: (3.4 + (ei % 3) * 0.5).toFixed(1) + 's', repeatCount: 'indefinite',
          begin: (k * 1.1 + ei * 0.17).toFixed(2) + 's',
        }, sv('mpath', { 'xlink:href': '#' + e.id }))));
    }
  });

  const stage = (cx, label, value, sub, tone) => sv('g', { class: 'sf-stage' + (tone ? ' is-' + tone : ''), transform: `translate(${cx} ${midY})` },
    sv('title', null, label + ' — ' + value + (sub ? ' (' + sub + ')' : '')),
    sv('rect', { class: 'sf-box', x: -44, y: -34, width: 88, height: 68, rx: 10 }),
    sv('text', { class: 'sf-v', x: 0, y: -6 }, value),
    sv('text', { class: 'sf-l', x: 0, y: 12 }, label),
    sub ? sv('text', { class: 'sf-s', x: 0, y: 25 }, sub) : null);

  const toolNode = (t, i) => sv('g', { class: 'sf-tool' + (t.n ? '' : ' is-idle'), transform: `translate(${X.tool} ${toolY(i)})` },
    sv('title', null, t.name + ' — ' + t.n + ' finding(s)'),
    sv('rect', { class: 'sf-tbox', x: -46, y: -14, width: 92, height: 28, rx: 7 }),
    sv('text', { class: 'sf-tname', x: -34, y: 4 }, t.name),
    sv('text', { class: 'sf-tn', x: 36, y: 4 }, String(t.n)));

  const svg = sv('svg', {
    class: 'sf-svg', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'xMidYMid meet',
    role: 'img', 'aria-label':
      `Live pipeline: ${tools.length} tools produced ${d.findings} findings, fused into `
      + `${d.clusters} clusters, ${d.scored} scored, ${d.investigations} investigated. `
      + 'Response is gated behind two-person approval.',
  },
    defs,
    sv('text', { class: 'sf-col', x: X.tool, y: 22 }, 'SENSORS & SCANNERS'),
    sv('text', { class: 'sf-col', x: X.fuse, y: 22 }, 'CORRELATION'),
    sv('text', { class: 'sf-col', x: X.invest, y: 22 }, 'REASONING'),
    sv('text', { class: 'sf-col', x: X.resp, y: 22 }, 'GATED'),
    sv('g', { class: 'sf-edges' }, paths),
    sv('g', { class: 'sf-flows' }, flows),
    sv('g', {}, tools.map(toolNode)),
    stage(X.ingest, 'ingest', 'mTLS', 'JetStream'),
    stage(X.fuse, 'fusion', String(d.clusters), d.corroborated + ' corroborated'),
    stage(X.score, 'scoring', String(d.scored), 'composite + ML'),
    stage(X.invest, 'investigate', String(d.investigations), d.inflight ? d.inflight + ' in flight' : 'LangGraph'),
    stage(X.resp, 'response', '2-person', 'permanent actions', 'gated'));

  return h('div', { class: 'panel pad fade sf-panel' },
    h('div', { class: 'row', style: 'gap:var(--s-2);align-items:baseline;margin-bottom:var(--s-2)' },
      h('div', { class: 'sec-label' }, 'Live pipeline'),
      h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' },
        '- every node and every moving dot is a real count, not an animation')),
    h('div', { class: 'sf-wrap' }, svg),
    h('div', { class: 'faint', style: 'font-size:var(--t-3xs);line-height:1.55;margin-top:var(--s-2)' },
      'Each tool emits dots in proportion to the findings it actually contributed. They '
      + 'converge at fusion because that is what fusion does - ' + d.findings + ' findings '
      + 'collapse into ' + d.clusters + ' clusters, ' + d.corroborated + ' of them corroborated by '
      + 'more than one tool. The chain deliberately stops at Response: containment needs two '
      + 'humans and an Ed25519 signature, so nothing flows across that last edge on its own.'));
}

/* ---- orchestrator health, as four numbers an operator can act on ----
   Queue depth alone cannot tell "busy" from "wedged" — the worker is serial by design,
   so a depth of 1 is normal and a depth of 1 that never drains is an outage. Oldest-
   pending is the number that separates them, which is why it is here and not just the
   count the chip already shows. */
function invOrchestratorStrip(status, list) {
  const s = status || {};
  const pending = s.pending_outbox || 0;
  const oldestMin = s.oldest_pending
    ? Math.max(0, Math.round((Date.now() - new Date(s.oldest_pending).getTime()) / 60000))
    : null;
  // "partial" is finished as well: one step of it was skipped, and its report says so.
  const n = s.investigations || {}, one = k => n[k] != null ? n[k] : list.filter(iv => iv.status === k).length, part = one('partial'), cited = one('completed') + part;
  const now = invTotals(s.investigations ? s : null, list), inflight = now.live;

  // A backlog that is merely waiting on a slow model is normal; one that has been waiting
  // for many minutes with nothing running is not, so only that case gets a warning colour.
  const stalled = pending > 0 && inflight === 0 && oldestMin != null && oldestMin >= 5;

  const stat = (label, value, tone) => h('div', { class: 'ing-stat' },
    h('div', { class: 'ing-stat-v' + (tone ? ' is-' + tone : '') }, value),
    h('div', { class: 'ing-stat-l' }, label));

  const a = s.analyst || {};
  return h('div', { class: 'ing-strip' },
    stat('analyst', a.ready ? 'ready' : a.up ? 'no model' : 'not running', a.ready ? 'run' : 'warn'),
    now.waiting ? stat('stopped midway', String(now.waiting), 'warn') : stat('in flight', String(inflight), inflight ? 'run' : null),
    stat('queued', String(pending), stalled ? 'warn' : null),
    stat('oldest wait', oldestMin == null ? '—' : oldestMin + 'm', stalled ? 'warn' : null),
    stat(part ? `finished, ${part} with a gap` : 'finished', String(cited), null),
    h('div', { class: 'ing-strip-note' + (a.ready && !stalled ? ' faint' : '') },
      !s.analyst ? null
        : a.ready ? (stalled ? 'Work is queued with nothing running. ' : '')
            + (a.by_itself_per_hour ? `New attacks are looked into without anybody asking, up to ${a.by_itself_per_hour} an hour (${a.by_itself_last_hour || 0} in the last hour). Model: ${a.model}.`
              : `Investigates only when asked (INVESTIGATE_PER_HOUR is 0). Model: ${a.model}.`)
          : a.up ? `The analyst runs but cannot answer: ${a.why_not}. Requests wait until it can.`
            : 'The investigation service is not running, so requests wait. Start it with: docker compose --profile agentic up -d investigation-orchestrator'));
}

const INV_LIVE_STATES = ['queued', 'running'];

async function openInvestigation(id, host) {
  host.innerHTML = '';
  host.append(loading('Loading investigation ' + id.slice(0, 8) + '...'));

  const paint = async () => {
    const [iv, steps, evidence, report] = await Promise.all([
      API.investigation(id).catch(() => null),
      API.investigationSteps(id).catch(() => []),
      API.investigationEvidence(id).catch(() => []),
      API.investigationReport(id).catch(() => null),
    ]);
    host.innerHTML = '';
    if (!iv) { host.append(h('div', { class: 'callout' }, 'Investigation not found.')); return null; }
    host.append(invGraphPanel(iv, steps || []));
    host.append(invReportPanel(iv, report, evidence || []));
    host.append(invEvidencePanel(evidence || []));
    return iv;
  };

  const iv = await paint();

  // Poll only while the run is genuinely in flight. Synthesis alone takes ~2 minutes on
  // CPU, so without this the graph is a static snapshot and the analyst has to guess when
  // to hit Refresh. Polling STOPS the moment the run reaches a terminal state — an idle
  // console must not sit there hitting the API forever.
  if (iv && INV_LIVE_STATES.includes(iv.status)) {
    const t = setInterval(async () => {
      const cur = await paint().catch(() => null);
      if (!cur || !INV_LIVE_STATES.includes(cur.status)) {
        clearInterval(t);
        if (cur) toast('Investigation ' + cur.status, cur.status !== 'failed');
      }
    }, 3000);
    // The router calls this on navigation; without it the interval would outlive the view
    // and keep re-rendering a host element that is no longer on the page.
    window._viewCleanup = () => clearInterval(t);
  }
}

/* ---- execution graph: what actually ran, in the shape it ran ---- */
function invGraphPanel(iv, steps) {
  const by = {}; steps.forEach(s => { by[s.node] = s; });
  const cell = (node) => {
    const s = by[node] || {};
    const st = s.status || 'queued';
    return h('div', {
      class: 'panel pad',
      style: 'padding:var(--s-2) var(--s-3);min-width:150px;'
        // `--ok` was never a token, so the succeeded border silently rendered as nothing.
        + 'border-left:3px solid var(--' + (st === 'failed' ? 'critical' : st === 'succeeded' ? 'success' : 'line') + ');',
      title: s.reason || '',
    },
      h('div', { class: 'row', style: 'gap:6px' },
        h('span', { class: 'mono', style: 'font-size:var(--t-2xs)' }, node),
        invChip(st)),
      s.duration_ms != null
        ? h('div', { class: 'faint', style: 'font-size:var(--t-3xs);margin-top:2px' }, s.duration_ms + ' ms')
        : null,
      s.reason
        ? h('div', { class: 'faint', style: 'font-size:var(--t-3xs);margin-top:3px;line-height:1.35' },
            String(s.reason).slice(0, 90))
        : null);
  };
  const arrow = () => h('div', { class: 'faint', style: 'align-self:center;font-size:var(--t-md)' }, '>');

  return h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap;margin-bottom:var(--s-3)' },
      h('div', { style: 'font-weight:560' }, 'Execution graph'),
      invChip(iv.status),
      iv.graph_version ? chip('graph ' + iv.graph_version, 'mono') : null,
      iv.model_name ? chip(iv.model_name, 'mono') : null,
      h('span', { class: 'spring', style: 'flex:1' }),
      ['queued', 'running'].includes(iv.status)
        ? h('button', { class: 'btn sm', onclick: async () => {
            await API.cancelInvestigation(iv.investigation_id);
            toast('Investigation cancelled', true); go('investigations');
          } }, 'Cancel')
        : null),
    invGraphSvg(iv, by),
    h('details', { class: 'inv-graph-fallback' },
      h('summary', { class: 'faint', style: 'font-size:var(--t-3xs);cursor:pointer' },
        'Node detail (text)'),
      h('div', { class: 'row', style: 'gap:var(--s-2);align-items:stretch;flex-wrap:wrap;margin-top:var(--s-2)' },
        cell('load_subject'), arrow(), cell('route'), arrow(),
        h('div', { class: 'stack', style: 'gap:5px' }, INV_SPECIALISTS.map(cell)),
        arrow(), cell('synthesize'), arrow(), cell('validate'))),
    h('div', { class: 'faint', style: 'font-size:var(--t-3xs);margin-top:var(--s-3);line-height:1.5' },
      'The five middle nodes are deterministic SQL and run in parallel; only "synthesize" '
      + 'consults the model. A branch that finds nothing is "skipped" with a reason - which is '
      + 'a different thing from "failed", and both are recorded. '
      + 'Every colour, edge and moving dot below is driven by a persisted step row: '
      + 'a branch only animates if it actually succeeded.'));
}

/* ---- the orchestration graph, drawn in the shape it ran -----------------
   Hand-built inline SVG: no graph library, no CDN, nothing fetched at runtime
   (D-044 — the air-gap claim dies on a single external script).

   The animation is deliberately NOT decorative. Flow dots ride only the edges whose
   branch genuinely succeeded, skipped branches render dashed and inert, and a failed
   branch turns red. So the picture cannot look healthier than the run actually was —
   which is the whole point of showing an execution graph instead of a spinner.
   Motion uses SVG <animateMotion>, so it costs no JS timer and stops with the tab. */
const INV_NODE_LABEL = {
  load_subject: 'Subject', route: 'Router', asset_context: 'Asset',
  attack_context: 'ATT&CK', intel_context: 'Threat intel', fusion_context: 'Corroboration',
  historical_context: 'History', synthesize: 'Synthesis', validate: 'Citations',
};

// Durations span four orders of magnitude here — a 5 ms SQL branch next to a 121367 ms
// model call — and raw ms makes the interesting number the hardest one to read.
function invDur(ms) {
  if (ms == null) return null;
  const n = +ms;
  if (n < 1000) return n + ' ms';
  if (n < 60000) return (n / 1000).toFixed(1) + ' s';
  return Math.floor(n / 60000) + 'm ' + Math.round((n % 60000) / 1000) + 's';
}

function invGraphSvg(iv, by) {
  const W = 960, H = 366;
  const st = (n) => (by[n] || {}).status || 'queued';
  const cls = (n) => 'ing-node is-' + st(n);

  // Fixed layout: the graph shape is part of the design, not data-driven, so an
  // investigation always looks like the same pipeline no matter which branches ran.
  // midY sits below centre to leave headroom for the column labels, which were clipped
  // against the top edge of the viewBox at the obvious value.
  const midY = 190, gap = 62;
  const P = {
    load_subject: [78, midY], route: [232, midY], synthesize: [742, midY], validate: [886, midY],
  };
  INV_SPECIALISTS.forEach((n, i) => {
    P[n] = [487, midY + (i - (INV_SPECIALISTS.length - 1) / 2) * gap];
  });

  const edge = (from, to, id) => {
    const [x1, y1] = P[from], [x2, y2] = P[to];
    const dx = (x2 - x1) * 0.45;
    return { id, d: `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}` };
  };

  const edges = [
    { ...edge('load_subject', 'route', 'e-ls'), branch: 'route' },
    ...INV_SPECIALISTS.map((n, i) => ({ ...edge('route', n, 'e-in-' + i), branch: n })),
    ...INV_SPECIALISTS.map((n, i) => ({ ...edge(n, 'synthesize', 'e-out-' + i), branch: n })),
    { ...edge('synthesize', 'validate', 'e-v'), branch: 'validate' },
  ];

  const defs = sv('defs',
    null,
    ...edges.map(e => sv('path', { id: e.id, d: e.d, fill: 'none' })));

  const paths = edges.map(e =>
    sv('path', { class: 'ing-edge is-' + st(e.branch), d: e.d, fill: 'none' }));

  // One travelling dot per succeeded edge. Staggered so five parallel branches read as
  // parallel rather than as a single pulse.
  const flows = edges
    .filter(e => st(e.branch) === 'succeeded')
    .map((e, i) => sv('circle', { class: 'ing-flow', r: 3 },
      sv('animateMotion', { dur: '2.6s', repeatCount: 'indefinite', begin: (i * 0.22).toFixed(2) + 's' },
        sv('mpath', { 'xlink:href': '#' + e.id }))));

  const nodeEl = (n, w, hgt) => {
    const [cx, cy] = P[n];
    const s = by[n] || {};
    const label = INV_NODE_LABEL[n] || n;
    const g = sv('g', {
      class: cls(n),
      tabindex: '0',
      role: 'img',
      transform: `translate(${cx} ${cy})`,
    },
      sv('title', null,
        `${n} — ${st(n)}`
        + (s.duration_ms != null ? ` (${s.duration_ms} ms)` : '')
        + (s.reason ? `\n${s.reason}` : '')),
      sv('rect', { class: 'ing-box', x: -w / 2, y: -hgt / 2, width: w, height: hgt, rx: 9 }),
      sv('text', { class: 'ing-label', x: 0, y: 1 }, label),
      s.duration_ms != null
        ? sv('text', { class: 'ing-sub', x: 0, y: 14 }, invDur(s.duration_ms))
        : null,
      // A running node gets an expanding halo; nothing else moves.
      st(n) === 'running'
        ? sv('rect', { class: 'ing-pulse', x: -w / 2, y: -hgt / 2, width: w, height: hgt, rx: 9 })
        : null);
    return g;
  };

  const svg = sv('svg', {
    class: 'ing-svg', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'xMidYMid meet',
    role: 'group', 'aria-label': 'Investigation execution graph',
  },
    defs,
    sv('g', { class: 'ing-edges' }, paths),
    sv('g', { class: 'ing-flows' }, flows),
    // The parallel band, drawn behind the specialist nodes so the fan-out reads at a glance.
    sv('rect', {
      class: 'ing-band', x: 388, y: midY - (gap * INV_SPECIALISTS.length) / 2 - 4,
      width: 198, height: gap * INV_SPECIALISTS.length + 8, rx: 14,
    }),
    sv('text', { class: 'ing-band-label', x: 487, y: midY - (gap * INV_SPECIALISTS.length) / 2 - 16 },
      'PARALLEL · DETERMINISTIC SQL'),
    sv('text', { class: 'ing-band-label', x: 742, y: midY - (gap * INV_SPECIALISTS.length) / 2 - 16 },
      'THE ONLY MODEL CALL'),
    sv('g', { class: 'ing-nodes' },
      nodeEl('load_subject', 104, 34),
      nodeEl('route', 104, 34),
      INV_SPECIALISTS.map(n => nodeEl(n, 158, 38)),
      nodeEl('synthesize', 118, 40),
      nodeEl('validate', 112, 34)));

  return h('div', { class: 'ing-wrap' }, svg, invGraphLegend(by));
}

function invGraphLegend(by) {
  const counts = { succeeded: 0, running: 0, skipped: 0, failed: 0, queued: 0 };
  Object.values(by).forEach(s => { counts[s.status] = (counts[s.status] || 0) + 1; });
  const item = (k, label) => h('span', { class: 'ing-key' },
    h('i', { class: 'ing-dot is-' + k }), label + (counts[k] ? ' · ' + counts[k] : ''));
  return h('div', { class: 'ing-legend' },
    item('succeeded', 'succeeded'), item('running', 'running'),
    item('skipped', 'skipped'), item('failed', 'failed'), item('queued', 'queued'));
}

/* ---- the verdict, with citations you can actually check ---- */
function invReportPanel(iv, report, evidence) {
  if (!report) {
    return h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { style: 'font-weight:560;margin-bottom:var(--s-2)' }, 'Verdict'),
      h('div', { class: 'callout' },
        ['queued', 'running'].includes(iv.status)
          ? 'No verdict yet - the investigation is ' + iv.status + '. CPU-only inference takes 1-2 minutes.'
          : 'This investigation produced no report (' + iv.status + ').'));
  }
  const known = new Set((evidence || []).map(e => e.citation_id));
  const claims = report.rationale_claims || [];
  const unresolved = report.unresolved_citations || [];
  const conf = report.confidence != null ? Number(report.confidence) : null;

  const citeLink = (cid) => h('span', {
    class: 'ent mono',
    style: 'cursor:pointer;font-size:var(--t-2xs);margin-right:4px'
      + (known.has(cid) ? '' : ';color:var(--critical-text)'),
    title: known.has(cid) ? 'Show this evidence' : 'This citation does not resolve to any evidence',
    onclick: () => highlightEvidence(cid),
  }, cid);

  return h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap;margin-bottom:var(--s-2)' },
      h('div', { style: 'font-weight:560' }, 'Verdict'),
      chip(report.recommended_disposition || '-',
           report.recommended_disposition === 'ESCALATE' ? 'exploit'
           : report.recommended_disposition === 'DISMISS' ? 'mono' : 'warn'),
      chip(report.recommended_severity || '-', 'mono'),
      conf != null ? chip('confidence ' + conf.toFixed(2), conf >= 0.7 ? 'ok' : 'warn') : null,
      chip(report.completeness || 'complete', report.completeness === 'partial' ? 'warn' : 'ok')),
    invBrief(report.brief, citeLink),
    invRubricCheck(report.rubric_check, citeLink),
    report.summary ? h('div', { style: 'margin-top:var(--s-3)' }, h('div', { class: 'sec-label' }, 'What the language model wrote'),
      h('div', { class: 'prose', style: 'font-size:var(--t-xs);line-height:var(--lh-base);margin-top:var(--s-1)' }, String(report.summary).split('Model summary was: ').pop())) : null,
    invProofSummary(report.proof),

    claims.length
      ? h('div', { style: 'margin-top:var(--s-3)' },
          h('div', { class: 'sec-label' }, 'Reasoning - every claim cites its evidence'),
          h('div', { class: 'stack', style: 'gap:var(--s-2);margin-top:var(--s-2)' },
            claims.map(c => h('div', { class: 'row', style: 'gap:var(--s-2);align-items:flex-start' },
              h('div', { style: 'flex:none;padding-top:1px' }, (c.citation_ids || []).map(citeLink)),
              h('div', { class: 'prose', style: 'font-size:var(--t-xs);flex:1' }, c.text),
              invProofChip(c)))))
      : h('div', { class: 'callout', style: 'margin-top:var(--s-3)' },
          'The model returned a verdict without citing any evidence. Nothing here is '
          + 'attributable, so treat it as unsupported.'),

    unresolved.length
      ? h('div', { class: 'callout', style: 'margin-top:var(--s-2);border-color:var(--critical)' },
          'Dropped ' + unresolved.length + ' claim citation(s) that resolve to no evidence: '
          + unresolved.join(', ') + '. A fabricated citation looks more rigorous than a missing '
          + 'one, so these are removed rather than shown.')
      : null,

    (report.missing_evidence || []).length
      ? h('div', { style: 'margin-top:var(--s-3)' },
          h('div', { class: 'sec-label' }, 'What would have helped'),
          h('ul', { class: 'prose', style: 'font-size:var(--t-xs);margin:var(--s-2) 0 0 18px' },
            report.missing_evidence.map(m => h('li', {}, m))))
      : null,

    !report.brief && (report.recommended_next_steps || []).length
      ? h('div', { style: 'margin-top:var(--s-3)' },
          h('div', { class: 'sec-label' }, 'Proposed next steps (proposal only - containment needs two-person approval)'),
          h('ul', { class: 'prose', style: 'font-size:var(--t-xs);margin:var(--s-2) 0 0 18px' },
            report.recommended_next_steps.map(s => h('li', {}, s))))
      : null,

    invReviewRow(iv, report));
}

// Facts and next steps written by code from the evidence (orchestrator/brief.py). They come first:
// they are right also when the model was slow, wrong or not there.
function invBrief(b, citeLink) {
  if (!b || !(b.facts || []).length) return null;
  const list = (title, items, row) => items.length ? h('div', { style: 'margin-top:var(--s-3)' }, h('div', { class: 'sec-label' }, title),
    h('div', { class: 'stack', style: 'gap:var(--s-2);margin-top:var(--s-2)' }, items.map(row))) : null;
  const line = (mark, text) => h('div', { class: 'row', style: 'gap:var(--s-2);align-items:flex-start' }, h('div', { style: 'flex:none;padding-top:1px;min-width:26px' }, mark),
    h('div', { class: 'prose', style: 'font-size:var(--t-sm);flex:1' }, text));
  return h('div', {}, list('What is known', b.facts, f => line((f.citation_ids || []).map(citeLink), f.text)),
    list('What to do next (proposals: nothing here acts)', b.next_steps || [], (s, i) => line(h('span', { class: 'mono faint' }, (i + 1) + '.'), s)),
    (b.gaps || []).length ? h('div', { class: 'faint', style: 'margin-top:var(--s-3);font-size:var(--t-xs)' }, 'Not recorded: ' + b.gaps.join('; ') + '.') : null);
}

// Hybrid adjudication (orchestrator graph.guard_rubric): the labelling rubric's decision
// procedure, run as deterministic rules over the same evidence. Agreement is shown quietly;
// disagreement is shown loudly, because that is where an analyst's judgement is needed.
function invRubricCheck(rc, citeLink) {
  if (!rc || !rc.disposition) return null;
  const tone = rc.floor_applied ? 'exploit' : rc.agrees ? 'ok' : 'warn';
  const head = rc.floor_applied
    ? 'Escalated by the rubric rules - the model proposed ' + (rc.model_disposition || 'nothing')
    : rc.dismissal_withheld
    ? 'DISMISS withheld - no analyst decision is recorded, and only an analyst closes a finding'
    : rc.agrees ? 'Rubric rules agree' : 'Rubric rules disagree - an analyst should decide';
  return h('div', { class: 'callout', style: 'margin-top:var(--s-3)'
      + (rc.agrees ? '' : ';border-color:var(--' + (rc.floor_applied ? 'critical' : 'warning') + ')') },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap;align-items:center' },
      h('span', { style: 'font-weight:560' }, head),
      chip('rules: ' + rc.disposition, tone),
      rc.model_disposition && !rc.agrees ? chip('model: ' + rc.model_disposition, 'mono') : null,
      invStabilityChip(rc.stability)),
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:var(--s-1);align-items:flex-start' },
      h('div', { style: 'flex:none' }, (rc.citation_ids || []).map(citeLink)),
      h('div', { class: 'prose', style: 'font-size:var(--t-xs);flex:1' },
        (rc.rule || '') + (rc.reason ? ': ' + rc.reason : ''))));
}

// Leave-one-out stability (survey Eq. 13): psi = share of evidence items whose removal leaves
// the rules' verdict unchanged. A verdict one item can flip is worth checking before acting on.
function invStabilityChip(st) {
  if (!st || typeof st.psi !== 'number') return null;
  const flip = (st.flips || [])[0];
  if (st.single_point && flip) {
    const c = chip('rests on a single piece of evidence: ' + flip.citation_id, 'warn');
    c.title = 'Without ' + flip.citation_id + ' the rubric rules would say ' + flip.to
      + ' (stability psi ' + st.psi.toFixed(2) + ' over ' + st.n_items + ' items). Check it before acting.';
    return c;
  }
  const c = chip('stability psi ' + st.psi.toFixed(2), (st.flips || []).length ? 'warn' : 'mono');
  c.title = 'Share of the ' + st.n_items + ' evidence items whose removal leaves the rules\' verdict unchanged'
    + ((st.needed || []).length ? '; needed: ' + st.needed.join(', ') : '');
  return c;
}

// Proof-carrying claims (FR-INV-05, orchestrator proofs.py): a claim that names a check is
// re-run against the structured fields of the records it cites. Proven claims are marked;
// rejected ones were removed before the report was stored and are listed here instead.
function invProofChip(c) {
  if (!c.proof) return null;
  const ch = c.proof === 'proven'
    ? chip('proven: ' + c.check + (c.value ? ' ' + c.value : ''), 'ok')
    : chip('narrative', 'mono');
  ch.title = c.proof_reason || (c.proof === 'proven'
    ? 'Re-checked against the cited records' : 'Names no check - read it as the model\'s narrative');
  ch.style.flex = 'none';
  return ch;
}

function invProofSummary(p) {
  if (!p) return null;
  const rej = p.rejected || [];
  return h('div', { class: 'callout', style: 'margin-top:var(--s-3)'
      + (rej.length ? ';border-color:var(--critical)' : '') },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap;align-items:center' },
      h('span', { style: 'font-weight:560' }, p.committed
        ? 'Every claim behind this verdict was re-checked against the evidence'
        : 'Not every claim behind this verdict could be checked'),
      chip(p.proven + ' proven', 'ok'),
      chip(p.unproven + ' narrative', 'mono'),
      rej.length ? chip(rej.length + ' rejected', 'exploit') : null),
    rej.length
      ? h('ul', { class: 'prose', style: 'font-size:var(--t-xs);margin:var(--s-2) 0 0 18px' },
          rej.map(r => h('li', {}, (r.text || r.check) + ' - ' + (r.reason || 'the cited records say otherwise'))))
      : null);
}

function invReviewRow(iv, report) {
  if (report.analyst_action) {
    return h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:var(--s-3)' },
      chip('reviewed: ' + report.analyst_action, 'ok'),
      h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' },
        (report.reviewed_by || 'analyst') + ' - ' + ago(report.reviewed_at)));
  }
  const send = async (action) => {
    if (typeof requireAct === 'function' && !requireAct()) return;
    await API.reviewInvestigation(iv.investigation_id, { action });
    toast('Recorded: ' + action + ' - this becomes a training label', true);
    go('investigations');
  };
  return h('div', { style: 'margin-top:var(--s-3)' },
    h('div', { class: 'sec-label' }, 'Analyst review'),
    h('div', { class: 'faint', style: 'font-size:var(--t-3xs);margin:3px 0 var(--s-2)' },
      'Recorded even when you agree: an accepted verdict is as much a label as a corrected one, '
      + 'and the evaluation needs both.'),
    h('div', { class: 'row', style: 'gap:var(--s-2)' },
      h('button', { class: 'btn primary sm', onclick: () => send('accept') }, 'Accept'),
      h('button', { class: 'btn sm', onclick: () => send('reject') }, 'Reject'),
      h('button', { class: 'btn sm', onclick: () => send('override') }, 'Override')));
}

/* ---- the frozen evidence the verdict is allowed to cite ---- */
function invEvidencePanel(evidence) {
  if (!evidence.length) {
    return h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { class: 'callout' }, 'No evidence was collected for this investigation.'));
  }
  return h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Evidence'),
      h('span', { class: 'sub' }, '- frozen snapshots, content-hashed; the verdict may cite nothing else')),
    h('div', { class: 'stack', style: 'gap:var(--s-2);padding:var(--s-3)' },
      evidence.map(e => h('div', {
        class: 'panel pad', id: 'ev-' + e.citation_id,
        style: 'padding:var(--s-2) var(--s-3)',
      },
        h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' },
          chip(e.citation_id, 'mono'), chip(e.source_type, 'tool'),
          e.source_tool ? chip(e.source_tool, 'mono') : null,
          h('span', { class: 'spring', style: 'flex:1' }),
          h('span', { class: 'faint mono', style: 'font-size:var(--t-3xs)' },
            (e.content_hash || '').slice(0, 12))),
        h('div', { class: 'faint mono', style: 'font-size:var(--t-3xs);margin-top:2px' },
          e.source_reference || ''),
        h('pre', {
          class: 'mono',
          style: 'font-size:var(--t-3xs);margin-top:var(--s-2);white-space:pre-wrap;'
            + 'word-break:break-word;max-height:190px;overflow:auto;line-height:1.45',
        }, JSON.stringify(e.structured_payload, null, 1))))));
}

function highlightEvidence(cid) {
  const el = document.getElementById('ev-' + cid);
  if (!el) { toast('Citation ' + cid + ' does not resolve to any evidence', false); return; }
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.style.transition = 'outline-color .25s';
  el.style.outline = '2px solid var(--accent)';
  setTimeout(() => { el.style.outline = '2px solid transparent'; }, 1600);
}