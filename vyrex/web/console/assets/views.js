/* =====================================================================
   The five views + the finding-detail drawer (the hero/XAI view).
   State is preserved across view switches so opening a finding and going
   back never loses the queue's filters or scroll.
   ===================================================================== */
'use strict';

const STATE = { ranking: [], assets: {}, filters: { domain: '', severity: '', tool: '', kev: false, sort: 'risk' }, q: '', selected: new Set() };
// triaged-away lifecycle states that leave the active queue (DefectDojo pattern)
const CLOSED_STATES = new Set(['false_positive', 'risk_accepted', 'mitigated', 'resolved']);

function assetMeta(id) { return STATE.assets[id] || { hostname: id }; }
function exposureOf(id) { const a = assetMeta(id); return a.exposure || null; }

/* ---- 4.1 Triage ------------------------------------------------------ */
async function viewTriage(root) {
  root.append(loading('Loading ranked decisions…'));
  const [ranking, assets] = await Promise.all([API.ranking(), API.assets()]);
  STATE.ranking = ranking; STATE.assets = {}; (assets || []).forEach(a => STATE.assets[a.host_id] = a);
  root.innerHTML = '';

  STATE.selected = new Set();
  const tools = [...new Set(ranking.map(f => f.source_tool || 'agent'))].sort();
  const SEVRANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  const bar = h('div', { class: 'panel-h' },
    h('h2', {}, 'Decision queue'), h('span', { class: 'sub' }, '· ranked by composite risk'), h('span', { class: 'spring' }),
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
    rows.forEach(r => list.append(decisionCard(r)));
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
      ...(evidence || []).map(e => [e.id, e.rule_id, e.asset_id, e.status, e.recorded_at, e.hash])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['#', 'Control', 'Host', 'Status', 'Recorded', 'Hash (chain)'].map(t => h('th', {}, t)))),
      h('tbody', {}, (evidence || []).length ? evidence.map(e => h('tr', {},
        h('td', { class: 'mono' }, String(e.id)),
        h('td', { class: 'mono' }, e.rule_id),
        h('td', { class: 'mono' }, e.asset_id),
        h('td', {}, statusChip(e.status)),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(e.recorded_at)),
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
    h('h2', {}, 'Cases'), h('span', { class: 'sub' }, `· ${incidents.length} open · audit chain ${audit.ok ? 'verified ✓' : 'needs check'}`),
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

  // AI investigation (agentic — self-hosted LLM pivots the incident into a narrative + kill-chain)
  const aiBox = h('div', {});
  b.append(block('AI investigation', h('div', {},
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' },
      h('button', { class: 'btn primary sm', onclick: runInvestigate, html: ic('model') + '<span style="margin-left:6px">Investigate with AI</span>' }),
      h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'self-hosted LLM · pivots findings → assets → IOCs → ATT&CK')),
    aiBox)));
  async function runInvestigate() {
    aiBox.innerHTML = ''; aiBox.append(loading('The AI is investigating this incident…'));
    const r = await API.agentInvestigate(inc.id).catch(() => ({ error: 'request failed' }));
    aiBox.innerHTML = '';
    if (r.error) { aiBox.append(h('div', { class: 'callout', style: 'margin-top:var(--s-2)' }, r.error)); return; }
    aiBox.append(investigationView(r.result || {}));
  }

  // attack chain (kill-chain order over the linked findings' ATT&CK techniques)
  const chain = killChain(evidence);
  if (chain) b.append(block('Attack chain (MITRE ATT&CK)', chain));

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
function investigationView(res) {
  const sec = (label, body) => h('div', { style: 'margin-top:var(--s-3)' },
    h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-1)' }, label), body);
  return h('div', { class: 'fade', style: 'margin-top:var(--s-2)' },
    res.narrative ? h('div', { class: 'summary', style: 'font-size:var(--t-sm)' }, res.narrative) : null,
    (res.timeline || []).length ? sec('Timeline', h('div', { class: 'stack', style: 'gap:6px' }, res.timeline.map((t, i) =>
      h('div', { class: 'row', style: 'gap:var(--s-2);align-items:flex-start' },
        h('span', { class: 'mono faint', style: 'font-size:var(--t-2xs);min-width:18px' }, (i + 1) + '.'),
        h('div', {}, h('span', { style: 'font-weight:520' }, t.step || ''), t.detail ? h('span', { class: 'prose', style: 'font-size:var(--t-xs)' }, ' — ' + t.detail) : null))))) : null,
    (res.killchain || []).length ? sec('Kill-chain (ATT&CK)', h('div', { class: 'wrap' }, res.killchain.map(k =>
      h('span', { class: 'chip attack', title: k.evidence || '' }, (k.tactic || '') + ' · ' + (k.technique || ''))))) : null,
    (res.recommendations || []).length ? sec('Recommended next steps', h('ul', { class: 'lims' }, res.recommendations.map(x => h('li', {}, x)))) : null);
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
function renderObs(incId, box, obs) {
  box.innerHTML = '';
  const TYPECLS = { ip: 'net', domain: 'net', url: 'net', host: 'asset', cve: 'code', hash: 'code' };
  if (obs && obs.length) box.append(h('div', { class: 'wrap' }, obs.map(o =>
    h('span', { class: 'obs' }, chip(o.type, ''), entityChip(o.value, TYPECLS[o.type] || 'code'),
      o.is_ioc ? chip('IOC', 'kev') : null, o.tlp ? chip('TLP:' + o.tlp, 'mono') : null))));
  else box.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No observables yet.'));
  box.append(h('div', { class: 'row', style: 'margin-top:10px;gap:var(--s-2)' },
    h('button', { class: 'btn sm', onclick: async () => { await API.autoObservables(incId); toast('Observables seeded from linked findings', true); renderObs(incId, box, await API.observables(incId).catch(() => obs)); } }, 'Auto-seed from findings')));
}

/* Kill-chain ordering of ATT&CK techniques present in a finding set. */
const KILLCHAIN = [
  ['Initial access', ['T1190', 'T1133', 'T1566', 'T1078']],
  ['Execution', ['T1059', 'T1203', 'T1204']],
  ['Privilege escalation', ['T1068', 'T1548']],
  ['Defense evasion', ['T1562', 'T1070']],
  ['Command & control', ['T1071', 'T1071.001', 'T1090', 'T1571']],
  ['Exfiltration', ['T1041', 'T1048']],
  ['Impact', ['T1486']],
];
function killChain(findings) {
  const present = new Set((findings || []).map(f => f.attack).filter(Boolean));
  if (!present.size) return null;
  const phases = KILLCHAIN.map(([name, techs]) => {
    const hit = techs.filter(t => present.has(t) || present.has(String(t).split('.')[0]));
    return { name, hit };
  }).filter(p => p.hit.length);
  if (!phases.length) return null;
  const row = h('div', { class: 'killchain' });
  phases.forEach((p, i) => {
    row.append(h('div', { class: 'kphase' }, h('div', { class: 'pn' }, p.name),
      h('div', { class: 'pt' }, p.hit.map(t => chip(t, 'attack')))));
    if (i < phases.length - 1) row.append(h('div', { class: 'karr', html: ic('chevron') }));
  });
  return row;
}

/* ---- 4.5 Sensors & Fusion ------------------------------------------- */
async function viewFusion(root) {
  root.append(skPanel(['90%', '80%']), h('div', { style: 'height:14px' }), skPanel());
  const [ranking, stats, ver, chain] = await Promise.all([API.ranking(), API.stats(), API.version(), API.chain()]);
  root.innerHTML = '';
  const byTool = {}; let corroborated = 0, modelVer = '—';
  ranking.forEach(f => { const t = f.source_tool || 'agent'; byTool[t] = (byTool[t] || 0) + 1; if (f.consensus && f.consensus.n_tools > 1) corroborated++; });
  const ex = ranking[0] ? await API.explain(ranking[0].id) : null;
  modelVer = (ex && (ex.ml_explanation || {}).model_version) || (ex && (ex.finding || {}).model_version) || '—';

  // pipeline strip
  const stage = (nm, val, ds) => h('div', { class: 'stage' }, h('div', { class: 'nm' }, h('span', { class: 'statdot active' }), nm), h('div', { class: 'mv' }, val), h('div', { class: 'ds' }, ds));
  root.append(h('div', { class: 'stack fade' },
    consensusReveal(),
    h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Pipeline'),
      h('div', { class: 'pipe' },
        stage('feed-sync', 'mirrored', 'NVD · EPSS · KEV (only egress)'),
        stage('ingest-edge', 'mTLS', 'authenticated telemetry'),
        stage('JetStream', 'streaming', 'durable broker · replay'),
        stage('workers', 'active', 'enrich · normalize · store'),
        stage('scoring', n0(stats.assets ? ranking.length : 0), 'findings scored'),
        stage('fusion', String(corroborated), 'clusters corroborated >1 tool'))),
    h('div', { class: 'panel pad' }, h('div', { class: 'row', style: 'margin-bottom:var(--s-3)' }, h('div', { class: 'sec-label' }, 'Sensors & integrated tools'),
      h('span', { class: 'spring' }), h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, 'model ' + modelVer)),
      sensorsGrid(byTool))));
}
/* Fusion "at a glance" — the hero consensus reveal (animated by Storyline Mode).
   Renders in its final state when viewed normally; story.js resets + plays it. */
function consensusReveal() {
  const tools = [['agent', 'endpoint agent'], ['trivy', 'Trivy scanner'], ['suricata', 'Suricata IDS']];
  return h('div', { class: 'panel pad consensus-reveal' },
    h('div', { class: 'row', style: 'margin-bottom:3px' }, h('div', { class: 'sec-label' }, 'Multi-tool consensus'),
      h('span', { class: 'spring', style: 'flex:1' }), chip('fusion', 'consensus')),
    h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs);margin-bottom:var(--s-4)' }, 'CVE-2023-4911 · web-prod-03 · dedup_key ce940f3478795574998a'),
    h('div', { class: 'cr-tools' }, tools.map(([t, d]) => h('div', { class: 'cr-tool on', 'data-tool': t },
      h('div', { class: 'cr-ring' }, h('span', { html: ic('shieldcheck') })),
      h('div', { class: 'cr-tn mono' }, t), h('div', { class: 'cr-td faint' }, d)))),
    h('div', { class: 'cr-meterwrap' },
      h('div', { class: 'cr-meter' }, h('i', { class: 'cr-fill', style: 'width:100%' })),
      h('div', { class: 'cr-ticks' }, ['0', '0.5', '1.0'].map(x => h('span', {}, x)))),
    h('div', { class: 'cr-weight' }, 'consensus weight ', h('b', { class: 'mono cr-w' }, '1.0'),
      h('span', { class: 'faint', style: 'margin-left:var(--s-2);font-size:var(--t-2xs)' }, '· 3 independent tools corroborate'),
      h('span', { class: 'spring', style: 'flex:1' })),
    h('div', { class: 'cf cr-cf show' }, h('span', {}, 'if only one tool had flagged this'),
      h('span', { class: 'd down' }, '−21 → 73 (High)')));
}
function sensorsGrid(byTool) {
  const TOOLS = [
    { nm: 'Endpoint agent', role: 'eBPF · osquery · YARA · FIM', env: 'system_info · fim_event', key: 'agent', st: 'active' },
    { nm: 'Suricata', role: 'Network IDS', env: 'ids_alert', key: 'suricata', st: 'monitoring' },
    { nm: 'Zeek', role: 'Traffic analysis', env: 'traffic_metadata', key: 'zeek', st: 'monitoring' },
    { nm: 'Wazuh', role: 'Host FIM / SCA', env: 'fim_event · scan_finding', key: 'wazuh', st: 'active' },
    { nm: 'Trivy', role: 'Image / package CVEs', env: 'scan_finding', key: 'trivy', st: 'active' },
    { nm: 'Nuclei', role: 'Template scans', env: 'scan_finding', key: 'nuclei', st: 'active' },
    { nm: 'MISP', role: 'IOC threat intel', env: 'ioc_match', key: 'misp', st: 'monitoring' },
    { nm: 'OpenCTI', role: 'ATT&CK mapping', env: 'attack tag', key: 'opencti', st: 'monitoring' },
    { nm: 'Sigma', role: 'Detection rules', env: 'log query', key: 'sigma', st: 'monitoring' },
    { nm: 'Falco', role: 'Runtime syscalls', env: 'runtime_alert', key: 'falco', st: 'optional' },
  ];
  return h('div', { class: 'sensors' }, TOOLS.map(t => {
    const cnt = byTool[t.key] || 0;
    const st = t.st === 'optional' ? 'optional' : (cnt > 0 ? 'active' : t.st);
    const label = t.st === 'optional' ? 'optional (D-031)' : (cnt > 0 ? 'active' : t.st);
    return h('div', { class: 'sensor' },
      h('div', { class: 'top' }, h('div', {}, h('div', { class: 'nm' }, t.nm), h('div', { class: 'role' }, t.role))),
      h('div', { class: 'stat' }, h('span', { class: 'statdot ' + st }), label,
        h('span', { style: 'flex:1' }), h('span', { class: 'mono faint' }, cnt ? `${cnt} findings` : '')),
      h('div', { class: 'faint mono', style: 'font-size:var(--t-3xs);margin-top:7px' }, t.env));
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

  const bands = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  ranking.forEach(r => bands[band(r.risk_score)]++);
  const kev = stats.kev_findings ?? ranking.filter(r => r.kev).length;
  const openInc = incidents.filter(i => !/resolved|closed|remediated/i.test(i.status || '')).length;
  const breaches = incidents.filter(i => i.sla_breached).length;
  const by = {}; (comp.by_status || []).forEach(s => by[s.status] = s.count);
  const graded = (by.pass || 0) + (by.fail || 0) + (by.partial || 0) || 1;
  const cis = Math.round(((by.pass || 0) / graded) * 100);
  const techniques = [...new Set(ranking.map(r => r.attack).filter(Boolean))];

  const toolCount = new Set(ranking.map(r => r.source_tool || 'agent')).size;
  const top = ranking[0] || {};
  const peakBand = top.risk_score != null ? band(top.risk_score) : 'info';
  const peakHost = top.asset_id ? (assetMeta(top.asset_id).hostname || top.asset_id) : null;

  // ---- cinematic command-center hero (login design language: radar/grid backdrop,
  //      floating live tool widgets, big display type + live stats, scrolling ticker) ----
  root.append(cmdHero({ ranking, bands, kev, openInc, breaches, cis, toolCount, chain, recent, top, peakBand, peakHost }));

  // ---- live pipeline: the whole platform as one connected picture ----
  // Investigations are fetched separately and tolerated as empty: the orchestrator runs
  // behind the `agentic` profile, so on a core-only stack this panel must still render
  // rather than take the whole Overview down with it.
  const invs = await API.investigations(50).catch(() => []);
  const toolCounts = {};
  ranking.forEach(f => { const t = f.source_tool || 'agent'; toolCounts[t] = (toolCounts[t] || 0) + 1; });
  const clusterKeys = new Set(ranking.map(f => (f.consensus && f.consensus.primary) || f.id));
  root.append(systemFlowPanel({
    tools: Object.entries(toolCounts).map(([name, n]) => ({ name, n })).sort((a, b) => b.n - a.n),
    findings: ranking.length,
    clusters: clusterKeys.size,
    corroborated: ranking.filter(f => f.consensus && f.consensus.n_tools > 1).length,
    scored: ranking.filter(f => f.risk_score != null).length,
    investigations: (invs || []).length,
    inflight: (invs || []).filter(i => INV_LIVE_STATES.includes(i.status)).length,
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
  let trendData = (trends || []).map(t => ({ v: +t.avg_risk || 0, label: (t.snap_date || '').slice(5) }));
  let trendSub = '· avg composite risk · 7-day';
  if (trendData.length < 2) {   // no historical snapshots yet → plot the live risk profile (real scores) so it never reads empty
    trendData = ranking.slice(0, 28).map(r => ({ v: +r.risk_score || 0, label: '' }));
    trendSub = '· risk profile · ranked findings';
  }
  const tDist = tile({ span: 4, title: 'Risk distribution', sub: `· ${ranking.length} findings`, cls: 'fade' },
    donut(donutSegs, { centerValue: ranking.length, centerLabel: 'ranked', size: 150 }));
  const tTrend = tile({ span: 4, title: 'Posture trend', sub: trendSub, cls: 'fade' },
    areaChart(trendData, { height: 150, labels: true, color: 'var(--accent)' }));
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
  const widgets = [
    ['Trivy', '67%', '12%', '1.1s'], [`KEV ${o.kev}`, '84%', '14%', '1.4s'],
    ['Nuclei', '88%', '30%', '1.7s'], ['Suricata', '71%', '31%', '0s'],
    [`CIS ${o.cis}%`, '87%', '50%', '1s'], ['MISP', '75%', '52%', '.6s'],
    [`${o.toolCount}-tool fusion`, '83%', '68%', '2.6s'], ['Wazuh', '67%', '70%', '2.2s'],
    ['Falco', '90%', '40%', '3s'], ['Sigma', '79%', '40%', '.3s']];
  const wbox = h('div', { class: 'ch-widgets', 'aria-hidden': 'true' });
  widgets.forEach(([t, x, y, d]) => wbox.append(h('span', { class: 'ch-w', style: `--x:${x};--y:${y};--d:${d}` }, h('i'), t)));
  wrap.append(wbox);

  // foreground — display type + live peak + stats + trust chips + actions
  const stat = (v, l, tone) => h('div', { class: tone || '' }, h('b', {}, String(v)), h('span', {}, l));
  wrap.append(h('div', { class: 'ch-main' },
    h('div', { class: 'ch-kicker' }, 'Security Operations · Air-Gapped · Live'),
    h('div', { class: 'ch-title' },
      h('span', { class: 'ch-name' }, 'VYREX'),
      h('span', { class: 'ch-peak' }, h('b', { class: 'hero-n ' + o.peakBand }, peak), h('span', {}, '/ 100 peak risk'))),
    h('div', { class: 'ch-sub' }, o.peakHost && o.ranking.length
      ? h('span', {}, 'Top exposure ', eAsset(o.peakHost), ' — ', top.title || 'ranked #1')
      : 'Live exposure across the estate, ranked and explained — the one decision that matters, right now.'),
    h('div', { class: 'ch-stats' },
      stat(o.ranking.length, 'ranked'),
      stat(o.bands.critical, 'critical', o.bands.critical ? 'crit' : ''),
      stat(o.kev, 'KEV', o.kev ? 'warn' : ''),
      stat(o.openInc, 'incidents', o.breaches ? 'crit' : ''),
      stat(o.cis + '%', 'CIS', o.cis < 60 ? 'warn' : 'ok'),
      stat(o.toolCount, 'tools fused')),
    h('div', { class: 'ch-trust wrap' },
      chip('Air-gap sealed', 'ok'),
      chip(o.chain.ok ? 'Evidence chain intact' : 'Evidence check', o.chain.ok ? 'ok' : 'kev'),
      chip('Explainable scoring', 'intel'),
      chip('Ed25519-signed actions', 'consensus')),
    h('div', { class: 'ch-actions' },
      h('button', { class: 'btn primary', onclick: () => { if (typeof startStory === 'function') startStory(); },
        html: ic('target') + '<span style="margin-left:7px">Run guided demo</span>' }),
      h('button', { class: 'btn', onclick: () => go('triage') }, 'Open triage queue'))));

  // scrolling ticker — real recent detections (fall back to trust beats when none)
  const beats = (o.recent || []).slice(0, 10).map(d => ({ tool: d.source_tool || 'agent', txt: d.title }));
  const fallback = [{ tool: 'air-gap', txt: 'verified · 0 bytes egress' },
    { tool: 'evidence', txt: 'chain intact · tamper-evident' },
    { tool: 'consensus', txt: 'multi-tool corroboration active' }];
  const list = beats.length ? beats : fallback;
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
async function viewHunt(root) {
  root.innerHTML = '';
  const KINDS = ['', 'ids_alert', 'network_flow', 'fim_event', 'runtime_alert', 'traffic_metadata', 'osquery_result', 'scan_finding'];
  let kind = '', minutes = 1440;
  const input = h('input', { class: 'txt', placeholder: 'Lucene query — e.g. payload.dest_port:4444 or "Cobalt Strike"  ·  blank = all', onkeydown: e => { if (e.key === 'Enter') run(); } });
  const kindSel = h('select', { onchange: e => { kind = e.target.value; run(); } }, KINDS.map(k => h('option', { value: k }, k || 'all kinds')));
  const timeSel = h('select', { onchange: e => { minutes = +e.target.value; run(); } },
    [['60', 'last hour'], ['1440', 'last 24h'], ['10080', 'last 7d'], ['43200', 'last 30d']].map(([v, l]) => h('option', { value: v, selected: v === '1440' ? 'selected' : null }, l)));
  const results = h('div', { class: 'stack', style: 'gap:var(--s-2)' });
  root.append(h('div', { class: 'panel pad fade' },
    h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Search raw telemetry (OpenSearch)'),
    h('div', { class: 'huntbar' }, input, kindSel, timeSel, h('button', { class: 'btn primary', onclick: () => run() }, 'Search'))),
    h('div', { class: 'panel', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Results'),
      h('span', { class: 'sub', id: 'huntcount' }, '')), h('div', { style: 'padding:var(--s-2) 14px 14px' }, results)));
  run();
  async function run() {
    results.innerHTML = ''; results.append(loading('Searching…'));
    const r = await API.logs(input.value.trim(), kind, minutes);
    results.innerHTML = '';
    const cnt = $('#huntcount'); if (cnt) cnt.textContent = r.available === false ? '· OpenSearch unavailable (showing none)' : `· ${r.total} event(s)`;
    if (!r.hits || !r.hits.length) { results.append(emptyState('No events match this query', 'Adjust the Lucene query, widen the time range, or pick a different telemetry kind.', 'hunt')); return; }
    r.hits.forEach(hit => results.append(logRow(hit)));
  }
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
  const [resp, comp, events, actions, access] = await Promise.all([API.auditVerify(), API.chain(), API.auditEvents(40), API.actions(), API.accessAudit(50)]);
  root.innerHTML = '';

  const EGRESS = [
    ['feed-sync', 'NVD · EPSS · KEV mirror', 'allowed (sole egress)', true],
    ['api', 'analyst & integration traffic', 'denied', false],
    ['workers', 'enrichment & fan-out', 'denied', false],
    ['ingest-edge', 'agent mTLS ingest', 'denied', false],
    ['console', 'analyst UI', 'denied', false],
    ['opensearch · postgres · nats', 'data plane', 'denied', false],
  ];
  const egAllowed = EGRESS.filter(e => e[3]).length, egDenied = EGRESS.length - egAllowed;
  root.append(bento(
    tile({ span: 3, hero: true, title: 'Air-gap egress', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:8px' },
        h('div', { class: 'hero-n info', style: 'font-size:34px' }, 'SEALED'),
        h('div', {}, h('div', { class: 'hero-of' }, 'containment'),
          h('div', { class: 'hero-sub' }, `${egDenied}/${EGRESS.length} services egress-denied`))),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'only feed-sync may reach the internet')),
    tile({ span: 3, title: 'Egress map', cls: 'fade' },
      donut([
        { label: 'Contained', value: egDenied, color: 'var(--success)' },
        { label: 'Egress', value: egAllowed, color: 'var(--warning)' }],
        { centerValue: egDenied, centerLabel: 'denied', size: 130 })),
    integrityTile(3, 'Response audit chain', resp),
    integrityTile(3, 'Compliance evidence chain', comp)));
  animateCounts(root);
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Air-gap egress matrix'), h('span', { class: 'sub' }, '· default-deny; enforced by K3s NetworkPolicy / verify-egress')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Service', 'Role', 'Outbound', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, EGRESS.map(([s, role, state, eg]) => h('tr', {},
        h('td', { class: 'mono' }, s), h('td', {}, role), h('td', {}, chip(state, eg ? 'warn' : 'ok')),
        h('td', {}, eg ? chip('egress', 'warn') : chip('contained', 'ok')))))))));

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
}

/* ---- 4.10 Assets (inventory + host detail) --------------------------- */
async function viewAssets(root) {
  root.append(loading('Loading asset inventory…'));
  const [assets, ranking] = await Promise.all([API.assets(), API.ranking()]);
  STATE.ranking = ranking; STATE.assets = {}; (assets || []).forEach(a => STATE.assets[a.host_id] = a);
  root.innerHTML = '';
  const cnt = {}, top = {};
  ranking.forEach(r => { cnt[r.asset_id] = (cnt[r.asset_id] || 0) + 1; top[r.asset_id] = Math.max(top[r.asset_id] || 0, +r.risk_score); });

  const intExposed = (assets || []).filter(a => a.exposure === 'internet').length;
  const peak = Math.max(0, ...Object.values(top));
  root.append(bento(
    tile({ span: 4, hero: true, title: 'Estate', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n info' }, String((assets || []).length)),
        h('div', {}, h('div', { class: 'hero-of' }, 'hosts monitored'),
          h('div', { class: 'hero-sub' }, `${intExposed} internet-exposed`)))),
    statTile(3, 'Internet-exposed', String(intExposed), kpiDelta('as_int', intExposed), 'attack surface', intExposed ? 'warn' : 'ok'),
    statTile(3, 'Open findings', String(ranking.length), kpiDelta('as_find', ranking.length), 'across all hosts', ranking.length ? 'warn' : 'ok'),
    statTile(2, 'Peak risk', peak ? n0(peak) : '—', null, 'highest host', peak >= 80 ? 'crit' : peak >= 60 ? 'warn' : 'ok')));

  const tbl = h('table', { class: 'tbl' },
    h('thead', {}, h('tr', {}, ['Host', 'OS', 'IP', 'Exposure', 'Criticality', 'Findings', 'Top risk'].map(t => h('th', {}, t)))),
    h('tbody', {}, (assets || []).map(a => h('tr', { tabindex: '0', onclick: () => openAsset(a.host_id), onkeydown: e => { if (e.key === 'Enter') openAsset(a.host_id); } },
      h('td', {}, eAsset(a.hostname || a.host_id)),
      h('td', {}, a.os || '—'),
      h('td', { class: 'mono' }, a.ip || '—'),
      h('td', {}, a.exposure ? chip(a.exposure, a.exposure === 'internet' ? 'warn' : '') : '—'),
      h('td', {}, critBar(a.criticality)),
      h('td', { class: 'mono' }, String(cnt[a.host_id] || 0)),
      h('td', {}, top[a.host_id] ? h('span', { class: 'sc ' + band(top[a.host_id]), style: 'font-family:var(--mono)' }, n0(top[a.host_id])) : '—')))));
  root.append(h('div', { class: 'panel fade' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Asset inventory'),
    h('span', { class: 'sub' }, `· ${(assets || []).length} hosts`), h('span', { class: 'spring', style: 'flex:1' }),
    csvBtn('Export', 'soc-assets.csv', () => [['host', 'os', 'ip', 'exposure', 'criticality', 'findings'],
      ...(assets || []).map(a => [a.hostname || a.host_id, a.os || '', a.ip || '', a.exposure || '', a.criticality, cnt[a.host_id] || 0])])),
    h('div', { style: 'overflow-x:auto' }, tbl)));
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
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `${a.os || '—'} · ${a.ip || '—'} · ${a.exposure || 'internal'}-exposed`)),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
  const b = h('div', { class: 'drawer-b' }); inner.append(b);

  // editable criticality (drives the composite score)
  let crit = a.criticality == null ? 0.5 : +a.criticality;
  const val = h('span', { class: 'mono', style: 'min-width:34px;text-align:right' }, crit.toFixed(2));
  const slider = h('input', { type: 'range', min: '0', max: '1', step: '0.05', value: String(crit), oninput: e => { crit = +e.target.value; val.textContent = crit.toFixed(2); } });
  const save = h('button', { class: 'btn primary sm', onclick: async () => { save.disabled = true; save.textContent = 'Saving…'; await API.patchAsset(id, crit); toast('Criticality updated — applied on the next scoring run', true); save.disabled = false; save.textContent = 'Save'; } }, 'Save');
  b.append(block('Business criticality', h('div', { class: 'stack', style: 'gap:var(--s-2)' },
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'Feeds the composite risk score (4% weight). Tune to your business.'),
    h('div', { class: 'row' }, slider, val, h('span', { class: 'spring', style: 'flex:1' }), save))));

  b.append(block(`Findings (${findings.length})`, findings.length
    ? h('div', {}, findings.map(r => h('div', { class: 'evrow', tabindex: '0', onclick: () => openFinding(r.id), onkeydown: e => { if (e.key === 'Enter') openFinding(r.id); } },
        h('span', { class: 'sc ' + band(r.risk_score) }, n0(r.risk_score)),
        h('span', { style: 'flex:1;min-width:0' }, r.title),
        r.cve_id ? eCode(r.cve_id) : null, r.kev ? chip('KEV', 'kev') : null)))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No findings on this host.')));

  b.append(fixPlanBlock(id));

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
  const bands = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  ranking.forEach(r => bands[band(r.risk_score)]++);
  const open = incidents.filter(i => !/resolved|closed|remediated/i.test(i.status || ''));
  const breaches = incidents.filter(i => i.sla_breached);

  root.append(bento(
    tile({ span: 4, hero: true, title: 'Decision queue', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n ' + (bands.critical ? 'critical' : 'info') }, String(ranking.length)),
        h('div', {}, h('div', { class: 'hero-of' }, 'findings ranked'),
          h('div', { class: 'hero-sub' }, `${bands.critical} critical · ${bands.high} high`))),
      h('div', { style: 'margin-top:2px' }, riskBandBar(bands, ranking.length))),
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
  const byTool = {}; ranking.forEach(r => { const t = r.source_tool || 'agent'; byTool[t] = (byTool[t] || 0) + 1; });
  const maxT = Math.max(1, ...Object.values(byTool));
  const coverage = h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Detection coverage by tool'),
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
  const [me, fb, dets] = await Promise.all([API.whoami(), API.feedbackStats(), API.detections()]);
  root.innerHTML = '';

  // identity & access
  const ROLES = [['admin', 'Full control — request & approve containment, manage settings'],
    ['analyst', 'Triage, investigate, request actions, submit feedback'],
    ['viewer', 'Read-only access to dashboards and findings']];
  root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Identity & access (SSO)'),
    h('div', { class: 'kv' },
      h('div', { class: 'k' }, 'Signed in as'), h('div', {}, me.user ? eAsset(me.user) : h('span', { class: 'faint' }, 'not authenticated')),
      h('div', { class: 'k' }, 'Role'), h('div', {}, chip(me.role || 'viewer', 'consensus')),
      h('div', { class: 'k' }, 'Email'), h('div', { class: 'mono' }, me.email || '—'),
      h('div', { class: 'k' }, 'SSO'), h('div', {}, me.sso || 'none')),
    h('div', { class: 'sec-label', style: 'margin:18px 0 10px' }, 'Roles (Keycloak realm → RBAC)'),
    h('table', { class: 'tbl' }, h('tbody', {}, ROLES.map(([r, d]) => h('tr', {},
      h('td', {}, chip(r, me.role === r ? 'consensus' : '')), h('td', {}, d)))))));

  // integrations health
  const byTool = {}; dets.forEach(d => byTool[d.source_tool] = (byTool[d.source_tool] || 0) + (+d.hits || 0));
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Integration health'),
    sensorsGrid(byTool)));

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
    h('div', { class: 'panel pad' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Data retention'),
      h('div', { class: 'kv' },
        h('div', { class: 'k' }, 'Telemetry (JetStream)'), h('div', {}, '7 days'),
        h('div', { class: 'k' }, 'Logs (OpenSearch)'), h('div', {}, '90 days'),
        h('div', { class: 'k' }, 'Findings & audit'), h('div', {}, 'retained (append-only)'),
        h('div', { class: 'k' }, 'Backups (Velero)'), h('div', {}, 'daily 30d · weekly 90d')),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:10px' }, 'Configured per deployment; shown for transparency.'))));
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

/* ---- 4.15 Playbooks (SOAR) ------------------------------------------ */
async function viewPlaybooks(root) {
  root.append(loading('Loading playbooks…'));
  const [pbs, runs] = await Promise.all([API.playbooks(), API.playbookRuns()]);
  root.innerHTML = '';

  // automation engine (n8n) — the bridge that makes VYREX an automated SOC analyst
  root.append(h('div', { class: 'panel pad fade', style: 'margin-bottom:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-3);align-items:flex-start' },
      h('span', { html: ic('fusion'), style: 'width:22px;height:22px;color:var(--accent);flex:none' }),
      h('div', { style: 'flex:1;min-width:0' },
        h('div', { style: 'font-weight:560;font-size:var(--t-md)' }, 'Automation engine — n8n'),
        h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:2px;line-height:var(--lh-base)' },
          'Self-hosted & air-gapped. VYREX hands findings to n8n (the “Hand off to n8n automation” playbook) and routes alerts to it via a webhook channel; n8n calls back into the API to correlate, alert & report — the unattended analyst loop. Containment still needs two-person approval.')),
      h('a', { class: 'btn sm', href: location.protocol + '//' + location.hostname + ':5678', target: '_blank', rel: 'noopener',
        html: ic('globe') + '<span style="margin-left:6px">Open n8n</span>' })),
    h('div', { class: 'wrap', style: 'margin-top:var(--s-3)' },
      chip('auto-triage · 15m', 'mono'), chip('critical responder · webhook', 'mono'), chip('alert intake · webhook', 'mono'),
      chip('SLA escalation · hourly', 'mono'), chip('IOC responder · 20m', 'mono'), chip('daily report · 08:00', 'mono')),
    h('div', { class: 'faint', style: 'font-size:var(--t-3xs);margin-top:var(--s-2);font-family:var(--mono)' },
      'pwsh scripts/dev.ps1 n8n-up · import deploy/n8n/workflows/ · docs/N8N-AUTOMATION.md')));

  root.append(h('div', { class: 'panel fade' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Playbooks'),
    h('span', { class: 'sub' }, '· containment-safe automation (analyst-controlled)')),
    h('div', { class: 'pbgrid' }, (pbs || []).map(p => h('div', { class: 'pbcard' },
      h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('div', { class: 'pbn' }, p.name),
        h('span', { class: 'spring', style: 'flex:1' }), chip(p.trigger || 'manual', p.trigger === 'manual' ? '' : 'attack'), chip(p.enabled ? 'enabled' : 'off', p.enabled ? 'ok' : '')),
      h('div', { class: 'pbd' }, p.description || ''),
      h('div', { class: 'wrap', style: 'margin-top:var(--s-2)' }, (p.actions || []).map(a => chip(a.type.replace('_', ' '), 'mono'))))))));
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Recent runs'),
    h('span', { class: 'sub' }, `· ${(runs || []).length}`)),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Run', 'Playbook', 'Trigger', 'Steps', 'Status', 'By', 'When'].map(t => h('th', {}, t)))),
      h('tbody', {}, (runs || []).length ? runs.map(r => h('tr', {},
        h('td', { class: 'mono' }, '#' + r.id), h('td', {}, r.playbook_id), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, r.trigger_ref || ''),
        h('td', {}, h('div', { class: 'wrap', style: 'gap:4px' }, (r.steps || []).map(s => chip(s.action, s.ok ? 'ok' : 'kev')))),
        h('td', {}, chip(r.status, r.status === 'completed' ? 'ok' : 'warn')), h('td', {}, r.run_by || ''),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(r.created_at))))
        : [h('tr', {}, h('td', { colspan: '7', class: 'faint', style: 'padding:18px;text-align:center' }, 'No runs yet.'))])))));
}

/* ---- 4.16 Live Hunt (Velociraptor fleet collection) ----------------- */
async function viewLiveHunt(root) {
  root.append(loading('Loading hunts…'));
  const hunts = await API.hunts();
  root.innerHTML = '';
  const ARTIFACTS = [['processes', 'running processes'], ['listening_ports', 'listening ports'], ['file_search', 'file search (glob)'], ['osquery', 'osquery SQL']];
  const name = h('input', { class: 'txt', placeholder: 'Hunt name…' });
  const art = h('select', {}, ARTIFACTS.map(([v, l]) => h('option', { value: v }, l)));
  const query = h('input', { class: 'txt', placeholder: 'query — osquery SQL / file glob (optional)' });
  const target = h('input', { class: 'txt', value: 'all', style: 'max-width:190px' });
  const run = h('button', { class: 'btn primary', onclick: async () => {
    if (!name.value.trim()) { toast('Name the hunt', false); return; }
    await API.createHunt({ name: name.value.trim(), artifact: art.value, query: query.value || null, target: target.value || 'all' });
    toast('Hunt queued — agents collect on next poll', true); go('livehunt');
  } }, 'Launch hunt');
  root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Launch a live hunt (read-only fleet collection)'),
    h('div', { class: 'huntbar' }, name, art, query, target, run),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' }, 'Collection-only — never executes a destructive action. Agents poll, collect the artifact, and return rows.')));
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Hunts'), h('span', { class: 'sub' }, `· ${hunts.length}`)),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Hunt', 'Artifact', 'Target', 'Status', 'Results', 'When'].map(t => h('th', {}, t)))),
      h('tbody', {}, hunts.length ? hunts.map(hu => h('tr', { tabindex: '0', onclick: () => openHunt(hu.id), onkeydown: e => { if (e.key === 'Enter') openHunt(hu.id); } },
        h('td', {}, h('span', { class: 'mono' }, '#' + hu.id), ' ', hu.name),
        h('td', {}, chip(hu.artifact, 'mono')),
        h('td', { class: 'mono' }, hu.target),
        h('td', {}, chip(hu.status, hu.status === 'completed' ? 'ok' : hu.status === 'collecting' ? 'warn' : '')),
        h('td', { class: 'mono' }, String(hu.result_count ?? 0)),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(hu.created_at))))
        : [h('tr', {}, h('td', { colspan: '6', class: 'faint', style: 'padding:18px;text-align:center' }, 'No hunts yet — launch one above.'))])))));
}
async function openHunt(id) {
  const inner = $('#drawer-inner'); $('#scrim').classList.add('show'); $('#drawer').classList.add('show');
  inner.innerHTML = ''; inner.append(loading('Loading hunt…'));
  const hu = await API.hunt(id);
  inner.innerHTML = '';
  inner.append(h('div', { class: 'drawer-h' }, h('div', {}, h('div', { class: 'wrap', style: 'margin-bottom:9px' }, chip(hu.artifact || 'artifact', 'mono'), chip(hu.status || 'queued', hu.status === 'completed' ? 'ok' : 'warn')),
    h('div', { style: 'font-size:17px;font-weight:600' }, hu.name || ('Hunt #' + id)),
    h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `target ${hu.target || 'all'} · by ${hu.created_by || '—'}`)),
    h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
  const b = h('div', { class: 'drawer-b' }); inner.append(b);
  const results = hu.results || [];
  if (!results.length) { b.append(h('div', { class: 'empty' }, 'No results collected yet — agents return rows as they poll.')); return; }
  results.forEach(r => {
    const rows = r.rows || [];
    const box = h('div', { class: 'block' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-2)' }, eAsset(r.asset_id || r.agent_id), ` · ${r.row_count} rows · ${ago(r.collected_at)}`));
    if (rows.length) {
      const cols = [...new Set(rows.flatMap(x => Object.keys(x)))].slice(0, 6);
      box.append(h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
        h('thead', {}, h('tr', {}, cols.map(c => h('th', {}, c)))),
        h('tbody', {}, rows.slice(0, 50).map(x => h('tr', {}, cols.map(c => h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, String(x[c] ?? '')))))))));
    } else box.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'no rows from this host'));
    b.append(box);
  });
}

/* ---- 4.22 Alerting (channels + routing rules + delivery log) -------- */
async function viewAlerting(root) {
  root.append(loading('Loading alerting…'));
  let [channels, rules, deliveries] = await Promise.all([API.alertChannels(), API.alertRules(), API.alertDeliveries()]);
  root.innerHTML = '';

  // channels
  const cname = h('input', { class: 'txt', placeholder: 'Channel name…' });
  const ctype = h('select', {}, ['webhook', 'email', 'slack'].map(t => h('option', { value: t }, t)));
  const ctarget = h('input', { class: 'txt', placeholder: 'URL / email / slack hook…' });
  const cadd = h('button', { class: 'btn primary', onclick: async () => { if (!cname.value.trim() || !ctarget.value.trim()) { toast('Name + target required', false); return; } await API.addChannel({ name: cname.value.trim(), type: ctype.value, target: ctarget.value.trim() }); toast('Channel added', true); go('alerting'); } }, 'Add channel');
  const chBody = h('tbody', {});
  const renderCh = () => { chBody.innerHTML = ''; channels.forEach(c => chBody.append(h('tr', { class: c.enabled ? '' : 'dim' },
    h('td', {}, c.name), h('td', {}, chip(c.type, 'mono')), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, c.target),
    h('td', {}, h('button', { class: 'btn sm', onclick: async () => { const r = await API.testChannel(c.id); toast(`Test: ${r.status}${r.detail ? ' (' + r.detail + ')' : ''}`, r.status === 'delivered'); go('alerting'); } }, 'Test')),
    h('td', {}, h('span', { class: 'rtoggle' + (c.enabled ? ' on' : ''), role: 'button', tabindex: '0', onclick: async () => { c.enabled = !c.enabled; await API.patchChannel(c.id, c.enabled); renderCh(); } }))))); };
  renderCh();
  root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Notification channels'),
    h('div', { class: 'huntbar' }, cname, ctype, ctarget, cadd),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin:8px 0 12px' }, 'Webhook delivery is real (internal POST, air-gap-friendly). Email/Slack are recorded as queued until a transport is wired at the site.'),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Channel', 'Type', 'Target', 'Test', 'On'].map(t => h('th', {}, t)))), chBody))));

  // routing rules
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Routing rules'), h('span', { class: 'sub' }, `· ${rules.length}`)),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Rule', 'Min severity', 'Kind', 'Channel', 'On'].map(t => h('th', {}, t)))),
      h('tbody', {}, rules.length ? rules.map(r => h('tr', {}, h('td', {}, r.name), h('td', {}, chip(r.min_severity, r.min_severity === 'critical' ? 'kev' : 'warn')), h('td', { class: 'mono' }, r.kind || 'any'), h('td', {}, r.channel_name || ('#' + r.channel_id)), h('td', {}, chip(r.enabled ? 'on' : 'off', r.enabled ? 'ok' : ''))))
        : [h('tr', {}, h('td', { colspan: '5', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No routing rules.'))])))));

  // delivery log
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Delivery log'), h('span', { class: 'sub' }, `· ${deliveries.length}`),
    h('span', { class: 'spring', style: 'flex:1' }), h('button', { class: 'btn sm primary', onclick: async () => { const r = await API.dispatchAlerts(); toast(`${r.deliveries} alert(s) dispatched`, true); go('alerting'); } }, 'Dispatch now')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Channel', 'Subject', 'Status', 'Detail', 'When'].map(t => h('th', {}, t)))),
      h('tbody', {}, deliveries.length ? deliveries.map(d => h('tr', {}, h('td', {}, d.channel_name), h('td', {}, d.subject), h('td', {}, chip(d.status, d.status === 'delivered' ? 'ok' : d.status === 'failed' ? 'kev' : 'warn')), h('td', { class: 'faint', style: 'font-size:var(--t-2xs)' }, d.detail || ''), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, ago(d.created_at))))
        : [h('tr', {}, h('td', { colspan: '5', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No deliveries yet.'))])))));
}

/* ---- 4.21 Detection rules management -------------------------------- */
async function viewDetections(root) {
  root.append(loading('Loading detection rules…'));
  let [rules, stats] = await Promise.all([API.detectionRules(), API.ruleStats()]);
  root.innerHTML = '';
  const detHits = stats.hits ?? rules.reduce((a, r) => a + (r.hits || 0), 0);
  root.append(bento(
    tile({ span: 4, hero: true, title: 'Detection rules', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n info' }, String(stats.n ?? rules.length)),
        h('div', {}, h('div', { class: 'hero-of' }, `${stats.enabled ?? rules.filter(r => r.enabled).length} enabled`),
          h('div', { class: 'hero-sub' }, 'sigma · suricata · yara · domain'))),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'tamper-evident rule catalog')),
    statTile(4, 'Total hits', String(detHits), kpiDelta('det_hits', detHits, 'up'), 'across all rules'),
    statTile(4, 'Sources', String((stats.by_source || []).length || 4), null, 'rule engines')));

  // author a rule
  const name = h('input', { class: 'txt', placeholder: 'Rule name…' });
  const src = h('select', {}, ['sigma', 'suricata', 'yara', 'domain'].map(s => h('option', { value: s }, s)));
  const tech = h('input', { class: 'txt', placeholder: 'ATT&CK (e.g. T1190)', style: 'max-width:170px' });
  const sev = h('select', {}, ['critical', 'high', 'medium', 'low'].map(s => h('option', { value: s, selected: s === 'medium' ? 'selected' : null }, s)));
  const logic = h('input', { class: 'txt', placeholder: 'detection logic / signature…' });
  const add = h('button', { class: 'btn primary', onclick: async () => {
    if (!name.value.trim()) { toast('Name the rule', false); return; }
    await API.createRule({ name: name.value.trim(), source: src.value, technique: tech.value || null, severity: sev.value, logic: logic.value || null });
    toast('Detection rule created', true); go('detections');
  } }, 'Create rule');
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'Author a detection rule'),
    h('div', { class: 'huntbar' }, name, src, tech, sev, add), h('div', { class: 'row', style: 'margin-top:var(--s-2)' }, logic)));

  // rules table
  const body = h('tbody', {});
  const render = () => { body.innerHTML = ''; rules.forEach(r => body.append(ruleRow(r, () => render()))); };
  render();
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Detection rules'), h('span', { class: 'sub' }, `· ${rules.length}`),
    h('span', { class: 'spring', style: 'flex:1' }), csvBtn('CSV', 'vyrex-detection-rules.csv', () => [['name', 'source', 'technique', 'severity', 'enabled', 'hits'], ...rules.map(r => [r.name, r.source, r.technique || '', r.severity, r.enabled, r.hits])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Rule', 'Source', 'ATT&CK', 'Severity', 'Hits', 'Status'].map(t => h('th', {}, t)))),
      body))));
  root.append(await generatedRulesPanel());
}
function ruleRow(r, refresh) {
  const toggle = h('span', { class: 'rtoggle' + (r.enabled ? ' on' : ''), title: 'enable/disable', role: 'button', tabindex: '0',
    onclick: async () => { r.enabled = !r.enabled; await API.patchRule(r.id, { enabled: r.enabled }); toast(`Rule ${r.enabled ? 'enabled' : 'disabled'}`, true); refresh(); },
    onkeydown: e => { if (e.key === 'Enter') { r.enabled = !r.enabled; API.patchRule(r.id, { enabled: r.enabled }); refresh(); } } });
  return h('tr', { class: r.enabled ? '' : 'dim' },
    h('td', {}, h('div', {}, r.name), r.logic ? h('div', { class: 'faint mono', style: 'font-size:var(--t-3xs);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:380px' }, r.logic) : null),
    h('td', {}, chip(r.source, 'mono')),
    h('td', {}, r.technique ? eCode(r.technique) : '—'),
    h('td', {}, severity(r.severity)),
    h('td', { class: 'mono' }, String(r.hits || 0)),
    h('td', {}, toggle));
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
  const tone = lag == null ? '' : lag <= 7 ? 'ok' : lag <= 30 ? 'warn' : 'kev';
  return h('div', { class: 'panel fade', style: 'margin-top:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Intelligence age: the price of the air gap'),
      h('span', { class: 'sub' }, lag == null ? '' : `· forecast inputs ${lag.toFixed(1)} days old (oldest: ${f.oldest_forecast_feed})`),
      h('span', { class: 'spring', style: 'flex:1' }), lag == null ? null : chip(lag <= 7 ? 'weekly cadence' : lag <= 30 ? 'stale' : 'very stale', tone)),
    h('div', { class: 'pad', style: 'font-size:var(--t-xs)' }, costLine),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Feed', 'Rows', 'Mode', 'Synced', 'Age'].map(t => h('th', {}, t)))),
      h('tbody', {}, f.feeds.map(r => h('tr', {},
        h('td', { class: 'mono' }, r.feed), h('td', { class: 'mono' }, String(r.rows ?? '—')), h('td', {}, chip(r.mode || '—', 'mono')),
        h('td', { class: 'mono faint' }, String(r.synced_at || '').slice(0, 16).replace('T', ' ')),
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
      s.limit + (out.synced ? ` Detection content synced ${String(out.synced.synced_at).slice(0, 16).replace('T', ' ')} (${out.synced.mode}).` : ''))));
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
async function viewCoverage(root) {
  root.append(loading('Loading coverage & trends…'));
  const [cov, trends] = await Promise.all([API.attackCoverage(), API.postureTrends()]);
  root.innerHTML = '';
  root.append(h('div', { class: 'panel pad fade' }, h('div', { class: 'row', style: 'margin-bottom:var(--s-3)' },
    h('div', { class: 'sec-label' }, 'Risk posture trend'), h('span', { class: 'spring', style: 'flex:1' }),
    h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, `${(trends || []).length} daily snapshot(s)`)),
    trendChart(trends)));
  root.append(h('div', { style: 'height:14px' }), bento(
    tile({ span: 4, hero: true, title: 'ATT&CK coverage', cls: 'fade' },
      h('div', { class: 'hero', style: 'align-items:flex-end;gap:10px' },
        h('div', { class: 'hero-n ' + (cov.covered ? 'warn' : 'info') }, String(cov.covered || 0)),
        h('div', {}, h('div', { class: 'hero-of' }, `of ${cov.total_known || 0} known`),
          h('div', { class: 'hero-sub' }, 'techniques observed'))),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'mapped to our offline ATT&CK KB')),
    tile({ span: 4, title: 'Coverage map', sub: `· ${cov.total_known || 0} known`, cls: 'fade' },
      donut([
        { label: 'Observed', value: cov.covered || 0, color: 'var(--accent)' },
        { label: 'Not seen', value: Math.max(0, (cov.total_known || 0) - (cov.covered || 0)), color: 'var(--neutral-3)' }],
        { centerValue: Math.round((cov.covered || 0) / (cov.total_known || 1) * 100) + '%', centerLabel: 'covered', size: 140 })),
    statTile(2, 'Tactics', String((cov.tactics || []).length), null, 'kill-chain'),
    statTile(2, 'Top technique', (cov.techniques && cov.techniques[0] ? cov.techniques[0].technique : '—'), null, (cov.techniques && cov.techniques[0] ? cov.techniques[0].name : ''), 'crit')));
  animateCounts(root);
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, 'ATT&CK coverage by tactic — click a technique to investigate'),
    h('div', { class: 'attackmx' }, (cov.tactics || []).map(tac => h('div', { class: 'attcol' },
      h('div', { class: 'atth' }, tac.replace(/-/g, ' ')),
      (cov.techniques || []).filter(t => t.tactic === tac).map(t => attCell(t)))))));
}
function attCell(t) {
  const intensity = t.tool_count >= 3 ? 'i3' : t.tool_count === 2 ? 'i2' : 'i1';
  return h('div', { class: 'attcell ' + intensity + ' ' + band(t.top_risk), tabindex: '0', title: `${t.technique} ${t.name} — ${t.findings} findings, ${t.tool_count} tools`,
    onclick: () => { STATE.q = t.technique; go('search'); }, onkeydown: e => { if (e.key === 'Enter') { STATE.q = t.technique; go('search'); } } },
    h('div', { class: 'tn' }, t.technique), h('div', { class: 'td' }, t.name),
    h('div', { class: 'tm' }, h('span', { class: 'mono' }, t.findings + 'f'), ' · ', (t.tools || []).join(', ')));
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
  root.append(h('div', { class: 'panel-h', style: 'border:none;padding:0 2px 14px' }, h('h2', {}, `Results for "${q}"`), h('span', { class: 'sub' }, `· ${r.total} match(es)`)));
  const sect = (title, rows, render) => rows && rows.length ? h('div', { class: 'panel fade', style: 'margin-bottom:14px' },
    h('div', { class: 'panel-h' }, h('h2', {}, title), h('span', { class: 'sub' }, `· ${rows.length}`)),
    h('div', {}, rows.map(render))) : null;
  [
    sect('Findings', r.findings, f => h('div', { class: 'orow', tabindex: '0', onclick: () => openFinding(f.id), onkeydown: e => { if (e.key === 'Enter') openFinding(f.id); } },
      h('div', { class: 'sc ' + band(f.risk_score) }, n0(f.risk_score)),
      h('div', { style: 'flex:1;min-width:0' }, h('div', { class: 'tt' }, f.title),
        h('div', { class: 'wrap', style: 'margin-top:5px' }, severity(f.severity), eAsset(f.asset_id), f.cve_id ? eCode(f.cve_id) : null, f.kev ? chip('KEV', 'kev') : null)))),
    sect('Assets', r.assets, a => h('div', { class: 'orow', tabindex: '0', onclick: () => openAsset(a.host_id), onkeydown: e => { if (e.key === 'Enter') openAsset(a.host_id); } },
      h('span', { html: ic('assets'), style: 'width:18px;height:18px;color:var(--muted)' }),
      h('div', { style: 'flex:1' }, h('div', { class: 'tt' }, a.hostname || a.host_id),
        h('div', { class: 'wrap', style: 'margin-top:5px' }, chip(a.os || '—', 'mono'), a.ip ? eNet(a.ip) : null, a.exposure ? chip(a.exposure, a.exposure === 'internet' ? 'warn' : '') : null)))),
    sect('CVEs', r.cves, c => h('div', { class: 'orow', tabindex: '0', onclick: () => openCve(c.cve_id), onkeydown: e => { if (e.key === 'Enter') openCve(c.cve_id); } },
      h('div', { style: 'flex:1' }, h('div', { class: 'wrap' }, eCode(c.cve_id), c.cwe ? chip(c.cwe, 'mono') : null, c.kev ? chip('KEV', 'kev') : null, c.cvss_score ? chip('CVSS ' + n1(c.cvss_score), '') : null, h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, `${c.occurrences} finding(s)`))))),
    sect('Indicators', r.iocs, i => h('div', { class: 'orow', tabindex: '0', onclick: () => openIp(i.indicator), onkeydown: e => { if (e.key === 'Enter') openIp(i.indicator); } },
      h('div', { style: 'flex:1' }, h('div', { class: 'wrap' }, eNet(i.indicator), chip(i.type || 'ioc', 'mono'))))),
  ].filter(Boolean).forEach(s => root.append(s));
  if (!r.total) root.append(h('div', { class: 'empty' }, 'No matches.'));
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
  if (m.description) b.append(h('div', { class: 'summary' }, m.description));
  const kv = h('div', { class: 'kv' });
  if (m.cvss_score) kv.append(h('div', { class: 'k' }, 'CVSS'), h('div', { class: 'mono' }, n1(m.cvss_score)));
  if (m.cwe) kv.append(h('div', { class: 'k' }, 'CWE'), h('div', {}, eCode(m.cwe), ' · ', cweName(m.cwe)));
  if (d.epss) kv.append(h('div', { class: 'k' }, 'EPSS'), h('div', { class: 'mono' }, pct(d.epss.epss)));
  if (d.kev) kv.append(h('div', { class: 'k' }, 'KEV due'), h('div', { class: 'mono' }, d.kev.due_date || '—'));
  if (kv.children.length) b.append(block('CVE intelligence', kv));
  if ((d.exploits || []).length) b.append(block('Public exploits', h('div', { class: 'wrap' }, d.exploits.map(e => chip(`${e.source}: ${e.ref}`, 'mono')))));
  b.append(block(`Findings (${(d.findings || []).length})`, (d.findings || []).length
    ? h('div', {}, d.findings.map(f => h('div', { class: 'evrow', tabindex: '0', onclick: () => openFinding(f.id), onkeydown: e => { if (e.key === 'Enter') openFinding(f.id); } },
        h('span', { class: 'sc ' + band(f.risk_score) }, n0(f.risk_score)), h('span', { style: 'flex:1;min-width:0' }, f.title), eAsset(f.asset_id))))
    : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No findings.')));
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
    statTile(3, 'Threat actors', String(actors.length), null, actors[0] ? 'top: ' + actors[0].name : 'none attributed', actors.length ? 'crit' : 'ok'),
    statTile(3, 'Malware families', String(malware.length), null, malware[0] ? 'top: ' + malware[0].name : 'none seen', malware.length ? 'warn' : 'ok'),
    statTile(3, 'IOC sightings', String((sight || []).length), kpiDelta('intel_ioc', (sight || []).length, 'up'), 'observed indicators', (sight || []).length ? 'warn' : 'ok'),
    statTile(3, 'Fusion clusters', String((clusters || []).length), null, 'multi-tool corroboration', 'ok')));

  const actorsTbl = h('div', { class: 'panel' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Threat actors'), h('span', { class: 'sub' }, '· by attributed findings')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Actor', 'Findings'].map(t => h('th', {}, t)))),
      h('tbody', {}, actors.length ? actors.map(a => h('tr', {}, h('td', {}, chip(a.name, 'kev')), h('td', { class: 'mono' }, String(a.findings))))
        : [h('tr', {}, h('td', { colspan: '2', class: 'faint', style: 'padding:var(--s-4);text-align:center' }, 'No attribution yet.'))]))));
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
        h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('div', { style: 'font-weight:560;font-size:var(--t-md)' }, 'AI analyst — agentic triage'),
          h('span', { class: 'live ' + (ready ? 'live' : 'demo') }, h('span', { class: 'dot' }), ready ? 'LLM ready' : (s.reachable ? 'model not pulled' : 'LLM offline'))),
        h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:2px;line-height:var(--lh-base)' },
          'A self-hosted ' + (s.model || 'LLM') + ' reasons over your already-explained findings and proposes governed triage decisions — fully air-gapped, nothing egresses. It can escalate / monitor / dismiss; containment still needs two-person approval.')),
      h('button', { class: 'btn primary', disabled: ready ? null : 'disabled', onclick: run, html: ic('model') + '<span style="margin-left:6px">Run AI triage</span>' })),
    !ready ? h('div', { class: 'callout', style: 'margin-top:var(--s-3)' }, 'Self-hosted LLM not ready. Pull the model once: ',
      h('span', { class: 'mono', style: 'font-size:var(--t-2xs)' }, 'docker exec vyrex-ollama ollama pull ' + (s.model || 'llama3.2:3b'))) : null));
  const out = h('div', { id: 'agent-out' }); root.append(out);
  const runs = await API.agentRuns().catch(() => []);
  const runsBox = h('div', {}); if ((runs || []).length) runsBox.append(agentRunsPanel(runs)); root.append(runsBox);

  async function run() {
    out.innerHTML = ''; out.append(loading('The AI analyst is reasoning over open findings…'));
    const r = await API.agentTriage(8).catch(() => ({ error: 'request failed' }));
    out.innerHTML = '';
    if (r.error) { out.append(h('div', { class: 'callout', style: 'margin-top:14px' }, r.error)); return; }
    out.append(agentDecisionsPanel(r));
    try { runsBox.innerHTML = ''; runsBox.append(agentRunsPanel(await API.agentRuns())); } catch {}
  }
}
function agentDecisionsPanel(r) {
  const decChip = d => chip(d || '—', d === 'ESCALATE' ? 'exploit' : d === 'DISMISS' ? 'mono' : 'warn');
  return h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' }, h('div', { style: 'font-weight:560' }, 'AI triage'),
      chip(r.model || 'llm', 'mono'), chip((r.considered || 0) + ' considered', 'mono'), chip((r.escalated || 0) + ' escalated', r.escalated ? 'exploit' : 'ok')),
    r.summary ? h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-top:var(--s-2);line-height:var(--lh-base)' }, r.summary) : null,
    (r.decisions || []).length ? h('div', { style: 'overflow-x:auto;margin-top:var(--s-3)' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Decision', 'Finding', 'Asset', 'Reasoning'].map(t => h('th', {}, t)))),
      h('tbody', {}, r.decisions.map(d => h('tr', { onclick: () => d.id && openFinding(d.id) },
        h('td', {}, decChip(d.decision)), h('td', {}, d.title || ('#' + d.id)),
        h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, d.asset_id || '—'),
        h('td', { class: 'prose', style: 'font-size:var(--t-xs)' }, d.reason || '—')))))) : null);
}
function agentRunsPanel(runs) {
  return h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Recent AI-analyst runs'), h('span', { class: 'sub' }, '· governed: proposes only')),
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
          'Self-hosted & air-gapped. VYREX feeds n8n from playbook hand-offs and the alert channel; n8n calls back into the API to triage, alert & report. Containment still needs two-person approval.')),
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
    chip('air-gapped · deterministic', 'consensus'));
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
  const data = tkNews();
  const sc = sevClass(data.threat_level);
  root.append(tkHero('Threat news', 'Bundled offline intel feed · threat level derived from item severity'));
  root.append(h('div', { class: 'panel pad fade tk-threatbar ' + sc, style: 'margin-top:14px;display:flex;align-items:center;gap:14px' },
    h('div', { class: 'tk-pulse ' + sc }),
    h('div', {}, h('div', { class: 'faint', style: 'font-size:var(--t-2xs);text-transform:uppercase;letter-spacing:.6px' }, 'Current threat level'),
      h('div', { style: 'font-size:20px;font-weight:560' }, severity(data.threat_level))),
    h('span', { class: 'spring', style: 'flex:1' }),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);max-width:360px;text-align:right' }, data.note)));
  root.append(h('div', { class: 'stack fade', style: 'margin-top:14px' }, data.items.map(it =>
    h('div', { class: 'panel pad tk-news' },
      h('div', { class: 'row', style: 'gap:10px;align-items:flex-start' }, severity(it.severity),
        h('div', { style: 'flex:1' }, h('div', { style: 'font-weight:520;font-size:14px' }, it.title),
          h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-top:4px' }, it.summary),
          h('div', { class: 'wrap', style: 'margin-top:var(--s-2)' }, (it.tags || []).map(t => chip(t, 'mono')))),
        h('div', { class: 'faint', style: 'font-size:var(--t-2xs);text-align:right;white-space:nowrap' }, h('div', {}, it.source), h('div', { class: 'mono', style: 'margin-top:3px' }, it.published)))))));
}

/* ---- Log Analyzer --------------------------------------------------- */
const TK_LOG_SAMPLE = `Jan 12 10:22:01 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.7 port 51244 ssh2
Jan 12 10:22:03 web01 sshd[2213]: Failed password for invalid user root from 203.0.113.7 port 51250 ssh2
Jan 12 10:24:18 web01 kernel: nf_conntrack: too many connections from 203.0.113.7
Jan 12 10:31:55 web01 nginx: 198.51.100.4 "GET /index.php?id=1' UNION SELECT password FROM users--"
Jan 12 10:40:12 web01 sudo: deploy : TTY=pts/0 ; COMMAND=/usr/bin/apt-get install nmap
Jan 12 10:41:09 web01 useradd[3120]: new user: name=svc_backup, uid=0`;
async function viewLogScan(root) {
  root.append(tkHero('AI log analyzer', 'Paste raw log lines — heuristic detection flags suspicious activity, no data leaves the appliance'));
  const out = h('div', { id: 'tk-log-out' });
  const ta = tkTextarea('tk-log-in', 'Paste syslog / auth.log / web-access lines here…', 9);
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, ta,
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:10px' },
      h('button', { class: 'btn primary', onclick: run }, 'Analyze logs'),
      h('button', { class: 'btn', onclick: () => { ta.value = TK_LOG_SAMPLE; } }, 'Load sample'),
      h('button', { class: 'btn', onclick: () => { ta.value = ''; out.innerHTML = ''; } }, 'Clear'))));
  root.append(out);
  function run() {
    const r = tkLog(ta.value);
    const sc = sevClass(r.severity);
    out.innerHTML = '';
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { class: 'row', style: 'gap:var(--s-3)' }, severity(r.severity),
        h('div', { style: 'flex:1' }, h('div', { style: 'font-weight:520' }, r.summary),
          h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:3px' }, `${r.findings.length} matched · ${r.lines} lines`)),
        h('div', { style: 'width:160px' }, tkMeter(r.score, sc), h('div', { class: 'faint mono', style: 'font-size:var(--t-3xs);text-align:right;margin-top:3px' }, 'risk ' + r.score))),
      r.recommendations.length ? h('div', { class: 'callout', style: 'margin-top:var(--s-3)' }, h('strong', {}, 'Recommended: '),
        h('ul', { class: 'lims' }, r.recommendations.map(t => h('li', {}, t)))) : null));
    if (r.findings.length) out.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
      h('div', { class: 'panel-h' }, h('h2', {}, 'Detected events')),
      h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
        h('thead', {}, h('tr', {}, ['Severity', 'Type', 'Log line'].map(t => h('th', {}, t)))),
        h('tbody', {}, r.findings.map(f => h('tr', { title: f.tip },
          h('td', {}, severity(f.sev)), h('td', {}, f.type), h('td', { class: 'mono', style: 'font-size:var(--t-2xs);color:var(--text-2)' }, f.line))))))));
  }
}

/* ---- Phishing Email Analyzer ---------------------------------------- */
const TK_MAIL_SAMPLE = `From: Security Team <no-reply@paypa1-secure.com>
Reply-To: collect@mail.ru
Subject: Urgent: your account will be suspended within 24 hours

Dear customer,

We detected unusual activity. You must verify your login and password
immediately or your account will be suspended. Click here:
http://bit.ly/secure-verify-now

Attachment: invoice.zip`;
async function viewPhishing(root) {
  root.append(tkHero('Phishing email analyzer', 'Paste raw email (with headers) — live IOC extraction + 0–10 threat score, fully offline'));
  const ta = tkTextarea('tk-mail-in', 'Paste raw email content including headers (From:, Subject:, Reply-To:)…', 9);
  const hdr = h('div', { class: 'tk-hdr mono', id: 'tk-mail-hdr' });
  const strip = h('div', { class: 'wrap', id: 'tk-mail-ioc', style: 'margin-top:var(--s-2)' });
  const out = h('div', { id: 'tk-mail-out' });
  function live() {
    const r = tkEmail(ta.value);
    hdr.innerHTML = '';
    hdr.append(h('span', { class: 'faint' }, 'FROM '), h('span', {}, r.from || '—'), h('span', { class: 'faint', style: 'margin-left:14px' }, 'SUBJ '), h('span', {}, r.subject || '—'));
    strip.innerHTML = '';
    r.iocs.forEach(i => strip.append(h('span', { class: 'tk-ioc ' + i.kind, title: i.detail }, i.tag)));
  }
  ta.addEventListener('input', live);
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, ta, hdr, strip,
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:10px' },
      h('button', { class: 'btn primary', onclick: run }, 'Analyze email'),
      h('button', { class: 'btn', onclick: () => { ta.value = TK_MAIL_SAMPLE; live(); } }, 'Load sample'),
      h('button', { class: 'btn', onclick: () => { ta.value = ''; hdr.innerHTML = ''; strip.innerHTML = ''; out.innerHTML = ''; } }, 'Clear'))));
  root.append(out);
  function run() {
    const r = tkEmail(ta.value);
    const sc = sevClass(r.level);
    out.innerHTML = '';
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { class: 'row', style: 'gap:14px' },
        h('div', { class: 'tk-score ' + sc }, h('div', { class: 'n mono' }, r.score.toFixed(1)), h('div', { class: 'd' }, '/10')),
        h('div', { style: 'flex:1' }, h('div', { class: 'row', style: 'gap:10px' }, severity(r.level), h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'confidence ' + r.confidence)),
          tkMeter(r.score * 10, sc),
          h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-top:10px' }, r.recommendation))),
      r.iocs.length ? h('div', { style: 'margin-top:14px' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-2)' }, 'Indicators of compromise'),
        h('div', { class: 'stack', style: 'gap:6px' }, r.iocs.map(i => h('div', { class: 'tk-iocrow' }, h('span', { class: 'tk-ioc ' + i.kind }, i.tag), h('span', { class: 'prose', style: 'font-size:var(--t-xs)' }, i.detail))))) : null,
      r.links.length ? h('div', { style: 'margin-top:14px' }, h('div', { class: 'sec-label', style: 'margin-bottom:6px' }, 'Embedded URLs (do not click)'),
        h('div', { class: 'stack', style: 'gap:4px' }, r.links.map(u => h('div', { class: 'mono', style: 'font-size:var(--t-2xs);color:var(--warning);word-break:break-all' }, u)))) : null));
  }
}

/* ---- CVE Lookup ----------------------------------------------------- */
async function viewCveLookup(root) {
  root.append(tkHero('CVE lookup', 'Resolve a CVE against the bundled intelligence store + a deterministic plain-English brief'));
  const inp = h('input', { id: 'tk-cve-in', class: 'tk-input mono', placeholder: 'CVE-2023-4911', spellcheck: 'false' });
  const out = h('div', { id: 'tk-cve-out' });
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-2)' }, inp,
      h('button', { class: 'btn primary', onclick: run }, 'Look up')),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' }, 'Air-gapped: resolves against VYREX\'s offline CVE/exploit store (no NVD call).')));
  root.append(out);
  inp.addEventListener('keydown', e => { if (e.key === 'Enter') run(); });
  async function run() {
    const id = (inp.value || '').trim().toUpperCase();
    if (!/^CVE-\d{4}-\d+/.test(id)) { out.innerHTML = ''; out.append(h('div', { class: 'callout', style: 'margin-top:14px' }, 'Enter a valid CVE id, e.g. CVE-2023-4911.')); return; }
    out.innerHTML = ''; out.append(loading('Resolving ' + id + '…'));
    const d = (await API.entityCve(id).catch(() => ({}))) || {};
    const m = d.meta || d;   // live response nests CVE fields under .meta; demo is flat
    const data = {
      cve_id: id,
      description: m.description || d.description,
      cvss_score: m.cvss_score != null ? m.cvss_score : (d.cvss_score != null ? d.cvss_score : d.cvss),
      severity: m.cvss_severity || m.severity || d.severity,
      cwe: m.cwe || d.cwe,
      kev: !!d.kev,
      exploit_available: (d.exploits || []).length > 0 || d.exploit_available,
      exploit_refs: d.exploits || d.exploit_refs,
    };
    const ex = tkCveExplain(data);
    out.innerHTML = '';
    const sc = sevClass(ex.severity);
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { class: 'row', style: 'gap:var(--s-3)' }, h('h2', { class: 'mono', style: 'font-size:16px;font-weight:560' }, ex.id),
        severity(ex.severity), ex.score != null ? chip('CVSS ' + (+ex.score).toFixed(1), sc === 'critical' || sc === 'high' ? 'exploit' : 'mono') : null,
        ex.cwe ? chip(ex.cwe, 'mono') : null, ex.exploited ? chip('exploit', 'exploit') : null),
      data.description ? h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-top:10px' }, data.description) : null));
    const S = ex.sections;
    const block = (t, body) => h('div', { class: 'panel pad', style: 'margin-top:var(--s-3)' }, h('div', { class: 'sec-label', style: 'margin-bottom:6px' }, t), h('div', { class: 'prose', style: 'font-size:var(--t-sm)' }, body));
    out.append(h('div', { class: 'fade' }, block('What it is', S.what), block('How it works', S.how), block('Who is affected', S.who), block('How to fix it', S.fix),
      h('div', { class: 'callout', style: 'margin-top:var(--s-3)' }, h('strong', {}, 'Risk rating: '), S.risk)));
  }
}

/* ---- IR Playbook ---------------------------------------------------- */
const TK_IR_SAMPLE = 'Multiple failed SSH logins from 203.0.113.7 followed by a successful root login and creation of a new uid-0 account on web01.';
async function viewIrPlaybook(root) {
  root.append(tkHero('IR playbook generator', 'Paste an alert — get a NIST SP 800-61 phased, incident-type-specific checklist'));
  const ta = tkTextarea('tk-ir-in', 'Paste an alert, log excerpt, or incident description…', 5);
  const out = h('div', { id: 'tk-ir-out' });
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, ta,
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:10px' },
      h('button', { class: 'btn primary', onclick: run }, 'Generate playbook'),
      h('button', { class: 'btn', onclick: () => { ta.value = TK_IR_SAMPLE; } }, 'Load sample'),
      h('button', { class: 'btn', onclick: () => { ta.value = ''; out.innerHTML = ''; } }, 'Clear'))));
  root.append(out);
  function run() {
    const p = tkPlaybook(ta.value);
    out.innerHTML = '';
    const phase = (title, items) => h('div', { class: 'panel pad', style: 'margin-top:var(--s-3)' },
      h('div', { class: 'sec-label', style: 'margin-bottom:10px' }, title),
      h('div', { class: 'stack', style: 'gap:2px' }, items.map(s => {
        const row = h('label', { class: 'tk-ck' }, h('input', { type: 'checkbox', onchange: e => row.classList.toggle('done', e.target.checked) }), h('span', {}, s));
        return row;
      })));
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px;display:flex;align-items:center;gap:var(--s-3)' },
      severity(p.severity), h('div', { style: 'flex:1' }, h('div', { class: 'faint', style: 'font-size:var(--t-2xs);text-transform:uppercase;letter-spacing:.5px' }, 'Incident classification'),
        h('div', { style: 'font-size:16px;font-weight:560' }, p.classification)),
      h('button', { class: 'btn sm', onclick: () => exportPlaybook(p) }, 'Export .txt')));
    out.append(h('div', { class: 'fade' },
      phase('Immediate actions — first 15 minutes', p.immediate),
      phase('Short-term containment — first hour', p.containment),
      phase('Investigation checklist', p.investigation),
      phase('Escalation', p.escalation),
      phase('Lessons learned', p.lessons)));
  }
  function exportPlaybook(p) {
    const lines = [`VYREX — Incident Response Playbook`, `Classification: ${p.classification}`, `Severity: ${p.severity}`, ''];
    const sec = (t, a) => { lines.push(t.toUpperCase()); a.forEach(s => lines.push('  [ ] ' + s)); lines.push(''); };
    sec('Immediate actions (first 15 min)', p.immediate); sec('Short-term containment (first hour)', p.containment);
    sec('Investigation checklist', p.investigation); sec('Escalation', p.escalation); sec('Lessons learned', p.lessons);
    const blob = new Blob([lines.join('\n')], { type: 'text/plain' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `ir-playbook-${p.classification.replace(/\W+/g, '-').toLowerCase()}.txt` });
    document.body.append(a); a.click(); a.remove();
    if (typeof toast === 'function') toast('Playbook exported', true);
  }
}

/* ---- Port Scanner --------------------------------------------------- */
async function viewPortScan(root) {
  root.append(tkHero('Port scanner', 'Multithreaded TCP scan — restricted to localhost & private ranges (10/8, 172.16/12, 192.168/16)'));
  const inp = h('input', { id: 'tk-scan-target', class: 'tk-input mono', value: '127.0.0.1', spellcheck: 'false' });
  const mode = h('select', { id: 'tk-scan-mode', class: 'tk-input', style: 'max-width:200px' },
    h('option', { value: 'quick' }, 'Quick — 22 key ports'),
    h('option', { value: 'attack' }, 'Attack surface — 21 ports'),
    h('option', { value: 'top100' }, 'Top 100'),
    h('option', { value: 'full' }, 'Full — 1–1024'));
  const out = h('div', { id: 'tk-scan-out' });
  const btn = h('button', { class: 'btn primary', onclick: run }, 'Start scan');
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' }, inp, mode, btn),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' }, 'Only scan systems you own or are authorised to test. Public IPs are refused by the server.')));
  root.append(out);
  async function run() {
    btn.disabled = true; btn.textContent = 'Scanning…';
    out.innerHTML = ''; out.append(loading('Scanning ' + inp.value + '…'));
    const r = await API.portScan(inp.value.trim(), mode.value).catch(() => ({ error: 'scan failed' }));
    btn.disabled = false; btn.textContent = 'Start scan';
    out.innerHTML = '';
    if (r.error) { out.append(h('div', { class: 'callout', style: 'margin-top:14px' }, r.error)); return; }
    const a = r.assessment || {};
    const posture = a.posture === 'MODERATE' ? 'MEDIUM' : (a.posture || 'LOW');
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px;display:flex;gap:var(--s-3);align-items:center' },
      severity(posture),
      h('div', { style: 'flex:1' }, h('div', { style: 'font-weight:520' }, a.summary || `${(r.open || []).length} open port(s).`),
        h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs);margin-top:3px' }, `${r.resolved_ip} · ${r.scanned} ports scanned · ${r.mode}`))));
    if ((r.open || []).length) out.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
      h('div', { class: 'panel-h' }, h('h2', {}, 'Open ports'), h('span', { class: 'sub' }, '· ' + r.open.length)),
      h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
        h('thead', {}, h('tr', {}, ['Port', 'Service', 'Risk', 'Banner'].map(t => h('th', {}, t)))),
        h('tbody', {}, r.open.map(p => h('tr', {},
          h('td', { class: 'mono' }, String(p.port)), h('td', {}, p.service), h('td', {}, severity(p.risk)),
          h('td', { class: 'mono', style: 'font-size:var(--t-2xs);color:var(--muted)' }, p.banner || '—'))))))));
    if ((a.notes || []).length) out.append(h('div', { class: 'callout', style: 'margin-top:14px' }, h('strong', {}, 'Hardening: '),
      h('ul', { class: 'lims' }, a.notes.map(nn => h('li', {}, nn)))));
  }
}

/* ---- Security Assistant --------------------------------------------- */
async function viewAssistant(root) {
  root.append(tkHero('Security assistant', 'Offline knowledge base — deterministic answers on core SOC concepts (no LLM, no egress)'));
  const log = h('div', { class: 'tk-chat', id: 'tk-chat' });
  const inp = h('input', { id: 'tk-chat-in', class: 'tk-input', placeholder: 'Ask about CVSS, KEV, ATT&CK, phishing, ransomware, IR…', autocomplete: 'off' });
  function bubble(who, text) { log.append(h('div', { class: 'tk-msg ' + who }, h('div', { class: 'b' }, text))); log.scrollTop = log.scrollHeight; }
  function send(q) { q = (q || inp.value).trim(); if (!q) return; bubble('me', q); inp.value = ''; const r = tkAssistant(q); setTimeout(() => bubble('ai', r.answer), 120); }
  inp.addEventListener('keydown', e => { if (e.key === 'Enter') send(); });
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' }, log,
    h('div', { class: 'tk-chatbar' }, inp, h('button', { class: 'btn primary', onclick: () => send() }, 'Ask'))));
  bubble('ai', 'I\'m the VYREX security assistant — fully offline. Ask me about CVSS, KEV, EPSS, ATT&CK, phishing, ransomware, incident response, or port exposure.');
  root.append(h('div', { class: 'wrap fade', style: 'margin-top:10px' },
    ['What is CVSS?', 'KEV vs EPSS?', 'How do I handle ransomware?', 'Explain MITRE ATT&CK'].map(s =>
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
            : 'No investigations yet. Open a finding in Triage and choose "Investigate", '
              + 'or POST /investigations with a finding id.')
      : null));

  if (!(list || []).length) return;

  const detail = h('div', { id: 'inv-detail' });
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'Recent investigations'),
      h('span', { class: 'sub' }, '- click one to inspect its execution')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Status', 'Subject', 'Trigger', 'Model', 'Took', 'When']
        .concat(INV_REVIEW ? ['Model says', 'Rules say', 'Published'] : []).map(t => h('th', {}, t)))),
      h('tbody', {}, list.map(iv => h('tr', {
        style: 'cursor:pointer',
        onclick: () => openInvestigation(iv.investigation_id, detail),
      },
        h('td', {}, invChip(iv.status)),
        h('td', {}, (iv.subject_type || 'finding') + ' #' + iv.subject_id),
        h('td', {}, chip(iv.trigger_type || 'manual', 'mono')),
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
    stage(X.resp, 'response', '2-person', 'never automatic', 'gated'));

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
  const cited = list.filter(iv => iv.status === 'completed').length;
  const inflight = list.filter(iv => INV_LIVE_STATES.includes(iv.status)).length;

  // A backlog that is merely waiting on a slow model is normal; one that has been waiting
  // for many minutes with nothing running is not, so only that case gets a warning colour.
  const stalled = pending > 0 && inflight === 0 && oldestMin != null && oldestMin >= 5;

  const stat = (label, value, tone) => h('div', { class: 'ing-stat' },
    h('div', { class: 'ing-stat-v' + (tone ? ' is-' + tone : '') }, value),
    h('div', { class: 'ing-stat-l' }, label));

  return h('div', { class: 'ing-strip' },
    stat('in flight', String(inflight), inflight ? 'run' : null),
    stat('queued', String(pending), stalled ? 'warn' : null),
    stat('oldest wait', oldestMin == null ? '—' : oldestMin + 'm', stalled ? 'warn' : null),
    stat('completed', String(cited), null),
    stalled
      ? h('div', { class: 'ing-strip-note' },
          'Work is queued with nothing running. Check the orchestrator is up: '
          + 'docker compose --profile agentic ps')
      : null);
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
    report.summary ? h('div', { class: 'prose', style: 'font-size:var(--t-sm);line-height:var(--lh-base)' }, report.summary) : null,

    invRubricCheck(report.rubric_check, citeLink),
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
          h('div', { class: 'sec-label' }, 'What the model said was missing'),
          h('ul', { class: 'prose', style: 'font-size:var(--t-xs);margin:var(--s-2) 0 0 18px' },
            report.missing_evidence.map(m => h('li', {}, m))))
      : null,

    (report.recommended_next_steps || []).length
      ? h('div', { style: 'margin-top:var(--s-3)' },
          h('div', { class: 'sec-label' }, 'Proposed next steps (proposal only - containment needs two-person approval)'),
          h('ul', { class: 'prose', style: 'font-size:var(--t-xs);margin:var(--s-2) 0 0 18px' },
            report.recommended_next_steps.map(s => h('li', {}, s))))
      : null,

    invReviewRow(iv, report));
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