/* =====================================================================
   Test for the finding drawer's explanation panels (FR-RSK-06 (b)).

   For a CVE finding the API returns `exploit_explanation`: exact TreeSHAP
   of the production exploitation model. openFinding() (views.js) must then
   show THAT panel ("Exploitation likelihood ...") and drop the XGBoost
   re-ranker's SHAP `details` expander, whose score is a secondary signal.
   A finding without `exploit_explanation` must keep the re-ranker expander
   and must not grow an exploitation panel.

   views.js is loaded unmodified into a vm context. The ui.js helpers it
   calls are stubbed (each returns an inert element tagged with its name),
   except `h`, which builds a tiny element tree the assertions walk. Only
   openFinding's own branching is under test here.

   Dependency-free, like the rest of the console. Run:
     node web/console/tests/finding-explanation.test.js
   ===================================================================== */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const VIEWS_JS = path.join(__dirname, '..', 'assets', 'views.js');
const src = fs.readFileSync(VIEWS_JS, 'utf8');

/* ---- a minimal element tree ----------------------------------------- */
class El {
  constructor(tag, attrs) {
    this.tag = tag; this.attrs = attrs || {}; this.children = [];
    const cls = new Set(String(this.attrs.class || '').split(/\s+/).filter(Boolean));
    this.classList = { add: c => cls.add(c), remove: c => cls.delete(c), contains: c => cls.has(c), toggle() {} };
  }
  append(...kids) {
    for (const k of kids.flat(Infinity)) {
      if (k == null || k === false) continue;
      this.children.push(k instanceof El ? k : String(k));
    }
  }
  set innerHTML(_) { this.children = []; }
  get innerHTML() { return ''; }
  get text() { return this.children.map(c => (c instanceof El ? c.text : c)).join(''); }
  *walk() { yield this; for (const c of this.children) if (c instanceof El) yield* c.walk(); }
}
const h = (tag, attrs, ...kids) => { const e = new El(tag, attrs); e.append(...kids); return e; };

// Every ui.js / app.js helper openFinding reaches, plus the views.js
// sub-panels unrelated to this requirement (overridden after load).
const STUBS = [
  'sk', 'skLines', 'skPanel', 'severity', 'chip', 'consensusChip', 'exploitChip', 'patchByChip',
  'runtimeChip', 'triageChip', 'statChips', 'findingSummary', 'waterfall', 'ic', 'go',
  'counterfactuals', 'provenance', 'liveContainment', 'approvalGate', 'loading', 'eCode',
  'attackName', 'cweName', 'loadCwe', 'eNet', 'consensusPanel',
];
const VIEWS_OVERRIDES = ['playbookRunner', 'intelGraphView', 'lifecyclePanel', 'feedbackForm', 'closeDrawer'];

function makeCtx(explain, finding) {
  const els = { '#drawer': h('div'), '#drawer-inner': h('div'), '#scrim': h('div') };
  const factorCalls = [];
  const ctx = {
    console, h,
    $: sel => els[sel] || h('div'),
    band: () => 'high', n0: v => String(Math.round(+v || 0)), n1: v => (+v || 0).toFixed(1), pct: v => `${v}`,
    // records what each factor-bar panel was asked to draw
    scoreFactorBars: (obj) => { factorCalls.push(obj); return h('div', { 'data-stub': 'scoreFactorBars' }); },
    API: {
      mode: 'demo',
      explain: async () => explain,
      finding: async () => finding,
      intelGraph: () => new Promise(() => {}),
    },
  };
  for (const n of STUBS) ctx[n] = (..._a) => h('div', { 'data-stub': n });
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext(src, ctx, { filename: 'views.js' });
  if (typeof ctx.openFinding !== 'function') throw new Error('harness broken: openFinding not defined by views.js');
  for (const n of VIEWS_OVERRIDES) ctx[n] = (..._a) => h('div', { 'data-stub': n });
  return { ctx, inner: els['#drawer-inner'], factorCalls };
}

let pass = 0, fail = 0;
const check = (name, ok, detail) => {
  if (ok) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; console.log(`  FAIL  ${name}${detail ? ' — ' + detail : ''}`); }
};

const rerankerBlocks = inner => [...inner.walk()].filter(e => e.tag === 'details' && /ML re-ranker/.test(e.text));
const exploitLabels = inner => [...inner.walk()].filter(e =>
  /\bsec-label\b/.test(e.attrs.class || '') && /^Exploitation likelihood/.test(e.text));
const treeShapNotes = inner => [...inner.walk()].filter(e =>
  e.tag === 'div' && e.children.length && typeof e.children[0] === 'string' && /exact TreeSHAP of the production model/.test(e.children[0]));

function payload(withExploitExplanation) {
  const RERANKER_SHAP = { kev: 0.8, epss: 0.4 };
  const XE_CONTRIB = { 'epss_score': 1.2, 'has_public_poc': 0.7, 'age_days': -0.3 };
  const explain = {
    finding: { id: 7, title: 'OpenSSH regreSSHion', domain: 'system', asset_id: 'h1', risk_score: 82,
      ml_risk_score: 74, cve_id: 'CVE-2024-6387', exploit_pred_pct: 0.97 },
    ml_explanation: { shap: RERANKER_SHAP, waterfall: [] },
    composite_components: { epss: 20, kev: 15, cvss: 30 },
    consensus: { n_tools: 2, weight: 1, tools: ['trivy', 'nuclei'] },
  };
  if (withExploitExplanation) {
    explain.exploit_explanation = { contributions: XE_CONTRIB, n_members: 5, base: -3.1, score_margin: -1.5, blend_epss_a: 1 };
  } else {
    explain.finding.cve_id = null; explain.finding.exploit_pred_pct = null;
    explain.finding.title = 'SSH password auth enabled';
  }
  return { explain, detail: { id: 7, asset_id: 'h1' }, RERANKER_SHAP, XE_CONTRIB };
}

(async () => {
  // CVE finding with the production model's TreeSHAP explanation.
  {
    const p = payload(true);
    const { ctx, inner, factorCalls } = makeCtx(p.explain, p.detail);
    await ctx.openFinding(7);
    check('CVE finding: exploitation-likelihood panel is rendered', exploitLabels(inner).length === 1,
      `found ${exploitLabels(inner).length}`);
    check('CVE finding: panel names exact TreeSHAP of the production model', treeShapNotes(inner).length === 1);
    check('CVE finding: TreeSHAP contributions are what gets drawn',
      factorCalls.includes(p.XE_CONTRIB), `scoreFactorBars called with ${JSON.stringify(factorCalls)}`);
    check('CVE finding: re-ranker SHAP expander is NOT rendered', rerankerBlocks(inner).length === 0,
      `found ${rerankerBlocks(inner).length}`);
    check('CVE finding: re-ranker SHAP is not drawn anywhere',
      !factorCalls.includes(p.RERANKER_SHAP));
  }

  // Non-CVE finding: unchanged — re-ranker expander present, no exploitation panel.
  {
    const p = payload(false);
    const { ctx, inner, factorCalls } = makeCtx(p.explain, p.detail);
    await ctx.openFinding(7);
    check('non-CVE finding: re-ranker SHAP expander is still rendered', rerankerBlocks(inner).length === 1,
      `found ${rerankerBlocks(inner).length}`);
    check('non-CVE finding: expander draws the re-ranker SHAP', factorCalls.includes(p.RERANKER_SHAP));
    check('non-CVE finding: no exploitation-likelihood panel', exploitLabels(inner).length === 0);
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
