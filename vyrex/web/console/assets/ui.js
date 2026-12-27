/* =====================================================================
   UI primitives + components. Dependency-free; all charts are inline SVG/CSS.
   Severity is encoded by SHAPE + LABEL (color only reinforces) for WCAG.
   ===================================================================== */
'use strict';

/* ---- DOM builder ----------------------------------------------------- */
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'html') e.innerHTML = v;
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) { if (kid == null || kid === false) continue; e.append(kid.nodeType ? kid : document.createTextNode(kid)); }
  return e;
}
/* SVG sibling of h(). Needed because document.createElement('circle') yields an
   HTMLUnknownElement that lays out as nothing — SVG requires createElementNS, and the
   failure is silent, which is a miserable thing to debug. Same signature as h(). */
function sv(tag, attrs, ...kids) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    // <mpath> binds its target through xlink:href; a plain setAttribute does not work.
    else if (k === 'xlink:href') e.setAttributeNS('http://www.w3.org/1999/xlink', 'href', v);
    else e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    e.append(kid.nodeType ? kid : document.createTextNode(kid));
  }
  return e;
}

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

/* ---- format + severity ---------------------------------------------- */
const SEVOF = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info' };
const sevClass = s => SEVOF[(s || 'INFO').toUpperCase()] || 'info';
function band(score) { const n = +score; return n >= 80 ? 'critical' : n >= 60 ? 'high' : n >= 40 ? 'medium' : n >= 20 ? 'low' : 'info'; }
const SEVLABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const n1 = (v) => (v == null || v === '' ? '—' : (+v).toFixed(1));
const n0 = (v) => (v == null || v === '' ? '—' : Math.round(+v).toString());
const pct = (v) => (v == null ? '—' : +v > 0 && +v < 0.01 ? 'under 1%' : Math.round(+v * 100) + '%');   // 0.09% is not 0%
const ago = (s) => { if (!s) return '—'; const d = (Date.now() - new Date(s)) / 36e5; return d < 1 / 60 ? 'just now' : d < 1 ? `${Math.max(1, Math.round(d * 60))}m ago` : d < 24 ? `${Math.round(d)}h ago` : `${Math.round(d / 24)}d ago`; };

/* ATT&CK technique names — static reference data (air-gap clean; no lookup) */
const ATTACK = { T1190: 'Exploit Public-Facing Application', T1133: 'External Remote Services', T1566: 'Phishing', T1059: 'Command & Scripting Interpreter',
  T1203: 'Exploitation for Client Execution', T1068: 'Exploitation for Privilege Escalation', T1548: 'Abuse Elevation Control', T1562: 'Impair Defenses',
  T1070: 'Indicator Removal', T1071: 'Application Layer Protocol (C2)', 'T1071.001': 'Web Protocols (C2)', T1571: 'Non-Standard Port', T1090: 'Proxy',
  T1041: 'Exfiltration Over C2', T1048: 'Exfiltration Over Alternative Protocol', T1486: 'Data Encrypted for Impact', T1547: 'Boot/Logon Autostart', T1543: 'Create/Modify System Process' };
let ATTACK_TABLE = null;      // GET /attack/techniques: every technique of ATT&CK, from the copy that ships with VYREX
const loadAttack = () => ATTACK_TABLE ? Promise.resolve(ATTACK_TABLE) : API.attackTechniques().then(t => (ATTACK_TABLE = t && t.techniques ? t : null)).catch(() => null);
const attackNow = (t) => { const T = ATTACK_TABLE; t = String(t || ''); return !T ? t : T.techniques[t] ? t : T.replaced[t] || T.replaced[t.split('.')[0]] || t.split('.')[0]; };
const attackName = (t) => t ? ((ATTACK_TABLE && (ATTACK_TABLE.techniques[attackNow(t)] || [])[0]) || ATTACK[t] || ATTACK[String(t).split('.')[0]] || 'technique') : '';

/* CWE weakness-class names — static reference data (air-gap clean) */
const CWE = { 'CWE-787': 'Out-of-bounds Write', 'CWE-843': 'Type Confusion', 'CWE-79': 'Cross-site Scripting',
  'CWE-89': 'SQL Injection', 'CWE-22': 'Path Traversal', 'CWE-502': 'Deserialization of Untrusted Data',
  'CWE-416': 'Use After Free', 'CWE-125': 'Out-of-bounds Read', 'CWE-78': 'OS Command Injection',
  'CWE-918': 'Server-Side Request Forgery', 'CWE-287': 'Improper Authentication', 'CWE-269': 'Improper Privilege Management',
  'CWE-94': 'Code Injection', 'CWE-200': 'Information Exposure', 'CWE-352': 'Cross-Site Request Forgery',
  'CWE-77': 'Command Injection', 'CWE-862': 'Missing Authorization', 'CWE-119': 'Memory Buffer Error' };
let CWE_TABLE = null;         // GET /weaknesses: all of them, once the page has asked
const loadCwe = () => CWE_TABLE ? Promise.resolve(CWE_TABLE) : API.weaknesses().then(t => (CWE_TABLE = t || {})).catch(() => null);
const cweName = (c) => c ? (((CWE_TABLE || {})[c] || [])[0] || CWE[c] || 'weakness') : '';
function cweChip(f) { return f && f.cwe ? chip(f.cwe, 'mono') : null; }
function predictedChip(f) { return f && f.cvss_predicted ? chip('predicted', 'warn') : null; }

/* ---- icons (line, 1.6px) -------------------------------------------- */
const PATHS = {
  triage: 'M4 6h16M4 12h10M4 18h7', detail: 'M9 3v18M3 9h18M3 3h18v18H3z', shield: 'M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z',
  cases: 'M3 7h18v13H3zM8 7V4h8v3', fusion: 'M12 3v4M12 17v4M3 12h4M17 12h4M7.5 7.5l2.8 2.8M13.7 13.7l2.8 2.8M16.5 7.5l-2.8 2.8M10.3 13.7l-2.8 2.8',
  shieldcheck: 'M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Zm-3 9.5 2 2 4-4.5', lock: 'M6 10V7a6 6 0 0 1 12 0v3M5 10h14v11H5z',
  chevron: 'm9 6 6 6-6 6', x: 'M6 6l12 12M18 6 6 18', shield2: 'M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5z',
  score: 'M3 12h3l3-8 4 16 3-8h5', layers: 'M12 3 3 8l9 5 9-5-9-5zM3 14l9 5 9-5', globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.6 3 2.6 15 0 18M12 3c-2.6 3-2.6 15 0 18',
  clock: 'M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', activity: 'M3 12h4l3-9 4 18 3-9h4',
  overview: 'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
  hunt: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20.5 20.5 16.7 16.7',
  model: 'M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3M6 6h12v12H6zM9.5 9.5h5v5h-5z',
  assets: 'M3 5h18v5H3zM3 14h18v5H3zM6.5 7.5h.01M6.5 16.5h.01',
  manager: 'M4 20V10M10 20V4M16 20v-7M20 20V13M3 20h18',
  gear: 'M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM12 2v2.5M12 19.5V22M4.2 4.2l1.8 1.8M18 18l1.8 1.8M2 12h2.5M19.5 12H22M4.2 19.8 6 18M18 6l1.8-1.8',
  download: 'M12 3v12M7 10l5 5 5-5M5 21h14',
  dash: 'M3 13h4v8H3zM10 3h4v18h-4zM17 9h4v12h-4z',
  target: 'M12 2v3M12 19v3M2 12h3M19 12h3M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z',
  intel: 'M5 12a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM19 8a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM19 20a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM7 10l10-4M7 12l10 4',
  report: 'M7 3h7l5 5v13H7zM14 3v5h5M9 13h6M9 17h6',
  matrix: 'M3 3h6v6H3zM10 3h6v6h-6zM17 3h4v6h-4zM3 10h6v6H3zM10 10h6v6h-6zM3 17h6v4H3z',
  rules: 'M4 6h16M4 12h16M4 18h10M18 16l2 2-2 2',
  alert: 'M12 3l9 16H3zM12 10v4M12 17h.01' };
const ic = (k) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="${PATHS[k]}"/></svg>`;

/* ---- atoms ----------------------------------------------------------- */
function severity(sev) {
  const c = sevClass(sev);
  return h('span', { class: 'sev ' + c }, h('span', { class: 'gl s-' + c }), SEVLABEL[c]);
}
const chip = (txt, cls = '') => h('span', { class: 'chip ' + cls }, txt);
function consensusChip(con) {
  if (!con || (con.n_tools || 0) < 2) return null;
  return chip(`${con.n_tools} tools agree`, 'consensus');
}
/* derived 'a working exploit exists' signal (KEV in-the-wild or a Nuclei template fired) */
/* A1/A2: runtime truth. A ghost = a CVE the running process still has although the package on
   disk is patched. Tiers never hide a finding; "not loaded" means not seen loaded so far. */
function runtimeChip(f) {
  if (!f) return null;
  if ((f.rule_id || '').startsWith('runtime/ghost')) return chip('running old code', 'kev');
  if (f.runtime_tier === 'listening') return chip('loaded · listening', 'warn');
  if (f.runtime_tier === 'loaded') return chip('loaded', 'mono');
  if (f.runtime_tier === 'installed') return chip('not loaded', 'mono');
  return null;
}
/* FR-RSK-04 (b): remediation deadline from the time-to-exploitation curve (ml/patch_by.py).
   Only open findings carry a deadline worth showing; overdue and <= 7 days are emphasised. */
function patchByDays(f) {
  if (!f || !f.patch_by) return null;
  const d = new Date(f.patch_by + 'T00:00:00'), t = new Date(); t.setHours(0, 0, 0, 0);
  return Math.round((d - t) / 86400000);
}
function patchByChip(f) {
  const n = patchByDays(f);
  if (n == null || ['resolved', 'mitigated', 'false_positive', 'risk_accepted'].includes(f.triage_status)) return null;
  const label = n < 0 ? `patch overdue ${-n}d` : n === 0 ? 'patch today' : `patch by ${f.patch_by}`;
  const c = chip(label, n <= 7 ? 'kev' : n <= 30 ? 'warn' : 'mono');
  c.title = f.patch_by_basis === 'known_exploited' ? 'Already exploited (CISA KEV): due now or by the CISA due date'
    : 'Earliest horizon whose predicted exploitation probability reaches the tolerance (7/30/90/180 days)';
  return c;
}
function exploitChip(f) { return f && f.exploit_available ? chip('exploit', 'exploit') : null; }
/* finding lifecycle state, only when it has left the default 'open' (DefectDojo pattern) */
const TRIAGE_LABEL = { triaged: 'triaged', investigating: 'investigating', false_positive: 'false positive',
  risk_accepted: 'risk accepted', mitigated: 'mitigated', resolved: 'resolved' };
function triageChip(status) {
  if (!status || status === 'open') return null;
  const cls = status === 'false_positive' ? 'warn' : status === 'risk_accepted' ? 'warn'
    : (status === 'mitigated' || status === 'resolved') ? 'ok' : '';
  return chip(TRIAGE_LABEL[status] || status, cls);
}
function toolChip(t, onclick) { const c = h('span', { class: 'chip tool', onclick }, t); return c; }

/* ---- entity-highlight chips (the signature pattern) ------------------ */
/* assets/hosts/identities = teal · IPs/ports/domains = amber · CVEs/files/hashes = mono.
   Each chip pivots (filters Triage) to that entity via window.pivot(). */
/* Entity chips route to the right place: CVE -> CVE entity page, IP -> indicator page,
   otherwise pivot (filter the triage queue). openCve/openIp live in views.js (same global
   scope; resolved at click time). */
function entityAction(text, kind) {
  if (kind === 'code' && /^CVE-/i.test(text) && typeof openCve === 'function') { openCve(text); return; }
  if (kind === 'net' && /^(\d{1,3}\.){3}\d{1,3}$/.test(text) && typeof openIp === 'function') { openIp(text); return; }
  if (window.pivot) window.pivot(text);
}
function entityChip(text, kind) {
  const isEntity = (kind === 'code' && /^CVE-/i.test(text)) || (kind === 'net' && /^(\d{1,3}\.){3}\d{1,3}$/.test(text));
  return h('span', { class: 'ent ' + kind, role: 'button', tabindex: '0', title: (isEntity ? 'open ' : 'pivot to ') + text,
    onclick: (e) => { e.stopPropagation(); entityAction(text, kind); },
    onkeydown: (e) => { if (e.key === 'Enter') { e.stopPropagation(); entityAction(text, kind); } } }, text);
}
const eAsset = (t) => entityChip(t, 'asset');
const eNet = (t) => entityChip(t, 'net');
const eCode = (t) => entityChip(t, 'code');

/* Conclusion-first summary, composed deterministically from structured fields (NOT an
   LLM) with the entities rendered as clickable chips. */
function findingSummary(f, con) {
  const host = (typeof assetMeta === 'function' ? assetMeta(f.asset_id).hostname : null) || f.asset_id || 'asset';
  const exposure = (typeof exposureOf === 'function' ? exposureOf(f.asset_id) : null);
  const verdict = f.kev && +f.epss >= 0.5 ? 'Actively-exploited' : f.kev ? 'Known-exploited' : f.threat_intel ? 'Intel-corroborated' : SEVLABEL[sevClass(f.severity)];
  const lead = h('span', { class: 'lead' }, `${verdict} ${f.domain} risk`);
  const div = h('div', { class: 'summary' }, lead, ' on ', eAsset(host),
    exposure ? h('span', {}, ' (', exposure, '-exposed)') : null,
    f.cve_id ? h('span', {}, ' — ', eCode(f.cve_id)) : null, '. ');
  // evidence
  if (con && con.n_tools > 1) div.append(`${con.n_tools} independent tools corroborate this (consensus weight ${(con.weight || 0).toFixed(1)}). `);
  else div.append('Single-source detection. ');
  if (f.threat_intel && f.threat_intel.indicator) div.append('A live MISP indicator ', eNet(f.threat_intel.indicator),
    h('span', {}, ` matches (${f.threat_intel.type || 'ioc'}${f.threat_intel.confidence ? ', confidence ' + f.threat_intel.confidence : ''}). `));
  if (f.attack) div.append('Mapped to ATT&CK ', eCode(f.attack), h('span', {}, ` — ${attackName(f.attack)}. `));
  // recommendation
  const act = (f.domain === 'network' || band(f.risk_score) === 'critical') ? 'isolating' : 'patching';
  div.append(h('span', { class: 'lead' }, 'Recommend '), act + ' ', eAsset(host), '.');
  return div;
}

/* Stat-chip row */
function statChip(icon, label, value, crit) {
  return h('div', { class: 'statchip' }, h('span', { html: ic(icon) }),
    h('div', {}, h('div', { class: 'lb' }, label), h('div', { class: 'vl' + (crit ? ' crit' : '') }, value)));
}
function statChips(f, con) {
  const exposure = (typeof exposureOf === 'function' ? exposureOf(f.asset_id) : null);
  return h('div', { class: 'statchips' },
    statChip('score', 'composite', n0(f.risk_score), band(f.risk_score) === 'critical'),
    statChip('layers', 'corroboration', `${con ? con.n_tools : 1} tool${(con && con.n_tools > 1) ? 's' : ''}`),
    f.epss ? statChip('activity', 'EPSS', pct(f.epss)) : null,
    f.cvss_score ? statChip('shield2', 'CVSS', n1(f.cvss_score)) : null,
    exposure ? statChip('globe', 'exposure', exposure) : null,
    f.kev ? statChip('clock', 'KEV', 'listed', true) : null);
}

/* Compact score-factor bars (signed SHAP); the full waterfall lives in an expander. */
function scoreFactorBars(shap, topN) {
  const entries = Object.entries(shap || {}).filter(([k]) => k !== 'attack_phase')
    .sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).slice(0, topN || 6);
  const max = Math.max(0.001, ...entries.map(([, v]) => Math.abs(+v)));
  return h('div', { class: 'sfbars' }, entries.map(([k, v]) => {
    const pos = (+v) >= 0; const w = (Math.abs(+v) / max) * 100;
    return h('div', { class: 'sfbar' }, h('div', { class: 'k' }, k),
      h('div', { class: 'tr' }, h('i', { class: pos ? 'pos' : 'neg', style: `left:0;width:${w}%` })),
      h('div', { class: 'c' }, (pos ? '+' : '') + n1(v)));
  }));
}

/* ---- SHAP waterfall (inline SVG/CSS, 0–100 x-domain) ----------------- */
function waterfall(rows) {
  const X = (v) => Math.max(0, Math.min(100, +v));
  const baseCum = +rows[0].cumulative, finalCum = +rows[rows.length - 1].cumulative;
  const axis = h('div', { class: 'axis' });
  [0, 25, 50, 75, 100].forEach(t => { axis.append(h('span', { style: `left:${t}%` }, String(t)), h('span', { class: 'tick', style: `left:${t}%` })); });
  const wrap = h('div', { class: 'wf' }, axis);
  let sum = 0;
  rows.forEach((r, i) => {
    const isBase = i === 0, isFinal = i === rows.length - 1;
    const track = h('div', { class: 'wftrack' }, h('div', { class: 'grid0', style: `left:${X(baseCum)}%` }));
    let cls, left, width, clab, ccls = '';
    if (isBase || isFinal) {
      left = 0; width = X(r.cumulative); cls = 'anchor'; clab = n1(r.cumulative);
    } else {
      const prev = +rows[i - 1].cumulative, cur = +r.cumulative; sum += +r.contribution;
      left = Math.min(X(prev), X(cur)); width = Math.abs(X(cur) - X(prev));
      const positive = (+r.contribution) >= 0;
      cls = positive ? ('pos' + (Math.abs(+r.contribution) >= 10 ? ' hi' : '')) : 'neg';
      ccls = positive ? 'pos' : 'neg'; clab = (positive ? '+' : '') + n1(r.contribution);
    }
    track.append(h('div', { class: 'wfbar ' + cls, style: `left:${left}%;width:${Math.max(width, 0.7)}%` }));
    const label = isBase ? 'base value' : isFinal ? 'final score' : `${r.feature}`;
    wrap.append(h('div', { class: 'wfr' + (isBase || isFinal ? ' anchor' : ''), title: isBase || isFinal ? '' : `${r.feature}: ${clab}` },
      h('div', { class: 'k' }, label), track, h('div', { class: 'c ' + ccls }, clab)));
  });
  const ok = Math.abs(baseCum + sum - finalCum) < 1.5;
  wrap.append(h('div', { class: 'check' }, `base ${n1(baseCum)} + Σ contributions ${sum >= 0 ? '+' : ''}${n1(sum)} = ${n1(finalCum)} ${ok ? '✓' : '≈'}`));
  return wrap;
}

/* ---- consensus panel ------------------------------------------------- */
function consensusPanel(con) {
  const w = con.weight || 0; const filled = w >= 1 ? 3 : w >= 0.5 ? 2 : con.n_tools >= 1 ? 1 : 0;
  const pips = h('span', { class: 'pips' }, [0, 1, 2].map(i => h('span', { class: 'pip' + (i < filled ? ' on' : '') })));
  const statement = con.n_tools > 1
    ? `${con.n_tools} independent tools corroborate · consensus weight ${w.toFixed(1)}`
    : `single-source detection · consensus weight ${w.toFixed(1)}`;
  return h('div', { class: 'stack', style: 'gap:10px' },
    h('div', { class: 'row' }, pips, h('span', { style: 'font-size:13px' }, statement)),
    h('div', { class: 'wrap' }, (con.tools || []).map(t => toolChip(t))),
    h('div', { class: 'faint mono', style: 'font-size:10.5px' }, 'dedup_key ' + (con.dedup_key || '—')));
}

/* ---- counterfactuals ------------------------------------------------- */
function counterfactuals(list) {
  return h('div', {}, (list || []).map(c => h('div', { class: 'cf' },
    h('span', {}, c.change),
    h('span', { class: 'd ' + ((c.delta || 0) < 0 ? 'down' : 'up') }, `${(c.delta || 0) < 0 ? '' : '+'}${n1(c.delta)} → ${n0(c.new_score)} (${SEVLABEL[band(c.new_score)]})`))));
}

/* ---- provenance (expandable raw signal) ------------------------------ */
function provenance(f) {
  const ev = f.evidence || {};
  const box = h('div', { class: 'prov' });
  const body = h('div', { class: 'prov-b' }, h('pre', {}, JSON.stringify(ev, null, 2)));
  const head = h('div', { class: 'prov-h', onclick: () => box.classList.toggle('open') },
    h('span', { html: ic('chevron'), style: 'width:13px;height:13px;color:var(--faint)' }),
    chip(f.source_tool || 'agent', 'tool'),
    h('span', { style: 'font-size:12px' }, ev.signal || f.raw_ref || 'raw signal'),
    h('span', { style: 'flex:1' }),
    h('span', { class: 'faint mono', style: 'font-size:10.5px' }, ev.observed_at ? ago(ev.observed_at) : ''));
  box.append(head, body); return box;
}

/* ---- two-person approval gate --------------------------------------- */
const DESTRUCTIVE = ['isolate_host', 'block_ip', 'kill_process', 'quarantine_file', 'disable_account'];
function approvalGate(action, opts) {
  opts = opts || {};
  const destructive = DESTRUCTIVE.includes(action.action);
  // local state machine
  let state = action.status || 'proposed';
  const approvals = new Set(action.approvals || []);
  const me = 'analyst';
  const el = h('div', { class: 'gate' });
  // FR-RSP-05 (b): what the action would interrupt, from the host's latest snapshot. Built
  // once and re-attached on every render, so approving does not refetch it.
  const blastBox = h('div', { style: 'margin-top:var(--s-2)' }, h('span', { class: 'faint' }, 'Reading the host snapshot…'));
  const kind = { isolate_host: 'network_isolate', kill_process: 'process_kill' }[action.action] || action.action;
  (typeof action.id === 'number' ? API.actionBlast(action.id)
    : kind === 'apply_patch' ? Promise.resolve({ complete: true, why: 'a patch interrupts only the services the package restarts', counts: {} })
    : API.hostBlast(action.host_id || action.target || '', kind, action.params))
    .then(b => { blastBox.innerHTML = ''; blastBox.append(blastList(b)); })
    .catch(() => { blastBox.innerHTML = ''; blastBox.append(h('span', { class: 'faint' }, 'Blast radius unavailable.')); });

  function steps() {
    const seq = destructive
      ? ['proposed', 'approved_by_you', 'awaiting_second_approver', 'authorized', 'executing', 'contained']
      : ['proposed', 'approved', 'executing', 'done'];
    const labels = { proposed: 'Proposed', approved_by_you: 'You approved', awaiting_second_approver: '2nd approver', authorized: 'Authorized', executing: 'Executing', contained: 'Contained', approved: 'Approved', done: 'Done' };
    const idx = seq.indexOf(state);
    const row = h('div', { class: 'gate-steps' });
    seq.forEach((s, i) => {
      row.append(h('div', { class: 'gstep ' + (i < idx ? 'done' : i === idx ? 'active' : '') },
        h('span', { class: 'n' }, i < idx ? '✓' : String(i + 1)), labels[s]));
      if (i < seq.length - 1) row.append(h('div', { class: 'arr' }));
    });
    return row;
  }
  function controls() {
    const c = h('div', { class: 'gate-b' });
    c.append(h('div', { class: 'blast' }, h('strong', {}, 'Blast radius: '),
      `${action.action.replace(/_/g, ' ')} → ${action.target || 'target'}. Containment-only, reversible, over the Ed25519-signed channel; every transition is appended to the hash-chained audit log.`,
      blastBox));
    if (state === 'proposed') {
      c.append(h('div', { class: 'row' },
        h('button', { class: 'btn primary', onclick: () => approve(me) }, 'Approve'),
        h('button', { class: 'btn', onclick: () => opts.onclose && opts.onclose() }, 'Edit'),
        h('button', { class: 'btn danger', onclick: deny }, 'Deny')));
    } else if (destructive && state === 'awaiting_second_approver') {
      c.append(h('div', { class: 'working' }, h('span', { class: 'd' }), `Awaiting a second, distinct approver — you (${[...approvals][0]}) cannot satisfy both.`));
      c.append(h('div', { class: 'row' },
        h('button', { class: 'btn', onclick: () => approve('analyst-2', true) }, '(simulate second approver)'),
        h('button', { class: 'btn danger', onclick: deny }, 'Deny')));
    } else if (state === 'authorized') {
      c.append(h('button', { class: 'btn primary', onclick: execute }, 'Execute containment'));
    } else if (state === 'executing') {
      c.append(h('div', { class: 'working' }, h('span', { class: 'd' }), 'Executing over the signed channel…'));
    } else {
      c.append(h('div', { class: 'row' }, h('span', { class: 'chip ok' }, '✓ ' + state), h('span', { class: 'faint', style: 'font-size:11.5px' }, 'appended to the hash-chained audit log')));
    }
    return c;
  }
  async function approve(who, isSecond) {
    if (typeof requireAct === 'function' && !requireAct()) return; // viewer = read-only
    approvals.add(who);
    await API.approveAction(action.id, { analyst: who });
    if (!destructive) { state = 'approved'; render(); setTimeout(execute, 400); return; }
    if (approvals.size >= 2) state = 'authorized';
    else state = isSecond ? 'authorized' : 'awaiting_second_approver';
    render();
  }
  async function execute() {
    state = 'executing'; render();
    setTimeout(() => { state = destructive ? 'contained' : 'done'; render(); opts.onresolve && opts.onresolve(state); toast('Action ' + state + ' · audit entry written', true); }, 900);
  }
  async function deny() { await API.rejectAction(action.id, { analyst: me }); state = 'denied'; render(); opts.onresolve && opts.onresolve('denied'); }
  function render() {
    el.innerHTML = '';
    el.append(
      h('div', { class: 'gate-h' }, h('span', { html: ic('lock'), style: 'width:15px;height:15px;color:var(--accent)' }),
        h('strong', { style: 'font-size:13px' }, destructive ? 'Two-person approval required' : 'Approval'),
        h('span', { class: 'spring', style: 'flex:1' }), chip(action.action, 'mono')),
      steps(), controls());
  }
  render(); return el;
}

/* ---- live containment (FR-RSP-07, FR-SEC-05, NFR-VAL-04) --------------
   The real request -> approve -> signed dispatch flow, against the server. Nothing here is
   simulated: every state shown is the server's, every refusal is the server's reason, and
   there is no "simulate second approver". approvalGate() above remains only for Storyline
   Mode and the static demo, where it says it is a simulation. */
const LIVE_ACT_CHIP = { pending_approval: 'warn', approved: 'ok', dispatched: 'ok', completed: 'ok', succeeded: 'ok',
  failed: 'kev', rejected: 'kev', expired: 'kev' };
function approverNames(a) { return (a.approvals || []).map(x => (x && x.approver) || String(x)); }
// Why this user cannot approve, before asking the server (which decides anyway).
function approveBlocker(a, me) {
  if (!me) return 'Sign in to approve. Without accounts every request is "anonymous", and the requester cannot approve their own action.';
  if (a.requested_by === me) return 'You requested this action: a different approver must approve it (separation of duties).';
  if (approverNames(a).includes(me)) return 'You have already approved this action; it needs another approver.';
  return '';
}
function liveContainment(f, opts) {
  opts = opts || {};
  const host = f.asset_id, type = 'network_isolate';
  const el = h('div', { class: 'gate', 'data-live-gate': host });
  let busy = false, err = '';
  const reason = h('input', { class: 'txt', placeholder: `reason (default: finding #${f.id})`, style: 'flex:1;min-width:180px' });

  async function load() {
    let acts = [];
    try { acts = (await API.actions()).filter(a => a.agent_id === host).sort((a, b) => b.id - a.id); }
    catch (e) { err = err || String(e.message || e); }
    render(acts);
  }
  async function run(fn, ok) {
    if (busy) return;
    busy = true; err = '';
    try { await fn(); toast(ok, true); } catch (e) { err = e.detail || String(e.message || e); }
    busy = false; await load();
  }
  // A containment request belongs to a case (SLA, audit timeline), linked to this finding. A
  // refused request must not leave an empty case behind per retry: reuse the case this widget
  // opened, or an open one with the same title from an earlier attempt.
  const caseTitle = `Containment of ${host} (finding #${f.id})`;
  let caseId = null;
  async function containmentCase() {
    if (caseId) return caseId;
    try {
      const open = (await API.incidents() || []).find(i => i.title === caseTitle && !/closed|resolved/i.test(i.status || ''));
      if (open) return (caseId = open.id);
    } catch (_) { /* listing failed: open a new case */ }
    const inc = await API.createIncident({ title: caseTitle,
      severity: (f.severity || 'medium').toLowerCase(), finding_ids: [f.id] });
    return (caseId = inc.id);
  }
  const request = () => run(async () => {
    await API.requestAction(await containmentCase(), { agent_id: host, action_type: type,
      params: { reason: reason.value.trim() || `finding #${f.id}` } });
  }, 'Isolation requested · waiting for two approvers');
  const approve = (a) => run(() => API.approveAction(a.id, {}), 'Approval recorded');
  const reject = (a) => run(() => API.rejectAction(a.id, {}), 'Action rejected');

  function auditBox(a) {
    const box = h('div', { style: 'margin-top:6px;display:none' });
    const btn = h('button', { class: 'btn sm', onclick: async () => {
      if (box.style.display === 'block') { box.style.display = 'none'; return; }
      box.style.display = 'block'; box.innerHTML = ''; box.append(loading('Reading the audit trail…'));
      try {
        const [evs, ver] = await Promise.all([API.actionAudit(a.id), API.auditVerify()]);
        box.innerHTML = '';
        box.append(h('div', { class: 'row', style: 'gap:6px;margin-bottom:4px' },
          chip(ver.ok ? 'audit chain verified ✓' : 'audit chain FAILED verification', ver.ok ? 'ok' : 'kev'),
          h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, `${ver.length ?? '?'} records · head ${String(ver.head_hash || '').slice(0, 12)}`)));
        (evs || []).forEach(ev => box.append(h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs)' },
          `#${ev.seq} ${ev.event} · ${ev.actor} · ${ago(ev.created_at)} · ${String(ev.hash || '').slice(0, 12)}`)));
      } catch (e) { box.innerHTML = ''; box.append(h('div', { class: 'callout' }, String(e.message || e))); }
    } }, 'Audit trail');
    return [btn, box];
  }
  function actionRow(a, pending) {
    const names = approverNames(a);
    const blocker = pending ? approveBlocker(a, API.user) : '';
    const [abtn, abox] = auditBox(a);
    return h('div', { class: 'cf', style: 'flex-direction:column;align-items:stretch', 'data-action-id': a.id },
      h('div', { class: 'row', style: 'justify-content:space-between;gap:8px' },
        h('span', {}, h('span', { class: 'mono' }, `#${a.id} ${a.action_type}`), ` → ${a.agent_id}`),
        chip((a.status || '').replace(/_/g, ' '), LIVE_ACT_CHIP[a.status] || 'warn')),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' },
        `requested by ${a.requested_by || '?'} ${ago(a.created_at)} · approvals ${names.length ? names.join(', ') : 'none'}`
        + (a.closed_reason ? ` · ${a.closed_reason}` : '')),
      pending ? h('div', { class: 'row', style: 'gap:6px;margin-top:6px;flex-wrap:wrap' },
        h('button', { class: 'btn primary sm', disabled: busy || !!blocker, title: blocker || 'record your approval', onclick: () => approve(a) }, 'Approve'),
        h('button', { class: 'btn danger sm', disabled: busy || !API.user, onclick: () => reject(a) }, 'Reject'),
        blocker ? h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, blocker) : null) : null,
      h('div', { class: 'row', style: 'margin-top:6px' }, abtn), abox);
  }
  function render(acts) {
    el.innerHTML = '';
    const pending = acts.find(a => a.status === 'pending_approval' && a.action_type === type);
    // approved = signed, waiting for the agent to collect it; dispatched = the agent has it
    const inFlight = acts.find(a => ['approved', 'dispatched'].includes(a.status) && a.action_type === type);
    el.append(h('div', { class: 'gate-h' }, h('span', { html: ic('lock'), style: 'width:15px;height:15px;color:var(--accent)' }),
      h('strong', { style: 'font-size:13px' }, 'Two-person approval required'),
      h('span', { class: 'spring', style: 'flex:1' }), chip('live', 'ok'), chip(type, 'mono')));
    const b = h('div', { class: 'gate-b' });
    b.append(h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-bottom:6px' },
      `Signed in as ${API.user || 'nobody (dev mode)'}. Isolation cuts ${host} off the network except VYREX; it runs only after two distinct approvers, neither of them the requester, and is signed and recorded in the hash-chained audit log.`));
    if (err) b.append(h('div', { class: 'callout', style: 'margin-bottom:6px', role: 'alert' }, err));
    if (inFlight && !pending) b.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs)' },
      `Isolation #${inFlight.id} is ${inFlight.status === 'approved' ? 'signed and waiting for the agent to collect it' : 'with the agent'}; no new request is needed.`));
    if (!pending && !inFlight) {
      const blast = h('div', { style: 'margin:4px 0 8px' }, h('span', { class: 'faint' }, 'Reading the host snapshot…'));
      API.hostBlast(host, type, {}).then(x => { blast.innerHTML = ''; blast.append(blastList(x)); })
        .catch(() => { blast.innerHTML = ''; blast.append(h('span', { class: 'faint' }, 'Blast radius unavailable.')); });
      b.append(h('div', { class: 'blast' }, h('strong', {}, 'Blast radius: '), blast),
        h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' }, reason,
          h('button', { class: 'btn primary', disabled: busy, onclick: request }, `Request isolation of ${host}`)));
    }
    if (acts.length) b.append(h('div', { style: 'margin-top:8px' }, acts.slice(0, 6).map(a => actionRow(a, a === pending))));
    else b.append(h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:6px' }, 'No containment actions for this host yet.'));
    el.append(b);
  }
  el.append(loading('Reading actions for this host…'));
  load();
  return el;
}

function blastList(b) {
  if (!b || !b.complete) return h('div', { class: 'callout', style: 'border-color:var(--warning)' },
    (b && b.note) || 'What this action would interrupt is unknown.');
  const fmt = {
    services: s => `${s.process || 'pid ' + (s.pid ?? '?')} :${s.port}${s.address ? ' on ' + s.address : ''}`,
    connections: c => `${c.local_port ?? '?'} ↔ ${c.remote_ip}:${c.remote_port}`,
    users: u => `${u.user}${u.tty ? ' (' + u.tty + ')' : ''}${u.host ? ' from ' + u.host : ''}`,
    processes: p => `${p.name || '?'} [${p.pid}]${p.user ? ' as ' + p.user : ''}`,
  };
  const rows = Object.keys(fmt).filter(k => (b[k] || []).length).map(k =>
    h('div', { style: 'margin-top:4px' }, h('span', { class: 'faint' }, `${k} (${b.counts[k]}${b.of && b.of[k] != null ? ' of ' + b.of[k] : ''}): `),
      h('span', { class: 'mono', style: 'font-size:var(--t-2xs)' }, b[k].slice(0, 12).map(fmt[k]).join(' · ') + (b[k].length > 12 ? ' …' : ''))));
  return h('div', { style: 'font-size:var(--t-xs)' },
    h('div', {}, (b.why || '') + (b.snapshot ? ` (snapshot ${ago(b.snapshot)})` : '')),
    rows.length ? rows : h('div', { class: 'faint' }, 'Nothing in the latest snapshot would be interrupted.'));
}

/* ---- CSV export (client-side; air-gap clean — a Blob, never a network call) ---- */
function toCSV(rows) {
  return rows.map(r => r.map(c => {
    const s = (c == null ? '' : String(c));
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }).join(',')).join('\r\n');
}
function downloadCSV(filename, rows) {
  const blob = new Blob([toCSV(rows)], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Exported ' + filename, true);
}
function csvBtn(label, filename, rowsFn) {
  return h('button', { class: 'btn sm noprint', onclick: () => downloadCSV(filename, rowsFn()),
    html: ic('download') + `<span style="margin-left:6px">${label}</span>` });
}
/* PDF = the browser's print-to-PDF over a print stylesheet (air-gap clean; no library). */
function pdfBtn(label) {
  return h('button', { class: 'btn sm noprint', title: 'print / save as PDF', onclick: () => window.print(),
    html: ic('detail') + `<span style="margin-left:6px">${label || 'PDF'}</span>` });
}

/* ---- misc ------------------------------------------------------------ */
function loading(label) { return h('div', { class: 'center' }, h('div', { class: 'spin' }), h('div', {}, label || 'Loading…')); }

/* ---- skeleton loaders (hero screens — calmer than a spinner gap) ----- */
function sk(w, ht, r) { return h('div', { class: 'sk', style: `width:${w};height:${ht || '12px'}${r ? ';border-radius:' + r : ''}` }); }
function skLines(widths) { return h('div', { class: 'stack', style: 'gap:9px' }, (widths || ['92%', '78%', '85%', '60%']).map(w => sk(w, '11px'))); }
function skKpis() {
  return h('div', { class: 'kpis' }, [0, 1, 2, 3].map(() => h('div', { class: 'kpi' },
    sk('45%', '11px'), h('div', { style: 'height:9px' }), sk('55%', '24px'), h('div', { style: 'height:7px' }), sk('70%', '11px'))));
}
function skPanel(widths) { return h('div', { class: 'panel pad' }, sk('26%', '12px'), h('div', { style: 'height:14px' }), skLines(widths)); }

/* ---- designed empty state (icon + title + hint + optional cta) ------- */
function emptyState(title, hint, icon, cta) {
  return h('div', { class: 'empty-state' },
    icon ? h('div', { class: 'es-ic', html: ic(icon) }) : null,
    h('div', { class: 'es-t' }, title),
    hint ? h('div', { class: 'es-h' }, hint) : null,
    cta ? h('div', { class: 'es-cta' }, cta) : null);
}
let _toastT;
function toast(msg, ok) { const t = $('#toast'); t.className = 'toast show' + (ok ? ' ok' : ''); t.textContent = (ok ? '✓ ' : '') + msg; clearTimeout(_toastT); _toastT = setTimeout(() => t.classList.remove('show'), 3000); }

/* ---- bento density system (layout primitives) ------------------------
   bento(...tiles)            → the 12-col packed grid container
   tile({span,title,sub,hero,actions,pad0,cls}, ...body) → one tile
   statTile(...)              → a KPI tile, with a delta when one is known
   kpiDelta(key, value, good) → change since the last earlier day seen live, or null */
function bento(...tiles) { return h('div', { class: 'bento' }, tiles.flat().filter(Boolean)); }
/* Make a bento tile a clickable entry point (navigation-by-dashboard). */
function navTile(el, fn) {
  if (!el) return el;
  el.classList.add('tile-link'); el.setAttribute('role', 'button'); el.setAttribute('tabindex', '0');
  el.addEventListener('click', fn);
  el.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } });
  return el;
}
function tile(opts, ...body) {
  opts = opts || {};
  const cls = ['tile', opts.span ? 'c' + opts.span : '', opts.rowspan ? 'r2' : '',
    opts.hero ? 'tile-hero' : '', opts.pad0 ? 'pad0' : '', opts.cls || ''].filter(Boolean).join(' ');
  const head = (opts.title || opts.actions) ? h('div', { class: 'tile-h' },
    opts.title ? h('div', { class: 'sec-label' }, opts.title) : null,
    opts.sub ? h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, opts.sub) : null,
    opts.actions ? h('span', { class: 'spring' }) : null,
    opts.actions || null) : null;
  const inner = opts.pad0 && body.length ? [head, h('div', { class: 'tile-b' }, ...body)] : [head, ...body];
  return h('div', { class: cls }, inner.filter(Boolean));
}
/* delta element — direction + colour. By default a RISE reads as worse (wine) and a FALL as
   better (green); pass good='up' to invert for metrics where higher is better (e.g. coverage). */
function deltaEl(delta) {
  if (!delta || delta.dir == null) return null;
  const dir = delta.dir;                                   // 'up' | 'down' | 'flat'
  const arrow = dir === 'up' ? '▲' : dir === 'down' ? '▼' : '—';
  let tone = 'flat';
  if (dir !== 'flat') { const goodDir = delta.good || 'down'; tone = (dir === goodDir) ? 'down' : 'up'; }
  return h('div', { class: 's-dl ' + tone }, h('span', {}, arrow),
    h('span', {}, delta.text || ''), delta.vs ? h('span', { class: 'd-vs' }, ' ' + delta.vs) : null);
}
function statTile(span, label, value, delta, sub, tone) {
  return h('div', { class: ['tile', 'stat', 'c' + (span || 3), tone || ''].filter(Boolean).join(' ') },
    h('div', { class: 's-lb' }, label),
    h('div', { class: 's-vv' }, value),
    deltaEl(delta),
    sub ? h('div', { class: 's-sub' }, sub) : null);
}
/* Change since the last earlier day this browser saw the number live. No earlier day, or not
   live: no delta. Nothing is made up to fill the space. */
function kpiDelta(key, value, good, now) {
  const v = +value;
  if (typeof API === 'undefined' || API.mode !== 'live' || !isFinite(v)) return null;
  let store = {};
  try { store = JSON.parse(localStorage.getItem('vyrex_kpi_days') || '{}'); } catch {}
  const today = (now || new Date()).toLocaleDateString('en-CA'), days = store[key] || {};
  const prev = Object.keys(days).filter(d => d < today).sort().pop();
  store[key] = { ...(prev ? { [prev]: days[prev] } : {}), [today]: v };
  try { localStorage.setItem('vyrex_kpi_days', JSON.stringify(store)); } catch {}
  if (!prev) return null;
  const diff = Math.round((v - days[prev]) * 100) / 100;
  return { dir: diff > 0 ? 'up' : diff < 0 ? 'down' : 'flat', text: diff ? `${diff > 0 ? '+' : ''}${diff}` : 'no change',
    good: good || 'down', vs: 'since ' + prev };
}

/* ---- inline SVG charts (dependency-free, air-gap clean) --------------
   donut(segments, opts)  → ring chart + legend  (the signature inspo element)
   areaChart(data, opts)  → filled trend line with a subtle gradient
   gaugeRing(pct, opts)   → circular progress gauge with a centre %        */
function donut(segments, opts) {
  opts = opts || {};
  segments = (segments || []).filter(s => (+s.value) > 0);
  const total = segments.reduce((a, s) => a + (+s.value), 0) || 1;
  const r = 42, th = opts.thickness || 13, C = 2 * Math.PI * r;
  let off = 0;
  const rings = segments.map(s => {
    const arc = ((+s.value) / total) * C;
    const seg = `<circle cx="50" cy="50" r="${r}" fill="none" stroke="${s.color}" stroke-width="${th}" stroke-dasharray="${arc.toFixed(2)} ${(C - arc).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}"/>`;
    off += arc; return seg;
  }).join('');
  const size = opts.size || 150;
  const ring = h('div', { class: 'chart-donut', style: `width:${size}px;height:${size}px` });
  ring.innerHTML = `<svg viewBox="0 0 100 100"><circle cx="50" cy="50" r="${r}" fill="none" stroke="var(--elevated)" stroke-width="${th}"/>${rings}</svg>`;
  if (opts.centerValue != null || opts.centerLabel)
    ring.append(h('div', { class: 'dc-center' }, h('div', { class: 'dc-n' }, String(opts.centerValue ?? '')),
      opts.centerLabel ? h('div', { class: 'dc-l' }, opts.centerLabel) : null));
  if (opts.noLegend) return ring;
  const legend = h('div', { class: 'chart-legend' }, segments.map(s =>
    h('div', { class: 'cl-row' }, h('span', { class: 'cl-dot', style: `background:${s.color}` }),
      h('span', { class: 'cl-l' }, s.label), h('span', { class: 'cl-v' }, String(s.value)),
      h('span', { class: 'cl-p' }, Math.round((+s.value) / total * 100) + '%'))));
  return h('div', { class: 'chart-wrap' }, ring, legend);
}
function areaChart(data, opts) {
  opts = opts || {};
  const pts = (data || []).map(d => (typeof d === 'number' ? { v: d, label: '' } : d));
  if (pts.length < 2) return h('div', { class: 'faint', style: 'font-size:var(--t-xs);padding:var(--s-4) 0' }, opts.empty || 'Not enough data yet to chart.');
  const W = 900, H = opts.height || 150, pad = 10;
  const vals = pts.map(p => +p.v || 0);
  const max = Math.max(opts.min0 ? 1 : -Infinity, ...vals), min = Math.min(0, ...vals);
  const xs = pts.map((_, i) => pad + i * ((W - 2 * pad) / (pts.length - 1)));
  const y = v => H - pad - ((v - min) / ((max - min) || 1)) * (H - 2 * pad);
  const line = pts.map((p, i) => `${xs[i].toFixed(1)},${y(vals[i]).toFixed(1)}`).join(' ');
  const area = `M${xs[0].toFixed(1)},${(H - pad).toFixed(1)} L${line.split(' ').join(' L')} L${xs[xs.length - 1].toFixed(1)},${(H - pad).toFixed(1)} Z`;
  const stroke = opts.color || 'var(--accent)';
  const gid = 'ag' + Math.random().toString(36).slice(2, 8);
  const dots = opts.dots === false ? '' : pts.map((p, i) => `<circle cx="${xs[i].toFixed(1)}" cy="${y(vals[i]).toFixed(1)}" r="2.3" fill="var(--accent-text)"/>`).join('');
  const wrap = h('div', {});
  wrap.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="width:100%;height:${H}px;display:block">`
    + `<defs><linearGradient id="${gid}" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="${stroke}" stop-opacity="0.26"/><stop offset="100%" stop-color="${stroke}" stop-opacity="0"/></linearGradient></defs>`
    + `<path class="ac-fill" d="${area}" fill="url(#${gid})"/>`
    + `<polyline class="ac-line" pathLength="1" points="${line}" fill="none" stroke="${stroke}" stroke-width="1.8" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>${dots}</svg>`;
  if (opts.labels) return h('div', {}, wrap, h('div', { class: 'trendx' }, pts.map(p => h('span', {}, p.label || ''))));
  return wrap;
}
function gaugeRing(pct, opts) {
  opts = opts || {};
  const p = Math.max(0, Math.min(100, +pct || 0)), r = 42, C = 2 * Math.PI * r, arc = (p / 100) * C;
  const size = opts.size || 92, color = opts.color || 'var(--accent)';
  const g = h('div', { class: 'chart-gauge', style: `width:${size}px;height:${size}px` });
  g.innerHTML = `<svg viewBox="0 0 100 100"><circle cx="50" cy="50" r="${r}" fill="none" stroke="var(--elevated)" stroke-width="9"/>`
    + `<circle cx="50" cy="50" r="${r}" fill="none" stroke="${color}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${arc.toFixed(2)} ${(C - arc).toFixed(2)}"/></svg>`;
  g.append(h('div', { class: 'dc-center' }, h('div', { class: 'dc-n', style: 'font-size:18px' }, Math.round(p) + (opts.unit || '%')),
    opts.label ? h('div', { class: 'dc-l' }, opts.label) : null));
  return g;
}
/* Count-up: animate hero + KPI numbers from 0 on view load (the 'alive' feel the inspo
   dashboards have). Only animates a value that is purely a number (+ optional %), so text
   like 'SEALED', 'intact ✓' or 'T1190' is left untouched. Honours reduced-motion. */
function animateCounts(scope) {
  if (!scope || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  $$('.hero-n, .tile.stat .s-vv, .chart-donut .dc-n', scope).forEach(el => {
    const m = el.textContent.trim().match(/^(\d[\d,]*)(\s*%?)$/);
    if (!m) return;
    const target = parseInt(m[1].replace(/,/g, ''), 10), suf = m[2] || '';
    if (!isFinite(target) || target <= 0) return;
    const dur = 700, start = performance.now();
    (function tick(now) {
      const p = Math.min(1, (now - start) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(target * e).toLocaleString() + suf;
      if (p < 1) requestAnimationFrame(tick);
    })(start);
  });
}

/* Live threat radar — plots findings as blips (angle from a stable hash, radius by severity:
   critical near the bullseye) with a rotating sweep. Pure SVG/CSS, air-gap clean. */
function threatRadar(findings, opts) {
  opts = opts || {};
  const size = opts.size || 200, c = size / 2;
  const bandR = { critical: 0.30, high: 0.48, medium: 0.64, low: 0.80, info: 0.92 };
  const rings = [0.32, 0.58, 0.84].map(f => `<circle cx="${c}" cy="${c}" r="${(f * c).toFixed(1)}" fill="none" stroke="var(--line)" stroke-width="1"/>`).join('');
  const cross = `<line x1="${c}" y1="6" x2="${c}" y2="${size - 6}" stroke="var(--line)" stroke-width="1"/><line x1="6" y1="${c}" x2="${size - 6}" y2="${c}" stroke="var(--line)" stroke-width="1"/>`;
  const blips = (findings || []).slice(0, 16).map((f, i) => {
    const id = String(f.id != null ? f.id : i); let hsh = 0;
    for (let k = 0; k < id.length; k++) hsh = (hsh * 31 + id.charCodeAt(k)) & 0xffff;
    const ang = (hsh % 360) * Math.PI / 180, r = (bandR[band(f.risk_score)] || 0.9) * c;
    const x = c + Math.cos(ang) * r, y = c + Math.sin(ang) * r;
    return `<circle class="rb rb-${band(f.risk_score)}" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.4" style="animation-delay:${(i * 0.12).toFixed(2)}s"/>`;
  }).join('');
  const wrap = h('div', { class: 'radar', style: `width:${size}px;height:${size}px` });
  wrap.innerHTML = `<svg viewBox="0 0 ${size} ${size}">${rings}${cross}${blips}<circle cx="${c}" cy="${c}" r="2.6" fill="var(--accent)"/></svg><div class="radar-sweep"></div>`;
  return wrap;
}
