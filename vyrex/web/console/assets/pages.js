/* =====================================================================
   Pages for the features added after the first console: Ask VYREX, attack
   paths, receipts and threat sharing. Each page shows only what the API
   returned. "Not available" and "none found" are different states and are
   worded differently, because an empty table must never read as "safe".
   ===================================================================== */
'use strict';

const pageHead = (title, text, ...right) => h('div', { class: 'panel pad fade', style: 'margin-bottom:14px' },
  h('div', { class: 'row', style: 'gap:var(--s-3);align-items:flex-start;flex-wrap:wrap' },
    h('div', { style: 'flex:1;min-width:240px' },
      h('div', { style: 'font-weight:560;font-size:var(--t-md)' }, title),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:2px;line-height:var(--lh-base)' }, text)), ...right));

const pagePanel = (title, sub, body) => h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
  h('div', { class: 'panel-h' }, h('h2', {}, title), sub ? h('span', { class: 'sub' }, '· ' + sub) : null), body);

const pageTable = (heads, rows) => h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
  h('thead', {}, h('tr', {}, heads.map(t => h('th', {}, t)))), h('tbody', {}, rows)));

const pageNote = (text) => h('div', { class: 'callout', style: 'margin-top:14px' }, text);

/* ---- Ask VYREX ------------------------------------------------------- */
const CITE_OPEN = {
  finding: id => openFinding(id), host: id => openAsset(id), incident: () => go('cases'),
  investigation: () => go('investigations'), action: () => go('trust'), audit: () => go('trust'),
  control: () => go('compliance'), feed: () => go('intel'), user: () => go('settings'),
  check: () => go('duty'), decoy: () => go('defense'), page: id => go(id),
  cve: id => { STATE.q = String(id); go('search'); },
};

function askAnswer(r, again) {
  const refused = r.status === 'refused';
  const fixed = Object.entries(r.read_as || {});
  return h('div', { class: 'panel pad fade', style: 'margin-top:14px', 'data-ask': r.status },
    h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap' },
      chip({ answered: 'answered', none_found: 'none found', no_data: 'no data', refused: 'not answered' }[r.status] || r.status,
        r.status === 'answered' ? 'ok' : refused || r.status === 'no_data' ? 'warn' : 'mono'),
      r.source ? chip('from ' + r.source, 'mono') : null,
      h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'as of ' + String(r.as_of || '').slice(0, 19).replace('T', ' '))),
    h('div', { style: 'font-size:var(--t-md);margin-top:var(--s-2)' }, r.answer),
    fixed.length ? h('div', { class: 'faint', style: 'font-size:var(--t-2xs)' },
      'Read ' + fixed.map(([a, b]) => `"${a}" as "${b}"`).join(', ') + '.') : null,
    (r.lines || []).length ? h('div', { class: 'stack', style: 'gap:6px;margin-top:var(--s-3)' }, r.lines.map(l => {
      const open = CITE_OPEN[l.cite.type];
      return h('div', { class: 'row', style: 'gap:var(--s-2);align-items:flex-start' },
        h('button', { class: 'btn sm mono', title: open ? 'Open the row this line comes from' : 'The row this line comes from',
          disabled: open ? null : 'disabled', onclick: open ? () => open(l.cite.id) : null }, l.cite.type + ' ' + String(l.cite.id).slice(0, 24)),
        h('div', { style: 'flex:1;font-size:var(--t-sm)' }, l.text));
    })) : null,
    r.total > r.shown ? h('div', { class: 'faint', style: 'margin-top:var(--s-2);font-size:var(--t-xs)' }, `Showing ${r.shown} of ${r.total}.`) : null,
    refused && (r.try || []).length ? h('div', { class: 'wrap', style: 'margin-top:var(--s-3)' },
      r.try.map(q => h('button', { class: 'btn sm', onclick: () => again(q) }, q))) : null);
}

async function viewAsk(root) {
  const out = h('div', { 'aria-live': 'polite' });
  const input = h('input', { class: 'txt', style: 'flex:1;min-width:220px', maxlength: '300', 'aria-label': 'Your question',
    placeholder: 'Which hosts have known exploited vulnerabilities?', onkeydown: e => { if (e.key === 'Enter') run(input.value); } });
  root.append(pageHead('Ask VYREX', 'Ask in plain English. Answers come only from the database, and every line links to its row. '
    + 'If a word cannot be used, the question is not answered.'),
  h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:14px' }, input,
    h('button', { class: 'btn primary', onclick: () => run(input.value) }, 'Ask')), out);
  const list = await API.askQuestions();
  const samples = h('div', { class: 'wrap', style: 'margin-top:14px' }, (list || []).map(q =>
    h('button', { class: 'btn sm', onclick: () => run(q.example) }, q.example)));
  root.append(samples);
  async function run(q) {
    q = String(q || '').trim(); if (!q) return;
    input.value = q; out.innerHTML = ''; out.append(loading('Looking it up…'));
    const r = await API.ask(q).catch(e => ({ status: 'refused', answer: 'The question was not sent: ' + e.message, lines: [] }));
    out.innerHTML = ''; out.append(askAnswer(r, run));
  }
}

/* ---- Attack paths ---------------------------------------------------- */
function pathRow(p) {
  return h('div', { style: 'padding:var(--s-3);border-top:1px solid var(--line)' },
    h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' },
      p.hops.map((s, i) => [
        i === 0 && s.from == null ? chip('internet or foothold', 'warn') : null,
        h('span', { class: 'faint' }, '→'),
        h('button', { class: 'btn sm mono', onclick: () => openAsset(s.to) }, s.to + (s.port ? ':' + s.port : '')),
        s.cve_id ? chip(s.cve_id + (s.kev ? ' KEV' : ''), s.kev ? 'kev' : 'mono') : null]).flat(),
      h('span', { style: 'flex:1' }), chip('path strength ' + Number(p.strength).toPrecision(2), 'mono')),
    p.hops_on_unknown_runtime ? h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:4px' },
      `${p.hops_on_unknown_runtime} step(s) rest on hosts where VYREX does not know what is running.`) : null);
}

function fixRow(f) {
  return h('tr', {}, h('td', { class: 'mono' }, f.host_id), h('td', { class: 'mono' }, f.package || '—'),
    h('td', {}, chip(f.action, f.action === 'mitigate' ? 'warn' : 'ok'), f.kev ? chip('KEV', 'kev') : null),
    h('td', { class: 'mono' }, String(f.cves_on_path_count)),
    h('td', { style: 'font-size:var(--t-xs)' }, f.command ? h('code', {}, f.command) : f.why));
}

async function viewExposure(root) {
  root.append(loading('Joining connections, vulnerabilities and the forecast…'));
  const r = await API.exposurePaths();
  root.innerHTML = '';
  root.append(pageHead('Attack paths', 'Likely ways from an entry point to your most critical hosts, built from connections that were really '
    + 'observed, and the fewest fixes that cut every one of them.', r.window_days ? chip(`last ${r.window_days} days`, 'mono') : null));
  if (r.status === 'not_available') {
    root.append(pageNote(h('div', {}, h('strong', {}, 'Cannot be worked out yet'),
      h('ul', { class: 'lims' }, (r.missing || []).map(m => h('li', {}, m))))));
  } else if (r.status === 'no_path_found') {
    root.append(pageNote(r.note));
  } else {
    const cut = r.minimum_cut, c = r.comparison;
    if (cut) {
      root.append(bento(
        statTile(3, 'Paths shown', String(r.paths.length), null, r.truncated && r.truncated.more_paths_may_exist ? 'strongest first, more exist' : 'all of them'),
        statTile(3, 'Fixes that cut them all', String(cut.count), null, cut.verified ? 'checked: no path is left' : 'not verified'),
        statTile(3, 'Same result, highest CVSS first', c && c.cvss_order_all_findings.fixes_until_cut != null
          ? String(c.cvss_order_all_findings.fixes_until_cut) : '—', null, 'fixes, median over ties'),
        statTile(3, 'Critical hosts reachable', String((r.crown_jewels || []).filter(j => j.reachable).length), null, `of ${(r.crown_jewels || []).length}`)));
      root.append(pagePanel('Do these first', cut.cuts_all_paths_by_upgrades_alone ? null : 'some have no fix yet: restrict access to them',
        pageTable(['Host', 'Package', 'Action', 'CVEs on a path', 'How'], [...cut.fixes, ...cut.mitigate].map(fixRow))));
    }
    root.append(pagePanel('Paths', 'strongest first', h('div', {}, r.paths.map(pathRow))));
  }
  root.append(h('details', { style: 'margin-top:14px' }, h('summary', { class: 'faint', style: 'cursor:pointer' }, 'What this cannot see'),
    h('ul', { class: 'lims' }, [].concat(r.limits || []).map(x => h('li', {}, x)))));
}

/* ---- Site fix plan and dependents ------------------------------------ */
async function viewFixPlan(root) {
  root.append(loading('Grouping fixes into jobs…'));
  const p = await API.siteFixPlan();
  root.innerHTML = '';
  root.append(pageHead('Fix plan', 'One job is one package upgraded on every host that needs it. Jobs are ordered by how much predicted '
    + 'exploitation risk they remove.', (p.jobs || []).length ? csvBtn('CSV', 'vyrex-fix-plan.csv', () => [['package', 'host', 'command', 'risk'],
    ...p.jobs.flatMap(j => j.hosts.map(x => [j.source_package, x.host_id, x.command, x.risk]))]) : null));
  if (!(p.jobs || []).length) { root.append(pageNote(p.demo ? 'The live API is not reachable.' : 'No open finding has both a fix and a forecast.')); return; }
  const e = p.host_changes_for_80pct;
  root.append(bento(
    statTile(4, 'Jobs that remove 80% of the risk', String(p.jobs_for_80pct), null, `of ${p.jobs_total}`),
    statTile(4, 'Host changes for that, this order', String(e.this_order), null, `highest CVSS first needs ${e.highest_cvss_first}`),
    statTile(4, 'Risk with no fix yet', Number(p.not_removable_risk).toFixed(1), null, `fixable: ${Number(p.removable_risk).toFixed(1)}`)));
  root.append(pagePanel('Jobs', `${p.jobs.length} of ${p.jobs_total}`, h('div', {}, p.jobs.map((j, n) =>
    h('details', { style: 'padding:var(--s-3);border-top:1px solid var(--line)' },
      h('summary', { style: 'cursor:pointer' }, h('span', { class: 'mono' }, `${n + 1}. ${j.source_package}`), ' ',
        chip(j.host_count + (j.host_count === 1 ? ' host' : ' hosts'), 'mono'), j.kev ? chip('KEV', 'kev') : null,
        h('span', { class: 'faint', style: 'margin-left:8px;font-size:var(--t-xs)' }, `removes ${(j.share * 100).toFixed(1)}%, ${(j.cumulative * 100).toFixed(0)}% so far`)),
      pageTable(['Host', 'Critical', 'Command'], j.hosts.map(x => h('tr', { onclick: () => openAsset(x.host_id) },
        h('td', { class: 'mono' }, x.host_id), h('td', { class: 'mono' }, x.criticality == null ? '—' : String(x.criticality)),
        h('td', {}, h('code', {}, x.command))))))))));
  root.append(h('div', { class: 'faint', style: 'margin-top:var(--s-3);font-size:var(--t-2xs)' }, p.note));
}

function dependentsBlock(id) {
  const box = h('div', {}, 'Loading…');
  API.dependents(id).then(d => {
    box.innerHTML = '';
    if (!d.available) { box.append(h('div', { class: 'faint' }, 'Not known: ' + d.reason)); return; }
    const row = x => h('tr', { onclick: () => openAsset(x.host_id) }, h('td', { class: 'mono' }, x.host_id), h('td', { class: 'mono' }, x.ports.join(', ')),
      h('td', { class: 'mono' }, String(x.observations)), h('td', {}, x.business_service || '—'));
    box.append((d.used_by || []).length ? pageTable(['Host that uses it', 'Port', 'Times seen', 'Service'], d.used_by.map(row))
      : h('div', { class: 'faint' }, d.host_sends_connections ? `No monitored host used it in the last ${d.window_days} days.` : 'This host sends no connection data.'),
    (d.indirectly_affected || []).length ? h('div', { style: 'font-size:var(--t-xs);margin-top:6px' }, 'Further along: ' + d.indirectly_affected.join(', ')) : null,
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:6px' }, d.limits));
  }).catch(e => { box.innerHTML = ''; box.append('Not available: ' + e.message); });
  return h('div', { class: 'block' }, h('div', { class: 'sec-label' }, 'Who would notice if it were isolated'), box);
}

/* ---- Decoys that are really in place (Autonomous defense page) ----------- */
const DECOY_STATE = { armed: ['in place', 'ok'], tripped: ['TOUCHED', 'kev'], lost: ['agent silent for an hour', 'warn'],
  'not confirmed': ['never seen by an agent', 'mono'] };

async function decoysPanel() {
  const list = await API.decoys();
  const real = (list || []).filter(d => d.state !== 'not confirmed');
  return pagePanel('Decoy files', 'live', real.length ? pageTable(['State', 'Host', 'File', 'Reads watched', 'Touched by', ''], real.map(d => h('tr', {},
    h('td', {}, chip(...(DECOY_STATE[d.state] || [d.state, 'warn']))), h('td', { class: 'mono' }, d.host_id || '—'), h('td', { class: 'mono' }, d.path || d.location),
    h('td', {}, d.reads_watched ? 'yes' : 'no, only changes'), h('td', { class: 'mono' }, d.tripped_by || '—'),
    h('td', {}, d.state === 'tripped' ? h('button', { class: 'btn sm', onclick: async () => { await API.rearmDecoy(d.id); toast('Watching it again', true); go('defense'); } }, 'Watch again') : null))))
    : h('div', { class: 'pad faint' }, 'No agent has a decoy in place. Set DECOY_FILES on an agent to plant one.'));
}

/* ---- Forecast input drift (Model page) ------------------------------- */
async function driftPanel() {
  const d = await API.modelDrift();
  const tone = { stable: 'ok', reference: 'mono', watch: 'warn', alert: 'kev', new: 'warn' };
  return pagePanel('Has the forecast input moved?', d.available ? d.model : null, !d.available ? h('div', { class: 'pad faint' }, 'Not known: ' + d.reason)
    : h('div', {}, h('div', { class: 'pad' }, chip(d.status === 'reference' ? 'first run, nothing to compare with yet' : d.status, tone[d.status] || 'warn'),
      h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:6px' }, d.note)),
    (d.features || []).length ? pageTable(['Feature', 'Change (PSI)', 'Missing then', 'Missing now', ''], d.features.slice(0, 8).map(f => h('tr', {},
      h('td', { class: 'mono' }, f.feature), h('td', { class: 'mono' }, f.psi == null ? '—' : f.psi.toFixed(3)),
      h('td', { class: 'mono' }, f.missing_then == null ? '—' : (f.missing_then * 100).toFixed(1) + '%'),
      h('td', { class: 'mono' }, (f.missing_now * 100).toFixed(1) + '%'), h('td', {}, chip(f.status, tone[f.status] || 'mono'))))) : null));
}

/* ---- Receipts -------------------------------------------------------- */
const VERDICT = {
  same: ['same rows, same value', 'ok'], data_changed: ['data changed since', 'warn'],
  not_recomputable: ['cannot be recomputed', 'warn'], tampered: ['TAMPERED', 'kev'],
};
const BAND_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const receiptValue = v => v == null ? '—' : typeof v === 'object' ? Object.entries(v).sort((a, b) => BAND_ORDER.indexOf(a[0]) - BAND_ORDER.indexOf(b[0])).map(([k, n]) => `${k} ${n == null ? '—' : n}`).join(' · ') || '—' : String(v);

async function viewReceipts(root) {
  root.append(loading('Computing each number with its receipt…'));
  const set = await API.receiptSet('dashboard');
  root.innerHTML = '';
  const out = h('div', {});
  const box = h('textarea', { class: 'txt mono', rows: '6', style: 'width:100%', 'aria-label': 'Receipt to check',
    placeholder: 'Paste a receipt (JSON) from a report or an export' });
  const show = (r) => { const [t, tone] = VERDICT[r.verdict] || [r.verdict, 'warn'];
    return h('span', {}, chip(t, tone), r.reason ? h('span', { class: 'faint', style: 'font-size:var(--t-2xs);margin-left:6px' }, r.reason) : null); };
  const cells = {};
  root.append(pageHead('Receipts', 'Every dashboard number with a signed receipt: which query made it, over which rows, and when. '
    + 'Checking recomputes the number from the live rows.',
  h('button', { class: 'btn primary', onclick: async () => {
    const withReceipt = set.items.filter(i => i.receipt);
    const r = await API.verifyReceipts(withReceipt.map(i => ({ receipt: i.receipt, shown: i.value, compare_shown: true })));
    r.results.forEach((v, n) => { const c = cells[withReceipt[n].metric]; c.innerHTML = ''; c.append(show(v)); });
  } }, 'Check all now')),
  pagePanel('Dashboard numbers', 'signed with key ' + String(set.kid || '').slice(0, 12), pageTable(['Number', 'Value', 'Rows', 'Check', ''],
    set.items.map(i => h('tr', {}, h('td', {}, i.label), h('td', { class: 'mono' }, receiptValue(i.value) + (i.unit && i.unit !== 'count' ? ' ' + i.unit : '')),
      h('td', { class: 'mono' }, i.rows == null ? '—' : String(i.rows)),
      cells[i.metric] = h('td', {}, i.receipt ? '' : h('span', { class: 'faint' }, i.reason || 'no receipt')),
      h('td', {}, i.receipt ? h('button', { class: 'btn sm', onclick: () => { box.value = JSON.stringify(i.receipt, null, 1); } }, 'Show receipt') : null))))),
  pagePanel('Check one receipt', null, h('div', { class: 'pad' }, box,
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:var(--s-2)' }, h('button', { class: 'btn', onclick: async () => {
      out.innerHTML = '';
      let receipt; try { receipt = JSON.parse(box.value); } catch { out.append('This is not valid JSON.'); return; }
      try { out.append(show((await API.verifyReceipts([{ receipt }])).results[0])); } catch (e) { out.append(e.message); }
    } }, 'Check'), out))));
}

/* ---- Threat sharing -------------------------------------------------- */
async function viewSharing(root) {
  root.append(loading('Loading exchanges…'));
  const [ex, m] = await Promise.all([API.sharingExchanges(), API.sharingMatches()]);
  root.innerHTML = '';
  const file = h('input', { type: 'file', accept: '.json,.sig', multiple: 'multiple', 'aria-label': 'Record file and its .sig file' });
  root.append(pageHead('Threat sharing', 'Two sites find out which indicators both have seen, over a USB stick, without showing each other the rest.',
    chip(ex.configured ? 'site key set' : 'site key not set', ex.configured ? 'ok' : 'warn')),
  pagePanel('Import an exchange record', 'made by tools/psi; the .sig file is needed too', h('div', { class: 'pad row', style: 'gap:var(--s-2);flex-wrap:wrap' }, file,
    h('button', { class: 'btn primary', disabled: ex.configured ? null : 'disabled', onclick: async () => {
      const files = [...file.files], sig = files.find(f => f.name.endsWith('.sig')), rec = files.find(f => !f.name.endsWith('.sig'));
      if (!sig || !rec) { toast('Choose the record and its .sig file together'); return; }
      const r = await API.importSharing({ record: await rec.text(), signature: await sig.text() });
      toast(r.imported ? 'Record imported' : 'Already imported', true); go('sharing');
    } }, 'Import'))));
  root.append(m.available
    ? pagePanel('Also seen elsewhere', `${m.total} indicator(s)`, m.indicators.length
      ? pageTable(['Indicator', 'Type', 'Seen at', 'Our findings'], m.indicators.map(i => h('tr', { onclick: () => i.finding_ids[0] && openFinding(i.finding_ids[0]) },
        h('td', { class: 'mono' }, i.indicator), h('td', {}, i.type), h('td', {}, i.partners.join(', ')), h('td', { class: 'mono' }, String(i.findings)))))
      : h('div', { class: 'pad faint' }, 'The exchanges found nothing in common. That does not show either site is clean.'))
    : pageNote(m.reason));
  root.append(pagePanel('Exchanges', null, (ex.records || []).length
    ? pageTable(['When', 'With', 'Step', 'Sent', 'Received', 'In common', 'Imported by'], ex.records.map(r => h('tr', {},
      h('td', { class: 'mono' }, String(r.created_at).slice(0, 16).replace('T', ' ')), h('td', {}, r.partner_label), h('td', {}, r.event),
      h('td', { class: 'mono' }, String(r.sent_items)), h('td', { class: 'mono' }, String(r.received_items)),
      h('td', { class: 'mono' }, r.matched == null ? '—' : String(r.matched)), h('td', {}, r.imported_by))))
    : h('div', { class: 'pad faint' }, 'No exchange has been imported.')));
}

/* ---- What changed ---------------------------------------------------- */
const CHANGE_WORDS = { finding_new: 'new findings', finding_gone: 'no longer detected', triage: 'triage decisions', host_new: 'new hosts',
  host_silent: 'silent hosts', incident_opened: 'incidents opened', incident_resolved: 'incidents resolved', response: 'response steps',
  decoy: 'decoys touched', investigation: 'AI investigations', review: 'analyst reviews', task: 'tasks done', feed: 'feed updates' };
async function viewChanges(root) {
  const KEY = 'vyrex_last_look'; let last = null;
  try { last = localStorage.getItem(KEY); localStorage.setItem(KEY, new Date().toISOString()); } catch {}
  const out = h('div', {}), spans = [...(last ? [['since your last look', 'since=' + encodeURIComponent(last)]] : []), ['24 hours', 'hours=24'], ['7 days', 'hours=168'], ['30 days', 'hours=720']];
  const btns = spans.map(([t, q], i) => h('button', { class: 'btn sm', onclick: () => show(q, i) }, t));
  root.append(pageHead('What changed', 'Events from the records themselves, newest first. Nothing here is estimated.', ...btns), out);
  let turn = 0;
  async function show(q, i) {
    const mine = ++turn;
    btns.forEach((b, k) => b.classList && b.classList.toggle('primary', k === i));
    out.innerHTML = ''; out.append(loading('Reading the records…'));
    let r; try { r = await API.changes(q); } catch { r = null; }
    if (mine !== turn) return;
    out.innerHTML = '';
    if (!r) { out.append(pageNote('The API did not answer, so what changed is not known.')); return; }
    const kinds = Object.entries(r.counts).filter(([, n]) => n);
    if (kinds.length) out.append(h('div', { class: 'wrap' }, kinds.map(([k, n]) => chip(`${n} ${CHANGE_WORDS[k] || k}`, k === 'decoy' || k === 'host_silent' ? 'warn' : ''))));
    const list = (title, sub, ev) => ev.length ? out.append(pagePanel(title, sub, pageTable(['Time', 'What', 'Host', 'By'], ev.map(e =>
      h('tr', { tabindex: '0', onclick: () => (CITE_OPEN[e.ref.type] || (() => go('defense')))(e.ref.id), onkeydown: k => { if (k.key === 'Enter') k.currentTarget.click(); } },
        h('td', { class: 'mono', style: 'white-space:nowrap' }, new Date(e.at).toLocaleString()), h('td', {}, e.text), h('td', {}, e.host || '—'), h('td', {}, e.who || '—')))))) : null;
    list('Look at these first', 'known exploited, high severity, decoys, silent hosts, response', r.events.filter(e => e.important));
    list('Everything else', null, r.events.filter(e => !e.important));
    if (!r.events.length) out.append(pageNote(r.not_collected.length ? 'Nothing found, but not every source could be read.' : 'Nothing changed in this time.'));
    if (r.capped.length) out.append(pageNote('Long list shortened, the counts above are complete: ' + r.capped.map(k => CHANGE_WORDS[k] || k).join(', ') + '.'));
    if (r.not_collected.length) out.append(pageNote('Not collected on this system: ' + r.not_collected.map(k => CHANGE_WORDS[k] || k).join(', ') + '.'));
  }
  await show(spans[0][1], 0);
}

/* The signed report of one incident, saved as a file (openIncident in views.js). */
async function saveIncidentReport(id) {
  try {
    const url = URL.createObjectURL(await API.incidentReport(id));
    h('a', { href: url, download: `vyrex-incident-${id}.html` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) { toast('No report: ' + e.message, false); }
}
