/* =====================================================================
   Pages where people set what VYREX does by itself: detection rules, the
   watch list, alert channels, playbooks, live hunts, scanner reports, what a
   machine is worth, and the list of duties. Each says what is true now (runs /
   cannot run and why, sent / not sent and why), because an "enabled" that
   nothing acts on is worse than no switch at all.
   ===================================================================== */
'use strict';

const mgSel = (opts, val) => h('select', {}, opts.map(([v, l]) => h('option', { value: v, selected: v === val ? 'selected' : null }, l || v)));
const mgIn = (placeholder, attrs) => h('input', { class: 'txt', placeholder, ...(attrs || {}) });
const mgForm = (title, note, ...rows) => h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
  h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-3)' }, title), ...rows,
  note ? h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:var(--s-2);line-height:var(--lh-base)' }, note) : null);
const mgSmall = (text) => h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:3px;line-height:var(--lh-base);max-width:520px' }, text);
const mgWhen = (t) => h('span', { class: 'mono', style: 'font-size:var(--t-2xs)' }, t ? ago(t) : 'never');
const mgNone = (cols, text) => [h('tr', {}, h('td', { colspan: String(cols), class: 'faint', style: 'padding:18px;text-align:center' }, text))];
/* A switch waits for the server before it moves: shown "off" while the server still says "on" is a lie. */
function mgToggle(on, label, change) {
  const el = h('span', { class: 'rtoggle' + (on ? ' on' : ''), role: 'switch', tabindex: '0', 'aria-checked': String(!!on), 'aria-label': label, title: label });
  const flip = async () => { if (el.busy) return; el.busy = true; try { await change(!on); } finally { el.busy = false; } };
  el.addEventListener('click', flip);
  el.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(); } });
  return el;
}

/* ---- What VYREX does by itself --------------------------------------- */
async function viewDuty(root) {
  root.append(loading('Loading duties…'));
  const [d, self] = await Promise.all([API.duty(), API.selfCheck()]);
  root.innerHTML = '';
  const jobs = d.jobs || [], bad = jobs.filter(j => j.error);
  root.append(pageHead('What VYREX does without being asked',
    d.on ? (d.alive ? `Working. It looks every ${d.every_s} seconds; the last look was ${ago(d.at)}.` : `Not working: the last look was ${d.at ? ago(d.at) : 'never'}. Nothing below happens until the API service runs again.`)
      : 'Switched off (DUTY_INTERVAL_S=0). Alerts, cases, playbooks and messages wait for a person.',
    chip(!d.on ? 'off' : !d.alive ? 'not working' : bad.length ? `${bad.length} with a problem` : 'working', d.on && d.alive && !bad.length ? 'ok' : 'kev')));
  const checks = self.checks || [], faults = self.problems || [];
  root.append(pagePanel('Is VYREX itself all right?', faults.length ? `${faults.length} not` : checks.length ? `${checks.length} checked, all right` : 'not looked yet',
    pageTable(['What is looked at', 'Now', 'Since', 'Last look'], checks.length ? checks.map(c => h('tr', {},
      h('td', {}, h('div', {}, c.ok === false ? c.title : c.what), c.ok ? null : mgSmall(c.detail)),
      h('td', {}, c.ok ? chip(c.detail, 'ok') : c.ok === null ? chip('not known', '') : chip(c.severity, c.severity === 'critical' ? 'kev' : 'warn')),
      h('td', {}, mgWhen(c.since)), h('td', {}, mgWhen(c.checked_at)))) : mgNone(4, 'The first look comes within a minute of the start.'))));
  root.append(pageNote('An agent that falls silent, a store that is down, a log that was changed and a certificate that ends are told to people through the alert channels, once when it happens and once when it is good again.'));
  root.append(pagePanel('Duties', `${jobs.length}`, pageTable(['Duty', 'Looks every', 'Last look', 'Did since start', 'Last did something'], jobs.map(j => h('tr', {},
    h('td', {}, h('div', {}, j.does), j.error ? h('div', { style: 'color:var(--sev-crit);font-size:var(--t-2xs);margin-top:3px' }, j.error) : null),
    h('td', { class: 'mono' }, j.every_s >= 60 ? `${Math.round(j.every_s / 60)} min` : `${j.every_s} s`),
    h('td', {}, mgWhen(j.at)), h('td', { class: 'mono' }, String(j.total ?? 0)), h('td', {}, mgWhen(j.last_did_at)))))));
  root.append(pageNote('Detection, scoring and the assessment of machines are services of their own; Sensors & Fusion shows them. Cutting a machine off, stopping a program or locking an account is never on this list: it always waits for two people.'));
}

/* ---- Detection rules ------------------------------------------------- */
async function viewDetections(root) {
  root.append(loading('Loading detection rules…'));
  const [rules, stats] = await Promise.all([API.detectionRules(), API.ruleStats()]);
  root.innerHTML = '';
  const w = stats.worker || {};
  if (w.alive === false) root.append(h('div', { class: 'callout', style: 'border-color:var(--sev-crit)' }, `No rule is running now: ${w.why_not || 'the detector does not answer'}. Start it with: make detection-on`));
  root.append(bento(
    statTile(3, 'Running now', String(stats.running ?? 0), null, `${stats.loaded ?? stats.running ?? 0} of ${stats.n ?? rules.length} loaded`),
    statTile(3, 'Cannot run', String(stats.cannot_run ?? 0), null, 'each says why below'),
    statTile(3, 'Switched off', String((stats.n ?? 0) - (stats.enabled ?? 0)), null, 'on this site'),
    statTile(3, 'Findings from rules', String(stats.hits ?? 0), null, 'all time')));

  const name = mgIn('Name, for example: Shell opened to the outside'), tech = mgIn('ATT&CK (T1059), optional', { style: 'max-width:210px' });
  const sev = mgSel([['critical'], ['high'], ['medium'], ['low']], 'high');
  const logic = h('textarea', { class: 'tk-area', rows: '3', spellcheck: 'false', placeholder: 'CommandLine contains "/dev/tcp/" and not User is backup' });
  const said = h('div', {});
  const tell = (text, ok) => { said.innerHTML = ''; said.append(h('div', { class: 'faint', style: `font-size:var(--t-xs);margin-top:var(--s-2);white-space:pre-wrap;color:var(${ok ? '--ok' : '--sev-crit'})` }, text)); };
  const body = () => ({ name: name.value.trim() || 'Try', technique: tech.value.trim() || null, severity: sev.value, logic: logic.value });
  const check = h('button', { class: 'btn', onclick: async () => {
    try { const r = await API.checkRule(body()); tell('This rule can run. As a full Sigma rule:\n\n' + r.sigma, true); } catch (e) { tell(e.detail || e.message, false); }
  } }, 'Check');
  const add = h('button', { class: 'btn primary', onclick: async () => {
    if (!name.value.trim()) { toast('Name the rule', false); return; }
    try { await API.createRule({ ...body(), source: 'sigma' }); } catch (e) { tell(e.detail || e.message, false); return; }
    toast('Saved. It runs within seconds', true); go('detections');
  } }, 'Save and run');
  root.append(mgForm('Write a rule', 'One line: a field, a comparison, a value, joined by "and" or "and not". Fields: CommandLine, Image, ParentImage, User, TargetFilename, DestinationIp, DestinationPort and others; Check names them all. Or paste a complete Sigma rule. Network signatures (Suricata) and YARA rules are installed on their sensors, not here.',
    h('div', { class: 'huntbar' }, name, tech, sev, check, add), h('div', { style: 'margin-top:var(--s-2)' }, logic), said));

  const q = mgIn('Filter by name, technique or file…', { style: 'max-width:320px' }), show = mgSel([['hits', 'with findings'], ['own', 'written here'], ['off', 'off or not running'], ['all', 'all rules']], rules.some(r => r.hits) ? 'hits' : 'all');
  const tb = h('tbody', {}), count = h('span', { class: 'sub' });
  const draw = () => {
    const t = q.value.trim().toLowerCase();
    const list = rules.filter(r => (show.value === 'all' || (show.value === 'hits' ? r.hits : show.value === 'own' ? r.id : !r.enabled || r.state !== 'running'))
      && (!t || [r.name, r.technique, r.file].some(x => String(x || '').toLowerCase().includes(t))));
    tb.innerHTML = ''; count.textContent = `· ${list.length}` + (list.length > 200 ? ', the first 200 shown' : '');
    tb.append(...(list.length ? list.slice(0, 200).map(ruleRow) : mgNone(6, 'No rule matches.')));
  };
  q.addEventListener('input', draw); show.addEventListener('change', draw); draw();
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'panel-h' }, h('h2', {}, 'Rules'), count, h('span', { class: 'spring', style: 'flex:1' }), q, show,
    csvBtn('CSV', 'vyrex-detection-rules.csv', () => [['name', 'file', 'technique', 'severity', 'enabled', 'state', 'why', 'findings', 'last'], ...rules.map(r => [r.name, r.file || '', r.technique || '', r.severity, r.enabled, r.state, r.state_why || '', r.hits, r.last_hit || ''])])),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Rule', 'ATT&CK', 'Severity', 'State', 'Findings', 'On'].map(t => h('th', {}, t)))), tb))));
  root.append(await generatedRulesPanel());
}
function ruleRow(r) {
  const own = !!r.id, state = !r.enabled ? ['off', ''] : r.state === 'running' ? ['running', 'ok'] : r.state === 'waiting' ? ['starting', 'warn'] : [r.state || 'not known', 'kev'];
  const change = async (on) => {
    if (own) await API.patchRule(r.id, { enabled: on });
    else {
      const reason = on ? null : prompt('Why is this rule switched off on this site? The reason is kept.');
      if (!on && !(reason || '').trim()) return;
      await API.patchShippedRule({ file: r.file, enabled: on, reason: (reason || '').trim() || null });
    }
    toast(on ? 'On. It runs within seconds' : 'Off on this site', true); go('detections');
  };
  return h('tr', { class: r.enabled ? '' : 'dim' },
    h('td', {}, h('div', {}, r.name), mgSmall(own ? `written here by ${r.created_by || 'someone'}${r.logic ? ': ' + String(r.logic).slice(0, 160) : ''}` : (r.file || r.origin || ''))),
    h('td', {}, r.technique ? eCode(r.technique) : '—'), h('td', {}, severity(r.severity)),
    h('td', {}, chip(...state), r.state_why ? mgSmall(r.state_why) : null),
    h('td', { class: 'mono' }, String(r.hits || 0), r.hits ? mgSmall(`${r.hosts} host${r.hosts === 1 ? '' : 's'}, last ${ago(r.last_hit)}`) : null),
    h('td', {}, h('div', { class: 'row', style: 'gap:var(--s-2)' }, own || (r.file || '').endsWith('.yml') ? mgToggle(r.enabled, `${r.enabled ? 'Switch off' : 'Switch on'}: ${r.name}`, change) : h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, 'built in'),
      own ? h('button', { class: 'btn sm', onclick: async () => { if (confirm(`Delete the rule "${r.name}"? Its findings stay.`)) { await API.deleteRule(r.id); go('detections'); } } }, 'Delete') : null)));
}

/* ---- Watch list ------------------------------------------------------ */
async function viewWatch(root) {
  root.append(loading('Loading the watch list…'));
  const list = await API.watchlist();
  root.innerHTML = '';
  root.append(pageHead('Watch list', 'Addresses, domains and file hashes this site watches for, beside the ones the threat feed brings. A new entry is also looked for in the last 30 days, so within seconds you know whether anyone here ever talked to it. A domain covers every name under it.'));
  const v = mgIn('203.0.113.9, evil.example or a SHA-256'), sev = mgSel([['critical'], ['high'], ['medium'], ['low']], 'high'), why = mgIn('Why (shown on every finding)'), until = h('input', { class: 'txt', type: 'date', title: 'Watch until (empty: no end)', style: 'max-width:170px' });
  const add = h('button', { class: 'btn primary', onclick: async () => {
    const values = v.value.split(/[\s,;]+/).filter(Boolean);
    if (!values.length) { toast('Give an address, a domain or a hash', false); return; }
    for (const value of values) await API.addWatch({ value, severity: sev.value, reason: why.value.trim() || null, expires_at: until.value ? new Date(until.value + 'T23:59:59').toISOString() : null });
    toast(`Watching for ${values.length === 1 ? values[0] : values.length + ' more'}, and looking in the last 30 days`, true); go('watch');
  } }, 'Watch for it');
  root.append(mgForm('Add', 'Several at once: separate them with spaces or commas. Written as hxxp://evil[.]example is understood.', h('div', { class: 'huntbar' }, v, sev, why, until, add)));
  root.append(pagePanel('Watched here', String(list.length), pageTable(['What', 'Severity', 'Why', 'Seen on', 'Last seen', 'Until', ''], list.length ? list.map(x => h('tr', { class: x.active ? '' : 'dim' },
    h('td', {}, h('span', { class: 'mono' }, x.value), ' ', chip(x.type, 'mono')), h('td', {}, severity(x.severity)),
    h('td', {}, x.reason || '—', mgSmall(`added by ${x.added_by || 'someone'} ${ago(x.added_at)}`)),
    h('td', {}, x.sightings ? chip(`${x.hosts} host${x.hosts === 1 ? '' : 's'}`, 'kev') : 'nobody'), h('td', {}, mgWhen(x.last_seen)),
    h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, x.expires_at ? String(x.expires_at).slice(0, 10) + (x.active ? '' : ' (ended)') : 'no end'),
    h('td', {}, h('button', { class: 'btn sm', onclick: async () => { if (confirm(`Stop watching for ${x.value}? What was found stays.`)) { await API.removeWatch(x.value); go('watch'); } } }, 'Remove')))) : mgNone(7, 'Nothing yet. The threat feed is matched all the same.'))));
}

/* ---- Alerting --------------------------------------------------------- */
async function viewAlerting(root) {
  root.append(loading('Loading alerting…'));
  const [channels, rules, log, setup] = await Promise.all([API.alertChannels(), API.alertRules(), API.alertDeliveries(), API.alertSetup()]);
  root.innerHTML = '';
  const mail = setup.email || {}, live = channels.filter(c => c.enabled && c.rules && !c.waiting);
  root.append(pageHead('Who is told, and how', live.length ? `Alerts leave within seconds through ${live.length} channel${live.length === 1 ? '' : 's'}. A failed delivery is tried again for hours and its reason is shown below.`
    : 'Nobody is told: no channel is switched on with a rule that sends to it. Alerts are only visible in this console.',
    chip(mail.ready ? `e-mail ready (${mail.server})` : 'e-mail not set up', mail.ready ? 'ok' : 'warn')));
  if (!mail.ready) root.append(pageNote(`E-mail cannot be sent yet: ${mail.why_not || 'no mail server is set'}. Set SMTP_HOST in .env to the site's mail server.`));

  const n = mgIn('Name, for example: duty officer'), t = mgSel([['email', 'e-mail'], ['webhook'], ['slack', 'chat hook (plain text)']], 'email'), to = mgIn('Address, or the URL to post to');
  const from = mgSel([['critical', 'only critical'], ['high', 'high and critical'], ['medium', 'medium and up'], ['low', 'everything']], 'high');
  root.append(mgForm('Add a channel', setup.public_allowed ? null : 'Only addresses inside this site are allowed (ALERT_ALLOW_PUBLIC=true lifts that).',
    h('div', { class: 'huntbar' }, n, t, to, from, h('button', { class: 'btn primary', onclick: async () => {
      if (!n.value.trim() || !to.value.trim()) { toast('It needs a name and an address', false); return; }
      const c = await API.addChannel({ name: n.value.trim(), type: t.value, target: to.value.trim(), min_severity: from.value });
      const r = await API.testChannel(c.id); toast(r.status === 'delivered' ? 'Added, and a test message arrived' : `Added, but the test failed: ${r.detail || r.status}`, r.status === 'delivered'); go('alerting');
    } }, 'Add and test'))));
  root.append(pagePanel('Channels', String(channels.length), pageTable(['Channel', 'Sends to', 'Rules', 'Last message', '', 'On'], channels.length ? channels.map(c => h('tr', { class: c.enabled ? '' : 'dim' },
    h('td', {}, c.name, ' ', c.type === 'slack_app' ? h('button', { class: 'btn sm', onclick: () => go('slack') }, 'What it says there') : chip(c.type === 'slack' ? 'chat hook' : c.type, 'mono')), h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, c.target),
    h('td', {}, c.rules ? String(c.rules) : chip('no rule sends here', 'kev')),
    h('td', {}, c.waiting ? chip('waiting', 'mono') : c.last_status ? chip(c.last_status, c.last_status === 'delivered' ? 'ok' : 'kev') : 'none yet', c.waiting ? mgSmall(c.waiting) : c.last_status ? mgSmall(`${ago(c.last_at)}: ${c.last_detail || ''}`) : null),
    h('td', {}, h('button', { class: 'btn sm', onclick: async () => { const r = await API.testChannel(c.id); toast(`Test: ${r.status}${r.detail ? ' (' + r.detail + ')' : ''}`, r.status === 'delivered'); go('alerting'); } }, 'Test')),
    h('td', {}, mgToggle(c.enabled, `${c.enabled ? 'Switch off' : 'Switch on'}: ${c.name}`, async on => { await API.patchChannel(c.id, on); go('alerting'); })))) : mgNone(6, 'No channel yet.'))));

  const rn = mgIn('Name'), rs = mgSel([['critical'], ['high'], ['medium'], ['low']], 'high'), rc = mgSel(channels.map(c => [String(c.id), c.name]));
  root.append(pagePanel('Which alerts go where', String(rules.length), h('div', {}, pageTable(['Rule', 'From severity', 'Kind', 'Channel', 'On'], rules.length ? rules.map(r => h('tr', { class: r.enabled ? '' : 'dim' },
    h('td', {}, r.name), h('td', {}, severity(r.min_severity)), h('td', { class: 'mono' }, r.kind || 'any'), h('td', {}, r.channel_name || '#' + r.channel_id),
    h('td', {}, mgToggle(r.enabled, `${r.enabled ? 'Switch off' : 'Switch on'}: ${r.name}`, async on => { await API.patchAlertRule(r.id, on); go('alerting'); })))) : mgNone(5, 'No rule: no alert leaves this console.')),
    channels.length ? h('div', { class: 'huntbar', style: 'padding:var(--s-3)' }, rn, rs, rc, h('button', { class: 'btn', onclick: async () => {
      if (!rn.value.trim()) { toast('Name the rule', false); return; }
      await API.addAlertRule({ name: rn.value.trim(), min_severity: rs.value, channel_id: Number(rc.value) }); toast('Rule added', true); go('alerting');
    } }, 'Add rule')) : null)));
  root.append(pagePanel('Messages', `the last ${log.length}`, pageTable(['Subject', 'Channel', 'Result', 'Tries', 'When'], log.length ? log.slice(0, 60).map(d => h('tr', {},
    h('td', {}, d.subject), h('td', {}, d.channel_name), h('td', {}, chip(d.status, d.status === 'delivered' ? 'ok' : d.status === 'failed' ? 'kev' : 'warn'), d.detail ? mgSmall(d.detail) : null),
    h('td', { class: 'mono' }, String(d.attempts ?? 1)), h('td', {}, mgWhen(d.delivered_at || d.created_at)))) : mgNone(5, 'No message yet.'))));
}

/* ---- Playbooks -------------------------------------------------------- */
const PB_WHEN = { manual: 'only when a person starts it', attack_seen: 'when an attack is seen', critical_finding: 'when something critical is found', sla_breach: 'when a case passes its deadline' };
const PB_DOES = { notify: 'raise an alert', open_incident: 'open a case', propose_containment: 'ask two people to cut the machine off', webhook: 'hand it to n8n' };
async function viewPlaybooks(root) {
  root.append(loading('Loading playbooks…'));
  const [list, runs] = await Promise.all([API.playbooks(), API.playbookRuns()]);
  root.innerHTML = '';
  root.append(pageHead('Playbooks', 'Steps VYREX takes in the same order every time. One with a trigger starts by itself within seconds. Cutting a machine off is only ever asked for: two people decide, and an ordinary weakness never leads to it.',
    h('a', { class: 'btn sm', onclick: () => go('automation') }, 'n8n workflows')));
  root.append(h('div', { class: 'panel fade', style: 'margin-top:14px' }, h('div', { class: 'pbgrid' }, list.map(p => {
    const when = mgSel([...new Set([...Object.keys(PB_WHEN), p.trigger])].map(k => [k, PB_WHEN[k] || k]), p.trigger);
    when.addEventListener('change', async () => { try { await API.patchPlaybook(p.id, { trigger: when.value }); toast('Changed', true); } finally { go('playbooks'); } });
    return h('div', { class: 'pbcard' + (p.enabled ? '' : ' dim') },
      h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('div', { class: 'pbn' }, p.name), h('span', { class: 'spring', style: 'flex:1' }),
        mgToggle(p.enabled, `${p.enabled ? 'Switch off' : 'Switch on'}: ${p.name}`, async on => { await API.patchPlaybook(p.id, { enabled: on }); go('playbooks'); })),
      h('div', { class: 'pbd' }, p.description || ''),
      h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:var(--s-2);font-size:var(--t-xs)' }, 'Starts', when),
      h('ol', { style: 'margin:var(--s-2) 0 0 18px;font-size:var(--t-xs)' }, (p.actions || []).map(a => h('li', {}, PB_DOES[a.type] || a.type.replace(/_/g, ' ')))),
      mgSmall(`${p.runs || 0} run${p.runs === 1 ? '' : 's'}, last ${p.last_run_at ? ago(p.last_run_at) : 'never'}`));
  }))));
  const nm = Object.fromEntries(list.map(p => [p.id, p.name]));
  root.append(pagePanel('Runs', `the last ${runs.length}`, pageTable(['Playbook', 'About', 'What happened', 'By', 'When'], runs.length ? runs.map(r => {
    const [kind, id] = String(r.trigger_ref || '').split(':');
    return h('tr', {}, h('td', {}, nm[r.playbook_id] || r.playbook_id),
      h('td', {}, kind === 'finding' && id ? h('button', { class: 'btn sm', onclick: () => openFinding(Number(id)) }, 'Finding ' + id) : (r.trigger_ref || '—')),
      h('td', {}, (r.steps || []).map(s => h('div', { style: 'font-size:var(--t-xs);margin-bottom:2px' }, chip(s.ok ? 'done' : 'failed', s.ok ? 'ok' : 'kev'), ' ', `${PB_DOES[s.action] || s.action}: ${s.detail || ''}`))),
      h('td', {}, r.run_by === 'soc-auto' ? 'by itself' : r.run_by || ''), h('td', {}, mgWhen(r.created_at)));
  }) : mgNone(5, 'No run yet.'))));
}

/* ---- Live hunt --------------------------------------------------------- */
const HUNT_WHAT = [['processes', 'running programs'], ['listening_ports', 'listening ports'], ['file_search', 'files by path'], ['osquery', 'osquery question']];
const HUNT_HELP = { processes: 'optional: part of a name or command line', listening_ports: 'optional: a port or a program', file_search: '/home/*/.ssh/authorized_keys', osquery: 'SELECT name, path FROM processes WHERE on_disk = 0' };
async function viewLiveHunt(root) {
  root.append(loading('Loading hunts…'));
  const hunts = await API.hunts();
  root.innerHTML = '';
  const name = mgIn('What are you looking for?'), art = mgSel(HUNT_WHAT, 'processes'), q = mgIn(HUNT_HELP.processes), target = mgIn('all, or one agent', { value: 'all', style: 'max-width:190px' });
  art.addEventListener('change', () => { q.placeholder = HUNT_HELP[art.value]; });
  root.append(pageHead('Live hunt', 'Ask every machine the same question now. Agents only read: nothing on a machine is changed, and a question that would reach other systems is refused.'));
  root.append(mgForm('Ask the fleet', null, h('div', { class: 'huntbar' }, name, art, q, target, h('button', { class: 'btn primary', onclick: async () => {
    if (!name.value.trim()) { toast('Name the hunt', false); return; }
    const r = await API.createHunt({ name: name.value.trim(), artifact: art.value, query: q.value.trim() || null, target: target.value.trim() || 'all' });
    toast('Asked. Answers arrive within seconds', true); await go('livehunt'); if (r && r.id) openHunt(r.id);
  } }, 'Ask'))));
  root.append(pagePanel('Hunts', String(hunts.length), pageTable(['Hunt', 'Looks at', 'State', 'Answers', 'Rows', 'When'], hunts.length ? hunts.map(x => h('tr', { tabindex: '0', onclick: () => openHunt(x.id), onkeydown: e => { if (e.key === 'Enter') openHunt(x.id); } },
    h('td', {}, x.name, mgSmall(x.query || '')), h('td', {}, chip((HUNT_WHAT.find(k => k[0] === x.artifact) || [0, x.artifact])[1], 'mono')),
    h('td', {}, chip(x.status, x.status === 'completed' ? 'ok' : 'warn'), x.closed_reason ? mgSmall(x.closed_reason) : null),
    h('td', {}, String((x.answered || []).length || x.result_count || 0), (x.waiting_for || []).length ? mgSmall('waiting for ' + x.waiting_for.slice(0, 4).map(w => w.agent_id + (w.why_not ? ` (${w.why_not})` : '')).join(', ') + (x.waiting_for.length > 4 ? ` and ${x.waiting_for.length - 4} more` : '')) : null, x.problems ? mgSmall(`${x.problems} could not look`) : null),
    h('td', { class: 'mono' }, String(x.row_total ?? '—')), h('td', {}, mgWhen(x.created_at)))) : mgNone(6, 'No hunt yet.'))));
}
async function openHunt(id) {
  const inner = $('#drawer-inner'); $('#scrim').classList.add('show'); $('#drawer').classList.add('show');
  inner.innerHTML = ''; inner.append(loading('Loading hunt…'));
  const token = inner.huntToken = {};
  const draw = async () => {
    const x = await API.hunt(id);
    if (inner.huntToken !== token || !$('#drawer').classList.contains('show')) return;
    inner.innerHTML = '';
    inner.append(h('div', { class: 'drawer-h' }, h('div', {}, h('div', { class: 'wrap', style: 'margin-bottom:9px' }, chip(x.artifact || '', 'mono'), chip(x.status || 'queued', x.status === 'completed' ? 'ok' : 'warn')),
      h('div', { style: 'font-size:17px;font-weight:600' }, x.name || 'Hunt ' + id),
      h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:5px' }, `${x.target || 'all'} · asked by ${x.created_by || '—'}${x.query ? ' · ' + x.query : ''}`)),
      h('div', { class: 'x', html: ic('x'), onclick: closeDrawer })));
    const b = h('div', { class: 'drawer-b' }); inner.append(b);
    const wait = x.waiting_for || [], open = !['completed', 'expired', 'closed'].includes(x.status);
    if (open) b.append(h('div', { class: 'callout' }, wait.length ? `Waiting for ${wait.join(', ')}.` : 'Waiting for the agents.'));
    (x.results || []).forEach(r => {
      const rows = r.rows || [], cols = [...new Set(rows.flatMap(o => Object.keys(o)))].slice(0, 6);
      b.append(h('div', { class: 'block' }, h('div', { class: 'sec-label', style: 'margin-bottom:var(--s-2)' }, eAsset(r.asset_id || r.agent_id), ` · ${r.row_count ?? rows.length} rows · ${ago(r.collected_at)}`),
        r.error ? h('div', { style: 'font-size:var(--t-xs);color:var(--sev-high)' }, 'This machine could not look: ' + r.error)
          : rows.length ? pageTable(cols, rows.slice(0, 100).map(o => h('tr', {}, cols.map(c => h('td', { class: 'mono', style: 'font-size:var(--t-2xs)' }, String(o[c] ?? ''))))))
            : h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'Looked, and found nothing.')));
    });
    if (open) setTimeout(() => draw().catch(() => {}), 2000);
  };
  await draw();
}

/* ---- Scanner reports --------------------------------------------------- */
async function scansPanel(assets) {
  const list = await API.scans();
  const file = h('input', { type: 'file', accept: '.json,.jsonl,.txt', class: 'txt' });
  const host = mgIn('Machine it is about', { list: 'scan-hosts' });
  const names = h('datalist', { id: 'scan-hosts' }, (assets || []).map(a => h('option', { value: a.host_id })));
  const send = h('button', { class: 'btn primary', onclick: async () => {
    const f = file.files && file.files[0];
    if (!f) { toast('Choose the report file', false); return; }
    if (f.size > 45e6) { toast('The file is larger than 45 MB', false); return; }
    send.disabled = true;
    try {
      const job = await API.addScan({ report: await f.text(), asset_id: host.value.trim() || null });
      for (let i = 0; i < 40; i++) {
        const r = (await API.scans()).find(x => x.id === job.id);
        if (r && r.status !== 'waiting') { toast(r.status === 'done' ? `${r.found} findings on ${(r.hosts || []).join(', ') || 'no machine'}, ${r.closed} closed` : r.note, r.status === 'done'); go('assets'); return; }
        await new Promise(k => setTimeout(k, 1000));
      }
      toast('Handed in, but nothing has read it yet: is the enrichment service running?', false);
    } finally { send.disabled = false; }
  } }, 'Hand in');
  return h('div', {}, mgForm('Hand in a scan', 'A Trivy report (--format json) or Nuclei results (-jsonl). scripts/scan.sh runs either one offline and hands it in for you. Every hole is looked up in our own mirror and scored; one that the next Trivy report of the same image no longer names is closed.',
    h('div', { class: 'huntbar' }, file, host, names, send)),
    list.length ? pagePanel('Scans handed in', String(list.length), pageTable(['Scanner', 'About', 'Result', 'By', 'When'], list.slice(0, 10).map(x => h('tr', {},
      h('td', {}, chip(x.tool, 'mono')), h('td', { class: 'mono' }, (x.hosts || []).join(', ') || x.asset_id),
      h('td', {}, x.status === 'done' ? `${x.found} found, ${x.closed} closed` : chip(x.status, x.status === 'failed' ? 'kev' : 'warn'), x.note ? mgSmall(x.note) : null),
      h('td', {}, x.uploaded_by || '—'), h('td', {}, mgWhen(x.uploaded_at)))))) : null);
}

/* ---- What a machine is worth (host drawer) ----------------------------- */
function assetWorthBlock(a) {
  let crit = a.criticality == null ? 0.5 : +a.criticality;
  const val = h('span', { class: 'mono', style: 'min-width:34px;text-align:right' }, crit.toFixed(2));
  const slider = h('input', { type: 'range', min: '0', max: '1', step: '0.05', value: String(crit), 'aria-label': 'Criticality', oninput: e => { crit = +e.target.value; val.textContent = crit.toFixed(2); } });
  const net = mgSel([['', 'nobody has said'], ['true', 'yes'], ['false', 'no']], a.internet_exposed == null ? '' : String(a.internet_exposed));
  const env = mgSel([['', 'not stated'], ['prod', 'production'], ['staging'], ['dev', 'development'], ['lab']], a.environment || '');
  const data = mgSel([['', 'not stated'], ['public'], ['internal'], ['confidential'], ['restricted']], a.data_sensitivity || '');
  const team = mgIn('team', { value: a.owner_team || '' }), why = mgIn('for example: holds every customer record', { value: a.criticality_rationale || '' });
  const row = (label, ...x) => h('div', { class: 'row', style: 'gap:var(--s-2)' }, h('span', { class: 'faint', style: 'font-size:var(--t-xs);width:170px;flex:none' }, label), ...x);
  const save = h('button', { class: 'btn primary sm', onclick: async () => {
    save.disabled = true;
    try {
      await API.patchAsset(a.host_id, { criticality: crit, internet_exposed: net.value === '' ? null : net.value === 'true', environment: env.value || null, data_sensitivity: data.value || null, owner_team: team.value.trim() || null, criticality_rationale: why.value.trim() || null });
      toast('Saved. Scores and attack paths follow within seconds', true);
    } finally { save.disabled = false; }
  } }, 'Save');
  return block('What this machine is worth', h('div', { class: 'stack', style: 'gap:var(--s-2)' },
    row('How much it matters', slider, val), row('Why', why), row('Reachable from the internet', net), row('Used for', env), row('Data on it', data), row('Owner', team),
    h('div', { class: 'row' }, h('div', { class: 'faint', style: 'font-size:var(--t-2xs);flex:1' }, 'Part of the risk score. A machine from 0.8 up is a target in Attack paths; one the internet reaches is a way in.'), save)));
}
