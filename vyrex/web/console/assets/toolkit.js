/* =====================================================================
   The analyst's tools: log check, e-mail check, CVE lookup, response plan.
   Logs and e-mails are read by the server (POST /toolkit/log, /toolkit/email), which also knows the
   threat lists and what the machines here have met. Nothing is sent outside this site.
   ===================================================================== */
'use strict';

/* ---- IR playbook (NIST SP 800-61) ----------------------------------- */
const TK_IRTYPES = [
  { re: /(ransom|encrypt|\.locked|readme.*decrypt|files.*encrypted)/i, name: 'Ransomware', sev: 'CRITICAL' },
  { re: /(exfil|data\s*(leak|theft|breach)|large.*(upload|transfer)|dns tunnel)/i, name: 'Data Exfiltration', sev: 'CRITICAL' },
  { re: /(malware|trojan|\bc2\b|beacon|implant|backdoor|rootkit)/i, name: 'Malware Infection', sev: 'CRITICAL' },
  { re: /(brute|failed\s+(password|login)|failed\s+\w*\s*logins?|multiple failed|credential stuffing|password spray|account lockout)/i, name: 'Brute Force / Credential Attack', sev: 'HIGH' },
  { re: /(phish|spoof|malicious.*(link|attachment)|business email compromise|\bbec\b)/i, name: 'Phishing', sev: 'HIGH' },
  { re: /(privilege|sudo|admin.*granted|uac bypass|token theft|escalat|root login|uid[- ]?0|new\s+\w*\s*(root|admin|uid-0)\s+account)/i, name: 'Privilege Escalation', sev: 'HIGH' },
  { re: /(insider|unauthorized.*access|after hours|disgruntled)/i, name: 'Insider Threat', sev: 'HIGH' },
  { re: /(ddos|denial of service|flood|amplif)/i, name: 'Denial of Service', sev: 'HIGH' },
  { re: /(scan|recon|nmap|enumerat|probe)/i, name: 'Reconnaissance / Port Scan', sev: 'MEDIUM' },
];
// Every kind the text mentions, with the words that say so. The person decides; the first one is only the most serious.
const tkKinds = (text) => TK_IRTYPES.map(t => ({ name: t.name, sev: t.sev, word: ((text || '').match(t.re) || [])[0] })).filter(t => t.word);
function tkPlaybook(alert, kind) {
  const t = TK_IRTYPES.find(x => kind ? x.name === kind : x.re.test(alert || '')) || { name: 'Unclassified Security Incident', sev: 'MEDIUM' };
  const tail = {
    'Ransomware': ['Disconnect affected hosts from the network (do NOT power off — preserve memory).', 'Identify the ransomware family and check for a known decryptor.', 'Locate and protect backups; verify they are offline and intact.'],
    'Data Exfiltration': ['Identify the destination and protocol; block it at the egress firewall.', 'Determine the data classification and volume that left.', 'Preserve netflow/proxy logs for the exfiltration window.'],
    'Malware Infection': ['Isolate the host and capture volatile memory before remediation.', 'Hash the malicious artifact and sweep the fleet for the same IOC.', 'Identify the initial access vector (email, web, removable media).'],
    'Brute Force / Credential Attack': ['Block the source IP(s) and force-reset targeted credentials.', 'Enable/verify account lockout and MFA on the targeted service.', 'Check for any successful login from the attacking source.'],
    'Phishing': ['Pull the message from all mailboxes that received it.', 'Block the sender domain and the embedded URLs/attachments.', 'Identify and reset credentials for anyone who clicked or replied.'],
    'Privilege Escalation': ['Revoke the escalated session/token and disable the abused path.', 'Review what the elevated context accessed or changed.', 'Audit for new accounts, scheduled tasks, or persistence.'],
    'Insider Threat': ['Preserve evidence quietly; involve HR/Legal before acting.', 'Review the user\'s recent access against their role.', 'Disable access if active misuse is confirmed.'],
    'Denial of Service': ['Engage upstream/ISP filtering and rate-limit at the edge.', 'Scale or shed load on the targeted service.', 'Distinguish volumetric vs application-layer attack.'],
    'Reconnaissance / Port Scan': ['Block the scanning source and review exposed services.', 'Confirm no follow-on exploitation occurred.', 'Reduce the external attack surface to only required ports.'],
  }[t.name] || ['Scope the affected systems, users and data.', 'Determine the initial access vector.', 'Decide containment vs. continued monitoring for intelligence.'];

  return {
    classification: t.name,
    severity: t.sev,
    immediate: [
      'Acknowledge the alert and open a tracked incident case (assign an owner).',
      'Confirm the alert is a true positive — pull the raw events behind it.',
      'Identify the affected host(s), account(s) and entry point.',
      tail[0],
    ],
    containment: [
      'Contain the blast radius — isolate hosts / disable accounts as appropriate.',
      tail[1],
      'Preserve volatile evidence (memory, network connections) before changes.',
      'Snapshot affected systems for forensics; do not wipe yet.',
    ],
    investigation: [
      'Collect: relevant logs, the triggering artifact, netflow, and host timeline.',
      tail[2],
      'Determine scope: is this one host or lateral movement across many?',
      'Map observed activity to MITRE ATT&CK techniques.',
      'Answer: how did they get in, what did they touch, are they still active?',
    ],
    escalation: [
      `Notify the SOC lead immediately (severity ${t.sev}).`,
      t.sev === 'CRITICAL' ? 'Escalate to CISO / IR retainer and Legal within 1 hour.' : 'Escalate to the on-call IR analyst; brief management on a regular cadence.',
      'Engage Legal/Comms if regulated data or a breach threshold is involved.',
    ],
    lessons: [
      'What control would have prevented or detected this earlier?',
      'Were the detection and response times within SLA?',
      'What detection rule, hardening, or training change comes out of this?',
    ],
  };
}

/* ---- Parts the log and the e-mail check share ----------------------- */
const TK_TONE = { critical: 'critical', high: 'critical', medium: 'warning', low: 'success' };
const tkSafe = (u) => String(u || '').replace(/^http/i, 'hxxp').replace(/\./g, '[.]');      // cannot be clicked, not even after copying
const tkWhen = (s) => s ? new Date(s).toLocaleString() : '';
const tkHead = (sev, title, sub, ...rest) => h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
  h('div', { class: 'row', style: 'gap:var(--s-3);align-items:flex-start' }, sev ? severity(sev) : chip('nothing found', 'mono'),
    h('div', { style: 'flex:1;min-width:0' }, h('div', { style: 'font-size:var(--t-md);font-weight:560' }, title), sub ? h('div', { class: 'faint', style: 'font-size:var(--t-xs);margin-top:3px' }, sub) : null)), ...rest);
const tkMissed = (e) => h('div', { class: 'callout', style: 'margin-top:14px' }, e && e.message ? e.message : 'The server did not answer, so nothing was checked.');

/* Is it on a list, and has a machine here met it? With a button that makes the detector watch for it. */
function tkSeen(r) {
  if (!(r.iocs || []).length) return null;
  const met = r.iocs.filter(i => i.met && i.met.events).length;
  return h('div', { class: 'panel fade', style: 'margin-top:14px;overflow:hidden' },
    h('div', { class: 'panel-h' }, h('h2', {}, 'What this site knows about the addresses'),
      h('span', { class: 'sub' }, !r.searched ? '· the event store did not answer, so nobody looked whether a machine here met them' : met ? `· ${met} of ${r.iocs.length} met by machines here in the last 30 days` : '· no machine here met them in the last 30 days')),
    h('div', { style: 'overflow-x:auto' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Address or file', 'Found in', 'On a list', 'Met by', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, r.iocs.map(i => {
        const watched = (i.listed || []).some(x => x.by === 'watch list');
        const btn = h('button', { class: 'btn sm', disabled: watched ? 'disabled' : null, onclick: async () => {
          await API.addWatch({ value: i.value, severity: 'high', reason: `${r.verdict ? 'E-mail' : 'Log'} check: ${i.where}`.slice(0, 300) });
          btn.textContent = 'Watched'; btn.disabled = true; toast('The detector now watches for it, and looks through the last 30 days', true);
        } }, watched ? 'Watched' : 'Watch for it');
        return h('tr', {}, h('td', { class: 'mono', style: 'font-size:var(--t-2xs);word-break:break-all' }, i.type === 'hash' ? i.value.slice(0, 20) + '…' : tkSafe(i.value)), h('td', { class: 'faint' }, i.where),
          h('td', {}, (i.listed || []).length ? h('span', { style: 'color:var(--critical-text)' }, i.listed.map(x => x.by + (x.info ? `: ${x.info}` : '')).join('; ')) : h('span', { class: 'faint' }, 'no')),
          h('td', {}, !r.searched ? h('span', { class: 'faint' }, 'not known') : i.met && i.met.events ? h('span', {}, i.met.hosts.map(x => eAsset(x)), h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, ` ${i.met.events} events, last ${ago(i.met.last)}`)) : h('span', { class: 'faint' }, 'nobody')),
          h('td', { style: 'text-align:right' }, API.role === 'viewer' ? null : btn));
      })))),
    r.listed_total ? null : h('div', { class: 'faint', style: 'padding:10px 16px;font-size:var(--t-2xs)' }, 'The threat lists on this server are empty, so "no" in the third column says little.'));
}

/* A case that carries what was found: the text, the addresses, and the steps still to do. */
function tkCase(title, sev, text, iocs, tasks, bad) {
  if (API.role === 'viewer') return null;
  const b = h('button', { class: 'btn', onclick: async () => {
    b.disabled = true;
    try {
      const c = await API.createIncident({ title: title.slice(0, 200), description: text.slice(0, 8000), severity: sev, finding_ids: [] });
      for (const i of iocs || []) await API.addObservable(c.id, { type: i.type, value: i.value, is_ioc: !!bad, note: i.where });
      for (const t of tasks || []) await API.addTask(c.id, { title: t });
      b.textContent = `Case #${c.id} opened`; toast(`Case #${c.id} opened`, true);
    } catch (e) { b.disabled = false; throw e; }
  } }, 'Open a case');
  return b;
}

/* ---- Log check ------------------------------------------------------ */
const TK_LOG_SAMPLE = [...Array(14)].map((_, i) => `Jan 12 10:22:${String(i * 3).padStart(2, '0')} web01 sshd[2211]: Failed password for ${i % 3 ? 'root' : 'invalid user admin'} from 203.0.113.7 port ${51244 + i} ssh2`).concat([
  'Jan 12 10:23:01 web01 sshd[2290]: Accepted password for root from 203.0.113.7 port 51300 ssh2',
  'Jan 12 10:24:09 web01 useradd[3120]: new user: name=svc_backup, UID=0, GID=0, home=/root, shell=/bin/bash, from=/dev/pts/0',
  'Jan 12 10:25:44 web01 systemd[1]: Stopped Security Auditing Service (auditd.service).',
  '198.51.100.4 - - [12/Jan/2027:10:31:55 +0500] "GET /index.php?id=1%27%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 5123 "-" "Mozilla/5.0"',
  'Jan 12 10:40:12 web01 sshd[2300]: Failed password for ayesha from 10.0.0.21 port 40100 ssh2',
  'Jan 12 10:40:19 web01 sshd[2300]: Accepted password for ayesha from 10.0.0.21 port 40100 ssh2']).join('\n');
async function viewLogScan(root) {
  root.append(tkHero('Log check', 'Paste lines from auth.log, syslog, the audit log or a web server. The lines of one source are judged together, and compared with what this site knows'));
  const out = h('div', { id: 'tk-log-out' }), ta = tkTextarea('tk-log-in', 'Paste log lines here', 9);
  const go = h('button', { class: 'btn primary', onclick: run }, 'Check the lines');
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, ta,
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:10px;flex-wrap:wrap' }, go, tkFile(ta, '.log,.txt', run),
      h('button', { class: 'btn', onclick: () => { ta.value = TK_LOG_SAMPLE; run(); } }, 'Try an example'),
      h('button', { class: 'btn', onclick: () => { ta.value = ''; out.innerHTML = ''; } }, 'Clear')),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:8px' }, 'Reads: sign-ins (sshd, PAM), sudo, cron, accounts and groups, stopped services, audit EXECVE, and web access logs (Apache, nginx). Windows logs are not read.')));
  root.append(out);
  async function run() {
    if (!ta.value.trim()) { ta.focus(); return; }
    out.innerHTML = ''; out.append(loading('Reading the lines…')); go.disabled = true;
    let r; try { r = await API.checkLog(ta.value); } catch (e) { out.innerHTML = ''; out.append(tkMissed(e)); return; } finally { go.disabled = false; }
    out.innerHTML = '';
    const serious = r.findings.filter(f => f.severity !== 'low');
    const span = (f) => [f.count > 1 ? `${f.count} lines` : '1 line', f.first && f.last && f.first !== f.last ? `${f.first} to ${f.last}` : f.first].filter(Boolean).join(' · ');
    const text = r.findings.map(f => `[${f.severity}] ${f.title}\n${f.why}\n${span(f)}\n${f.lines.map(l => `  ${l.no}: ${l.text}`).join('\n')}\nNext: ${f.do}`).join('\n\n');
    out.append(tkHead(r.severity, r.text, `${r.read} of ${r.lines} lines read` + (r.unread ? `, ${r.unread} in a format VYREX does not know` : ''),
      serious.length ? h('div', { class: 'row', style: 'margin-top:12px;gap:var(--s-2)' }, tkCase(`Log check: ${serious[0].title}`, serious[0].severity, text, r.iocs, serious.map(f => f.do), false)) : null));
    r.findings.forEach(f => out.append(h('div', { class: 'panel pad fade', style: `margin-top:10px;border-left:3px solid var(--${TK_TONE[f.severity]})` },
      h('div', { class: 'row', style: 'gap:10px;align-items:flex-start' }, severity(f.severity), h('div', { style: 'flex:1;min-width:0' },
        h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' }, h('b', { style: 'font-weight:560' }, f.title), f.attack ? h('span', { class: 'chip attack', title: attackName(f.attack) }, f.attack) : null),
        f.why ? h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-top:4px' }, f.why) : null,
        h('div', { style: 'font-size:var(--t-sm);margin-top:4px;color:var(--text-2)' }, h('span', { class: 'faint' }, 'Next: '), f.do),
        h('div', { class: 'tk-lines mono' }, f.lines.map(l => h('div', {}, h('span', { class: 'no' }, String(l.no)), l.text)), h('div', { class: 'faint' }, span(f)))))))) ;
    if (r.unread) out.append(h('div', { class: 'panel pad fade', style: 'margin-top:10px' }, h('div', { class: 'sec-label' }, 'Not read'), h('div', { class: 'tk-lines mono' }, r.unread_examples.map(l => h('div', {}, h('span', { class: 'no' }, String(l.no)), l.text)))));
    const seen = tkSeen(r); if (seen) out.append(seen);
  }
}
/* A file goes into the text field; it never leaves this site. */
function tkFile(ta, accept, then) {
  const f = h('input', { type: 'file', accept, style: 'display:none', onchange: async () => {
    const x = f.files[0]; if (!x) return;
    if (x.size > 5e6) { toast('The file is larger than 5 MB'); return; }
    ta.value = await x.text(); f.value = ''; then();
  } });
  return h('span', {}, f, h('button', { class: 'btn', onclick: () => f.click() }, 'Open a file'));
}

/* ---- E-mail check --------------------------------------------------- */
const TK_MAIL_SAMPLE = `Authentication-Results: mx.example.edu.pk; spf=pass smtp.mailfrom=paypa1-secure.com; dkim=none; dmarc=none
From: "PayPal Security" <no-reply@paypa1-secure.com>
Reply-To: collect@mail.ru
To: finance@example.edu.pk
Subject: Your account will be suspended within 24 hours
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>Dear customer,</p><p>Verify your account now:</p>
<a href="http://login.paypa1-secure.com/verify">https://www.paypal.com/signin</a>`;
const TK_SIGN = { strong: ['critical', 'strong sign'], weak: ['warning', 'weak sign'], good: ['success', 'speaks for it'], note: ['faint', 'only noted'] };
async function viewPhishing(root) {
  root.append(tkHero('E-mail check', 'Paste a whole e-mail with its headers. VYREX reads it like a mail program, shows what is wrong and why, and looks whether a machine here met the addresses in it'));
  const ta = tkTextarea('tk-mail-in', 'Paste the raw e-mail here. In most mail programs: "Show original" or "View source"', 9), out = h('div', { id: 'tk-mail-out' });
  const go = h('button', { class: 'btn primary', onclick: run }, 'Check the e-mail');
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, ta,
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:10px;flex-wrap:wrap' }, go, tkFile(ta, '.eml,.txt,message/rfc822', run),
      h('button', { class: 'btn', onclick: () => { ta.value = TK_MAIL_SAMPLE; run(); } }, 'Try an example'),
      h('button', { class: 'btn', onclick: () => { ta.value = ''; out.innerHTML = ''; } }, 'Clear')),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:8px' }, 'No link is opened and no attachment is run. The e-mail is not stored.')));
  root.append(out);
  async function run() {
    if (!ta.value.trim()) { ta.focus(); return; }
    out.innerHTML = ''; out.append(loading('Reading the e-mail…')); go.disabled = true;
    let r; try { r = await API.checkEmail(ta.value); } catch (e) { out.innerHTML = ''; out.append(tkMissed(e)); return; } finally { go.disabled = false; }
    out.innerHTML = '';
    const n = (w) => r.signs.filter(s => s.weight === w).length, bad = r.verdict === 'phishing';
    const met = (r.iocs || []).filter(i => i.met && i.met.events);
    const next = r.verdict === 'no sign' ? [] : [
      met.length ? `Look at ${[...new Set(met.flatMap(i => i.met.hosts))].join(', ')}: this machine met an address from the e-mail` : 'Ask who else received it and whether anybody clicked or answered',
      'Remove the e-mail from all mailboxes that received it', ...(r.iocs || []).filter(i => i.type === 'domain').slice(0, 2).map(i => `Block ${tkSafe(i.value)} at the mail server and the firewall`),
      'If somebody typed a password: change it now and end the open sessions'];
    const text = [`From: ${r.from}`, `Reply-To: ${r.reply_to || '-'}`, `To: ${r.to}`, `Subject: ${r.subject}`, `Date: ${r.date || '-'}`, '', r.text, ...r.signs.map(s => `- ${TK_SIGN[s.weight][1]}: ${s.title} (${s.proof})`), '',
      ...r.links.map(l => `link: ${tkSafe(l.url)}`), ...r.attachments.map(a => `file: ${a.name} ${a.sha256 || ''}`)].join('\n');
    out.append(tkHead(bad ? 'critical' : r.verdict === 'suspicious' ? 'medium' : null, r.text, [`${n('strong')} strong and ${n('weak')} weak signs`, r.headers ? null : 'the headers are missing, so the sender could not be checked'].filter(Boolean).join(' · '),
      r.headers ? h('div', { class: 'tk-hdr mono' }, [['From', r.from], ['Reply to', r.reply_to], ['To', r.to], ['Subject', r.subject]].filter(x => x[1]).map(([k, v]) => h('div', {}, h('span', { class: 'faint' }, k + ' '), v))) : null,
      next.length ? h('div', { class: 'callout', style: 'margin-top:12px' }, h('strong', {}, 'Next'), h('ul', { class: 'lims' }, next.map(x => h('li', {}, x)))) : null,
      next.length ? h('div', { class: 'row', style: 'margin-top:12px' }, tkCase(`E-mail: ${r.subject || r.from || 'no subject'}`, bad ? 'high' : 'medium', text, r.iocs, next, bad)) : null));
    if (r.signs.length) out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'sec-label' }, 'Why'),
      h('div', { class: 'stack', style: 'gap:9px;margin-top:10px' }, ['strong', 'weak', 'note', 'good'].flatMap(w => r.signs.filter(s => s.weight === w)).map(s => h('div', { class: 'tk-sign' },
        h('i', { style: `background:var(--${TK_SIGN[s.weight][0]})` }), h('div', { style: 'min-width:0' }, h('div', { style: 'font-weight:520' }, s.title), h('div', { class: 'mono' }, s.proof)), h('span', { class: 'faint' }, TK_SIGN[s.weight][1]))))));
    if (r.links.length || r.attachments.length) out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      r.links.length ? h('div', {}, h('div', { class: 'sec-label' }, `Links (${r.links.length})`), h('div', { class: 'tk-lines mono' }, r.links.slice(0, 20).map(l => h('div', {}, tkSafe(l.url), l.shown && l.shown !== l.url ? h('span', { class: 'faint' }, `  shown as: ${l.shown}`) : null, l.through ? h('span', { class: 'faint' }, `  through ${tkSafe(l.through)}`) : null)))) : null,
      r.attachments.length ? h('div', { style: r.links.length ? 'margin-top:14px' : '' }, h('div', { class: 'sec-label' }, `Attachments (${r.attachments.length})`), h('div', { class: 'tk-lines mono' }, r.attachments.map(a => h('div', {}, `${a.name}, ${a.size} bytes`, a.sha256 ? h('span', { class: 'faint' }, `  sha256 ${a.sha256}`) : null, (a.inside || []).length ? h('div', { class: 'faint' }, 'inside: ' + a.inside.join(', ')) : null)))) : null));
    const seen = tkSeen(r); if (seen) out.append(seen);
  }
}

/* ---- What the stored lists say about a CVE (page and drawer) -------- */
const CVE_FIX = { fixed: 'fixed in', open: 'no fix yet', undetermined: 'not decided yet', not_affected: 'not affected', ignored: 'will not be fixed', 'end-of-life': 'release no longer maintained' };
function cveFacts(d) {
  const m = d.meta || {}, out = [], say = (t) => h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, t);
  if (d.known === false) return [h('div', { class: 'callout' }, `No list on this server mentions ${d.cve_id}. `, d.catalogue < 250000
    ? `Only ${d.catalogue} entries are loaded here, so that says little. Load the whole catalogue with make feeds-sync FULL=1.` : `The catalogue here holds ${d.catalogue.toLocaleString()} entries. The number may be wrong, reserved, or newer than the catalogue.`)];
  if (m.description) out.push(h('div', { class: 'summary' }, m.description));
  const w = d.weakness, k = d.kev, open = d.affected_assets || [];
  out.push(block('On this site', open.length ? h('div', {}, h('div', { style: 'margin-bottom:8px;font-size:var(--t-sm)' }, `${open.length} machine${open.length === 1 ? ' has' : 's have'} it now:`), h('div', { class: 'wrap' }, open.slice(0, 20).map(x => eAsset(x)), open.length > 20 ? say(`and ${open.length - 20} more`) : null))
    : say('No machine that reports to VYREX has it, as far as its package list shows.')));
  if ((d.findings || []).length) out.push(block(`Findings (${d.findings.length})`, h('div', {}, d.findings.slice(0, 30).map(f => h('div', { class: 'evrow', tabindex: '0', onclick: () => openFinding(f.id), onkeydown: e => { if (e.key === 'Enter') openFinding(f.id); } },
    h('span', { class: 'sc ' + band(f.risk_score) }, n0(f.risk_score)), h('span', { style: 'flex:1;min-width:0' }, f.title), eAsset(f.asset_id))))));
  if (d.how) out.push(block('How it is used', h('div', { class: 'prose', style: 'font-size:var(--t-sm)' }, d.how.needs, d.how.can.length ? ` An attacker who succeeds can ${d.how.can.join(', ').replace(/, ([^,]*)$/, ' and $1')}.` : '')));
  const e = d.epss, ex = d.exploits || [], use = [];
  if (k) use.push(`Attackers use it: on CISA's list since ${String(k.date_added || '').slice(0, 10) || 'an unknown day'}` + (k.known_ransomware === 'Known' ? ', also for ransomware' : '') + (k.due_date ? `. US agencies had to fix it by ${String(k.due_date).slice(0, 10)}` : '') + '.');
  if (e) use.push(`EPSS expects an attack within 30 days with ${pct(e.epss)}` + (e.percentile != null ? `, higher than ${Math.floor(e.percentile * 100)}% of all entries` : '') + (e.score_date ? ` (list of ${String(e.score_date).slice(0, 10)})` : '') + '.');
  if (d.proofs) use.push(`${d.proofs.n} public proof${d.proofs.n === 1 ? '' : 's'} of concept on GitHub` + (d.proofs.first ? `, the first from ${String(d.proofs.first).slice(0, 10)}` : '') + '. Not checked: some are fakes or traps.');
  out.push(block('In the wild', h('div', {}, use.length ? use.map(t => h('div', { class: 'prose', style: 'font-size:var(--t-sm);margin-bottom:5px' }, t)) : say('No list here says that it is being used.'),
    ex.length ? h('div', { class: 'wrap', style: 'margin-top:8px' }, ex.slice(0, 12).map(x => h('span', { class: 'chip mono', title: x.title || '' }, `${x.source}: ${x.ref}`)), ex.length > 12 ? say(`and ${ex.length - 12} more`) : null) : null)));
  if ((d.fixes || []).length) out.push(block('Fixed packages', h('table', { class: 'tbl' }, h('tbody', {}, d.fixes.slice(0, 30).map(f => h('tr', {}, h('td', {}, `${f.distro} ${f.release}`), h('td', { class: 'mono' }, f.package), h('td', {}, `${CVE_FIX[f.status] || f.status.replace(/_/g, ' ')} `, f.fixed_version ? h('span', { class: 'mono' }, f.fixed_version) : null)))))));
  if ((d.products || []).length) out.push(block(`Affected products (${d.products_total})`, h('div', { style: 'font-size:var(--t-xs)' }, d.products.slice(0, 12).map(p => h('div', { style: 'margin-bottom:4px' }, h('span', { class: 'mono' }, `${p.vendor} ${p.product}`.replace(/_/g, ' ')), h('span', { class: 'faint' }, '  ' + p.versions.join('; ') + (p.more ? ` and ${p.more} more ranges` : '')))), d.products_total > 12 ? say(`and ${d.products_total - 12} more products`) : null)));
  if ((d.rules || []).length) out.push(block('Ready-made checks and rules', h('div', { class: 'stack', style: 'gap:4px' }, d.rules.map(r => h('div', { style: 'font-size:var(--t-xs)' }, `${r.n} for ${{ scanner: 'the scanner', network: 'the network sensor', 'host-log': 'host logs' }[r.kind] || r.kind} (${r.source})`, h('span', { class: 'faint' }, r.deployed ? `, ${r.deployed} switched on here` : ', not switched on here'), h('span', { class: 'mono faint' }, '  ' + r.example))))));
  const kv = h('div', { class: 'kv' }), row = (a, b) => b ? kv.append(h('div', { class: 'k' }, a), h('div', {}, b)) : null;
  row('Name', d.name); row('CVSS', m.cvss_score ? `${n1(m.cvss_score)} ${m.cvss_severity || ''}` : null); row('Vector', m.cvss_vector ? h('span', { class: 'mono' }, m.cvss_vector) : null);
  row('Weakness', w ? h('span', { title: w.text }, `${w.id} ${w.name}`) : m.cwe); row('Published', m.published ? String(m.published).slice(0, 10) : null); row('Last changed', m.last_modified ? String(m.last_modified).slice(0, 10) : null);
  if (kv.children.length) out.push(block('Entry', kv));
  return out;
}
async function viewCveLookup(root) {
  root.append(tkHero('CVE lookup', 'Everything the lists on this server say about a vulnerability: who has it here, who uses it, which version fixes it'));
  const inp = h('input', { id: 'tk-cve-in', class: 'tk-input mono', placeholder: 'CVE-2023-4911', spellcheck: 'false' }), out = h('div', { id: 'tk-cve-out' });
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'row', style: 'gap:var(--s-2)' }, inp, h('button', { class: 'btn primary', onclick: run }, 'Look up')),
    h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:var(--s-2)' }, 'Read from the lists stored here. Nothing is asked from the internet.')));
  root.append(out);
  inp.addEventListener('keydown', e => { if (e.key === 'Enter') run(); });
  async function run() {
    const id = (inp.value || '').trim().toUpperCase();
    out.innerHTML = '';
    if (!/^CVE-\d{4}-\d{4,}$/.test(id)) { out.append(h('div', { class: 'callout', style: 'margin-top:14px' }, 'A CVE number looks like this: CVE-2023-4911.')); return; }
    out.append(loading('Looking up ' + id + '…'));
    let d; try { d = await API.entityCve(id); } catch (e) { out.innerHTML = ''; out.append(tkMissed(e)); return; }
    const m = d.meta || {};
    out.innerHTML = '';
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { class: 'row', style: 'gap:var(--s-3);flex-wrap:wrap;margin-bottom:12px' }, h('h2', { class: 'mono', style: 'font-size:16px;font-weight:560' }, id), d.name ? h('b', {}, d.name) : null, m.cvss_severity ? severity(m.cvss_severity) : null,
        m.cvss_score ? chip('CVSS ' + n1(m.cvss_score), 'mono') : null, d.kev ? chip('KEV', 'kev') : null, (d.exploits || []).length ? chip('exploit', 'exploit') : null), h('div', { class: 'stack', style: 'gap:18px' }, cveFacts(d))));
  }
}

/* ---- IR Playbook ---------------------------------------------------- */
const TK_IR_SAMPLE = 'Multiple failed SSH logins from 203.0.113.7 followed by a successful root login and creation of a new uid-0 account on web01.';
async function viewIrPlaybook(root) {
  root.append(tkHero('Response plan', 'Paste an alert or describe what happened. You get the steps of NIST SP 800-61 for that kind of incident, and can put them into a case'));
  const ta = tkTextarea('tk-ir-in', 'Paste an alert or describe what happened', 5);
  const out = h('div', { id: 'tk-ir-out' });
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, ta,
    h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:10px' },
      h('button', { class: 'btn primary', onclick: run }, 'Make the plan'),
      h('button', { class: 'btn', onclick: () => { ta.value = TK_IR_SAMPLE; } }, 'Load sample'),
      h('button', { class: 'btn', onclick: () => { ta.value = ''; out.innerHTML = ''; } }, 'Clear'))));
  root.append(out);
  async function run(kind) {
    if (!ta.value.trim()) { ta.focus(); return; }
    const kinds = tkKinds(ta.value), p = tkPlaybook(ta.value, typeof kind === 'string' ? kind : null);
    const open = await API.incidents().then(l => l.filter(i => i.status !== 'closed' && i.status !== 'resolved')).catch(() => []);
    out.innerHTML = '';
    const why = (kinds.find(k => k.name === p.classification) || {}).word;
    const pick = h('select', { class: 'tk-input', style: 'max-width:280px', 'aria-label': 'Kind of incident', onchange: e => run(e.target.value) },
      [...new Set([p.classification, ...kinds.map(k => k.name), ...TK_IRTYPES.map(k => k.name)])].map(n => h('option', { value: n, selected: n === p.classification ? 'selected' : null }, n)));
    const to = h('select', { class: 'tk-input', style: 'max-width:280px', 'aria-label': 'Case for the steps' }, h('option', { value: '' }, 'a new case'), open.slice(0, 50).map(i => h('option', { value: String(i.id) }, `#${i.id} ${i.title}`.slice(0, 60))));
    const put = h('button', { class: 'btn sm', onclick: async () => {
      put.disabled = true;
      try {
        const steps = [...p.immediate, ...p.containment, ...p.investigation];
        const id = to.value || (await API.createIncident({ title: `${p.classification}: ${ta.value.trim()}`.slice(0, 200), description: ta.value.trim().slice(0, 8000), severity: p.severity.toLowerCase(), finding_ids: [] })).id;
        for (const s of steps) await API.addTask(id, { title: s });
        put.textContent = `${steps.length} steps are in case #${id}`; toast(`${steps.length} steps are in case #${id}`, true);
      } catch (e) { put.disabled = false; throw e; }
    } }, 'Put the steps into');
    const phase = (title, items) => h('div', { class: 'panel pad', style: 'margin-top:var(--s-3)' },
      h('div', { class: 'sec-label', style: 'margin-bottom:10px' }, title),
      h('div', { class: 'stack', style: 'gap:2px' }, items.map(s => {
        const row = h('label', { class: 'tk-ck' }, h('input', { type: 'checkbox', onchange: e => row.classList.toggle('done', e.target.checked) }), h('span', {}, s));
        return row;
      })));
    out.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' },
      h('div', { class: 'row', style: 'gap:var(--s-3);flex-wrap:wrap' }, severity(p.severity), pick,
        h('span', { class: 'faint', style: 'font-size:var(--t-xs);flex:1' }, why ? `chosen because of "${why}"` + (kinds.length > 1 ? `, the text also fits ${kinds.filter(k => k.name !== p.classification).map(k => k.name).join(', ')}` : '') : 'no word in the text says what kind it is, so choose one'),
        h('button', { class: 'btn sm', onclick: () => exportPlaybook(p) }, 'Save as text')),
      API.role === 'viewer' ? null : h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:10px' }, put, to)));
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

