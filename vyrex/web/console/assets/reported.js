/* =====================================================================
   Reported e-mails: people forward a suspicious e-mail to one address, VYREX
   answers them, and a person decides here what it really is. Everything in
   a message was written by a stranger: it is shown as text, and no address
   in it can be clicked.
   ===================================================================== */
'use strict';

const RPT = { dangerous: ['dangerous', 'exploit'], unsure: ['not sure', 'warn'], nothing: ['nothing found', ''], phishing: ['phishing', 'exploit'], harmless: ['harmless', 'ok'] };
const RPT_ASIDE = { empty: 'had no e-mail inside', stranger: 'came from outside this site', forged: 'had a forged sender', automatic: 'were written by a program', too_big: 'were too large', too_many: 'were over the limit of one person per hour', unreadable: 'could not be read' };
const rptChip = m => { const [t, c] = RPT[m.decision || m.found] || [m.found, '']; return chip(t, c); };
const rptTime = s => s == null ? 'no answer yet' : s < 90 ? `${Math.round(s)} seconds` : s < 5400 ? `${Math.round(s / 60)} minutes` : `${Math.round(s / 3600)} hours`;
const rptPeople = n => `${n} ${n === 1 ? 'person' : 'people'}`;

async function viewReported(root) {
  root.append(loading('Loading reported e-mails…'));
  const s = await API.mailReports(); root.innerHTML = '';
  const to = s.address || 'one address', d = s.last_30_days || {};
  root.append(pageHead('Reported e-mails',
    !s.ready ? 'Not set up. Everybody at the site could forward a suspicious e-mail to one address, get an answer within a minute, and you would see it here as one case.'
      : s.error ? `VYREX cannot read the mailbox: ${s.error}`
      : `People forward suspicious e-mails to ${to}. VYREX answers them and opens one case for each message. ${s.waiting ? `${s.waiting} wait${s.waiting === 1 ? 's' : ''} for your decision.` : 'Nothing waits for a decision.'}`,
    chip(!s.ready ? 'not set up' : s.error ? 'not working' : s.read_at ? `read ${ago(s.read_at)}` : 'not read yet', !s.ready ? 'warn' : s.error ? 'exploit' : 'ok'),
    s.ready ? h('button', { class: 'btn sm', onclick: async e => { e.target.disabled = true; try { const r = await API.mailReadNow(); toast(r.error || (r.read ? `${r.read} new` : 'Nothing new'), !r.error); } catch (x) { toast(x.message || 'It did not work', false); } go('reported'); } }, 'Look now') : null));
  if (s.ready && !s.answers) root.append(pageNote(`Nobody gets an answer: ${s.why_no_answers}. Reports are still read and still become cases.`));
  if (s.ready) {
    const aside = Object.entries(d.aside || {}).map(([k, n]) => `${n} ${RPT_ASIDE[k] || k}`);
    root.append(pagePanel('Last 30 days', '', h('div', { class: 'pad', style: 'line-height:var(--lh-base)' },
      d.reports ? `${d.reports} report${d.reports === 1 ? '' : 's'} from ${rptPeople(d.people)}. Half of them had their first answer within ${rptTime(d.answer_s)}.` : 'Nobody has reported an e-mail yet.',
      d.unanswered ? h('div', { style: 'color:var(--warning)' }, `${d.unanswered} could not be answered. The reason is on the message.`) : null,
      aside.length ? h('div', { class: 'faint', style: 'margin-top:4px' }, `Not used: ${aside.join(', ')}.`) : null)));
  }
  const open = id => rptOne(root, id);
  if (s.mails.length || s.ready) root.append(pagePanel('Messages', `${s.mails.length}`, pageTable(['What it is', 'Message', 'Reported by', 'Opened here', 'Case', 'Last report'], s.mails.length ? s.mails.map(m =>
    h('tr', { tabindex: '0', style: 'cursor:pointer', onclick: () => open(m.id), onkeydown: e => { if (e.key === 'Enter') open(m.id); } },
      h('td', { style: 'padding-top:10px;padding-bottom:10px' }, rptChip(m), m.decision ? h('div', { class: 'faint', style: 'font-size:var(--t-2xs);margin-top:3px' }, `said ${m.decided_by}`) : m.found !== 'nothing' ? h('div', { style: 'font-size:var(--t-2xs);margin-top:3px;color:var(--warning)' }, 'please decide') : null),
      h('td', { style: 'max-width:380px;word-break:break-word' }, h('div', { style: 'font-weight:520' }, m.subject), h('div', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, m.sender)),
      h('td', {}, rptPeople(m.people)),
      h('td', {}, m.met.length ? h('span', { style: 'color:var(--critical)' }, m.met.join(', ')) : m.found === 'nothing' ? '—' : h('span', { class: 'faint' }, 'not seen')),
      h('td', { class: 'mono' }, m.incident_id ? `#${m.incident_id}` : '—'), h('td', { class: 'faint' }, ago(m.last_at))))
    : [h('tr', {}, h('td', { colspan: '6', class: 'faint', style: 'padding:18px;text-align:center' }, `Nothing yet. Forward an e-mail to ${to} to try it.`))])));
  root.append(rptHelp(s));
}

function rptHelp(s) {
  const p = (...x) => h('p', { style: 'margin-bottom:var(--s-2)' }, ...x), mono = t => h('span', { class: 'mono' }, t);
  return h('div', {},
    pagePanel('What people are told', 'in plain words', h('div', { class: 'pad', style: 'line-height:var(--lh-base)' },
      p('Dangerous: do not open it, delete it, and tell the security team if you already did.'), p('Not sure: wait, a person is looking. A second answer follows when you decide here.'),
      p('Nothing found: that does not prove that it is safe. VYREX never says "safe" by itself.'),
      p(`Only people of ${(s.own_domains || []).join(', ') || 'your own domains'} get an answer. The text of an e-mail is not stored, only what is wrong with it, its links and the fingerprints of its files. The mailbox itself is only read, never changed.`))),
    s.ready ? null : pagePanel('Set it up', 'about ten minutes, needs whoever runs your mail server', h('div', { class: 'pad' }, h('ol', { style: 'padding-left:20px;line-height:var(--lh-base)' },
      h('li', {}, 'Make a mailbox for it, for example ', mono('report@your-site'), '. It needs IMAP and a password.'),
      h('li', {}, 'In ', mono('.env'), ' on the VYREX server set ', mono('REPORT_IMAP_HOST'), ', ', mono('REPORT_IMAP_USER'), ', ', mono('REPORT_IMAP_PASSWORD'), ', ', mono('OWN_DOMAINS'), ' and, for the answers, ', mono('SMTP_HOST'), '.'),
      h('li', {}, 'Run ', mono('docker compose up -d api'), ' and tell people the address.')),
      h('div', { class: 'faint', style: 'margin-top:var(--s-2)' }, `Still missing: ${(s.missing || []).join(', ')}. Everything about it is in docs/REPORTED-MAIL.md.`))));
}

async function rptOne(root, id) {
  root.innerHTML = ''; root.append(loading('Loading the e-mail…'));
  const m = await API.mailReport(id); root.innerHTML = '';
  const said = { dangerous: 'VYREX found that it is dangerous.', unsure: 'VYREX is not sure.', nothing: 'VYREX found nothing wrong.' }[m.found];
  root.append(h('button', { class: 'btn sm', style: 'margin-bottom:var(--s-2)', onclick: () => go('reported') }, 'Back to all reported e-mails'));
  root.append(pageHead(m.subject, `From ${m.sender}. ${said} ${m.decision ? `${m.decided_by} decided ${ago(m.decided_at)}: ${m.decision}${m.note ? ` ("${m.note}")` : ''}.` : ''}`, rptChip(m),
    m.incident_id ? h('button', { class: 'btn sm', onclick: () => openCase({ id: m.incident_id }) }, `Open case #${m.incident_id}`) : null));
  if (!m.complete) root.append(pageNote('It was forwarded as text, so the lines that prove who sent it are missing. The sender could not be checked.'));
  if (m.met.length) root.append(pageNote(`${m.met.join(', ')} met an address or a file from this e-mail. Ask who was sitting there, and whether they typed a password.`));

  const boxes = m.watchable.map(v => ({ v, el: h('input', { type: 'checkbox', checked: m.decision !== 'phishing' || m.watching.includes(v) ? 'checked' : null }) })), note = mgIn('A note for your colleagues (not sent to anybody)', { maxlength: '500' });
  const decide = async (decision, e) => {
    const n = m.reports.length;
    if (!confirm(decision === 'phishing' ? `Say that it is phishing? ${rptPeople(n)} who were told something else get a new answer.` : `Say that it is harmless? ${rptPeople(n)} will hear that they can use it, and the case is closed.`)) return;
    e.target.disabled = true;
    try { const r = await API.mailDecide(id, { decision, note: note.value || null, watch: boxes.filter(b => b.el.checked).map(b => b.v) });
      toast(decision === 'phishing' ? `Kept. ${r.watching.length ? `Every machine is now watched for ${r.watching.length === 1 ? 'it' : `${r.watching.length} things from it`}.` : 'Nothing from it is watched.'}` : `Kept.${r.case_closed ? ' The case is closed.' : ''}`, true); rptOne(root, id); }
    catch (x) { toast(x.message || 'It was not kept', false); e.target.disabled = false; }
  };
  root.append(pagePanel(m.decision ? 'Decide again' : 'What is it?', m.decision ? 'if it was wrong' : 'your word counts, not the program\'s', h('div', { class: 'pad' },
    boxes.length ? h('div', { style: 'margin-bottom:var(--s-3)' }, h('div', { style: 'margin-bottom:6px' }, 'When it is phishing, every machine is watched for these. Take out what belongs to a real company:'),
      boxes.map(b => h('label', { class: 'mono', style: 'display:block;font-size:var(--t-xs);margin:3px 0;word-break:break-all' }, b.el, ' ', b.v.length === 64 ? `file ${b.v}` : tkSafe(b.v)))) : null,
    note, h('div', { class: 'row', style: 'gap:var(--s-2);margin-top:var(--s-3)' }, h('button', { class: 'btn primary', onclick: e => decide('phishing', e) }, 'It is phishing'), h('button', { class: 'btn', onclick: e => decide('harmless', e) }, 'It is harmless')))));

  root.append(pagePanel('Why', `${m.signs.length} signs`, h('div', { class: 'pad stack', style: 'gap:9px' }, m.signs.length ? ['strong', 'weak', 'note', 'good'].flatMap(w => m.signs.filter(s => s.weight === w)).map(s => h('div', { class: 'tk-sign' },
    h('i', { style: `background:var(--${TK_SIGN[s.weight][0]})` }), h('div', { style: 'min-width:0' }, h('div', { style: 'font-weight:520' }, s.title), h('div', { class: 'mono' }, s.proof)), h('span', { class: 'faint' }, TK_SIGN[s.weight][1]))) : h('div', { class: 'faint' }, 'None.'))));
  if (m.links.length || m.files.length) root.append(pagePanel('Links and files', 'nothing was opened', h('div', { class: 'pad tk-lines mono' },
    m.links.slice(0, 20).map(l => h('div', {}, tkSafe(l.url), l.shown && l.shown !== l.url ? h('span', { class: 'faint' }, `  shown as: ${l.shown}`) : null)),
    m.files.map(f => h('div', {}, `${f.name}, ${f.size} bytes`, f.sha256 ? h('span', { class: 'faint' }, `  sha256 ${f.sha256}`) : null)))));
  root.append(pagePanel('Who reported it', rptPeople(new Set(m.reports.map(r => r.reporter)).size), pageTable(['Person', 'When', 'Was told'], m.reports.map(r => h('tr', {}, h('td', { class: 'mono' }, r.reporter), h('td', { class: 'faint' }, ago(r.arrived_at)),
    h('td', {}, r.told ? `${(RPT[r.told] || [r.told])[0]}, ${ago(r.told_at)}` : 'nothing yet', r.why_not ? h('div', { style: 'font-size:var(--t-2xs);color:var(--warning)' }, r.why_not) : null))))));
}
