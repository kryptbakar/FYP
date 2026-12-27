/* =====================================================================
   VYREX in Slack: is it in the SOC's channel, what it says there for each
   level and how loudly, how to set it up, and who is who. The pictures are
   not drawings: the server builds them with the code that writes the real
   messages, and slkMessage() shows the blocks the way Slack does.
   ===================================================================== */
'use strict';

const SLK_EMOJI = { red_circle: '🔴', large_orange_circle: '🟠', large_yellow_circle: '🟡', white_circle: '⚪', white_check_mark: '✅', warning: '⚠️', hourglass: '⌛', hourglass_flowing_sand: '⏳',
  raised_hand: '✋', no_entry_sign: '🚫', bust_in_silhouette: '👤', question: '❓', alarm_clock: '⏰', wave: '👋', sunny: '☀️', satellite_antenna: '📡', arrows_counterclockwise: '🔄' };

/* Slack's own way of writing, as elements. Text stays text: nothing here is ever read as HTML. */
function slkText(t) {
  const out = [], plain = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\u200b/g, '');
  const re = /<([^>]+)>|(?<!\u200b)\*((?:[^*\n]|\u200b\*)+)(?<!\u200b)\*|(?<!\u200b)`([^`\n]+)`|(?<![\w\u200b])_([^_\n]+)_(?!\w)|:([a-z_]+):|\n/g;
  let at = 0, m;
  while ((m = re.exec(t))) {
    if (m.index > at) out.push(plain(t.slice(at, m.index)));
    at = m.index + m[0].length;
    if (m[0] === '\n') out.push(h('br'));
    else if (m[1]) {
      const [a, b] = [m[1].split('|')[0], m[1].split('|').slice(1).join('|')];
      if (a.startsWith('!date^')) out.push(new Date(Number(a.split('^')[1]) * 1000).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }));
      else if (a.startsWith('!')) out.push(h('span', { class: 'slk-at' }, '@' + a.slice(1).split('^')[0]));
      else out.push(h('span', { class: 'slk-link' }, plain(b || a)));
    } else if (m[2]) out.push(h('b', {}, ...slkText(m[2])));
    else if (m[3]) out.push(h('code', {}, plain(m[3])));
    else if (m[4]) out.push(h('i', {}, ...slkText(m[4])));
    else out.push(SLK_EMOJI[m[5]] || m[0]);
  }
  if (at < t.length) out.push(plain(t.slice(at)));
  return out;
}
const slkBlock = b => b.type === 'actions' ? h('div', { class: 'slk-buttons' }, b.elements.map(e => h('span', { class: 'slk-btn' + (e.style === 'primary' ? ' primary' : '') }, e.text.text)))
  : b.type === 'context' ? h('div', { class: 'slk-small' }, b.elements.map(e => h('span', {}, ...slkText(e.text))))
  : h('div', { class: 'slk-block' }, b.text ? slkText(b.text.text) : null, b.fields ? h('div', { class: 'slk-fields' }, b.fields.map(f => h('div', {}, ...slkText(f.text)))) : null);

function slkMessage(m, thread) {
  return h('div', { class: 'slk' }, h('div', { class: 'slk-face', 'aria-hidden': 'true' }, 'V'), h('div', { class: 'slk-body' },
    h('div', { class: 'slk-who' }, h('b', {}, 'VYREX'), h('span', { class: 'slk-app' }, 'APP')),
    m.blocks ? m.blocks.map(slkBlock) : h('div', { class: 'slk-block' }, ...slkText(m.text)),
    (m.attachments || []).map(a => h('div', { class: 'slk-card', style: `border-left-color:${/^#[0-9a-f]{6}$/i.test(a.color) ? a.color : '#7a8699'}` }, a.blocks.map(slkBlock))),
    thread && thread.length ? h('div', { class: 'slk-thread' }, h('div', { class: 'slk-small' }, `${thread.length} replies, as the case goes on`), thread.map(t => h('div', { class: 'slk-block' }, ...slkText(t)))) : null));
}

async function slkCopy(text, what) {
  try { await navigator.clipboard.writeText(text); toast(`${what} copied`, true); }
  catch { const a = h('textarea', { style: 'position:fixed;opacity:0' }, text); document.body.append(a); a.select(); const ok = document.execCommand('copy'); a.remove(); toast(ok ? `${what} copied` : 'The browser did not allow copying', ok); }
}

async function viewSlack(root) {
  root.append(loading('Loading Slack…'));
  const [s, channels] = await Promise.all([API.slack(), API.alertChannels().catch(() => [])]);
  root.innerHTML = '';
  const mine = channels.find(c => c.type === 'slack_app'), off = mine && !mine.enabled;
  const says = !s.ready ? 'Not set up. VYREX can join your SOC\'s Slack channel like one more member of the team: it says what happens, how bad it is and what it did about it.'
    : off ? 'Switched off on the page Alerting. VYREX says nothing in Slack.'
    : s.ok === false ? `VYREX cannot write there: ${s.error}`
    : `VYREX writes in ${s.channel}${s.team ? ' of ' + s.team : ''}${s.listening ? ' and answers there' : s.two_way ? ', but it does not hear you right now' : '. It does not listen, because there is no app token'}.`;
  const good = s.ready && !off && s.ok !== false;
  root.append(pageHead('VYREX in Slack', says, chip(!s.ready ? 'not set up' : off ? 'off' : s.ok === false ? 'not working' : s.ok == null ? 'nothing sent yet' : s.listening ? 'in the channel' : 'only writes', good && s.ok ? 'ok' : s.ready && !off ? 'kev' : 'warn')));
  if (s.ready && s.ok !== false && s.two_way && !s.listening && s.error) root.append(pageNote(s.error));

  if (s.ready) {
    const line = (k, v) => h('tr', {}, h('td', {}, k), h('td', {}, v));
    root.append(pagePanel('Now', s.at ? `last contact ${ago(s.at)}` : '', h('div', {}, pageTable(['What', 'How it is set'], [
      line('Channel', h('span', { class: 'mono' }, s.channel)),
      line('What is told', s.details === 'short' ? 'Only that there is an alert. No machine, person, address or weakness is named (SLACK_DETAILS=short).' : 'The machine, what was seen and what to do. This leaves the site and is stored by Slack. SLACK_DETAILS=short keeps names here.'),
      line('Morning message', s.morning_at ? `every day at ${s.morning_at} (${s.timezone})` : 'switched off'),
      line('Links to this console', s.links ? 'yes' : 'none: set CONSOLE_URL to the address people open VYREX with'),
      s.through ? line('Way out', h('span', { class: 'mono' }, s.through)) : null,
      line('People who linked their account', String(s.people))].filter(Boolean)),
      h('div', { class: 'huntbar', style: 'padding:var(--s-3)' },
        mine ? h('button', { class: 'btn primary', onclick: async () => { const r = await API.testChannel(mine.id); toast(r.status === 'delivered' ? 'The test message is in Slack' : `It did not arrive: ${r.detail}`, r.status === 'delivered'); go('slack'); } }, 'Send a test message') : null,
        s.two_way ? s.linked ? h('button', { class: 'btn', onclick: async () => { if (confirm('VYREX will no longer know who you are in Slack. Go on?')) { await API.slackUnlink(); go('slack'); } } }, 'Disconnect my Slack account')
          : h('button', { class: 'btn', onclick: async e => { const r = await API.slackLink(); if (!r.code) { toast(r.detail || 'No code', false); return; }
            e.target.replaceWith(h('span', {}, 'Write this to VYREX in Slack, as a direct message: ', h('b', { class: 'mono', style: 'user-select:all' }, `link ${r.code}`), ` It works once, for ${r.minutes} minutes.`)); } }, 'Connect my Slack account') : null,
        s.linked ? h('span', { class: 'faint' }, `Your Slack account is connected since ${ago(s.linked)}. "I'm on it" gives the case to you.`) : null))));
  }

  root.append(pagePanel('How serious it is decides how loudly it is said', '4 levels', pageTable(['Level', 'What it means', 'How it is told'], s.levels.map(l =>
    h('tr', {}, h('td', {}, severity(l.level)), h('td', { style: 'line-height:var(--lh-base)' }, l.means), h('td', { style: 'line-height:var(--lh-base)' }, l.told))))));
  root.append(pagePanel('How it looks', 'examples: these machines do not exist', h('div', { class: 'slk-list' }, s.examples.map(e => h('div', {}, h('div', { class: 'sec-label' }, e.level), slkMessage(e.message, e.thread))))));
  root.append(pagePanel('What a message in Slack can and cannot do', '', h('div', { class: 'pad', style: 'line-height:var(--lh-base)' },
    h('p', {}, '"I\'m on it" gives the case to the person who pressed it, if that person has linked their account. "@VYREX what is open right now?" is answered from the database.'),
    h('p', { style: 'margin-top:var(--s-2)' }, 'Nobody can isolate a machine, block an address or approve anything from Slack. That takes two people who are signed in here with their own accounts.'))));

  const manifest = JSON.stringify(s.manifest, null, 2), step = (...x) => h('li', { style: 'margin-bottom:var(--s-2);line-height:var(--lh-base)' }, ...x), mono = t => h('span', { class: 'mono' }, t);
  root.append(pagePanel(s.ready ? 'Setting it up again' : 'Set it up', 'about ten minutes, needs somebody who may add apps to your Slack', h('div', { class: 'pad' }, h('ol', { style: 'padding-left:20px' },
    step('Open ', mono('api.slack.com/apps'), ', press Create New App, choose "From a manifest", pick your workspace and paste this: ', h('button', { class: 'btn sm', onclick: () => slkCopy(manifest, 'The app manifest') }, 'Copy the app manifest')),
    step('On the page Install App press Install. Copy the Bot User OAuth Token. It starts with ', mono('xoxb-'), '.'),
    step('On the page Basic Information, under App-Level Tokens, make a token with the permission ', mono('connections:write'), '. It starts with ', mono('xapp-'), '. With it VYREX hears buttons and questions; without it, it only writes.'),
    step('In Slack, open your SOC channel and write ', mono('/invite @VYREX'), '. The channel\'s ID is at the bottom of its details; it starts with C.'),
    step('On the VYREX server run ', mono('make slack'), '. It asks for the two tokens and the channel, tries them and keeps them in .env. The tokens are never shown here.')))));
}
