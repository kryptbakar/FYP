/* =====================================================================
   Accounts: the own password and second factor, and for administrators the
   people of this site and their roles. The setting-up of an authenticator is
   used twice, here and at sign-in, because an administrator or approver who
   has none cannot get past the sign-in.
   ===================================================================== */
'use strict';

const acIn = (label, attrs) => { const i = h('input', { class: 'txt', 'aria-label': label, placeholder: label, ...attrs }); return i; };
const acPass = (label, more) => acIn(label, { type: 'password', autocomplete: 'current-password', ...more });
const acCode = (label) => acIn(label, { inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '6', style: 'max-width:150px' });
const acRow = (...x) => h('div', { class: 'row', style: 'gap:var(--s-2);flex-wrap:wrap;margin-top:var(--s-3)' }, ...x);
const acSay = () => h('div', { role: 'status', style: 'font-size:var(--t-xs);margin-top:var(--s-2);min-height:16px' });
const acTell = (el, text, bad) => { el.textContent = text || ''; el.style.color = bad ? 'var(--critical-text)' : ''; };
const acWhy = (e) => e.detail || e.message || 'it did not work';
/* A button that cannot be pressed twice while the server thinks, and says what went wrong next to itself. */
const acButton = (text, cls, say, f) => { const b = h('button', { class: 'btn ' + cls, type: 'button', onclick: async () => {
  b.disabled = true; acTell(say, '');
  try { await f(); } catch (e) { acTell(say, acWhy(e), true); } finally { b.disabled = false; } } }, text); return b; };

/* Rows of "0" and "1" as one picture. Only digits get in, so nothing from outside can become markup. */
function qrPicture(rows) {
  const n = rows.length, d = [];
  rows.forEach((r, y) => { for (const m of String(r).matchAll(/1+/g)) d.push(`M${m.index + 4} ${y + 4}h${m[0].length}v1h-${m[0].length}z`); });
  return h('div', { class: 'qr', role: 'img', 'aria-label': 'QR code for your authenticator app',
    html: `<svg viewBox="0 0 ${n + 8} ${n + 8}" width="208" height="208" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d="${d.join('')}" fill="#000"/></svg>` });
}

/* Step 2 of setting up an authenticator: show the secret, take a code of it. `who` is {username, password}. */
function mfaSetup(got, who, done) {
  const code = acCode('6 digits'), say = acSay();
  const go2 = acButton('Check the code and switch on', 'primary', say, async () => { await API.mfaConfirm({ ...who, otp: code.value.trim() }); done(); });
  code.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); go2.click(); } });
  return h('div', { class: 'mfa-setup' },
    h('div', {}, 'Scan this with an authenticator app on your phone (Aegis, FreeOTP, Google or Microsoft Authenticator). The phone needs no internet for it.'),
    h('div', { class: 'row', style: 'gap:var(--s-4);flex-wrap:wrap;margin-top:var(--s-3);align-items:flex-start' }, qrPicture(got.qr || []),
      h('div', { style: 'flex:1;min-width:200px' }, h('div', { class: 'faint', style: 'font-size:var(--t-xs)' }, 'No camera? Type this key into the app:'),
        h('div', { class: 'mono', style: 'margin:6px 0 14px;word-spacing:4px;overflow-wrap:anywhere' }, (got.secret || '').replace(/(.{4})/g, '$1 ').trim()),
        h('div', { style: 'font-size:var(--t-xs)' }, 'Then type the code the app shows:'), acRow(code, go2), say)));
}

async function viewAccount(root) {
  root.append(loading('Loading your account…'));
  const me = await API.me();
  root.innerHTML = '';
  if (!me.authenticated || !me.role) {
    root.append(pageHead('Nobody is signed in', 'This console is open without signing in (API_AUTH_REQUIRED=false).', chip('open', 'warn')),
      h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('button', { class: 'btn primary', onclick: async () => { await API.logout(); location.reload(); } }, 'Sign in')));
    return;
  }
  const out = async (text) => { await API.logout(); try { sessionStorage.setItem('vyrex_said', text); } catch {} location.reload(); };
  root.append(pageHead(me.user, `${{ admin: 'Administrator: people, agents and rules. You cannot approve containment.', approver: 'Approver: one of the two people who say yes to containment.',
    analyst: 'Analyst: triage, cases, investigations and hunts.', viewer: 'Viewer: you see everything and change nothing.' }[me.role] || me.role}`
    + (me.counts_from ? ` Your approvals count from ${new Date(me.counts_from).toLocaleString()} on.` : ''), chip(me.role, 'consensus')));
  root.append(h('div', { class: 'panel pad fade', style: 'margin-top:14px' }, h('div', { class: 'kv' },
    h('div', { class: 'k' }, 'Signed in until'), h('div', {}, me.until ? new Date(me.until).toLocaleString() : '—'),
    h('div', { class: 'k' }, 'Second factor'), h('div', {}, me.mfa_enrolled ? chip('on', 'ok') : chip('off', me.mfa_required ? 'kev' : 'warn'),
      me.mfa_enrolled && !me.mfa ? ' (this session was opened without it)' : '')),
    acRow(h('button', { class: 'btn', onclick: () => out('') }, 'Sign out'))));

  // password
  const old = acPass('Current password'), n1 = acPass('New password', { autocomplete: 'new-password' }), n2 = acPass('New password again', { autocomplete: 'new-password' }), sayP = acSay();
  root.append(mgForm('Change your password', `At least ${me.password_min || 12} characters; a few words you can remember are good. You are signed out everywhere afterwards.`, h('div', { class: 'huntbar' }, old, n1, n2,
    acButton('Change it', 'primary', sayP, async () => {
      if (n1.value !== n2.value) throw new Error('The two new passwords are not the same.');
      await API.changePassword({ username: me.user, old_password: old.value, new_password: n1.value });
      await out('Your password is changed. Sign in with the new one.');
    })), sayP));

  // second factor
  const pw = acPass('Your password'), cur = acCode('Current code'), say = acSay(), box = h('div');
  const start = async () => {
    const who = { username: me.user, password: pw.value };
    const got = await API.mfaEnroll({ ...who, otp: me.mfa_enrolled ? cur.value.trim() : null });
    box.replaceChildren(mfaSetup(got, who, () => out('The second factor is on. Sign in, with the next code your app shows.')));
  };
  root.append(mgForm('Second factor', me.mfa_enrolled ? 'Phone lost? An administrator with access to the server can reset it: make lost-phone WHO=' + me.user
    : me.mfa_required ? 'Your role needs it on this site.' : 'A code from your phone at every sign-in. A stolen password alone then opens nothing.',
  h('div', { class: 'huntbar' }, pw, me.mfa_enrolled ? cur : null, acButton(me.mfa_enrolled ? 'Move to another phone' : 'Set it up', 'primary', say, start),
    me.mfa_enrolled && !me.mfa_required ? acButton('Switch it off', '', say, async () => {
      await API.mfaOff({ username: me.user, password: pw.value, otp: cur.value.trim() }); toast('The second factor is off', true); go('account'); }) : null), say, box));
}

async function viewPeople(root) {
  root.append(loading('Loading people…'));
  let users, rules, asks;
  try { [users, rules, asks] = await Promise.all([API.users(), API.roleRules(), API.roleRequests()]); }
  catch (e) { root.innerHTML = ''; root.append(pageHead('People', acWhy(e), chip('administrators only', 'warn'))); return; }
  root.innerHTML = '';
  const on = users.filter(u => !u.disabled_at), open = asks.filter(a => a.status === 'pending'), noFactor = on.filter(u => u.mfa_missing);
  const has = r => on.filter(u => u.role === r).length, me = API.user;
  root.append(pageHead('People', `${on.length} accounts: ${rules.roles.map(r => `${has(r)} ${r}`).join(', ')}.`,
    chip(open.length ? `${open.length} waiting` : 'nothing waiting', open.length ? 'warn' : 'ok')));
  if (has('approver') < rules.needed) root.append(h('div', { class: 'callout', style: 'border-color:var(--sev-crit);margin-top:14px' },
    `Containment needs ${rules.needed} approvers and this site has ${has('approver')}. Nothing can be approved until there are enough.`));
  if (noFactor.length) root.append(h('div', { class: 'callout', style: 'margin-top:14px' }, `Without a second factor these people cannot sign in: ${noFactor.map(u => u.username).join(', ')}. The sign-in page shows them how to set it up.`));

  const again = () => go('people');
  const act = (f, ok) => async () => { try { await f(); toast(ok, true); again(); } catch (e) { toast(acWhy(e), false); } };
  if (open.length) root.append(pagePanel('Roles waiting for a yes', String(open.length), pageTable(['Who', 'Becomes', 'Why', 'Asked by', 'Yes so far', ''], open.map(a => {
    const mine = [a.requested_by, a.username].includes(me), said = (a.approvals || []).map(x => x.approver);
    return h('tr', {}, h('td', {}, a.username), h('td', {}, chip(a.role, 'consensus')), h('td', {}, a.reason || '—'), h('td', {}, a.requested_by, mgSmall(ago(a.created_at))),
      h('td', {}, `${said.length} of ${rules.needed}`, said.length ? mgSmall(said.join(', ')) : null),
      h('td', {}, h('div', { class: 'row', style: 'gap:6px' },
        mine || said.includes(me) ? h('span', { class: 'faint', style: 'font-size:var(--t-2xs)' }, said.includes(me) ? 'you said yes' : 'others decide')
          : h('button', { class: 'btn sm primary', onclick: act(() => API.approveRole(a.id), 'Your yes is recorded') }, 'Yes'),
        h('button', { class: 'btn sm', onclick: act(() => API.rejectRole(a.id), 'Refused') }, 'No')))); }))));

  root.append(pagePanel('Accounts', String(users.length), pageTable(['Name', 'Role', 'Second factor', 'Last signed in', 'Change role', ''], users.map(u => {
    const asked = open.find(a => a.username === u.username), sel = mgSel([['', 'choose…'], ...rules.roles.filter(r => r !== u.role).map(r => [r])], '');
    return h('tr', { class: u.disabled_at ? 'dim' : '' }, h('td', {}, u.username, u.username === me ? mgSmall('you') : u.sessions ? mgSmall('signed in now') : null),
      h('td', {}, u.disabled_at ? chip('switched off', '') : chip(u.role, u.role === 'admin' || u.role === 'approver' ? 'consensus' : ''),
        u.counts_from && !u.disabled_at ? mgSmall(`approvals count from ${new Date(u.counts_from).toLocaleString()}`) : null),
      h('td', {}, u.mfa ? chip('on', 'ok') : u.mfa_missing ? chip('missing', 'kev') : chip('off', '')), h('td', {}, mgWhen(u.last_login_at)),
      h('td', {}, u.disabled_at ? '—' : u.username === me ? h('span', { class: 'faint' }, 'others decide') : asked ? h('span', { class: 'faint' }, `${asked.role}: waiting`)
        : !rules.enough_admins ? h('span', { class: 'faint mono', style: 'font-size:var(--t-2xs)' }, `make role WHO=${u.username} ROLE=…`)
          : h('div', { class: 'row', style: 'gap:6px' }, sel, h('button', { class: 'btn sm', onclick: () => sel.value ? act(() => API.requestRole(u.username, { role: sel.value }), 'Asked. Other administrators decide.')() : toast('Choose a role first', false) }, 'Ask'))),
      h('td', {}, u.username === me ? null : u.disabled_at ? h('button', { class: 'btn sm', onclick: act(() => API.enableUser(u.username), `${u.username} can sign in again, as a viewer`) }, 'Switch on')
        : h('button', { class: 'btn sm', onclick: () => { if (confirm(`Switch off ${u.username}? They are signed out now and cannot sign in again.`)) act(() => API.disableUser(u.username), `${u.username} is out`)(); } }, 'Switch off'))); }))));
  root.append(pageNote(rules.enough_admins ? `A role changes when ${rules.needed} administrators say yes, none of them the one who asked or the person it is about. A new approver counts after ${rules.cooling_off_h} hours.`
    : `A role change needs ${rules.needed} administrators besides the one who asks, and this site has ${rules.admins}. Until it has ${rules.needed + 1}, roles are given on the server: make role WHO=name ROLE=approver. It is written to the audit log.`));

  const name = mgIn('Name, for example ayesha.khan', { autocomplete: 'off' }), pw = acPass('First password', { autocomplete: 'new-password' }), say = acSay();
  root.append(mgForm('Add a person', `They start as a viewer. Tell them the password yourself and ask them to change it under Account (at least ${rules.password_min} characters).`,
    h('div', { class: 'huntbar' }, name, pw, acButton('Add', 'primary', say, async () => { await API.addUser({ username: name.value.trim(), password: pw.value }); toast(`${name.value.trim()} can sign in`, true); again(); })), say));
  const done = asks.filter(a => a.status !== 'pending').slice(0, 10);
  if (done.length) root.append(pagePanel('Decided', String(done.length), pageTable(['Who', 'Role', 'Asked by', 'Decided'], done.map(a => h('tr', {}, h('td', {}, a.username), h('td', {}, chip(a.role, '')),
    h('td', {}, a.requested_by), h('td', {}, a.status === 'granted' ? `yes: ${(a.approvals || []).map(x => x.approver).join(', ')}` : `no: ${a.rejected_by || ''}`))))));
}
