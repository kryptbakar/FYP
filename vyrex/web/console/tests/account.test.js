/* Accounts: password, second factor, people. And what the sign-in says when it is refused.
   Run: node web/console/tests/account.test.js */
const fs = require('fs'), vm = require('vm'), path = require('path');
const A = path.join(__dirname, '../assets'), read = f => fs.readFileSync(path.join(A, f), 'utf8');
let pass = 0, fail = 0;
const check = (n, ok) => { ok ? pass++ : fail++; console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${n}`); };
class El { constructor(tag, at) { this.tag = tag; this.at = at || {}; this.kids = []; this.value = (at || {}).value || ''; this.style = {}; this.on = {}; }
  append(...k) { k.flat(9).forEach(x => x != null && x !== false && this.kids.push(x)); } replaceChildren(...k) { this.kids = []; this.append(...k); }
  addEventListener(n, f) { this.on[n] = f; } click() { return this.at.onclick(); }
  get text() { return this.kids.map(k => k instanceof El ? k.text : String(k)).join(''); }
  set textContent(v) { this.kids = v ? [v] : []; } get textContent() { return this.text; }
  all(f, out = []) { this.kids.forEach(k => { if (k instanceof El) { if (f(k)) out.push(k); k.all(f, out); } }); return out; }
  btn(re) { return this.all(e => e.tag === 'button' && re.test(e.text))[0]; } field(re) { return this.all(e => e.tag === 'input' && re.test(e.at.placeholder || ''))[0]; }
  set innerHTML(v) { if (v) throw new Error('markup'); this.kids = []; } }
const h = (t, a, ...k) => { const e = new El(t, a); e.append(...k); return e; };
const box = vm.createContext({ window: {}, console });
const FIX = vm.runInContext(read('fixtures.js') + '\n;FIX', box);
const said = [], sent = [], store = {};
const ctx = { h, console, go: r => said.push('go ' + r), toast: t => said.push(t), confirm: () => true, ago: () => '1 min ago', loading: () => h('i'), location: { reload: () => said.push('reload') },
  sessionStorage: { setItem: (k, v) => { store[k] = v; } }, chip: t => h('span', {}, t), pageNote: t => h('p', {}, t), pageHead: (a, b, c) => h('div', {}, a, ' ', b, ' ', c),
  pagePanel: (a, b, c) => h('section', {}, a, ' ', b, ' ', c), pageTable: (hd, rows) => h('table', {}, hd, rows), API: {} };
vm.createContext(ctx);
vm.runInContext(read('manage.js') + '\n' + read('account.js') + '\n;Object.assign(globalThis, { viewAccount, viewPeople, qrPicture, mfaSetup });', ctx);
const rec = (name, ret) => async (...a) => { sent.push([name, ...a]); if (ret instanceof Error) throw ret; return ret; };
const no = (detail) => Object.assign(new Error('x'), { detail });
const ME = { authenticated: true, user: 'sana', role: 'approver', until: '2027-01-02T03:04:05Z', password_min: 12, mfa: false, mfa_enrolled: false, mfa_required: true };
const show = async (view, api) => { sent.length = said.length = 0; ctx.API = { me: async () => ME, logout: rec('logout'), ...api }; const r = h('div'); await ctx[view](r); return r; };

(async () => {
  const q = ctx.qrPicture(['101', '010', '"><script>']);
  check('a QR picture holds only numbers', /M4 4h1v1h-1z.*M6 4h1/.test(q.at.html) && !/script/.test(q.at.html) && /viewBox="0 0 11 11"/.test(q.at.html));

  let r = await show('viewAccount', { changePassword: rec('changePassword', {}) });
  const [o, a, b] = [/^Current password/, /^New password$/, /again/].map(x => r.field(x));
  o.value = 'old'; a.value = 'a new long one'; b.value = 'another';
  await r.btn(/Change it/).click();
  check('two different new passwords are not sent', !sent.length && /not the same/.test(r.text));
  b.value = a.value; await r.btn(/Change it/).click();
  check('a changed password signs out and says so at the door', sent[0][0] === 'changePassword' && sent[0][1].new_password === 'a new long one' && sent[1][0] === 'logout'
    && /Sign in with the new one/.test(store.vyrex_said) && said.includes('reload'));
  r = await show('viewAccount', { changePassword: rec('changePassword', no('new password must be at least 12 characters')) });
  await r.btn(/Change it/).click();
  check('a refused password says why and signs nobody out', /at least 12 characters/.test(r.text) && !said.includes('reload'));

  r = await show('viewAccount', { mfaEnroll: rec('mfaEnroll', { secret: 'ABCDEFGH', qr: ['11'] }), mfaConfirm: rec('mfaConfirm', {}) });
  r.field(/Your password/).value = 'pw'; await r.btn(/Set it up/).click();
  check('the second factor shows its picture and its key', /ABCD EFGH/.test(r.text) && r.all(e => e.at.role === 'img').length === 1);
  r.field(/6 digits/).value = ' 123456 '; await r.btn(/Check the code/).click();
  check('the code goes with the password, then the door', JSON.stringify(sent[1]) === JSON.stringify(['mfaConfirm', { username: 'sana', password: 'pw', otp: '123456' }]) && said.includes('reload'));
  r = await show('viewAccount', { me: async () => ({ ...ME, mfa_enrolled: true }) });
  check('who needs a second factor cannot switch it off here', r.btn(/another phone/) && !r.btn(/Switch it off/) && /make lost-phone WHO=sana/.test(r.text));
  r = await show('viewAccount', { me: async () => ({ authenticated: false }) });
  check('nobody signed in: said', /Nobody is signed in/.test(r.text));

  const people = (more, rules) => ({ users: async () => FIX.users, roleRules: async () => ({ ...FIX.roleRules, ...rules }), roleRequests: async () => FIX.roleRequests,
    approveRole: rec('approveRole', {}), requestRole: rec('requestRole', {}), disableUser: rec('disableUser', {}), ...more });
  ctx.API = {}; let P = people(); P.user = 'hamza';
  r = await show('viewPeople', P);
  check('people: roles, missing factor, who waits', /3 admin/.test(r.text) && /cannot sign in: bilal/.test(r.text) && /1 of 2/.test(r.text) && /switched off/.test(r.text) && !/undefined|\[object/.test(r.text));
  await r.btn(/^Yes$/).click();
  check('a third administrator may say yes', sent[0][0] === 'approveRole' && sent[0][1] === 4);
  P.user = 'ayesha'; r = await show('viewPeople', P);
  check('the one who asked may not', !r.btn(/^Yes$/) && /others decide/.test(r.text));
  P = people({}, { enough_admins: false, admins: 1 }); P.user = 'hamza'; r = await show('viewPeople', P);
  check('too few administrators: how it is done instead', /make role WHO=zara/.test(r.text) || /make role WHO=name/.test(r.text) && !r.btn(/^Ask$/));
  P = people({ users: rec('users', no('admin role required')) }); r = await show('viewPeople', P);
  check('not an administrator: said, no empty page', /admin role required/.test(r.text));

  // the sign-in itself: an answer is not an outage
  const net = {}; const ls = { getItem: () => null, setItem() {}, removeItem() {} };
  const c2 = vm.createContext({ window: {}, console, localStorage: ls, sessionStorage: ls, location: { search: '', hostname: 'x', protocol: 'http:' }, FIX, URLSearchParams, setTimeout, AbortController,
    fetch: async () => ({ status: net.s, ok: net.s < 400, json: async () => ({ detail: net.d }) }) });
  vm.runInContext(read('api.js') + '\n;globalThis.API = API;', c2);
  const login = async (s, d) => { net.s = s; net.d = d; return c2.API.login('a', 'b'); };
  check('locked for a while: said', /too many/.test((await login(429, 'too many failed attempts: wait 15 minutes')).error));
  check('switched off: said', /switched off/.test((await login(403, 'this account is switched off: ask an administrator')).error));
  check('a second factor to set up leads to setting it up, not to a code field', (x => x.setup && !x.needOtp)(await login(401, 'a second factor is required for this account: enrol an authenticator app first')));
  check('a code is asked for', (x => !x.setup && x.needOtp)(await login(401, 'authenticator code required')));
  check('a password that has to go leads to a new one', (await login(403, 'the demo password is refused in production: set a new one first')).newPassword === true);
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})();
