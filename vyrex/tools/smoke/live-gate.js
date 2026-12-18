// Console live containment panel (FR-RSP-07, FR-SEC-05, NFR-VAL-04), driven in a real browser:
// analyst requests isolation -> admin is refused by the server -> two distinct approvers
// approve -> the action's audit trail shows the chain verified. Run by live-gate.sh, which
// provides the throwaway API and console; never point it at the live stack.
const puppeteer = require('puppeteer-core');
const BASE = process.env.BASE;
const FID = process.env.FID, HOST = process.env.HOST;
let pass = 0, fail = 0;
const check = (name, ok, detail) => { ok ? pass++ : fail++; console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${!ok && detail ? ' — ' + detail : ''}`); };

(async () => {
  const browser = await puppeteer.launch({ executablePath: '/usr/bin/chromium-browser', args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  const page = await browser.newPage();
  await page.setViewport({ width: 1500, height: 950 });
  const errs = [];
  page.on('pageerror', e => errs.push(e.message));

  async function signIn(user) {
    await page.goto(BASE, { waitUntil: 'domcontentloaded' });
    await page.evaluate(() => localStorage.clear());
    await page.goto(BASE, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#login-user', { visible: true, timeout: 60000 });
    await page.type('#login-user', user); await page.type('#login-pass', 'vyrex');
    await page.evaluate(() => document.querySelector('#login-form').dispatchEvent(new Event('submit', { cancelable: true, bubbles: true })));
    await page.waitForFunction(() => { const l = document.querySelector('#login'); return !l || l.hidden; }, { timeout: 60000 });
    await page.goto(`${BASE}/#f/${FID}`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => { const g = document.querySelector('[data-live-gate]'); return g && !g.querySelector('.spin'); }, { timeout: 60000 });
  }
  const gateText = () => page.$eval('[data-live-gate]', g => g.innerText);
  const rowState = () => page.$$eval('[data-live-gate] [data-action-id]', rs => rs.map(r => ({
    id: r.getAttribute('data-action-id'), text: r.innerText,
    approveDisabled: (() => { const b = [...r.querySelectorAll('button')].find(x => x.textContent === 'Approve'); return b ? b.disabled : null; })() })));
  async function clickInGate(label, rowSel) {
    await page.evaluate((label, rowSel) => {
      const scope = document.querySelector(rowSel || '[data-live-gate]');
      [...scope.querySelectorAll('button')].find(b => b.textContent.trim() === label).click();
    }, label, rowSel);
  }
  async function settle(pred, arg) {
    await page.waitForFunction(pred, { timeout: 30000 }, arg).catch(() => {});
  }

  // 1. analyst requests isolation
  await signIn('analyst');
  let t = await gateText();
  check('live panel shown, no simulation control', /live/.test(t) && !/simulate/i.test(t), t.slice(0, 200));
  check('signed-in user named', /Signed in as analyst/.test(t));
  await page.type('[data-live-gate] input', 'usability e2e');
  await clickInGate(`Request isolation of ${HOST}`);
  await settle(() => document.querySelector('[data-live-gate] [data-action-id]'));
  let rows = await rowState();
  check('request created a pending action', rows.length === 1 && /pending approval/.test(rows[0].text), JSON.stringify(rows));
  check('requester cannot approve (button disabled, reason shown)',
    rows[0] && rows[0].approveDisabled === true && /separation of duties/.test(rows[0].text), JSON.stringify(rows));
  const aid = rows[0] && rows[0].id;

  // 2. admin tries: the UI allows the click, the SERVER refuses, the panel shows its reason
  await signIn('admin');
  await clickInGate('Approve', `[data-action-id="${aid}"]`);
  await settle(() => document.querySelector('[data-live-gate] [role=alert]'));
  t = await gateText();
  check('admin approval refused with the server reason', /HTTP 403|approver/i.test(t) && !!(await page.$('[data-live-gate] [role=alert]')), t.slice(0, 400));
  rows = await rowState();
  check('still no approvals after the refusal', /approvals none/.test(rows[0].text), rows[0].text);

  // 3. first approver
  await signIn('approver');
  await clickInGate('Approve', `[data-action-id="${aid}"]`);
  await settle(() => /approvals approver/.test(document.querySelector('[data-live-gate] [data-action-id]').innerText));
  rows = await rowState();
  check('first approval recorded, still pending', /approvals approver/.test(rows[0].text) && /pending approval/.test(rows[0].text), rows[0].text);
  check('same approver cannot approve twice (disabled)', rows[0].approveDisabled === true && /already approved/.test(rows[0].text), rows[0].text);

  // 4. second, distinct approver completes the quorum: signed dispatch
  await signIn('approver2');
  await clickInGate('Approve', `[data-action-id="${aid}"]`);
  await settle(() => !/pending approval/.test(document.querySelector('[data-live-gate] [data-action-id]').innerText));
  rows = await rowState();
  check('quorum reached: no longer pending', rows[0] && !/pending approval/.test(rows[0].text) && /approver, approver2/.test(rows[0].text), rows[0] && rows[0].text);

  t = await gateText();
  check('an in-flight isolation is not requested again', /no new request is needed/.test(t) && !/Request isolation of/.test(t), t.slice(0, 400));

  // 5. verify: the audit trail of this action and the chain's verification
  await clickInGate('Audit trail', `[data-action-id="${aid}"]`);
  await settle(() => /audit chain/.test(document.querySelector('[data-live-gate]').innerText));
  t = await gateText();
  check('audit trail shows requested + two approvals, chain verified',
    /requested · analyst/.test(t) && /approved · approver /.test(t + ' ') && /approved · approver2/.test(t) && /audit chain verified/.test(t), t.slice(-600));
  await page.waitForFunction(() => { const v = document.querySelector('#vault'); return !v || v.hidden; }, { timeout: 90000 }).catch(() => {});
  await new Promise(r => setTimeout(r, 1500));
  const gate = await page.$('[data-live-gate]');
  await gate.evaluate(g => g.scrollIntoView({ block: 'start' }));
  await gate.screenshot({ path: process.env.SHOT || '/tmp/live-gate.png' });

  check('no page errors', errs.length === 0, errs.join(' | '));
  console.log(`\n${pass} passed, ${fail} failed`);
  await browser.close();
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
