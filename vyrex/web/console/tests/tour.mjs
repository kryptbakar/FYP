// Opens every page of a running console in a real browser and reports what a person would see go wrong.
//   CHROME=/path/to/chrome-headless-shell node web/console/tests/tour.mjs http://127.0.0.1:28001 [--user admin] [--password vyrex] [--shots folder] [--only a,b] [--do steps.json]
// It signs in and only looks: nothing is created or changed, unless --do says so ({"page": "script to run on it"}; the picture is then of the whole page). Needs Node 22 and any Chromium.
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { spawn } from 'node:child_process';
const args = process.argv.slice(2), url = args[0], opt = (n, d) => { const i = args.indexOf('--' + n); return i < 0 ? d : args[i + 1]; };
if (!url || !process.env.CHROME) { console.error('usage: CHROME=<browser> node tour.mjs <console address>'); process.exit(2); }
const shots = opt('shots'), only = opt('only') && opt('only').split(','), steps = opt('do') ? JSON.parse(fs.readFileSync(opt('do'))) : {}, port = 19300 + process.pid % 600, profile = fs.mkdtempSync(path.join(os.tmpdir(), 'vyrex-tour-'));
const chrome = spawn(process.env.CHROME, [`--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, '--window-size=1440,900', '--hide-scrollbars', 'about:blank'], { stdio: 'ignore' });
const end = code => { chrome.kill(); setTimeout(() => { fs.rmSync(profile, { recursive: true, force: true }); process.exit(code); }, 300); };
setTimeout(() => { console.log('time is up'); end(2); }, 170000).unref();
const sleep = ms => new Promise(r => setTimeout(r, ms));
let tab; for (let i = 0; i < 80 && !tab; i++) { await sleep(150); try { tab = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === 'page'); } catch {} }
const ws = new WebSocket(tab.webSocketDebuggerUrl); await new Promise(r => { ws.onopen = r; });
let id = 0, problems = [], notes = [];
const open = new Set();       // requests without an answer yet: a page is not judged before its data is there
// Answers a page is built to handle: not for this role, not finished yet, one store is down.
const fine = (status, where) => status === 403 && opt('user', 'admin') !== 'admin' || status === 409 && /\/report$/.test(where) || status === 503 && /\/health\/ready$/.test(where); const waiting = {}, cdp = (method, params = {}) => new Promise(r => { waiting[++id] = r; ws.send(JSON.stringify({ id, method, params })); });
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id) waiting[m.id]?.(m.result || m.error);
  else if (m.method === 'Network.requestWillBeSent' && m.params.type !== 'EventSource' && m.params.type !== 'WebSocket') open.add(m.params.requestId);
  else if (m.method === 'Network.loadingFinished' || m.method === 'Network.loadingFailed') open.delete(m.params.requestId);
  else if (m.method === 'Runtime.exceptionThrown') problems.push('script error: ' + (m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text).split('\n').slice(0, 2).join(' '));
  else if (m.method === 'Network.responseReceived' && m.params.response.status >= 400) { const at = new URL(m.params.response.url).pathname, st = m.params.response.status; (fine(st, at) ? notes : problems).push(`${st} ${at}`); }
};
const run = async js => { const r = await cdp('Runtime.evaluate', { expression: js, awaitPromise: true, returnByValue: true }); return r.exceptionDetails ? 'ERR ' + r.exceptionDetails.exception?.description : r.result?.value; };
await cdp('Page.enable'); await cdp('Runtime.enable'); await cdp('Network.enable');
await cdp('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
await cdp('Page.navigate', { url }); await sleep(1200);
const s = await (await fetch(url + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: opt('user', 'admin'), password: opt('password', 'vyrex') }) })).json();
if (!s.token) { console.log('cannot sign in: ' + JSON.stringify(s)); end(2); }
await run(`API._setSession(${JSON.stringify(s)}); location.reload()`);
let all; for (let i = 0; i < 60 && !Array.isArray(all); i++) { await sleep(500); all = await run("typeof ROUTES === 'object' && document.querySelector('#view')?.innerText ? Object.keys(ROUTES) : null"); }
if (!Array.isArray(all)) { console.log('the console did not start: ' + all + ' ' + problems.join(' | ')); await end(2); process.exit(2); }
problems = [];
const routes = all.filter(r => only ? only.includes(r) : r !== 'search');
let bad = 0;
for (const r of routes) {
  problems = []; notes = [];
  await run(`go(${JSON.stringify(r)})`);
  let text = '';
  const settle = async () => { let last = ''; for (let i = 0; i < 40; i++) { await sleep(200); text = await run("document.querySelector('#view').innerText"); if (text && text === last && !open.size && !/^\s*(Loading|Computing)/i.test(text)) break; last = text; } };
  await settle();
  if (steps[r]) { const e = await run(steps[r]); if (/^ERR/.test(e)) problems.push(e); await settle(); if (opt('text')) console.log(text); }
  const odd = [...text.matchAll(/.{0,40}\b(undefined|NaN|\[object Object\]|Invalid Date)\b.{0,40}/g)].map(m => 'shows: ' + m[0]);
  if (/^\s*(Error:|Unavailable)/m.test(text)) odd.push(text.trim().slice(0, 160));
  if (text.trim().length < 40) odd.push('almost empty: ' + JSON.stringify(text.trim()));
  const all = [...new Set([...odd, ...problems])];
  if (all.length) bad++;
  console.log(`${all.length ? 'FAIL' : 'pass'}  ${r}` + all.map(x => '\n        ' + x).join('') + (notes.length ? `   (${[...new Set(notes)].join(', ')})` : ''));
  if (shots) { const p = await (async () => {
    if (!steps[r]) return cdp('Page.captureScreenshot', { format: 'jpeg', quality: 80 });
    const height = Math.min(4000, Math.max(900, await run("document.querySelector('#view').scrollHeight + 160")));
    await cdp('Emulation.setDeviceMetricsOverride', { width: 1440, height, deviceScaleFactor: 1, mobile: false }); await sleep(300);
    const p = await cdp('Page.captureScreenshot', { format: 'jpeg', quality: 80 });
    await cdp('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false }); return p;
  })(); fs.mkdirSync(shots, { recursive: true }); fs.writeFileSync(path.join(shots, r + '.jpg'), Buffer.from(p.data, 'base64')); }
}
console.log(`\n${routes.length - bad} of ${routes.length} pages are fine`); ws.close(); end(bad ? 1 : 0);
