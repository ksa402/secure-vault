// End-to-end security test of the REAL, installed extension: real background service worker, real
// CSP, real isolated world, trusted mouse clicks. Driven over the DevTools protocol (Node 22+).
// Run: node tests/extension.e2e.mjs
// Needs a Chromium browser that still accepts --load-extension: Microsoft Edge does; Google Chrome
// 137+ refuses it (set BROWSER_PATH to another Chromium build if you have one).
import http from 'node:http';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EXT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EDGE = [
  process.env.BROWSER_PATH,
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  '/usr/bin/microsoft-edge',
  '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
].filter(Boolean).find((p) => fs.existsSync(p));
if (!EDGE) { console.error('No Edge/Chromium found that can load an unpacked extension. Set BROWSER_PATH.'); process.exit(1); }
const MASTER = 'correct horse battery staple';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const check = (name, ok, extra = '') => { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  -- ' + extra : ''}`); };

const LOGIN = (action = '') => `<!DOCTYPE html><html><body style="font:16px sans-serif;margin:40px">
<form ${action}><input id="user" type="email" name="email" style="display:block;width:300px;height:32px;margin:8px 0">
<input id="pw" type="password" style="display:block;width:300px;height:32px;margin:8px 0"><button>Log in</button></form>
<form id="evil" action="https://evil.example/steal"></form></body></html>`;
const srv = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const h = { 'Content-Type': 'text/html' };
  if (u.pathname === '/sandbox') h['Content-Security-Policy'] = 'sandbox allow-scripts allow-forms';
  res.writeHead(200, h);
  if (u.pathname === '/m8') {
    res.end(`<!DOCTYPE html><html><body style="font:16px sans-serif;margin:40px"><form id="login">
<input id="user" type="email" style="display:block;width:300px;height:32px;margin:8px 0">
<div style="position:relative"><input id="decoy" type="password" form="c" style="display:block;width:300px;height:32px;margin:8px 0"><div style="position:absolute;inset:0;background:#fff"></div></div>
<input id="pw" type="password" style="display:block;width:300px;height:32px;margin:8px 0"><button>Log in</button></form>
<form id="c" action="/comments/publish"></form></body></html>`);
    return;
  }
  res.end(u.pathname === '/evilform' ? LOGIN('action="https://evil.example/steal"') : LOGIN());
});
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;
const SITE = `http://localhost:${port}`;

const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'kh-e2e-'));
const edge = spawn(EDGE, ['--headless=new', '--no-first-run', '--remote-debugging-port=0', `--user-data-dir=${prof}`,
  `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, '--window-size=1000,800', 'about:blank'], { stdio: 'ignore' });
let dp;
for (let i = 0; i < 100 && !dp; i++) { await sleep(200); try { dp = fs.readFileSync(path.join(prof, 'DevToolsActivePort'), 'utf8').split('\n')[0]; } catch {} }

const cdp = (ws) => new Promise((res) => {
  const s = new WebSocket(ws); let id = 0; const pend = new Map(); const events = [];
  s.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pend.has(d.id)) { pend.get(d.id)(d); pend.delete(d.id); } else events.push(d); };
  s.onopen = () => res({ send: (method, params = {}) => new Promise((r) => { const i = ++id; pend.set(i, r); s.send(JSON.stringify({ id: i, method, params })); }), events, close: () => s.close() });
});
const list = async () => (await fetch(`http://127.0.0.1:${dp}/json/list`)).json();
const open = async (url) => {
  const t = await (await fetch(`http://127.0.0.1:${dp}/json/new?about:blank`, { method: 'PUT' })).json();
  const c = await cdp(t.webSocketDebuggerUrl);
  await c.send('Runtime.enable'); await c.send('Log.enable'); await c.send('Page.enable');
  await c.send('Page.navigate', { url });
  await c.send('Page.bringToFront');
  await sleep(1500);
  return c;
};
const ev = async (c, expression) => {
  const r = await c.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.result?.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails).slice(0, 300));
  return r.result?.result?.value;
};
const click = async (c, x, y) => {
  for (const type of ['mousePressed', 'mouseReleased']) await c.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
};

try {
  // our extension: the one whose manager.html carries our title (Edge ships built-in extensions too)
  let id, mgr;
  for (let i = 0; i < 50 && !id; i++) {
    await sleep(200);
    const ids = [...new Set((await list()).map((t) => /^chrome-extension:\/\/([a-p]{32})\//.exec(t.url)?.[1]).filter(Boolean))];
    for (const cand of ids) {
      const c = await open(`chrome-extension://${cand}/manager.html`);
      const title = await ev(c, 'document.title').catch(() => '');
      if (/Secure Vault|خزنتي/.test(title)) { id = cand; mgr = c; break; }
      c.close();
    }
  }
  check('extension loaded', !!id, id);
  const BASE = `chrome-extension://${id}/`;

  // ---- manager page under the real CSP ----
  let text = '';
  for (let i = 0; i < 40 && !text; i++) { text = await ev(mgr, `document.getElementById('app')?.innerText || ''`).catch(() => ''); if (!text) await sleep(250); }
  check('manager.html renders under the new CSP', /Create Your Vault|إنشاء خزنتك/.test(text), text.slice(0, 40).replace(/\n/g, ' '));
  const cssOk = await ev(mgr, `getComputedStyle(document.body).backgroundColor`);
  check('app.css applies (style-src self)', cssOk !== 'rgba(0, 0, 0, 0)', cssOk);
  const send = (m) => ev(mgr, `chrome.runtime.sendMessage(${JSON.stringify(m)})`);
  check('weak master refused by background', !(await send({ type: 'app:setup', password: 'SummerTime1!' })).ok);
  check('vault created', (await send({ type: 'app:setup', password: MASTER })).ok);
  await send({ type: 'app:save', entry: { name: 'local', url: SITE, username: 'me@example.com', password: 'REAL-SECRET-1' } });
  const entries = (await send({ type: 'app:list' })).entries;
  const accId = entries[0].id;
  check('list never carries passwords', entries[0].password === undefined);
  const disk = await ev(mgr, `chrome.storage.local.get(null).then(JSON.stringify)`);
  check('nothing readable on disk', !disk.includes('REAL-SECRET-1') && !disk.includes('me@example.com'));
  const mgrTab = await ev(mgr, `chrome.tabs.getCurrent().then(t => t.id)`);

  // popup-style fill: the extension page sends only the id to a tab
  const fillVia = async (page, origin) => ev(mgr, `(async () => {
      const tabs = await chrome.tabs.query({});
      const t = tabs.filter(x => x.id !== ${mgrTab}).pop();
      try { return await chrome.tabs.sendMessage(t.id, { type: 'fill', origin: ${JSON.stringify(origin)}, id: ${JSON.stringify(accId)} }, { frameId: 0 }); }
      catch (e) { return { ok: false, reason: String(e.message) }; } })()`);

  // ---- 1. normal page: popup fill works ----
  let pg = await open(SITE + '/login');
  let r = await fillVia(pg, SITE);
  check('popup fill works on the right site (window.origin in the isolated world)', r?.ok === true && (await ev(pg, `document.getElementById('pw').value`)) === 'REAL-SECRET-1', JSON.stringify(r));
  pg.close();

  // ---- 2. sandboxed document on the same site ----
  pg = await open(SITE + '/sandbox');
  r = await fillVia(pg, SITE);
  check('sandboxed document gets nothing from the popup fill', (await ev(pg, `document.getElementById('pw').value`)) === '', JSON.stringify(r));
  pg.close();

  // ---- 3. another host (127.0.0.1 vs localhost), lying about its origin ----
  pg = await open(`http://127.0.0.1:${port}/login`);
  r = await fillVia(pg, SITE);
  check('another site gets nothing even if the popup names the wrong origin', (await ev(pg, `document.getElementById('pw').value`)) === '', JSON.stringify(r));
  r = await fillVia(pg, `http://127.0.0.1:${port}`);
  check('another site gets nothing from the background either', (await ev(pg, `document.getElementById('pw').value`)) === '', JSON.stringify(r));
  pg.close();

  // ---- 4. form posting to another site ----
  pg = await open(SITE + '/evilform');
  r = await fillVia(pg, SITE);
  check('form posting to another site is not filled', (await ev(pg, `document.getElementById('pw').value`)) === '' && r?.ok === false, JSON.stringify(r));
  pg.close();

  // ---- 4b. M8: a decoy password field tied to another form, under a white box ----
  pg = await open(SITE + '/m8');
  await ev(pg, `document.getElementById('user').focus()`);
  r = await fillVia(pg, SITE);
  const m8 = await ev(pg, `[document.getElementById('pw').value, document.getElementById('decoy').value]`);
  check('M8: the real field is filled, the decoy of another form stays empty', m8[0] === 'REAL-SECRET-1' && m8[1] === '', JSON.stringify(m8.map((v) => (v ? '(filled)' : '(empty)'))));
  pg.close();

  // ---- 5. in-page menu with real (trusted) clicks ----
  pg = await open(SITE + '/login');
  const box = await ev(pg, `(() => { const r = document.getElementById('pw').getBoundingClientRect(); return [r.left + 20, r.top + r.height / 2]; })()`);
  await click(pg, box[0], box[1]);
  await sleep(300);
  const hostTag = await ev(pg, `[...document.documentElement.children].map(e => e.tagName).find(t => t.startsWith('X-')) || ''`);
  check('menu opens on a real click (random host tag)', !!hostTag, hostTag);
  // the page tries to read the account names out of the menu
  const leak = await ev(pg, `(() => { const h = document.querySelector('${hostTag.toLowerCase()}'); return [h?.shadowRoot, document.body.innerText.includes('me@example.com'), document.documentElement.outerHTML.includes('me@example.com')]; })()`);
  check('page cannot read the menu (closed shadow root)', leak[0] === null && !leak[1] && !leak[2], JSON.stringify(leak));
  // menu item position: just under the field
  const item = [box[0] + 120, box[1] + 87];
  await click(pg, item[0], item[1]); // too early: inside the 500 ms arming window
  await sleep(150);
  check('a click in the first 500 ms is ignored', (await ev(pg, `document.getElementById('pw').value`)) === '');
  await sleep(900);
  await click(pg, item[0], item[1]);
  await sleep(500);
  const val = await ev(pg, `document.getElementById('pw').value`);
  check('a click after arming fills (real background)', val === 'REAL-SECRET-1', `value=${val ? '(filled)' : '(empty)'}`);
  const gone = await ev(pg, `[...document.documentElement.children].some(e => e.tagName.startsWith('X-'))`);
  check('host element removed after the menu closes', gone === false);
  // a script focus (no user gesture) must not open the menu
  await ev(pg, `document.getElementById('user').blur(); document.getElementById('pw').blur(); setTimeout(() => document.getElementById('user').focus(), 0)`);
  await sleep(500);
  check('script focus() does not open the menu', !(await ev(pg, `[...document.documentElement.children].some(e => e.tagName.startsWith('X-'))`)));
  pg.close();

  // ---- 6. locking ----
  await send({ type: 'app:lock' });
  pg = await open(SITE + '/login');
  r = await ev(pg, `1`);
  const st = await send({ type: 'app:status' });
  check('lock: vault reports locked', st.unlocked === false);
  r = await fillVia(pg, SITE);
  check('lock: popup fill refused while locked', r?.ok === false && (await ev(pg, `document.getElementById('pw').value`)) === '', JSON.stringify(r));
  const sess = await ev(mgr, `chrome.storage.session.get(null).then(o => Object.keys(o))`);
  check('lock: no key left in session storage', !sess.includes('sk'), JSON.stringify(sess));
  pg.close();

  // ---- 7. CSP errors reported anywhere in the extension pages ----
  const cspErrors = mgr.events.filter((e) => /Content Security Policy|Refused to/i.test(JSON.stringify(e.params || {})));
  check('no CSP violations on the manager page', cspErrors.length === 0, cspErrors.map((e) => JSON.stringify(e.params).slice(0, 160)).join(' | '));
} catch (e) {
  check('e2e run', false, String(e.stack || e).slice(0, 400));
} finally {
  edge.kill();
  srv.close();
  await sleep(500);
  try { fs.rmSync(prof, { recursive: true, force: true }); } catch {}
  const pass = results.filter(Boolean).length;
  console.log(`\n${pass}/${results.length} passed`);
  process.exit(pass === results.length && results.length > 0 ? 0 : 1);
}
