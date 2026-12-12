// Real-browser regression tests for content.js (form targets, DOM clobbering, hidden fields,
// popup fill by id, and CSP sandbox isolation). Run: node tests/browser.test.mjs
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css' };

const CANDIDATES = [
  process.env.CHROME_PATH,
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].filter(Boolean);

const BROWSER = CANDIDATES.find((p) => fs.existsSync(p));
if (!BROWSER) {
  console.error('No Chrome/Edge/Chromium binary found. Set CHROME_PATH and retry.');
  process.exit(1);
}

const srv = http.createServer((req, res) => {
  const urlPath = new URL(req.url, 'http://localhost').pathname;
  if (urlPath === '/__sandbox_test') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': 'sandbox allow-scripts',
    });
    const contentJs = fs.readFileSync(path.join(ROOT, 'content.js'), 'utf8');
    res.end(`<!DOCTYPE html><html><body>
      <form><input id="pw" type="password"></form>
      <pre id="out">pending</pre>
      <script>
        window.called = false;
        window.chrome = { runtime: { id: 'EXT', sendMessage() { window.called = true; }, onMessage: { addListener(f) { window.extListener = f; } } } };
      </script>
      <script>${contentJs.replace(/<\/script>/gi, '<\\/script>')}</script>
      <script>
        const ok = window.origin === 'null' && !window.extListener && !window.called;
        document.getElementById('out').textContent = (ok ? 'PASS' : 'FAIL') + ' sandboxed doc origin=' + window.origin + ' listener=' + Boolean(window.extListener) + ' called=' + window.called;
      </script>
    </body></html>`);
    return;
  }
  const filePath = path.resolve(ROOT, '.' + urlPath);
  if (!filePath.startsWith(ROOT) || !fs.existsSync(filePath)) { res.writeHead(404); res.end('not found'); return; }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
});

await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;
const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'khaznati-test-'));

const dumpOut = async (url) => {
  const args = [
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    ...(process.env.CI ? ['--no-sandbox'] : []),
    `--user-data-dir=${profileDir}`,
    '--dump-dom',
    '--virtual-time-budget=3000',
    url,
  ];
  const { stdout } = await execFileAsync(BROWSER, args, { encoding: 'utf8', timeout: 20000 });
  const m = /<pre[^>]*id="out"[^>]*>([\s\S]*?)<\/pre>/i.exec(stdout);
  assert.ok(m, `Missing #out in ${url}`);
  return m[1].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').trim();
};

try {
  const mainOut = await dumpOut(`http://localhost:${port}/tests/content.browser.html`);
  console.log(mainOut);
  assert.ok(!mainOut.includes('FAIL'), 'One or more content.browser.html tests failed');

  const sandboxOut = await dumpOut(`http://localhost:${port}/__sandbox_test`);
  console.log('\n' + sandboxOut);
  assert.ok(sandboxOut.startsWith('PASS'), 'Sandbox CSP isolation test failed');
  console.log('\nAll browser security tests passed');
} finally {
  srv.close();
  fs.rmSync(profileDir, { recursive: true, force: true });
}
