// Security regression tests. Run: node tests/security.test.mjs
// Loads the real background.js with a mocked chrome.* API and replays the attacks
// found in SECURITY-AUDIT.md. Every test here failed on version 1.0.0.
import assert from 'node:assert/strict';
import { pathToFileURL, fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MASTER = 'correct horse battery staple';

// ---------- chrome.* mock ----------
const mkArea = (name) => {
  const d = {};
  return {
    d,
    async get(k) {
      if (k == null) return structuredClone(d);
      const o = {};
      for (const x of [].concat(k)) if (x in d) o[x] = structuredClone(d[x]);
      return o;
    },
    async set(o) {
      const changes = {};
      for (const [k, v] of Object.entries(o)) { changes[k] = { oldValue: d[k], newValue: v }; d[k] = structuredClone(v); }
      fire(changes, name);
    },
    async remove(k) {
      const changes = {};
      for (const x of [].concat(k)) if (x in d) { changes[x] = { oldValue: d[x] }; delete d[x]; }
      if (Object.keys(changes).length) fire(changes, name);
    },
    async clear() { for (const k of Object.keys(d)) delete d[k]; },
    async setAccessLevel() {},
  };
};
const changeListeners = [];
const fire = (c, area) => changeListeners.forEach((f) => f(c, area));
let listener;
const alarms = {};
let alarmListener;
globalThis.chrome = {
  runtime: {
    id: 'EXT',
    getURL: (p) => 'chrome-extension://EXT/' + p,
    onMessage: { addListener: (f) => (listener = f) },
    onInstalled: { addListener() {} },
  },
  storage: { local: mkArea('local'), session: mkArea('session'), onChanged: { addListener: (f) => changeListeners.push(f) } },
  alarms: {
    async create(n, o) { alarms[n] = Date.now() + o.delayInMinutes * 60000; },
    async clear(n) { delete alarms[n]; },
    async get(n) { return n in alarms ? { name: n, scheduledTime: alarms[n] } : undefined; },
    onAlarm: { addListener: (f) => (alarmListener = f) },
  },
  idle: { onStateChanged: { addListener() {} } },
  tabs: { onRemoved: { addListener() {} } },
  commands: { onCommand: { addListener() {} } },
};
await import(pathToFileURL(path.join(ROOT, 'background.js')).href);

const call = (msg, sender) => new Promise((res) => listener(msg, { id: 'EXT', ...sender }, res));
const app = (m) => call(m, { url: 'chrome-extension://EXT/manager.html' });
const page = (url, m, tabId = 7) => call(m, { url, origin: new URL(url).origin, tab: { id: tabId }, frameId: 0 });
const list = async () => (await app({ type: 'app:list' })).entries;

let n = 0;
const test = async (name, fn) => { await fn(); n++; console.log('✓', name); };

let r = await app({ type: 'app:setup', password: MASTER });
assert.ok(r.ok, r.error);
r = await app({ type: 'app:save', entry: { name: 'Google', url: 'https://www.google.com', username: 'victim@gmail.com', password: 'REAL-PASSWORD' } });
assert.ok(r.ok, r.error);
const googleId = (await list())[0].id;

await test('H-01: app:list never ships passwords or notes; secrets come one at a time and only while unlocked', async () => {
  const entries = await list();
  assert.equal(entries[0].password, undefined);
  assert.equal(entries[0].notes, undefined);
  const s = await app({ type: 'app:getSecret', id: googleId });
  assert.equal(s.password, 'REAL-PASSWORD');
  await app({ type: 'app:lock' });
  const locked = await app({ type: 'app:getSecret', id: googleId });
  assert.equal(locked.ok, false);
  assert.ok((await app({ type: 'app:unlock', password: MASTER })).ok);
});

await test('H-01: unencrypted CSV export requires the master password', async () => {
  assert.equal((await app({ type: 'app:exportCSV', password: 'wrong wrong wrong' })).ok, false);
  const ok = await app({ type: 'app:exportCSV', password: MASTER });
  assert.ok(ok.ok, ok.error);
  assert.equal(ok.entries[0].password, 'REAL-PASSWORD');
});

await test('H1/H-03: user-content subdomains (sites.google.com) do not get google.com logins', async () => {
  const m = await page('https://sites.google.com/view/evil', { type: 'page:matches' });
  assert.equal(m.items.length, 0);
  const c = await page('https://sites.google.com/view/evil', { type: 'page:credential', id: googleId });
  assert.equal(c.ok, false);
  // the saved host itself, with or without www, still works
  assert.equal((await page('https://www.google.com/', { type: 'page:matches' })).items.length, 1);
  assert.equal((await page('https://google.com/', { type: 'page:matches' })).items.length, 1);
});

await test('H2: a subdomain cannot overwrite the parent-domain password; it becomes a new entry', async () => {
  await page('https://evil.google.com/x', { type: 'page:capture', username: 'victim@gmail.com', password: 'ATTACKER-SET' });
  const p = await page('https://evil.google.com/x', { type: 'page:pending' });
  assert.equal(p.pending.kind, 'new');
  await page('https://evil.google.com/x', { type: 'page:resolve', action: 'save' });
  assert.equal((await app({ type: 'app:getSecret', id: googleId })).password, 'REAL-PASSWORD');
  const evil = (await list()).find((e) => e.url === 'https://evil.google.com');
  assert.ok(evil, 'saved as its own entry');
  await app({ type: 'app:delete', id: evil.id });
});

await test('H2: a real update keeps the previous password in history', async () => {
  await page('https://www.google.com/login', { type: 'page:capture', username: 'victim@gmail.com', password: 'NEW-PASSWORD' });
  assert.equal((await page('https://www.google.com/login', { type: 'page:pending' })).pending.kind, 'update');
  await page('https://www.google.com/login', { type: 'page:resolve', action: 'save' });
  const s = await app({ type: 'app:getSecret', id: googleId });
  assert.equal(s.password, 'NEW-PASSWORD');
  assert.equal(s.history.at(-1).password, 'REAL-PASSWORD');
});

await test('M1/H-04: a website cannot push back the auto-lock timer', async () => {
  alarms.autolock = Date.now() + 1000;
  const before = alarms.autolock;
  await page('https://anything.example/', { type: 'page:matches' });
  await page('https://www.google.com/', { type: 'page:matches' });
  assert.equal(alarms.autolock, before);
});

await test('M2: one failed write does not poison later saves, and memory never runs ahead of disk', async () => {
  const realSet = chrome.storage.local.set;
  let failOnce = true;
  chrome.storage.local.set = async function (o) {
    if ('vault' in o && failOnce) { failOnce = false; throw new Error('QUOTA_BYTES quota exceeded'); }
    return realSet.call(this, o);
  };
  const a = await app({ type: 'app:save', entry: { name: 'a', url: 'https://a.com', username: 'a', password: 'a' } });
  assert.equal(a.ok, false);
  assert.ok(!(await list()).some((e) => e.name === 'a'), 'failed save must not linger in memory');
  const b = await app({ type: 'app:save', entry: { name: 'b', url: 'https://b.com', username: 'b', password: 'b' } });
  assert.ok(b.ok, b.error);
  chrome.storage.local.set = realSet;
  await app({ type: 'app:lock' });
  await app({ type: 'app:unlock', password: MASTER });
  assert.ok((await list()).some((e) => e.name === 'b'), 'entry survived lock/unlock');
});

await test('M3: edits made while the master password is being changed are not lost', async () => {
  const NEXT = 'another long passphrase for tests';
  const change = app({ type: 'app:changePassword', current: MASTER, next: NEXT });
  const edit = app({ type: 'app:save', entry: { name: 'during-change', url: 'https://c.com', username: 'c', password: 'c' } });
  const [cr, er] = await Promise.all([change, edit]);
  assert.ok(cr.ok, cr.error);
  assert.ok(er.ok, er.error);
  await app({ type: 'app:lock' });
  assert.ok((await app({ type: 'app:unlock', password: NEXT })).ok);
  assert.ok((await list()).some((e) => e.name === 'during-change'));
  assert.ok((await app({ type: 'app:changePassword', current: NEXT, next: MASTER })).ok);
});

await test('L1: backup files with absurd KDF iterations are refused immediately', async () => {
  const evil = { v: 1, kdf: { name: 'PBKDF2-SHA256', iterations: 2_000_000_000, salt: 'AAAAAAAAAAAAAAAAAAAAAA==' }, iv: 'AAAAAAAAAAAAAAAA', ct: 'AAAA' };
  const t = performance.now();
  const res = await app({ type: 'app:importBackup', blob: evil, password: 'x' });
  assert.equal(res.ok, false);
  assert.ok(performance.now() - t < 1000);
});

await test('M-04: weak master passwords are refused by the background too', async () => {
  for (const pw of ['            ', 'aaaaaaaaaaaa', 'Password123!', 'qwertyuiop12', '123456789012']) {
    const res = await app({ type: 'app:changePassword', current: MASTER, next: pw });
    assert.equal(res.ok, false, `accepted weak password ${JSON.stringify(pw)}`);
  }
});

await test('M-01: sandboxed (opaque-origin) documents get nothing', async () => {
  const res = await call({ type: 'page:matches' }, { url: 'https://www.google.com/upload/x.html', origin: 'null', tab: { id: 9 }, frameId: 0 });
  assert.equal(res.ok, false);
});

await test('L4: locking clears captured plaintext logins from memory', async () => {
  await page('https://b.com/', { type: 'page:capture', username: 'b', password: 'typed-secret' }, 11);
  await app({ type: 'app:lock' });
  assert.ok(!Object.keys(chrome.storage.session.d).some((k) => k.startsWith('pending_')));
  await app({ type: 'app:unlock', password: MASTER });
});

await test('1.1.0 review: locking during a master-password change keeps the vault locked', async () => {
  const NEXT = 'another long passphrase for tests';
  const change = app({ type: 'app:changePassword', current: MASTER, next: NEXT });
  await new Promise((r) => setTimeout(r, 20)); // inside the slow key derivation
  const before = (await list()).length;
  await app({ type: 'app:lock' });
  const cr = await change;
  assert.equal(cr.ok, false, 'change must abort when the vault locks mid-way');
  assert.equal(chrome.storage.session.d.sk, undefined, 'session key was written back after lock');
  assert.equal((await app({ type: 'app:status' })).unlocked, false);
  assert.ok((await app({ type: 'app:unlock', password: MASTER })).ok, 'old password still opens the vault');
  assert.equal((await list()).length, before, 'no entries lost');
});

await test('1.1.0 review: a plain-http page cannot update a password saved on https', async () => {
  await page('http://www.google.com/login', { type: 'page:capture', username: 'victim@gmail.com', password: 'FROM-HTTP' });
  assert.equal((await page('http://www.google.com/login', { type: 'page:pending' })).pending.kind, 'new');
  await page('http://www.google.com/login', { type: 'page:resolve', action: 'save' });
  assert.equal((await app({ type: 'app:getSecret', id: googleId })).password, 'NEW-PASSWORD');
  for (const e of (await list()).filter((x) => x.url.startsWith('http://'))) await app({ type: 'app:delete', id: e.id });
});

await test('1.1.0 review: Arabic keyboard rows and common Arabic words are weak master passwords', async () => {
  for (const pw of ['ضصثقفغعهخحجد', 'كلمةالمرور12', 'ابتثجحخدذرزس']) {
    const res = await app({ type: 'app:changePassword', current: MASTER, next: pw });
    assert.equal(res.ok, false, `accepted weak password ${pw}`);
  }
});

// ---------- 1.3.0: findings of SECURITY-AUDIT-v1.2.1.md and the second review ----------
const { assessMaster, suggestPassphrase } = await import(pathToFileURL(path.join(ROOT, 'src/strength.js')).href);
const { generatePassphrase } = await import(pathToFileURL(path.join(ROOT, 'src/crypto.js')).href);
// (older versions kept the counter in session storage: reset and count both, so a test cannot pass by accident)
const resetThrottle = async () => {
  await chrome.storage.local.set({ fails: 0, lastFail: 0 });
  await chrome.storage.session.set({ fails: 0, lastFail: 0 });
};
const failsSoFar = () => (chrome.storage.local.d.fails || 0) + (chrome.storage.session.d.fails || 0);
const ensureUnlocked = async () => {
  if (!(await app({ type: 'app:status' })).unlocked) assert.ok((await app({ type: 'app:unlock', password: MASTER })).ok);
};

await test('1.3.0 lock race: locking while the key is being derived keeps the vault locked', async () => {
  await app({ type: 'app:lock' });
  const unlocking = app({ type: 'app:unlock', password: MASTER });
  await new Promise((r) => setTimeout(r, 20)); // inside PBKDF2 (Win+L, auto-lock, lock button)
  await app({ type: 'app:lock' });
  const r = await unlocking;
  assert.equal(r.ok, false, 'unlock must not complete after a lock');
  assert.equal(chrome.storage.session.d.sk, undefined, 'session key written after lock');
  assert.equal((await app({ type: 'app:status' })).unlocked, false);
  assert.ok((await app({ type: 'app:unlock', password: MASTER })).ok);
});

await test('1.3.0 lockAt: a late auto-lock alarm (after sleep) does not leave the vault open or get extended', async () => {
  await chrome.storage.session.set({ lockAt: Date.now() - 1000 }); // deadline passed, alarm not fired yet
  const st = await app({ type: 'app:status' });
  assert.equal(st.unlocked, false, 'opening the popup must not renew an expired session');
  assert.equal(chrome.storage.session.d.sk, undefined);
  assert.ok((await app({ type: 'app:unlock', password: MASTER })).ok);
  assert.ok(chrome.storage.session.d.lockAt > Date.now(), 'a fresh deadline is set on use');
});

await test('1.3.0 throttle: wrong-password count survives a browser restart', async () => {
  await app({ type: 'app:lock' });
  for (let i = 0; i < 5; i++) await app({ type: 'app:unlock', password: 'wrong wrong wrong ' + i });
  await chrome.storage.session.clear(); // browser restart wipes session storage
  const r = await app({ type: 'app:unlock', password: MASTER });
  assert.equal(r.ok, false);
  assert.match(r.error, /wait|انتظر/i);
  await resetThrottle();
  assert.ok((await app({ type: 'app:unlock', password: MASTER })).ok);
});

await test('1.3.0 throttle: parallel CSV-export guesses cannot all slip past it', async () => {
  await resetThrottle();
  await ensureUnlocked();
  const tries = await Promise.all(Array.from({ length: 10 }, (_, i) => app({ type: 'app:exportCSV', password: 'guess guess ' + i })));
  assert.ok(tries.every((t) => !t.ok));
  assert.ok(failsSoFar() >= 1 && failsSoFar() <= 5, `${failsSoFar()} guesses were actually tried`);
  await resetThrottle();
});

await test('1.3.0 pending: another site in the same tab neither sees nor resolves a pending login', async () => {
  const bank = 'https://bank.example/login', evil = 'https://evil.example/';
  await page(bank, { type: 'page:capture', username: 'me', password: 'bank-secret' }, 21);
  assert.equal((await page(evil, { type: 'page:pending' }, 21)).pending, null, 'shown on another site');
  await page(evil, { type: 'page:resolve', action: 'save' }, 21);
  assert.ok(!(await list()).some((e) => e.url === 'https://bank.example'), 'saved from another site');
  assert.equal((await page(bank, { type: 'page:pending' }, 21)).pending.kind, 'new', 'still pending for its own site');
  await page(bank, { type: 'page:resolve', action: 'dismiss' }, 21);
});

await test('1.3.0 pending: "never for this site" needs an open vault and locked capture stores no password', async () => {
  await app({ type: 'app:lock' });
  await page('https://shop.example/', { type: 'page:capture', username: 'me', password: 'x-secret' }, 22);
  assert.equal(chrome.storage.session.d.pending_22?.password, undefined, 'plaintext password stored while vault locked');
  assert.equal((await page('https://shop.example/', { type: 'page:pending' }, 22)).pending?.kind, 'locked');
  const r = await page('https://shop.example/', { type: 'page:resolve', action: 'never' }, 22);
  assert.equal(r.ok, false);
  assert.ok(!(chrome.storage.local.d.settings?.neverSave || []).includes('shop.example'));
  assert.ok((await app({ type: 'app:unlock', password: MASTER })).ok);
});

await test('1.3.0 status: app:status does not extend the auto-lock deadline', async () => {
  await ensureUnlocked();
  const future = Date.now() + 5000;
  await chrome.storage.session.set({ lockAt: future });
  assert.equal((await app({ type: 'app:status' })).unlocked, true);
  assert.equal(chrome.storage.session.d.lockAt, future);
});

await test('1.3.0 credential scope: only subdomain entries widen where a form may post', async () => {
  await app({ type: 'app:save', entry: { name: 'sub', url: 'https://corp.example', username: 'u', password: 'p', subdomains: true } });
  const sub = (await list()).find((e) => e.url === 'https://corp.example');
  const c = await page('https://login.corp.example/', { type: 'page:credential', id: sub.id });
  assert.equal(c.scope, 'corp.example');
  assert.equal((await page('https://www.google.com/', { type: 'page:credential', id: googleId })).scope, null);
  await app({ type: 'app:delete', id: sub.id });
});

await test('1.3.0 settings: a non-number cannot switch the auto-lock off', async () => {
  await ensureUnlocked();
  for (const v of [null, '', false, '0']) {
    assert.ok((await app({ type: 'app:setSettings', settings: { autoLockMinutes: v } })).ok);
    assert.equal((await app({ type: 'app:status' })).settings.autoLockMinutes, 15, `value ${JSON.stringify(v)}`);
  }
});

await test('1.4.0 i18n security: settings.lang enforces strict allowlist and global keyboard walks are refused', async () => {
  await ensureUnlocked();
  for (const bad of ['../../etc/passwd', '<script>', 'xx', null, 123, '__proto__']) {
    assert.ok((await app({ type: 'app:setSettings', settings: { lang: bad } })).ok);
    assert.equal((await app({ type: 'app:status' })).settings.lang, 'auto', `accepted invalid lang ${JSON.stringify(bad)}`);
  }
  assert.ok((await app({ type: 'app:setSettings', settings: { lang: 'ja' } })).ok);
  assert.equal((await app({ type: 'app:status' })).settings.lang, 'ja');
  assert.equal((await page('https://www.google.com/', { type: 'page:matches' })).lang, 'ja');
  assert.ok((await app({ type: 'app:setSettings', settings: { lang: 'auto' } })).ok);
  // Russian keyboard rows & column walks refused
  for (const pw of ['йцукенгшщзхъ', '1йфя2цыч3увс4кам', 'пароль123456!']) {
    assert.equal(assessMaster(pw).ok, false, `accepted weak global password ${pw}`);
  }
});

await test('1.3.0 strength: common-pattern master passwords are refused, passphrases accepted', async () => {
  for (const pw of ['SummerTime1!', 'Abdullah2025!', 'MyHiddenCode1!', 'KSA_Riyadh99!', 'السلام عليكم ورحمة الله', 'correct horse battery', 'p@ssw0rd!Gh7k2',
    // 1.3.1: a repeated word, an alternating pattern, leet spellings
    'orange orange orange orange', 'qwerty qwerty qwerty qwerty', '!@!@!@!@!@!@a1b2', 'abcabcabcabcabc', 'P@$$w0rd_KSA!', 'S3cr3t!P@ss#99',
    // 1.3.2 (M10): walks down the columns and diagonals of the keyboard, English and Arabic, and a doubled alphabet
    '1qaz2wsx3edc4rfv', '!QAZ@WSX#EDC$RFV', '1q2w3e4r5t6y7u8i', 'qazwsxedcrfvtgb', 'AaBbCcDdEeFfGgHh', 'ضشئصسءثيؤقبر12']) {
    assert.equal(assessMaster(pw).ok, false, `accepted ${pw}`);
    assert.equal((await app({ type: 'app:changePassword', current: MASTER, next: pw })).ok, false, `background accepted ${pw}`);
  }
  for (const pw of [MASTER, 'another long passphrase for tests', 'قلم شجرة سحابة نافذة بحر', 'xK9#qZ2!mP4$wL7&', 'Gq8#vN2@kL5!pR7%', 'Tr0ub4dor&3xyz-plus-more']) {
    assert.ok(assessMaster(pw).ok, `refused ${pw}`);
  }
  for (let i = 0; i < 2000; i++) {
    const p = suggestPassphrase(generatePassphrase);
    assert.match(p, /^([bdfghjklmnprstvz][aeiou]){3}(-([bdfghjklmnprstvz][aeiou]){3}){3}-\d\d$/);
    assert.ok(assessMaster(p).ok, `generated passphrase refused: ${p}`);
  }
});

await test('1.3.0 pending cleanup: a login captured after the cleanup alarm was set is still wiped on time', async () => {
  await ensureUnlocked();
  delete alarms['pending-gc'];
  await page('https://one.example/', { type: 'page:capture', username: 'a', password: 'old-secret' }, 31);
  await page('https://two.example/', { type: 'page:capture', username: 'b', password: 'new-secret' }, 32);
  chrome.storage.session.d.pending_31.time = Date.now() - 4 * 60000; // expired
  // the alarm fires (Chrome removes a one-shot alarm when it fires)
  delete alarms['pending-gc'];
  await alarmListener({ name: 'pending-gc' });
  assert.equal(chrome.storage.session.d.pending_31, undefined, 'expired login not wiped');
  assert.ok(chrome.storage.session.d.pending_32, 'fresh login wiped too early');
  assert.ok(alarms['pending-gc'] > Date.now(), 'no cleanup scheduled for the login still waiting');
  await chrome.storage.session.remove(['pending_32']);
});

await test('1.3.1 pending cleanup: the EARLIEST waiting login decides when the alarm comes back', async () => {
  await ensureUnlocked();
  await page('https://three.example/', { type: 'page:capture', username: 'c', password: 's3' }, 33);
  await page('https://four.example/', { type: 'page:capture', username: 'd', password: 's4' }, 34);
  chrome.storage.session.d.pending_33.time = Date.now() - 2 * 60000; // expires in ~1 min
  // pending_34 is fresh: expires in ~3 min
  delete alarms['pending-gc'];
  await alarmListener({ name: 'pending-gc' });
  const inMin = (alarms['pending-gc'] - Date.now()) / 60000;
  assert.ok(inMin < 1.5, `next cleanup in ${inMin.toFixed(2)} min: the older login would outlive its 3 minutes`);
  await chrome.storage.session.remove(['pending_33', 'pending_34']);
});

console.log(`\n${n} security tests passed`);
process.exit(0);
