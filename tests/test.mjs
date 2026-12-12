// Run: node tests/test.mjs
import assert from 'node:assert/strict';
import { createVaultBlob, openVaultBlob, sealVault, exportKey, importKey, decryptJSON, generatePassword } from '../src/crypto.js';
import { csvToEntries, entriesToCSV, parseCSV } from '../src/csv.js';
import { urlMatches, parseUrl } from '../src/match.js';
import { t, setLang, getLang, isRTL, LANGUAGES } from '../src/i18n.js';

let n = 0;
const test = async (name, fn) => { await fn(); n++; console.log('✓', name); };

await test('vault round-trip and wrong password', async () => {
  const vault = { entries: [{ id: '1', name: 'x', url: 'https://a.com', username: 'u', password: 'p€ss "قوي"', notes: '' }] };
  const { key, blob } = await createVaultBlob('correct horse battery', vault, 100000);
  assert.equal(blob.kdf.iterations, 100000);
  assert.ok(!JSON.stringify(blob).includes('p€ss'));
  const opened = await openVaultBlob('correct horse battery', blob);
  assert.deepEqual(opened.vault, vault);
  await assert.rejects(openVaultBlob('wrong password!!', blob), /incorrect|غير صحيحة/i);
  // session key export/import still decrypts
  const k2 = await importKey(await exportKey(key));
  assert.deepEqual(await decryptJSON(k2, blob), vault);
  // re-seal uses a fresh IV
  const b2 = await sealVault(key, blob.kdf, vault);
  assert.notEqual(b2.iv, blob.iv);
  assert.deepEqual((await openVaultBlob('correct horse battery', b2)).vault, vault);
});

await test('tampered ciphertext is rejected', async () => {
  const { blob } = await createVaultBlob('correct horse battery', { entries: [] }, 100000);
  const ct = Buffer.from(blob.ct, 'base64'); ct[0] ^= 1;
  await assert.rejects(openVaultBlob('correct horse battery', { ...blob, ct: ct.toString('base64') }));
});

await test('weak / malformed KDF params are refused', async () => {
  const { blob } = await createVaultBlob('correct horse battery', { entries: [] }, 100000);
  await assert.rejects(openVaultBlob('correct horse battery', { ...blob, kdf: { ...blob.kdf, iterations: 1 } }), /weak|corrupted|ضعيفة/i);
  await assert.rejects(openVaultBlob('correct horse battery', { ...blob, kdf: { ...blob.kdf, salt: Buffer.alloc(128).toString('base64') } }), /weak|corrupted|ضعيفة/i);
  await assert.rejects(openVaultBlob('x', { v: 2 }), /unknown|غير معروفة/i);
});

await test('default KDF is 600k and takes real time', async () => {
  const t = performance.now();
  const { blob } = await createVaultBlob('correct horse battery', { entries: [] });
  assert.equal(blob.kdf.iterations, 600000);
  console.log(`   (600k PBKDF2 took ${Math.round(performance.now() - t)} ms)`);
});

await test('password generator', () => {
  for (let i = 0; i < 200; i++) {
    const p = generatePassword({ length: 16 });
    assert.equal(p.length, 16);
    assert.match(p, /[a-z]/); assert.match(p, /[A-Z]/); assert.match(p, /[2-9]/); assert.match(p, /[!@#$%^&*\-_=+?]/);
  }
  assert.match(generatePassword({ length: 30, upper: false, symbols: false, digits: false }), /^[a-z]{30}$/);
});

await test('CSV: Chrome export with quotes, commas, newlines, BOM, CRLF', () => {
  const csv = '\uFEFFname,url,username,password,note\r\n' +
    'Google,https://accounts.google.com/,me@gmail.com,"pa,ss""word",\r\n' +
    'bank,https://www.bank.com.sa/login,user1,"multi\nline",note here\r\n' +
    'empty,https://x.com,u,,\r\n';
  const r = csvToEntries(csv);
  assert.equal(r.entries.length, 2);
  assert.equal(r.skipped, 1);
  assert.equal(r.entries[0].password, 'pa,ss"word');
  assert.equal(r.entries[1].password, 'multi\nline');
  assert.equal(r.entries[1].notes, 'note here');
});

await test('CSV: Firefox export (no name column)', () => {
  const csv = '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n' +
    '"https://www.github.com","octo","s3cret",,"https://github.com","{a}","1","1","1"\n';
  const [e] = csvToEntries(csv).entries;
  assert.equal(e.name, 'github.com');
  assert.equal(e.username, 'octo');
  assert.equal(e.password, 's3cret');
});

await test('CSV: Bitwarden export skips notes/cards', () => {
  const csv = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n' +
    ',,login,Site,,,0,https://site.com,bob,pw1,\n' +
    ',,note,Secret note,text,,0,,,,\n';
  const r = csvToEntries(csv);
  assert.equal(r.entries.length, 1);
  assert.equal(r.entries[0].username, 'bob');
  assert.equal(r.skipped, 1);
});

await test('CSV: missing password column / empty file', () => {
  assert.ok(csvToEntries('a,b\n1,2').error);
  assert.ok(csvToEntries('').error);
});

await test('CSV export round-trips exactly (incl. leading = and -)', () => {
  const entries = [{ name: 'a, "b"', url: 'https://a.com', username: '=u', password: '-p,"\n', notes: 'n' }];
  const back = csvToEntries(entriesToCSV(entries)).entries[0];
  assert.deepEqual(back, entries[0]);
  assert.equal(parseCSV(entriesToCSV(entries)).length, 2);
  // quotes in the middle of an unquoted field must not swallow the comma
  assert.deepEqual(parseCSV('name,url,password\nMy "Work" Acc,https://a.com,secret')[1], ['My "Work" Acc', 'https://a.com', 'secret']);
});

await test('site matching (phishing protection)', () => {
  const ok = (e, p, o) => assert.equal(urlMatches(e, p, o), true, `${e} should fill on ${p}`);
  const no = (e, p, o) => assert.equal(urlMatches(e, p, o), false, `${e} must NOT fill on ${p}`);
  const SUB = { subdomains: true };
  ok('https://github.com', 'https://github.com/login');
  ok('https://www.github.com/', 'https://github.com/login');
  ok('https://www.github.com/', 'https://www.github.com/login');
  ok('https://github.com', 'https://www.github.com/');
  no('https://facebook.com', 'https://m.facebook.com/'); // subdomains are opt-in per entry
  ok('https://facebook.com', 'https://m.facebook.com/', SUB);
  no('https://www.google.com', 'https://sites.google.com/');
  no('https://www.com', 'https://anything.com/', SUB); // www.com must never become "com"
  no('https://com', 'https://anything.com/', SUB);
  no('http://localhost:3000', 'http://localhost:9999/');
  ok('http://localhost:3000', 'http://localhost:3000/x');
  ok('https://bank.com:443', 'https://bank.com/');
  ok('github.com', 'https://github.com/');
  ok('http://old.example', 'https://old.example/');
  no('https://github.com', 'https://github.com.evil.io/');
  no('https://github.com', 'https://evilgithub.com/');
  no('https://bank.com', 'http://bank.com/');
  no('https://login.bank.com', 'https://bank.com/');
  no('android://abc@com.app', 'https://com.app/');
  no('', 'https://a.com');
  no('javascript:alert(1)', 'https://a.com');
  no('mailto:user@bank.com', 'https://bank.com');
  assert.equal(parseUrl('mailto:user@bank.com'), null);
  assert.equal(parseUrl('localhost:3000')?.port, '3000');
  assert.equal(parseUrl('file:///c:/x'), null);
});

await test('i18n: global locales, RTL/LTR detection, fallback and safe interpolation', () => {
  assert.ok(LANGUAGES.length >= 16);
  assert.equal(setLang('ar'), 'ar');
  assert.equal(isRTL('ar'), true);
  assert.equal(isRTL('ur'), true);
  assert.equal(isRTL('fa'), true);
  assert.equal(isRTL('en'), false);
  assert.equal(isRTL('ja'), false);
  assert.equal(t('errLocked'), 'الخزنة مقفلة');
  assert.equal(setLang('ja'), 'ja');
  assert.equal(t('unlockBtn'), 'ロック解除');
  // unknown locale falls back cleanly to English
  assert.equal(setLang('xx-INVALID'), 'en');
  assert.equal(getLang(), 'en');
  assert.equal(t('errThrottle', { sec: 12 }), 'Too many wrong attempts. Wait 12 seconds');
  // reset to auto
  setLang('auto');
});

console.log(`\n${n} tests passed`);
