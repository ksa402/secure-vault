// Vault cryptography: PBKDF2-SHA256 (600,000 iterations, same default as Bitwarden)
// derives a 256-bit AES-GCM key from the master password. Every encryption uses a
// fresh random 96-bit IV; GCM's auth tag detects a wrong password or tampering.

const te = new TextEncoder();
const td = new TextDecoder();

export const KDF_ITERATIONS = 600000;
// a backup file chooses its own iteration count: refuse anything that would freeze the browser
export const KDF_MAX_ITERATIONS = 10000000;

export const b64 = {
  enc(buf) {
    const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
    return btoa(s);
  },
  dec(str) {
    const s = atob(str);
    const b = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    return b;
  },
};

export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export async function deriveKey(password, salt, iterations = KDF_ITERATIONS) {
  const base = await crypto.subtle.importKey('raw', te.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  // extractable so the key can live in chrome.storage.session (memory only) between service-worker restarts
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function exportKey(key) {
  return b64.enc(await crypto.subtle.exportKey('raw', key));
}

export async function importKey(str) {
  // the restored session key is never exported again
  return crypto.subtle.importKey('raw', b64.dec(str), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export async function encryptJSON(key, obj) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj)));
  return { iv: b64.enc(iv), ct: b64.enc(ct) };
}

export async function decryptJSON(key, { iv, ct }) {
  const ivBytes = b64.dec(iv);
  if (ivBytes.length !== 12) throw new Error('bad iv');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivBytes, tagLength: 128 }, key, b64.dec(ct));
  return JSON.parse(td.decode(pt));
}

// A stored vault blob: { v, kdf: { name, iterations, salt }, iv, ct }
export async function createVaultBlob(password, vault, iterations = KDF_ITERATIONS) {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt, iterations);
  const enc = await encryptJSON(key, vault);
  return { key, blob: { v: 1, kdf: { name: 'PBKDF2-SHA256', iterations, salt: b64.enc(salt) }, ...enc } };
}

export async function sealVault(key, kdf, vault) {
  return { v: 1, kdf, ...(await encryptJSON(key, vault)) };
}

export async function openVaultBlob(password, blob) {
  if (!blob || blob.v !== 1 || !blob.kdf || blob.kdf.name !== 'PBKDF2-SHA256') throw new Error('صيغة الخزنة غير معروفة');
  const iterations = Number(blob.kdf.iterations);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > KDF_MAX_ITERATIONS) throw new Error('إعدادات التشفير في الملف ضعيفة أو تالفة');
  let salt;
  try { salt = b64.dec(String(blob.kdf.salt)); } catch { salt = new Uint8Array(0); }
  if (salt.length < 16 || salt.length > 64) throw new Error('إعدادات التشفير في الملف ضعيفة أو تالفة');
  const key = await deriveKey(password, salt, iterations);
  let vault;
  try {
    vault = await decryptJSON(key, blob);
  } catch {
    throw new Error('كلمة المرور الرئيسية غير صحيحة');
  }
  return { key, vault };
}

// uniform random pick: rejection sampling, no modulo bias
function pickFrom(chars) {
  const limit = 256 - (256 % chars.length);
  for (;;) {
    const [x] = crypto.getRandomValues(new Uint8Array(1));
    if (x < limit) return chars[x % chars.length];
  }
}

// A master passphrase that is easy to say and write down: 4 made-up words of 3 syllables
// (consonant + vowel, 16 x 5 = 80 syllables, 6.3 bits each) and a 2-digit number:
// 12 x log2(80) + log2(100) = 82.5 bits of real randomness, e.g. "bazomi-tufera-kelopu-vinasu-47".
export const PASSPHRASE_BITS = 12 * Math.log2(80) + Math.log2(100);
export function generatePassphrase() {
  const C = 'bdfghjklmnprstvz', V = 'aeiou';
  const word = () => Array.from({ length: 3 }, () => pickFrom(C) + pickFrom(V)).join('');
  const words = Array.from({ length: 4 }, word);
  return [...words, pickFrom('0123456789') + pickFrom('0123456789')].join('-');
}

export function generatePassword({ length = 20, lower = true, upper = true, digits = true, symbols = true } = {}) {
  length = Number(length);
  if (!Number.isInteger(length) || length < 4 || length > 128) length = 20; // NaN would loop forever
  const sets = [];
  if (lower) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (upper) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (digits) sets.push('23456789');
  if (symbols) sets.push('!@#$%^&*-_=+?');
  if (!sets.length) sets.push('abcdefghijkmnopqrstuvwxyz');
  const all = sets.join('');
  const pick = pickFrom;
  for (;;) {
    let out = '';
    for (let i = 0; i < length; i++) out += pick(all);
    // make sure every chosen class appears (when the length allows it)
    if (length < sets.length || sets.every((s) => [...out].some((c) => s.includes(c)))) return out;
  }
}
