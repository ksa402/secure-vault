// Service worker: the only place that holds the vault key and the decrypted vault.
//
// Storage layout
//   chrome.storage.local   vault    -> encrypted blob only (never plaintext)
//                          settings -> auto-lock options, "never save" sites (no secrets)
//   chrome.storage.session sk       -> AES key while unlocked (RAM only, cleared when the browser closes,
//                                      not readable by content scripts)
//                          pending_<tabId> -> a login waiting for "save?" (RAM only, cleared on lock)
//
// Content scripts (web pages) can only: list usernames that match THEIR OWN url,
// fetch one credential that matches THEIR OWN url, and report a submitted login.
// The page url is always taken from Chrome (sender.url), never from the message.
// Nothing a web page sends can extend the auto-lock timer.
//
// Every change to the vault goes through mutate(): changes are serialized, made on a copy,
// written to disk, and only then become the in-memory vault. A failed write changes nothing.

import { createVaultBlob, openVaultBlob, sealVault, exportKey, importKey, decryptJSON } from './src/crypto.js';
import { urlMatches, sameSite, parseUrl, hostOf } from './src/match.js';
import { assessMaster } from './src/strength.js';
import { t, setLang, getLang, VALID_LANGS } from './src/i18n.js';

const DEFAULT_SETTINGS = { autoLockMinutes: 15, lockOnSystemLock: true, neverSave: [], lang: 'auto' };
const PENDING_TTL = 3 * 60 * 1000;
const HISTORY_MAX = 10;

let mem = { key: null, vault: null, kdf: null };
// bumped by every lock(): work that started before a lock checks it before it writes a key back
let lockGen = 0;

chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

// ---------- helpers ----------
const now = () => Date.now();
const newId = () => crypto.randomUUID();

async function getBlob() {
  return (await chrome.storage.local.get('vault')).vault || null;
}

async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  const merged = { ...DEFAULT_SETTINGS, ...(settings || {}) };
  setLang(merged.lang);
  return merged;
}

// write the session key only if no lock happened since `gen`; a lock that lands while the write
// is in flight is caught by the second check
async function setKeyInSession(key, gen) {
  const sk = await exportKey(key);
  if (gen !== lockGen) return false;
  await chrome.storage.session.set({ sk });
  if (gen !== lockGen) { await chrome.storage.session.remove('sk'); return false; }
  return true;
}

async function isUnlocked() {
  // the auto-lock deadline is checked here too: after sleep or hibernation the alarm can come late
  const { lockAt } = await chrome.storage.session.get('lockAt');
  if (lockAt && now() >= lockAt) { await lock(); return false; }
  if (mem.key && mem.vault) return true;
  const gen = lockGen;
  const { sk } = await chrome.storage.session.get('sk');
  if (!sk) return false;
  const blob = await getBlob();
  if (!blob || blob.v !== 1 || blob.kdf?.name !== 'PBKDF2-SHA256') { await lock(); return false; }
  try {
    const key = await importKey(sk);
    const vault = await decryptJSON(key, blob);
    if (gen !== lockGen) return false; // locked while we were restoring
    mem = { key, vault, kdf: blob.kdf };
    return true;
  } catch {
    await lock();
    return false;
  }
}

async function requireUnlocked() {
  if (!(await isUnlocked())) throw new Error(t('errLocked'));
}

async function lock() {
  lockGen++;
  mem = { key: null, vault: null, kdf: null };
  const all = await chrome.storage.session.get(null);
  await chrome.storage.session.remove(['sk', 'lockAt', ...Object.keys(all).filter((k) => k.startsWith('pending_'))]);
  await chrome.alarms.clear('autolock');
  // a password copied from the vault does not outlive the lock (only if we copied something)
  if (all.clipArmed) await toOffscreen({ type: 'clip:clearNow' }).catch(() => {});
}

// ---------- clipboard clearing (offscreen document) ----------
const CLIP_MS = 30000;
async function toOffscreen(msg) {
  if (!chrome.offscreen) return;
  if (!(await chrome.offscreen.hasDocument())) {
    await chrome.offscreen.createDocument({
      url: 'offscreen.html',
      reasons: ['CLIPBOARD'],
      justification: 'Clear copied passwords from the clipboard after 30 seconds',
    }).catch((e) => { if (!/single offscreen/i.test(String(e?.message))) throw e; });
  }
  return chrome.runtime.sendMessage({ ...msg, target: 'offscreen' });
}

async function scheduleAutoLock() {
  const { autoLockMinutes } = await getSettings();
  if (autoLockMinutes > 0) {
    await chrome.storage.session.set({ lockAt: now() + autoLockMinutes * 60000 });
    await chrome.alarms.create('autolock', { delayInMinutes: autoLockMinutes });
  } else {
    await chrome.storage.session.remove('lockAt');
    await chrome.alarms.clear('autolock');
  }
}

// run vault operations one at a time; a failure never blocks the ones after it
let queue = Promise.resolve();
function exclusive(fn) {
  const p = queue.then(fn);
  queue = p.catch(() => {});
  return p;
}

// change the vault safely: work on a copy, write it, then adopt it
function mutate(fn) {
  return exclusive(async () => {
    await requireUnlocked();
    const m = mem;
    const draft = structuredClone(m.vault);
    const result = await fn(draft);
    await chrome.storage.local.set({ vault: await sealVault(m.key, m.kdf, draft) });
    if (mem === m) m.vault = draft;
    return result;
  });
}

function cleanEntry(e) {
  const s = (v, max) => String(v ?? '').slice(0, max);
  return {
    name: s(e.name, 200).trim() || hostOf(e.url) || t('unnamed'),
    url: s(e.url, 2000).trim(),
    username: s(e.username, 500),
    password: s(e.password, 2000),
    notes: s(e.notes, 10000),
    subdomains: e.subdomains === true,
  };
}

// what the UI list gets: never passwords, notes or history
const publicEntry = (e) => ({ id: e.id, name: e.name, url: e.url, username: e.username, subdomains: !!e.subdomains, created: e.created, updated: e.updated });

function setPassword(e, password) {
  if (e.password === password) return;
  if (e.password) e.history = [...(e.history || []), { password: e.password, changed: now() }].slice(-HISTORY_MAX);
  e.password = password;
  e.updated = now();
}

const entriesForUrl = (vault, url) => vault.entries.filter((e) => urlMatches(e.url, url, { subdomains: e.subdomains }));
// the entries a login on this page may UPDATE: same host and port exactly, never a parent domain
const sameSiteEntries = (vault, url, username) => vault.entries.filter((e) => sameSite(e.url, url) && e.username === username);

const dupKey = (e) => {
  const u = parseUrl(e.url);
  return `${u ? u.host + ':' + u.port : e.url}\u0000${e.username}\u0000${e.password}`;
};

function addEntries(vault, list) {
  const seen = new Set(vault.entries.map(dupKey));
  let added = 0, dupes = 0;
  for (const raw of list) {
    const e = cleanEntry(raw);
    if (!e.password) continue;
    const k = dupKey(e);
    if (seen.has(k)) { dupes++; continue; }
    seen.add(k);
    vault.entries.push({ id: newId(), ...e, created: now(), updated: now() });
    added++;
  }
  return { added, dupes };
}

// brute-force brake: after 5 wrong master passwords, wait 30 s between tries.
// Kept in storage.local so that restarting the browser does not reset it.
async function checkThrottle() {
  const { fails = 0, lastFail = 0 } = await chrome.storage.local.get(['fails', 'lastFail']);
  if (fails >= 5 && now() - lastFail < 30000) {
    throw new Error(t('errThrottle', { sec: Math.ceil((30000 - (now() - lastFail)) / 1000) }));
  }
}
async function noteFail() {
  const { fails = 0 } = await chrome.storage.local.get('fails');
  await chrome.storage.local.set({ fails: fails + 1, lastFail: now() });
}

// re-check the master password before a sensitive action
async function verifyMaster(password, message) {
  await checkThrottle();
  try {
    await openVaultBlob(String(password || ''), await getBlob());
  } catch {
    await noteFail();
    throw new Error(message || t('errWrongMaster'));
  }
  await chrome.storage.local.set({ fails: 0 });
}

function requireStrong(password) {
  const a = assessMaster(password);
  if (!a.ok) throw new Error(t('errMasterWeak', { reasons: a.reasons.join(', ') }));
}

// ---------- pending "save this login?" ----------
async function getPending(tabId) {
  const k = 'pending_' + tabId;
  const p = (await chrome.storage.session.get(k))[k];
  if (!p) return null;
  if (now() - p.time > PENDING_TTL) { await chrome.storage.session.remove(k); return null; }
  return p;
}

// a pending login is shown and resolved only on its own site (same host and port): after you
// navigate the tab elsewhere, the next site never sees the bar, and cannot click it
const samePlace = (a, b) => {
  const x = parseUrl(a), y = parseUrl(b);
  return !!x && !!y && x.host === y.host && x.port === y.port;
};

async function describePending(tabId, pageUrl) {
  const p = await getPending(tabId);
  if (!p) return null;
  if (pageUrl !== undefined && !samePlace(p.url, pageUrl)) return null;
  const base = { host: hostOf(p.url), username: p.username };
  if (!(await isUnlocked())) return { ...base, kind: 'locked' };
  if (p.lockedOnly || !p.password) {
    await chrome.storage.session.remove('pending_' + tabId);
    return null;
  }
  const same = sameSiteEntries(mem.vault, p.url, p.username);
  if (same.some((e) => e.password === p.password)) {
    await chrome.storage.session.remove('pending_' + tabId);
    return null;
  }
  return { ...base, kind: same.length ? 'update' : 'new' };
}

async function resolvePending(tabId, action, pageUrl) {
  const p = await getPending(tabId);
  if (!p) return {};
  if (pageUrl !== undefined && !samePlace(p.url, pageUrl)) return {};
  await chrome.storage.session.remove('pending_' + tabId);
  if (action === 'never') {
    // settings change only while the vault is open, like everywhere else
    await requireUnlocked();
    const s = await getSettings();
    const host = hostOf(p.url);
    if (host && !s.neverSave.includes(host) && s.neverSave.length < 1000) s.neverSave.push(host);
    await chrome.storage.local.set({ settings: s });
    return {};
  }
  if (action !== 'save' || p.lockedOnly || !p.password) return {};
  await mutate((vault) => {
    const same = sameSiteEntries(vault, p.url, p.username);
    if (same.length) {
      for (const e of same) setPassword(e, p.password);
    } else {
      const u = parseUrl(p.url);
      vault.entries.push({
        id: newId(),
        ...cleanEntry({ name: u.host, url: u.origin, username: p.username, password: p.password }),
        created: now(),
        updated: now(),
      });
    }
  });
  return { saved: true };
}

// ---------- message handlers ----------
const pageHandlers = {
  async 'page:matches'(msg, sender) {
    await getSettings();
    if (!(await isUnlocked())) return { locked: true, items: [], lang: getLang() };
    return { items: entriesForUrl(mem.vault, sender.url).map((e) => ({ id: e.id, name: e.name, username: e.username })), lang: getLang() };
  },
  async 'page:credential'(msg, sender) {
    await getSettings();
    await requireUnlocked();
    const e = mem.vault.entries.find((x) => x.id === msg.id);
    if (!e || !urlMatches(e.url, sender.url, { subdomains: e.subdomains })) throw new Error(t('errNotForSite'));
    // scope: where a form may send this password besides the page's own host (subdomain entries only)
    return { username: e.username, password: e.password, scope: e.subdomains ? hostOf(e.url) : null, lang: getLang() };
  },
  async 'page:capture'(msg, sender) {
    const u = parseUrl(sender.url);
    if (!u || typeof msg.password !== 'string' || !msg.password || msg.password.length > 2000) return {};
    const s = await getSettings();
    if (s.neverSave.includes(u.host)) return {};
    // Never buffer plaintext passwords in session storage while the vault is locked
    const unlocked = await isUnlocked();
    const record = unlocked
      ? { url: u.origin, username: String(msg.username || '').slice(0, 500), password: msg.password, time: now() }
      : { url: u.origin, username: String(msg.username || '').slice(0, 500), lockedOnly: true, time: now() };
    await chrome.storage.session.set({ ['pending_' + sender.tab.id]: record });
    const existing = chrome.alarms.get ? await chrome.alarms.get('pending-gc') : null;
    if (!existing) await chrome.alarms.create('pending-gc', { delayInMinutes: PENDING_TTL / 60000 + 0.5 });
    return {};
  },
  async 'page:pending'(msg, sender) {
    await getSettings();
    return { pending: await describePending(sender.tab.id, sender.url), lang: getLang() };
  },
  async 'page:resolve'(msg, sender) {
    await getSettings();
    return resolvePending(sender.tab.id, msg.action, sender.url);
  },
};

const appHandlers = {
  async 'app:status'() {
    return { hasVault: !!(await getBlob()), unlocked: await isUnlocked(), settings: await getSettings() };
  },
  async 'app:setup'({ password }) {
    return exclusive(async () => {
      await getSettings();
      if (await getBlob()) throw new Error(t('errVaultExists'));
      if (typeof password !== 'string') throw new Error(t('errInvalidData'));
      requireStrong(password);
      const gen = lockGen;
      const { key, blob } = await createVaultBlob(password, { entries: [] });
      await chrome.storage.local.set({ vault: blob });
      if (gen !== lockGen) return {}; // created, but stays locked
      mem = { key, vault: { entries: [] }, kdf: blob.kdf };
      await setKeyInSession(key, gen);
      return {};
    });
  },
  async 'app:unlock'({ password }) {
    // one attempt at a time, so parallel guesses cannot all slip past the throttle
    return exclusive(async () => {
      await getSettings();
      await checkThrottle();
      const gen = lockGen;
      const blob = await getBlob();
      if (!blob) throw new Error(t('errNoVault'));
      let opened;
      try {
        opened = await openVaultBlob(String(password || ''), blob);
      } catch (e) {
        await noteFail();
        throw e;
      }
      await chrome.storage.local.set({ fails: 0 });
      // the computer was locked (or the lock button pressed) while the key was being derived
      if (gen !== lockGen) throw new Error(t('errLockedDuringUnlock'));
      mem = { key: opened.key, vault: opened.vault, kdf: blob.kdf };
      if (!(await setKeyInSession(mem.key, gen))) throw new Error(t('errLockedDuringUnlock'));
      return {};
    });
  },
  async 'app:lock'() {
    await lock();
    return {};
  },
  async 'app:list'() {
    await requireUnlocked();
    return { entries: mem.vault.entries.map(publicEntry) };
  },
  async 'app:getSecret'({ id }) {
    await requireUnlocked();
    const e = mem.vault.entries.find((x) => x.id === id);
    if (!e) throw new Error(t('errEntryNotFound'));
    return { username: e.username, password: e.password, notes: e.notes, history: e.history || [] };
  },
  async 'app:save'({ entry }) {
    if (!entry || typeof entry !== 'object') throw new Error(t('errInvalidData'));
    const clean = cleanEntry(entry);
    if (!clean.password) throw new Error(t('errPassEmpty'));
    await mutate((vault) => {
      const existing = entry.id && vault.entries.find((e) => e.id === entry.id);
      if (existing) {
        const { password, ...rest } = clean;
        Object.assign(existing, rest, { updated: now() });
        setPassword(existing, password);
      } else vault.entries.push({ id: newId(), ...clean, created: now(), updated: now() });
    });
    return {};
  },
  async 'app:delete'({ id }) {
    await mutate((vault) => { vault.entries = vault.entries.filter((e) => e.id !== id); });
    return {};
  },
  async 'app:import'({ entries }) {
    if (!Array.isArray(entries)) throw new Error(t('errInvalidData'));
    return mutate((vault) => addEntries(vault, entries));
  },
  async 'app:exportBackup'() {
    await requireUnlocked();
    return { blob: await getBlob() };
  },
  async 'app:exportCSV'({ password }) {
    // one master-password check at a time, so parallel guesses cannot all slip past the throttle
    return exclusive(async () => {
      await getSettings();
      await requireUnlocked();
      const m = mem;
      await verifyMaster(password);
      if (mem !== m || !m.vault) throw new Error(t('errLocked'));
      return { entries: m.vault.entries.map((e) => ({ name: e.name, url: e.url, username: e.username, password: e.password, notes: e.notes })) };
    });
  },
  async 'app:importBackup'({ blob, password }) {
    await getSettings();
    await requireUnlocked();
    const { vault } = await openVaultBlob(String(password || ''), blob);
    return mutate((draft) => addEntries(draft, Array.isArray(vault?.entries) ? vault.entries : []));
  },
  async 'app:changePassword'({ current, next }) {
    await getSettings();
    if (typeof next !== 'string') throw new Error(t('errInvalidData'));
    requireStrong(next);
    return exclusive(async () => {
      await requireUnlocked();
      const m = mem;
      const gen = lockGen;
      await verifyMaster(current, t('errWrongCurrent'));
      if (mem !== m || !m.vault) throw new Error(t('errLockedDuringChange'));
      const { key, blob } = await createVaultBlob(next, m.vault);
      if (mem !== m) throw new Error(t('errLockedDuringChange'));
      await chrome.storage.local.set({ vault: blob });
      // if the vault was locked in the meantime, it stays locked
      if (mem === m && gen === lockGen) {
        m.key = key;
        m.kdf = blob.kdf;
        await setKeyInSession(key, gen);
      }
      return {};
    });
  },
  async 'app:setSettings'({ settings }) {
    if (!settings || typeof settings !== 'object') throw new Error(t('errInvalidData'));
    await requireUnlocked();
    const s = await getSettings();
    // a number only: Number(null), Number('') and Number(false) are all 0, which means "never"
    const n = settings.autoLockMinutes;
    if (typeof n === 'number' && [1, 5, 15, 30, 60, 240, 0].includes(n)) s.autoLockMinutes = n;
    if (typeof settings.lockOnSystemLock === 'boolean') s.lockOnSystemLock = settings.lockOnSystemLock;
    if (Array.isArray(settings.neverSave)) s.neverSave = settings.neverSave.map((x) => String(x).slice(0, 255)).slice(0, 1000);
    if (typeof settings.lang === 'string' && VALID_LANGS.has(settings.lang)) {
      s.lang = settings.lang;
      setLang(s.lang);
    }
    await chrome.storage.local.set({ settings: s });
    return { settings: s };
  },
  // the UI just copied something: clear the clipboard in 30 s, even if the popup is gone by then
  async 'app:clipArm'() {
    await chrome.storage.session.set({ clipArmed: now() });
    await toOffscreen({ type: 'clip:clearLater', ms: CLIP_MS });
    return { ms: CLIP_MS };
  },
  // sent by offscreen.js once the clipboard is cleared
  async 'app:clipCleared'({ ok }) {
    // if the clear failed, keep the flag so locking the vault tries again
    if (ok !== true) return {};
    await chrome.storage.session.remove('clipArmed');
    if (chrome.offscreen && (await chrome.offscreen.hasDocument())) await chrome.offscreen.closeDocument();
    return {};
  },
  async 'app:pending'({ tabId }) {
    return { pending: await describePending(tabId) };
  },
  async 'app:resolvePending'({ tabId, action }) {
    return resolvePending(tabId, action);
  },
  async 'app:wipe'({ password }) {
    return exclusive(async () => {
      await verifyMaster(password);
      await lock();
      await chrome.storage.local.clear();
      await chrome.storage.session.clear();
      return {};
    });
  },
};

// only actions the user takes inside the extension's own pages keep the vault open
const NO_ACTIVITY = new Set(['app:status', 'app:lock', 'app:wipe', 'app:clipCleared']);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (sender.id !== chrome.runtime.id || !msg || typeof msg.type !== 'string') throw new Error(t('errDenied'));
    const fromExtensionPage = typeof sender.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(''));
    if (fromExtensionPage && Object.hasOwn(appHandlers, msg.type)) {
      const r = await appHandlers[msg.type](msg, sender);
      if (!NO_ACTIVITY.has(msg.type) && (await isUnlocked())) await scheduleAutoLock();
      return r;
    }
    const pageUrl = !fromExtensionPage && sender.tab && sender.frameId === 0 && parseUrl(sender.url);
    // sandboxed documents (opaque "null" origin) share the site's url but must not act as the site
    const fromWebPage = pageUrl && sender.origin === new URL(sender.url).origin;
    if (fromWebPage && Object.hasOwn(pageHandlers, msg.type)) return pageHandlers[msg.type](msg, sender);
    throw new Error(t('errNotAllowed'));
  })().then(
    (r) => sendResponse({ ok: true, ...r }),
    (e) => sendResponse({ ok: false, error: e?.message || t('errGeneric') }),
  );
  return true;
});

chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name === 'autolock') await lock();
  if (a.name === 'pending-gc') {
    const all = await chrome.storage.session.get(null);
    const pend = Object.keys(all).filter((k) => k.startsWith('pending_'));
    const old = pend.filter((k) => now() - all[k].time > PENDING_TTL);
    if (old.length) await chrome.storage.session.remove(old);
    // logins captured after this alarm was set are still waiting: come back for them, so no
    // captured password outlives its 3 minutes in memory
    const left = pend.filter((k) => !old.includes(k));
    if (left.length) {
      // the earliest one to expire decides when to come back (the alarm then reschedules for the rest)
      const due = Math.min(...left.map((k) => all[k].time)) + PENDING_TTL - now();
      await chrome.alarms.create('pending-gc', { delayInMinutes: Math.max(due / 60000, 0.5) + 0.1 });
    }
  }
});

chrome.idle.onStateChanged.addListener(async (state) => {
  if (state === 'locked' && (await getSettings()).lockOnSystemLock) await lock();
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove('pending_' + tabId));

chrome.commands.onCommand.addListener(async (cmd) => {
  if (cmd !== 'fill-login') return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id) chrome.tabs.sendMessage(tab.id, { type: 'openMenu' }, { frameId: 0 }).catch(() => {});
});

chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  if (reason === 'install') chrome.tabs.create({ url: 'manager.html' });
});
