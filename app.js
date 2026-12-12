// Popup (app.html) and full manager page (manager.html). Never touches crypto or
// storage directly: everything goes through the background service worker.
import { urlMatches, parseUrl, hostOf } from './src/match.js';
import { csvToEntries, entriesToCSV } from './src/csv.js';
import { generatePassword, generatePassphrase } from './src/crypto.js';
import { assessMaster, suggestPassphrase } from './src/strength.js';
import { t, setLang, getLang, isRTL, LANGUAGES } from './src/i18n.js';

const isTab = document.body.classList.contains('tab');
const $app = document.getElementById('app');

function applyLocale(pref) {
  const lang = setLang(pref);
  document.documentElement.lang = lang;
  document.documentElement.dir = isRTL(lang) ? 'rtl' : 'ltr';
  document.title = isTab ? t('managerTitle') : t('brand');
}
applyLocale('auto');

// ---------- tiny helpers ----------
function h(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== 'list') e[k] = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}

async function send(msg) {
  const r = await chrome.runtime.sendMessage(msg);
  if (!r?.ok) throw new Error(r?.error || t('errGeneric'));
  return r;
}

let toastTimer;
function toast(text) {
  const el = document.getElementById('toast');
  el.textContent = text;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
}

// the 30 s clear runs in the background's offscreen document, so it still happens after the
// popup closes or the user switches tabs to paste
async function copy(text, label) {
  await navigator.clipboard.writeText(text);
  try {
    const { ms } = await send({ type: 'app:clipArm' });
    toast(t('copiedToast', { label, sec: Math.round(ms / 1000) }));
  } catch {
    toast(t('copiedManualToast', { label }));
  }
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h('a', { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function readFile(file) {
  return new Promise((res, rej) => {
    const r = new FileReader();
    r.onload = () => res(r.result);
    r.onerror = () => rej(new Error(t('errReadFile')));
    r.readAsText(file);
  });
}

let viewGen = 0;
function render(...nodes) {
  viewGen++;
  $app.replaceChildren(...nodes);
  $app.querySelector('[autofocus]')?.focus();
}

function busy(btn, text, fn) {
  return async (...a) => {
    const old = btn.textContent;
    btn.disabled = true;
    btn.textContent = text;
    try { await fn(...a); } finally { btn.disabled = false; btn.textContent = old; }
  };
}

function strength(pw) {
  const a = assessMaster(pw);
  if (!a.ok) return { ...a, pct: Math.max(5, Math.min(60, a.bits)), color: 'var(--danger)', label: t('strengthWeak') };
  if (a.bits < 80) return { ...a, pct: 66, color: 'var(--warn)' };
  return { ...a, pct: 100, color: 'var(--ok)' };
}

// one secret at a time, fetched only when needed (the list never holds passwords)
const getSecret = (id) => send({ type: 'app:getSecret', id });

// the vault was locked somewhere else (auto-lock, Win+L, the lock button): drop everything on screen
chrome.storage.onChanged.addListener((changes, area) => {
  // (the background clears the clipboard itself on lock, only if something was copied)
  if (area === 'session' && changes.sk && !changes.sk.newValue) start();
});

function passwordInput(props = {}) {
  const input = h('input', { type: 'password', class: 'ltr', autocomplete: 'off', spellcheck: false, ...props });
  const eye = h('button', { type: 'button', class: 'icon', title: t('showHide'), onclick: () => { input.type = input.type === 'password' ? 'text' : 'password'; } }, '👁');
  return { input, row: h('div', { class: 'row' }, input, eye) };
}

// fills both fields with a random passphrase and shows it, so it can be written down
function suggestButton(first, second) {
  return h('button', { type: 'button', onclick: () => {
    const p = suggestPassphrase(generatePassphrase);
    for (const f of [first, second]) { f.input.value = p; f.input.type = 'text'; }
    first.input.dispatchEvent(new Event('input'));
    first.input.select();
  } }, t('suggestBtn'));
}

// ---------- state ----------
let currentTab = null;
async function loadTab() {
  if (isTab) return;
  try {
    [currentTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  } catch { currentTab = null; }
}
const tabIsWeb = () => !!(currentTab?.url && parseUrl(currentTab.url));

async function start() {
  const gen = ++viewGen;
  await loadTab();
  let st;
  try { st = await send({ type: 'app:status' }); } catch (e) { if (gen === viewGen) render(h('p', { class: 'error' }, e.message)); return; }
  if (gen !== viewGen) return;
  applyLocale(st.settings?.lang);
  if (!st.hasVault) return setupView();
  if (!st.unlocked) return unlockView();
  return mainView();
}

// ---------- setup ----------
function setupView() {
  if (!isTab) {
    return render(
      h('div', { class: 'center' },
        h('div', { class: 'logo' }, '🔐'),
        h('h1', {}, t('welcomeTitle')),
        h('p', { class: 'muted' }, t('welcomeSub')),
        h('div', { class: 'stack' }, h('button', { class: 'primary', onclick: () => chrome.runtime.openOptionsPage() }, t('startSetup')))),
    );
  }
  const p1 = passwordInput({ autofocus: true, autocomplete: 'new-password' });
  const p2 = passwordInput({ autocomplete: 'new-password' });
  const bar = h('div');
  const meterLabel = h('span', { class: 'muted' });
  const err = h('div', { class: 'error' });
  p1.input.addEventListener('input', () => {
    const s = strength(p1.input.value);
    bar.style.width = s.pct + '%';
    bar.style.background = s.color;
    meterLabel.textContent = p1.input.value ? t('strengthLabel', { label: s.label }) : '';
  });
  const btn = h('button', { class: 'primary' }, t('createVaultBtn'));
  btn.addEventListener('click', busy(btn, t('encrypting'), async () => {
    err.textContent = '';
    const a = p1.input.value, b = p2.input.value;
    if (a !== b) return (err.textContent = t('pwMismatch'));
    const s = strength(a);
    if (!s.ok) return (err.textContent = t('pwTooWeakPrefix', { reasons: s.reasons.join(', ') }));
    try { await send({ type: 'app:setup', password: a }); mainView(); } catch (e) { err.textContent = e.message; }
  }));
  render(
    h('div', { class: 'center' }, h('div', { class: 'logo' }, '🔐'), h('h1', {}, t('createVaultTitle'))),
    h('div', { class: 'warn mt-14' },
      t('createVaultWarn1'),
      h('b', {}, t('createVaultWarnBold')),
      t('createVaultWarn2')),
    h('label', {}, t('masterPwLabel')), p1.row,
    h('div', { class: 'meter' }, bar), meterLabel,
    h('div', { class: 'row mt-8' }, suggestButton(p1, p2),
      h('span', { class: 'muted' }, t('suggestHint'))),
    h('label', {}, t('confirmPwLabel')), p2.row,
    err,
    h('div', { class: 'stack' }, btn),
  );
}

// ---------- unlock ----------
function unlockView() {
  const p = passwordInput({ autofocus: true, autocomplete: 'current-password' });
  const err = h('div', { class: 'error' });
  const btn = h('button', { class: 'primary' }, t('unlockBtn'));
  const go = busy(btn, t('unlocking'), async () => {
    err.textContent = '';
    try { await send({ type: 'app:unlock', password: p.input.value }); mainView(); }
    catch (e) { err.textContent = e.message; p.input.select(); }
  });
  btn.addEventListener('click', go);
  p.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
  render(
    h('div', { class: 'center' }, h('div', { class: 'logo' }, '🔒'), h('h1', {}, t('vaultLockedTitle'))),
    h('label', {}, t('masterPwSimple')), p.row, err,
    h('div', { class: 'stack' }, btn),
  );
}

// ---------- main list ----------
async function mainView() {
  const gen = ++viewGen;
  let entries;
  try { ({ entries } = await send({ type: 'app:list' })); } catch { if (gen === viewGen) unlockView(); return; }
  if (gen !== viewGen) return;
  const search = h('input', { type: 'search', placeholder: t('searchPlaceholder'), autofocus: true });
  const listBox = h('div');
  const banner = h('div');

  const header = h('div', { class: 'top' },
    h('h1', {}, t('brand')),
    h('div', { class: 'actions' },
      h('button', { class: 'icon', title: t('addAccount'), onclick: () => editView(null) }, '➕'),
      h('button', { class: 'icon', title: t('pwGenerator'), onclick: () => generatorView() }, '🎲'),
      isTab
        ? h('button', { class: 'icon', title: t('settingsTitle'), onclick: () => settingsView() }, '⚙️')
        : h('button', { class: 'icon', title: t('settingsTitle'), onclick: () => chrome.runtime.openOptionsPage() }, '⚙️'),
      h('button', { class: 'icon', title: t('lockNow'), onclick: async () => { await send({ type: 'app:lock' }); unlockView(); } }, '🔒'),
    ));

  // a login waiting to be saved from the current tab
  if (!isTab && currentTab?.id != null) {
    send({ type: 'app:pending', tabId: currentTab.id }).then(({ pending: p }) => {
      if (!p || p.kind === 'locked') return;
      const resolve = (action) => async () => {
        await send({ type: 'app:resolvePending', tabId: currentTab.id, action });
        mainView();
      };
      const who = p.username ? `"${p.username}"` : '';
      const promptKey = p.kind === 'update' ? 'pendingPromptUpdate' : 'pendingPromptNew';
      banner.replaceChildren(h('div', { class: 'banner' },
        h('p', {}, t(promptKey, { who, host: p.host })),
        h('div', { class: 'row' },
          h('button', { class: 'primary small', onclick: resolve('save') }, p.kind === 'update' ? t('updateBtn') : t('saveBtn')),
          h('button', { class: 'small', onclick: resolve('dismiss') }, t('dismissBtn')),
          h('button', { class: 'small', onclick: resolve('never') }, t('neverSiteBtn')))));
    }).catch(() => {});
  }

  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name, getLang()));
    const forSite = tabIsWeb() ? sorted.filter((e) => urlMatches(e.url, currentTab.url, { subdomains: e.subdomains })) : [];
    const filtered = q
      ? sorted.filter((e) => [e.name, e.url, e.username].some((x) => (x || '').toLowerCase().includes(q)))
      : sorted;
    const kids = [];
    if (!q && forSite.length) kids.push(h('h2', {}, t('forThisSite', { host: hostOf(currentTab.url) })), list(forSite, true));
    kids.push(h('h2', {}, q ? t('searchResults', { count: filtered.length }) : t('allEntries', { count: entries.length })));
    kids.push(filtered.length ? list(filtered, false) : h('div', { class: 'empty' }, entries.length ? t('noResults') : t('emptyVault')));
    listBox.replaceChildren(...kids);
  };

  const list = (items, isMatch) => h('div', { class: 'list' }, items.map((e) => itemRow(e, isMatch)));

  const itemRow = (e, isMatch) => h('div', { class: 'item' },
    h('div', { class: 'info' }, h('div', { class: 'name' }, e.name), h('div', { class: 'user' }, e.username || '—')),
    h('div', { class: 'btns' },
      !isTab && tabIsWeb() && (isMatch || urlMatches(e.url, currentTab.url, { subdomains: e.subdomains })) &&
        h('button', { class: 'icon', title: t('fillInPage'), onclick: () => fillInTab(e) }, '⤵️'),
      e.username && h('button', { class: 'icon', title: t('copyUser'), onclick: () => copy(e.username, t('copiedUser')) }, '👤'),
      h('button', { class: 'icon', title: t('copyPass'), onclick: async () => {
        try { await copy((await getSecret(e.id)).password, t('copiedPass')); } catch (x) { toast(x.message); }
      } }, '🔑'),
      h('button', { class: 'icon', title: t('edit'), onclick: () => editView(e) }, '✏️'),
    ));

  search.addEventListener('input', draw);
  draw();
  render(header, banner, search, listBox);
}

// only offered for entries that match the page; anything else can be copied, never filled
async function fillInTab(e) {
  if (!urlMatches(e.url, currentTab.url, { subdomains: e.subdomains })) return;
  try {
    // only the id goes to the page; the page asks the background, which checks that exact document
    const r = await chrome.tabs.sendMessage(currentTab.id, { type: 'fill', origin: new URL(currentTab.url).origin, id: e.id }, { frameId: 0 });
    if (r?.ok && !r.reason) window.close();
    else toast(r?.reason || t('pageChanged'));
  } catch {
    toast(t('reloadPage'));
  }
}

// ---------- add / edit ----------
async function editView(entry) {
  const gen = ++viewGen;
  const isNew = !entry;
  let e;
  if (isNew) e = { name: '', url: tabIsWeb() ? new URL(currentTab.url).origin : '', username: '', password: generatePassword(), notes: '', subdomains: false };
  else {
    try { e = { ...entry, ...(await getSecret(entry.id)) }; } catch { if (gen === viewGen) start(); return; }
  }
  if (gen !== viewGen) return;
  const name = h('input', { type: 'text', value: e.name, autofocus: true });
  const url = h('input', { type: 'url', class: 'ltr', value: e.url, placeholder: 'https://example.com' });
  const user = h('input', { type: 'text', class: 'ltr', value: e.username, autocomplete: 'off' });
  const pw = passwordInput({ value: e.password, autocomplete: 'off' });
  const notes = h('textarea', {}, e.notes || '');
  const subs = h('input', { type: 'checkbox', checked: !!e.subdomains });
  const history = (e.history || []).slice().reverse();
  const err = h('div', { class: 'error' });
  pw.row.append(h('button', { type: 'button', class: 'icon', title: t('genStrongPass'), onclick: () => { pw.input.value = generatePassword(); pw.input.type = 'text'; } }, '🎲'));

  const save = h('button', { class: 'primary' }, t('saveBtn'));
  save.addEventListener('click', busy(save, t('saving'), async () => {
    err.textContent = '';
    if (!pw.input.value) return (err.textContent = t('errPassEmpty'));
    try {
      await send({ type: 'app:save', entry: { id: entry?.id, name: name.value, url: url.value, username: user.value, password: pw.input.value, notes: notes.value, subdomains: subs.checked } });
      toast(t('savedToast'));
      mainView();
    } catch (x) { err.textContent = x.message; }
  }));

  render(
    h('div', { class: 'top' }, h('h1', {}, isNew ? t('addTitle') : t('editTitle')), h('button', { class: 'icon', title: t('back'), onclick: mainView }, '↩️')),
    h('label', {}, t('nameLabel')), name,
    h('label', {}, t('urlLabel')), url,
    h('label', { class: 'row text-main' }, subs, t('subdomainsOpt')),
    h('p', { class: 'muted' }, t('subdomainsHint')),
    h('label', {}, t('userLabel')), user,
    h('label', {}, t('passLabel')), pw.row,
    h('label', {}, t('notesLabel')), notes,
    history.length > 0 && h('details', {},
      h('summary', { class: 'muted' }, t('prevPasswords', { count: history.length })),
      history.map((x) => h('div', { class: 'row' },
        h('span', { class: 'muted' }, new Date(x.changed).toLocaleString(getLang())),
        h('button', { class: 'icon small', title: t('copyPrevPass'), onclick: () => copy(x.password, t('copiedPrevPass')) }, '🔑')))),
    err,
    h('div', { class: 'row mt-12' },
      save,
      h('button', { onclick: mainView }, t('cancelBtn')),
      !isNew && h('button', { class: 'danger ms-auto', onclick: async () => {
        if (!confirm(t('deleteConfirm', { name: e.name }))) return;
        await send({ type: 'app:delete', id: entry.id });
        toast(t('deletedToast'));
        mainView();
      } }, t('deleteBtn'))),
  );
}

// ---------- generator ----------
function generatorView() {
  const opts = { length: 20, lower: true, upper: true, digits: true, symbols: true };
  const out = h('div', { class: 'gen-out' });
  const lenLabel = h('span');
  const regen = () => { out.textContent = generatePassword(opts); lenLabel.textContent = opts.length; };
  const range = h('input', { type: 'range', min: 8, max: 64, value: opts.length, class: 'w-full', oninput: (e) => { opts.length = +e.target.value; regen(); } });
  const check = (key, label) => h('label', { class: 'row text-main' },
    h('input', { type: 'checkbox', checked: opts[key], onchange: (e) => { opts[key] = e.target.checked; regen(); } }), label);
  regen();
  render(
    h('div', { class: 'top' }, h('h1', {}, t('genTitle')), h('button', { class: 'icon', title: t('back'), onclick: mainView }, '↩️')),
    out,
    h('label', {}, t('lengthLabel'), lenLabel), range,
    check('lower', t('optLower')), check('upper', t('optUpper')), check('digits', t('optDigits')), check('symbols', t('optSymbols')),
    h('div', { class: 'row mt-12' },
      h('button', { class: 'primary', onclick: () => copy(out.textContent, t('copiedPass')) }, t('copyBtn')),
      h('button', { onclick: regen }, t('regenBtn'))),
  );
}

// ---------- settings (manager page) ----------
async function settingsView() {
  const gen = ++viewGen;
  const { settings } = await send({ type: 'app:status' });
  if (gen !== viewGen) return;
  applyLocale(settings.lang);
  const back = h('button', { class: 'icon', title: t('back'), onclick: mainView }, '↩️');

  // --- language ---
  const langSel = h('select', {},
    LANGUAGES.map(({ code, label }) => h('option', { value: code, selected: (settings.lang || 'auto') === code }, label)));
  langSel.addEventListener('change', async () => {
    await send({ type: 'app:setSettings', settings: { lang: langSel.value } });
    applyLocale(langSel.value);
    toast(t('settingsSavedToast'));
    settingsView();
  });

  // --- import CSV ---
  const csvFile = h('input', { type: 'file', accept: '.csv,text/csv' });
  const csvInfo = h('div', { class: 'muted' });
  const csvBtn = h('button', { class: 'primary', disabled: true }, t('importBtn'));
  let parsed = null;
  csvFile.addEventListener('change', async () => {
    parsed = null; csvBtn.disabled = true; csvInfo.textContent = '';
    const f = csvFile.files[0];
    if (!f) return;
    const r = csvToEntries(await readFile(f));
    if (r.error) return (csvInfo.textContent = '❌ ' + r.error);
    parsed = r.entries;
    const skipped = r.skipped ? t('csvSkipped', { count: r.skipped }) : '';
    csvInfo.textContent = t('csvFound', { count: r.entries.length, skipped });
    csvBtn.disabled = !r.entries.length;
  });
  csvBtn.addEventListener('click', busy(csvBtn, t('importing'), async () => {
    const r = await send({ type: 'app:import', entries: parsed });
    const dupes = r.dupes ? t('csvDupes', { count: r.dupes }) : '';
    csvInfo.textContent = t('csvImported', { added: r.added, dupes });
    csvFile.value = ''; parsed = null; csvBtn.disabled = true;
  }));

  // --- encrypted backup ---
  const exportBtn = h('button', {}, t('exportBackupBtn'));
  exportBtn.addEventListener('click', async () => {
    const { blob } = await send({ type: 'app:exportBackup' });
    download(`secure-vault-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(blob), 'application/json');
    toast(t('exportBackupToast'));
  });
  const bakFile = h('input', { type: 'file', accept: '.json,application/json' });
  const bakPw = passwordInput({ placeholder: t('backupPwPlaceholder'), autocomplete: 'off' });
  const bakInfo = h('div', { class: 'muted' });
  const bakBtn = h('button', {}, t('restoreBtn'));
  bakBtn.addEventListener('click', busy(bakBtn, t('decrypting'), async () => {
    bakInfo.textContent = '';
    const f = bakFile.files[0];
    if (!f) return (bakInfo.textContent = t('chooseBackupFirst'));
    try {
      const blob = JSON.parse(await readFile(f));
      const r = await send({ type: 'app:importBackup', blob, password: bakPw.input.value });
      const dupes = r.dupes ? t('csvDupes', { count: r.dupes }) : '';
      bakInfo.textContent = t('restoreDone', { added: r.added, dupes });
    } catch (e) { bakInfo.textContent = '❌ ' + (e instanceof SyntaxError ? t('errBadBackup') : e.message); }
  }));

  // --- plain CSV export ---
  const csvPw = passwordInput({ placeholder: t('masterConfirmPlaceholder'), autocomplete: 'off' });
  const csvErr = h('div', { class: 'error' });
  const csvOut = h('button', {}, t('exportCsvBtn'));
  csvOut.addEventListener('click', busy(csvOut, t('verifying'), async () => {
    csvErr.textContent = '';
    if (!confirm(t('exportCsvConfirm'))) return;
    let entries;
    try { ({ entries } = await send({ type: 'app:exportCSV', password: csvPw.input.value })); } catch (e) { return (csvErr.textContent = e.message); }
    csvPw.input.value = '';
    download(`secure-vault-UNENCRYPTED-${new Date().toISOString().slice(0, 10)}.csv`, '\uFEFF' + entriesToCSV(entries), 'text/csv');
  }));

  // --- auto-lock ---
  const lockSel = h('select', {},
    [[1, t('lock1m')], [5, t('lock5m')], [15, t('lock15m')], [30, t('lock30m')], [60, t('lock1h')], [240, t('lock4h')], [0, t('lockBrowserClose')]]
      .map(([v, label]) => h('option', { value: v, selected: settings.autoLockMinutes === v }, label)));
  const sysLock = h('input', { type: 'checkbox', checked: settings.lockOnSystemLock });
  const saveSettings = async () => {
    await send({ type: 'app:setSettings', settings: { autoLockMinutes: +lockSel.value, lockOnSystemLock: sysLock.checked } });
    toast(t('settingsSavedToast'));
  };
  lockSel.addEventListener('change', saveSettings);
  sysLock.addEventListener('change', saveSettings);

  // --- never-save list ---
  const neverBox = h('div', { class: 'chips' });
  const drawNever = (list) => neverBox.replaceChildren(...(list.length ? list.map((host) => h('span', { class: 'chip' }, host,
    h('button', { class: 'icon small', title: t('remove'), onclick: async () => {
      const r = await send({ type: 'app:setSettings', settings: { neverSave: list.filter((x) => x !== host) } });
      drawNever(r.settings.neverSave);
    } }, '×'))) : [h('span', { class: 'muted' }, t('noSites'))]));
  drawNever(settings.neverSave);

  // --- change master password ---
  const cur = passwordInput({ autocomplete: 'current-password' });
  const nw = passwordInput({ autocomplete: 'new-password' });
  const nw2 = passwordInput({ autocomplete: 'new-password' });
  const cpErr = h('div', { class: 'error' });
  const cpBtn = h('button', {}, t('changePwBtn'));
  cpBtn.addEventListener('click', busy(cpBtn, t('reencrypting'), async () => {
    cpErr.textContent = '';
    if (nw.input.value !== nw2.input.value) return (cpErr.textContent = t('newPwMismatch'));
    const s = strength(nw.input.value);
    if (!s.ok) return (cpErr.textContent = t('newPwWeak', { reasons: s.reasons.join(', ') }));
    try {
      await send({ type: 'app:changePassword', current: cur.input.value, next: nw.input.value });
      cur.input.value = nw.input.value = nw2.input.value = '';
      toast(t('pwChangedToast'));
    } catch (e) { cpErr.textContent = e.message; }
  }));

  // --- wipe ---
  const wipePw = passwordInput({ placeholder: t('masterConfirmPlaceholder'), autocomplete: 'off' });
  const wipeErr = h('div', { class: 'error' });
  const wipeBtn = h('button', { class: 'danger' }, t('wipeBtn'));
  wipeBtn.addEventListener('click', busy(wipeBtn, t('wiping'), async () => {
    wipeErr.textContent = '';
    if (!confirm(t('wipeConfirm'))) return;
    try { await send({ type: 'app:wipe', password: wipePw.input.value }); start(); } catch (e) { wipeErr.textContent = e.message; }
  }));

  render(
    h('div', { class: 'top' }, h('h1', {}, t('settingsHeader')), back),

    h('h2', {}, t('langSection')),
    h('div', { class: 'card' },
      h('label', {}, t('langLabel')), langSel),

    h('h2', {}, t('importCsvSection')),
    h('div', { class: 'card' },
      h('p', { class: 'muted' }, t('importCsvHint')),
      h('div', { class: 'row mt-8' }, csvFile, csvBtn), csvInfo),

    h('h2', {}, t('backupSection')),
    h('div', { class: 'card' },
      h('p', { class: 'muted' }, t('backupHint')),
      h('div', { class: 'row mt-8' }, exportBtn),
      h('label', {}, t('restoreLabel')), bakFile,
      h('div', { class: 'mt-6' }, bakPw.row),
      h('div', { class: 'row mt-8' }, bakBtn), bakInfo,
      h('label', {}, t('csvExportLabel')), csvPw.row, csvErr,
      h('div', { class: 'row mt-8' }, csvOut)),

    h('h2', {}, t('autoLockSection')),
    h('div', { class: 'card' },
      h('label', {}, t('autoLockLabel')), lockSel,
      h('label', { class: 'row text-main' }, sysLock, t('sysLockOpt')),
      h('p', { class: 'muted' }, t('sysLockHint'))),

    h('h2', {}, t('neverSaveSection')),
    h('div', { class: 'card' }, neverBox),

    h('h2', {}, t('changePwSection')),
    h('div', { class: 'card' },
      h('label', {}, t('currentLabel')), cur.row,
      h('label', {}, t('newLabel')), nw.row,
      h('label', {}, t('confirmNewLabel')), nw2.row,
      cpErr, h('div', { class: 'row mt-8' }, cpBtn, suggestButton(nw, nw2))),

    h('h2', {}, t('dangerZone')),
    h('div', { class: 'card' }, wipePw.row, wipeErr, h('div', { class: 'row mt-8' }, wipeBtn)),
  );
}

start();
