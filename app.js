// Popup (app.html) and full manager page (manager.html). Never touches crypto or
// storage directly: everything goes through the background service worker.
import { urlMatches, parseUrl, hostOf } from './src/match.js';
import { csvToEntries, entriesToCSV } from './src/csv.js';
import { generatePassword, generatePassphrase } from './src/crypto.js';
import { assessMaster, suggestPassphrase } from './src/strength.js';

const isTab = document.body.classList.contains('tab');
const $app = document.getElementById('app');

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
  if (!r?.ok) throw new Error(r?.error || 'خطأ غير متوقع');
  return r;
}

let toastTimer;
function toast(text) {
  const t = document.getElementById('toast');
  t.textContent = text;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2200);
}

// the 30 s clear runs in the background's offscreen document, so it still happens after the
// popup closes or the user switches tabs to paste
async function copy(text, label) {
  await navigator.clipboard.writeText(text);
  try {
    const { ms } = await send({ type: 'app:clipArm' });
    toast(`تم نسخ ${label}. يُمسح من الحافظة بعد ${Math.round(ms / 1000)} ثانية`);
  } catch {
    toast(`تم نسخ ${label}. امسحه من الحافظة بنفسك بعد ما تلصقه`);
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
    r.onerror = () => rej(new Error('تعذّر قراءة الملف'));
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
  if (!a.ok) return { ...a, pct: Math.max(5, Math.min(60, a.bits)), color: 'var(--danger)', label: 'ضعيفة' };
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
  const eye = h('button', { type: 'button', class: 'icon', title: 'إظهار/إخفاء', onclick: () => { input.type = input.type === 'password' ? 'text' : 'password'; } }, '👁');
  return { input, row: h('div', { class: 'row' }, input, eye) };
}

// fills both fields with a random passphrase and shows it, so it can be written down
function suggestButton(first, second) {
  return h('button', { type: 'button', onclick: () => {
    const p = suggestPassphrase(generatePassphrase);
    for (const f of [first, second]) { f.input.value = p; f.input.type = 'text'; }
    first.input.dispatchEvent(new Event('input'));
    first.input.select();
  } }, '🎲 اقترح عبارة مرور');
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
        h('h1', {}, 'أهلًا في خزنتي'),
        h('p', { class: 'muted' }, 'أنشئ خزنتك من صفحة الإعداد.'),
        h('div', { class: 'stack' }, h('button', { class: 'primary', onclick: () => chrome.runtime.openOptionsPage() }, 'ابدأ الإعداد'))),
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
    meterLabel.textContent = p1.input.value ? `القوة: ${s.label}` : '';
  });
  const btn = h('button', { class: 'primary' }, 'إنشاء الخزنة');
  btn.addEventListener('click', busy(btn, 'جارٍ التشفير...', async () => {
    err.textContent = '';
    const a = p1.input.value, b = p2.input.value;
    if (a !== b) return (err.textContent = 'كلمتا المرور غير متطابقتين');
    const s = strength(a);
    if (!s.ok) return (err.textContent = 'كلمة المرور ضعيفة: ' + s.reasons.join('، ') + '. جملة من 4 كلمات أسهل للحفظ وأقوى.');
    try { await send({ type: 'app:setup', password: a }); mainView(); } catch (e) { err.textContent = e.message; }
  }));
  render(
    h('div', { class: 'center' }, h('div', { class: 'logo' }, '🔐'), h('h1', {}, 'إنشاء خزنتك')),
    h('div', { class: 'warn mt-14' },
      'كلمة المرور الرئيسية هي المفتاح الوحيد لخزنتك. ما تنحفظ في أي مكان، و',
      h('b', {}, 'ما فيه أي طريقة لاسترجاعها إذا نسيتها'),
      '. اكتبها على ورقة واحفظها في مكان آمن.'),
    h('label', {}, 'كلمة المرور الرئيسية (12 حرف على الأقل)'), p1.row,
    h('div', { class: 'meter' }, bar), meterLabel,
    h('div', { class: 'row mt-8' }, suggestButton(p1, p2),
      h('span', { class: 'muted' }, 'عبارة عشوائية سهلة الكتابة (82 بت). اكتبها على ورقة قبل ما تكمل.')),
    h('label', {}, 'أعد كتابتها'), p2.row,
    err,
    h('div', { class: 'stack' }, btn),
  );
}

// ---------- unlock ----------
function unlockView() {
  const p = passwordInput({ autofocus: true, autocomplete: 'current-password' });
  const err = h('div', { class: 'error' });
  const btn = h('button', { class: 'primary' }, 'فتح');
  const go = busy(btn, 'جارٍ الفتح...', async () => {
    err.textContent = '';
    try { await send({ type: 'app:unlock', password: p.input.value }); mainView(); }
    catch (e) { err.textContent = e.message; p.input.select(); }
  });
  btn.addEventListener('click', go);
  p.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
  render(
    h('div', { class: 'center' }, h('div', { class: 'logo' }, '🔒'), h('h1', {}, 'الخزنة مقفلة')),
    h('label', {}, 'كلمة المرور الرئيسية'), p.row, err,
    h('div', { class: 'stack' }, btn),
  );
}

// ---------- main list ----------
async function mainView() {
  const gen = ++viewGen;
  let entries;
  try { ({ entries } = await send({ type: 'app:list' })); } catch { if (gen === viewGen) unlockView(); return; }
  if (gen !== viewGen) return;
  const search = h('input', { type: 'search', placeholder: 'بحث بالاسم أو الموقع أو المستخدم...', autofocus: true });
  const listBox = h('div');
  const banner = h('div');

  const header = h('div', { class: 'top' },
    h('h1', {}, 'خزنتي'),
    h('div', { class: 'actions' },
      h('button', { class: 'icon', title: 'إضافة حساب', onclick: () => editView(null) }, '➕'),
      h('button', { class: 'icon', title: 'مولّد كلمات المرور', onclick: () => generatorView() }, '🎲'),
      isTab
        ? h('button', { class: 'icon', title: 'الإعدادات والاستيراد', onclick: () => settingsView() }, '⚙️')
        : h('button', { class: 'icon', title: 'الإدارة والاستيراد', onclick: () => chrome.runtime.openOptionsPage() }, '⚙️'),
      h('button', { class: 'icon', title: 'قفل الآن', onclick: async () => { await send({ type: 'app:lock' }); unlockView(); } }, '🔒'),
    ));

  // a login waiting to be saved from the current tab
  if (!isTab && currentTab?.id != null) {
    send({ type: 'app:pending', tabId: currentTab.id }).then(({ pending: p }) => {
      if (!p || p.kind === 'locked') return;
      const resolve = (action) => async () => {
        await send({ type: 'app:resolvePending', tabId: currentTab.id, action });
        mainView();
      };
      banner.replaceChildren(h('div', { class: 'banner' },
        h('p', {}, `${p.kind === 'update' ? 'تحديث' : 'حفظ'} كلمة مرور ${p.username ? '«' + p.username + '»' : ''} لموقع ${p.host}؟`),
        h('div', { class: 'row' },
          h('button', { class: 'primary small', onclick: resolve('save') }, p.kind === 'update' ? 'تحديث' : 'حفظ'),
          h('button', { class: 'small', onclick: resolve('dismiss') }, 'تجاهل'),
          h('button', { class: 'small', onclick: resolve('never') }, 'أبدًا لهذا الموقع'))));
    }).catch(() => {});
  }

  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name, 'ar'));
    const forSite = tabIsWeb() ? sorted.filter((e) => urlMatches(e.url, currentTab.url, { subdomains: e.subdomains })) : [];
    const filtered = q
      ? sorted.filter((e) => [e.name, e.url, e.username].some((x) => (x || '').toLowerCase().includes(q)))
      : sorted;
    const kids = [];
    if (!q && forSite.length) kids.push(h('h2', {}, `لهذا الموقع (${hostOf(currentTab.url)})`), list(forSite, true));
    kids.push(h('h2', {}, q ? `نتائج البحث (${filtered.length})` : `كل العناصر (${entries.length})`));
    kids.push(filtered.length ? list(filtered, false) : h('div', { class: 'empty' }, entries.length ? 'ما فيه نتائج' : 'الخزنة فاضية. أضف حساب أو استورد ملف CSV من ⚙️'));
    listBox.replaceChildren(...kids);
  };

  const list = (items, isMatch) => h('div', { class: 'list' }, items.map((e) => itemRow(e, isMatch)));

  const itemRow = (e, isMatch) => h('div', { class: 'item' },
    h('div', { class: 'info' }, h('div', { class: 'name' }, e.name), h('div', { class: 'user' }, e.username || '—')),
    h('div', { class: 'btns' },
      !isTab && tabIsWeb() && (isMatch || urlMatches(e.url, currentTab.url, { subdomains: e.subdomains })) &&
        h('button', { class: 'icon', title: 'تعبئة في الصفحة', onclick: () => fillInTab(e) }, '⤵️'),
      e.username && h('button', { class: 'icon', title: 'نسخ اسم المستخدم', onclick: () => copy(e.username, 'اسم المستخدم') }, '👤'),
      h('button', { class: 'icon', title: 'نسخ كلمة المرور', onclick: async () => {
        try { await copy((await getSecret(e.id)).password, 'كلمة المرور'); } catch (x) { toast(x.message); }
      } }, '🔑'),
      h('button', { class: 'icon', title: 'تعديل', onclick: () => editView(e) }, '✏️'),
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
    else toast(r?.reason || 'الصفحة تغيّرت. افتح الإضافة مرة ثانية');
  } catch {
    toast('أعد تحميل الصفحة (F5) ثم جرّب مرة ثانية');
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
  pw.row.append(h('button', { type: 'button', class: 'icon', title: 'توليد كلمة مرور قوية', onclick: () => { pw.input.value = generatePassword(); pw.input.type = 'text'; } }, '🎲'));

  const save = h('button', { class: 'primary' }, 'حفظ');
  save.addEventListener('click', busy(save, 'جارٍ الحفظ...', async () => {
    err.textContent = '';
    if (!pw.input.value) return (err.textContent = 'كلمة المرور فاضية');
    try {
      await send({ type: 'app:save', entry: { id: entry?.id, name: name.value, url: url.value, username: user.value, password: pw.input.value, notes: notes.value, subdomains: subs.checked } });
      toast('تم الحفظ');
      mainView();
    } catch (x) { err.textContent = x.message; }
  }));

  render(
    h('div', { class: 'top' }, h('h1', {}, isNew ? 'إضافة حساب' : 'تعديل حساب'), h('button', { class: 'icon', title: 'رجوع', onclick: mainView }, '↩️')),
    h('label', {}, 'الاسم'), name,
    h('label', {}, 'رابط الموقع'), url,
    h('label', { class: 'row text-main' }, subs, 'يعبّي في النطاقات الفرعية كمان (مثل login.example.com)'),
    h('p', { class: 'muted' }, 'خلّها مطفية إلا إذا تحتاجها: بعض المواقع يقدر أي أحد يسوي فيها صفحة على نطاق فرعي.'),
    h('label', {}, 'اسم المستخدم / البريد'), user,
    h('label', {}, 'كلمة المرور'), pw.row,
    h('label', {}, 'ملاحظات'), notes,
    history.length > 0 && h('details', {},
      h('summary', { class: 'muted' }, `كلمات المرور السابقة (${history.length})`),
      history.map((x) => h('div', { class: 'row' },
        h('span', { class: 'muted' }, new Date(x.changed).toLocaleString('ar')),
        h('button', { class: 'icon small', title: 'نسخ', onclick: () => copy(x.password, 'كلمة المرور السابقة') }, '🔑')))),
    err,
    h('div', { class: 'row mt-12' },
      save,
      h('button', { onclick: mainView }, 'إلغاء'),
      !isNew && h('button', { class: 'danger ms-auto', onclick: async () => {
        if (!confirm(`حذف «${e.name}» نهائيًا؟ ما تقدر تتراجع.`)) return;
        await send({ type: 'app:delete', id: entry.id });
        toast('تم الحذف');
        mainView();
      } }, 'حذف')),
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
    h('div', { class: 'top' }, h('h1', {}, 'مولّد كلمات المرور'), h('button', { class: 'icon', title: 'رجوع', onclick: mainView }, '↩️')),
    out,
    h('label', {}, 'الطول: ', lenLabel), range,
    check('lower', 'حروف صغيرة a-z'), check('upper', 'حروف كبيرة A-Z'), check('digits', 'أرقام 0-9'), check('symbols', 'رموز !@#$'),
    h('div', { class: 'row mt-12' },
      h('button', { class: 'primary', onclick: () => copy(out.textContent, 'كلمة المرور') }, 'نسخ'),
      h('button', { onclick: regen }, 'توليد جديد')),
  );
}

// ---------- settings (manager page) ----------
async function settingsView() {
  const gen = ++viewGen;
  const { settings } = await send({ type: 'app:status' });
  if (gen !== viewGen) return;
  const back = h('button', { class: 'icon', title: 'رجوع', onclick: mainView }, '↩️');

  // --- import CSV ---
  const csvFile = h('input', { type: 'file', accept: '.csv,text/csv' });
  const csvInfo = h('div', { class: 'muted' });
  const csvBtn = h('button', { class: 'primary', disabled: true }, 'استيراد');
  let parsed = null;
  csvFile.addEventListener('change', async () => {
    parsed = null; csvBtn.disabled = true; csvInfo.textContent = '';
    const f = csvFile.files[0];
    if (!f) return;
    const r = csvToEntries(await readFile(f));
    if (r.error) return (csvInfo.textContent = '❌ ' + r.error);
    parsed = r.entries;
    csvInfo.textContent = `لقيت ${r.entries.length} حساب${r.skipped ? ` (وتخطيت ${r.skipped} سطر بدون كلمة مرور)` : ''}.`;
    csvBtn.disabled = !r.entries.length;
  });
  csvBtn.addEventListener('click', busy(csvBtn, 'جارٍ الاستيراد...', async () => {
    const r = await send({ type: 'app:import', entries: parsed });
    csvInfo.textContent = `✅ تمت إضافة ${r.added} حساب${r.dupes ? `، وتجاهلت ${r.dupes} مكرر` : ''}. احذف ملف CSV الحين من جهازك ومن سلة المحذوفات، لأن كلمات المرور فيه مكشوفة بدون تشفير.`;
    csvFile.value = ''; parsed = null; csvBtn.disabled = true;
  }));

  // --- encrypted backup ---
  const exportBtn = h('button', {}, 'تصدير نسخة احتياطية مشفّرة');
  exportBtn.addEventListener('click', async () => {
    const { blob } = await send({ type: 'app:exportBackup' });
    download(`khaznati-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(blob), 'application/json');
    toast('تم التصدير. الملف مشفّر بكلمة المرور الرئيسية الحالية');
  });
  const bakFile = h('input', { type: 'file', accept: '.json,application/json' });
  const bakPw = passwordInput({ placeholder: 'كلمة المرور الرئيسية الخاصة بالنسخة', autocomplete: 'off' });
  const bakInfo = h('div', { class: 'muted' });
  const bakBtn = h('button', {}, 'استعادة من نسخة');
  bakBtn.addEventListener('click', busy(bakBtn, 'جارٍ فك التشفير...', async () => {
    bakInfo.textContent = '';
    const f = bakFile.files[0];
    if (!f) return (bakInfo.textContent = 'اختر ملف النسخة أولًا');
    try {
      const blob = JSON.parse(await readFile(f));
      const r = await send({ type: 'app:importBackup', blob, password: bakPw.input.value });
      bakInfo.textContent = `✅ تمت إضافة ${r.added} حساب${r.dupes ? `، وتجاهلت ${r.dupes} مكرر` : ''}.`;
    } catch (e) { bakInfo.textContent = '❌ ' + (e instanceof SyntaxError ? 'الملف تالف أو مو نسخة من خزنتي' : e.message); }
  }));

  // --- plain CSV export ---
  const csvPw = passwordInput({ placeholder: 'كلمة المرور الرئيسية للتأكيد', autocomplete: 'off' });
  const csvErr = h('div', { class: 'error' });
  const csvOut = h('button', {}, 'تصدير CSV غير مشفّر');
  csvOut.addEventListener('click', busy(csvOut, 'جارٍ التحقق...', async () => {
    csvErr.textContent = '';
    if (!confirm('الملف بيحتوي كل كلمات المرور كنص مكشوف. أي أحد أو أي برنامج يوصل للملف يقدر يقراها.\n\nاستخدمه بس للنقل لمدير كلمات مرور ثاني، واحذفه مباشرة بعدها.\n\nلا تفتحه في Excel أو Google Sheets: الخانات اللي تبدأ بـ = أو + أو - أو @ ممكن تنفّذ كأوامر. متأكد؟')) return;
    let entries;
    try { ({ entries } = await send({ type: 'app:exportCSV', password: csvPw.input.value })); } catch (e) { return (csvErr.textContent = e.message); }
    csvPw.input.value = '';
    download(`khaznati-UNENCRYPTED-${new Date().toISOString().slice(0, 10)}.csv`, '﻿' + entriesToCSV(entries), 'text/csv');
  }));

  // --- auto-lock ---
  const lockSel = h('select', {},
    [[1, 'دقيقة'], [5, '5 دقائق'], [15, '15 دقيقة'], [30, '30 دقيقة'], [60, 'ساعة'], [240, '4 ساعات'], [0, 'فقط عند إغلاق المتصفح']]
      .map(([v, t]) => h('option', { value: v, selected: settings.autoLockMinutes === v }, t)));
  const sysLock = h('input', { type: 'checkbox', checked: settings.lockOnSystemLock });
  const saveSettings = async () => {
    await send({ type: 'app:setSettings', settings: { autoLockMinutes: +lockSel.value, lockOnSystemLock: sysLock.checked } });
    toast('تم حفظ الإعدادات');
  };
  lockSel.addEventListener('change', saveSettings);
  sysLock.addEventListener('change', saveSettings);

  // --- never-save list ---
  const neverBox = h('div', { class: 'chips' });
  const drawNever = (list) => neverBox.replaceChildren(...(list.length ? list.map((host) => h('span', { class: 'chip' }, host,
    h('button', { class: 'icon small', title: 'إزالة', onclick: async () => {
      const r = await send({ type: 'app:setSettings', settings: { neverSave: list.filter((x) => x !== host) } });
      drawNever(r.settings.neverSave);
    } }, '×'))) : [h('span', { class: 'muted' }, 'ما فيه مواقع')]));
  drawNever(settings.neverSave);

  // --- change master password ---
  const cur = passwordInput({ autocomplete: 'current-password' });
  const nw = passwordInput({ autocomplete: 'new-password' });
  const nw2 = passwordInput({ autocomplete: 'new-password' });
  const cpErr = h('div', { class: 'error' });
  const cpBtn = h('button', {}, 'تغيير كلمة المرور الرئيسية');
  cpBtn.addEventListener('click', busy(cpBtn, 'جارٍ إعادة التشفير...', async () => {
    cpErr.textContent = '';
    if (nw.input.value !== nw2.input.value) return (cpErr.textContent = 'كلمتا المرور الجديدتان غير متطابقتين');
    const s = strength(nw.input.value);
    if (!s.ok) return (cpErr.textContent = 'كلمة المرور الجديدة ضعيفة: ' + s.reasons.join('، '));
    try {
      await send({ type: 'app:changePassword', current: cur.input.value, next: nw.input.value });
      cur.input.value = nw.input.value = nw2.input.value = '';
      toast('تم تغيير كلمة المرور الرئيسية. صدّر نسخة احتياطية جديدة');
    } catch (e) { cpErr.textContent = e.message; }
  }));

  // --- wipe ---
  const wipePw = passwordInput({ placeholder: 'كلمة المرور الرئيسية للتأكيد', autocomplete: 'off' });
  const wipeErr = h('div', { class: 'error' });
  const wipeBtn = h('button', { class: 'danger' }, 'حذف الخزنة نهائيًا');
  wipeBtn.addEventListener('click', busy(wipeBtn, 'جارٍ الحذف...', async () => {
    wipeErr.textContent = '';
    if (!confirm('بيتم حذف كل كلمات المرور من هذا المتصفح نهائيًا. إذا ما عندك نسخة احتياطية ما تقدر ترجعها. متأكد؟')) return;
    try { await send({ type: 'app:wipe', password: wipePw.input.value }); start(); } catch (e) { wipeErr.textContent = e.message; }
  }));

  render(
    h('div', { class: 'top' }, h('h1', {}, 'الإعدادات'), back),

    h('h2', {}, 'استيراد كلمات المرور من ملف CSV'),
    h('div', { class: 'card' },
      h('p', { class: 'muted' }, 'يدعم ملفات Chrome وEdge وBrave وFirefox وBitwarden. في Chrome: الإعدادات ← الملء التلقائي وكلمات المرور ← مدير كلمات المرور من Google ← الإعدادات ← تصدير كلمات المرور.'),
      h('div', { class: 'row mt-8' }, csvFile, csvBtn), csvInfo),

    h('h2', {}, 'النسخ الاحتياطي'),
    h('div', { class: 'card' },
      h('p', { class: 'muted' }, 'الخزنة محفوظة في هذا المتصفح بس. إذا حذفت الإضافة أو خرب الجهاز تروح. صدّر نسخة مشفّرة بشكل دوري واحفظها في مكان ثاني (فلاش أو سحابة).'),
      h('div', { class: 'row mt-8' }, exportBtn),
      h('label', {}, 'استعادة نسخة (تُدمج مع الحسابات الحالية)'), bakFile,
      h('div', { class: 'mt-6' }, bakPw.row),
      h('div', { class: 'row mt-8' }, bakBtn), bakInfo,
      h('label', {}, 'للنقل لبرنامج ثاني (يحتاج كلمة المرور الرئيسية)'), csvPw.row, csvErr,
      h('div', { class: 'row mt-8' }, csvOut)),

    h('h2', {}, 'القفل التلقائي'),
    h('div', { class: 'card' },
      h('label', {}, 'اقفل الخزنة بعد عدم الاستخدام لمدة'), lockSel,
      h('label', { class: 'row text-main' }, sysLock, 'اقفل الخزنة لما يتقفل الكمبيوتر (Win + L)'),
      h('p', { class: 'muted' }, 'الخزنة تتقفل دائمًا لما تسكّر المتصفح بالكامل.')),

    h('h2', {}, 'مواقع لا تقترح حفظ كلمات مرورها'),
    h('div', { class: 'card' }, neverBox),

    h('h2', {}, 'تغيير كلمة المرور الرئيسية'),
    h('div', { class: 'card' },
      h('label', {}, 'الحالية'), cur.row,
      h('label', {}, 'الجديدة (12 حرف على الأقل)'), nw.row,
      h('label', {}, 'أعد كتابة الجديدة'), nw2.row,
      cpErr, h('div', { class: 'row mt-8' }, cpBtn, suggestButton(nw, nw2))),

    h('h2', {}, 'منطقة الخطر'),
    h('div', { class: 'card' }, wipePw.row, wipeErr, h('div', { class: 'row mt-8' }, wipeBtn)),
  );
}

start();
