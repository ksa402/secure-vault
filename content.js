// Runs in web pages (top frame only). Finds login fields, shows a small menu of the
// accounts saved for THIS site, fills on a real user click, and offers to save new logins.
// Passwords are requested one at a time from the background, which re-checks the site.
// All UI lives in a closed shadow root so the page cannot read it; all text is set with
// textContent (never innerHTML).
(() => {
  if (window.top !== window || window.__khaznatiLoaded) return;
  // a sandboxed document (CSP sandbox, opaque origin) shows the site's URL but is not the site:
  // it gets nothing from us. The background checks this again for every request.
  if (window.origin === 'null') return;
  window.__khaznatiLoaded = true;

  // DOM methods called through their prototypes: a page can shadow form.elements,
  // form.getAttribute, form.querySelectorAll ... with <input name="..."> (DOM clobbering)
  const getAttr = (el, n) => Element.prototype.getAttribute.call(el, n);
  const hasAttrSafe = (el, n) => Element.prototype.hasAttribute.call(el, n);
  const qsa = (root, sel) => [...(root instanceof Document ? Document.prototype : Element.prototype).querySelectorAll.call(root, sel)];

  const send = (msg) =>
    new Promise((res) => {
      try {
        chrome.runtime.sendMessage(msg, (r) => {
          void chrome.runtime.lastError;
          res(r || { ok: false });
        });
      } catch {
        res({ ok: false }); // extension reloaded: this old script is orphaned
      }
    });

  // ---------- i18n (syncs with extension language or browser locale; English fallback) ----------
  const RTL_SET = new Set(['ar', 'he', 'fa', 'ur', 'ps', 'sd', 'ug', 'yi', 'dv']);
  const STR = {
    en: {
      brand: 'Secure Vault', close: 'Close (Esc)', noUser: '(no username)',
      locked: 'Vault is locked. Unlock it from the extension icon, then return to this field.',
      empty: 'No saved accounts for this site.',
      notFilled: 'Not filled: {r}',
      pwHidden: 'password field is not fully visible',
      userOnly: 'Filled username only: password field is not visible. Scroll to it and click it.',
      badTarget: 'invalid form target',
      badProto: 'form sends password outside site ({p})',
      httpDown: 'form sends password unencrypted (http)',
      otherSite: 'form sends password to another site: {h}',
      otherPort: 'form sends password to another port: {h}',
      formGet: 'form sends password in the URL (GET)',
      btnGet: 'a form button sends password in the URL (GET)',
      saveNew: 'Save password {w} for {h}?',
      saveUpd: 'Update saved password {w} for {h}?',
      saveLock: 'Vault is locked, so this password was not buffered in memory. Unlock the vault and sign in again to save it.',
      ok: 'OK', save: 'Save', update: 'Update', notNow: 'Not now', never: 'Never for this site',
    },
    ar: {
      brand: 'Secure Vault', close: 'إغلاق (Esc)', noUser: '(بدون اسم مستخدم)',
      locked: 'الخزنة مقفلة. افتحها من أيقونة الإضافة ثم ارجع لهذي الخانة.',
      empty: 'ما فيه حسابات محفوظة لهذا الموقع.',
      notFilled: 'ما عبّيت: {r}',
      pwHidden: 'خانة كلمة المرور مو ظاهرة بالكامل',
      userOnly: 'عبّيت اسم المستخدم بس: خانة كلمة المرور مو ظاهرة. مرّر لها واضغط عليها.',
      badTarget: 'وجهة النموذج غير صالحة',
      badProto: 'النموذج يرسل كلمة المرور خارج الموقع ({p})',
      httpDown: 'النموذج يرسل كلمة المرور بدون تشفير (http)',
      otherSite: 'النموذج يرسل كلمة المرور لموقع ثاني: {h}',
      otherPort: 'النموذج يرسل كلمة المرور لمنفذ ثاني: {h}',
      formGet: 'النموذج يرسل كلمة المرور داخل الرابط (GET)',
      btnGet: 'زر في النموذج يرسل كلمة المرور داخل الرابط (GET)',
      saveNew: 'حفظ كلمة مرور {w} لموقع {h}؟',
      saveUpd: 'تحديث كلمة مرور {w} المحفوظة لموقع {h}؟',
      saveLock: 'الخزنة مقفلة، فما حفظت كلمة المرور هذي (ما نخلّي كلمات مرور مكشوفة في الذاكرة والخزنة مقفلة). افتح الخزنة من أيقونة الإضافة وسجّل دخولك مرة ثانية عشان تحفظها.',
      ok: 'حسنًا', save: 'حفظ', update: 'تحديث', notNow: 'ليس الآن', never: 'أبدًا لهذا الموقع',
    },
    es: { locked: 'La bóveda está bloqueada. Desbloquéala desde el icono.', empty: 'No hay cuentas guardadas para este sitio.', saveNew: '¿Guardar contraseña {w} para {h}?', saveUpd: '¿Actualizar contraseña {w} para {h}?', save: 'Guardar', update: 'Actualizar', notNow: 'Ahora no', never: 'Nunca para este sitio' },
    fr: { locked: 'Le coffre est verrouillé. Déverrouillez-le depuis l’icône.', empty: 'Aucun compte enregistré pour ce site.', saveNew: 'Enregistrer le mot de passe {w} pour {h} ?', saveUpd: 'Mettre à jour le mot de passe {w} pour {h} ?', save: 'Enregistrer', update: 'Mettre à jour', notNow: 'Pas maintenant', never: 'Jamais pour ce site' },
    de: { locked: 'Der Tresor ist gesperrt. Entsperre ihn über das Erweiterungssymbol.', empty: 'Keine Konten für diese Website gespeichert.', saveNew: 'Passwort {w} für {h} speichern?', saveUpd: 'Passwort {w} für {h} aktualisieren?', save: 'Speichern', update: 'Aktualisieren', notNow: 'Nicht jetzt', never: 'Nie für diese Seite' },
    zh: { locked: '保险库已锁定。请点击扩展图标解锁。', empty: '此网站没有已保存的账号。', saveNew: '保存 {h} 的密码 {w}？', saveUpd: '更新 {h} 的密码 {w}？', save: '保存', update: '更新', notNow: '暂不', never: '此网站永不保存' },
    ja: { locked: '保管庫はロックされています。拡張機能アイコンから解除してください。', empty: 'このサイトに保存されたアカウントはありません。', saveNew: '{h} のパスワード {w} を保存しますか？', saveUpd: '{h} のパスワード {w} を更新しますか？', save: '保存', update: '更新', notNow: '今はしない', never: 'このサイトでは保存しない' },
    ko: { locked: '보관함이 잠겨 있습니다. 확장 프로그램 아이콘에서 잠금을 해제하세요.', empty: '이 사이트에 저장된 계정이 없습니다.', saveNew: '{h}의 비밀번호 {w}을(를) 저장할까요?', saveUpd: '{h}의 비밀번호 {w}을(를) 업데이트할까요?', save: '저장', update: '업데이트', notNow: '나중에', never: '이 사이트에서 저장 안 함' },
    ru: { locked: 'Хранилище заблокировано. Разблокируйте его через значок расширения.', empty: 'Для этого сайта нет сохранённых аккаунтов.', saveNew: 'Сохранить пароль {w} для {h}?', saveUpd: 'Обновить пароль {w} для {h}?', save: 'Сохранить', update: 'Обновить', notNow: 'Не сейчас', never: 'Никогда для этого сайта' },
    pt: { locked: 'O cofre está bloqueado. Desbloqueie pelo ícone da extensão.', empty: 'Nenhuma conta salva para este site.', saveNew: 'Salvar senha {w} para {h}?', saveUpd: 'Atualizar senha {w} para {h}?', save: 'Salvar', update: 'Atualizar', notNow: 'Agora não', never: 'Nunca para este site' },
    tr: { locked: 'Kasa kilitli. Uzantı simgesinden kilidi açın.', empty: 'Bu site için kayıtlı hesap yok.', saveNew: '{h} için {w} parolası kaydedilsin mi?', saveUpd: '{h} için {w} parolası güncellensin mi?', save: 'Kaydet', update: 'Güncelle', notNow: 'Şimdi değil', never: 'Bu site için asla' },
    hi: { locked: 'वॉल्ट लॉक है। एक्सटेंशन आइकन से अनलॉक करें।', empty: 'इस साइट के लिए कोई सहेजा गया खाता नहीं है।', saveNew: '{h} के लिए पासवर्ड {w} सहेजें?', saveUpd: '{h} के लिए पासवर्ड {w} अपडेट करें?', save: 'सहेजें', update: 'अपडेट करें', notNow: 'अभी नहीं', never: 'इस साइट के लिए कभी नहीं' },
    id: { locked: 'Brankas terkunci. Buka kunci dari ikon ekstensi.', empty: 'Tidak ada akun tersimpan untuk situs ini.', saveNew: 'Simpan kata sandi {w} untuk {h}?', saveUpd: 'Perbarui kata sandi {w} untuk {h}?', save: 'Simpan', update: 'Perbarui', notNow: 'Nanti', never: 'Jangan pernah untuk situs ini' },
    it: { locked: 'Cassaforte bloccata. Sbloccala dall’icona dell’estensione.', empty: 'Nessun account salvato per questo sito.', saveNew: 'Salvare la password {w} per {h}?', saveUpd: 'Aggiornare la password {w} per {h}?', save: 'Salva', update: 'Aggiorna', notNow: 'Non ora', never: 'Mai per questo sito' },
    ur: { locked: 'والٹ مقفل ہے۔ ایکسٹینشن آئیکن سے اسے کھولیں۔', empty: 'اس سائٹ کے لیے کوئی محفوظ اکاؤنٹ نہیں ہے۔', saveNew: '{h} کے لیے پاس ورڈ {w} محفوظ کریں؟', saveUpd: '{h} کے لیے پاس ورڈ {w} اپ ڈیٹ کریں؟', save: 'محفوظ کریں', update: 'اپ ڈیٹ کریں', notNow: 'ابھی نہیں', never: 'اس سائٹ کے لیے کبھی نہیں' },
    fa: { locked: 'گاوصندوق قفل است. از آیکون افزونه آن را باز کنید.', empty: 'هیچ حسابی برای این سایت ذخیره نشده است.', saveNew: 'ذخیره رمز عبور {w} برای {h}؟', saveUpd: 'به‌روزرسانی رمز عبور {w} برای {h}؟', save: 'ذخیره', update: 'به‌روزرسانی', notNow: 'فعلاً نه', never: 'هرگز برای این سایت' },
  };
  const pickLang = (raw) => {
    const b = String(raw || '').toLowerCase().split(/[-_]/)[0];
    return Object.hasOwn(STR, b) ? b : 'en';
  };
  let uiLang = pickLang((typeof chrome !== 'undefined' && chrome.i18n?.getUILanguage?.()) || navigator.language);
  const setUiLang = (l) => { if (l) uiLang = pickLang(l); };
  const dirClass = () => (RTL_SET.has(uiLang) ? ' rtl' : ' ltr');
  const ct = (k, vars) => {
    const d = STR[uiLang] || STR.en;
    const s = Object.hasOwn(d, k) ? d[k] : STR.en[k] || k;
    if (!vars) return s;
    return s.replace(/\{(\w+)\}/g, (m, a) => (Object.hasOwn(vars, a) ? String(vars[a] ?? '') : m));
  };

  // ---------- field detection (worldwide languages) ----------
  const TEXTY = ['text', 'email', 'tel', 'search'];
  const USER_RE = /user|email|e-mail|mail|login|account|phone|mobile|identifier|nid|iqama|usuario|correo|cuenta|identifiant|courriel|benutzer|konto|utente|usu[áa]rio|kullan[ıi]c[ıi]|eposta|pengguna|gebruiker|u[żz]ytkownik|t[àa]i kho[ảa]n|اسم|بريد|جوال|هوية|المستخدم|نام کاربری|ایمیل|صارف|логин|почт|пользователь|аккаунт|телефон|用户名|账号|邮箱|手机|ユーザー|メール|アカウント|아이디|이메일|계정|उपयोगकर्ता|ईमेल|משתמש|דוא/i;
  const SUBMIT_RE = /log ?in|sign ?in|submit|continue|next|enter|entrar|iniciar|acceder|siguiente|connexion|connecter|suivant|anmelden|einloggen|weiter|accedi|avanti|giri[şs]|devam|masuk|lanjut|inloggen|zaloguj|[đd][ăa]ng nh[ậa]p|دخول|الدخول|تسجيل|متابعة|التالي|استمرار|إرسال|ورود|ادامه|لاگ ان|войти|вход|далее|продолжить|登录|登陆|登入|提交|下一步|ログイン|サインイン|次へ|로그인|계속|다음|लॉगिन|साइन इन|जारी|התחבר|כניסה/i;

  const typeOf = (el) => (getAttr(el, 'type') || 'text').toLowerCase();
  const isPw = (el) => el instanceof HTMLInputElement && el.type === 'password';
  const isTexty = (el) => el instanceof HTMLInputElement && TEXTY.includes(typeOf(el));

  // Visible to the user, as the browser itself sees it. Injected HTML+CSS (no script needed) can
  // hide a password field inside a transparent parent, clip it, or park it at left:-9999px, so
  // that a click on the visible e-mail field silently fills the password into it.
  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    // combined opacity of the field and every ancestor (checkVisibility only catches exactly 0)
    let op = 1;
    for (let n = el; n instanceof Element; n = n.parentElement || n.getRootNode().host) {
      op *= parseFloat(getComputedStyle(n).opacity);
      if (!(op > 0.1)) return false;
    }
    // somewhere the user could scroll to, not parked off the page
    const de = document.documentElement;
    if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0 || r.left + scrollX >= de.scrollWidth || r.top + scrollY >= de.scrollHeight) return false;
    // in view: the browser's hit test must reach it (clip, clip-path and overflow:hidden all hide it from that)
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    if (x >= 0 && y >= 0 && x < innerWidth && y < innerHeight) {
      const root = el.getRootNode();
      const hits = Document.prototype.elementsFromPoint.call(root instanceof Document ? root : document, x, y);
      if (!hits.includes(el) && !(root instanceof ShadowRoot && hits.includes(root.host))) return false;
    }
    return true;
  }

  // Can the user actually see this field right now? On screen, and the browser's hit test at its
  // centre lands on the field itself (or its own <label>), not on an opaque box laid over it.
  // Used for every field a password is written into: injected HTML+CSS can hide a password field
  // under a box, below the fold (top:99999px) or behind clip-path, and wait for a fill.
  // the text in it is drawn: not transparent, not too small, not filtered away (checkVisibility
  // only knows the opacity property). Cheap checks that real login forms never trip over.
  // alpha 0 only: "rgba(r, g, b, 0)" or "rgb(r g b / 0)"; plain black "rgb(0, 0, 0)" is NOT transparent
  const clear = (c) => /^transparent$|^rgba\([^,]+,[^,]+,[^,]+,\s*0(\.0+)?\)$|\/\s*0(\.0+)?%?\)$/.test(c);
  function textShows(el) {
    const cs = getComputedStyle(el);
    if (clear(cs.color) || clear(cs.webkitTextFillColor) || parseFloat(cs.fontSize) < 6) return false;
    let op = 1;
    for (let n = el; n instanceof Element; n = n.parentElement || n.getRootNode().host) {
      for (const m of getComputedStyle(n).filter.matchAll(/opacity\(([\d.]+)(%?)\)/g)) op *= m[2] ? m[1] / 100 : +m[1];
      if (!(op > 0.1)) return false;
    }
    return true;
  }

  function onTop(el) {
    if (!isVisible(el) || !textShows(el)) return false;
    const r = el.getBoundingClientRect();
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    if (!(x >= 0 && y >= 0 && x < innerWidth && y < innerHeight)) return false;
    const top = Document.prototype.elementFromPoint.call(document, x, y);
    if (!top) return false;
    if (top === el || el.contains(top)) return true;
    const root = el.getRootNode();
    if (root instanceof ShadowRoot && top === root.host) return true;
    return top.closest?.('label')?.control === el;
  }

  // Fields are grouped by the form they BELONG to (input.form), not by where they sit in the
  // page: <input form="other"> inside the login form is submitted with the other form.
  const scopeOf = (el) => el.form || el.closest('form') || document;
  const sameForm = (a, b) => a.form === b.form;
  const visiblePw = (root) => qsa(root, 'input[type=password]').filter(isVisible);

  function userFieldFor(pw) {
    let best = null;
    for (const i of qsa(document, 'input')) {
      if (i === pw || !sameForm(i, pw) || !isTexty(i) || !isVisible(i)) continue;
      if (i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) best = i; // last text field before the password
    }
    return best;
  }

  function looksLikeUser(el) {
    if (!isTexty(el)) return false;
    const ac = (getAttr(el, 'autocomplete') || '').toLowerCase();
    if (/username|email/.test(ac)) return true;
    if (typeOf(el) === 'email') return true;
    const hint = [el.name, el.id, el.placeholder, getAttr(el, 'aria-label')].join(' ');
    if (USER_RE.test(hint)) return true;
    const pw = visiblePw(document).find((p) => sameForm(p, el));
    return !!pw && userFieldFor(pw) === el;
  }

  const isLoginField = (el) => (isPw(el) && isVisible(el)) || (looksLikeUser(el) && isVisible(el));

  // values the extension itself put into a field (see capture: they count as the user's)
  const filledByUs = new WeakMap();
  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    el.focus();
    setter.call(el, value);
    filledByUs.set(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  // Where would this form send the password? Injected HTML (no script needed) can add a form whose
  // action points to another site, or downgrade to http. Fill only if it stays on this exact host
  // and port, or, for an entry that allows subdomains, inside that entry's domain.
  const bareHost = (h) => (/^www\.[^.]+\.[^.]+/.test(h) ? h.slice(4) : h).toLowerCase().replace(/\.$/, '');
  // the HTML spec strips only ASCII whitespace from action; String.trim() also strips U+00A0 and
  // friends, which the browser keeps and resolves against an injected <base href>
  const stripAsciiWs = (s) => s.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, '');
  function targetProblem(raw, scope) {
    // a missing or empty action/formaction posts to the document's own URL (HTML spec), never to <base>
    if (raw == null) return null;
    const v = stripAsciiWs(raw);
    if (v === '') return null;
    let a;
    // resolve exactly as the browser will: against document.baseURI, so an injected <base href> counts
    try { a = new URL(v, document.baseURI); } catch { return ct('badTarget'); }
    // javascript: runs inside this same page (a script there could read the field anyway); anything
    // else that is not http(s) (mailto:, data:, ftp: ...) carries the password off the page
    if (a.protocol === 'javascript:') return null;
    if (a.protocol !== 'http:' && a.protocol !== 'https:') return ct('badProto', { p: a.protocol });
    if (location.protocol === 'https:' && a.protocol === 'http:') return ct('httpDown');
    const to = bareHost(a.hostname);
    const sameHost = to === bareHost(location.hostname) || (scope && (to === scope || to.endsWith('.' + scope)));
    if (!sameHost) return ct('otherSite', { h: a.hostname });
    // the same port (an http page posting to https on the default port is fine: both are '')
    if (a.port !== location.port) return ct('otherPort', { h: a.host });
    return null;
  }

  function formTargetProblem(field, scope) {
    const f = field?.form;
    if (!f) return null;
    const own = targetProblem(getAttr(f, 'action'), scope);
    if (own) return own;
    // any submit button can override it with formaction, including buttons outside the form tied by
    // form=. Not via f.elements: it leaves out <input type=image> and can be clobbered.
    // a form without method= is "get" by default, and that is how most sites that log in with
    // fetch() look: only a method=get written out on purpose is refused (it puts the password in the URL)
    const isGet = (el, attr) => (getAttr(el, attr) || '').replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, '').toLowerCase() === 'get';
    if (isGet(f, 'method')) return ct('formGet');
    for (const b of qsa(document, '[formaction],[formmethod]')) {
      if (b.form !== f) continue;
      if (isGet(b, 'formmethod')) return ct('btnGet');
      const p = hasAttrSafe(b, 'formaction') && targetProblem(getAttr(b, 'formaction'), scope);
      if (p) return p;
    }
    return null;
  }

  function fill(anchor, { username, password, scope }) {
    let pw = null, user = null, hiddenPw = false;
    if (anchor && isPw(anchor)) {
      // the field you clicked must itself be visible (a <label for=...> can focus a hidden one)
      if (!onTop(anchor)) return { ok: false, reason: ct('notFilled', { r: ct('pwHidden') }) };
      pw = anchor;
      user = userFieldFor(pw);
    } else {
      user = anchor && isTexty(anchor) ? anchor : null;
      // the password field of the SAME form as the field you clicked (or, from the popup with nothing
      // focused, of any form), and only one you can see
      const all = visiblePw(document).filter((p) => !user || sameForm(p, user));
      pw = all.find(onTop) || null;
      hiddenPw = !pw && all.length > 0;
      if (!user && pw) user = userFieldFor(pw);
      if (!user && !pw) user = qsa(document, 'input').find((i) => looksLikeUser(i) && isVisible(i)) || null;
    }
    const problem = formTargetProblem(pw, scope) || formTargetProblem(user, scope);
    if (problem) return { ok: false, reason: ct('notFilled', { r: problem }) };
    if (user && username) setValue(user, username);
    if (pw && password) setValue(pw, password);
    if (pw) pw.focus();
    // a password field exists but is off screen or covered: never write into it blind
    if (hiddenPw) return { ok: true, reason: ct('userOnly') };
    return { ok: true };
  }

  // ---------- shadow UI ----------
  // The host element is visible to the page (only its closed shadow root is not), so it gets a
  // random tag name, is added only while something is on screen, and is removed right after.
  const TAG = 'x-' + crypto.getRandomValues(new Uint32Array(2)).join('').slice(0, 12);
  let shadow = null;
  function dropUiIfEmpty() {
    if (shadow && !shadow.querySelector('.menu,.bar')) shadow.host.remove();
  }
  function ui() {
    if (shadow) {
      if (!shadow.host.isConnected) document.documentElement.append(shadow.host);
      return shadow;
    }
    const host = document.createElement(TAG);
    host.style.cssText = 'all:initial;position:fixed;top:0;left:0;width:0;height:0;z-index:2147483647;';
    shadow = host.attachShadow({ mode: 'closed' });
    const st = document.createElement('style');
    st.textContent = `
      *{box-sizing:border-box;font-family:system-ui,"Segoe UI",Tahoma,sans-serif}
      .menu,.bar{position:fixed;background:#16181d;color:#eef0f4;border:1px solid #2f3440;border-radius:10px;
        box-shadow:0 8px 28px rgba(0,0,0,.35);direction:ltr;font-size:13px;line-height:1.4}
      .rtl{direction:rtl}.ltr{direction:ltr}
      .menu{min-width:240px;max-width:340px;padding:6px}
      .head{display:flex;justify-content:space-between;align-items:center;padding:4px 6px 6px;color:#9aa3b2;font-size:12px}
      .x{all:unset;cursor:pointer;color:#9aa3b2;padding:0 6px;font-size:16px}
      .x:hover{color:#fff}
      .item{all:unset;display:block;width:100%;box-sizing:border-box;padding:7px 9px;border-radius:7px;cursor:pointer}
      .item:hover,.item:focus{background:#2563eb;color:#fff}
      .u{font-weight:600}.n{font-size:11px;opacity:.75}
      .msg{padding:6px 9px;color:#cbd2dd}
      .bar{top:14px;left:14px;width:330px;padding:12px}
      .bar .t{margin-bottom:10px}
      .bar .b{display:flex;gap:6px;flex-wrap:wrap}
      .btn{all:unset;cursor:pointer;padding:6px 12px;border-radius:7px;background:#2a2f3a;color:#eef0f4;font-size:12.5px}
      .btn.p{background:#2563eb;color:#fff}
      .btn:hover{filter:brightness(1.15)}
    `;
    shadow.append(st);
    document.documentElement.append(host);
    return shadow;
  }

  // ---------- clickjacking guard ----------
  // The page owns the DOM around our UI: it can make it transparent, cover it with an overlay
  // that lets clicks through (pointer-events:none), filter or transform it, or move it under the
  // mouse right before a click. A click on our UI only counts after it has been fully visible,
  // unobstructed AND in the same place for ARM_MS, as reported by the browser itself
  // (IntersectionObserver v2). IOv2 does not treat a move (a CSS translate of our host, top/left
  // with !important) as hiding, so the position is checked separately: any move re-arms.
  const ARM_MS = 500;
  const HAS_V2 = 'IntersectionObserver' in window && 'isVisible' in IntersectionObserverEntry.prototype;
  const where = (node) => { const r = node.getBoundingClientRect(); return `${r.left},${r.top},${r.width},${r.height}`; };
  function guard(node) {
    let since = 0;
    let pos = where(node);
    const shown = performance.now();
    const moved = () => {
      const now = where(node);
      if (now === pos) return false;
      pos = now;
      since = since ? performance.now() : 0;
      return true;
    };
    if (!HAS_V2) {
      since = shown;
      return { ok: () => !moved() && performance.now() - since >= ARM_MS, stop() {} };
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const en of entries) {
          // the very first report comes whatever the ratio is: insist on the whole menu
          const full = en.isVisible && en.intersectionRatio >= 0.99;
          const cur = where(node);
          const didMove = cur !== pos;
          pos = cur;
          since = full ? (didMove ? performance.now() : since || performance.now()) : 0;
        }
      },
      { trackVisibility: true, delay: 100, threshold: [0.99, 1] },
    );
    io.observe(node);
    return { ok: () => !moved() && since > 0 && performance.now() - since >= ARM_MS, stop: () => io.disconnect() };
  }

  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };

  // ---------- account menu ----------
  let menu = null, menuAnchor = null, menuGuard = null, lockedHintShown = false;

  function closeMenu() {
    menuGuard?.stop();
    menu?.remove();
    menu = null;
    menuAnchor = null;
    menuGuard = null;
    dropUiIfEmpty();
  }

  function placeMenu() {
    if (!menu || !menuAnchor) return;
    const r = menuAnchor.getBoundingClientRect();
    const h = menu.offsetHeight;
    const top = r.bottom + 6 + h > innerHeight ? Math.max(6, r.top - h - 6) : r.bottom + 6;
    menu.style.top = top + 'px';
    menu.style.left = Math.max(6, Math.min(r.left, innerWidth - menu.offsetWidth - 6)) + 'px';
  }

  async function openMenu(anchor, { force = false } = {}) {
    const res = await send({ type: 'page:matches' });
    if (!res.ok) return;
    if (res.lang) setUiLang(res.lang);
    if (document.activeElement !== anchor && !force) return;
    if (res.locked) {
      // remind once per page, and only on password fields, so it never gets in the way
      if (!force && (lockedHintShown || !isPw(anchor))) return;
      lockedHintShown = true;
    } else if (!res.items.length && !force) return;

    closeMenu();
    const root = ui();
    menu = el('div', 'menu' + dirClass());
    menuAnchor = anchor;
    const head = el('div', 'head', ct('brand'));
    const x = el('button', 'x', '×');
    x.title = ct('close');
    x.addEventListener('click', closeMenu);
    head.append(x);
    menu.append(head);
    // keep focus in the page field while clicking inside the menu
    menu.addEventListener('mousedown', (e) => e.preventDefault());

    if (res.locked) menu.append(el('div', 'msg', ct('locked')));
    else if (!res.items.length) menu.append(el('div', 'msg', ct('empty')));
    for (const it of res.items) {
      const b = el('button', 'item');
      b.append(el('div', 'u', it.username || ct('noUser')), el('div', 'n', it.name));
      b.addEventListener('click', async (e) => {
        // only a real click on a menu that is actually visible can trigger a fill
        if (!e.isTrusted || !menuGuard?.ok()) return;
        const anchorNow = menuAnchor;
        closeMenu();
        const c = await send({ type: 'page:credential', id: it.id });
        if (!c.ok) return;
        if (c.lang) setUiLang(c.lang);
        const r = fill(anchorNow, c);
        if (r.reason) notice(r.reason);
      });
      menu.append(b);
    }
    root.append(menu);
    placeMenu();
    menuGuard = guard(menu);
  }

  // A page can call field.focus() whenever it likes, and that focus event is "trusted" too.
  // If the menu opened on any focus, a page could probe whether the extension is installed,
  // whether the vault is unlocked and whether you have an account here. So the menu opens only
  // when the user put the focus there: a real click/tap on the field (or its label), or Tab.
  let gesture = { t: -1e9, el: null, tab: false };
  document.addEventListener('pointerdown', (e) => { if (e.isTrusted) gesture = { t: performance.now(), el: e.target, tab: false }; }, true);
  document.addEventListener('keydown', (e) => { if (e.isTrusted && e.key === 'Tab') gesture = { t: performance.now(), el: null, tab: true }; }, true);
  // A gesture is good for the first focus change after it, and only for a short moment: a page
  // cannot keep a Tab press around and move the focus to a field of its choosing later.
  const focusedByUser = (t) => {
    const g = gesture;
    gesture = { t: -1e9, el: null, tab: false };
    if (performance.now() - g.t > (g.tab ? 150 : 1000)) return false;
    return g.tab || g.el === t || (g.el instanceof Node && t.contains(g.el)) || (g.el instanceof Element && g.el.closest('label')?.control === t);
  };

  document.addEventListener(
    'focusin',
    (e) => {
      const t = e.target;
      if (t === menuAnchor) return;
      closeMenu();
      const byUser = focusedByUser(t);
      if (byUser && isLoginField(t)) openMenu(t);
    },
    true,
  );
  // clicking a field that already has focus (e.g. autofocus on load) still opens the menu
  document.addEventListener(
    'pointerdown',
    (e) => {
      const t = e.target;
      if (e.isTrusted && t === document.activeElement && t !== menuAnchor && isLoginField(t)) setTimeout(() => openMenu(t), 0);
    },
    true,
  );
  document.addEventListener(
    'focusout',
    (e) => {
      if (e.target === menuAnchor) setTimeout(() => { if (document.activeElement !== menuAnchor) closeMenu(); }, 150);
    },
    true,
  );
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenu(); }, true);
  // the menu never follows its field around: if the page scrolls or resizes, it just closes
  // (moving it under the mouse is how a page would aim a click at it)
  addEventListener('scroll', () => closeMenu(), true);
  addEventListener('resize', () => closeMenu());

  // ---------- capture submitted logins ----------
  // A page can submit a form from script (requestSubmit() even fires a *trusted* submit event)
  // and can set .value to anything. So a password is only offered for saving if it is exactly
  // what the user typed or pasted into that field: script-set values never fire trusted input events.
  // The same goes for the username: a script could swap it for another account's name right
  // before submitting, to turn "save" into "update that other account".
  const typed = new WeakMap();
  document.addEventListener('input', (e) => { if (e.isTrusted && e.target instanceof HTMLInputElement) typed.set(e.target, e.target.value); }, true);
  const ownValue = (f) => !!f && !!f.value && (typed.get(f) === f.value || filledByUs.get(f) === f.value);

  let lastUser = '';
  let lastCaptureAt = 0;
  document.addEventListener(
    'change',
    (e) => { if (e.isTrusted && looksLikeUser(e.target) && e.target.value.trim()) lastUser = e.target.value.trim(); },
    true,
  );

  function capture(root) {
    const pws = visiblePw(root).filter((p) => p.value && typed.get(p) === p.value);
    if (!pws.length) return;
    const pw = pws.length >= 3 ? pws[1] : pws[0]; // change-password forms: current, new, confirm
    const u = userFieldFor(pw);
    const username = (ownValue(u) && u.value.trim()) || lastUser;
    const t = Date.now();
    if (t - lastCaptureAt < 800) return;
    lastCaptureAt = t;
    send({ type: 'page:capture', username, password: pw.value }).then(() => setTimeout(checkPending, 1500));
  }

  document.addEventListener('submit', (e) => { if (e.isTrusted && e.target instanceof HTMLFormElement) capture(e.target); }, true);
  document.addEventListener(
    'click',
    (e) => {
      if (!e.isTrusted) return;
      const b = e.target.closest?.('button,input[type=submit],input[type=button],[role=button]');
      if (!b) return;
      const label = (b.textContent || '') + ' ' + (b.value || '') + ' ' + (getAttr(b, 'aria-label') || '');
      if (!(b.type === 'submit' || SUBMIT_RE.test(label))) return;
      capture(b.form || b.closest('form') || document);
    },
    true,
  );
  document.addEventListener('keydown', (e) => { if (e.isTrusted && e.key === 'Enter' && isPw(e.target)) capture(scopeOf(e.target)); }, true);

  // short message from the extension, shown inside our closed shadow root
  function notice(text) {
    const n = el('div', 'bar' + dirClass(), text);
    ui().append(n);
    setTimeout(() => { n.remove(); dropUiIfEmpty(); }, 6000);
  }

  // ---------- "save this password?" bar ----------
  let bar = null, barGuard = null;
  async function checkPending() {
    const r = await send({ type: 'page:pending' });
    if (r.lang) setUiLang(r.lang);
    if (r.ok && r.pending) showBar(r.pending);
  }

  function showBar(p) {
    barGuard?.stop();
    bar?.remove();
    const root = ui();
    bar = el('div', 'bar' + dirClass());
    const who = p.username ? `"${p.username}"` : '';
    const text = {
      new: ct('saveNew', { w: who, h: p.host }),
      update: ct('saveUpd', { w: who, h: p.host }),
      locked: ct('saveLock', { h: p.host }),
    }[p.kind];
    bar.append(el('div', 't', text));
    const btns = el('div', 'b');
    const act = (label, action, primary) => {
      const b = el('button', 'btn' + (primary ? ' p' : ''), label);
      b.addEventListener('click', async (e) => {
        if (!e.isTrusted || !barGuard?.ok()) return;
        barGuard.stop();
        bar?.remove();
        bar = null;
        dropUiIfEmpty();
        if (action) await send({ type: 'page:resolve', action });
      });
      btns.append(b);
    };
    if (p.kind === 'locked') act(ct('ok'), null, true);
    else {
      act(p.kind === 'update' ? ct('update') : ct('save'), 'save', true);
      act(ct('notNow'), 'dismiss');
      act(ct('never'), 'never');
    }
    bar.append(btns);
    root.append(bar);
    barGuard = guard(bar);
  }

  // ---------- messages from the extension (popup fill / keyboard shortcut) ----------
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) return;
    if (msg.type === 'fill') {
      // The popup names the account and the page it meant, never the password: we ask the
      // background for it like any in-page fill, so the background checks this exact document
      // (its URL and real origin) before a password ever reaches the page's process.
      if (window.origin === 'null' || msg.origin !== window.origin || typeof msg.id !== 'string') return sendResponse({ ok: false });
      const a = document.activeElement;
      const anchor = a && isLoginField(a) ? a : null;
      send({ type: 'page:credential', id: msg.id }).then((c) => {
        if (c.lang) setUiLang(c.lang);
        const r = c.ok ? fill(anchor, c) : { ok: false, reason: c.error };
        // also in the page: the popup (and its message) closes as soon as you click the page
        if (c.ok && r.reason) notice(r.reason);
        sendResponse(r);
      });
      return true;
    } else if (msg.type === 'openMenu') {
      const a = document.activeElement;
      const target =
        (a && isLoginField(a) && a) ||
        qsa(document, 'input').find((i) => isLoginField(i));
      if (target) { target.focus(); openMenu(target, { force: true }); }
      sendResponse({ ok: true });
    }
  });

  setTimeout(checkPending, 600);
})();
