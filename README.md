# Secure Vault

[![CI](https://github.com/ksa402/secure-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/ksa402/secure-vault/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-1.4.0-blue.svg)](CHANGELOG.md)
[![Manifest V3](https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4.svg)](manifest.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](manifest.json)
[![Languages](https://img.shields.io/badge/languages-16%20%2B%20Auto%20RTL%2FLTR-purple.svg)](src/i18n.js)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A **100% local, offline, zero-dependency** Chromium password manager extension (Manifest V3) built with native WebCrypto (`AES-256-GCM` + `PBKDF2-HMAC-SHA256`), hardened autofill, closed Shadow DOM UI, encrypted backups, and full international language support (LTR & RTL).

> **No servers. No accounts. No analytics. No external libraries. No network requests** (`connect-src 'none'`).

---

## Key Features

- **Worldwide Language Support (LTR & RTL):** Built-in UI localization in **16 major world languages** (English, Arabic, Spanish, French, German, Simplified Chinese, Japanese, Korean, Russian, Portuguese, Turkish, Hindi, Indonesian, Italian, Urdu, and Persian) with automatic browser-locale detection (`_locales` + `src/i18n.js`), instant in-app language switching, automatic `dir="rtl"` / `dir="ltr"` layout switching, global login-field detection across Latin, Arabic, Cyrillic, CJK, Hangul, Devanagari, and Hebrew websites, and full Unicode/NFC support for all scripts.
- **Strong Local Encryption:** `AES-256-GCM` with a fresh 96-bit random IV on every save, derived via `PBKDF2-HMAC-SHA256` (600,000 iterations, 128-bit random salt — matching Bitwarden's PBKDF2 default and OWASP recommendations).
- **Zero-Trust Autofill:**
  - Strict exact host + port matching (`www.example.com` ↔ `example.com` only), optional per-entry subdomain opt-in, and no `https → http` downgrade.
  - Blocks `CSP: sandbox` (opaque `"null"` origin) documents on both in-page and popup fill paths.
  - Validates form submission targets (`action`, `formaction`, `<input type="image">`, `<base href>`, explicit `method="get"` / `formmethod="get"`, and DOM clobbering of `form.elements` / `form.getAttribute`).
  - Matches password fields by form ownership (`input.form`), viewport visibility, topmost hit-testing, and text rendering checks.
- **Clickjacking & Stealth Hardening:** In-page account menu renders inside a closed Shadow DOM with a randomized tag name (removed immediately when closed), opens only on direct user gestures, closes on scroll/resize, and requires 500 ms of full unobstructed visibility (`IntersectionObserver v2`, `intersectionRatio >= 0.99`) in a stationary position before accepting a click.
- **Smart Auto-Lock & Brute-Force Brake:**
  - Auto-locks after configurable inactivity (default 15 minutes) enforced by both `chrome.alarms` and a session expiry timestamp (`lockAt`, resilient against system sleep/hibernation), on OS screen lock (`Win+L`), and on browser exit.
  - Persistent 5-attempt / 30-second brute-force throttle stored in `chrome.storage.local` and serialized via a promise mutex (`exclusive()`).
- **Master Password Hardening:** Built-in conservative strength estimator rejecting common English/Arabic/global words, l33t-speak substitutions (`P@$$w0rd`), repeated words/patterns, years, and horizontal/vertical/diagonal keyboard walks (QWERTY, AZERTY, QWERTZ, Arabic, and Russian layouts), paired with an 82.5-bit pronounceable passphrase generator.
- **Clipboard Auto-Clear:** Clears copied secrets after 30 seconds (and immediately on vault lock) using a dedicated Manifest V3 Offscreen Document.
- **Portable Data:** Encrypted JSON backup/restore (with KDF iteration & salt validation) plus CSV import/export compatible with Chrome, Edge, Brave, Firefox, and Bitwarden.

---

## Security Architecture

| Layer | Design & Enforcement |
|---|---|
| **Encryption** | `AES-256-GCM` (128-bit auth tag, fresh 96-bit random IV per write) via native `crypto.subtle` |
| **Key Derivation** | `PBKDF2-HMAC-SHA256`, 600,000 iterations, 128-bit random salt; backup import enforces `100,000 ≤ iterations ≤ 10,000,000` and `16 ≤ salt ≤ 64` bytes |
| **At-Rest Storage** | Only the encrypted vault blob is written to `chrome.storage.local`; zero plaintext credentials on disk |
| **In-Memory Session Key** | Stored in `chrome.storage.session` (`TRUSTED_CONTEXTS` only — inaccessible to content scripts), wiped on lock or browser exit, protected against async lock races via `lockGen` |
| **Single Secret Gatekeeper** | `background.js` is the only context that holds the key and releases credentials; popup fill passes only the entry `id`, and `background.js` re-verifies `sender.url`, `sender.origin`, `frameId === 0`, and `urlMatches` |
| **Content Security Policy** | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; connect-src 'none'` |
| **XSS Prevention** | Zero `innerHTML`, `outerHTML`, `eval`, or `new Function`; all DOM nodes built with `textContent` / `createTextNode` |
| **Minimal Permissions** | `storage`, `alarms`, `idle`, `activeTab`, `offscreen`, `clipboardWrite` — no `tabs`, no `host_permissions`, no `clipboardRead`, no `web_accessible_resources` |
| **Atomic Persistence** | All vault mutations run serially through `mutate()` (copy-on-write: clone → seal → persist → swap in memory; failed writes never corrupt state) |

For the full security model, threat analysis, and audit trail across 4 hardening rounds, see [SECURITY.md](SECURITY.md) and [`docs/audits/`](docs/audits/).

---

## Important Limitations

Read these carefully before relying on this extension:

- **No independent third-party human audit:** Unlike Bitwarden or 1Password, this extension has undergone multiple automated/AI-assisted security audits and E2E tests (documented in [`docs/audits/`](docs/audits/)), not a paid third-party firm audit.
- **No cloud sync or mobile app:** Your vault lives strictly in your local browser profile. Removing the extension or clearing browser data deletes the vault — **export encrypted backups regularly**.
- **No master password recovery:** Forgetting your master password permanently locks the vault.
- **PBKDF2 vs Argon2id:** Native WebCrypto does not yet expose Argon2, and adding a WASM binary would break the zero-dependency, strict-CSP design. Use the built-in **82.5-bit passphrase generator** or a 5+ word random passphrase for strong offline resistance.
- **Windows Clipboard History (`Win+V`):** Browser extensions cannot purge OS-level clipboard history or cloud clipboard sync, and closing the browser before 30 seconds leaves the copied secret on the clipboard. Prefer autofill over copying, and disable Windows Clipboard History if desired.
- **System Hibernation:** While unlocked, the AES session key resides in browser RAM (`storage.session`) and could be paged to `hiberfil.sys` if the OS hibernates while unlocked. Keep auto-lock short and lock your OS (`Win+L`) before leaving.
- **Top-Level Frames Only:** Autofill runs with `all_frames: false` (no cross-origin iframes). Sites embedding login forms inside iframes require manual copy/paste.
- **Endpoint Compromise:** No browser password manager can protect against malware already running on your OS.

---

## Installation (Unpacked — Chrome / Edge / Brave)

1. Clone or download this repository into a permanent folder (e.g., `Documents/secure-vault`):
   ```bash
   git clone https://github.com/ksa402/secure-vault.git
   ```
2. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
3. Enable **Developer mode** in the top corner.
4. Click **Load unpacked** and select the `secure-vault` folder.
5. Complete the setup tab to create your master password (recommended: click the passphrase generator button and write it down securely).
6. Pin the extension icon to your toolbar and disable Chrome's built-in password prompt (`Settings → Autofill and passwords`) to avoid conflicts.

### Shortcuts & Usage
- **Autofill:** Click a username or password field (or press `Alt + Shift + L`, customizable at `chrome://extensions/shortcuts`), then select an account.
- **Save / Update:** Submitting a user-typed login while the vault is unlocked shows a confirmation bar on that same site; updating preserves up to 10 previous passwords in entry history.
- **Import / Export:** Click the extension icon → ⚙️ (Manager page) to import CSVs, export encrypted `.json` backups, or adjust auto-lock settings.

---

## Testing Suite (105 Automated Tests)

Requires **Node.js 22+** (zero npm packages required).

```bash
# 1. Unit tests — crypto, KDF bounds, CSV parser/exporter, URL matching, i18n (12 tests)
node tests/test.mjs

# 2. Background security regression suite — real background.js against mocked Chrome APIs (28 tests)
node tests/security.test.mjs

# 3. Real Chrome DOM security suite — form targets, DOM clobbering, hidden fields, CSP sandbox (42 tests)
node tests/browser.test.mjs

# 4. Real installed extension E2E suite — real MV3 SW, CSP, isolated world, trusted clicks via CDP (23 tests)
#    (Uses Microsoft Edge by default; set BROWSER_PATH for another Chromium build allowing --load-extension)
node tests/extension.e2e.mjs
```

---

## Project Structure

```text
secure-vault/
├── manifest.json           # Manifest V3 config, default_locale: en, minimal permissions, strict CSP
├── _locales/               # Native Chrome i18n manifest translations (16 world languages)
├── background.js           # Service worker: vault encryption, session key, locking, message router
├── content.js              # Isolated-world autofill, form validation, Clickjacking guard, global detection
├── app.html / manager.html # Popup & full manager UI shells
├── app.js / app.css        # UI logic (textContent-only DOM builder) & LTR/RTL dark stylesheet
├── offscreen.html / .js    # MV3 Offscreen Document for reliable 30s clipboard clearing
├── src/
│   ├── crypto.js           # AES-256-GCM, PBKDF2-SHA256, unbiased password & passphrase generators
│   ├── i18n.js             # Zero-dependency 16-language engine with auto-detect & safe interpolation
│   ├── match.js            # Strict origin/host/port URL parser & phishing-resistant matcher
│   ├── strength.js         # Offline master-password estimator (QWERTY/Arabic/Russian walks, l33t, repeats)
│   └── csv.js              # RFC-4180 CSV importer/exporter (Chrome, Edge, Brave, Firefox, Bitwarden)
├── tests/
│   ├── test.mjs            # Unit tests
│   ├── security.test.mjs   # Background security regression tests
│   ├── browser.test.mjs    # Headless Chrome test runner for content.browser.html + sandbox CSP
│   ├── content.browser.html# Browser DOM & autofill attack test cases
│   └── extension.e2e.mjs   # Full installed-extension CDP E2E suite
└── docs/audits/            # Chronological security audit reports (v1.0.0 – v1.3.1)
```

---

## Packaging for Chrome Web Store

When packaging a `.zip` for the Chrome Web Store, include **only** runtime extension files (exclude `tests/`, `docs/`, `.github/`, and markdown files):

- `manifest.json`
- `_locales/`
- `background.js`, `content.js`, `app.html`, `manager.html`, `app.js`, `app.css`, `offscreen.html`, `offscreen.js`
- `src/`
- `icons/`

See [PRIVACY.md](PRIVACY.md) for the extension's zero-data-collection privacy policy.

---

## License

Released under the [MIT License](LICENSE).
