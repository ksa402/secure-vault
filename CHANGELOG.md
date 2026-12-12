# Changelog

All notable security and functional changes to **Secure Vault** are documented here.

## [1.4.0] - 2026-12-12

### Added
- **Worldwide i18n (16 Languages + Auto LTR/RTL):** Added zero-dependency localization (`src/i18n.js` + Chrome `_locales/*/messages.json` with `default_locale: "en"`) supporting English, Arabic, Spanish, French, German, Simplified Chinese, Japanese, Korean, Russian, Portuguese, Turkish, Hindi, Indonesian, Italian, Urdu, and Persian, with automatic browser-locale detection, English fallback for all other locales, live in-app language switching in Settings, and automatic RTL/LTR layout adaptation across extension pages and in-page closed Shadow DOM menus.
- **Global Login Form Detection (`content.js`):** Expanded username/email and submit button detection patterns across Latin, Arabic, Persian, Urdu, Cyrillic, Chinese, Japanese, Korean, Devanagari, and Hebrew web pages.
- **Global Master Password Hardening (`src/strength.js`):** Added Russian (ЙЦУКЕН) 2D keyboard adjacency grid, AZERTY/QWERTZ keyboard rows, and top global weak dictionary words.

### Security
- Enforced strict allowlist validation for `settings.lang` in `background.js` (`VALID_LANGS`, requires unlocked vault).
- All localized text continues to render exclusively via `textContent` / `createTextNode` (zero `innerHTML`, zero CSP relaxation, zero external dependencies).
- Added i18n unit & security regression tests (105 total passing tests across all 4 suites).

## [1.3.2] - 2026-12-12

### Security
- **Master password estimator (`src/strength.js`):** Added 2D physical keyboard adjacency graphs (rows, columns, and diagonals) for both English and Arabic layouts, Shift-symbol normalization (`!` → `1`), and a whole-password pattern pass before tokenization to reject vertical/diagonal keyboard walks (`1qaz2wsx3edc4rfv`, `!QAZ@WSX#EDC$RFV`, `1q2w3e4r5t6y7u8i`, and Arabic equivalents).
- **Hidden field hardening (`content.js`):** Added `textShows()` check rejecting password fields with transparent text (`color` / `-webkit-text-fill-color`), tiny font sizes (`< 6px`), or `filter: opacity(...)` hiding, without breaking styled login dialogs (`drop-shadow`, `transform`, subtle opacity).
- **Popup partial-fill notification (`content.js`):** Display the partial-fill notice inside the page as well as the popup when a password field is off-screen or obstructed.
- **Test harness (`tests/extension.e2e.mjs`):** Return exit code `1` on any failed E2E check.

## [1.3.1] - 2026-12-12

### Security
- **Form ownership & occlusion protection (`content.js`):** Required password fields to belong to the exact same form (`input.form`) as the anchored field (blocking `<input form="other">` cross-form decoys), required password fields to sit within the visible viewport, and added topmost hit-testing (`elementFromPoint`) with `<label>` support.
- **Explicit `GET` rejection (`content.js`):** Refused filling forms with an explicitly written `method="get"` or any button with `formmethod="get"` (including buttons outside the form linked via `form=`), while preserving compatibility with modern SPA `<form>` elements without a `method` attribute.
- **Master password strength (`src/strength.js`):** Added l33t-speak decoding (`@`, `$`, `0`, `3`, `1`, etc.), repeated-token deduplication (`orange orange orange orange`), repeated-pattern collapsing (`!@!@!@`), and `suggestPassphrase()`.
- **Pending cleanup (`background.js`):** Rescheduled `pending-gc` using `Math.min` (earliest expiring entry) instead of `Math.max`.
- **Real-extension E2E suite:** Added `tests/extension.e2e.mjs` (23 CDP tests running against the real installed extension in Microsoft Edge).

## [1.3.0] - 2026-12-12

### Security
- **Form target validation rewrite (`content.js`):** Enforced exact host + port matching (with optional subdomain scope only for opted-in entries), rejected non-HTTP(S) schemes like `mailto:`, called DOM getters via prototypes to defeat DOM clobbering (`form.elements`, `form.getAttribute`), checked `<input type="image" formaction>`, and used HTML-spec ASCII-only whitespace stripping to block `U+00A0` + `<base href>` bypasses.
- **Sandboxed document isolation (`app.js`, `content.js`):** Changed popup fill to send only the entry `id` (never plaintext passwords) so `background.js` validates `sender.origin` and `urlMatches` uniformly; exited `content.js` immediately when `window.origin === 'null'`.
- **Clickjacking & stealth hardening (`content.js`):** Closed the account menu on scroll/resize, enforced `intersectionRatio >= 0.99` and position-stability re-arming inside `guard()`, randomized the Shadow DOM host tag and removed it when idle, shortened the `Tab` gesture window to 150 ms (single-use), and verified `isTrusted` on captured usernames and `submit` events.
- **Locking & throttle hardening (`background.js`, `app.js`):** Added `lockGen` to prevent async unlock/changePassword races from reviving a locked vault, added `lockAt` expiry verification after system sleep, added `app:status` to `NO_ACTIVITY`, persisted brute-force counters (`fails`/`lastFail`) in `chrome.storage.local`, serialized `app:exportCSV` inside `exclusive()`, checked `typeof autoLockMinutes === 'number'`, added `viewGen` render guards in `app.js`, and stopped buffering plaintext passwords in `storage.session` while locked.
- **Strict CSP & hardening (`manifest.json`, `offscreen.js`, `src/*`):** Tightened CSP to `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'`, moved inline styles to `app.css`, verified `!sender.tab` in `offscreen.js`, rejected `mailto:` in `parseUrl()`, capped backup salt length at 64 bytes, and fixed mid-field quotes in `parseCSV()`.
- **Passphrase generator (`src/crypto.js`):** Added an 82.5-bit pronounceable master passphrase generator to setup and password-change screens.
- **Browser test runner:** Added `tests/browser.test.mjs` and `tests/content.browser.html`.

## [1.2.1] - 2026-12-12

### Security
- Resolved form `action` and `formaction` against `document.baseURI` (handling `<base href>` and external `form=` buttons).
- Improved clipboard clearing in `offscreen.js` using a selected space inside `<textarea>`, retrying on vault lock if clearing failed.

## [1.2.0] - 2026-12-12

### Security
- Added `IntersectionObserver v2` Clickjacking guard (500 ms arming), gesture-gated menu opening, form `action` verification, and MV3 Offscreen Document 30-second clipboard clearing.
- Fixed lock-during-password-change race, blocked `http` pages from updating `https` entries, and added Arabic keyboard/dictionary checks.

## [1.1.0] - 2026-12-12

### Security
- Switched URL matching to exact host + port by default (opt-in subdomains) and fixed `www.com` normalization.
- Enforced `isTrusted` on login capture, preserved previous passwords in entry history, stopped web pages from extending auto-lock, fixed copy-on-write serialization (`mutate()`), added KDF upper bound (`10M`), required master password for plain CSV export, restricted `app:list` to metadata only, and added `tests/security.test.mjs`.

## [1.0.0] - 2026-12-12

- Initial release of Secure Vault: AES-256-GCM + PBKDF2-SHA256 (600k), local autofill, CSV import/export, encrypted backups, and password generator.
