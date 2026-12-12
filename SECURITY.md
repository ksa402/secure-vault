# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.3.x` | ✅ Actively supported |
| `< 1.3.0` | ❌ Unsupported — upgrade immediately |

## Cryptographic Specification

- **Cipher:** `AES-256-GCM` with 128-bit authentication tag and a fresh 96-bit cryptographically random IV (`crypto.getRandomValues`) on every vault write.
- **Key Derivation:** `PBKDF2-HMAC-SHA256`, 600,000 iterations, 128-bit random salt, UTF-8 NFC-normalized master password.
- **Backup Validation:** Encrypted backups require format `v: 1`, `PBKDF2-SHA256`, `100,000 ≤ iterations ≤ 10,000,000`, and `16 ≤ salt ≤ 64` bytes.
- **Password & Passphrase Generation:** Rejection sampling over `crypto.getRandomValues` (zero modulo bias). Generated master passphrases provide **82.5 bits** of uniform entropy (4 three-syllable words from 80 syllables + 2 digits).

## Threat Model & Defenses

Secure Vault is designed to defend against:
- **Untrusted / malicious websites & phishing domains:** Strict exact host + port matching, no `https → http` downgrade, opt-in subdomains, and rejection of `CSP: sandbox` opaque-origin documents.
- **HTML/CSS injection on a legitimate origin (no JS):** Form target validation covering `action`, `formaction`, `<input type="image">`, `<base href>` (including non-ASCII whitespace like `U+00A0`), explicit `method="get"` / `formmethod="get"`, DOM clobbering (`form.elements`, `form.getAttribute`), form ownership (`input.form`), viewport hit-testing, and invisible-text checks.
- **Clickjacking & extension probing:** Closed Shadow DOM with randomized host tag (removed on close), gesture-gated menu opening, close-on-scroll/resize, and `IntersectionObserver v2` (`intersectionRatio >= 0.99`, 500 ms stationary visibility guard).
- **Local browser-profile snooping while locked:** Only the encrypted vault blob is persisted to `chrome.storage.local`; session keys and pending captures are purged from `chrome.storage.session` on lock, sleep timeout (`lockAt`), OS lock (`Win+L`), and browser shutdown.

## Documented Architectural Trade-offs

1. **PBKDF2-SHA256 instead of Argon2id:** Keeps the extension 100% dependency-free and free of `'wasm-unsafe-eval'`. Mitigated by strong master-password enforcement and the built-in 82.5-bit passphrase generator.
2. **Extractable AES session key in `chrome.storage.session`:** Required for surviving MV3 Service Worker idle restarts; may be written to swap/`hiberfil.sys` if the machine hibernates while unlocked.
3. **Unencrypted `neverSave` host list:** Stored in `chrome.storage.local` settings; contains domain names only, never credentials.
4. **No AES-GCM AAD / Ciphertext Padding:** Backup file size leaks approximate entry count.
5. **OS Clipboard History (`Win+V`):** Web extensions cannot clear OS-level clipboard history.
6. **100 ms `IntersectionObserver v2` Floor & Arbitrary CSS Overlays:** `100 ms` is the minimum browser-enforced IOv2 sampling delay; purely visual CSS hiding (`pointer-events: none` opaque boxes, box-shadows) cannot be closed 100% without breaking legitimate styled login modals.

## Security Audit History

Four chronological internal/AI-assisted security audit reports (Arabic) are archived in [`docs/audits/`](docs/audits/):
- [`docs/audits/v1.0.0.md`](docs/audits/v1.0.0.md) — Initial audit (H1, H2, M1–M4, L1–L8)
- [`docs/audits/v1.2.1.md`](docs/audits/v1.2.1.md) — Second audit (M5, M6, L9–L13 + combined review findings)
- [`docs/audits/v1.3.0.md`](docs/audits/v1.3.0.md) — Third audit + real installed Edge E2E suite (M8, L14)
- [`docs/audits/v1.3.1.md`](docs/audits/v1.3.1.md) — Fourth audit (M10, L15)

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public issue with exploit details. Instead, use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the **Security** tab) or contact the maintainer directly. Please include:
- Affected file(s) and version
- Clear reproduction steps or a minimal test case
- Expected vs. actual behavior and impact assessment
