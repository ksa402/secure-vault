# Privacy Policy

**Effective Date:** December 12, 2026  
**Extension:** Secure Vault (خزنتي)

## Zero Data Collection

Secure Vault is a **100% local, offline** browser extension.

- **We do not collect, transmit, store, sell, or share any personal data, credentials, browsing history, telemetry, crash reports, or analytics.**
- **Zero network access:** The extension makes **no** network requests of any kind. Its Content Security Policy enforces `connect-src 'none'` and `default-src 'none'`.
- **Local-only storage:** Your encrypted vault (`AES-256-GCM`) and local preferences are stored exclusively on your own device using Chrome's `chrome.storage.local` API. While unlocked, the active session key is held temporarily in browser RAM (`chrome.storage.session`) and cleared on lock or browser exit.

## Permission Justifications

| Permission | Why it is required |
|---|---|
| `storage` | Store the encrypted vault blob and local auto-lock preferences on your device, and keep the temporary session key in RAM while unlocked. |
| `alarms` | Trigger the inactivity auto-lock timer and clean up expired pending login prompts. |
| `idle` | Automatically lock the vault when your operating system screen locks (e.g., `Win+L`). |
| `activeTab` | Match saved entries to the active tab's URL when you open the extension popup. |
| `offscreen` | Run a short-lived local offscreen document to reliably clear copied passwords from the clipboard after 30 seconds even after the popup closes. |
| `clipboardWrite` | Overwrite the clipboard with a blank space when the 30-second timer expires or when the vault locks. The extension **never** requests `clipboardRead`. |
| Content script (`http://*/*`, `https://*/*`) | Detect login forms, display the closed Shadow DOM account menu on user interaction, and offer to save submitted logins locally. No page content ever leaves your device. |

## Contact

Questions regarding this privacy policy can be submitted via the GitHub repository's Issues page.
