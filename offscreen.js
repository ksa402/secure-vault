// Hidden offscreen document whose only job is clearing the clipboard.
// The popup closes the moment you click elsewhere and a tab loses clipboard access when it
// loses focus, so neither can reliably clear a copied password 30 seconds later. This
// document lives until the clear has happened (the background closes it afterwards).

let timer = null;

function clearClipboard() {
  // execCommand('copy') needs a real selection to copy from (with nothing selected it may do
  // nothing at all), so copy a single selected space: the password is replaced by " ".
  // This works without focus thanks to the clipboardWrite permission.
  const ta = document.getElementById('clip');
  ta.value = ' ';
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  ta.value = '';
  chrome.runtime.sendMessage({ type: 'app:clipCleared', ok }).catch(() => {});
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // only the background (no tab) talks to this document, never a content script
  if (sender.id !== chrome.runtime.id || sender.tab || msg?.target !== 'offscreen') return;
  clearTimeout(timer);
  if (msg.type === 'clip:clearLater') timer = setTimeout(clearClipboard, Math.min(Math.max(Number(msg.ms) || 30000, 1000), 120000));
  else if (msg.type === 'clip:clearNow') clearClipboard();
  sendResponse({ ok: true });
});
