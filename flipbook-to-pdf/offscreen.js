// Offscreen document: receives PDF bytes and returns a data: URL.
// We avoid blob: URLs here because `chrome.downloads.download()` can be finicky
// with blob URLs created in an offscreen document.

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type !== 'MAKE_PDF_DATA_URL') return;

  try {
    const bytes = msg.bytes; // ArrayBuffer
    const blob = new Blob([bytes], { type: 'application/pdf' });
    const fr = new FileReader();
    fr.onload = () => sendResponse({ ok: true, dataUrl: fr.result, size: blob.size });
    fr.onerror = () => sendResponse({ ok: false, error: 'Failed to encode PDF as data URL' });
    fr.readAsDataURL(blob);
  } catch (e) {
    sendResponse({ ok: false, error: e?.message || String(e) });
  }

  return true; // async
});

