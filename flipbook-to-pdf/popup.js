let tabId = null;
let port  = null;
let lastBookInfo = null;

// ── Init: inject content script, auto-fill page count ─────────
async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab.id;

  try {
    await chrome.scripting.executeScript({
      target: { tabId, allFrames: true },
      files: ['content.js'],
    });
  } catch (_) {
    setStatus('Cannot access this page (restricted URL).', 'err');
    document.getElementById('btn-start').disabled = true;
    return;
  }

  // Try auto-detection to pre-fill Pages field
  setStatus('Detecting…', 'busy');
  try {
    const info = await ask({ type: 'DETECT' });
    lastBookInfo = info || null;
    if (info?.pages > 0) {
      document.getElementById('inp-pages').value = info.pages;
      setStatus(`Detected ${info.pages} pages — edit if needed.`, 'ok');
    } else {
      setStatus('Set page count manually and start.', 'warn');
    }
  } catch (_) {
    lastBookInfo = null;
    setStatus('Set page count manually and start.', 'warn');
  }

  // Range toggle: All pages vs Custom
  const rangeEl = document.getElementById('inp-range');
  const pagesEl = document.getElementById('inp-pages');
  function syncRangeUI() {
    const mode = rangeEl.value || 'custom';
    pagesEl.disabled = mode === 'all';
    pagesEl.style.opacity = mode === 'all' ? '0.65' : '';
  }
  rangeEl.addEventListener('change', syncRangeUI);
  syncRangeUI();
}

// ── Read form values ──────────────────────────────────────────
function getParams() {
  let name = document.getElementById('inp-name').value.trim() || 'flipbook';
  if (!name.toLowerCase().endsWith('.pdf')) name += '.pdf';
  const startPage = Math.max(1, parseInt(document.getElementById('inp-start').value) || 1);
  const rangeMode = document.getElementById('inp-range').value || 'custom';

  let pages = Math.max(1, parseInt(document.getElementById('inp-pages').value) || 10);
  if (rangeMode === 'all') {
    const detected = lastBookInfo?.pages;
    if (typeof detected === 'number' && detected > 0) {
      pages = Math.max(1, detected - startPage + 1);
    }
  }

  return {
    pages,
    delay:     Math.max(0, parseInt(document.getElementById('inp-delay').value) || 100),
    startPage,
    rangeMode,
    area:      document.getElementById('inp-area').value || 'book',
    split:     (document.getElementById('inp-split').value || 'off') === 'on',
    filename:  name,
  };
}

// ── Start capture ─────────────────────────────────────────────
document.getElementById('btn-start').addEventListener('click', () => {
  const params = getParams();

  document.getElementById('btn-start').style.display = 'none';
  document.getElementById('btn-stop').style.display  = '';
  document.getElementById('bar-wrap').style.display  = 'block';
  document.getElementById('bar-fill').style.width    = '0%';
  setStatus('Starting…', 'busy');

  port = chrome.runtime.connect({ name: 'popup' });
  port.onMessage.addListener(onBgMsg);
  port.onDisconnect.addListener(() => { port = null; });
  port.postMessage({ type: 'START', tabId, params, bookInfo: lastBookInfo });
});

// ── Stop ──────────────────────────────────────────────────────
document.getElementById('btn-stop').addEventListener('click', () => {
  if (port) port.postMessage({ type: 'CANCEL' });
  resetUI();
  setStatus('Stopped.', 'warn');
});

// ── Messages from background ──────────────────────────────────
function onBgMsg(m) {
  if (m.type === 'PROGRESS') {
    const pct = Math.round((m.current / m.total) * 100);
    document.getElementById('bar-fill').style.width = pct + '%';
    setStatus(`Capturing page ${m.current} / ${m.total}…`, 'busy');
  }
  if (m.type === 'BUILDING') {
    document.getElementById('bar-fill').style.width = '98%';
    setStatus('Building PDF…', 'busy');
  }
  if (m.type === 'DONE') {
    document.getElementById('bar-fill').style.width = '100%';
    const bytes = typeof m.size === 'number' ? m.size : null;
    setStatus2(bytes ? `PDF bytes: ${bytes}` : '');
    const kb = bytes ? Math.round((bytes / 1024) * 10) / 10 : null;
    setStatus(kb ? `Downloaded — ${m.filename} (${kb} KB)` : `Downloaded — ${m.filename}`, 'ok');
    resetUI();
  }
  if (m.type === 'WARN') {
    setStatus2(m.message || 'Warning');
  }
  if (m.type === 'ERROR') {
    setStatus(m.message, 'err');
    resetUI();
  }
}

// ── Helpers ───────────────────────────────────────────────────
function resetUI() {
  document.getElementById('btn-stop').style.display  = 'none';
  document.getElementById('btn-start').style.display = '';
}

function setStatus(text, cls = '') {
  const el = document.getElementById('status');
  el.textContent = text;
  el.className   = 'status' + (cls ? ' ' + cls : '');
}

function setStatus2(text) {
  const el = document.getElementById('status2');
  if (!el) return;
  el.textContent = text || '';
  el.className = 'status';
}

function ask(payload) {
  return new Promise((resolve, reject) => {
    chrome.tabs.sendMessage(tabId, payload, res => {
      if (chrome.runtime.lastError) reject(chrome.runtime.lastError);
      else resolve(res);
    });
  });
}

init();
