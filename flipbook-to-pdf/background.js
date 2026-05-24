// Service worker — coordinates capture across pages, builds PDF, downloads.

let activePort = null;
let running    = false;
const downloadsExpectedSize = new Map(); // downloadId -> expected byte length
const preferredFrameByTab = new Map(); // tabId -> frameId

chrome.downloads.onChanged.addListener(delta => {
  if (!delta?.id) return;
  if (!downloadsExpectedSize.has(delta.id)) return;

  const done =
    (delta.state && delta.state.current === 'complete') ||
    (delta.error && delta.error.current);

  if (!done) return;

  const expected = downloadsExpectedSize.get(delta.id);
  downloadsExpectedSize.delete(delta.id);

  // Best-effort: compare bytes received to expected and report if mismatched
  chrome.downloads.search({ id: delta.id }, items => {
    const it = items && items[0];
    const received = it?.bytesReceived ?? null;
    const total = it?.totalBytes ?? null;
    if (expected != null && received != null && received !== expected) {
      push({
        type: 'WARN',
        message: `Downloaded bytes (${received}) != expected (${expected}). File may be corrupted.`,
      });
    } else if (expected != null && total != null && total > 0 && total !== expected) {
      push({
        type: 'WARN',
        message: `Download totalBytes (${total}) != expected (${expected}). File may be corrupted.`,
      });
    }
  });

});

async function sendToContent(tabId, msg) {
  const cached = preferredFrameByTab.get(tabId);
  if (typeof cached === 'number') {
    try {
      return await sendToFrame(tabId, cached, msg);
    } catch (_) {
      preferredFrameByTab.delete(tabId);
    }
  }

  const frames = await getAllFrames(tabId);
  // Try deepest frames first (viewer is often nested)
  frames.sort((a, b) => (b.parentFrameId ?? -1) - (a.parentFrameId ?? -1));

  // Special-case DETECT: probe all frames and pick the best match (highest total pages).
  if (msg?.type === 'DETECT') {
    let best = null;
    let bestFrameId = null;
    let lastErr = null;

    for (const f of frames) {
      try {
        const res = await sendToFrame(tabId, f.frameId, msg);
        const tot = (res?.totalPages || res?.pages || 0) | 0;
        if (!best || tot > ((best.totalPages || best.pages || 0) | 0)) {
          best = res;
          bestFrameId = f.frameId;
        }
      } catch (e) {
        lastErr = e;
      }
    }

    if (best && bestFrameId != null) {
      preferredFrameByTab.set(tabId, bestFrameId);
      return best;
    }
    throw lastErr || new Error('No frame responded');
  }

  let lastErr = null;
  for (const f of frames) {
    try {
      const res = await sendToFrame(tabId, f.frameId, msg);
      preferredFrameByTab.set(tabId, f.frameId);
      return res;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('No frame responded');
}

function getAllFrames(tabId) {
  return new Promise(resolve => {
    chrome.webNavigation.getAllFrames({ tabId }, frames => resolve(frames || [{ frameId: 0, parentFrameId: -1 }]));
  });
}

function sendToFrame(tabId, frameId, msg) {
  return new Promise((resolve, reject) => {
    chrome.tabs.sendMessage(tabId, msg, { frameId }, res => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else resolve(res);
    });
  });
}

// ── Port from popup ────────────────────────────────────────────
chrome.runtime.onConnect.addListener(port => {
  if (port.name !== 'popup') return;
  activePort = port;

  port.onMessage.addListener(async msg => {
    if (msg.type === 'START') {
      running = true;
      await runCapture(msg.tabId, msg.params, msg.bookInfo || {});
    }
    if (msg.type === 'CANCEL') {
      running = false;
    }
  });

  port.onDisconnect.addListener(() => { activePort = null; });
});

// ── Main capture loop ─────────────────────────────────────────
async function runCapture(tabId, params, bookInfo) {
  const images      = [];
  let total       = params.pages;
  const delayMs     = params.delay;
  const startPage   = params.startPage - 1; // 0-indexed
  const filename    = params.filename;
  const captureMode = bookInfo.captureMode || 'screenshot';
  const captureArea = params.area || 'book'; // 'book' | 'window'
  const splitSpread = !!params.split; // split 2-page spread into two PDF pages
  const rangeMode   = params.rangeMode || 'custom'; // 'all' | 'custom'

  try {
    const tab = await chrome.tabs.get(tabId);
    const isFlipHtml5 = isFlipHtml5Url(tab.url);

    // If user chose "All pages", compute capture count from detected total pages.
    if (rangeMode === 'all') {
      try {
        const info = await sendToContent(tabId, { type: 'DETECT' });
        const detectedTotal = info?.totalPages || info?.pages;
        if (typeof detectedTotal === 'number' && detectedTotal > 0) {
          total = Math.max(1, detectedTotal - (startPage + 1) + 1);
        } else {
          push({ type: 'WARN', message: 'Could not detect total pages; falling back to custom page count.' });
        }
      } catch (_) {
        push({ type: 'WARN', message: 'Could not detect total pages; falling back to custom page count.' });
      }
    }

    let captured = 0;
    let spreadIndex = 0;
    let prevSig = null;
    const seenSigs = new Set(); // dedupe final PDF pages by image signature
    let skippedDupes = 0;
    let contentBounds = null; // auto-crop bounds detected from first page, applied to all

    // For 2-page viewers, turning one "spread" advances by 2 pages.
    const pageStep = (isFlipHtml5 && splitSpread) ? 2 : 1;

    // Safety: prevent infinite loops if navigation is blocked or images never change.
    const maxSpreads = Math.max(25, total * 10);
    while (captured < total && spreadIndex < maxSpreads) {
      if (!running) return;

      const targetPage = startPage + spreadIndex * pageStep;

      if (isFlipHtml5) {
        await gotoFlipHtml5Page(tabId, tab.url, targetPage);
        await sleep(Math.max(delayMs, 900));
      } else if (targetPage > 0 || spreadIndex > 0) {
        await sendToContent(tabId, { type: 'GOTO_PAGE', page: targetPage });
        await sleep(Math.max(delayMs, 500));
      } else {
        await sleep(delayMs);
      }

      // Whole-window capture forces screenshot mode (canvas direct capture is book-only)
      const effectiveMode = (captureArea === 'window') ? 'screenshot' : captureMode;

      const { jpeg: rawJpeg, sig } = await captureWithRetry(tab, tabId, effectiveMode, prevSig, captureArea);
      prevSig = sig;

      // Auto-crop: detect content bounds from first page, apply consistently to all pages.
      if (contentBounds === null) {
        contentBounds = (await detectContentBounds(rawJpeg)) || false;
        if (contentBounds) {
          push({ type: 'WARN', message: `Auto-crop: detected content at ${contentBounds.sx},${contentBounds.sy} size ${contentBounds.sw}×${contentBounds.sh}` });
        }
      }
      const jpeg = contentBounds ? await cropJpeg(rawJpeg, contentBounds) : rawJpeg;

      if (splitSpread) {
        const halves = await splitJpegIntoTwo(jpeg);
        const [left, right] = halves;

        const leftSig = adler32(left.bytes);
        const rightSig = adler32(right.bytes);

        if (!seenSigs.has(leftSig) && captured < total) {
          seenSigs.add(leftSig);
          images.push(left);
          captured++;
          push({ type: 'PROGRESS', current: captured, total });
        } else {
          skippedDupes++;
        }
        if (!seenSigs.has(rightSig) && captured < total) {
          seenSigs.add(rightSig);
          images.push(right);
          captured++;
          push({ type: 'PROGRESS', current: captured, total });
        } else {
          skippedDupes++;
        }
      } else {
        const pageSig = adler32(jpeg.bytes);
        if (!seenSigs.has(pageSig)) {
          seenSigs.add(pageSig);
          images.push(jpeg);
          captured++;
          push({ type: 'PROGRESS', current: captured, total });
        } else {
          skippedDupes++;
        }
      }

      spreadIndex++;
    }

    if (captured < total) {
      push({
        type: 'WARN',
        message: `Stopped early: captured ${captured}/${total}. Duplicate pages skipped: ${skippedDupes}. Try increasing Delay.`,
      });
    } else if (skippedDupes > 0) {
      push({ type: 'WARN', message: `Duplicate pages skipped: ${skippedDupes}.` });
    }

    if (!running) return;

    push({ type: 'BUILDING' });
    const pdfBytes = buildPDF(images);

    const pdfBuf = pdfBytes.buffer.slice(pdfBytes.byteOffset, pdfBytes.byteOffset + pdfBytes.byteLength);
    // Minimal sanity checks before we even try to download.
    if (!looksLikePdf(pdfBytes)) throw new Error('Generated bytes do not look like a PDF (missing header/EOF).');
    const dl = await downloadPdfViaDataUrl(pdfBytes, filename);
    if (!dl?.ok) throw new Error(dl?.error || 'Download failed');
    push({ type: 'DONE', filename, size: dl.size ?? pdfBuf.byteLength });

  } catch (err) {
    push({ type: 'ERROR', message: err.message || String(err) });
  }

  running = false;
}

function isFlipHtml5Url(url) {
  try {
    const u = new URL(url);
    return u.hostname.endsWith('fliphtml5.com');
  } catch (_) {
    return false;
  }
}

async function gotoFlipHtml5Page(tabId, tabUrl, pageIndex) {
  const pageNum = pageIndex + 1;
  let base = tabUrl;
  try {
    base = new URL(tabUrl);
    base.hash = '';
    base = base.toString();
  } catch (_) {
    base = String(tabUrl).split('#')[0];
  }

  const target = `${base}#p=${pageNum}`;

  await new Promise((resolve, reject) => {
    chrome.tabs.update(tabId, { url: target }, () => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else resolve();
    });
  });
}

async function captureWithRetry(tab, tabId, captureMode, prevSig, captureArea) {
  const maxTries = 20;
  const waitMs = 250;
  let last = null;

  for (let t = 0; t < maxTries; t++) {
    if (!running) throw new Error('Cancelled');

    let jpeg = null;
    let info = null;

    if (captureMode === 'direct-canvas') {
      const res = await sendToContent(tabId, { type: 'CAPTURE_CANVAS' });
      if (res?.dataUrl) jpeg = await dataUrlToJpeg(res.dataUrl, res.width, res.height);
    }

    if (!jpeg) {
      info = await sendToContent(tabId, { type: 'GET_RECT' });
      const png = await captureTab(tab.windowId);
      const rect = (captureArea === 'book') ? (info?.rect ?? null) : null;
      jpeg = await pngToJpeg(png, rect, info?.dpr ?? 1);
    }

    const sig = adler32(jpeg.bytes);
    last = { jpeg, sig };
    if (prevSig == null || sig !== prevSig) return last;

    await sleep(waitMs);
  }

  // Give back the last capture even if identical (better than failing hard),
  // but surface a warning so the user knows pages didn't change.
  push({ type: 'WARN', message: 'Page did not change between captures (viewer may block navigation).' });
  return last;
}

async function splitJpegIntoTwo(jpeg) {
  const blob = new Blob([jpeg.bytes], { type: 'image/jpeg' });
  const bitmap = await createImageBitmap(blob);
  const w = bitmap.width;
  const h = bitmap.height;
  const halfW = Math.max(1, Math.floor(w / 2));

  async function cropToJpeg(sx, sw) {
    const cv = new OffscreenCanvas(sw, h);
    const ctx = cv.getContext('2d');
    ctx.drawImage(bitmap, sx, 0, sw, h, 0, 0, sw, h);
    const jb = await cv.convertToBlob({ type: 'image/jpeg', quality: 0.92 });
    return { bytes: new Uint8Array(await jb.arrayBuffer()), width: sw, height: h };
  }

  const left = await cropToJpeg(0, halfW);
  const right = await cropToJpeg(w - halfW, halfW);
  return [left, right];
}

// Auto-crop: scan from each edge to find first non-background row/column.
// Returns { sx, sy, sw, sh } crop rect in image pixels, or null if no useful crop found.
async function detectContentBounds(jpeg) {
  const blob   = new Blob([jpeg.bytes], { type: 'image/jpeg' });
  const bitmap = await createImageBitmap(blob);
  const W = bitmap.width, H = bitmap.height;
  const cv  = new OffscreenCanvas(W, H);
  const ctx = cv.getContext('2d');
  ctx.drawImage(bitmap, 0, 0);
  const data = ctx.getImageData(0, 0, W, H).data; // RGBA, row-major

  function px(x, y) {
    const i = (y * W + x) * 4;
    return [data[i], data[i + 1], data[i + 2]];
  }

  // Estimate background from the four corners (average)
  const corners = [px(0, 0), px(W - 1, 0), px(0, H - 1), px(W - 1, H - 1)];
  const bg = corners.reduce((a, c) => [a[0] + c[0], a[1] + c[1], a[2] + c[2]], [0, 0, 0])
                    .map(v => Math.round(v / 4));

  const THRESH = 30; // per-channel tolerance for "is background"
  function isBg(x, y) {
    const [r, g, b] = px(x, y);
    return Math.abs(r - bg[0]) + Math.abs(g - bg[1]) + Math.abs(b - bg[2]) < THRESH * 3;
  }

  const STEP = 4; // sample every Nth pixel for speed

  let top = 0;
  outer1: for (let y = 0; y < H; y += STEP)
    for (let x = 0; x < W; x += STEP)
      if (!isBg(x, y)) { top = y; break outer1; }

  let bot = H - 1;
  outer2: for (let y = H - 1; y >= 0; y -= STEP)
    for (let x = 0; x < W; x += STEP)
      if (!isBg(x, y)) { bot = y; break outer2; }

  let left = 0;
  outer3: for (let x = 0; x < W; x += STEP)
    for (let y = 0; y < H; y += STEP)
      if (!isBg(x, y)) { left = x; break outer3; }

  let right = W - 1;
  outer4: for (let x = W - 1; x >= 0; x -= STEP)
    for (let y = 0; y < H; y += STEP)
      if (!isBg(x, y)) { right = x; break outer4; }

  const sw = right - left + 1;
  const sh = bot - top + 1;

  // Skip crop if: content area is tiny, or margins are negligible
  if (sw < W * 0.3 || sh < H * 0.3) return null;
  if (left < 4 && top < 4 && (W - 1 - right) < 4 && (H - 1 - bot) < 4) return null;

  return { sx: left, sy: top, sw, sh };
}

async function cropJpeg(jpeg, bounds) {
  const { sx, sy, sw, sh } = bounds;
  const blob   = new Blob([jpeg.bytes], { type: 'image/jpeg' });
  const bitmap = await createImageBitmap(blob);
  const cv  = new OffscreenCanvas(sw, sh);
  cv.getContext('2d').drawImage(bitmap, sx, sy, sw, sh, 0, 0, sw, sh);
  const jb = await cv.convertToBlob({ type: 'image/jpeg', quality: 0.92 });
  return { bytes: new Uint8Array(await jb.arrayBuffer()), width: sw, height: sh };
}

function adler32(bytes) {
  let a = 1, b = 0;
  const MOD = 65521;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % MOD;
    b = (b + a) % MOD;
  }
  return ((b << 16) | a) >>> 0;
}

function looksLikePdf(bytes) {
  // bytes: Uint8Array
  if (!bytes || bytes.length < 12) return false;
  // %PDF-
  if (bytes[0] !== 0x25 || bytes[1] !== 0x50 || bytes[2] !== 0x44 || bytes[3] !== 0x46 || bytes[4] !== 0x2d) return false;
  // %%EOF near the end (allow trailing newlines)
  const tail = bytes.subarray(Math.max(0, bytes.length - 64));
  const s = new TextDecoder('ascii').decode(tail);
  return s.includes('%%EOF');
}

function bytesToBase64(bytes) {
  // bytes: Uint8Array -> base64 string (without data: prefix)
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const sub = bytes.subarray(i, i + chunk);
    bin += String.fromCharCode(...sub);
  }
  return btoa(bin);
}

async function downloadPdfViaDataUrl(pdfBytes, filename) {
  const b64 = bytesToBase64(pdfBytes);
  const dataUrl = `data:application/pdf;base64,${b64}`;
  return new Promise(resolve => {
    chrome.downloads.download({ url: dataUrl, filename, saveAs: false }, downloadId => {
      if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
      else {
        downloadsExpectedSize.set(downloadId, pdfBytes.byteLength);
        resolve({ ok: true, size: pdfBytes.byteLength, downloadId });
      }
    });
  });
}

// ── Image helpers ─────────────────────────────────────────────

// Decode a data URL to a Uint8Array without using fetch()
// (fetch() of data URLs is unreliable inside MV3 service workers)
function dataUrlToBytes(dataUrl) {
  const b64 = dataUrl.slice(dataUrl.indexOf(',') + 1);
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

async function dataUrlToJpeg(dataUrl, origW, origH) {
  const mime   = dataUrl.slice(5, dataUrl.indexOf(';'));
  const blob   = new Blob([dataUrlToBytes(dataUrl)], { type: mime });
  const bitmap = await createImageBitmap(blob);
  const w = origW || bitmap.width;
  const h = origH || bitmap.height;
  const cv = new OffscreenCanvas(w, h);
  cv.getContext('2d').drawImage(bitmap, 0, 0, w, h);
  const jb = await cv.convertToBlob({ type: 'image/jpeg', quality: 0.92 });
  return { bytes: new Uint8Array(await jb.arrayBuffer()), width: w, height: h };
}

async function pngToJpeg(pngDataUrl, rect, dpr) {
  const blob   = new Blob([dataUrlToBytes(pngDataUrl)], { type: 'image/png' });
  const bitmap = await createImageBitmap(blob);

  let sx = 0, sy = 0, sw = bitmap.width, sh = bitmap.height;
  if (rect) {
    sx = Math.max(0, Math.round(rect.x * dpr));
    sy = Math.max(0, Math.round(rect.y * dpr));
    sw = Math.min(bitmap.width  - sx, Math.round(rect.width  * dpr));
    sh = Math.min(bitmap.height - sy, Math.round(rect.height * dpr));
  }
  sw = Math.max(sw, 1);
  sh = Math.max(sh, 1);

  const cv = new OffscreenCanvas(sw, sh);
  cv.getContext('2d').drawImage(bitmap, sx, sy, sw, sh, 0, 0, sw, sh);
  const jb = await cv.convertToBlob({ type: 'image/jpeg', quality: 0.92 });
  return { bytes: new Uint8Array(await jb.arrayBuffer()), width: sw, height: sh };
}

async function captureTab(windowId) {
  return new Promise(resolve =>
    chrome.tabs.captureVisibleTab(windowId, { format: 'png' }, resolve)
  );
}

// ── Messaging ─────────────────────────────────────────────────
function push(msg) { try { activePort?.postMessage(msg); } catch (_) {} }

function sendToContent(tabId, msg) {
  return new Promise((resolve, reject) => {
    chrome.tabs.sendMessage(tabId, msg, res => {
      if (chrome.runtime.lastError) reject(chrome.runtime.lastError);
      else resolve(res);
    });
  });
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ── PDF Builder (two-pass) ────────────────────────────────────
//
// Two-pass strategy: build each PDF object as its own Uint8Array first,
// then compute xref byte offsets by summing lengths — never track offsets
// while writing, which is error-prone.
//
// Object numbering:
//   1         → Catalog
//   2         → Pages
//   3 + i*3   → Page i        (MediaBox = image size)
//   4 + i*3   → Content stream (q W 0 0 H 0 0 cm /ImN Do Q)
//   5 + i*3   → Image XObject (JPEG via /DCTDecode)
//
function buildPDF(images) {
  const enc = new TextEncoder();

  // Encode a plain ASCII string to bytes
  function e(str) { return enc.encode(str); }

  // Concatenate multiple Uint8Arrays into one
  function cat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let i = 0;
    for (const p of parts) { out.set(p, i); i += p.length; }
    return out;
  }

  const N = images.length;

  // ── Pass 1: build each object as bytes ───────────────────────
  const objs = {}; // object-number → Uint8Array

  objs[1] = e('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

  const kids = Array.from({ length: N }, (_, i) => `${3 + i * 3} 0 R`).join(' ');
  objs[2] = e(`2 0 obj\n<< /Type /Pages /Kids [${kids}] /Count ${N} >>\nendobj\n`);

  for (let i = 0; i < N; i++) {
    const { bytes, width: w, height: h } = images[i];
    const pn = 3 + i * 3; // Page
    const cn = 4 + i * 3; // Content stream
    const xn = 5 + i * 3; // Image XObject

    // Content stream: scale the coordinate system to page size, then paint image
    const cs = e(`q ${w} 0 0 ${h} 0 0 cm /Im${i + 1} Do Q`);
    objs[cn] = cat(
      e(`${cn} 0 obj\n<< /Length ${cs.length} >>\nstream\n`),
      cs,
      e('\nendstream\nendobj\n')
    );

    // JPEG image — embedded raw with DCTDecode; no /ColorSpace needed for JFIF
    objs[xn] = cat(
      e(`${xn} 0 obj\n<< /Type /XObject /Subtype /Image` +
        ` /Width ${w} /Height ${h}` +
        ` /ColorSpace /DeviceRGB /BitsPerComponent 8` +
        ` /Filter /DCTDecode /Length ${bytes.length} >>\nstream\n`),
      bytes,
      e('\nendstream\nendobj\n')
    );

    objs[pn] = e(
      `${pn} 0 obj\n<< /Type /Page /Parent 2 0 R` +
      ` /MediaBox [0 0 ${w} ${h}]` +
      ` /Contents ${cn} 0 R` +
      ` /Resources << /XObject << /Im${i + 1} ${xn} 0 R >> >> >>\nendobj\n`
    );
  }

  // ── Pass 2: measure offsets, write xref, assemble ────────────
  const header   = e('%PDF-1.4\n');
  const objOrder = [1, 2, ...Array.from({ length: N }, (_, i) => [3+i*3, 4+i*3, 5+i*3]).flat()];
  const off      = {};

  let pos = header.length;
  for (const n of objOrder) {
    off[n] = pos;
    pos   += objs[n].length;
  }

  // Cross-reference table — each entry is exactly 20 bytes
  const totalObjs = 2 + N * 3;
  let xrefStr = `xref\n0 ${totalObjs + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= totalObjs; i++) {
    xrefStr += String(off[i]).padStart(10, '0') + ' 00000 n \n';
  }
  const xrefBytes  = e(xrefStr);
  const xrefOffset = pos; // byte position of the xref table

  const trailer = e(
    `trailer\n<< /Size ${totalObjs + 1} /Root 1 0 R >>\n` +
    `startxref\n${xrefOffset}\n%%EOF\n`
  );

  return cat(header, ...objOrder.map(n => objs[n]), xrefBytes, trailer);
}
