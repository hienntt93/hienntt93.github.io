// Injected into the flipbook page.
// Detects book structure, navigates pages, captures canvas frames.

(function () {
  // Guard: only install listener once
  if (window.__fbPdfInstalled) return;
  window.__fbPdfInstalled = true;

  // Track cursor position; many flipbook viewers only show page-turn hotspots
  // when the pointer is inside the actual book area.
  let lastMouse = { x: null, y: null };
  window.addEventListener('mousemove', e => {
    lastMouse = { x: e.clientX, y: e.clientY };
  }, { passive: true });

  let state = {
    type: null,       // 'canvas' | 'img' | 'screenshot'
    captureMode: null,// 'direct-canvas' | 'screenshot'
    pages: 0,
    currentPage: 0,
    bookEl: null,
    nextBtn: null,
    prevBtn: null,
    pageInput: null,
    allCanvases: [],
  };

  chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
    if (msg.type === 'DETECT') {
      reply(detect());
      return false;
    }
    if (msg.type === 'GET_PAGE_INFO') {
      reply(getPageInfo());
      return false;
    }
    if (msg.type === 'GOTO_PAGE') {
      gotoPage(msg.page).then(info => reply(info));
      return true; // async
    }
    if (msg.type === 'CAPTURE_CANVAS') {
      reply(captureCurrentCanvas());
      return false;
    }
    if (msg.type === 'GET_RECT') {
      // Re-evaluate book element lazily (handles viewers that re-render the DOM)
      state.bookEl = pickBookElement(state.bookEl);
      reply({
        rect: state.bookEl ? getRect(state.bookEl) : null,
        dpr: window.devicePixelRatio || 1,
      });
      return false;
    }
  });

  // ── Detection ──────────────────────────────────────────────────
  function detect() {
    const navBtns  = findNavButtons();
    const info = getPageInfo(navBtns);
    const pageCount = info.total || guessPageCount(navBtns);
    const { bookEl, canvases, imgs, type } = findBookElements();

    state.type       = type;
    state.pages      = pageCount || (type === 'img' ? imgs.length : 0);
    state.currentPage = 0;
    state.bookEl     = pickBookElement(bookEl);
    state.nextBtn    = navBtns.next;
    state.prevBtn    = navBtns.prev;
    state.pageInput  = navBtns.input;
    state.allCanvases = canvases;

    // Can we capture canvas directly? Try toDataURL on the first canvas.
    let canvasDirect = false;
    if (canvases.length > 0) {
      try {
        canvases[0].toDataURL('image/jpeg', 0.5);
        canvasDirect = true;
      } catch (_) {}
    }
    state.captureMode = canvasDirect ? 'direct-canvas' : 'screenshot';

    return {
      pages: state.pages,
      currentPage: info.current || 0,
      totalPages: info.total || 0,
      bookType: type,
      captureMode: state.captureMode,
      rect: state.bookEl ? getRect(state.bookEl) : null,
      dpr: window.devicePixelRatio || 1,
    };
  }

  function getPageInfo(navBtns) {
    // Returns { current, total } if detectable.
    const out = { current: 0, total: 0 };

    // 1) Any numeric input with max is a strong signal.
    const inputs = [
      navBtns?.input,
      ...document.querySelectorAll('input[type="number"][max], input[max][type="number"]'),
    ].filter(Boolean);
    for (const inp of inputs) {
      const max = parseInt(inp.max, 10);
      if (Number.isFinite(max) && max > out.total) out.total = max;
      const val = parseInt(inp.value, 10);
      if (Number.isFinite(val) && val > 0) out.current = val;
    }

    // 2) FlipHTML5 and many viewers show "2 / 96" or "2 of 96"
    const candidates = [];
    const root = document.body;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const t = node.textContent.trim();
      if (!t) continue;
      if (t.length > 80) continue;
      // Match: "2/96", "2 / 96", "2 of 96"
      const m = t.match(/\b(\d{1,4})\s*(?:\/|of)\s*(\d{1,4})\b/i);
      if (m) {
        const cur = +m[1];
        const tot = +m[2];
        if (tot > 1 && tot < 5000) candidates.push({ cur, tot });
      }
    }
    if (candidates.length) {
      // Choose the largest total (most likely the real page count)
      candidates.sort((a, b) => b.tot - a.tot);
      out.total = Math.max(out.total, candidates[0].tot);
      out.current = out.current || candidates[0].cur;
    }

    // 3) Data attributes on any element
    const attrEl = document.querySelector('[data-total-pages],[data-page-count],[data-pages],[data-num-pages]');
    if (attrEl) {
      const v = attrEl.dataset.totalPages || attrEl.dataset.pageCount || attrEl.dataset.pages || attrEl.dataset.numPages;
      const tot = parseInt(v, 10);
      if (Number.isFinite(tot) && tot > out.total) out.total = tot;
    }

    // 4) Inline script/config scraping (helps FlipHTML5 where UI text isn't accessible)
    const scriptTot = findTotalPagesInScripts();
    if (scriptTot && scriptTot > out.total) out.total = scriptTot;

    return out;
  }

  function findTotalPagesInScripts() {
    // Look for common config keys in inline scripts / JSON blobs.
    // Keep it cheap: only scan the first N inline scripts and cap size.
    const re = /\b(totalPages|totalPage|pageCount|numPages|pagesCount|pageTotal)\b\s*[:=]\s*["']?(\d{1,4})["']?/ig;
    const scripts = [...document.scripts].slice(0, 30);
    let best = 0;
    for (const s of scripts) {
      if (s.src) continue; // skip external
      const txt = (s.textContent || '').trim();
      if (!txt) continue;
      if (txt.length > 200_000) continue;
      let m;
      while ((m = re.exec(txt))) {
        const n = parseInt(m[2], 10);
        if (Number.isFinite(n) && n > best && n < 5000) best = n;
      }
    }
    return best || 0;
  }

  function pickBookElement(current) {
    // If we already have a decent element, keep it.
    if (current) {
      const r = current.getBoundingClientRect?.();
      if (r && r.width >= 250 && r.height >= 250) return current;
    }

    // Prefer the element under the cursor (matches "where page flips").
    const p = pickFromPointer();
    if (p) return p;

    // Fallback: element under center of viewport.
    const c = pickFromCenter();
    if (c) return c;

    // Final fallback: existing detection.
    return current || null;
  }

  function pickFromPointer() {
    if (lastMouse.x == null || lastMouse.y == null) return null;
    return refineBookCandidate(document.elementFromPoint(lastMouse.x, lastMouse.y));
  }

  function pickFromCenter() {
    const x = Math.round(window.innerWidth / 2);
    const y = Math.round(window.innerHeight / 2);
    return refineBookCandidate(document.elementFromPoint(x, y));
  }

  function refineBookCandidate(el) {
    if (!el) return null;

    // Prefer a visible canvas/image inside the hovered element (common in viewers).
    const canvas = el.closest?.('canvas') || el.querySelector?.('canvas');
    if (canvas) {
      const r = canvas.getBoundingClientRect();
      if (r.width >= 250 && r.height >= 250) return canvas;
    }
    const img = el.closest?.('img') || el.querySelector?.('img');
    if (img) {
      const r = img.getBoundingClientRect();
      if (r.width >= 250 && r.height >= 250) return img;
    }

    // Walk up to find a large, interactive container.
    let cur = el;
    for (let i = 0; i < 8 && cur && cur !== document.body; i++) {
      const r = cur.getBoundingClientRect?.();
      if (r && r.width >= 300 && r.height >= 300) {
        // Avoid capturing the whole page layout; require it to fit in viewport reasonably.
        if (r.width <= window.innerWidth * 0.98 && r.height <= window.innerHeight * 0.98) {
          return cur;
        }
      }
      cur = cur.parentElement;
    }
    return null;
  }

  function findBookElements() {
    // 1. Canvas elements (most flipbook platforms)
    const canvases = [...document.querySelectorAll('canvas')]
      .filter(c => {
        const r = c.getBoundingClientRect();
        return r.width >= 250 && r.height >= 250;
      })
      .sort((a, b) => {
        const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
        return (rb.width * rb.height) - (ra.width * ra.height);
      });

    if (canvases.length > 0) {
      return {
        type: 'canvas',
        bookEl: commonAncestor(canvases) || canvases[0].parentElement || canvases[0],
        canvases,
        imgs: [],
      };
    }

    // 2. Large image elements (image-based viewers)
    const imgs = [...document.querySelectorAll('img')]
      .filter(img => img.naturalWidth >= 400 && img.naturalHeight >= 400)
      .filter(img => {
        const r = img.getBoundingClientRect();
        return r.width >= 250 && r.height >= 250;
      });

    if (imgs.length >= 2) {
      return {
        type: 'img',
        bookEl: commonAncestor(imgs) || imgs[0].parentElement,
        canvases: [],
        imgs,
      };
    }

    // 3. Fallback: screenshot mode (Issuu, custom viewers)
    const containers = [...document.querySelectorAll('[class*="flipbook"],[class*="flip-book"],[class*="viewer"],[id*="flipbook"],[id*="viewer"]')];
    const bookEl = containers.find(el => {
      const r = el.getBoundingClientRect();
      return r.width >= 400 && r.height >= 400;
    }) || null;

    return { type: 'screenshot', bookEl, canvases: [], imgs: [] };
  }

  function findNavButtons() {
    const NEXT = [
      '[aria-label*="next" i]', '[title*="next page" i]', '[title*="forward" i]',
      '[class*="btn-next" i]', '[class*="next-page" i]', '[class*="nextPage" i]',
      '[class*="flip-next" i]', '[id*="btn-next" i]', '[id*="next-page" i]',
      '.pf-ui-btn-next', '.flipbook-next', 'button[data-dir="next"]',
      '.turn-page-next', '.page-next', '[data-page-action="next"]',
    ];
    const PREV = NEXT.map(s => s.replace(/next/gi, m => {
      if (m === 'next') return 'prev';
      if (m === 'Next') return 'Prev';
      if (m === 'forward') return 'back';
      return m;
    }));
    const INPUTS = [
      'input[class*="page"][type="number"]', 'input[class*="current"][type="number"]',
      'input[id*="page"][type="number"]', '.page-input input', '#pageNum',
    ];

    let next = null, prev = null, input = null;
    for (const s of NEXT) { next = document.querySelector(s); if (next) break; }
    for (const s of PREV) { prev = document.querySelector(s); if (prev) break; }
    for (const s of INPUTS) { input = document.querySelector(s); if (input) break; }

    return { next, prev, input };
  }

  function guessPageCount(navBtns) {
    // Data attributes
    const attrEl = document.querySelector(
      '[data-total-pages],[data-page-count],[data-pages],[data-num-pages]'
    );
    if (attrEl) {
      const v = attrEl.dataset.totalPages || attrEl.dataset.pageCount ||
                attrEl.dataset.pages || attrEl.dataset.numPages;
      if (v && +v > 0) return +v;
    }
    // Input max
    if (navBtns.input?.max && +navBtns.input.max > 0) return +navBtns.input.max;
    // Text patterns: "of 20", "/ 20", "20 pages"
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const t = node.textContent.trim();
      const m = t.match(/(?:of|\/)\s*(\d+)\b/) || t.match(/^\s*(\d{1,4})\s*(?:pages?)?\s*$/i);
      if (m && +m[1] > 1 && +m[1] < 5000) return +m[1];
    }
    return 0;
  }

  // ── Navigation ─────────────────────────────────────────────────
  async function gotoPage(pageIndex) {
    const dpr = window.devicePixelRatio || 1;
    const delta = pageIndex - state.currentPage;

    // FlipHTML5: URL hash controls page (e.g. #p=2)
    // This is much more reliable than keyboard events inside their viewer.
    if (location.hostname.includes('fliphtml5.com')) {
      const targetHash = `#p=${pageIndex + 1}`;
      if (location.hash !== targetHash) {
        try {
          history.replaceState(null, '', targetHash);
        } catch (_) {
          location.hash = targetHash;
        }
        // Give the viewer time to re-render the page.
        await sleep(900);
      } else {
        await sleep(250);
      }
      state.currentPage = pageIndex;
      return {
        rect: state.bookEl ? getRect(state.bookEl) : null,
        dpr,
      };
    }

    if (state.pageInput) {
      // Direct page input (fastest)
      state.pageInput.focus();
      state.pageInput.value = pageIndex + 1;
      fire(state.pageInput, 'input');
      fire(state.pageInput, 'change');
      fireKey(state.pageInput, 'keydown', 'Enter');
      fireKey(state.pageInput, 'keyup',   'Enter');
      await sleep(700);

    } else if (delta !== 0) {
      // Click next/prev repeatedly
      const btn    = delta > 0 ? state.nextBtn : state.prevBtn;
      const clicks = Math.min(Math.abs(delta), 100); // safety cap
      for (let i = 0; i < clicks; i++) {
        if (btn) {
          btn.click();
        } else {
          // Keyboard fallback
          const key = delta > 0 ? 'ArrowRight' : 'ArrowLeft';
          const target = document.activeElement || document.documentElement;
          fireKey(target, 'keydown', key);
          fireKey(target, 'keyup',   key);
        }
        if (clicks > 1) await sleep(180);
      }
      await sleep(600);
    }

    state.currentPage = pageIndex;

    return {
      rect: state.bookEl ? getRect(state.bookEl) : null,
      dpr,
    };
  }

  // ── Canvas capture ─────────────────────────────────────────────
  function captureCurrentCanvas() {
    // Re-query at capture time in case DOM changed
    const canvases = [...document.querySelectorAll('canvas')]
      .filter(c => {
        const r = c.getBoundingClientRect();
        return r.width >= 250 && r.height >= 250;
      })
      .sort((a, b) => {
        const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
        return (rb.width * rb.height) - (ra.width * ra.height);
      });

    if (canvases.length === 0) return null;

    try {
      const c = canvases[0];
      return {
        dataUrl: c.toDataURL('image/jpeg', 0.93),
        width: c.width,
        height: c.height,
      };
    } catch (_) {
      return null; // Tainted canvas — background will screenshot instead
    }
  }

  // ── Utilities ──────────────────────────────────────────────────
  function getRect(el) {
    const r = el.getBoundingClientRect();
    return { x: r.left, y: r.top, width: r.width, height: r.height };
  }

  function commonAncestor(els) {
    if (!els.length) return null;
    let a = els[0].parentElement;
    while (a && a !== document.body) {
      if (els.every(e => a.contains(e))) return a;
      a = a.parentElement;
    }
    return null;
  }

  function fire(el, type) {
    el.dispatchEvent(new Event(type, { bubbles: true }));
  }

  function fireKey(el, type, key) {
    el.dispatchEvent(new KeyboardEvent(type, { key, bubbles: true }));
  }

  function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
})();
