/**
 * Sends one anonymous page hit to your Cloudflare Worker (see visitor-tracker-worker/).
 * Set data-tracker on the script tag to your worker origin, e.g. https://site-views.yourname.workers.dev
 */
(function () {
  var script = document.currentScript;
  if (!script) return;
  var base = (script.getAttribute('data-tracker') || '').trim().replace(/\/$/, '');
  if (!base || base.indexOf('REPLACE-ME') !== -1) return;

  var path = location.pathname || '/';
  var siteKey = null;
  if (path === '/' || path === '/index.html') {
    siteKey = 'main';
  } else if (path.indexOf('/hien-cybersecurity') === 0 || path.indexOf('/cybersecurity') === 0) {
    siteKey = 'hien-cybersecurity';
  }
  if (!siteKey) return;

  var sentKey = 'vt_sent:' + siteKey + ':' + path;
  try {
    if (sessionStorage.getItem(sentKey)) return;
    sessionStorage.setItem(sentKey, '1');
  } catch (e) {}

  fetch(base + '/track', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      path: path,
      referrer: document.referrer || null,
    }),
    mode: 'cors',
    credentials: 'omit',
  }).catch(function () {});
})();
