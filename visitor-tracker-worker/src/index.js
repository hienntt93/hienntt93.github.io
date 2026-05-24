/**
 * Cloudflare Worker: records visits from static GitHub Pages with IP + country (CF metadata).
 *
 * POST /track  JSON body: { site_key: "main" | "hien-cybersecurity", path: string, referrer?: string }
 * GET  /stats  Header: Authorization: Bearer <STATS_SECRET>
 */

var ALLOWED_ORIGIN = "https://hienntt93.github.io";

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
  };
}

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

function getClientIp(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("True-Client-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "unknown"
  );
}

function getCountry(request) {
  var cf = request.cf;
  if (cf && typeof cf.country === "string" && cf.country.length) return cf.country;
  return null;
}

/** Same rules as /assets/visitor-track.js — derived server-side so the client cannot lie. */
function siteKeyFromPath(path) {
  if (path === "/" || path === "/index.html") return "main";
  if (path.indexOf("/hien-cybersecurity") === 0 || path.indexOf("/cybersecurity") === 0) {
    return "hien-cybersecurity";
  }
  return null;
}

export default {
  async fetch(request, env, ctx) {
    var url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (url.pathname === "/track" && request.method === "POST") {
      var body;
      try {
        body = await request.json();
      } catch (e) {
        return json({ error: "invalid_json" }, 400);
      }
      var path = typeof body.path === "string" ? body.path : "";
      if (!path || path.length > 2048) {
        return json({ error: "invalid_path" }, 400);
      }
      var siteKey = siteKeyFromPath(path);
      if (!siteKey) {
        return json({ error: "path_not_tracked" }, 400);
      }

      var ip = getClientIp(request);
      var country = getCountry(request);
      var ua = request.headers.get("User-Agent") || "";
      var now = Date.now();

      ctx.waitUntil(
        env.DB.prepare(
          "INSERT INTO visits (site_key, path, ip, country, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?)"
        )
          .bind(siteKey, path, ip, country, ua.slice(0, 512), now)
          .run()
      );

      return json({ ok: true });
    }

    if (url.pathname === "/stats" && request.method === "GET") {
      var secret = env.STATS_SECRET;
      var auth = request.headers.get("Authorization") || "";
      var expected = secret ? "Bearer " + secret : "";
      if (!secret || auth !== expected) {
        return new Response("Unauthorized", { status: 401 });
      }

      var totals = await env.DB.prepare(
        "SELECT site_key, COUNT(*) AS c FROM visits GROUP BY site_key"
      ).all();

      var byCountry = await env.DB.prepare(
        "SELECT site_key, country, COUNT(*) AS c FROM visits WHERE country IS NOT NULL AND country != '' GROUP BY site_key, country ORDER BY c DESC"
      ).all();

      var uniqueIp = await env.DB.prepare(
        "SELECT site_key, COUNT(DISTINCT ip) AS u FROM visits GROUP BY site_key"
      ).all();

      return json({
        totals: Object.fromEntries((totals.results || []).map((r) => [r.site_key, r.c])),
        by_country: (byCountry.results || []).map((r) => ({
          site_key: r.site_key,
          country: r.country,
          visits: r.c,
        })),
        unique_ips: Object.fromEntries((uniqueIp.results || []).map((r) => [r.site_key, r.u])),
      });
    }

    return new Response("Not found", { status: 404 });
  },
};
