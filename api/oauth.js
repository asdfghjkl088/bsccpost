const CLIENT_ID = process.env.GITHUB_CLIENT_ID || "";
const CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET || "";
const DEFAULT_REDIRECT = process.env.FRONTEND_URL || "https://asdfghjkl088.github.io/bsccpost/";
const ALLOW_ORIGINS = (process.env.ALLOW_ORIGINS || "https://asdfghjkl088.github.io,http://localhost:8787,http://127.0.0.1:8787").split(",");

function originAllowed(u) {
  try { return ALLOW_ORIGINS.indexOf(new URL(u).origin) >= 0; } catch (e) { return false; }
}

module.exports = async function handler(req, res) {
  const host = req.headers["x-forwarded-host"] || req.headers.host;
  const proto = req.headers["x-forwarded-proto"] || "https";
  const base = proto + "://" + host;
  const url = new URL(req.url, base);
  const action = url.searchParams.get("action") || (url.pathname.indexOf("callback") >= 0 ? "callback" : "login");

  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Cache-Control", "no-store");

  if (action === "health") {
    res.status(200).json({ ok: true, configured: !!(CLIENT_ID && CLIENT_SECRET), service: "bscc-oauth" });
    return;
  }

  if (action === "login") {
    if (!CLIENT_ID) { res.status(500).json({ ok: false, error: "missing GITHUB_CLIENT_ID" }); return; }
    let target = url.searchParams.get("redirect") || DEFAULT_REDIRECT;
    if (!originAllowed(target)) target = DEFAULT_REDIRECT;
    const state = Buffer.from(JSON.stringify({ r: target, t: Date.now() })).toString("base64");
    const auth = new URL("https://github.com/login/oauth/authorize");
    auth.searchParams.set("client_id", CLIENT_ID);
    auth.searchParams.set("redirect_uri", base + "/callback?action=callback");
    auth.searchParams.set("scope", "public_repo read:user user");
    auth.searchParams.set("state", state);
    res.writeHead(302, { Location: auth.toString() });
    res.end();
    return;
  }

  if (action === "callback") {
    const code = url.searchParams.get("code");
    let target = DEFAULT_REDIRECT;
    try {
      target = JSON.parse(Buffer.from(url.searchParams.get("state") || "", "base64").toString()).r || DEFAULT_REDIRECT;
    } catch (e) {}
    if (!originAllowed(target)) target = DEFAULT_REDIRECT;

    if (!code) { res.writeHead(302, { Location: target + "#bscc_error=cancelled" }); res.end(); return; }

    try {
      const body = new URLSearchParams();
      body.set("client_id", CLIENT_ID);
      body.set("client_secret", CLIENT_SECRET);
      body.set("code", code);
      body.set("redirect_uri", base + "/callback?action=callback");
      const gh = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: { "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString()
      });
      const data = await gh.json();
      if (!data.access_token) { res.writeHead(302, { Location: target + "#bscc_error=exchange_failed" }); res.end(); return; }
      res.writeHead(302, { Location: target + "#bscc_auth=" + encodeURIComponent(data.access_token) });
      res.end();
    } catch (e) {
      res.writeHead(302, { Location: target + "#bscc_error=server_error" });
      res.end();
    }
    return;
  }

  res.status(404).json({ ok: false, error: "not_found" });
};