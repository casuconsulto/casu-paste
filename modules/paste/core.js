// casu paste core: dpaste-dialect create, hastebin/ix shims,
// rendered/raw reads, manage json. handler(req, ctx) — ctx.vars
// carries config (estate partition), ctx.highlightJs/ctx.ogPng
// the self-hosted assets, ctx.deployToken the driver nonce.
// tenant code never reads the process environment; the host
// (estate module host or standalone shim) owns it.
//
// auth is unified-auth oidc-lite (slice 2): web create needs
// paste:pastes:create, manage/list/disable/delete need
// paste:pastes:manage, property session 24h. the passcode
// form and paste_session cookie are gone — never accepted.
// scoped api tokens (tcpbot create-only, tacitus manage)
// stay as the agent lane; public read by link stays.
import { Database } from "bun:sqlite";
import { createHash, randomBytes } from "node:crypto";
import { beginLogin, csrfOk, endSession, handleCallback,
  liveSession, oidcConfig, requireScope } from "./oidc.js";

export const LANGUAGES = new Set(["text","bash","c","cpp","csharp","css","diff","go","html","java","javascript","json","kotlin","lua","markdown","php","python","ruby","rust","sql","swift","toml","typescript","xml","yaml"]);
const EXT = { js:"javascript", mjs:"javascript", ts:"typescript", py:"python", rb:"ruby", sh:"bash", zsh:"bash", md:"markdown", yml:"yaml", h:"c", hpp:"cpp", cs:"csharp", kt:"kotlin", rs:"rust" };
export const RESERVED = new Set(["raw","api","login","auth","healthz","robots.txt","documents","static","favicon.ico","paste","manage","new","admin","og.png",".deploy-token"]);
const EXPIRY = new Set([3600,86400,604800,2592000,7776000]);
const MAX_BODY = 2*1024*1024, MAX_TITLE = 200;
const B62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

const sha = s => createHash("sha256").update(s).digest("hex");
export const esc = s => String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

export function openDb(path) {
  const db = new Database(path, { create: true });
  db.exec(`PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS pastes(
      id TEXT PRIMARY KEY, slug TEXT UNIQUE, title TEXT, language TEXT,
      body TEXT, created_at INTEGER, expires_at INTEGER, burn INTEGER,
      disabled_at INTEGER, deleted_at INTEGER, creator TEXT,
      view_count INTEGER DEFAULT 0, last_viewed_at INTEGER, secret_flag TEXT);
    CREATE TABLE IF NOT EXISTS api_tokens(
      name TEXT PRIMARY KEY, hash TEXT, scopes TEXT, created_at INTEGER,
      expires_at INTEGER, revoked_at INTEGER);`);
  return db;
}

export function createToken(db, name, scopes, expiresAt = null) {
  const token = "cp_" + randomBytes(24).toString("base64url");
  db.query("INSERT OR REPLACE INTO api_tokens VALUES (?,?,?,?,?,NULL)")
    .run(name, sha(token), scopes.join(","), Date.now(), expiresAt);
  return token;
}

const SECRET_SHAPES = [
  ["private-key", /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/],
  ["aws-key", /\bAKIA[0-9A-Z]{16}\b/],
  ["github-token", /\bgh[pousr]_[A-Za-z0-9]{20,}\b/],
  ["bearer-header", /authorization:\s*bearer\s+\S+/i],
  ["generic-secret", /\b(?:api[_-]?key|secret|password)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}/i],
];
export const scanSecrets = body => SECRET_SHAPES.filter(([,re]) => re.test(body)).map(([n]) => n);

function newId(db) {
  for (;;) {
    const bytes = randomBytes(8);
    const id = [...bytes].map(b => B62[b % 62]).join("");
    if (!db.query("SELECT 1 FROM pastes WHERE id=? OR slug=?").get(id, id)) return id;
  }
}

export function makeHandler({ db, baseUrl = "https://paste.casuconsulto.click", oidcSecret = null, oidcSessionFile = null, oidcIssuer = null, now = () => Date.now() }) {
  const oidc = oidcConfig(
    { vars: { AUTH_CLIENT_PASTE_SECRET: oidcSecret,
        ...(oidcIssuer ? { AUTH_ISSUER: oidcIssuer } : {}) },
      dataDir: oidcSessionFile
        ? oidcSessionFile.replace(/\/[^/]+$/, "") : null },
    { clientId: "paste",
      secretVar: "AUTH_CLIENT_PASTE_SECRET",
      redirectUri: "https://paste.casuconsulto.click/auth/callback",
      scopes: ["paste:pastes:create", "paste:pastes:manage"],
      cookie: "__Host-paste_session",
      ...(oidcSessionFile ? { sessionFile: oidcSessionFile } : {}) });
  const rate = new Map(); // key -> [timestamps], create only
  const rateOk = key => {
    const t = now(), hits = (rate.get(key) || []).filter(x => t - x < 60000);
    hits.push(t); rate.set(key, hits);
    return hits.length <= 60;
  };

  // bearer api token (agent lane) or oidc property session.
  // session scopes map onto the token scope names so can()
  // is one check for both lanes.
  function auth(req, session) {
    const h = req.headers.get("authorization") || "";
    if (h.startsWith("Bearer ")) {
      const row = db.query("SELECT * FROM api_tokens WHERE hash=?").get(sha(h.slice(7)));
      if (row && !row.revoked_at && (!row.expires_at || row.expires_at > now()))
        return { name: row.name, scopes: row.scopes.split(","), via: "token" };
      return null;
    }
    if (session) {
      const scopes = [];
      if (requireScope(session, "paste:pastes:create")) scopes.push("create");
      if (requireScope(session, "paste:pastes:manage")) scopes.push("manage");
      return { name: session.username || session.principal_id,
        principal_id: session.principal_id, scopes,
        csrf: session.csrf, via: "session", session };
    }
    return null;
  }
  // csrf binds session mutations only; bearer tokens are
  // not ambient. fields = parsed form/json body if any.
  const csrfGate = (req, a, fields = {}) =>
    !a || a.via !== "session" || csrfOk(req, a.session, fields);
  const can = (a, scope) => a && (a.scopes.includes(scope) || a.scopes.includes("manage") && scope === "create");

  const baseHeaders = {
    "x-robots-tag": "noindex",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
  };
  const text = (body, status = 200, extra = {}) =>
    new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8", ...baseHeaders, ...extra } });
  const json = (obj, status = 200) =>
    new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...baseHeaders } });
  const err = (msg, status, format) =>
    format === "json" ? json({ error: msg }, status) : text(msg + "\n", status);

  function resolve(key) {
    return db.query("SELECT * FROM pastes WHERE id=? OR slug=?").get(key, key);
  }
  // returns {row} or {response}; handles expiry/disable/delete/burn/view-count
  function readPaste(key, req, a, { countView = true } = {}) {
    const row = resolve(key);
    if (!row) return { response: text("not found\n", 404) };
    const t = now();
    if (row.deleted_at || row.disabled_at || (row.expires_at && row.expires_at <= t)) {
      if (row.body && row.expires_at && row.expires_at <= t)
        db.query("UPDATE pastes SET body=NULL WHERE id=?").run(row.id);
      return { response: text("gone\n", 410) };
    }
    const isCreator = a && a.name === row.creator;
    if (countView && !isCreator)
      db.query("UPDATE pastes SET view_count=view_count+1, last_viewed_at=? WHERE id=?").run(t, row.id);
    const body = row.body;
    if (row.burn && !isCreator)
      db.query("UPDATE pastes SET body=NULL, deleted_at=? WHERE id=?").run(t, row.id);
    return { row: { ...row, body } };
  }

  function createPaste(a, fields) {
    const { content, title = "", slug = null, burn = false } = fields;
    let { language = "text", expiresAt } = fields;
    if (!content) return { error: "content is required", status: 400 };
    if (new Blob([content]).size > MAX_BODY) return { error: "content exceeds 2mb cap", status: 413 };
    if (title.length > MAX_TITLE) return { error: "title exceeds 200 chars", status: 400 };
    if (!LANGUAGES.has(language)) language = "text";
    if (slug) {
      if (!/^[a-z0-9][a-z0-9-]{2,63}$/.test(slug)) return { error: "invalid slug", status: 400 };
      if (RESERVED.has(slug)) return { error: "slug is reserved", status: 400 };
      if (db.query("SELECT 1 FROM pastes WHERE id=? OR slug=?").get(slug, slug))
        return { error: "slug is taken", status: 409 };
    }
    const warnings = scanSecrets(content);
    const id = newId(db);
    db.query(`INSERT INTO pastes(id,slug,title,language,body,created_at,expires_at,burn,creator,secret_flag)
              VALUES (?,?,?,?,?,?,?,?,?,?)`)
      .run(id, slug, title || null, language, content, now(), expiresAt, burn ? 1 : 0, a.name,
           warnings.length ? warnings.join(",") : null);
    return { id, slug, language, title, expiresAt, warnings };
  }
  const urlFor = id => `${baseUrl}/${id}`;

  function parseExpiry(f) {
    // returns {expiresAt, burn} or {error}
    let burn = f.burn === "1" || f.burn === "true";
    const raw = f.expires ?? (f.expiry_days != null ? String(Number(f.expiry_days) * 86400) : null);
    if (raw == null || raw === "") return { expiresAt: now() + 7776000 * 1000, burn };
    if (raw === "never") return { expiresAt: null, burn };
    if (raw === "onetime") return { expiresAt: now() + 7776000 * 1000, burn: true };
    const secs = Number(raw);
    if (!EXPIRY.has(secs))
      return { error: `invalid expires; valid: onetime, never, ${[...EXPIRY].join(", ")}` };
    return { expiresAt: now() + secs * 1000, burn };
  }

  async function handleCreate(req, dialect, a, audit) {
    if (!can(a, "create")) return err("unauthorized", 401, dialect === "dpaste" ? null : "json");
    if (dialect !== "dpaste" && !csrfGate(req, a))
      return err("csrf check failed", 403, "json");
    audit?.(`paste create principal_id=${a.principal_id || a.name}`);
    const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
    if (!rateOk(a.name) || !rateOk("ip:" + ip)) return err("rate limited", 429, "json");

    if (dialect === "hastebin") {
      const content = await req.text();
      const r = createPaste(a, { content, expiresAt: now() + 7776000 * 1000 });
      return r.error ? err(r.error, r.status, "json") : json({ key: r.id });
    }
    const form = await req.formData().catch(() => null);
    if (!form) return err("expected form data", 400, "json");
    const f = Object.fromEntries([...form.entries()].map(([k, v]) => [k, typeof v === "string" ? v : ""]));
    if (!csrfGate(req, a, f))
      return err("csrf check failed", 403, "json");
    if (dialect === "ix") {
      const file = form.get("f:1");
      const content = typeof file === "string" ? file : file ? await file.text() : "";
      const r = createPaste(a, { content, burn: f["read:1"] === "1", expiresAt: now() + 7776000 * 1000 });
      return r.error ? err(r.error, r.status) : text(urlFor(r.id) + "\n");
    }
    // dpaste dialect
    const format = f.format || "url";
    const ex = parseExpiry(f);
    if (ex.error) return err(ex.error, 400, format);
    let language = (f.lexer || f.syntax || "").toLowerCase();
    if (!language && f.filename) language = EXT[f.filename.split(".").pop()?.toLowerCase()] || "text";
    const r = createPaste(a, {
      content: f.content, title: f.title || "", slug: f.slug || null,
      language: language || "text", expiresAt: ex.expiresAt, burn: ex.burn,
    });
    if (r.error) return err(r.error, r.status, format);
    if (format === "json") return json({
      id: r.id, url: urlFor(r.id), raw_url: urlFor(r.id) + "/raw", slug: r.slug,
      lexer: r.language, title: r.title || null,
      expires_at: r.expiresAt ? new Date(r.expiresAt).toISOString() : null,
      warnings: r.warnings,
    });
    if (format === "default") return text(`"${urlFor(r.id)}"\n`);
    return text(urlFor(r.id) + "\n");
  }

  function renderView(row) {
    const lines = row.body.split("\n");
    const nums = lines.map((_, i) => i + 1).join("\n");
    const expiry = row.expires_at ? new Date(row.expires_at).toISOString().slice(0, 10) : "never";
    const created = new Date(row.created_at).toISOString().slice(0, 10);
    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta property="og:type" content="website"><meta property="og:title" content="paste">
<meta property="og:description" content="paste.casuconsulto.click — text in, link out">
<meta property="og:url" content="${baseUrl}/"><meta property="og:image" content="${baseUrl}/og.png">
<meta property="og:image:alt" content="paste — paste.casuconsulto.click">
<meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="paste">
<meta name="twitter:description" content="paste.casuconsulto.click — text in, link out">
<meta name="twitter:image" content="${baseUrl}/og.png"><link rel="canonical" href="${baseUrl}/">
<title>paste</title><style>
body{font-family:ui-monospace,monospace;margin:0;background:#111;color:#ddd}
header{display:flex;gap:1em;flex-wrap:wrap;padding:.6em 1em;border-bottom:1px solid #333;font-size:.85em}
header a{color:#8cf} button{background:#222;color:#ddd;border:1px solid #444;padding:.2em .8em;cursor:pointer}
.wrap{display:flex;overflow-x:auto} .nums{padding:1em .6em;text-align:right;color:#666;user-select:none}
pre{margin:0;padding:1em .5em;flex:1} .tok-k{color:#f9c} .tok-s{color:#9d9} .tok-c{color:#777;font-style:italic} .tok-n{color:#fc9}
</style></head><body>
<header><span>${esc(row.title || row.id)}</span><span>${esc(row.language)}</span>
<span>${created}</span><span>expires ${expiry}</span>
<button id="copy" type="button">copy</button><a href="/${esc(row.id)}/raw">raw</a></header>
<div class="wrap"><pre class="nums" aria-hidden="true">${nums}</pre><pre><code id="code" data-language="${esc(row.language)}">${esc(row.body)}</code></pre></div>
<script src="/static/highlight.js"></script>
<script>document.getElementById("copy").addEventListener("click",()=>navigator.clipboard.writeText(document.getElementById("code").textContent));</script>
</body></html>`;
    return new Response(html, { headers: {
      "content-type": "text/html; charset=utf-8", ...baseHeaders,
      "content-security-policy": "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'",
    }});
  }

  function renderHome(a) {
    const inner = can(a, "create") ? `
<form method="post" action="/api/">
<input type="hidden" name="csrf" value="${esc(a.csrf || "")}">
<p><input name="title" maxlength="200" placeholder="title" style="width:100%"></p>
<p><textarea name="content" rows="18" required style="width:100%"></textarea></p>
<p><label>language <input name="lexer" value="text"></label>
<label>expires <select name="expires">
<option value="3600">1h</option><option value="86400">1d</option>
<option value="604800">7d</option><option value="2592000">30d</option>
<option value="7776000" selected>90d</option><option value="never">never</option>
<option value="onetime">burn after read</option></select></label>
<label>slug <input name="slug"></label></p>
<p><button type="submit">paste</button></p></form>`
    : `<p>signed in as ${esc(a?.name || "")} — no paste create scope.</p>`;
    return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>paste</title>
<meta name="description" content="paste.casuconsulto.click — text in, link out. creation is oz/tacitus-only; reading is public by link.">
<meta property="og:type" content="website"><meta property="og:title" content="paste">
<meta property="og:description" content="paste.casuconsulto.click — text in, link out">
<meta property="og:url" content="${baseUrl}/"><meta property="og:image" content="${baseUrl}/og.png">
<meta property="og:image:alt" content="paste — paste.casuconsulto.click">
<meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="paste">
<meta name="twitter:description" content="paste.casuconsulto.click — text in, link out">
<meta name="twitter:image" content="${baseUrl}/og.png"><link rel="canonical" href="${baseUrl}/">
<style>body{font-family:ui-monospace,monospace;background:#111;color:#ddd;margin:1em;max-width:60em}
input,textarea,select,button{background:#1a1a1a;color:#ddd;border:1px solid #444;padding:.4em}</style>
</head><body><h1>paste</h1>${inner}</body></html>`,
      { headers: { "content-type": "text/html; charset=utf-8", ...baseHeaders,
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'" } });
  }

  return async function handler(req, ctx = {}) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    if (path === "/healthz") return text("ok\n");
    if (path === "/.deploy-token" && ctx.deployToken)
      return text(ctx.deployToken, 200, { "cache-control": "no-store" });
    if (path === "/og.png" && ctx.ogPng)
      return new Response(ctx.ogPng, { headers: {
        "content-type": "image/png", ...baseHeaders,
        "cache-control": "public, max-age=86400" } });
    if (path === "/robots.txt") return text("User-agent: *\nDisallow: /\n");
    if (path === "/static/highlight.js")
      return new Response(ctx.highlightJs || "", { headers: { "content-type": "text/javascript", ...baseHeaders, "cache-control": "public, max-age=86400" } });
    if (path === "/auth/callback" && method === "GET")
      return handleCallback(req, ctx, oidc);
    if (path === "/auth/login" && method === "GET")
      return beginLogin(oidc, { returnTo: "/" });
    const session = await liveSession(req, ctx, oidc);
    const a = auth(req, session);
    const audit = (msg) => ctx.log?.(msg);
    if (path === "/auth/logout" && method === "POST") {
      const form = await req.formData().catch(() => null);
      if (!csrfGate(req, a,
          { csrf: form?.get("csrf") || "" }))
        return err("csrf check failed", 403, "json");
      const res = endSession(req, oidc, "/");
      const headers = new Headers(res.headers);
      headers.append("set-cookie",
        "paste_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0");
      return new Response(null, { status: 303, headers });
    }
    if (path === "/" && method === "GET") {
      if (!session) return beginLogin(oidc, { returnTo: "/" });
      return renderHome(a);
    }
    if (path === "/" && method === "POST") return handleCreate(req, "ix", a, audit);
    if (path === "/login" && method === "POST")
      return text("passcode login retired; sign in at /auth/login\n", 410);
    if (path === "/login" && method === "GET")
      return beginLogin(oidc, { returnTo: "/" });
    if ((path === "/api/" || path === "/api") && method === "POST") return handleCreate(req, "dpaste", a, audit);
    if (path === "/documents" && method === "POST") return handleCreate(req, "hastebin", a, audit);

    if (path === "/api/pastes" && method === "GET") {
      if (!can(a, "manage")) {
        if (session) audit("paste scope-denied paste:pastes:manage "
          + `principal_id=${session.principal_id}`);
        return err("unauthorized", session ? 403 : 401, "json");
      }
      const rows = db.query(`SELECT id,slug,title,language,created_at,expires_at,burn,disabled_at,deleted_at,creator,view_count,last_viewed_at,secret_flag
                             FROM pastes ORDER BY created_at DESC LIMIT 200`).all();
      return json({ pastes: rows });
    }
    const manage = path.match(/^\/api\/pastes\/([^/]+)$/);
    if (manage && (method === "PATCH" || method === "DELETE")) {
      if (!can(a, "manage")) {
        if (session) audit("paste scope-denied paste:pastes:manage "
          + `principal_id=${session.principal_id}`);
        return err("unauthorized", session ? 403 : 401, "json");
      }
      const row = resolve(manage[1]);
      if (!row) return err("not found", 404, "json");
      audit(`paste ${method === "DELETE" ? "delete" : "manage"} `
        + `${row.id} principal_id=${a.principal_id || a.name}`);
      if (method === "DELETE") {
        if (!csrfGate(req, a))
          return err("csrf check failed", 403, "json");
        db.query("UPDATE pastes SET body=NULL, deleted_at=? WHERE id=?").run(now(), row.id);
        return json({ id: row.id, deleted: true });
      }
      const body = await req.json().catch(() => ({}));
      if (!csrfGate(req, a, body))
        return err("csrf check failed", 403, "json");
      if (body.disabled === true)
        db.query("UPDATE pastes SET disabled_at=? WHERE id=?").run(now(), row.id);
      if (typeof body.title === "string") {
        if (body.title.length > MAX_TITLE) return err("title exceeds 200 chars", 400, "json");
        db.query("UPDATE pastes SET title=? WHERE id=?").run(body.title, row.id);
      }
      return json({ id: row.id, ok: true });
    }

    const doc = path.match(/^\/documents\/([^/]+)$/);
    if (doc && method === "GET") {
      const r = readPaste(doc[1], req, a);
      return r.response || json({ data: r.row.body, key: r.row.id });
    }
    const raw = path.match(/^\/(?:raw\/)?([^/]+)\/raw$/) || path.match(/^\/raw\/([^/]+)$/);
    if (raw && method === "GET") {
      const r = readPaste(raw[1], req, a);
      if (r.response) return r.response;
      const name = (r.row.slug || r.row.title || r.row.id).replace(/[^\w.-]+/g, "-");
      return text(r.row.body, 200, { "content-disposition": `inline; filename="${name}.txt"` });
    }
    const view = path.match(/^\/([^/]+)$/);
    if (view && method === "GET") {
      if (RESERVED.has(view[1])) return text("not found\n", 404);
      const r = readPaste(view[1], req, a);
      return r.response || renderView(r.row);
    }
    return text("not found\n", 404);
  };
}
