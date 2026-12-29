import { test, expect, beforeEach } from "bun:test";
import { openDb, makeHandler, createToken } from "../modules/paste/core.js";
import manifest from "../modules/paste/manifest.js";

let db, handler, clock, createTok, manageTok;
const BASE = "https://paste.casuconsulto.click";
beforeEach(() => {
  db = openDb(":memory:");
  clock = 1_700_000_000_000;
  handler = makeHandler({ db, baseUrl: BASE, passcode: "hunter2", now: () => clock });
  createTok = createToken(db, "tcpbot", ["create"]);
  manageTok = createToken(db, "tacitus", ["create", "manage"]);
});
const req = (path, opts = {}) => new Request(BASE + path, opts);
const post = (path, fields, token = manageTok) => {
  const fd = new FormData();
  for (const [k, v] of Object.entries(fields)) fd.set(k, v);
  return handler(req(path, { method: "POST", body: fd, headers: token ? { authorization: `Bearer ${token}` } : {} }), { highlightJs: "//hl" });
};
const createJson = async (fields, token) => {
  const r = await post("/api/", { format: "json", ...fields }, token);
  return { status: r.status, body: await r.json() };
};

test("manifest declares estate enumeration shape", () => {
  expect(manifest.name).toBe("paste");
  expect(manifest.hosts).toEqual(["paste.casuconsulto.click"]);
  expect(manifest.isolation).toBe("in-process");
  expect(manifest.entry).toBe("./index.js");
  expect(manifest.host_dispatch).toBe(true);
  expect(manifest.cap_mb).toBe(12);
  expect(manifest.env_needs.map(n => n.name)).toContain("PASTE_DB_PATH");
  expect(manifest.env_needs.find(n => n.name === "PASTE_PASSCODE_HASH").secret).toBe(true);
  expect(manifest.caps.content_bytes).toBe(2 * 1024 * 1024);
  // operations mirror the casu tri-surface declaration:
  // dotted names, tiers, cli/api routes, surfaces, schemas.
  expect(manifest.operations.map(o => o.name)).toEqual(
    ["paste.create", "paste.list", "paste.disable",
     "paste.delete", "paste.doctor"]);
  expect(manifest.operations.map(o => o.tier)).toEqual(
    ["write", "operator", "operator", "operator", "read"]);
  for (const op of manifest.operations) {
    expect(op.description.length).toBeGreaterThan(80);
    expect(op.cli.verb[0]).toBe("paste");
    expect(op.api.method).toBeTruthy();
    expect(op.input_schema.type).toBe("object");
    expect(op.result_schema.type).toBe("object");
  }
  const doctor = manifest.operations.at(-1);
  expect(doctor.surfaces).toEqual(["cli", "api"]); // not an mcp tool
});

test("estate entry handler (req, ctx) serves from ctx only", async () => {
  const { default: entry } = await import("../modules/paste/index.js");
  const ctxDb = openDb(":memory:");
  const tok = createToken(ctxDb, "tacitus", ["create", "manage"]);
  const ctx = { db: ctxDb, env: { PASTE_BASE_URL: BASE },
    highlightJs: "//hl" };
  const fd = new FormData();
  fd.set("content", "via estate entry"); fd.set("format", "json");
  const r = await entry(req("/api/", { method: "POST", body: fd,
    headers: { authorization: `Bearer ${tok}` } }), ctx);
  expect(r.status).toBe(200);
  const body = await r.json();
  expect(body.url).toStartWith(BASE + "/");
  expect(await (await entry(req("/healthz"), ctx)).text()).toBe("ok\n");
});

test("dpaste dialect: create url default, json, quoted default", async () => {
  const r = await post("/api/", { content: "hello\nworld", title: "t", lexer: "python" });
  expect(r.status).toBe(200);
  const url = (await r.text()).trim();
  expect(url).toMatch(new RegExp(`^${BASE}/[0-9a-zA-Z]{8}$`));
  const { body } = await createJson({ content: "x", syntax: "ruby", expiry_days: "7" });
  expect(body.lexer).toBe("ruby");
  expect(new Date(body.expires_at) - clock).toBe(604800_000);
  const q = await post("/api/", { content: "x", format: "default" });
  expect(await q.text()).toMatch(/^"https:\/\/.+"\n$/);
});

test("auth enforced on every dialect", async () => {
  expect((await post("/api/", { content: "x" }, null)).status).toBe(401);
  expect((await post("/api/", { content: "x" }, "cp_bogus")).status).toBe(401);
  const h = await handler(req("/documents", { method: "POST", body: "x" }), {});
  expect(h.status).toBe(401);
  const ix = await post("/", { "f:1": "x" }, null);
  expect(ix.status).toBe(401);
});

test("hastebin + ix shims round-trip", async () => {
  const h = await handler(req("/documents", { method: "POST", body: "haste body",
    headers: { authorization: `Bearer ${createTok}` } }), {});
  const { key } = await h.json();
  expect(key).toMatch(/^[0-9a-zA-Z]{8}$/);
  const doc = await (await handler(req(`/documents/${key}`), {})).json();
  expect(doc).toEqual({ data: "haste body", key });
  expect(await (await handler(req(`/raw/${key}`), {})).text()).toBe("haste body");

  const ix = await post("/", { "f:1": "ix body" }, createTok);
  const ixUrl = (await ix.text()).trim();
  expect(await (await handler(req(new URL(ixUrl).pathname + "/raw"), {})).text()).toBe("ix body");
});

test("slug, reserved, collision, tombstone never reused", async () => {
  const { body } = await createJson({ content: "x", slug: "my-note" });
  expect(body.slug).toBe("my-note");
  expect((await handler(req("/my-note/raw"), {})).status).toBe(200);
  expect((await createJson({ content: "y", slug: "my-note" })).status).toBe(409);
  expect((await createJson({ content: "y", slug: "api" })).status).toBe(400);
  expect((await createJson({ content: "y", slug: "Bad Slug" })).status).toBe(400);
  await handler(req(`/api/pastes/${body.id}`, { method: "DELETE", headers: { authorization: `Bearer ${manageTok}` } }), {});
  expect((await createJson({ content: "z", slug: "my-note" })).status).toBe(409);
});

test("expiry: invalid listed, purge after expiry, never", async () => {
  const bad = await post("/api/", { content: "x", expires: "12345" });
  expect(bad.status).toBe(400);
  expect(await bad.text()).toContain("604800");
  const { body } = await createJson({ content: "soon gone", expires: "3600" });
  clock += 3601_000;
  expect((await handler(req(`/${body.id}`), {})).status).toBe(410);
  expect(db.query("SELECT body FROM pastes WHERE id=?").get(body.id).body).toBeNull();
  const never = await createJson({ content: "forever", expires: "never" });
  expect(never.body.expires_at).toBeNull();
  clock += 10 * 365 * 86400_000;
  expect((await handler(req(`/${never.body.id}/raw`), {})).status).toBe(200);
});

test("burn: creator preview safe, stranger read burns, raw counts", async () => {
  const { body } = await createJson({ content: "secret-ish", burn: "1" }, createTok);
  const asCreator = await handler(req(`/${body.id}/raw`, { headers: { authorization: `Bearer ${createTok}` } }), {});
  expect(await asCreator.text()).toBe("secret-ish");
  const stranger = await handler(req(`/${body.id}/raw`), {});
  expect(await stranger.text()).toBe("secret-ish");
  expect((await handler(req(`/${body.id}/raw`), {})).status).toBe(410);
  const one = await createJson({ content: "once", expires: "onetime" });
  expect((await handler(req(`/${one.body.id}`), {})).status).toBe(200);
  expect((await handler(req(`/${one.body.id}`), {})).status).toBe(410);
});

test("disable 410, delete purges, scopes enforced", async () => {
  const { body } = await createJson({ content: "x" }, createTok);
  const listAsCreate = await handler(req("/api/pastes", { headers: { authorization: `Bearer ${createTok}` } }), {});
  expect(listAsCreate.status).toBe(401);
  const delAsCreate = await handler(req(`/api/pastes/${body.id}`, { method: "DELETE", headers: { authorization: `Bearer ${createTok}` } }), {});
  expect(delAsCreate.status).toBe(401);
  await handler(req(`/api/pastes/${body.id}`, { method: "PATCH", body: JSON.stringify({ disabled: true }),
    headers: { authorization: `Bearer ${manageTok}`, "content-type": "application/json" } }), {});
  expect((await handler(req(`/${body.id}`), {})).status).toBe(410);
  const list = await (await handler(req("/api/pastes", { headers: { authorization: `Bearer ${manageTok}` } }), {})).json();
  expect(list.pastes[0].id).toBe(body.id);
});

test("caps, unknown lexer plain, filename inference", async () => {
  expect((await createJson({ content: "x".repeat(2 * 1024 * 1024 + 1) })).status).toBe(413);
  expect((await createJson({ content: "x", title: "t".repeat(201) })).status).toBe(400);
  expect((await createJson({ content: "x", lexer: "brainfuck" })).body.lexer).toBe("text");
  expect((await createJson({ content: "x", filename: "a.rb" })).body.lexer).toBe("ruby");
});

test("raw headers + rendered view safety", async () => {
  const { body } = await createJson({ content: "<script>alert(1)</script>\nline2", title: "evil <b>", lexer: "javascript" });
  const raw = await handler(req(`/${body.id}/raw`), {});
  expect(raw.headers.get("content-type")).toContain("text/plain");
  expect(raw.headers.get("x-content-type-options")).toBe("nosniff");
  expect(raw.headers.get("content-disposition")).toContain("inline");
  const view = await handler(req(`/${body.id}`), { highlightJs: "//hl" });
  const html = await view.text();
  expect(html).toContain("&lt;script&gt;");
  expect(html).not.toContain("<script>alert");
  expect(html).toContain("/static/highlight.js");
  expect(html).not.toMatch(/https?:\/\/cdn/);
  expect(html).toContain('og:title" content="paste"');
  expect(view.headers.get("x-robots-tag")).toBe("noindex");
  expect(view.headers.get("referrer-policy")).toBe("no-referrer");
  expect(view.headers.get("content-security-policy")).toContain("default-src 'none'");
});

test("secret scan warns, never blocks, flag in list", async () => {
  const { status, body } = await createJson({ content: "-----BEGIN PRIVATE KEY-----\nabc" });
  expect(status).toBe(200);
  expect(body.warnings).toContain("private-key");
  const list = await (await handler(req("/api/pastes", { headers: { authorization: `Bearer ${manageTok}` } }), {})).json();
  expect(list.pastes[0].secret_flag).toContain("private-key");
});

test("view count, no ip stored; healthz; login session", async () => {
  const { body } = await createJson({ content: "counted" });
  await handler(req(`/${body.id}`), {});
  await handler(req(`/${body.id}/raw`), {});
  const row = db.query("SELECT view_count, last_viewed_at FROM pastes WHERE id=?").get(body.id);
  expect(row.view_count).toBe(2);
  expect(row.last_viewed_at).toBe(clock);
  expect(await (await handler(req("/healthz"), {})).text()).toBe("ok\n");
  const fd = new FormData(); fd.set("passcode", "hunter2");
  const login = await handler(req("/login", { method: "POST", body: fd }), {});
  expect(login.status).toBe(303);
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const home = await (await handler(req("/", { headers: { cookie } }), {})).text();
  expect(home).toContain("textarea");
});

test("estate ctx.vars partition, og identity, deploy token", async () => {
  const { default: entry } = await import("../modules/paste/index.js");
  const ctxDb = openDb(":memory:");
  const tok = createToken(ctxDb, "tacitus", ["create", "manage"]);
  const fs = await import("node:fs");
  const os = await import("node:os");
  const tokenFile = `${os.tmpdir()}/paste-deploy-token-test`;
  fs.writeFileSync(tokenFile, "paste-testnonce\n");
  const ctx = { db: ctxDb, vars: { PASTE_BASE_URL: BASE,
    DEPLOY_TOKEN_FILE: tokenFile } };
  const home = await (await entry(req("/"), ctx)).text();
  expect(home).toContain('og:image" content="' + BASE + '/og.png"');
  expect(home).toContain('og:image:width" content="1200"');
  const og = await entry(req("/og.png"), ctx);
  expect(og.status).toBe(200);
  expect(og.headers.get("content-type")).toBe("image/png");
  expect((await og.arrayBuffer()).byteLength).toBeGreaterThan(1000);
  expect(await (await entry(req("/.deploy-token"), ctx)).text())
    .toBe("paste-testnonce\n");
  const hl = await entry(req("/static/highlight.js"), ctx);
  expect((await hl.text()).length).toBeGreaterThan(100);
  const fd = new FormData(); fd.set("content", "vars ctx");
  const r = await entry(req("/api/", { method: "POST", body: fd,
    headers: { authorization: `Bearer ${tok}` } }), ctx);
  expect(r.status).toBe(200);
});
