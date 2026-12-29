// estate entry: default handler (req, ctx) for the one-process
// bun estate enumeration. ctx.vars carries per-tenant env/secrets
// (estate partition; ctx.env accepted for the standalone shim),
// ctx.dataDir the data root, ctx.log the host logger. assets
// (highlight bundle, og image) and the deploy token are read
// from this module's own tree / declared vars path on first hit
// and cached, so enumeration/import stays cheap.
import fs from "node:fs";
import path from "node:path";
import { openDb, makeHandler } from "./core.js";

const asset = (rel) => {
  try { return fs.readFileSync(path.join(import.meta.dir, rel)); }
  catch { return null; }
};

let cached = null; // { key, handler }

export default async function handler(req, ctx = {}) {
  const env = ctx.vars || ctx.env || {};
  const dbPath = ctx.dbPath || env.PASTE_DB_PATH
    || (ctx.dataDir ? path.join(ctx.dataDir, "paste.db") : "./paste.db");
  const key = ctx.db ? null : dbPath;
  if (!cached || cached.key !== key || cached.db !== (ctx.db || null)) {
    cached = {
      key, db: ctx.db || null,
      handler: makeHandler({
        db: ctx.db || openDb(dbPath),
        baseUrl: ctx.baseUrl || env.PASTE_BASE_URL ||
          "https://paste.casuconsulto.click",
        passcode: ctx.passcode || env.PASTE_PASSCODE || null,
        passcodeHash: ctx.passcodeHash || env.PASTE_PASSCODE_HASH || null,
        now: ctx.now,
      }),
    };
    ctx.log?.("paste module cold start");
  }
  const deployToken = env.DEPLOY_TOKEN_FILE
    ? (() => { try {
        return fs.readFileSync(env.DEPLOY_TOKEN_FILE, "utf8");
      } catch { return null; } })()
    : null;
  return cached.handler(req, { ...ctx,
    highlightJs: ctx.highlightJs
      ?? asset("../../static/highlight.js")?.toString("utf8") ?? "",
    ogPng: ctx.ogPng ?? asset("../../static/og.png"),
    deployToken });
}
