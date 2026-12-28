// estate entry: default handler (req, ctx) for the one-process
// bun estate enumeration. ctx carries per-tenant env/secrets
// (never process.env here), optionally ctx.db (host-opened
// sqlite) or ctx.dbPath, ctx.highlightJs, ctx.log. the handler
// is built lazily on first hit and cached per db identity, so
// enumeration/import stays cheap and lazy loading survives.
import { openDb, makeHandler } from "./core.js";

let cached = null; // { key, handler }

export default async function handler(req, ctx = {}) {
  const env = ctx.env || {};
  const dbPath = ctx.dbPath || env.PASTE_DB_PATH || "./paste.db";
  const key = ctx.db ? "ctx-db" : dbPath;
  if (!cached || cached.key !== key) {
    cached = {
      key,
      handler: makeHandler({
        db: ctx.db || openDb(dbPath),
        baseUrl: ctx.baseUrl || env.PASTE_BASE_URL ||
          "https://paste.casuconsulto.click",
        passcode: ctx.passcode || env.PASTE_PASSCODE || null,
        now: ctx.now,
      }),
    };
    ctx.log?.("paste module cold start");
  }
  return cached.handler(req, ctx);
}
