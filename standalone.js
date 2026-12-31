// standalone host shim: runs the paste module alone under bun
// before estate slice 2 folds it into the one process. this file
// owns process.env; the module never reads it.
// usage: bun standalone.js [--port 8150]
//        bun standalone.js --mint-token <name> <scopes,csv>
import { openDb, makeHandler, createToken } from "./modules/paste/core.js";
import manifest from "./modules/paste/manifest.js";

const dbPath = process.env.PASTE_DB_PATH || "./paste.db";
const db = openDb(dbPath);

const args = process.argv.slice(2);
if (args[0] === "--mint-token") {
  const [, name, scopes] = args;
  if (!name || !scopes) { console.error("usage: --mint-token <name> <create|manage,...>"); process.exit(1); }
  console.log(createToken(db, name, scopes.split(",")));
  process.exit(0);
}

const port = Number(args.includes("--port") ? args[args.indexOf("--port") + 1] : process.env.PORT || 8150);
const highlightJs = await Bun.file(new URL("./static/highlight.js", import.meta.url)).text();
const handler = makeHandler({
  db,
  baseUrl: process.env.PASTE_BASE_URL || `http://localhost:${port}`,
  oidcSecret: process.env.AUTH_CLIENT_PASTE_SECRET || null,
});

Bun.serve({ port, fetch: req => handler(req, { env: {}, highlightJs }) });
console.log(`${manifest.name} standalone on :${port} (db ${dbPath})`);
