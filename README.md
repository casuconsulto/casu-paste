# casu-paste

pastebin module for casuconsulto.click. javascript/bun, sqlite
(wal). speaks the dpaste api dialect natively, with hastebin and
ix shims, so existing paste clients work by host swap plus an
auth header. creation is token/session-gated; reading is public
by link.

## run

standalone, before the one-process estate folds it in:

```sh
bun standalone.js --mint-token tcpbot create     # prints token once
AUTH_CLIENT_PASTE_SECRET=... bun standalone.js --port 8150
```

env: `PASTE_DB_PATH` (default `./paste.db`), `PASTE_BASE_URL`,
`AUTH_CLIENT_PASTE_SECRET` (unified-auth oidc client secret;
web login redirects to auth.casuconsulto.click), `PORT`.

## use

```sh
curl -H "Authorization: Bearer $TOKEN" \
  -F 'content=<-' -F 'lexer=bash' -F 'expires=604800' \
  https://paste.casuconsulto.click/api/
```

`POST /api/` fields: `content` (required), `lexer`/`syntax`,
`filename` (infers lexer), `expires` (`onetime` | `never` |
3600/86400/604800/2592000/7776000) or `expiry_days`, `format`
(`url` default, `json`, `default` quoted), plus extensions
`title`, `slug`, `burn=1`. default expiry 90d. caps: 2mb
content, 200-char title.

shims: hastebin `POST /documents` → `{"key"}`, `GET
/documents/<id>`, `GET /raw/<id>`; ix `POST /` multipart `f:1`,
`read:1=1` burns. manage: `GET /api/pastes`,
`PATCH`/`DELETE /api/pastes/<id>` (manage scope; disable serves
410, delete purges body, ids/slugs never reused).

reads: `GET /<id-or-slug>` rendered with line numbers and
self-hosted syntax highlighting, `GET /<id-or-slug>/raw` plain
text. burn pastes serve once to a non-creator, then purge.

tokens are scoped (`create`, `manage`), hashed at rest,
revocable in the `api_tokens` table. secret-shaped content
(private keys, known token shapes) warns in `warnings[]` and
flags in the manage list; it never blocks.

## structure

- `modules/paste/manifest.js` — module declaration for estate
  enumeration: hosts, paths, entry, operations (mirroring the
  casu tri-surface declaration `src/paste-operations.js`: names,
  tiers, cli/api routes, surfaces, schemas), isolation,
  env/secret needs, caps. adapters generate from operations.
- `modules/paste/index.js` — estate entry: default handler
  `(req, ctx)`, lazy-built from ctx env/db on first hit.
- `modules/paste/core.js` — all dialects, storage. reads no
  environment; ctx carries config.
- `standalone.js` — thin host shim that owns env and serves
  the module alone.
- `static/highlight.js` — self-hosted highlighting bundle.
- `static/og.png` — og identity 1200x630 (generic, never paste content).
- `static/fallback.html` — static fallback, same copy, not deployed.
- `tests/paste.test.js` — `bun test`.

surfaces over the same api: `casu paste
create|list|disable|delete|doctor` (casu repo) and the casu-mcp
`paste` module (`paste_create/list/disable/delete`; create is
the write, manage tools operator tier, content never echoed
beyond url + metadata).

spec: `casu-paste.md` in the specs repo. promoted 2026-12-28:
paste.casuconsulto.click serves this module inside the one-process
bun estate (host_dispatch manifest in deploy-budget
router/modules/paste), registry + driver manifest in deploy-budget,
og identity at /og.png (1200x630, generic — paste views never
unfurl title/content). tokens: tcpbot create-only, tacitus
create+manage, minted on the box into mode-600 env files, hashed
at rest here. rollback: remove the paste manifest from the estate
enumeration / revert the host-router unit; the sqlite store under
/home/ubuntu/paste/data stays put either way.
