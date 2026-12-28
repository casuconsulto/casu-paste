// paste module declaration. the estate enumerates manifests;
// hosts/paths/operations/isolation/env needs live here, the
// handler in core.js. adapters (api, verb, mcp) generate from
// operations — declare once.
export default {
  name: "paste",
  hosts: ["paste.casuconsulto.click"],
  paths: ["/", "/api/", "/api/pastes", "/documents", "/raw", "/healthz"],
  isolation: "in-process",
  env: ["PASTE_DB_PATH", "PASTE_BASE_URL", "PASTE_PASSCODE"],
  caps: { content_bytes: 2 * 1024 * 1024, title_chars: 200 },
  operations: [
    { name: "paste_create", tier: "write", description: "create a paste (dpaste dialect), returns url + metadata",
      input: { content: "string", title: "string?", lexer: "string?", slug: "string?", expires: "string?", burn: "boolean?" } },
    { name: "paste_list", tier: "operator", description: "list pastes with metadata, secret flags named", input: {} },
    { name: "paste_disable", tier: "operator", description: "disable a paste (410, tombstone kept)", input: { id: "string" } },
    { name: "paste_delete", tier: "operator", description: "delete a paste body (tombstone kept)", input: { id: "string" } },
  ],
};
