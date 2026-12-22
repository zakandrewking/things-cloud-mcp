# Personal Things Cloud MCP

Single-account Cloudflare Worker forked from [wbopan/things-cloud-mcp](https://github.com/wbopan/things-cloud-mcp). This branch uses the unofficial Things Cloud sync protocol.
[Cultured Code warns that unsupported integrations can corrupt your data](https://culturedcode.com/things/support/articles/5510170/). Keep an independent [restorable Things backup](https://culturedcode.com/things/support/articles/2803595/) and test writes with a disposable account first. A successful SQLite integrity check alone does not prove a backup can be restored.

## Access

POST to your own Worker at `/mcp` using a bearer token. No browser OAuth, Basic login, public assets, diagnostic reports or D1. The only application data persisted by this deployment is the account cache in Durable Object SQLite, including task content, sync cursor and a credential digest. Your Things email and password are Cloudflare Worker secrets. Anyone able to deploy code to that Worker could access them. The authorized MCP client can read personal notes. Treat task text as untrusted.

- READ_TOKEN grants eight overview, search and detail tools.
- WRITE_TOKEN also grants task creation and limited edits to ordinary tasks (title, schedule, deadline, adding and removing tags, completion and reopening). No deletion, recurrence changes, note replacement, project edits or bulk writes. Dates follow upstream UTC behavior.
- Use different random tokens of at least 32 characters. Keep the write token away from unattended agents unless they need edits. Never retry an uncertain write automatically. Check the result in Things first.

## Installation

Use a fresh personal Cloudflare account or check for an existing Worker with this name. From this branch run:

```sh
npm ci --ignore-scripts
npm run check
./node_modules/.bin/wrangler login
npm run deploy
```

Set READ_TOKEN and WRITE_TOKEN with `./node_modules/.bin/wrangler secret put NAME` using your password manager. Run `bash connect.sh` to enter Things credentials interactively. Clients must support bearer authentication over Streamable HTTP. Test tools/list and then things_overview before any edits. A tools/list response verifies the MCP token only.

The first sync fetches up to 20 pages per call. If the server reports "Initial sync in progress", repeat the overview read until it succeeds. Staged data lives in memory and can restart from zero if the account object is evicted. The server only exposes the graph after the full history validates. Subsequent calls use incremental sync. Do not repeat a write to advance the initial sync.

To revoke edits run `./node_modules/.bin/wrangler secret delete WRITE_TOKEN`. Delete READ_TOKEN as well to stop all access. Removing secrets does not erase cached data. To decommission, remove the Worker and its Durable Object namespace in Cloudflare and verify deletion. Rotate the Things password if exposed.

The deployment entry point is src/worker.ts. Only the Account class is reused from the upstream router. The legacy OAuth server, landing pages and D1 migrations are not deployed. Review any upstream merge before deploying, especially wrangler.jsonc and the deploy script.
