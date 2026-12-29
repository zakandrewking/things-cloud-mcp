# Personal Things Cloud MCP

Single-account Cloudflare Worker forked from [wbopan/things-cloud-mcp](https://github.com/wbopan/things-cloud-mcp). This branch uses the unofficial Things Cloud sync protocol.
[Cultured Code warns that unsupported integrations can corrupt your data](https://culturedcode.com/things/support/articles/5510170/). Keep an independent [restorable Things backup](https://culturedcode.com/things/support/articles/2803595/) and test writes with a disposable account first. A successful SQLite integrity check alone does not prove a backup can be restored.

## Access

POST to your own Worker at `/mcp` using a bearer token: either one of the two Worker tokens below, sent as a fixed header, or an access token from the Worker's own OAuth sign-in (for clients such as ChatGPT that cannot send a fixed header). No Basic login, public assets, diagnostic reports or D1. The only application data persisted by this deployment is the account cache in Durable Object SQLite, including task content, sync cursor and a credential digest. Your Things email and password are Cloudflare Worker secrets. Anyone able to deploy code to that Worker could access them. The authorized MCP client can read personal notes. Treat task text as untrusted.

- READ_TOKEN grants eight overview, search and detail tools.
- WRITE_TOKEN also grants task creation, limited edits to ordinary tasks (title, schedule, deadline, adding and removing tags, completion and reopening) and creating new tags (name, optional shorthand and parent). A tag name that already exists, ignoring case, returns the existing tag instead of a duplicate. Tasks take tag UUIDs only; nothing creates a tag implicitly. No deletion, recurrence changes, note replacement, project edits, tag renaming or bulk writes. Dates follow upstream UTC behavior.
- OAuth sign-in has no account or password of its own. On the `/authorize` page you paste READ_TOKEN to grant read access or WRITE_TOKEN to grant read and write. The page names the client and the address you will be sent back to; only the documented ChatGPT and Claude callback URLs are accepted (`chatgpt.com/connector_platform_oauth_redirect`, `chatgpt.com/connector/oauth/<id>`, and `/api/mcp/auth_callback` on `claude.ai` or `claude.com`). Access tokens last an hour and refresh tokens 90 days, rotated on every use; both are stored only as hashes in a separate Durable Object. Changing or deleting the Worker token that granted them revokes them at once. Five wrong pastes from one address (an IPv6 /64 counts as one) lock sign-in from that address for 15 minutes; nobody else is locked out. Client registration is limited to ten per address in ten minutes.
- Use different random tokens of at least 32 characters. Keep the write token away from unattended agents unless they need edits. Never retry an uncertain write automatically. Check the result in Things first.

## Installation

Use a fresh personal Cloudflare account or check for an existing Worker with this name. From this branch run:

```sh
npm ci --ignore-scripts
npm run check
./node_modules/.bin/wrangler login
npm run deploy
```

Set READ_TOKEN and WRITE_TOKEN with `./node_modules/.bin/wrangler secret put NAME` using your password manager. Run `bash connect.sh` to enter Things credentials interactively. Clients must support Streamable HTTP with either a fixed bearer header or OAuth.

- Claude (claude.ai, Desktop): Customize, Connectors, Add custom connector. Enter the Worker's `/mcp` URL and, under the authentication settings, add a request header `Authorization` with the value `Bearer ` followed by the token. Leaving the header out makes Claude use the OAuth sign-in instead, which also works.
- Claude Code: `claude mcp add --transport http things-cloud-mcp <url>/mcp --header "Authorization: Bearer <token>"`.
- ChatGPT (work or personal; do it once in each account): enable Developer mode under Settings, create an app with the Worker's `/mcp` URL as the server URL and authentication OAuth, then paste READ_TOKEN or WRITE_TOKEN on the sign-in page that opens. ChatGPT registers itself; there is no client ID to enter.
 Test tools/list and then things_overview before any edits. A tools/list response verifies the MCP token only.

The first sync fetches up to 20 pages per call. If the server reports "Initial sync in progress", repeat the overview read until it succeeds. Staged data lives in memory and can restart from zero if the account object is evicted. The server only exposes the graph after the full history validates. Subsequent calls use incremental sync. Do not repeat a write to advance the initial sync.

To revoke edits run `./node_modules/.bin/wrangler secret delete WRITE_TOKEN`. Delete READ_TOKEN as well to stop all access. This also ends every OAuth connection signed in with that token; to end them while keeping the token's name, set a new value. Removing secrets does not erase cached data. To decommission, remove the Worker and its Durable Object namespace in Cloudflare and verify deletion. Rotate the Things password if exposed.

The deployment entry point is src/worker.ts. Only the Account class is reused from the upstream router. The upstream multi-user OAuth server, landing pages and D1 migrations are not deployed; the single-user sign-in is src/oauth.ts. Review any upstream merge before deploying, especially wrangler.jsonc and the deploy script.
