//@ts-strict
// Single-user OAuth 2.1 authorization server for the personal Worker, so a
// client that cannot send a fixed bearer header (ChatGPT) can connect.
//
// There is no account to sign in to: on /authorize the owner pastes one of the
// Worker's own tokens. READ_TOKEN grants the read scope, WRITE_TOKEN read and
// write. Everything issued remembers a digest of the token that granted it, so
// changing or deleting that secret invalidates it.
//
// State lives in its own Durable Object's SQLite (see worker.ts), apart from
// the Things account cache. Codes, access tokens and refresh tokens are stored
// only as SHA-256 hashes. Nothing here logs.

export interface Sql {
  exec<T = Record<string, unknown>>(query: string, ...params: (string | number | null)[]): T[];
}

export interface Secrets { READ_TOKEN?: string; WRITE_TOKEN?: string }
export type Scope = "read" | "write";

// Where an authorization code may be sent: these hosts, and on each only the
// callback paths its vendor documents. ChatGPT: /connector_platform_oauth_redirect
// or /connector/oauth/{callback_id}. Claude: /api/mcp/auth_callback on claude.ai,
// which Anthropic says may move to claude.com.
export const REDIRECT_HOSTS = ["chatgpt.com", "claude.ai", "claude.com"];
const CLAUDE_CALLBACK = /^\/api\/mcp\/auth_callback$/;
const REDIRECT_PATHS: Record<string, RegExp> = {
  "chatgpt.com": /^\/(connector_platform_oauth_redirect|connector\/oauth\/[A-Za-z0-9._~-]+)$/,
  "claude.ai": CLAUDE_CALLBACK,
  "claude.com": CLAUDE_CALLBACK,
};

const CODE_TTL = 60;
const ACCESS_TTL = 3600;
const REFRESH_TTL = 90 * 86400;
const MAX_CLIENTS = 50;
const UNUSED_CLIENT_TTL = 86400; // registered, never signed in
const IDLE_CLIENT_TTL = 180 * 86400;
const FAILURE_WINDOW = 15 * 60;
const FAILURES_PER_ADDRESS = 5;
const YOUNG_CLIENT = 10 * 60; // a client this new is never evicted to make room
const REGISTRATION_WINDOW = 10 * 60;
const REGISTRATIONS_PER_ADDRESS = 10;
const REGISTER_BODY = 8192;
const FORM_BODY = 16384;
const MIN_SECRET = 32;

const enc = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);

async function sha256(s: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const hashOf = async (s: string) => hex(await sha256(s));
const b64url = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const random = (prefix: string) => prefix + b64url(crypto.getRandomValues(new Uint8Array(32)));

// Compares digests, so neither length nor content of the secret shows in the timing.
export async function sameSecret(given: string, secret?: string): Promise<boolean> {
  if (!secret || secret.length < MIN_SECRET) return false;
  const [a, b] = await Promise.all([sha256(given), sha256(secret)]);
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// What a grant remembers of the secret it came from.
const grantOf = (secret: string) => hashOf("things-cloud-mcp/oauth-grant/v1\x00" + secret);

const escapeHTML = (s: string) => s.replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", Pragma: "no-cache", ...headers } });
}
const oauthError = (status: number, error: string, error_description: string) => json(status, { error, error_description });

export function validRedirect(uri: string): boolean {
  // Only plain printable characters, and nothing a URL parser would quietly repair.
  if (uri.length > 512 || !/^[\x21-\x7e]+$/.test(uri) || uri.includes("\\")) return false;
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  return u.protocol === "https:" && u.port === "" && u.username === "" && u.password === "" && u.search === "" && u.hash === ""
    && !uri.includes("?") && !uri.includes("#")
    && Object.hasOwn(REDIRECT_PATHS, u.hostname) && REDIRECT_PATHS[u.hostname].test(u.pathname)
    && u.href === uri; // already in the form the parser gives, so no dot segments or odd casing
}

// What failures and registrations are counted against: an IPv4 address, or the
// /64 of an IPv6 one, since one network hands out a whole /64.
export function addressKey(req: Request): string {
  const ip = (req.headers.get("CF-Connecting-IP") ?? "").trim().toLowerCase();
  if (!/^[0-9a-f:.]{2,45}$/.test(ip)) return "unknown";
  if (!ip.includes(":")) return ip;
  const [head, tail = ""] = ip.split("::");
  const left = head ? head.split(":") : [];
  const right = ip.includes("::") && tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right] : left;
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":") + "::/64";
}

// The request body as text, or null when it is larger than the cap: refused on
// its declared length before anything is read, and again on the bytes that arrive.
async function readBody(req: Request, cap: number): Promise<string | null> {
  const declared = req.headers.get("Content-Length");
  if (declared !== null && !(Number(declared) <= cap)) return null;
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > cap) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) { all.set(c, at); at += c.byteLength; }
  return new TextDecoder().decode(all);
}

export const resourceMetadataURL = (origin: string) => origin + "/.well-known/oauth-protected-resource/mcp";

interface ClientRow { id: string; name: string; redirect_uris: string; created: number; used: number | null }
interface CodeRow { client_id: string; redirect_uri: string; challenge: string; scope: Scope; grant_digest: string; expires: number }
interface TokenRow { kind: string; family: string; client_id: string; scope: Scope; grant_digest: string; expires: number; spent: number }

interface AuthRequest { client: ClientRow; redirectURI: string; state: string; challenge: string; scope: string; resource: string }

export class OAuthServer {
  constructor(private sql: Sql, private secrets: Secrets) {
    sql.exec("CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL, created INTEGER NOT NULL, used INTEGER)");
    sql.exec("CREATE TABLE IF NOT EXISTS codes (hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, scope TEXT NOT NULL, grant_digest TEXT NOT NULL, expires INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, family TEXT NOT NULL, client_id TEXT NOT NULL, scope TEXT NOT NULL, grant_digest TEXT NOT NULL, expires INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0)");
    sql.exec("CREATE TABLE IF NOT EXISTS failures (address TEXT NOT NULL, at INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS registrations (address TEXT NOT NULL, at INTEGER NOT NULL)");
  }

  // The scope an issued access token carries, or null. A grant is good only
  // while the secret that made it is still the Worker's secret for that scope.
  async verify(token: string): Promise<Scope | null> {
    if (!token.startsWith("tcm_at_")) return null;
    const hash = await hashOf(token);
    const current = await this.currentGrants();
    const row = this.sql.exec<TokenRow>("SELECT * FROM tokens WHERE hash = ? AND kind = 'access'", hash)[0];
    if (!row || row.expires <= now()) return null;
    if (!current[row.scope] || current[row.scope] !== row.grant_digest) {
      this.sql.exec("DELETE FROM tokens WHERE family = ?", row.family);
      return null;
    }
    return row.scope;
  }

  private async currentGrants(): Promise<Record<Scope, string | null>> {
    const { READ_TOKEN: read, WRITE_TOKEN: write } = this.secrets;
    const usable = (s?: string) => !!s && s.length >= MIN_SECRET;
    return {
      read: usable(read) ? await grantOf(read!) : null,
      write: usable(write) && write !== read ? await grantOf(write!) : null,
    };
  }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const origin = url.origin;
    const get = req.method === "GET", post = req.method === "POST";
    switch (url.pathname) {
      case "/.well-known/oauth-protected-resource":
      case "/.well-known/oauth-protected-resource/mcp":
        if (!get) break;
        return json(200, { resource: origin + "/mcp", authorization_servers: [origin], scopes_supported: ["read", "write"], bearer_methods_supported: ["header"] }, { "Cache-Control": "max-age=300" });
      case "/.well-known/oauth-authorization-server":
      case "/.well-known/oauth-authorization-server/mcp":
      case "/.well-known/openid-configuration":
        if (!get) break;
        return json(200, {
          issuer: origin,
          authorization_endpoint: origin + "/authorize",
          token_endpoint: origin + "/token",
          registration_endpoint: origin + "/register",
          scopes_supported: ["read", "write"],
          response_types_supported: ["code"],
          response_modes_supported: ["query"],
          grant_types_supported: ["authorization_code", "refresh_token"],
          token_endpoint_auth_methods_supported: ["none"],
          code_challenge_methods_supported: ["S256"],
          authorization_response_iss_parameter_supported: true,
        }, { "Cache-Control": "max-age=300" });
      case "/register":
        if (!post) break;
        return this.register(req);
      case "/authorize":
        if (get) return this.authorizePage(url.searchParams, origin);
        if (post) return this.signIn(req, origin);
        break;
      case "/token":
        if (!post) break;
        return this.token(req, origin);
      default:
        return new Response(null, { status: 404 });
    }
    return new Response(null, { status: 405 });
  }

  private sweep() {
    const t = now();
    this.sql.exec("DELETE FROM codes WHERE expires <= ?", t);
    this.sql.exec("DELETE FROM tokens WHERE expires <= ?", t);
    this.sql.exec("DELETE FROM failures WHERE at <= ?", t - 3600);
    this.sql.exec("DELETE FROM registrations WHERE at <= ?", t - REGISTRATION_WINDOW);
    this.sql.exec("DELETE FROM clients WHERE (used IS NULL AND created <= ?) OR (used IS NOT NULL AND used <= ?)", t - UNUSED_CLIENT_TTL, t - IDLE_CLIENT_TTL);
    this.sql.exec("DELETE FROM tokens WHERE client_id NOT IN (SELECT id FROM clients)");
  }

  // Dynamic client registration (RFC 7591), public clients only. Anyone can
  // call it, so a client is worth nothing until the owner signs in for it.
  // When the table is full, the oldest one nobody signed in for goes, but never
  // one registered in the last ten minutes: a flood cannot push out the client
  // the owner is in the middle of connecting. Each address gets a few per window.
  private async register(req: Request): Promise<Response> {
    const text = await readBody(req, REGISTER_BODY);
    if (text === null) return oauthError(413, "invalid_client_metadata", "registration is too large");
    let body: any;
    try {
      body = JSON.parse(text);
    } catch {
      return oauthError(400, "invalid_client_metadata", "invalid JSON body");
    }
    const uris = Array.isArray(body?.redirect_uris) ? body.redirect_uris : [];
    if (uris.length === 0 || uris.length > 5 || !uris.every((u: unknown) => typeof u === "string" && validRedirect(u)))
      return oauthError(400, "invalid_redirect_uri", "redirect_uris must be one to five of the ChatGPT or Claude OAuth callback URLs");
    const name = (typeof body.client_name === "string" ? body.client_name : "").replace(/[^\x20-\x7e]/g, "").trim().slice(0, 80) || "Unnamed client";
    const address = addressKey(req);
    const id = random("tcm_client_");
    this.sweep();
    const created = now();
    const busy = () => oauthError(429, "temporarily_unavailable", "too many registrations; try again in a few minutes");
    const recent = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM registrations WHERE address = ? AND at > ?", address, created - REGISTRATION_WINDOW)[0].n;
    if (recent >= REGISTRATIONS_PER_ADDRESS) return busy();
    const count = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM clients")[0].n;
    if (count >= MAX_CLIENTS) {
      const oldest = this.sql.exec<{ id: string }>("SELECT id FROM clients WHERE used IS NULL AND created <= ? ORDER BY created, rowid LIMIT 1", created - YOUNG_CLIENT)[0];
      if (!oldest) return busy();
      this.sql.exec("DELETE FROM clients WHERE id = ?", oldest.id);
    }
    this.sql.exec("INSERT INTO registrations (address, at) VALUES (?, ?)", address, created);
    this.sql.exec("INSERT INTO clients (id, name, redirect_uris, created, used) VALUES (?, ?, ?, ?, NULL)", id, name, JSON.stringify(uris), created);
    return json(201, {
      client_id: id, client_id_issued_at: created, client_name: name, redirect_uris: uris,
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none",
    });
  }

  // Checks an authorization request. Until the client and its redirect URI are
  // known to be registered, nothing is ever redirected: the answer is a page.
  private parse(p: URLSearchParams, origin: string): AuthRequest | Response {
    const client = this.sql.exec<ClientRow>("SELECT * FROM clients WHERE id = ?", p.get("client_id") ?? "")[0];
    if (!client) return this.page(origin, 400, "Unknown client", "<p>This client is not registered with this server, or its registration expired. Remove the connection in the app and add it again.</p>");
    const redirectURI = p.get("redirect_uri") ?? "";
    if (!validRedirect(redirectURI) || !(JSON.parse(client.redirect_uris) as string[]).includes(redirectURI))
      return this.page(origin, 400, "Redirect not allowed", "<p>The address this request wants to return to is not the one the client registered.</p>");
    const state = p.get("state") ?? "";
    const fail = (error: string, description: string) => this.redirect(redirectURI, { error, error_description: description, state }, origin);
    if (p.get("response_type") !== "code") return fail("unsupported_response_type", "response_type must be code");
    const challenge = p.get("code_challenge") ?? "";
    if (p.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) return fail("invalid_request", "PKCE with S256 is required");
    const resource = p.get("resource") ?? "";
    if (resource && resource !== origin + "/mcp" && resource !== origin && resource !== origin + "/") return fail("invalid_target", "unknown resource");
    if (state.length > 2048) return fail("invalid_request", "state is too long");
    return { client, redirectURI, state, challenge, scope: (p.get("scope") ?? "").slice(0, 200), resource };
  }

  private redirect(uri: string, params: Record<string, string>, origin: string): Response {
    const u = new URL(uri);
    for (const [k, v] of Object.entries(params)) if (v !== "") u.searchParams.set(k, v);
    u.searchParams.set("iss", origin); // RFC 9207
    return new Response(null, { status: 302, headers: { Location: u.toString(), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
  }

  private authorizePage(p: URLSearchParams, origin: string): Response {
    const r = this.parse(p, origin);
    return r instanceof Response ? r : this.form(origin, r, 200, "");
  }

  private form(origin: string, r: AuthRequest, status: number, problem: string): Response {
    const hidden = Object.entries({
      client_id: r.client.id, redirect_uri: r.redirectURI, state: r.state, code_challenge: r.challenge,
      code_challenge_method: "S256", response_type: "code", scope: r.scope, resource: r.resource,
    }).map(([k, v]) => `<input type="hidden" name="${k}" value="${escapeHTML(v)}">`).join("");
    const body = `<p><strong>${escapeHTML(r.client.name)}</strong> is asking to use your Things tasks. After you sign in, you are sent back to <strong>${escapeHTML(r.redirectURI.replace(/^https:\/\//, ""))}</strong>.</p>
<p>The name is what the client calls itself; check that you started this from the app you expect.</p>
${problem ? `<p class="problem" role="alert">${escapeHTML(problem)}</p>` : ""}
<form method="post" action="/authorize" autocomplete="off">${hidden}
<label for="token">Worker token</label>
<input id="token" name="token" type="password" required autofocus autocomplete="off" autocapitalize="off" spellcheck="false">
<p class="hint">Paste READ_TOKEN to let it read your tasks, or WRITE_TOKEN to also let it create and edit them.</p>
<button type="submit">Allow</button>
</form>`;
    return this.page(origin, status, "Connect to Things", body, new URL(r.redirectURI).origin);
  }

  private page(origin: string, status: number, title: string, body: string, redirectOrigin = ""): Response {
    const doc = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${escapeHTML(title)}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:30rem;margin:10vh auto;padding:0 1.25rem;color:#1c1c1e;background:#fafafa}h1{font-size:1.4rem}label{display:block;font-weight:600;margin-top:1.25rem}input[type=password]{width:100%;box-sizing:border-box;font:inherit;padding:.6rem;margin-top:.35rem;border:1px solid #999;border-radius:6px}button{font:inherit;font-weight:600;padding:.6rem 1.4rem;border:0;border-radius:6px;background:#1a7cf9;color:#fff;cursor:pointer}.hint{color:#555;font-size:.9rem}.problem{color:#b00020;font-weight:600}@media(prefers-color-scheme:dark){body{background:#1c1c1e;color:#f2f2f7}.hint{color:#aaa}.problem{color:#ff6b6b}input[type=password]{background:#2c2c2e;color:inherit;border-color:#555}}</style></head>
<body><h1>${escapeHTML(title)}</h1>${body}</body></html>`;
    return new Response(doc, {
      status,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        Pragma: "no-cache",
        // form-action also governs the redirect that follows the sign-in.
        "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'${redirectOrigin ? " " + redirectOrigin : ""}; frame-ancestors 'none'; base-uri 'none'`,
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      },
    });
  }

  // The sign-in itself. The pasted value is compared and dropped: it is never
  // stored, echoed or logged.
  private async signIn(req: Request, origin: string): Promise<Response> {
    const text = await readBody(req, FORM_BODY);
    if (text === null) return this.page(origin, 413, "Request too large", "");
    const p = new URLSearchParams(text);
    const r = this.parse(p, origin);
    if (r instanceof Response) return r;
    const address = addressKey(req);
    const given = p.get("token") ?? "";
    const { READ_TOKEN: read, WRITE_TOKEN: write } = this.secrets;
    const isWrite = write !== read && (await sameSecret(given, write));
    const isRead = await sameSecret(given, read);
    const scope: Scope | null = isWrite ? "write" : isRead ? "read" : null;
    const grant = scope ? await grantOf(given) : "";
    const code = random("tcm_code_");
    const codeHash = await hashOf(code);

    // From here on nothing awaits: the checks and the writes happen together.
    this.sweep();
    const t = now();
    const since = t - FAILURE_WINDOW;
    const mine = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM failures WHERE address = ? AND at > ?", address, since)[0].n;
    // Per address only. The tokens are at least 32 random characters, so there
    // is nothing to guess; a lock that others could trip would only shut the owner out.
    if (mine >= FAILURES_PER_ADDRESS)
      return this.form(origin, r, 429, "Too many failed attempts from this network. Sign-in is locked for 15 minutes.");
    if (!scope) {
      this.sql.exec("INSERT INTO failures (address, at) VALUES (?, ?)", address, t);
      return this.form(origin, r, 401, "That is not one of this Worker's tokens.");
    }
    this.sql.exec("DELETE FROM failures WHERE address = ?", address);
    this.sql.exec("INSERT INTO codes (hash, client_id, redirect_uri, challenge, scope, grant_digest, expires) VALUES (?, ?, ?, ?, ?, ?, ?)",
      codeHash, r.client.id, r.redirectURI, r.challenge, scope, grant, t + CODE_TTL);
    this.sql.exec("UPDATE clients SET used = ? WHERE id = ?", t, r.client.id);
    return this.redirect(r.redirectURI, { code, state: r.state }, origin);
  }

  private async token(req: Request, origin: string): Promise<Response> {
    const text = await readBody(req, FORM_BODY);
    if (text === null) return oauthError(413, "invalid_request", "request is too large");
    const p = new URLSearchParams(text);
    const resource = p.get("resource") ?? "";
    if (resource && resource !== origin + "/mcp" && resource !== origin && resource !== origin + "/") return oauthError(400, "invalid_target", "unknown resource");
    const clientID = p.get("client_id") ?? "";
    const current = await this.currentGrants();
    const live = (row: { scope: Scope; grant_digest: string }) => !!current[row.scope] && current[row.scope] === row.grant_digest;
    const fresh = { access: random("tcm_at_"), refresh: random("tcm_rt_"), family: random("") };
    const hashes = { access: await hashOf(fresh.access), refresh: await hashOf(fresh.refresh) };
    const issue = (clientID: string, family: string, scope: Scope, grant: string) => {
      const t = now();
      this.sql.exec("INSERT INTO tokens (hash, kind, family, client_id, scope, grant_digest, expires) VALUES (?, 'access', ?, ?, ?, ?, ?)", hashes.access, family, clientID, scope, grant, t + ACCESS_TTL);
      this.sql.exec("INSERT INTO tokens (hash, kind, family, client_id, scope, grant_digest, expires) VALUES (?, 'refresh', ?, ?, ?, ?, ?)", hashes.refresh, family, clientID, scope, grant, t + REFRESH_TTL);
      this.sql.exec("UPDATE clients SET used = ? WHERE id = ?", t, clientID);
      return json(200, { access_token: fresh.access, token_type: "Bearer", expires_in: ACCESS_TTL, refresh_token: fresh.refresh, scope: scope === "write" ? "read write" : "read" });
    };

    if (p.get("grant_type") === "authorization_code") {
      const verifier = p.get("code_verifier") ?? "";
      const codeHash = await hashOf(p.get("code") ?? "");
      const challenge = /^[A-Za-z0-9._~-]{43,128}$/.test(verifier) ? b64url(await sha256(verifier)) : "";
      this.sweep();
      // Single use: the code is gone whether or not the rest checks out.
      const row = this.sql.exec<CodeRow>("DELETE FROM codes WHERE hash = ? RETURNING *", codeHash)[0];
      if (!row || row.expires <= now()) return oauthError(400, "invalid_grant", "authorization code is invalid, expired or already used");
      if (row.client_id !== clientID || row.redirect_uri !== (p.get("redirect_uri") ?? "")) return oauthError(400, "invalid_grant", "client or redirect_uri does not match the authorization request");
      if (!challenge || challenge !== row.challenge) return oauthError(400, "invalid_grant", "PKCE verification failed");
      if (!live(row)) return oauthError(400, "invalid_grant", "the token that granted this was changed");
      if (!this.sql.exec("SELECT id FROM clients WHERE id = ?", clientID)[0]) return oauthError(401, "invalid_client", "unknown client");
      return issue(clientID, fresh.family, row.scope, row.grant_digest);
    }

    if (p.get("grant_type") === "refresh_token") {
      const given = p.get("refresh_token") ?? "";
      const hash = await hashOf(given);
      this.sweep();
      const row = this.sql.exec<TokenRow>("SELECT * FROM tokens WHERE hash = ? AND kind = 'refresh'", hash)[0];
      const invalid = () => oauthError(400, "invalid_grant", "refresh token is invalid, expired or revoked");
      if (!row) return invalid();
      // A spent refresh token coming back means it leaked: end the whole family.
      if (row.spent || !live(row)) {
        this.sql.exec("DELETE FROM tokens WHERE family = ?", row.family);
        return invalid();
      }
      // A public client need not name itself here; if it does, it must be the same one.
      if (clientID && row.client_id !== clientID) return invalid();
      this.sql.exec("UPDATE tokens SET spent = 1 WHERE hash = ?", hash);
      this.sql.exec("DELETE FROM tokens WHERE family = ? AND kind = 'access'", row.family);
      return issue(row.client_id, row.family, row.scope, row.grant_digest);
    }
    return oauthError(400, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token");
  }
}
