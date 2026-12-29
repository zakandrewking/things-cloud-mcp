//@ts-strict
// The single-user OAuth sign-in, end to end through the Worker's handler, with
// the OAuth state in an in-memory SQLite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { handle } from "../src/personal";
import { OAuthServer, validRedirect, addressKey } from "../src/oauth";

const ORIGIN = "https://things.example";
const CHATGPT = "https://chatgpt.com/connector_platform_oauth_redirect";
const VERIFIER = "v".repeat(64);
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");

function setup() {
  const env: { READ_TOKEN?: string; WRITE_TOKEN?: string } = { READ_TOKEN: "r".repeat(40), WRITE_TOKEN: "w".repeat(40) };
  const db = new DatabaseSync(":memory:");
  const oauth = new OAuthServer({ exec: (q, ...params) => db.prepare(q).all(...params) as any }, env);
  let calls = 0;
  const send = (path: string, init: RequestInit = {}) => handle(new Request(ORIGIN + path, init), env, async () => { calls++; return { data: "ok" }; }, oauth);
  const form = (path: string, fields: Record<string, string>, headers: Record<string, string> = {}) =>
    send(path, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(fields).toString() });
  const register = async (redirect_uris = [CHATGPT], client_name = "ChatGPT", address = "203.0.113.1") =>
    send("/register", { method: "POST", headers: { "Content-Type": "application/json", "CF-Connecting-IP": address }, body: JSON.stringify({ redirect_uris, client_name }) });
  const params = (client_id: string, extra: Record<string, string> = {}) => ({
    client_id, redirect_uri: CHATGPT, response_type: "code", state: "st4te", code_challenge: CHALLENGE, code_challenge_method: "S256", resource: ORIGIN + "/mcp", ...extra,
  });
  const signIn = (client_id: string, token: string, extra: Record<string, string> = {}, headers: Record<string, string> = {}) =>
    form("/authorize", { ...params(client_id, extra), token }, headers);
  const exchange = (client_id: string, code: string, extra: Record<string, string> = {}) =>
    form("/token", { grant_type: "authorization_code", client_id, code, redirect_uri: CHATGPT, code_verifier: VERIFIER, ...extra });
  const refresh = (client_id: string, refresh_token: string) => form("/token", { grant_type: "refresh_token", client_id, refresh_token });
  const mcp = (token: string, msg: object) => send("/mcp", { method: "POST", headers: { Authorization: "Bearer " + token }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, ...msg }) });
  // Registers a client, signs in with the given Worker token and returns the tokens.
  const connect = async (token: string) => {
    const { client_id } = await (await register()).json() as any;
    const res = await signIn(client_id, token);
    assert.equal(res.status, 302);
    const code = new URL(res.headers.get("Location")!).searchParams.get("code")!;
    const tokens = await (await exchange(client_id, code)).json() as any;
    return { client_id, code, ...tokens } as { client_id: string; code: string; access_token: string; refresh_token: string; scope: string; expires_in: number };
  };
  return { env, db, send, form, register, params, signIn, exchange, refresh, mcp, connect, calls: () => calls };
}

const call = (name: string, args = {}) => ({ method: "tools/call", params: { name, arguments: args } });

test("discovery: metadata, and a 401 that points at it", async () => {
  const { send, mcp } = setup();
  for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
    const doc = await (await send(path)).json() as any;
    assert.equal(doc.resource, ORIGIN + "/mcp");
    assert.deepEqual(doc.authorization_servers, [ORIGIN]);
  }
  const meta = await (await send("/.well-known/oauth-authorization-server")).json() as any;
  assert.equal(meta.issuer, ORIGIN);
  assert.equal(meta.registration_endpoint, ORIGIN + "/register");
  assert.deepEqual(meta.code_challenge_methods_supported, ["S256"]);
  assert.deepEqual(meta.token_endpoint_auth_methods_supported, ["none"]);
  assert.equal(meta.authorization_response_iss_parameter_supported, true);
  for (const res of [await send("/mcp", { method: "POST", body: "{}" }), await send("/mcp"), await mcp("tcm_at_" + "x".repeat(43), { method: "tools/list" })]) {
    assert.equal(res.status, 401);
    assert.equal(res.headers.get("WWW-Authenticate"), `Bearer resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`);
  }
  assert.equal((await send("/nothing")).status, 404);
  assert.equal((await send("/token")).status, 405);
});

test("registration takes only the documented callback URLs of the allowed hosts", async () => {
  const { register } = setup();
  for (const uri of ["https://chatgpt.com/connector/oauth/abc123", CHATGPT, "https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"]) assert.ok(validRedirect(uri), uri);
  for (const uri of ["http://chatgpt.com/cb", "https://evil.example/cb", "https://chatgpt.com.evil.example/cb", "https://chatgpt.com@evil.example/cb", "https://chatgpt.com:8443/cb",
      "https://sub.chatgpt.com/cb", "https://claude.ai/cb#frag", "http://localhost:3000/callback", "javascript:alert(1)", "",
      // a known host is not enough: the path must be the callback, with nothing added
      "https://chatgpt.com/any/path?x=1", "https://chatgpt.com/", "https://chatgpt.com/connector/oauth/", "https://chatgpt.com/connector/oauth/a/b",
      "https://chatgpt.com/connector_platform_oauth_redirect/", "https://chatgpt.com/connector_platform_oauth_redirect?x=1", "https://chatgpt.com/connector_platform_oauth_redirect?",
      "https://chatgpt.com/connector_platform_oauth_redirect#", "https://chatgpt.com/x/../connector_platform_oauth_redirect", "https://chatgpt.com/api/mcp/auth_callback",
      "https://claude.ai/connector_platform_oauth_redirect", "https://claude.ai/api/mcp/auth_callback/extra", "https://claude.ai/api/mcp/auth_callback?next=1",
      "https://CHATGPT.com/connector_platform_oauth_redirect", "https://chatgpt.com\\@evil.example/connector_platform_oauth_redirect", "https:\\\\chatgpt.com\\connector_platform_oauth_redirect",
      "https://chatgpt.com/connector_platform_oauth_redirect\n", "https://chatgpt.com/connector_\tplatform_oauth_redirect", " https://claude.ai/api/mcp/auth_callback"]) {
    assert.ok(!validRedirect(uri), uri);
    assert.equal((await register([uri])).status, 400, uri);
  }
  assert.equal((await register([CHATGPT, "https://evil.example/cb"])).status, 400);
  const res = await register();
  assert.equal(res.status, 201);
  const client = await res.json() as any;
  assert.match(client.client_id, /^tcm_client_/);
  assert.equal(client.token_endpoint_auth_method, "none");
  assert.equal(client.client_secret, undefined);
});

test("sign in with PKCE, then use the access token: write token grants read and write", async () => {
  const t = setup();
  const { client_id } = await (await t.register()).json() as any;
  const page = await t.send("/authorize?" + new URLSearchParams(t.params(client_id)));
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.ok(html.includes("<strong>ChatGPT</strong>") && html.includes("<strong>chatgpt.com/connector_platform_oauth_redirect</strong>"));
  assert.equal(page.headers.get("Cache-Control"), "no-store");
  assert.match(page.headers.get("Content-Security-Policy")!, /default-src 'none'.*frame-ancestors 'none'/);
  assert.ok(!/src=|href=|<script/i.test(html), "no scripts or outside assets");

  const res = await t.signIn(client_id, t.env.WRITE_TOKEN!);
  assert.equal(res.status, 302);
  const back = new URL(res.headers.get("Location")!);
  assert.equal(back.origin + back.pathname, CHATGPT);
  assert.equal(back.searchParams.get("state"), "st4te");
  assert.equal(back.searchParams.get("iss"), ORIGIN);
  const tokenRes = await t.exchange(client_id, back.searchParams.get("code")!);
  assert.equal(tokenRes.status, 200);
  assert.equal(tokenRes.headers.get("Cache-Control"), "no-store");
  const tokens = await tokenRes.json() as any;
  assert.equal(tokens.token_type, "Bearer");
  assert.equal(tokens.expires_in, 3600);
  assert.equal(tokens.scope, "read write");
  const listed = await (await t.mcp(tokens.access_token, { method: "tools/list" })).json() as any;
  assert.equal(listed.result.tools.length, 11);
  for (const tool of listed.result.tools) assert.equal(tool.annotations.readOnlyHint, !["things_create_task", "things_edit_item", "things_create_tag"].includes(tool.name), tool.name);
  assert.equal((await (await t.mcp(tokens.access_token, call("things_create_tag", { name: "errand" }))).json() as any).result.structuredContent.data, "ok");
  assert.equal((await (await t.mcp(tokens.access_token, call("things_create_task", { title: "x" }))).json() as any).result.structuredContent.data, "ok");
  // Only hashes are kept.
  const stored = JSON.stringify([...t.db.prepare("SELECT * FROM tokens").all(), ...t.db.prepare("SELECT * FROM codes").all()]);
  for (const secret of [tokens.access_token, tokens.refresh_token, t.env.WRITE_TOKEN!, t.env.READ_TOKEN!]) assert.ok(!stored.includes(secret));
});

test("a read sign-in cannot call write tools", async () => {
  const t = setup();
  const tokens = await t.connect(t.env.READ_TOKEN!);
  assert.equal(tokens.scope, "read");
  const listed = await (await t.mcp(tokens.access_token, { method: "tools/list" })).json() as any;
  assert.equal(listed.result.tools.length, 8);
  assert.ok((await (await t.mcp(tokens.access_token, call("things_create_task", { title: "x" }))).json() as any).error);
  assert.ok((await (await t.mcp(tokens.access_token, call("things_edit_item", { uuid: "x", status: "completed" }))).json() as any).error);
  assert.ok(!listed.result.tools.some((tool: any) => tool.name === "things_create_tag"));
  assert.ok((await (await t.mcp(tokens.access_token, call("things_create_tag", { name: "errand" }))).json() as any).error);
  assert.equal(t.calls(), 0);
  assert.equal((await (await t.mcp(tokens.access_token, call("things_overview"))).json() as any).result.structuredContent.data, "ok");
  assert.equal(t.calls(), 1);
});

test("the static bearer tokens still work, with or without OAuth", async () => {
  const t = setup();
  for (const [token, count] of [[t.env.READ_TOKEN!, 8], [t.env.WRITE_TOKEN!, 11]] as const) {
    const listed = await (await t.mcp(token, { method: "tools/list" })).json() as any;
    assert.equal(listed.result.tools.length, count);
  }
  assert.equal((await t.mcp("nope", { method: "tools/list" })).status, 401);
});

test("a wrong token is refused, never echoed, and repeated failures lock only that network", async () => {
  const t = setup();
  const { client_id } = await (await t.register()).json() as any;
  const from = { "CF-Connecting-IP": "203.0.113.9" };
  for (let i = 0; i < 5; i++) {
    const res = await t.signIn(client_id, "wrong-guess-" + "z".repeat(30), {}, from);
    assert.equal(res.status, 401);
    assert.equal(res.headers.get("Location"), null);
    const html = await res.text();
    assert.ok(html.includes("not one of this Worker") && !html.includes("wrong-guess"));
  }
  // Locked: even the right token is turned away from that address.
  const locked = await t.signIn(client_id, t.env.READ_TOKEN!, {}, from);
  assert.equal(locked.status, 429);
  assert.equal(locked.headers.get("Location"), null);
  // Nobody else can be locked out: wrong pastes from many other addresses change nothing for the owner.
  for (let i = 0; i < 60; i++) await t.signIn(client_id, "x".repeat(40), {}, { "CF-Connecting-IP": "192.0.2." + i });
  assert.equal((await t.signIn(client_id, t.env.READ_TOKEN!, {}, { "CF-Connecting-IP": "198.51.100.7" })).status, 302);
  assert.equal((await t.signIn(client_id, t.env.WRITE_TOKEN!, {})).status, 302, "no address header");
  // IPv6 is counted by /64: moving within the network does not reset the count.
  for (let i = 0; i < 5; i++) assert.equal((await t.signIn(client_id, "y".repeat(40), {}, { "CF-Connecting-IP": "2001:db8:1:2::" + (i + 1) })).status, 401);
  assert.equal((await t.signIn(client_id, t.env.READ_TOKEN!, {}, { "CF-Connecting-IP": "2001:db8:1:2:aaaa:bbbb:cccc:dddd" })).status, 429);
  assert.equal((await t.signIn(client_id, t.env.READ_TOKEN!, {}, { "CF-Connecting-IP": "2001:db8:1:3::1" })).status, 302);
  const key = (ip: string) => addressKey(new Request(ORIGIN, { headers: { "CF-Connecting-IP": ip } }));
  assert.equal(key("2001:0DB8:0001:0002:ffff::1"), "2001:db8:1:2::/64");
  assert.equal(key("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(key("::1"), "0:0:0:0::/64");
  assert.equal(key("203.0.113.9"), "203.0.113.9");
  assert.equal(key("not an address"), "unknown");
  // The lock ends after 15 minutes.
  t.db.exec("UPDATE failures SET at = at - 901");
  assert.equal((await t.signIn(client_id, t.env.READ_TOKEN!, {}, from)).status, 302);
  // A short secret is never accepted, whatever is pasted.
  const weak = setup();
  weak.env.READ_TOKEN = "short";
  const c = await (await weak.register()).json() as any;
  assert.equal((await weak.signIn(c.client_id, "short")).status, 401);
});

test("a wrong redirect or client is answered with a page, never a redirect", async () => {
  const t = setup();
  const { client_id } = await (await t.register()).json() as any;
  for (const extra of [{ redirect_uri: "https://chatgpt.com/connector/oauth/other" }, { redirect_uri: "https://evil.example/cb" }, { client_id: "tcm_client_unknown" }]) {
    for (const res of [await t.send("/authorize?" + new URLSearchParams(t.params(client_id, extra))), await t.signIn(client_id, t.env.WRITE_TOKEN!, extra)]) {
      assert.equal(res.status, 400);
      assert.equal(res.headers.get("Location"), null);
    }
  }
  // Missing or plain PKCE goes back to the registered redirect as an error, with no code.
  for (const extra of [{ code_challenge: "" }, { code_challenge_method: "plain" }, { response_type: "token" }, { resource: "https://other.example/mcp" }]) {
    const res = await t.signIn(client_id, t.env.WRITE_TOKEN!, extra);
    assert.equal(res.status, 302);
    const back = new URL(res.headers.get("Location")!);
    assert.ok(back.searchParams.get("error"));
    assert.equal(back.searchParams.get("code"), null);
  }
  // The code is bound to the client, the redirect and the verifier.
  for (const extra of [{ redirect_uri: "https://chatgpt.com/connector/oauth/other" }, { code_verifier: "n".repeat(64) }, { code_verifier: "" }, { client_id: "tcm_client_other" }]) {
    const res = await t.signIn(client_id, t.env.WRITE_TOKEN!);
    const code = new URL(res.headers.get("Location")!).searchParams.get("code")!;
    const bad = await t.exchange(client_id, code, extra);
    assert.equal(bad.status, 400, JSON.stringify(extra));
    assert.equal((await bad.json() as any).error, "invalid_grant");
    assert.equal((await t.exchange(client_id, code)).status, 400, "a failed exchange spends the code");
  }
});

test("an authorization code works once and expires after a minute", async () => {
  const t = setup();
  const first = await t.connect(t.env.WRITE_TOKEN!);
  const replay = await t.exchange(first.client_id, first.code);
  assert.equal(replay.status, 400);
  assert.equal((await replay.json() as any).error, "invalid_grant");
  const res = await t.signIn(first.client_id, t.env.WRITE_TOKEN!);
  const code = new URL(res.headers.get("Location")!).searchParams.get("code")!;
  t.db.exec("UPDATE codes SET expires = expires - 61");
  assert.equal((await t.exchange(first.client_id, code)).status, 400);
});

test("refresh rotates; reusing an old refresh token ends the whole family", async () => {
  const t = setup();
  const first = await t.connect(t.env.WRITE_TOKEN!);
  const secondRes = await t.refresh(first.client_id, first.refresh_token);
  assert.equal(secondRes.status, 200);
  const second = await secondRes.json() as any;
  assert.notEqual(second.refresh_token, first.refresh_token);
  assert.equal(second.scope, "read write");
  assert.equal((await t.mcp(first.access_token, { method: "tools/list" })).status, 401, "the old access token ends with the rotation");
  assert.equal((await t.mcp(second.access_token, { method: "tools/list" })).status, 200);
  const third = await (await t.refresh(first.client_id, second.refresh_token)).json() as any;
  assert.equal((await t.mcp(third.access_token, { method: "tools/list" })).status, 200);

  const reuse = await t.refresh(first.client_id, first.refresh_token);
  assert.equal(reuse.status, 400);
  assert.equal((await reuse.json() as any).error, "invalid_grant");
  assert.equal((await t.mcp(third.access_token, { method: "tools/list" })).status, 401);
  assert.equal((await t.refresh(first.client_id, third.refresh_token)).status, 400);
  assert.equal((await t.refresh(first.client_id, "tcm_rt_unknown")).status, 400);
  // Another sign-in is its own family and is not touched.
  const other = await t.connect(t.env.READ_TOKEN!);
  await t.refresh(first.client_id, first.refresh_token);
  assert.equal((await t.mcp(other.access_token, { method: "tools/list" })).status, 200);
  // An access token expires after an hour.
  t.db.exec("UPDATE tokens SET expires = expires - 3601 WHERE kind = 'access'");
  assert.equal((await t.mcp(other.access_token, { method: "tools/list" })).status, 401);
  assert.equal((await t.refresh(other.client_id, other.refresh_token)).status, 200);
});

test("changing or deleting the granting secret revokes what it issued", async () => {
  const t = setup();
  const writer = await t.connect(t.env.WRITE_TOKEN!);
  const reader = await t.connect(t.env.READ_TOKEN!);
  t.env.WRITE_TOKEN = "n".repeat(40);
  assert.equal((await t.mcp(writer.access_token, { method: "tools/list" })).status, 401);
  assert.equal((await t.refresh(writer.client_id, writer.refresh_token)).status, 400);
  assert.equal((await t.mcp(reader.access_token, { method: "tools/list" })).status, 200, "the read grant came from the other secret");
  delete t.env.READ_TOKEN;
  assert.equal((await t.mcp(reader.access_token, { method: "tools/list" })).status, 401);
  assert.equal((await t.refresh(reader.client_id, reader.refresh_token)).status, 400);
  // A code issued before the change is worthless after it.
  const again = setup();
  const { client_id } = await (await again.register()).json() as any;
  const code = new URL((await again.signIn(client_id, again.env.WRITE_TOKEN!)).headers.get("Location")!).searchParams.get("code")!;
  again.env.WRITE_TOKEN = "n".repeat(40);
  assert.equal((await again.exchange(client_id, code)).status, 400);
});

test("registered clients are capped; old unused ones go first, young ones are never evicted", async () => {
  const t = setup();
  const kept = await t.connect(t.env.READ_TOKEN!);
  const count = () => (t.db.prepare("SELECT COUNT(*) AS n FROM clients").get() as any).n;
  const has = (id: string) => !!t.db.prepare("SELECT 1 FROM clients WHERE id = ?").get(id);
  // The owner's client, just registered and not yet signed in for.
  const mine = (await (await t.register()).json() as any).client_id;
  // A flood from many addresses fills the table and is then refused; nothing young is pushed out.
  const statuses: number[] = [];
  for (let i = 0; i < 70; i++) statuses.push((await t.register([CHATGPT], "flood", "198.51.100." + i)).status);
  assert.equal(count(), 50);
  assert.deepEqual([...new Set(statuses.slice(0, 48))], [201]);
  assert.deepEqual([...new Set(statuses.slice(48))], [429]);
  assert.ok(has(mine) && has(kept.client_id));
  assert.equal((await t.signIn(mine, t.env.READ_TOKEN!)).status, 302, "the owner can still finish connecting");
  // Once unused clients are older than ten minutes, the oldest makes room.
  t.db.exec("UPDATE clients SET created = created - 601 WHERE used IS NULL");
  t.db.exec("DELETE FROM registrations");
  const next = await t.register([CHATGPT], "later", "198.51.100.200");
  assert.equal(next.status, 201);
  assert.equal(count(), 50);
  assert.ok(has(mine) && has(kept.client_id) && has((await next.json() as any).client_id));
  // Unused for a day: gone.
  t.db.exec("UPDATE clients SET created = created - 86401");
  await t.register([CHATGPT], "tomorrow", "198.51.100.201");
  assert.equal((t.db.prepare("SELECT COUNT(*) AS n FROM clients WHERE used IS NULL").get() as any).n, 1);
  assert.equal((await t.mcp(kept.access_token, { method: "tools/list" })).status, 200);
});

test("registration is rate-limited per address", async () => {
  const t = setup();
  for (let i = 0; i < 10; i++) assert.equal((await t.register([CHATGPT], "c", "203.0.113.50")).status, 201);
  const refused = await t.register([CHATGPT], "c", "203.0.113.50");
  assert.equal(refused.status, 429);
  assert.equal((await refused.json() as any).error, "temporarily_unavailable");
  assert.equal((await t.register([CHATGPT], "c", "2001:db8:5:6::1")).status, 201);
  for (let i = 0; i < 9; i++) await t.register([CHATGPT], "c", "2001:db8:5:6::" + (i + 2));
  assert.equal((await t.register([CHATGPT], "c", "2001:db8:5:6:ffff::1")).status, 429, "same /64");
  assert.equal((await t.register([CHATGPT], "c", "203.0.113.51")).status, 201);
  t.db.exec("UPDATE registrations SET at = at - 601");
  assert.equal((await t.register([CHATGPT], "c", "203.0.113.50")).status, 201);
  // A refused registration creates nothing.
  assert.equal((t.db.prepare("SELECT COUNT(*) AS n FROM clients").get() as any).n, 22);
});

test("oversized bodies are refused on the declared length and on the bytes read", async () => {
  const t = setup();
  const { client_id } = await (await t.register()).json() as any;
  const big = "x".repeat(20000);
  // Declared too large: refused though the body itself is tiny.
  for (const [path, type] of [["/register", "application/json"], ["/authorize", "application/x-www-form-urlencoded"], ["/token", "application/x-www-form-urlencoded"]]) {
    const declared = await t.send(path, { method: "POST", headers: { "Content-Type": type, "Content-Length": "999999" }, body: "{}" });
    assert.equal(declared.status, 413, path);
    // No usable Content-Length (a stream): the cap still holds on what arrives.
    const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(big)); c.close(); } });
    const streamed = await t.send(path, { method: "POST", headers: { "Content-Type": type }, body: stream, duplex: "half" } as RequestInit);
    assert.equal(streamed.status, 413, path);
    const lying = await t.send(path, { method: "POST", headers: { "Content-Type": type, "Content-Length": "abc" }, body: "{}" });
    assert.equal(lying.status, 413, path);
  }
  assert.equal((t.db.prepare("SELECT COUNT(*) AS n FROM clients").get() as any).n, 1);
  // Multi-byte text is measured in bytes, not characters.
  const wide = await t.register([CHATGPT], "\u00e9".repeat(5000));
  assert.equal(wide.status, 413);
  assert.equal((await t.signIn(client_id, t.env.READ_TOKEN!)).status, 302);
});
