//@ts-strict
import { DurableObject } from "cloudflare:workers";
import { type Account } from "./index";
import { handle } from "./personal";
import { OAuthServer } from "./oauth";
export { Account } from "./index";

interface Env {
  ACCOUNT: DurableObjectNamespace<Account>;
  OAUTH: DurableObjectNamespace<OAuth>;
  READ_TOKEN?: string;
  WRITE_TOKEN?: string;
  THINGS_EMAIL: string;
  THINGS_PASSWORD: string;
}

// One object holds the OAuth clients, codes and token hashes in its own SQLite,
// apart from the Things account cache.
export class OAuth extends DurableObject<Env> {
  private server: OAuthServer;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const sql = ctx.storage.sql;
    this.server = new OAuthServer({ exec: (query, ...params) => sql.exec(query, ...params).toArray() as any }, env);
  }
  fetch(req: Request) { return this.server.fetch(req); }
  verify(token: string) { return this.server.verify(token); }
}

export default {
  fetch(req: Request, env: Env) {
    const oauth = env.OAUTH.getByName("oauth");
    return handle(req, env, async (name, args) => {
      if (!env.THINGS_EMAIL || !env.THINGS_PASSWORD) throw new Error("Missing credentials");
      return env.ACCOUNT.getByName(env.THINGS_EMAIL.trim().toLowerCase()).callTool(env.THINGS_EMAIL, env.THINGS_PASSWORD, name, args);
    }, { fetch: (r) => oauth.fetch(r), verify: (t) => oauth.verify(t) });
  },
} satisfies ExportedHandler<Env>;
