//@ts-strict
import { type Account } from "./index";
import { handle } from "./personal";
export { Account } from "./index";

interface Env {
  ACCOUNT: DurableObjectNamespace<Account>;
  READ_TOKEN?: string;
  WRITE_TOKEN?: string;
  THINGS_EMAIL: string;
  THINGS_PASSWORD: string;
}

export default {
  fetch(req: Request, env: Env) {
    return handle(req, env, async (name, args) => {
      if (!env.THINGS_EMAIL || !env.THINGS_PASSWORD) throw new Error("Missing credentials");
      return env.ACCOUNT.getByName(env.THINGS_EMAIL.trim().toLowerCase()).callTool(env.THINGS_EMAIL, env.THINGS_PASSWORD, name, args);
    });
  },
} satisfies ExportedHandler<Env>;
