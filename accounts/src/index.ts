import { api } from "./api";
import { callback, signin, token } from "./signin";
import { Env, fail, now } from "./util";

export type { Env };

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const path = new URL(req.url).pathname;
    try {
      const sign = /^\/v1\/(signin|cb)\/([a-z]+)$/.exec(path);
      if (sign && req.method === "GET") return await (sign[1] === "signin" ? signin : callback)(req, env, sign[2]);
      if (path === "/v1/token" && req.method === "POST") return await token(req, env);
      if (path.startsWith("/v1/") && path !== "/v1/token") return await api(req, env, path);
      return fail(404, "not_found");
    } catch {
      // Fixed and value-free: nothing from the request or the error reaches the client or a log.
      return fail(500, "internal");
    }
  },

  async scheduled(_c: ScheduledController, env: Env): Promise<void> {
    const t = now();
    await env.DB.batch(["logins", "codes", "tickets", "tokens", "transfers", "transfer_log"].map((n) => env.DB.prepare(`DELETE FROM ${n} WHERE expires <= ?`).bind(t)));
  },
} satisfies ExportedHandler<Env>;
