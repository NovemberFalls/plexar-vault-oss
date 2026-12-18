import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { authed, call, me, newSubject, newUser, signIn } from "./helpers";

afterEach(() => vi.unstubAllGlobals());

describe("session", () => {
  it("refuses missing, malformed and unknown tokens; no CORS headers", async () => {
    expect((await call("/v1/me")).status).toBe(401);
    expect((await authed("nope", "/v1/me")).status).toBe(401);
    const r = await authed("A".repeat(43), "/v1/me");
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "unauthorized" });
    const u = await newUser();
    const ok = await authed(u.token, "/v1/me");
    expect(ok.status).toBe(200);
    expect([...ok.headers.keys()].some((k) => k.startsWith("access-control"))).toBe(false);
  });

  it("expired token is refused", async () => {
    const u = await newUser();
    await env.DB.prepare("UPDATE tokens SET expires = 0 WHERE account_id = ?").bind(u.account).run();
    expect((await authed(u.token, "/v1/me")).status).toBe(401);
  });

  it("rate limit: 120 a minute per token", async () => {
    const u = await newUser();
    let last = 0;
    for (let i = 0; i < 121; i++) last = (await authed(u.token, "/v1/me")).status;
    expect(last).toBe(429);
  }, 30_000);
});

describe("devices", () => {
  it("signs a computer out; another account's device is 404", async () => {
    const u = await newUser();
    const other = await signIn("github", { subject: newSubject() });
    if (!("token" in other)) throw 0;
    // Second computer on the same account.
    const { ticket } = (await (await authed(u.token, "/v1/identities/link", { method: "POST" })).json()) as any;
    const second = await signIn("google", { subject: newSubject() }, { link: ticket, name: "Laptop" });
    if (!("token" in second)) throw 0;
    expect((await me(u.token)).devices).toHaveLength(2);

    expect((await authed(other.token, `/v1/devices/${u.device_id}`, { method: "DELETE" })).status).toBe(404);
    expect((await authed(u.token, `/v1/devices/${second.device_id}`, { method: "DELETE" })).status).toBe(200);
    expect((await authed(second.token, "/v1/me")).status).toBe(401);
    expect((await authed(u.token, "/v1/signout", { method: "POST" })).status).toBe(200);
    expect((await authed(u.token, "/v1/me")).status).toBe(401);
  });
});

describe("identities", () => {
  it("cannot remove the last one; another account's is 404", async () => {
    const u = await newUser();
    const other = await newUser();
    const [mine] = (await me(u.token)).identities;
    const [theirs] = (await me(other.token)).identities;
    expect((await authed(u.token, `/v1/identities/${theirs.id}`, { method: "DELETE" })).status).toBe(404);
    const last = await authed(u.token, `/v1/identities/${mine.id}`, { method: "DELETE" });
    expect(last.status).toBe(409);
    expect(await last.json()).toEqual({ error: "last_identity" });

    const { ticket } = (await (await authed(u.token, "/v1/identities/link", { method: "POST" })).json()) as any;
    await signIn("google", { subject: newSubject() }, { link: ticket });
    expect((await authed(u.token, `/v1/identities/${mine.id}`, { method: "DELETE" })).status).toBe(200);
    expect((await me(u.token)).identities.map((i: any) => i.provider)).toEqual(["google"]);
    expect((await me(other.token)).identities).toHaveLength(1);
  });
});

describe("account", () => {
  it("delete needs confirm and removes everything", async () => {
    const u = await newUser();
    const other = await newUser();
    expect((await authed(u.token, "/v1/account", { method: "DELETE", body: JSON.stringify({ confirm: "yes" }) })).status).toBe(400);
    expect((await authed(u.token, "/v1/account", { method: "DELETE", body: JSON.stringify({ confirm: "DELETE" }) })).status).toBe(200);
    for (const t of ["accounts", "identities", "devices", "tokens"]) {
      const col = t === "accounts" ? "id" : "account_id";
      expect(await env.DB.prepare(`SELECT 1 FROM ${t} WHERE ${col} = ?`).bind(u.account).first()).toBeNull();
    }
    expect((await authed(u.token, "/v1/me")).status).toBe(401);
    expect((await authed(other.token, "/v1/me")).status).toBe(200);
  });
});
