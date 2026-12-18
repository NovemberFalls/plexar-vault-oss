import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { GITHUB_EMAILS } from "../src/signin";
import { b64url, hash, random32, sha256 } from "../src/util";
import { authed, call, calls, cb, me, mockProviders, newIp, newSubject, newUser, post, signIn, start } from "./helpers";

afterEach(() => vi.unstubAllGlobals());

const failedPage = async (r: Response, status = 400) => {
  expect(r.status).toBe(status);
  expect(r.headers.get("cache-control")).toBe("no-store");
  expect(r.headers.get("referrer-policy")).toBe("no-referrer");
  expect(r.headers.get("content-security-policy")).toContain("default-src 'none'");
  return r.text();
};

describe("sign-in flow", () => {
  it("google: whole flow, redirect shape, cookie, id_token checks pass", async () => {
    const s = await start("google");
    expect(s.res.status).toBe(302);
    expect(s.location.origin + s.location.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(s.location.searchParams.get("scope")).toBe("openid email");
    expect(s.location.searchParams.get("redirect_uri")).toBe("https://vault-api.plexar.tech/v1/cb/google");
    expect(s.location.searchParams.get("code_challenge_method")).toBe("S256");
    expect(s.res.headers.get("set-cookie")).toMatch(/^__Host-login=[A-Za-z0-9_-]{43}; Path=\/; Secure; HttpOnly; SameSite=Lax/);
    const subject = newSubject();
    mockProviders({ subject, email: "g@x.test" }, s.nonce);
    const r = await cb("google", s.own);
    expect(r.status).toBe(302);
    const back = new URL(r.headers.get("location")!);
    expect(back.origin + back.pathname).toBe("http://127.0.0.1:51234/cb");
    expect(back.searchParams.get("state")).toBe(s.appState);
    // PKCE verifier sent to Google matches the challenge we gave it.
    const form = new URLSearchParams(String(calls[0].init?.body));
    expect(b64url(await sha256(form.get("code_verifier")!))).toBe(s.location.searchParams.get("code_challenge"));
    const code = back.searchParams.get("code")!;
    const t = await post("/v1/token", { code, verifier: s.verifier, device_name: "Desk" });
    expect(t.status).toBe(200);
    const body = (await t.json()) as any;
    expect(body.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // Stored hashed only.
    expect(await env.DB.prepare("SELECT 1 FROM tokens WHERE hash = ?").bind(body.token).first()).toBeNull();
    expect(await env.DB.prepare("SELECT 1 FROM tokens WHERE hash = ?").bind(await hash(body.token)).first()).not.toBeNull();
    expect(await env.DB.prepare("SELECT 1 FROM codes WHERE hash = ?").bind(code).first()).toBeNull();
    const m = await me(body.token);
    expect(m.identities).toEqual([{ id: expect.any(String), provider: "google", email: "g@x.test" }]);
    expect(m.devices).toMatchObject([{ id: body.device_id, name: "Desk", current: true }]);
    // Same identity again -> same account; device_id reused and renamed.
    const again = await signIn("google", { subject, email: "g@x.test" }, { device_id: body.device_id, name: "Desk 2" });
    expect(again.status).toBe(200);
    if (!("account" in again)) throw 0;
    expect(again.account).toBe(body.account);
    expect(again.device_id).toBe(body.device_id);
    expect((await me(again.token)).devices).toMatchObject([{ id: body.device_id, name: "Desk 2" }]);
    expect((await authed(body.token, "/v1/me")).status).toBe(401); // old token of that device replaced
  });

  it("google: unverified email is dropped; both iss forms accepted", async () => {
    const r = await signIn("google", { subject: newSubject(), email: "u@x.test", claims: { email_verified: false, iss: "accounts.google.com" } });
    if (!("token" in r)) throw 0;
    expect((await me(r.token)).identities[0].email).toBeNull();
  });

  it("google: refuses bad iss, aud, exp, nonce, sub", async () => {
    for (const claims of [
      { iss: "https://evil.test" },
      { aud: "other" },
      { aud: ["test-google-id"] },
      { exp: Math.floor(Date.now() / 1000) - 1 },
      { nonce: "wrong" },
      { sub: undefined },
      { sub: "a b" },
    ]) {
      const r = await signIn("google", { subject: newSubject(), claims });
      expect(r.status).toBe(400);
    }
  });

  it("github: whole flow with User-Agent; no emails still signs in", async () => {
    const r = await signIn("github", { subject: newSubject(), email: "h@x.test" });
    if (!("token" in r)) throw 0;
    expect(calls.every((c) => new Headers(c.init?.headers).get("user-agent"))).toBe(true);
    expect((await me(r.token)).identities[0]).toMatchObject({ provider: "github", email: "h@x.test" });
    const n = await signIn("github", { subject: newSubject(), noEmails: true });
    if (!("token" in n)) throw 0;
    expect(calls.some((c) => c.url === GITHUB_EMAILS)).toBe(true);
    expect((await me(n.token)).identities[0].email).toBeNull();
  });

  it("an unknown device_id or one of another account is ignored", async () => {
    const a = await newUser();
    const b = await signIn("github", { subject: newSubject() }, { device_id: a.device_id });
    if (!("device_id" in b)) throw 0;
    expect(b.device_id).not.toBe(a.device_id);
    expect((await me(a.token)).devices[0].name).toBe("PC");
  });

  it("two first sign-ins of the same identity at once make one account", async () => {
    const subject = newSubject();
    const [x, y] = await Promise.all([signIn("github", { subject }), signIn("github", { subject })]);
    if (!("account" in x) || !("account" in y)) throw 0;
    expect(x.account).toBe(y.account);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM identities WHERE subject = ?").bind(subject).first<{ n: number }>();
    expect(n?.n).toBe(1);
  });
});

describe("sign-in refusals", () => {
  it("validates challenge, port, state, link and provider strictly", async () => {
    const ok = random32();
    for (const q of [
      `challenge=short&port=51234&state=${ok}`,
      `challenge=${ok}&port=80&state=${ok}`,
      `challenge=${ok}&port=65536&state=${ok}`,
      `challenge=${ok}&port=5123x&state=${ok}`,
      `challenge=${ok}&port=51234@evil.test&state=${ok}`,
      `challenge=${ok}&port=51234&state=<script>`,
      `challenge=${ok}&port=51234&state=${ok}&link=bad`,
      `challenge=${ok}&port=51234&state=${ok}&link=${random32()}`, // unknown ticket
    ]) {
      const t = await failedPage(await call(`/v1/signin/github?${q}`));
      expect(t).not.toContain("script");
      expect(t).not.toContain("evil");
    }
    await failedPage(await call(`/v1/signin/evil?challenge=${ok}&port=51234&state=${ok}`));
  });

  it("wrong or missing cookie, replayed state, wrong verifier, replayed code", async () => {
    const s = await start("github");
    mockProviders({ subject: newSubject() }, s.nonce);
    await failedPage(await cb("github", s.own, random32()));
    await failedPage(await call(`/v1/cb/github?code=x&state=${s.own}`));
    // Wrong cookie did not consume the row: right cookie now works once.
    const r = await cb("github", s.own);
    expect(r.status).toBe(302);
    await failedPage(await cb("github", s.own)); // replay
    await failedPage(await cb("google", (await start("github")).own)); // provider mismatch

    const code = new URL(r.headers.get("location")!).searchParams.get("code");
    const bad = await post("/v1/token", { code, verifier: random32(), device_name: "PC" });
    expect(bad.status).toBe(400);
    expect(await bad.json()).toEqual({ error: "invalid_grant" });
    // Code was consumed by the wrong verifier: the right one no longer works.
    expect((await post("/v1/token", { code, verifier: s.verifier, device_name: "PC" })).status).toBe(400);
  });

  it("a code is single use under concurrency", async () => {
    const s = await start("github");
    mockProviders({ subject: newSubject() }, s.nonce);
    const code = new URL((await cb("github", s.own)).headers.get("location")!).searchParams.get("code");
    const rs = await Promise.all([1, 2, 3].map(() => post("/v1/token", { code, verifier: s.verifier, device_name: "PC" })));
    expect(rs.map((r) => r.status).sort()).toEqual([200, 400, 400]);
  });

  it("expired login row, code and ticket are refused", async () => {
    const s = await start("github");
    await env.DB.prepare("UPDATE logins SET expires = 0 WHERE hash = ?").bind(await hash(s.own)).run();
    mockProviders({ subject: newSubject() }, s.nonce);
    await failedPage(await cb("github", s.own));

    const s2 = await start("github");
    const code = new URL((await cb("github", s2.own)).headers.get("location")!).searchParams.get("code")!;
    await env.DB.prepare("UPDATE codes SET expires = 0 WHERE hash = ?").bind(await hash(code)).run();
    expect((await post("/v1/token", { code, verifier: s2.verifier, device_name: "PC" })).status).toBe(400);

    const u = await newUser();
    const { ticket } = (await (await authed(u.token, "/v1/identities/link", { method: "POST" })).json()) as any;
    await env.DB.prepare("UPDATE tickets SET expires = 0 WHERE hash = ?").bind(await hash(ticket)).run();
    await failedPage((await start("google", ticket)).res);
  });

  it("provider failure gives the fixed page", async () => {
    const s = await start("github");
    vi.stubGlobal("fetch", async () => new Response("no", { status: 500 }));
    await failedPage(await cb("github", s.own));
  });

  it("rate limit: 20 a minute per IP on sign-in", async () => {
    const ip = newIp();
    const statuses = [];
    for (let i = 0; i < 25; i++) statuses.push((await start("github", undefined, ip)).res.status);
    expect(statuses.slice(0, 20).every((s) => s === 302)).toBe(true);
    expect(statuses.at(-1)).toBe(429);
  });

  it("token body over the limit is refused", async () => {
    const r = await call("/v1/token", { method: "POST", body: "x".repeat(5000) });
    expect(r.status).toBe(413);
  });
});

describe("linking", () => {
  it("adds the identity to the asking account; ticket single use", async () => {
    const u = await newUser("github");
    const { ticket } = (await (await authed(u.token, "/v1/identities/link", { method: "POST" })).json()) as any;
    expect(await env.DB.prepare("SELECT 1 FROM tickets WHERE hash = ?").bind(ticket).first()).toBeNull();
    const l = await signIn("google", { subject: newSubject(), email: "g@x.test" }, { link: ticket, device_id: u.device_id });
    if (!("account" in l)) throw 0;
    expect(l.account).toBe(u.account);
    expect((await me(l.token)).identities.map((i: any) => i.provider).sort()).toEqual(["github", "google"]);
    await failedPage((await start("google", ticket)).res); // replay
  });

  it("an identity already on another account gives in_use and changes nothing", async () => {
    const a = await newUser("github");
    const subject = newSubject();
    const b = await signIn("google", { subject });
    if (!("account" in b)) throw 0;
    const { ticket } = (await (await authed(a.token, "/v1/identities/link", { method: "POST" })).json()) as any;
    const r = await signIn("google", { subject }, { link: ticket });
    expect(r.status).toBe(409);
    expect((await me(a.token)).identities).toHaveLength(1);
    expect((await me(b.token)).identities).toHaveLength(1);
  });

  it("a link opened by someone else attaches nothing to the sender's account", async () => {
    const attacker = await newUser("github");
    const { ticket } = (await (await authed(attacker.token, "/v1/identities/link", { method: "POST" })).json()) as any;
    const s = await start("google", ticket);
    const subject = newSubject();
    mockProviders({ subject, email: "victim@x.test" }, s.nonce);
    const r = await cb("google", s.own); // the victim's browser finishes; the code goes to the victim's own computer
    expect(r.status).toBe(302);
    const code = new URL(r.headers.get("location")!).searchParams.get("code");
    expect((await me(attacker.token)).identities).toHaveLength(1);
    expect((await post("/v1/token", { code, verifier: random32(), device_name: "PC" })).status).toBe(400);
    expect((await me(attacker.token)).identities).toHaveLength(1);
    expect(await env.DB.prepare("SELECT 1 FROM identities WHERE subject = ?").bind(subject).first()).toBeNull();
  });

  it("a ticket whose account was deleted meanwhile adds nothing", async () => {
    const a = await newUser("github");
    const { ticket } = (await (await authed(a.token, "/v1/identities/link", { method: "POST" })).json()) as any;
    const s = await start("google", ticket); // ticket consumed into the login row
    await authed(a.token, "/v1/account", { method: "DELETE", body: JSON.stringify({ confirm: "DELETE" }) });
    const subject = newSubject();
    mockProviders({ subject }, s.nonce);
    await failedPage(await cb("google", s.own));
    expect(await env.DB.prepare("SELECT 1 FROM identities WHERE subject = ?").bind(subject).first()).toBeNull();
  });
});

describe("cron", () => {
  it("removes expired rows", async () => {
    await env.DB.prepare("INSERT INTO tickets (hash, account_id, expires) VALUES ('old', 'x', 1)").run();
    await worker.scheduled({} as ScheduledController, env);
    expect(await env.DB.prepare("SELECT 1 FROM tickets WHERE hash = 'old'").first()).toBeNull();
  });
});
