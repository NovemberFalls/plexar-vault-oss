import { applyD1Migrations, env } from "cloudflare:test";
import { vi } from "vitest";
import worker from "../src/index";
import { GITHUB_EMAILS, GITHUB_TOKEN, GITHUB_USER, GOOGLE_TOKEN } from "../src/signin";
import { b64url, random32, sha256 } from "../src/util";

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);

let ipN = 0;
/** A fresh client IP, so the per-IP limit only bites where a test means it to. */
export const newIp = () => `10.0.${(ipN >> 8) & 255}.${ipN++ & 255}`;

export function call(path: string, init: RequestInit & { ip?: string } = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("cf-connecting-ip", init.ip ?? newIp());
  return worker.fetch(new Request(`https://vault-api.plexar.tech${path}`, { ...init, headers }), env);
}

export const authed = (tok: string, path: string, init: RequestInit = {}) =>
  call(path, { ...init, headers: { ...(init.headers as Record<string, string>), authorization: `Bearer ${tok}` } });

const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));
export const jwt = (claims: Record<string, unknown>) => `${enc({ alg: "RS256" })}.${enc(claims)}.c2ln`;

export interface Who {
  subject: string;
  email?: string | null;
  claims?: Record<string, unknown>; // google overrides
  noEmails?: boolean; // github emails endpoint fails
}

export const calls: { url: string; init?: RequestInit }[] = [];

/** Mocks the provider endpoints; nothing reaches the network. */
export function mockProviders(who: Who, nonce: string): void {
  calls.length = 0;
  vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    calls.push({ url, init });
    const j = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });
    if (url === GOOGLE_TOKEN)
      return j({
        access_token: "ya29.fake",
        id_token: jwt({
          iss: "https://accounts.google.com",
          aud: "test-google-id",
          exp: Math.floor(Date.now() / 1000) + 600,
          nonce,
          sub: who.subject,
          email: who.email ?? undefined,
          email_verified: who.email != null,
          ...who.claims,
        }),
      });
    if (url === GITHUB_TOKEN) return j({ access_token: "gho_fake" });
    if (url === GITHUB_USER) return j({ id: Number(who.subject) });
    if (url === GITHUB_EMAILS)
      return who.noEmails ? j({ message: "no" }, 404) : j([{ email: "other@x.test", primary: false, verified: true }, { email: who.email, primary: true, verified: true }]);
    throw new Error("unexpected fetch");
  });
}

export interface Started {
  verifier: string;
  appState: string;
  own: string;
  nonce: string;
  res: Response;
  location: URL;
}

export async function start(provider: string, link?: string, ip?: string): Promise<Started> {
  const verifier = random32();
  const appState = random32();
  const challenge = b64url(await sha256(verifier));
  const res = await call(`/v1/signin/${provider}?challenge=${challenge}&port=51234&state=${appState}${link ? `&link=${link}` : ""}`, { ip });
  const location = new URL(res.headers.get("location") ?? "http://none/");
  return { verifier, appState, own: location.searchParams.get("state") ?? "", nonce: location.searchParams.get("nonce") ?? "", res, location };
}

export const cb = (provider: string, own: string, cookie = own, code = "4/0Afake-code") =>
  call(`/v1/cb/${provider}?code=${encodeURIComponent(code)}&state=${own}`, { headers: { cookie: `__Host-login=${cookie}` } });

export const post = (path: string, body: unknown, ip?: string) =>
  call(path, { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json" }, ip });

/** Whole sign-in through to a session token. */
export async function signIn(provider: "google" | "github", who: Who, opts: { link?: string; device_id?: string; name?: string } = {}) {
  const s = await start(provider, opts.link);
  mockProviders(who, s.nonce);
  const r = await cb(provider, s.own);
  if (r.status !== 302) return { status: r.status, page: await r.text() } as const;
  const back = new URL(r.headers.get("location")!);
  const t = await post("/v1/token", { code: back.searchParams.get("code"), verifier: s.verifier, device_name: opts.name ?? "PC", device_id: opts.device_id });
  const body = (await t.json()) as { token: string; device_id: string; account: string };
  return { status: t.status, ...body, back, appState: s.appState } as const;
}

let subj = 1000;
export const newSubject = () => String(++subj + Math.floor(Math.random() * 1e9));

export async function newUser(provider: "google" | "github" = "github") {
  const r = await signIn(provider, { subject: newSubject(), email: "u@x.test" });
  if (r.status !== 200 || !("token" in r)) throw new Error("sign-in failed");
  return r;
}

export const me = async (tok: string) => (await (await authed(tok, "/v1/me")).json()) as any;
