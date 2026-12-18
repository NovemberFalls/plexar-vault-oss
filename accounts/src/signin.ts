import { Env, ORIGIN, RAND32, HEX32, b64url, fail, hash, json, limited, now, random32, randomHex, readJson, sha256 } from "./util";

export const GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth";
export const GOOGLE_TOKEN = "https://oauth2.googleapis.com/token";
export const GITHUB_AUTH = "https://github.com/login/oauth/authorize";
export const GITHUB_TOKEN = "https://github.com/login/oauth/access_token";
export const GITHUB_USER = "https://api.github.com/user";
export const GITHUB_EMAILS = "https://api.github.com/user/emails";
const GOOGLE_ISS = ["https://accounts.google.com", "accounts.google.com"];
const UA = "plexar-vault-accounts";
const LOGIN_TTL = 600;
const CODE_TTL = 120;
export const TOKEN_TTL = 30 * 86400;

type Provider = "google" | "github";
const isProvider = (p: string): p is Provider => p === "google" || p === "github";

// Fixed pages: no request text is ever reflected.
const PAGES = {
  failed: [400, "Sign-in failed", "Sign-in did not complete. Go back to Plexar Vault and try again."],
  in_use: [409, "Already in use", "This sign-in already belongs to another Plexar account. Nothing was changed."],
  limited: [429, "Too many tries", "Too many sign-in attempts. Wait a minute and try again."],
} as const;

const SAFE_HEADERS = {
  "cache-control": "no-store",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
};

export function page(kind: keyof typeof PAGES, clearCookie = false): Response {
  const [status, title, text] = PAGES[kind];
  const headers = new Headers({ ...SAFE_HEADERS, "content-type": "text/html; charset=utf-8" });
  if (clearCookie) headers.append("set-cookie", "__Host-login=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
  return new Response(`<!doctype html><meta charset="utf-8"><title>${title}</title><h1>${title}</h1><p>${text}</p>`, { status, headers });
}

function redirect(url: string, cookie?: string): Response {
  const headers = new Headers({ ...SAFE_HEADERS, location: url });
  if (cookie) headers.append("set-cookie", cookie);
  return new Response(null, { status: 302, headers });
}

const ip = (req: Request) => req.headers.get("cf-connecting-ip") ?? "none";
const s256 = async (v: string) => b64url(await sha256(v));

/** GET /v1/signin/{provider}?challenge&port&state[&link] */
export async function signin(req: Request, env: Env, provider: string): Promise<Response> {
  if (await limited(env.IP_LIMIT, ip(req))) return page("limited");
  if (!isProvider(provider)) return page("failed");
  const q = new URL(req.url).searchParams;
  const challenge = q.get("challenge") ?? "";
  const state = q.get("state") ?? "";
  const portText = q.get("port") ?? "";
  const link = q.get("link");
  const port = /^\d{4,5}$/.test(portText) ? Number(portText) : 0;
  if (!RAND32.test(challenge) || !RAND32.test(state) || port < 1024 || port > 65535) return page("failed");
  if (link !== null && !RAND32.test(link)) return page("failed");

  const t = now();
  let linkAccount: string | null = null;
  if (link !== null) {
    const row = await env.DB.prepare("DELETE FROM tickets WHERE hash = ? AND expires > ? RETURNING account_id")
      .bind(await hash(link), t)
      .first<{ account_id: string }>();
    if (!row) return page("failed");
    linkAccount = row.account_id;
  }

  const own = random32();
  const verifier = random32();
  const nonce = random32();
  await env.DB.prepare(
    "INSERT INTO logins (hash, provider, verifier, nonce, challenge, port, app_state, link_account, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(await hash(own), provider, verifier, nonce, challenge, port, state, linkAccount, t + LOGIN_TTL)
    .run();

  const auth = new URL(provider === "google" ? GOOGLE_AUTH : GITHUB_AUTH);
  const p = auth.searchParams;
  p.set("client_id", provider === "google" ? env.GOOGLE_CLIENT_ID : env.GITHUB_CLIENT_ID);
  p.set("redirect_uri", `${ORIGIN}/v1/cb/${provider}`);
  p.set("response_type", "code");
  p.set("scope", provider === "google" ? "openid email" : "read:user user:email");
  p.set("state", own);
  p.set("code_challenge", await s256(verifier));
  p.set("code_challenge_method", "S256");
  if (provider === "google") p.set("nonce", nonce);
  return redirect(auth.toString(), `__Host-login=${own}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${LOGIN_TTL}`);
}

interface Identity {
  subject: string;
  email: string | null;
}

function jwtPayload(jwt: unknown): Record<string, unknown> | null {
  if (typeof jwt !== "string") return null;
  const parts = jwt.split(".");
  if (parts.length !== 3 || !/^[A-Za-z0-9_-]+$/.test(parts[1])) return null;
  try {
    const b = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const v = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b + "=".repeat((4 - (b.length % 4)) % 4)), (c) => c.charCodeAt(0))));
    return v && typeof v === "object" ? v : null;
  } catch {
    return null;
  }
}

async function google(env: Env, code: string, verifier: string, nonce: string): Promise<Identity | null> {
  const res = await fetch(GOOGLE_TOKEN, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: `${ORIGIN}/v1/cb/google`,
      grant_type: "authorization_code",
      code_verifier: verifier,
    }),
  });
  if (!res.ok) return null;
  const body = (await res.json().catch(() => null)) as { id_token?: unknown } | null;
  // The signature is not checked: this id_token comes straight from Google's token endpoint over TLS.
  const c = jwtPayload(body?.id_token);
  if (!c) return null;
  if (typeof c.iss !== "string" || !GOOGLE_ISS.includes(c.iss)) return null;
  if (c.aud !== env.GOOGLE_CLIENT_ID) return null;
  if (typeof c.exp !== "number" || c.exp <= now()) return null;
  if (c.nonce !== nonce) return null;
  if (typeof c.sub !== "string" || !/^[0-9A-Za-z_-]{1,255}$/.test(c.sub)) return null;
  const email = c.email_verified === true && typeof c.email === "string" && c.email.length <= 320 ? c.email : null;
  return { subject: c.sub, email };
}

async function github(env: Env, code: string, verifier: string): Promise<Identity | null> {
  const res = await fetch(GITHUB_TOKEN, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json", "user-agent": UA },
    body: new URLSearchParams({
      code,
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      redirect_uri: `${ORIGIN}/v1/cb/github`,
      code_verifier: verifier,
    }),
  });
  if (!res.ok) return null;
  const tok = ((await res.json().catch(() => null)) as { access_token?: unknown } | null)?.access_token;
  if (typeof tok !== "string" || tok === "") return null;
  const headers = { authorization: `Bearer ${tok}`, accept: "application/vnd.github+json", "user-agent": UA };
  const u = await fetch(GITHUB_USER, { headers });
  if (!u.ok) return null;
  const id = ((await u.json().catch(() => null)) as { id?: unknown } | null)?.id;
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0) return null;
  let email: string | null = null;
  const e = await fetch(GITHUB_EMAILS, { headers }).catch(() => null);
  if (e?.ok) {
    const list = await e.json().catch(() => null);
    if (Array.isArray(list)) {
      const p = list.find((x) => x && x.primary === true && x.verified === true && typeof x.email === "string");
      if (p && p.email.length <= 320) email = p.email;
    }
  }
  return { subject: String(id), email };
}

/** Finds or creates the identity's account; with linkAccount, adds it there. */
async function accountFor(env: Env, provider: Provider, who: Identity, linkAccount: string | null): Promise<string | "in_use" | null> {
  const t = now();
  const target = linkAccount ?? randomHex();
  // One transaction: two first sign-ins of the same identity at once make one account.
  await env.DB.batch([
    ...(linkAccount
      ? []
      : [
          env.DB.prepare(
            "INSERT INTO accounts (id, created) SELECT ?1, ?2 WHERE NOT EXISTS (SELECT 1 FROM identities WHERE provider = ?3 AND subject = ?4)",
          ).bind(target, t, provider, who.subject),
        ]),
    env.DB.prepare(
      "INSERT INTO identities (id, account_id, provider, subject, email, created) SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE EXISTS (SELECT 1 FROM accounts WHERE id = ?2) ON CONFLICT (provider, subject) DO NOTHING",
    ).bind(randomHex(), target, provider, who.subject, who.email, t),
  ]);
  const row = await env.DB.prepare(
    "SELECT i.account_id FROM identities i JOIN accounts a ON a.id = i.account_id WHERE i.provider = ? AND i.subject = ?",
  )
    .bind(provider, who.subject)
    .first<{ account_id: string }>();
  if (!row) return null; // the linking account was deleted meanwhile
  if (linkAccount && row.account_id !== linkAccount) return "in_use";
  await env.DB.prepare("UPDATE identities SET email = ? WHERE provider = ? AND subject = ? AND account_id = ?")
    .bind(who.email, provider, who.subject, row.account_id)
    .run();
  return row.account_id;
}

/** GET /v1/cb/{provider}?code&state */
export async function callback(req: Request, env: Env, provider: string): Promise<Response> {
  if (await limited(env.IP_LIMIT, ip(req))) return page("limited");
  if (!isProvider(provider)) return page("failed", true);
  const q = new URL(req.url).searchParams;
  const state = q.get("state") ?? "";
  const code = q.get("code") ?? "";
  const cookie = /(?:^|;\s*)__Host-login=([A-Za-z0-9_-]{43})(?:;|$)/.exec(req.headers.get("cookie") ?? "")?.[1];
  if (!RAND32.test(state) || cookie !== state || !/^[A-Za-z0-9._~/+-]{1,512}$/.test(code)) return page("failed", true);

  const login = await env.DB.prepare(
    "DELETE FROM logins WHERE hash = ? AND provider = ? AND expires > ? RETURNING verifier, nonce, challenge, port, app_state, link_account",
  )
    .bind(await hash(state), provider, now())
    .first<{ verifier: string; nonce: string; challenge: string; port: number; app_state: string; link_account: string | null }>();
  if (!login) return page("failed", true);

  const who = await (provider === "google" ? google(env, code, login.verifier, login.nonce) : github(env, code, login.verifier)).catch(() => null);
  if (!who) return page("failed", true);
  const link = login.link_account;
  let account: string | null = link;
  if (link) {
    // Nothing is linked yet: a link sent to someone else would attach THEIR sign-in to the sender's account.
    // Only the app that holds the verifier finishes it, in token().
    const owner = await env.DB.prepare("SELECT account_id FROM identities WHERE provider = ? AND subject = ?").bind(provider, who.subject).first<{ account_id: string }>();
    if (owner && owner.account_id !== link) return page("in_use", true);
  } else {
    account = await accountFor(env, provider, who, null);
  }
  if (!account) return page("failed", true);

  const appCode = random32();
  await env.DB.prepare("INSERT INTO codes (hash, account_id, challenge, expires, link_provider, link_subject, link_email) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(await hash(appCode), account, login.challenge, now() + CODE_TTL, link && provider, link && who.subject, link && who.email)
    .run();
  // Fixed host and numeric port: the code only ever goes to the browser's own computer.
  const to = `http://127.0.0.1:${Number(login.port)}/cb?code=${appCode}&state=${login.app_state}`;
  return redirect(to, "__Host-login=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
}

const DEVICE_NAME = /^[^\u0000-\u001f\u007f]{1,100}$/;

/** POST /v1/token {code, verifier, device_name, device_id?} */
export async function token(req: Request, env: Env): Promise<Response> {
  if (await limited(env.IP_LIMIT, ip(req))) return fail(429, "rate_limited");
  const b = await readJson(req);
  if (b instanceof Response) return b;
  const { code, verifier, device_name, device_id } = b;
  if (typeof code !== "string" || !RAND32.test(code) || typeof verifier !== "string" || !RAND32.test(verifier)) return fail(400, "invalid_grant");
  if (typeof device_name !== "string" || !DEVICE_NAME.test(device_name)) return fail(400, "bad_request");

  const t = now();
  const row = await env.DB.prepare("DELETE FROM codes WHERE hash = ? AND expires > ? RETURNING account_id, challenge, link_provider, link_subject, link_email")
    .bind(await hash(code), t)
    .first<{ account_id: string; challenge: string; link_provider: Provider | null; link_subject: string | null; link_email: string | null }>();
  if (!row || (await s256(verifier)) !== row.challenge) return fail(400, "invalid_grant");
  const account = row.account_id;
  if (!(await env.DB.prepare("SELECT 1 FROM accounts WHERE id = ?").bind(account).first())) return fail(400, "invalid_grant");
  if (row.link_provider && row.link_subject) {
    const r = await accountFor(env, row.link_provider, { subject: row.link_subject, email: row.link_email }, account);
    if (r === "in_use") return fail(409, "in_use");
    if (!r) return fail(400, "invalid_grant");
  }

  let device: string | null = null;
  if (typeof device_id === "string" && HEX32.test(device_id)) {
    const d = await env.DB.prepare("UPDATE devices SET name = ?, last_seen = ? WHERE id = ? AND account_id = ? RETURNING id")
      .bind(device_name, t, device_id, account)
      .first<{ id: string }>();
    device = d?.id ?? null;
  }
  const tok = random32();
  const stmts = [];
  if (!device) {
    device = randomHex();
    stmts.push(env.DB.prepare("INSERT INTO devices (id, account_id, name, created, last_seen) SELECT ?1, ?2, ?3, ?4, ?4 WHERE EXISTS (SELECT 1 FROM accounts WHERE id = ?2)").bind(device, account, device_name, t));
  }
  stmts.push(
    env.DB.prepare("DELETE FROM tokens WHERE device_id = ? AND account_id = ?").bind(device, account),
    env.DB.prepare("INSERT INTO tokens (hash, account_id, device_id, expires) SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM accounts WHERE id = ?2) RETURNING hash").bind(await hash(tok), account, device, t + TOKEN_TTL),
  );
  const done = await env.DB.batch(stmts);
  if (!done[done.length - 1].results.length) return fail(400, "invalid_grant"); // deleted meanwhile
  return json({ token: tok, device_id: device, account });
}
