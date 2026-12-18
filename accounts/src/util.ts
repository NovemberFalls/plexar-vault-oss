export interface Env {
  DB: D1Database;
  IP_LIMIT: RateLimit;
  TOKEN_LIMIT: RateLimit;
  API_IP_LIMIT: RateLimit;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
  GITHUB_CLIENT_ID: string;
  GITHUB_CLIENT_SECRET: string;
}

export const ORIGIN = "https://vault-api.plexar.tech";
// 32 random bytes, base64url without padding.
export const RAND32 = /^[A-Za-z0-9_-]{43}$/;
export const HEX32 = /^[0-9a-f]{32}$/;

export const now = () => Math.floor(Date.now() / 1000);

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export const random32 = () => b64url(crypto.getRandomValues(new Uint8Array(32)));
export const randomHex = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");

export async function sha256(s: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
}
export const hash = async (s: string) => b64url(await sha256(s));

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}
export const fail = (status: number, error: string) => json({ error }, status);

/** Reads at most `max` bytes; null when the body is larger (by header or by real count). */
export async function readCapped(req: Request, max: number): Promise<Uint8Array | null> {
  const cl = req.headers.get("content-length");
  if (cl !== null && !(/^\d+$/.test(cl) && Number(cl) <= max)) return null;
  if (!req.body) return new Uint8Array();
  const reader = req.body.getReader();
  const parts: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > max) {
      await reader.cancel();
      return null;
    }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.byteLength;
  }
  return out;
}

/** Small JSON object body, or a fixed error response. */
export async function readJson(req: Request, max = 4096): Promise<Record<string, unknown> | Response> {
  const bytes = await readCapped(req, max);
  if (!bytes) return fail(413, "too_large");
  try {
    const v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (v && typeof v === "object" && !Array.isArray(v)) return v;
  } catch {}
  return fail(400, "bad_request");
}

export async function limited(limit: RateLimit, key: string): Promise<boolean> {
  const { success } = await limit.limit({ key });
  return !success;
}
