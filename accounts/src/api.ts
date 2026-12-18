import { TOKEN_TTL } from "./signin";
import { Env, HEX32, fail, hash, json, limited, now, random32, randomHex, readJson } from "./util";

const TICKET_TTL = 120;
const TRANSFER_TTL = 600;
const PER_DEVICE = 6;
const PER_ACCOUNT = 20;
// 32 bytes in 43 base64url characters: the last one carries 2 unused bits, which must be zero.
const ROOM = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
// SPAKE2 Ed25519 message: 33 bytes = 44 base64 characters, no padding needed.
const MSG = /^[A-Za-z0-9+/]{44}$/;

interface Session {
  account: string;
  device: string;
}

async function session(req: Request, env: Env): Promise<Session | Response> {
  const tok = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.headers.get("authorization") ?? "")?.[1];
  if (!tok) return fail(401, "unauthorized");
  // made-up tokens each get their own token limit, so the address is limited too
  if (await limited(env.API_IP_LIMIT, req.headers.get("cf-connecting-ip") ?? "none")) return fail(429, "rate_limited");
  const h = await hash(tok);
  if (await limited(env.TOKEN_LIMIT, h)) return fail(429, "rate_limited");
  const t = now();
  const row = await env.DB.prepare("UPDATE tokens SET expires = ? WHERE hash = ? AND expires > ? AND EXISTS (SELECT 1 FROM accounts a WHERE a.id = tokens.account_id) RETURNING account_id, device_id")
    .bind(t + TOKEN_TTL, h, t)
    .first<{ account_id: string; device_id: string }>();
  if (!row) return fail(401, "unauthorized");
  await env.DB.prepare("UPDATE devices SET last_seen = ? WHERE id = ? AND account_id = ?").bind(t, row.device_id, row.account_id).run();
  return { account: row.account_id, device: row.device_id };
}

async function deleteAccount(env: Env, account: string): Promise<void> {
  await env.DB.batch(
    ["tokens", "devices", "identities", "codes", "tickets", "transfers", "transfer_log"]
      .map((t) => env.DB.prepare(`DELETE FROM ${t} WHERE account_id = ?`).bind(account))
      .concat(
        env.DB.prepare("DELETE FROM logins WHERE link_account = ?").bind(account),
        env.DB.prepare("DELETE FROM accounts WHERE id = ?").bind(account),
      ),
  );
}

export async function api(req: Request, env: Env, path: string): Promise<Response> {
  const s = await session(req, env);
  if (s instanceof Response) return s;
  const m = req.method;
  const [, , kind, id, ...rest] = path.split("/"); // "", "v1", kind, id
  const action = kind === "transfers" && rest.length === 1 && rest[0] === "done" ? rest.pop() : undefined;
  if (rest.length || (id !== undefined && !HEX32.test(id) && !(kind === "identities" && id === "link"))) return fail(404, "not_found");

  if (kind === "me" && id === undefined && m === "GET") {
    const [ids, devs] = await env.DB.batch<Record<string, unknown>>([
      env.DB.prepare("SELECT id, provider, email FROM identities WHERE account_id = ? ORDER BY created, id").bind(s.account),
      env.DB.prepare("SELECT id, name, created, last_seen FROM devices WHERE account_id = ? ORDER BY created, id").bind(s.account),
    ]);
    return json({
      account: s.account,
      identities: ids.results,
      devices: devs.results.map((d) => ({ ...d, current: d.id === s.device })),
    });
  }

  if (kind === "signout" && id === undefined && m === "POST") return signOut(env, s.account, s.device);
  if (kind === "devices" && id !== undefined && m === "DELETE") return signOut(env, s.account, id);

  if (kind === "identities" && id === "link" && m === "POST") {
    const ticket = random32();
    await env.DB.prepare("INSERT INTO tickets (hash, account_id, expires) VALUES (?, ?, ?)").bind(await hash(ticket), s.account, now() + TICKET_TTL).run();
    return json({ ticket });
  }
  if (kind === "identities" && id !== undefined && m === "DELETE") {
    const gone = await env.DB.prepare(
      "DELETE FROM identities WHERE id = ?1 AND account_id = ?2 AND (SELECT COUNT(*) FROM identities WHERE account_id = ?2) > 1 RETURNING id",
    )
      .bind(id, s.account)
      .first();
    if (gone) return json({});
    const exists = await env.DB.prepare("SELECT 1 FROM identities WHERE id = ? AND account_id = ?").bind(id, s.account).first();
    return exists ? fail(409, "last_identity") : fail(404, "not_found");
  }

  if (kind === "transfers") return transfers(req, env, s, id, action);

  if (kind === "account" && id === undefined && m === "DELETE") {
    const b = await readJson(req);
    if (b instanceof Response) return b;
    if (b.confirm !== "DELETE") return fail(400, "confirm");
    await deleteAccount(env, s.account);
    return json({});
  }
  return fail(404, "not_found");
}

async function signOut(env: Env, account: string, device: string): Promise<Response> {
  const [, , gone] = await env.DB.batch([
    env.DB.prepare("DELETE FROM tokens WHERE device_id = ? AND account_id = ?").bind(device, account),
    env.DB.prepare("DELETE FROM transfers WHERE device_id = ? AND account_id = ?").bind(device, account),
    env.DB.prepare("DELETE FROM devices WHERE id = ? AND account_id = ? RETURNING id").bind(device, account),
  ]);
  return gone.results.length ? json({}) : fail(404, "not_found");
}


/** SPEC 10.8: the account service only introduces two computers of one account; it never sees a secret or the code. */
async function transfers(req: Request, env: Env, s: Session, id: string | undefined, action: string | undefined): Promise<Response> {
  const m = req.method;
  const t = now();
  if (id === undefined && action === undefined && m === "POST") {
    const b = await readJson(req);
    if (b instanceof Response) return b;
    const { room, msg } = b;
    if (typeof room !== "string" || !ROOM.test(room) || typeof msg !== "string" || !MSG.test(msg)) return fail(400, "bad_request");
    // count and insert in one statement, so parallel requests cannot pass the limit together
    const logged = await env.DB.prepare(
      `INSERT INTO transfer_log (account_id, device_id, created, expires) SELECT ?1, ?2, ?3, ?4
       WHERE (SELECT COUNT(*) FROM transfer_log WHERE device_id = ?2 AND created > ?3 - 3600) < ${PER_DEVICE}
         AND (SELECT COUNT(*) FROM transfer_log WHERE account_id = ?1 AND created > ?3 - 3600) < ${PER_ACCOUNT}`,
    )
      .bind(s.account, s.device, t, t + 3600)
      .run();
    if (!logged.meta.changes) return fail(429, "rate_limited");
    const nid = randomHex();
    // one live request per device: a new one replaces the older
    await env.DB.batch([
      env.DB.prepare("DELETE FROM transfers WHERE device_id = ?").bind(s.device),
      env.DB.prepare("INSERT INTO transfers (id, account_id, device_id, room, msg, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(nid, s.account, s.device, room, msg, t, t + TRANSFER_TTL),
    ]);
    return json({ id: nid });
  }
  if (id === undefined && action === undefined && m === "GET") {
    const rows = await env.DB.prepare(
      "SELECT t.id, t.device_id AS from_device, d.name AS from_name, t.msg, t.room, t.created FROM transfers t JOIN devices d ON d.id = t.device_id AND d.account_id = t.account_id WHERE t.account_id = ? AND t.device_id <> ? AND t.done = 0 AND t.expires > ? ORDER BY t.created, t.id",
    )
      .bind(s.account, s.device, t)
      .all();
    return json(rows.results);
  }
  // only the computer that asked may cancel; another computer of the account can only mark it sent (hides it)
  if (id !== undefined && action === undefined && m === "DELETE") {
    const gone = await env.DB.prepare("DELETE FROM transfers WHERE id = ? AND account_id = ? AND device_id = ? AND expires > ? RETURNING id").bind(id, s.account, s.device, t).first();
    return gone ? json({}) : fail(404, "not_found");
  }
  if (id !== undefined && action === "done" && m === "POST") {
    const done = await env.DB.prepare("UPDATE transfers SET done = 1 WHERE id = ? AND account_id = ? AND device_id <> ? AND expires > ? RETURNING id").bind(id, s.account, s.device, t).first();
    return done ? json({}) : fail(404, "not_found");
  }
  return fail(404, "not_found");
}
