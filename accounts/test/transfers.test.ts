import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { authed, newSubject, newUser, signIn } from "./helpers";
import { random32 } from "../src/util";

afterEach(() => vi.unstubAllGlobals());

const MSG = "A".repeat(43) + "B";
const send = (tok: string, body: unknown) => authed(tok, "/v1/transfers", { method: "POST", body: JSON.stringify(body) });
const list = async (tok: string) => (await (await authed(tok, "/v1/transfers")).json()) as any[];

/** Two computers on one account. */
async function pair() {
  const a = await newUser();
  const { ticket } = (await (await authed(a.token, "/v1/identities/link", { method: "POST" })).json()) as any;
  const b = await signIn("google", { subject: newSubject() }, { link: ticket, name: "New PC" });
  if (!("token" in b)) throw 0;
  return { a, b };
}

describe("transfers", () => {
  it("introduces the other computers of the same account only", async () => {
    const { a, b } = await pair();
    const other = await newUser();
    const room = random32();
    const r = await send(b.token, { room, msg: MSG });
    expect(r.status).toBe(200);
    const { id } = (await r.json()) as any;
    expect(await list(b.token)).toEqual([]);
    expect(await list(other.token)).toEqual([]);
    const [req] = await list(a.token);
    expect(req).toMatchObject({ id, from_device: b.device_id, from_name: "New PC", msg: MSG, room });
    expect(req.pub).toBeUndefined();
  });

  it("only the creator deletes; another computer can only mark it sent", async () => {
    const { a, b } = await pair();
    const other = await newUser();
    const { id } = (await (await send(b.token, { room: random32(), msg: MSG })).json()) as any;
    expect((await authed(a.token, `/v1/transfers/${id}`, { method: "DELETE" })).status).toBe(404);
    expect((await authed(other.token, `/v1/transfers/${id}`, { method: "DELETE" })).status).toBe(404);
    expect((await authed(other.token, `/v1/transfers/${id}/done`, { method: "POST" })).status).toBe(404);
    expect((await authed(b.token, `/v1/transfers/${id}/done`, { method: "POST" })).status).toBe(404);
    expect((await authed(a.token, `/v1/transfers/${id}/done`, { method: "POST" })).status).toBe(200);
    expect(await list(a.token)).toEqual([]);
    expect((await authed(b.token, `/v1/transfers/${id}`, { method: "DELETE" })).status).toBe(200);
    expect((await authed(b.token, `/v1/transfers/${id}`, { method: "DELETE" })).status).toBe(404);
  });

  it("one live request per device; expires after 10 min", async () => {
    const { a, b } = await pair();
    await send(b.token, { room: random32(), msg: MSG });
    const { id } = (await (await send(b.token, { room: random32(), msg: MSG })).json()) as any;
    expect((await list(a.token)).map((x) => x.id)).toEqual([id]);
    await env.DB.prepare("UPDATE transfers SET expires = 0 WHERE id = ?").bind(id).run();
    expect(await list(a.token)).toEqual([]);
    await worker.scheduled({} as ScheduledController, env);
    expect(await env.DB.prepare("SELECT 1 FROM transfers WHERE id = ?").bind(id).first()).toBeNull();
  });

  it("validates room and msg", async () => {
    const u = await newUser();
    for (const body of [{ room: "x", msg: MSG }, { room: random32().slice(0, 42) + "B", msg: MSG }, { room: random32(), msg: "" },
                        { room: random32(), msg: "A".repeat(48) }, { room: random32(), msg: "!".repeat(44) }, { room: random32(), pub: MSG }]) {
      expect((await send(u.token, body)).status).toBe(400);
    }
  });

  it("6 an hour per device, 20 per account", async () => {
    const u = await newUser();
    for (let i = 0; i < 6; i++) expect((await send(u.token, { room: random32(), msg: MSG })).status).toBe(200);
    expect((await send(u.token, { room: random32(), msg: MSG })).status).toBe(429);
    await env.DB.prepare("DELETE FROM transfer_log WHERE account_id = ?").bind(u.account).run();
    const t = Math.floor(Date.now() / 1000);
    for (let i = 0; i < 20; i++) await env.DB.prepare("INSERT INTO transfer_log VALUES (?, ?, ?, ?)").bind(u.account, `other${i}`, t, t + 3600).run();
    expect((await send(u.token, { room: random32(), msg: MSG })).status).toBe(429);
  });

  it("go with the account and with a signed-out computer", async () => {
    const { a, b } = await pair();
    await send(b.token, { room: random32(), msg: MSG });
    expect((await authed(a.token, `/v1/devices/${b.device_id}`, { method: "DELETE" })).status).toBe(200);
    expect(await list(a.token)).toEqual([]);
    await send(a.token, { room: random32(), msg: MSG });
    await authed(a.token, "/v1/account", { method: "DELETE", body: JSON.stringify({ confirm: "DELETE" }) });
    for (const t of ["transfers", "transfer_log"]) expect(await env.DB.prepare(`SELECT 1 FROM ${t} WHERE account_id = ?`).bind(a.account).first()).toBeNull();
  });
});
