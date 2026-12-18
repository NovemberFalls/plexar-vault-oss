import { DurableObject } from "cloudflare:workers";
// SPEC 9.13: a blind relay. One Room per pairing; binary frames pass between the pc and phone sockets, nothing is kept or logged.
export interface Env {
  ROOM: DurableObjectNamespace<Room>;
  UPDATES: R2Bucket; // SPEC 11: update feed, read-only here; the owner uploads with wrangler
}

const MAX_MSG = 65536;
const PER_MIN = 120;
const IDLE_MS = 10 * 60_000;
const ROOM_ID = /^[0-9a-f]{32}$/;
const FILE_NAME = /^[A-Za-z0-9 ._-]{1,80}$/;

async function feed(env: Env, key: string, type: string, cache: string): Promise<Response> {
  const o = await env.UPDATES.get(key);
  if (!o) return new Response("not found", { status: 404 });
  return new Response(o.body, { headers: { "content-type": o.httpMetadata?.contentType ?? type, "cache-control": cache } });
}

interface Att {
  role: "pc" | "phone";
  win: number; // start of the current rate window (ms)
  n: number; // messages in this window
  last: number; // last activity (ms)
}

export class Room extends DurableObject<Env> {

  async fetch(req: Request): Promise<Response> {
    const role = new URL(req.url).searchParams.get("role") as "pc" | "phone";
    for (const old of this.ctx.getWebSockets(role)) old.close(4000, "replaced");
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [role]);
    const t = Date.now();
    server.serializeAttachment({ role, win: t, n: 0, last: t } satisfies Att);
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(t + IDLE_MS);
    return new Response(null, { status: 101, webSocket: client });
  }

  webSocketMessage(ws: WebSocket, msg: string | ArrayBuffer): void {
    if (typeof msg === "string") return ws.close(1003, "binary only");
    if (msg.byteLength > MAX_MSG) return ws.close(1009, "too big");
    const a = ws.deserializeAttachment() as Att;
    const t = Date.now();
    if (t - a.win >= 60_000) [a.win, a.n] = [t, 0];
    a.last = t;
    if (++a.n > PER_MIN) return ws.close(1008, "rate limit");
    ws.serializeAttachment(a);
    for (const peer of this.ctx.getWebSockets(a.role === "pc" ? "phone" : "pc")) peer.send(msg);
  }

  webSocketClose(ws: WebSocket, code: number): void {
    // 1005/1006 etc. are not valid to echo back
    try { ws.close(code >= 1000 && code < 5000 && code !== 1005 && code !== 1006 ? code : 1000); } catch { /* already closed */ }
  }

  async alarm(): Promise<void> {
    const t = Date.now();
    let next = Infinity;
    for (const ws of this.ctx.getWebSockets()) {
      const last = (ws.deserializeAttachment() as Att).last;
      if (t - last >= IDLE_MS) ws.close(1001, "idle");
      else next = Math.min(next, last + IDLE_MS);
    }
    if (next !== Infinity) await this.ctx.storage.setAlarm(next);
  }
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/health") return new Response("ok");
    if (req.method === "GET") {
      if (url.pathname === "/v1/updates/latest.json") return feed(env, "latest.json", "application/json", "no-cache");
      if (url.pathname === "/v1/updates/latest.json.sig") return feed(env, "latest.json.sig", "text/plain", "no-cache");
      const f = /^\/v1\/updates\/files\/([^/]+)$/.exec(url.pathname);
      if (f) {
        let name = "";
        try { name = decodeURIComponent(f[1]); } catch { /* bad escape: falls to 404 */ }
        if (FILE_NAME.test(name)) return feed(env, `files/${name}`, "application/octet-stream", "public, max-age=31536000, immutable");
        return new Response("not found", { status: 404 });
      }
    }
    const m = /^\/v1\/room\/([^/]+)$/.exec(url.pathname);
    if (!m || req.method !== "GET") return new Response("not found", { status: 404 });
    const role = url.searchParams.get("role");
    if (!ROOM_ID.test(m[1]) || (role !== "pc" && role !== "phone")) return new Response("bad request", { status: 400 });
    if (req.headers.get("Upgrade") !== "websocket") return new Response("upgrade required", { status: 426 });
    return env.ROOM.get(env.ROOM.idFromName(m[1])).fetch(req);
  },
};
