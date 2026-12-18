import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

const rid = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");

async function join(room: string, role: string) {
  const res = await SELF.fetch(`https://x.test/v1/room/${room}?role=${role}`, { headers: { Upgrade: "websocket" } });
  const ws = res.webSocket!;
  ws.accept();
  ws.binaryType = "arraybuffer";
  const got: ArrayBuffer[] = [];
  const closed = new Promise<number>((r) => ws.addEventListener("close", (e) => r(e.code)));
  ws.addEventListener("message", (e) => { got.push(e.data as ArrayBuffer); });
  return { ws, got, closed };
}
const tick = () => new Promise((r) => setTimeout(r, 300));
const bytes = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 7) & 255);

describe("relay", () => {
  it("health, 426 without upgrade, 400 for bad id or role", async () => {
    expect(await (await SELF.fetch("https://x.test/health")).text()).toBe("ok");
    expect((await SELF.fetch(`https://x.test/v1/room/${rid()}?role=pc`)).status).toBe(426);
    for (const u of [`/v1/room/ABC?role=pc`, `/v1/room/${"G".repeat(32)}?role=pc`, `/v1/room/${rid()}?role=admin`, `/v1/room/${rid()}`]) {
      const r = await SELF.fetch(`https://x.test${u}`, { headers: { Upgrade: "websocket" } });
      expect(r.status).toBe(400);
    }
  });

  it("forwards both ways byte-exact; absent peer drops", async () => {
    const id = rid();
    const pc = await join(id, "pc");
    pc.ws.send(bytes(40)); // phone absent
    const ph = await join(id, "phone");
    await tick();
    expect(ph.got).toHaveLength(0);
    ph.ws.send(bytes(300));
    pc.ws.send(bytes(5));
    await tick();
    expect(new Uint8Array(pc.got[0])).toEqual(bytes(300));
    expect(new Uint8Array(ph.got[0])).toEqual(bytes(5));
  });

  it("isolates rooms", async () => {
    const [a, b] = [await join(rid(), "pc"), await join(rid(), "phone")];
    a.ws.send(bytes(8));
    await tick();
    expect(b.got).toHaveLength(0);
  });

  it("same role replaces the old socket with 4000", async () => {
    const id = rid();
    const old = await join(id, "phone");
    const pc = await join(id, "pc");
    const fresh = await join(id, "phone");
    expect(await old.closed).toBe(4000);
    pc.ws.send(bytes(3));
    await tick();
    expect(new Uint8Array(fresh.got[0])).toEqual(bytes(3));
  });

  it("closes the sender on text or oversize", async () => {
    const t = await join(rid(), "pc");
    t.ws.send("hi");
    expect(await t.closed).toBe(1003);
    const o = await join(rid(), "pc");
    o.ws.send(bytes(65537));
    expect(await o.closed).toBe(1009);
    const ok = await join(rid(), "pc");
    ok.ws.send(bytes(65536));
    await tick();
    expect((await Promise.race([ok.closed, tick().then(() => "open")])) as unknown).toBe("open");
  });

  it("closes the sender over 120 messages a minute", async () => {
    const pc = await join(rid(), "pc");
    for (let i = 0; i < 121; i++) pc.ws.send(bytes(4));
    expect(await pc.closed).toBe(1008);
  });
});
