import { SELF, env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

const get = (p: string) => SELF.fetch(`https://x.test/v1/updates/${p}`);

describe("update feed", () => {
  it("serves manifest, sig and files with the right headers; 404 when absent", async () => {
    expect((await get("latest.json")).status).toBe(404);
    await env.UPDATES.put("latest.json", '{"version":"0.2.0"}');
    await env.UPDATES.put("latest.json.sig", "sig");
    await env.UPDATES.put("files/Plexar Vault.exe", new Uint8Array([1, 2, 3]));

    const j = await get("latest.json");
    expect(j.headers.get("content-type")).toContain("application/json");
    expect(j.headers.get("cache-control")).toBe("no-cache");
    expect(await j.json()).toEqual({ version: "0.2.0" });

    const s = await get("latest.json.sig");
    expect(s.headers.get("content-type")).toContain("text/plain");
    expect(s.headers.get("cache-control")).toBe("no-cache");
    expect(await s.text()).toBe("sig");

    const f = await get("files/Plexar%20Vault.exe");
    expect(f.headers.get("cache-control")).toContain("immutable");
    expect(f.headers.get("content-type")).toBe("application/octet-stream");
    expect([...new Uint8Array(await f.arrayBuffer())]).toEqual([1, 2, 3]);

    expect((await get("files/missing.exe")).status).toBe(404);
  });

  it("rejects bad names and non-GET", async () => {
    await env.UPDATES.put("files/a.exe", "x");
    for (const n of ["..%2Fa.exe", "a%2Fb", "%zz", "a%00b", "x".repeat(81)]) expect((await get(`files/${n}`)).status).toBe(404);
    expect((await SELF.fetch("https://x.test/v1/updates/latest.json", { method: "PUT", body: "x" })).status).toBe(404);
  });
});
