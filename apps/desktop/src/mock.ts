// Dev-only preview data for running the UI in a plain browser (no Tauri). Never bundled in production:
// main.ts imports it behind import.meta.env.DEV. Holds names and metadata only, never values.
import type { ActionInfo, SecretInfo } from "./main";

const items: SecretInfo[] = [
  { name: "GITHUB_TOKEN", kind: "access_token", username: null, url: null },
  { name: "STRIPE_SECRET_KEY", kind: "api_key", username: null, url: null },
  { name: "OPENAI_API_KEY", kind: "api_key", username: null, url: null },
  { name: "SUPABASE_DB", kind: "database_url", username: "postgres", url: null },
  { name: "CLOUDFLARE_ACCOUNT", kind: "login", username: "ops@plexar.dev", url: "https://dash.cloudflare.com" },
  { name: "RESEND_KEY", kind: "service_token", username: null, url: null },
  { name: "DEPLOY_SSH", kind: "ssh_key", username: "deploy", url: null },
];

const actions: ActionInfo[] = [
  { name: "GITHUB_USER", description: "Read GitHub account details", kind: "http", summary: "GET https://api.github.com/*", secrets: ["GITHUB_TOKEN"], ask_phone: false, def: { type: "http", method: "GET", base_url: "https://api.github.com", header: "Authorization", template: "Bearer {secret}", secret: "GITHUB_TOKEN", allow_body: false, return_fields: ["/login"] } },
  { name: "STRIPE_REFUND", description: "Refund a Stripe charge", kind: "http", summary: "POST https://api.stripe.com/v1/*", secrets: ["STRIPE_SECRET_KEY"], ask_phone: false, def: { type: "http", method: "POST", base_url: "https://api.stripe.com/v1", header: "Authorization", template: "Bearer {secret}", secret: "STRIPE_SECRET_KEY", allow_body: true, return_fields: [] } },
  { name: "DEPLOY_PREVIEW", description: "Deploy a preview build to Vercel", kind: "command", summary: "npm run deploy:preview", secrets: ["VERCEL_TOKEN"], ask_phone: false, def: { type: "command", program: "npm", args: ["run", "deploy:preview"], cwd: "C:\\deploy", env: { VERCEL_TOKEN: "VERCEL_TOKEN" }, input_file: null } },
];

let proposals = [{
  id: "0123456789abcdef0123456789abcdef", reason: "Sign the Studio build so the updater accepts it", requester: "C:\\Program Files\\Claude\\claude.exe (pid 4242)",
  action: { name: "STUDIO_SIGN", description: "Sign the Studio release bundle", ask_phone: true,
    kind: { Command: { program: "npm", args: ["run", "tauri", "build"], cwd: "C:\\code\\studio", env: { TAURI_SIGNING_PRIVATE_KEY: "STUDIO_UPDATER_KEY" }, input_file: null } } },
}];
const now = Math.floor(Date.now() / 1000);
const hr = (ago: number, label: string, target: string, session: string | undefined, exe: string, via: string, outcome: string) =>
  ({ at: now - ago, machine: "Desk", op: "x", label, target, requester: `C:\\Program Files\\nodejs\\${exe} (pid 4242)`, ...(session ? { session } : {}), via, outcome });
const history = [
  hr(60, "Run action", "GITHUB_USER", "web-app", "node.exe", "grant", "done"),
  hr(600, "Copy value", "STRIPE_SECRET_KEY", "web-app", "claude.exe", "hello", "done"),
  hr(1500, "Add secret", "OPENAI_API_KEY", undefined, "pvault.exe", "unlocked", "done"),
  hr(2400, "Run action", "DEPLOY_PREVIEW", "folder studio", "node.exe", "phone", "done"),
  hr(3600, "Run action", "STRIPE_REFUND", "research", "node.exe", "hello", "failed"),
  hr(3700, "Run action", "GITHUB_USER", "research", "node.exe", "none", "failed"),
  hr(5000, "Run action", "DEPLOY_PREVIEW", "mobile-app", "node.exe", "none", "done"),
  hr(7000, "Delete secret", "RESEND_KEY", "web-app", "claude.exe", "hello", "denied"),
  hr(9000, "Add action", "STUDIO_SIGN", "web-app", "claude.exe", "phone", "no_answer"),
  hr(12000, "Copy value", "DEPLOY_SSH", "mobile-app", "node.exe", "none", "refused"),
  hr(86400 * 2, "Suggest action", "STUDIO_SIGN", "web-app", "claude.exe", "none", "asked"),
  hr(86400 * 3, "Suggest import", "3 secrets from .env", "web-app", "claude.exe", "app", "denied"),
  hr(86400 * 4, "Run action", "X", "web-app", "claude.exe", "weird", "odd"),
];
let approver = "either";
let fromPhone = [{ name: "wifi-password", phone_name: "My phone", at: Math.floor(Date.now() / 1000) - 300 }];
const phones: { id: string; name: string; state: string; sync?: boolean; sign_fp: string; wrap_fp: string; added: number }[] = [];

// Recovery kit (SPEC 10.6). Words are made up, not a real list. #backup opens with a kit, #backup-new without one.
const WORDS = "amber anchor apple arrow basket beach candle cloud copper daisy ember fable garden harbor island jungle kettle lantern meadow orchard pebble quartz river willow".split(" ");
type MockBackup = { recovery: { kit_id: string; created: number } | null; folder: string | null; last: { generation: number; kit_id: string; at: number; file: string } | null; error: string | null; same_disk: boolean };
let bk: MockBackup = location.hash === "#backup" || location.hash === "#account-in"
  ? { recovery: { kit_id: "0a1b2c3d4e5f60718293a4b5c6d7e8f9", created: now - 86400 }, folder: "D:\\Backups", last: { generation: 7, kit_id: "0a1b2c3d4e5f60718293a4b5c6d7e8f9", at: now - 1800, file: "D:\\Backups\\Plexar Vault Desk 2026-12-14.pvbackup" }, error: null, same_disk: false }
  : { recovery: null, folder: null, last: null, error: null, same_disk: false };
const needWords = (w: unknown) => { if (String(w).trim().split(/\s+/).length !== 24) throw new Error("these are not 24 valid recovery words"); };

// Account (SPEC 10.7), made-up data. Signed out by default; #account-in opens signed in.
type MockMe = { account: string; identities: { id: string; provider: string; email: string | null }[]; devices: { id: string; name: string; created: number; last_seen: number; current: boolean }[] };
const meIn = (): MockMe => ({
  account: "a1", identities: [{ id: "i1", provider: "google", email: "len@example.com" }],
  devices: [{ id: "d1", name: "Desk", created: now - 86400 * 9, last_seen: now - 30, current: true }, { id: "d2", name: "Studio PC", created: now - 86400 * 3, last_seen: now - 7200, current: false }],
});
let me: MockMe | null = location.hash === "#account-in" || location.hash === "#transfer-in" ? meIn() : null;
// Copy to a new computer (SPEC 10.8): #transfer-in shows an incoming request on this (old) computer.
let transferReqs = location.hash === "#transfer-in" ? [{ id: "t1", from_device: "d3", from_name: "Studio laptop", created: now }] : [];
const fire = (name: string, detail: unknown) => window.dispatchEvent(new CustomEvent(name, { detail }));
let cancelSign: (() => void) | null = null;

export async function mockInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  await new Promise((r) => setTimeout(r, 60));
  if (cmd === "list_secrets") return [...items].sort((a, b) => a.name.localeCompare(b.name)) as T;
  if (cmd === "seal_begin") { // a real throwaway key so the page's WebCrypto path runs; the mock never decrypts
    const k = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey)))) as T;
  }
  if (cmd === "add_secret") {
    if (items.some((i) => i.name === args.name)) throw new Error("secret already exists; remove it first");
    items.push({ name: String(args.name), kind: String(args.kind), username: (args.username as string) ?? null, url: (args.url as string) ?? null });
    return undefined as T;
  }
  if (cmd === "edit_secret") {
    const i = items.findIndex((x) => x.name === args.old);
    if (args.name !== args.old && items.some((x) => x.name === args.name)) throw new Error("a secret with that name already exists");
    items[i] = { name: String(args.name), kind: String(args.kind), username: (args.username as string) ?? null, url: (args.url as string) ?? null };
    return undefined as T;
  }
  if (cmd === "remove_secret") {
    items.splice(items.findIndex((i) => i.name === args.name), 1);
    return undefined as T;
  }
  if (cmd === "list_actions") return [...actions].sort((a, b) => a.name.localeCompare(b.name)) as T;
  if (cmd === "add_action") {
    const a = args.action as { name: string; description: string; kind: any; ask_phone?: boolean; run_as_user?: boolean };
    const k = a.kind.Command ?? a.kind.Http;
    const i = actions.findIndex((x) => x.name === a.name);
    const row: ActionInfo = a.kind.Command
      ? { name: a.name, description: a.description, kind: "command", summary: [k.program, ...k.args].join(" "), secrets: Object.values(k.env) as string[], ask_phone: !!a.ask_phone, run_as_user: !!a.run_as_user, def: { type: "command", ...k } }
      : { name: a.name, description: a.description, kind: "http", summary: `${k.method} ${k.base_url}/*${k.return_fields?.length ? ` returns ${k.return_fields.join(", ")}` : ""}`, secrets: [k.secret], ask_phone: !!a.ask_phone, def: { type: "http", ...k } };
    if (i >= 0) actions[i] = row; else actions.push(row); // the real service replaces by name
    return undefined as T;
  }
  if (cmd === "action_proposals") return proposals.map((p) => ({ ...p })) as T;
  if (cmd === "action_proposal_dismiss") { proposals = proposals.filter((p) => p.id !== args.id); return undefined as T; }
  if (cmd === "remove_action") {
    actions.splice(actions.findIndex((i) => i.name === args.name), 1);
    return undefined as T;
  }
  if (cmd === "import_proposals") return [] as T;
  if (cmd === "history") return history as T;
  if (cmd === "recovery_create") return { kit_id: "fedcba9876543210fedcba9876543210", words: WORDS } as T;
  if (cmd === "recovery_confirm") { bk = { ...bk, recovery: { kit_id: String(args.kitId), created: now } }; return undefined as T; }
  if (cmd === "backup_state") return { ...bk } as T;
  if (cmd === "backup_choose_folder") { bk = { ...bk, folder: "C:\\Users\\me\\Documents\\Backups", same_disk: true }; return bk.folder as T; }
  if (cmd === "backup_now") { bk = { ...bk, last: { generation: 8, kit_id: bk.recovery!.kit_id, at: Math.floor(Date.now() / 1000), file: "Plexar Vault Desk.pvbackup" } }; return undefined as T; }
  if (cmd === "backup_choose_file") return "C:\\Users\\me\\Desktop\\Plexar Vault Desk 2026-12-14.pvbackup" as T;
  if (cmd === "backup_check") { needWords(args.words); return { machine: "Desk", at: now - 86400, secrets: ["GITHUB_TOKEN", "OLD_STRIPE_KEY"], actions: ["DEPLOY_PREVIEW"] } as T; }
  if (cmd === "backup_restore") { needWords(args.words); return { added_secrets: 1, added_actions: 1, skipped: ["GITHUB_TOKEN"] } as T; }
  if (cmd === "account_state") return { signed_in: !!me, error: null, me: me && JSON.parse(JSON.stringify(me)) } as T;
  if (cmd === "account_sign_in") {
    await new Promise<void>((ok, no) => { const t = setTimeout(ok, 3000); cancelSign = () => { clearTimeout(t); no(new Error("sign-in cancelled")); }; });
    cancelSign = null;
    const provider = String(args.provider), email = provider === "google" ? "len@example.com" : "len@users.example.com";
    if (args.link && me) me.identities.push({ id: "i" + (me.identities.length + 1), provider, email });
    else me = { ...meIn(), identities: [{ id: "i1", provider, email }] };
    return undefined as T;
  }
  if (cmd === "account_sign_in_cancel") { cancelSign?.(); return undefined as T; }
  if (cmd === "account_sign_out") { me = null; return undefined as T; }
  if (cmd === "account_remove_device") { me!.devices = me!.devices.filter((d) => d.id !== args.id); return undefined as T; }
  if (cmd === "account_unlink") { if (me!.identities.length < 2) throw new Error("the last sign-in cannot be removed"); me!.identities = me!.identities.filter((i) => i.id !== args.id); return undefined as T; }
  if (cmd === "account_delete") { me = null; return undefined as T; }
  if (cmd === "transfer_start") {
    setTimeout(() => fire(location.hash === "#transfer-fail" ? "transfer-failed" : "transfer-done", location.hash === "#transfer-fail" ? { error: "the copy did not arrive; try again" } : { added_secrets: 4, added_actions: 2, skipped: ["GITHUB_TOKEN"], from_name: "Desk" }), 2000);
    return { id: "t9", code: "48291573" } as T;
  }
  if (cmd === "transfer_cancel") return undefined as T;
  if (cmd === "transfer_requests") return transferReqs.map((r) => ({ ...r })) as T;
  if (cmd === "transfer_approve") {
    await new Promise((r) => setTimeout(r, 1500));
    if (args.code !== "48291573") throw new Error("The code did not match, or the copy was damaged. Start again."); transferReqs = transferReqs.filter((r) => r.id !== args.id); return undefined as T; }
  if (cmd === "transfer_decline") { transferReqs = transferReqs.filter((r) => r.id !== args.id); return undefined as T; }
  if (cmd === "app_version") return "0.0.0-mock" as T;
  if (cmd === "service_status") return { version: "0.1.0", enrolled: location.hash !== "#unenrolled", session_open: false, machine: "Desk", approver, phones: phones.filter((p) => p.state === "active").length } as T;
  if (cmd === "phone_add") {
    phones.push({ id: "p" + phones.length, name: "Pixel (mock)", state: "pending", sign_fp: "3f2a 9c1e 0b7d 5e48 a6c3 1f90 d2e7 4b85 7a1c e309 6d4f b2a8 85e1 0c7b 4f36 e9d2", wrap_fp: "a1b2 c3d4 e5f6 0718 293a 4b5c 6d7e 8f90 a1b2 c3d4 e5f6 0718 293a 4b5c 6d7e 8f90", added: 0 });
    return { qr_svg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0h4v4H0zM6 0h4v4H6zM0 6h4v4H0z"/></svg>', code: "mock" } as T;
  }
  if (cmd === "phone_list") return phones.map((p) => ({ ...p })) as T;
  if (cmd === "from_phone_list") return fromPhone.map((f) => ({ ...f })) as T;
  if (cmd === "from_phone_dismiss") { fromPhone = fromPhone.filter((f) => f.name !== args.name); return undefined as T; }
  if (cmd === "phone_confirm") { phones.find((p) => p.id === args.id)!.state = "active"; return undefined as T; }
  if (cmd === "phone_rename") { phones.find((p) => p.id === args.id)!.name = String(args.name); return undefined as T; }
  if (cmd === "sync_enable") { phones.find((p) => p.id === args.id)!.sync = !!args.on; return undefined as T; }
  if (cmd === "phone_remove") { phones.splice(phones.findIndex((p) => p.id === args.id), 1); return undefined as T; }
  if (cmd === "set_approver") { approver = String(args.approver); return undefined as T; }
  if (cmd === "hello_setup") return "3f2a 9c1e 0b7d 5e48 a6c3 1f90 d2e7 4b85 7a1c e309 6d4f b2a8 85e1 0c7b 4f36 e9d2" as T;
  if (cmd === "mcp_clients") return { server_present: true, server: "C:\\Program Files\\PlexarVault\\pvault-mcp.exe", clients: [
    { id: "claude-code", label: "Claude Code", state: "connected", note: "" },
    { id: "claude-desktop", label: "Claude Desktop", state: "disconnected", note: "" },
    { id: "cursor", label: "Cursor", state: "missing", note: "Not installed" }] } as T;
  if (cmd === "mcp_connect") return (args.on && args.id === "claude-desktop" ? "Restart Claude Desktop to load it." : "") as T;
  if (cmd === "update_check") return { current: "0.1.0", available: { version: "9.9.9", date: "2026-12-20", notes_md: "## 9.9.9\n- **Self-update** with a changelog\n- Fixes the `pvault` exit code\n\nThanks for testing." } } as T;
  if (cmd === "update_install") return undefined as T;
  if (cmd === "has_old_vault") return false as T;
  if (cmd === "mint_signing_key" || cmd === "get_public_key") {
    const k = `${args.name}_PASSWORD`;
    if (cmd === "mint_signing_key") {
      if (items.some((i) => i.name === args.name || i.name === k)) throw new Error("a secret with that name already exists");
      items.push({ name: String(args.name), kind: "service_token", username: null, url: null }, { name: k, kind: "service_token", username: null, url: null });
    } else if (!items.some((i) => i.name === args.name)) throw new Error("no signing key with that name");
    return { pubkey: btoa(`untrusted comment: minisign public key (mock)\nRWQmockmockmock${args.name}`) } as T;
  }
  return undefined as T;
}
