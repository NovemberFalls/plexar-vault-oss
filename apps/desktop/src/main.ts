import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { getVersion } from "@tauri-apps/api/app";
import "./styles.css";
import { howItWorks } from "./how";

export interface SecretInfo {
  name: string;
  kind: string;
  username: string | null;
  url: string | null;
}

export interface ActionInfo {
  name: string;
  description: string;
  kind: "command" | "http";
  summary: string;
  secrets: string[]; // names only
  ask_phone: boolean;
  run_as_user?: boolean;
  def: any; // full definition from the service ({type:"command"|"http", ...}), secret names only
}

interface PhoneInfo { id: string; name: string; state: "pending" | "active"; sync?: boolean; sign_fp: string; wrap_fp: string; added: number }

// In a plain browser (vite dev, screenshots) there is no Tauri bridge: use preview data. Stripped from production builds.
let invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T> = tauriInvoke;
let appVersion: () => Promise<string> = getVersion;
if (import.meta.env.DEV && !("__TAURI_INTERNALS__" in window)) {
  invoke = (await import("./mock")).mockInvoke;
  appVersion = () => invoke<string>("app_version");
}
// Tauri events; the preview mock fires the same names as window events.
let onEvent: (name: string, cb: (payload: any) => void) => void = (name, cb) => { import("@tauri-apps/api/event").then((m) => m.listen(name, (e) => cb(e.payload))); };
if (import.meta.env.DEV && !("__TAURI_INTERNALS__" in window)) onEvent = (name, cb) => window.addEventListener(name, (e) => cb((e as CustomEvent).detail));
appVersion().then((v) => { $("app-version").textContent = v; }, () => {});

// Windows cannot put our text on its PIN prompt, so we say here what the prompt is for.
const ASKS: Record<string, (a: any) => string> = {
  add_secret: (a) => `add ${a.name}`,
  edit_secret: (a) => `edit ${a.name}`,
  remove_secret: (a) => `delete ${a.name}`,
  copy_secret: (a) => `copy the value of ${a.name}`,
  add_action: (a) => `add the action ${a.action.name}`,
  remove_action: (a) => `delete the action ${a.name}`,
  migrate_old_vault: () => "import the old vault",
  phone_add: () => "add a phone",
  phone_confirm: () => "add the phone you just checked",
  phone_remove: () => "remove a phone",
  phone_rename: () => "rename a phone",
  sync_enable: (a) => (a.on ? "send your secrets to a phone" : "stop sending your secrets to a phone"),
  set_approver: () => "change who approves changes",
  mint_signing_key: (a) => `create the signing key ${a.name}`,
  recovery_create: () => "create a recovery kit",
  backup_restore: () => "restore from a backup file",
  transfer_approve: () => "send a copy of your secrets to another computer",
};
let approver = "either"; // from service status; the service decides, this only words the note
const rawInvoke = invoke;
invoke = async (cmd, args) => {
  const ask = ASKS[cmd];
  if (!ask) return rawInvoke(cmd, args);
  const note = document.getElementById("approve")!;
  note.textContent = approver === "phone"
    ? `Approve on your phone, to ${ask(args ?? {})}. If a request appears on your phone when you did not just click here, deny it.`
    : `Plexar Vault is asking Windows to confirm it's you, to ${ask(args ?? {})}. If a PIN prompt appears when you did not just click here, cancel it.`;
  note.hidden = false;
  try { return await rawInvoke(cmd, args); }
  finally { note.hidden = true; }
};

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const root = document.documentElement;
const shell = $("app");
const rowsEl = $<HTMLTableSectionElement>("rows");
const emptyEl = $("empty");
const navEl = $<HTMLUListElement>("nav");
const titleEl = $("title");
const searchEl = $<HTMLInputElement>("search");
const sheet = $("sheet");
const form = $<HTMLFormElement>("form");
const errorEl = $("error");
const toastEl = $("toast");
const bannersEl = $("banners");
const HELLO = "Asks for Windows Hello";

const ICON: Record<string, string> = {
  all: '<rect x="4" y="4" width="16" height="16" rx="3"/><path d="M4 10h16M10 10v10"/>',
  login: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>',
  api_key: '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.2-8.2M16 7l3 3M14 9l2 2"/>',
  token: '<path d="M12 3 4 7v5c0 5 3.5 8 8 9 4.5-1 8-4 8-9V7z"/>',
  database_url: '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.2-8.2M16 7l3 3M14 9l2 2"/>',
  ssh_key: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m7 10 3 2-3 2M13 14h4"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
};
const icon = (k: string) => `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">${ICON[k]}</svg>`;

const FILTERS = [
  { id: "all", label: "All secrets", kinds: null as string[] | null, icon: "all" },
  { id: "login", label: "Logins", kinds: ["login"], icon: "login" },
  { id: "api_key", label: "API keys", kinds: ["api_key"], icon: "api_key" },
  { id: "token", label: "Tokens", kinds: ["access_token", "service_token"], icon: "token" },
  { id: "database_url", label: "Database URLs", kinds: ["database_url"], icon: "database_url" },
  { id: "ssh_key", label: "SSH keys", kinds: ["ssh_key"], icon: "ssh_key" },
];
const KIND_LABEL: Record<string, string> = {
  login: "Login", api_key: "API key", access_token: "Access token",
  service_token: "Service token", database_url: "Database URL", ssh_key: "SSH key",
};

let items: SecretInfo[] = [];
let filter = "all";
let actions: ActionInfo[] = [];
type View = "secrets" | "actions" | "ai" | "keys" | "settings" | "how" | "history" | "backup";
let view: View = "secrets";
let toastTimer: number | undefined;

function toast(msg: string, ms = 2600) {
  toastEl.textContent = msg;
  toastEl.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toastEl.classList.remove("show"), ms);
}

// Errors come back as strings from Rust; keep them plain and never longer than a line.
const plain = (e: unknown) => String(e).replace(/^Error:\s*/, "").split("\n")[0];

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", html?: string) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (html !== undefined) e.innerHTML = html;
  return e;
}

function text<K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, t: string) {
  const e = el(tag, cls);
  e.textContent = t;
  return e;
}

function btn(label: string, cls: string, onClick: () => void, iconKey?: string, aria?: string) {
  const b = el("button", cls);
  b.type = "button";
  if (iconKey) b.innerHTML = icon(iconKey);
  if (label) b.append(label);
  if (aria) { b.setAttribute("aria-label", aria); b.title = aria; }
  b.onclick = onClick;
  return b;
}

// Changing buttons say they will ask for Windows Hello (tooltip; aria-description for screen readers).
function hello(b: HTMLButtonElement) {
  b.title = b.title ? `${b.title}. ${HELLO}` : HELLO;
  b.setAttribute("aria-description", HELLO);
  return b;
}

// Service banners (SPEC §8.3): not running, not enrolled, old vault to import.
const INSTALL_CMD = String.raw`powershell -ExecutionPolicy Bypass -File crates\vault-service\install.ps1 -BinDir target\release`;
const ENROLL_CMD = String.raw`& "$env:ProgramFiles\PlexarVault\pvault-service.exe" enroll "$env:LOCALAPPDATA\PlexarVault\hello.pub"`;

function cmdChip(cmd: string) {
  const b = btn("", "ref", async () => { await navigator.clipboard.writeText(cmd); toast("Command copied"); }, undefined, `Copy command ${cmd}`);
  b.replaceChildren(text("span", "", cmd));
  b.insertAdjacentHTML("beforeend", icon("copy"));
  return b;
}

function banner(...kids: (Node | string)[]) {
  const b = el("div", "info-strip");
  b.append(...kids);
  return b;
}

let noPhone = true, enrolled = true, enrollBtn: HTMLElement | null = null;
let machine = ""; // this computer's name, for the "who asked" line on cards
async function checkService() {
  const out: HTMLElement[] = [];
  try {
    const st = await invoke<{ enrolled: boolean; approver?: string; phones?: number; machine?: string }>("service_status");
    approver = st.approver ?? "either";
    machine = st.machine ?? "";
    noPhone = !st.phones;
    enrolled = st.enrolled;
    if (!st.enrolled) {
      const b = banner("Changes need your approval with Windows Hello. ");
      b.classList.add("dup");
      b.append(enrollBtn = btn("Set up Windows Hello", "btn", async () => {
        let fp: string;
        try { fp = await invoke<string>("hello_setup"); }
        catch (e) { toast(plain(e), 10000); return; }
        const go = btn("Finish setup", "btn", () => invoke("hello_enroll").catch((e) => toast(plain(e), 10000)));
        b.replaceChildren("Windows Hello is ready. Your fingerprint: ", text("code", "", fp),
          ". Click Finish setup and allow the admin prompt. The window that opens shows a fingerprint: type yes there only if it matches this one. ",
          go, " Or run this in an administrator terminal: ", cmdChip(ENROLL_CMD));
        go.focus();
        const t = window.setInterval(async () => {
          if ((await invoke<{ enrolled: boolean }>("service_status").catch(() => null))?.enrolled) { clearInterval(t); checkService(); toast("Windows Hello is set up"); }
        }, 3000);
      }));
      out.push(b);
    }
  } catch {
    out.push(banner("Plexar Vault service isn't running. Run PlexarVaultSetup.exe again, or from an administrator terminal in the repo: ", cmdChip(INSTALL_CMD)));
  }
  if (await invoke<boolean>("has_old_vault").catch(() => false)) {
    const b = banner("Secrets from the old vault on this computer can move into the service. ");
    b.append(hello(btn("Import from old vault", "btn", async () => {
      let n: number;
      try { n = await invoke<number>("migrate_old_vault"); }
      catch (e) { toast(plain(e), 10000); return; }
      refresh();
      const del = btn("Delete", "btn danger", async () => {
        try { await invoke("delete_old_vault"); b.remove(); toast("Old vault deleted"); }
        catch (e) { toast(plain(e), 10000); }
      });
      b.replaceChildren(`Imported ${n} secret${n === 1 ? "" : "s"}. Delete the old vault file and keychain entry? `, del, " ", btn("Keep", "btn", () => b.remove()));
      del.focus();
    })));
    out.push(b);
  }
  if (noPhone) {
    const b = banner("For extra security, pair your phone: it shows which program is asking and what for, which the Windows PIN prompt cannot. ");
    b.classList.add("dup");
    b.append(btn("Open Phones", "btn", () => { go("settings"); $("phones").scrollIntoView(); }));
    out.push(b);
  }
  bannersEl.replaceChildren(...out);
  renderStart();
}

function renderNav() {
  navEl.replaceChildren(
    ...FILTERS.map((f) => {
      const n = f.kinds ? plainItems().filter((i) => f.kinds!.includes(i.kind)).length : plainItems().length;
      const li = el("li");
      const b = btn("", "nav-item", () => { filter = f.id; view = "secrets"; closeDrawer(); render(); }, f.icon);
      b.title = f.label;
      b.append(text("span", "label", f.label), text("span", "count", String(n)));
      if (view === "secrets" && f.id === filter) b.setAttribute("aria-current", "page");
      li.append(b);
      return li;
    }),
    (() => {
      const li = el("li");
      const b = btn("", "nav-item", () => go("keys"), "key");
      b.title = "Signing keys";
      b.append(text("span", "label", "Signing keys"), text("span", "count", String(keyNames.length)));
      if (view === "keys") b.setAttribute("aria-current", "page");
      li.append(b);
      return li;
    })(),
  );
}

function row(s: SecretInfo) {
  const tr = el("tr");
  const ref = `pvault://${s.name}`;

  const refBtn = btn(ref, "ref", async () => {
    await navigator.clipboard.writeText(ref); // a reference, not a secret: safe to hand to an agent
    toast(`Copied ${ref}`);
  }, "link", `Copy reference ${ref}`);
  refBtn.replaceChildren(text("span", "", ref));
  refBtn.insertAdjacentHTML("beforeend", icon("copy"));

  const kind = el("td", "kind");
  kind.append(KIND_LABEL[s.kind] ?? s.kind);

  const account = el("td", "account");
  const acct = [s.username, s.url?.replace(/^https?:\/\//, "")].filter(Boolean).join(" · ");
  account.append(acct ? text("span", "", acct) : text("span", "muted", "—"));
  if (acct) account.title = acct;

  const actions = el("div", "row-actions");
  const showDefault = () => actions.replaceChildren(
    hello(btn("Copy value", "btn", async () => {
      try { await invoke("copy_secret", { name: s.name }); toast("Value copied. Clipboard clears in 30 seconds"); }
      catch (e) { toast(plain(e), 10000); }
    }, "copy")),
    btn("Edit", "btn", () => openSheet(s)),
    btn("", "icon-btn danger", showConfirm, "trash", `Delete ${s.name}`),
  );
  const showConfirm = () => {
    const confirm = hello(btn("Delete", "btn danger", async () => {
      try { await invoke("remove_secret", { name: s.name }); toast(`Deleted ${s.name}`); refresh(); }
      catch (e) { toast(plain(e), 10000); }
    }));
    actions.replaceChildren(confirm, btn("Cancel", "btn", showDefault));
    confirm.focus();
  };
  showDefault();

  const name = el("td");
  name.append(text("span", "name", s.name));
  const refTd = el("td");
  refTd.append(refBtn);
  const act = el("td");
  act.append(actions);
  tr.append(name, refTd, kind, account, act);
  return tr;
}

function actionRow(a: ActionInfo) {
  const tr = el("tr");
  const name = el("td");
  name.append(text("span", "name", a.name));
  const desc = el("td", "account");
  desc.append(a.description);
  desc.title = a.description;
  const runs = el("td");
  runs.append(text("code", "summary", a.summary));
  const uses = el("td");
  const chips = el("div", "chips");
  chips.append(...a.secrets.map((n) => text("span", "ref chip", `pvault://${n}`)));
  uses.append(chips);
  const actionsEl = el("div", "row-actions");
  const showDefault = () => actionsEl.replaceChildren(btn("Edit", "btn", () => openActionSheet(a), undefined, `Edit ${a.name}`), btn("", "icon-btn danger", showConfirm, "trash", `Delete ${a.name}`));
  const showConfirm = () => {
    const confirm = hello(btn("Delete", "btn danger", async () => {
      try { await invoke("remove_action", { name: a.name }); toast(`Deleted ${a.name}`); refresh(); }
      catch (e) { toast(plain(e), 10000); }
    }));
    actionsEl.replaceChildren(confirm, btn("Cancel", "btn", showDefault));
    confirm.focus();
  };
  showDefault();
  const act = el("td");
  act.append(actionsEl);
  tr.append(name, desc, runs, uses, act);
  return tr;
}

// SPEC 7.6: actions an agent proposed. Shown in plain words; Approve adds exactly the proposed definition.
interface Proposal { id: string; action: { name: string; description: string; kind: any; ask_phone?: boolean; run_as_user?: boolean }; reason: string; requester: string; session?: string; at?: number }
let proposals: Proposal[] = [];
let proposalsRaw = "";
// The service uses {type:"http",...}; the add_action command takes {Http:{...}}.
const ext = (k: any) => { if (!k?.type) return k; const { type, ...r } = k; return { [type === "command" ? "Command" : "Http"]: r }; };
const shortName = (r: string) => (r.replace(/\s*\(pid \d+\)\s*$/, "").split(/[\\/]/).pop() || r);

// Label/value rows of an action definition as plain strings, so a proposal can be compared with the saved action.
function actionFields(a: { name: string; description: string; kind: any; ask_phone?: boolean; run_as_user?: boolean }): [string, string, boolean?][] {
  const c = a.kind?.Command, h = a.kind?.Http;
  const rows: [string, string, boolean?][] = [["Name", a.name], ["What it does", a.description]];
  if (c) {
    rows.push(["Runs", [c.program, ...(c.args ?? [])].join(" "), true], ["In folder", c.cwd || "Default folder"]);
    if (c.input_file) rows.push(["Input file", c.input_file]);
    const env = Object.entries(c.env ?? {}).map(([v, s]) => `${s} as ${v}`).join("\n");
    if (env) rows.push(["Secrets", env]);
    rows.push(["Runs as", a.run_as_user ? "You. It can read everything your Windows account can" : "The vault service"]);
  } else if (h) {
    rows.push(["Web request", `${h.method} ${h.base_url}`, true], ["Header", `${h.header}: ${h.template}`], ["Secret", h.secret],
      ["Fields agents see", (h.return_fields ?? []).join(", ") || "None"], ["Request body", h.allow_body ? "Allowed" : "Not allowed"]);
  }
  rows.push(["Phone check", a.ask_phone ? "On" : "Off"]);
  return rows;
}

// "web-app on Desk, today 10:42 PM": who (as the program reports itself), where, when. Missing parts are left out.
function whoLine(p: { session?: string; at?: number }) {
  const who = [p.session && `${p.session} (name reported by the program)`, machine && `on ${machine}`].filter(Boolean).join(" ");
  const when = p.at ? whenText(p.at, true) : "";
  return text("p", "hint", [who, when].filter(Boolean).join(", "));
}
function whenText(at: number, short = false) {
  const d = new Date(at * 1000), t = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  return d.toDateString() === new Date().toDateString() ? (short ? `today ${t}` : t) : `${d.toLocaleDateString()} ${t}`;
}

function proposalCard(p: Proposal) {
  const a = p.action;
  const old = actions.find((x) => x.name === a.name);
  const oldRows = old ? new Map(actionFields({ ...old, kind: ext(old.def) }).map(([k, v]) => [k, v])) : null;
  const card = el("div", "proposal");
  card.append(text("h3", "", `${shortName(p.requester)} wants to ${old ? `change the action ${a.name}` : "add an action"}`));
  card.append(whoLine(p));
  if (p.reason) card.append(text("p", "", p.reason));
  const dl = el("dl");
  for (const [k, v, code] of actionFields(a)) {
    const dd = el("dd");
    const was = oldRows?.get(k);
    const changed = !!oldRows && was !== v;
    dd.append(code ? text("code", "summary", v) : text("span", "", v));
    if (changed) {
      dd.append(text("span", "pill changed", "changed"));
      if (was !== undefined) dd.append(text("div", "was", was));
    } else if (oldRows) dd.classList.add("same");
    dl.append(text("dt", "", k), dd);
  }
  for (const [k, was] of oldRows ?? []) { // a field the proposal drops
    if (actionFields(a).some(([n]) => n === k)) continue;
    const dd = el("dd");
    dd.append(text("span", "pill changed", "removed"), text("div", "was", was));
    dl.append(text("dt", "", k), dd);
  }
  const done = async (msg: string) => { await invoke("action_proposal_dismiss", { id: p.id }); toast(msg); refresh(); };
  const act = el("div", "row-actions");
  act.append(
    hello(btn("Approve", "btn", async () => {
      try { await invoke("add_action", { action: a }); await done(`${old ? "Changed" : "Added"} ${a.name}`); }
      catch (e) { toast(plain(e), 10000); }
    })),
    btn("Deny", "btn danger", async () => {
      try { await done("Denied"); } catch (e) { toast(plain(e), 10000); }
    }),
  );
  card.append(dl, act);
  return card;
}

function renderProposals() {
  $("proposals").replaceChildren(...proposals.map(proposalCard));
  const n = $("actions-pending");
  n.textContent = String(proposals.length);
  n.hidden = proposals.length === 0;
}

async function loadProposals() {
  let list: Proposal[];
  try { list = await invoke<Proposal[]>("action_proposals"); } catch { return; } // service down: the service banner says so
  const raw = machine + JSON.stringify(list);
  if (raw === proposalsRaw) return; // keep buttons stable between polls
  proposalsRaw = raw;
  proposals = list.map((p) => ({ ...p, action: { ...p.action, kind: ext(p.action.kind) } }));
  renderProposals();
}

// First-run checklist on All secrets. Each step ticks from real state; hidden when done or dismissed.
const startEl = el("div");
bannersEl.before(startEl);
const START_KEY = "pv.onboarding.dismissed", START_AI = "pv.onboarding.ai";
let startOpen = false; // reopened from Settings: show even if every step is done
// While the card shows, the banners that repeat its steps (.dup) are hidden by CSS but kept.
function renderStart() {
  drawStart();
  document.body.classList.toggle("start-on", !!startEl.firstChild && !startEl.hidden);
}
function drawStart() {
  const steps: { title: string; text: string; done: boolean; opt?: boolean; label: string; run: () => void }[] = [
    { title: "Approve with Windows Hello", text: "You approve risky steps with your face, fingerprint or PIN. Pairing a phone lets you approve from it instead (optional).", done: enrolled, label: "Set up", run: () => enrollBtn?.click() },
    { title: "Protect your secrets", text: "Your secrets are stored only on this PC. If it is lost or broken, you need your 24 recovery words and a backup file to get them back. Choose a backup folder in OneDrive, Dropbox or Google Drive, and keep the words on paper.", done: !!backup?.recovery && !!backup?.folder, label: "Open Backup", run: () => go("backup") },
    { title: "Add your secrets", text: "Add them by hand, import your old vault, or ask your AI to propose an import.", done: items.length > 0, label: "", run: () => {} },
    { title: "Connect your AI", text: "Copy one setting into Claude Code, Cursor or Codex. Your AI can then use your keys without seeing them.", done: !!localStorage.getItem(START_AI), label: "Show me", run: () => { localStorage.setItem(START_AI, "1"); go("how"); } },
    { title: "Sign in (optional)", text: "See all your computers in one place. Your account never holds your secrets or backups.", done: acct.signed_in, opt: true, label: "Open Settings", run: () => { go("settings"); $("account").scrollIntoView(); } },
  ];
  const allDone = steps.every((x) => x.done || x.opt);
  if (!startOpen && (allDone || localStorage.getItem(START_KEY))) { startEl.replaceChildren(); return; }
  const raw = JSON.stringify(steps.map((x) => x.done));
  if (startEl.dataset.raw === raw && startEl.firstChild) return; // keep focus between polls
  startEl.dataset.raw = raw;
  const head = el("div", "start-head");
  head.append(text("h3", "", "Get started"), btn("Hide", "btn", () => { startOpen = false; localStorage.setItem(START_KEY, "1"); renderStart(); }));
  const ol = el("ol", "start-list");
  for (const x of steps) {
    const li = el("li", x.done ? "start-done" : "");
    const body = el("div");
    body.append(text("strong", "", (x.done ? "\u2713 " : "") + x.title), text("p", "", x.text));
    li.append(body);
    if (x.label && !x.done) li.append(btn(x.label, "btn", x.run));
    ol.append(li);
  }
  const card = banner(head, ol);
  card.classList.add("start");
  startEl.replaceChildren(card);
}
$("open-start").onclick = () => { localStorage.removeItem(START_KEY); startOpen = true; filter = "all"; startEl.dataset.raw = ""; go("secrets"); };

setInterval(() => { if (!document.hidden && view === "actions") loadProposals(); }, 5000);

// SPEC 7.8: the local history. Polled only while shown; the table is rebuilt only when the data changed.
type Hist = { at: number; label: string; target?: string; requester: string; session?: string; machine?: string; via: string; outcome: string };
let historyRaw = "";
const RESULT: Record<string, string> = {
  "done/hello": "Approved with Windows Hello", "done/unlocked": "Approved (vault was unlocked)", "done/phone": "Approved on phone",
  "done/grant": "Allowed for 1 hour", "done/none": "Ran, no approval needed", "failed/none": "Failed",
};
const OUTCOME: Record<string, string> = { failed: "Approved, then failed", denied: "Denied", no_answer: "No answer", refused: "Blocked", asked: "Asked you", limited: "Too many at once, some not listed" };
const resultText = (h: Hist) => h.outcome === "limited" ? OUTCOME.limited : RESULT[`${h.outcome}/${h.via}`] ?? OUTCOME[h.outcome] ?? (h.outcome === "done" ? `Approved (${h.via})` : h.outcome);
function histRow(h: Hist) {
  const tr = el("tr");
  const when = text("td", "", whenText(h.at));
  when.title = new Date(h.at * 1000).toLocaleString();
  const what = el("td");
  what.append(text("span", "name", h.label), ...(h.target ? [text("div", "hint", h.target)] : []));
  const who = el("td");
  who.title = h.requester;
  const exe = shortName(h.requester);
  who.append(...(h.session ? [text("span", "", h.session), text("div", "hint", exe)] : [text("span", "", exe)]));
  tr.append(when, what, who, text("td", "", h.machine ?? ""), text("td", "", resultText(h)));
  return tr;
}
async function loadHistory() {
  let list: Hist[];
  try { list = await invoke<Hist[]>("history"); } catch { return; } // service down: the service banner says so
  const raw = JSON.stringify(list);
  if (raw === historyRaw) return;
  historyRaw = raw;
  $("history-rows").replaceChildren(...list.map(histRow));
  $("history-empty").hidden = list.length > 0;
}
setInterval(() => { if (!document.hidden && view === "history") loadHistory(); }, 5000);

const VIEWS: Record<View, HTMLElement> = {
  secrets: $("table-wrap"), actions: $("actions-view"), ai: $("ai-view"), keys: $("keys-view"), settings: $("settings-view"), how: $("how-view"), history: $("history-view"), backup: $("backup-view"),
};
const NAV: Partial<Record<View, HTMLElement>> = { actions: $("nav-actions"), ai: $("nav-ai"), settings: $("nav-settings"), how: $("nav-how"), history: $("nav-history"), backup: $("nav-backup") };
function go(v: View) { view = v; if (v === "ai") loadAi(); if (v === "actions") loadProposals(); if (v === "history") loadHistory(); if (v === "backup") { backupRaw = ""; loadBackup(); } clearTimeout(phoneTimer); closeDrawer(); render(); if (v === "settings") { openPhones(); loadAccount(true); } }
for (const [v, b] of Object.entries(NAV)) b.onclick = () => go(v as View);
const howEl = VIEWS.how;
const addLabel = $("open-add").querySelector(".btn-label")!;

function render() {
  for (const [v, e] of Object.entries(VIEWS)) e.hidden = v !== view;
  for (const [v, b] of Object.entries(NAV)) {
    if (v === view) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  if (view === "how" && !howEl.innerHTML) howEl.innerHTML = howItWorks("pvault-mcp");
  addLabel.textContent = view === "actions" ? "Add action" : "Add secret";
  $("actions-count").textContent = String(actions.length);
  const f = FILTERS.find((x) => x.id === filter)!;
  titleEl.textContent = { secrets: f.label, actions: "Actions", ai: "AI tools", keys: "Signing keys", settings: "Settings", how: "How it works", history: "History", backup: "Backup" }[view];
  const q = searchEl.value.trim().toLowerCase();
  const shownActions = actions.filter((a) => !q || [a.name, a.description, a.summary].some((v) => v.toLowerCase().includes(q)));
  $("action-rows").replaceChildren(...shownActions.map(actionRow));
  $("actions-empty").hidden = shownActions.length > 0;
  $("actions-empty").querySelector(".empty-title")!.textContent = actions.length === 0 ? "No actions yet" : `Nothing matches “${searchEl.value.trim()}”`;
  const shown = plainItems().filter((i) =>
    (!f.kinds || f.kinds.includes(i.kind)) &&
    (!q || [i.name, i.username, i.url].some((v) => v?.toLowerCase().includes(q))));
  rowsEl.replaceChildren(...shown.map(row));
  emptyEl.hidden = shown.length > 0;
  emptyEl.querySelector(".empty-title")!.textContent =
    plainItems().length === 0 ? "No secrets yet" : q ? `Nothing matches “${searchEl.value.trim()}”` : `No ${f.label.toLowerCase()} yet`;
  renderKeys();
  $("open-add").hidden = view === "keys" || view === "ai" || view === "history" || view === "backup";
  renderNav();
  phoneNoteEl.hidden = backupNoteEl.hidden = startEl.hidden = !(view === "secrets" && filter === "all");
  renderStart();
}

// SPEC 9.15: secrets a phone added, shown on All secrets until dismissed.
const phoneNoteEl = el("div");
bannersEl.after(phoneNoteEl);
const ago = (at: number) => {
  const m = Math.max(0, Math.floor(Date.now() / 1000 - at) / 60);
  return m < 1 ? "just now" : m < 60 ? `${Math.floor(m)} min ago` : m < 1440 ? `${Math.floor(m / 60)} h ago` : `${Math.floor(m / 1440)} d ago`;
};
async function loadFromPhone() {
  let list: { name: string; phone_name: string; at: number }[] = [];
  try { list = await invoke("from_phone_list"); } catch { /* service down: the service banner says so */ }
  phoneNoteEl.replaceChildren(...list.map((f) => {
    const b = banner(`Added from ${f.phone_name}: ${f.name} (${ago(f.at)}) `);
    b.append(btn("Dismiss", "btn", async () => {
      try { await invoke("from_phone_dismiss", { name: f.name }); loadFromPhone(); } catch (e) { toast(plain(e), 10000); }
    }));
    return b;
  }));
}

// SPEC 7.7: an agent asks to import named variables from a file; the app reads the file only on Approve.
type ImportReq = { id: string; file: string; items: { from: string; to: string; kind: string }[]; reason: string; requester: string; session?: string; at?: number };
let importsRaw = "";
async function loadImports() {
  let list: ImportReq[];
  try { list = await invoke<ImportReq[]>("import_proposals"); } catch { return; }
  const raw = machine + JSON.stringify(list);
  if (raw === importsRaw) return; // keep buttons stable between polls
  importsRaw = raw;
  $("imports").replaceChildren(...list.map((p) => {
    const card = el("div", "proposal");
    card.append(text("h3", "", `${shortName(p.requester)} wants to import ${p.items.length} secret${p.items.length === 1 ? "" : "s"}`));
    card.append(whoLine(p));
    if (p.reason) card.append(text("p", "", p.reason));
    const dl = el("dl");
    dl.append(text("dt", "", "From file"), text("dd", "", p.file));
    for (const i of p.items) {
      const dd = el("dd");
      dd.append(text("code", "summary", i.to), text("span", "", ` (${i.kind.replace("_", " ")}) from ${i.from === "*" ? "the whole file" : i.from}`));
      if (items.some((s) => s.name === i.to)) dd.append(text("span", "pill changed", "replaces existing"));
      dl.append(text("dt", "", "Secret"), dd);
    }
    const done = () => { importsRaw = ""; loadImports(); refresh(); };
    const act = el("div", "row-actions");
    act.append(
      hello(btn("Approve and import", "btn", async () => {
        try { toast(`Imported ${await invoke<number>("import_approve", { id: p.id })} secrets`); done(); }
        catch (e) { toast(plain(e), 10000); }
      })),
      btn("Deny", "btn danger", async () => {
        try { await invoke("import_deny", { id: p.id }); toast("Denied"); done(); } catch (e) { toast(plain(e), 10000); }
      }),
    );
    card.append(dl, act);
    return card;
  }));
}
setInterval(() => { if (!document.hidden) loadImports(); }, 5000);

async function refresh() {
  try { [items, actions] = await Promise.all([invoke<SecretInfo[]>("list_secrets"), invoke<ActionInfo[]>("list_actions")]); }
  catch (e) { toast(plain(e), 10000); }
  render();
  loadFromPhone();
  loadProposals();
  loadImports();
  loadBackup();
  await detectKeys();
  render();
}
setInterval(() => { if (!document.hidden) loadFromPhone(); }, 10000);

// Segmented control = radio group: one tab stop, arrow keys move and select.
function segmented(group: HTMLElement, onPick: (v: string) => void) {
  const opts = Array.from(group.querySelectorAll<HTMLButtonElement>("[role=radio]"));
  const set = (v: string) => opts.forEach((o) => {
    const on = o.dataset.value === v;
    o.setAttribute("aria-checked", String(on));
    o.tabIndex = on ? 0 : -1;
  });
  const pick = (o: HTMLButtonElement) => { set(o.dataset.value!); o.focus(); onPick(o.dataset.value!); };
  opts.forEach((o, i) => {
    o.onclick = () => pick(o);
    o.onkeydown = (e) => {
      const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
      if (d) { e.preventDefault(); pick(opts[(i + d + opts.length) % opts.length]); }
    };
  });
  return set;
}

// Theme: explicit choice persisted, else follow the system.
const THEME_KEY = "pv.theme";
const params = new URLSearchParams(location.search);
const sysLight = matchMedia("(prefers-color-scheme: light)");
function applyTheme(t: "light" | "dark") {
  root.dataset.theme = t;
  $("theme-label").textContent = t === "dark" ? "Light mode" : "Dark mode";
  syncAccent();
}
const setThemeSeg = segmented($("seg-theme"), (v) => {
  if (v === "system") localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, v);
  applyTheme(v === "system" ? (sysLight.matches ? "light" : "dark") : v as "light" | "dark");
});
const savedTheme = params.get("theme") ?? localStorage.getItem(THEME_KEY);
applyTheme((savedTheme ?? (sysLight.matches ? "light" : "dark")) as "light" | "dark");
setThemeSeg(savedTheme ?? "system");
sysLight.onchange = () => { if (!localStorage.getItem(THEME_KEY)) applyTheme(sysLight.matches ? "light" : "dark"); };
$("theme").onclick = () => {
  const t = root.dataset.theme === "dark" ? "light" : "dark";
  localStorage.setItem(THEME_KEY, t);
  applyTheme(t);
  setThemeSeg(t);
};

// Appearance prefs, persisted in localStorage (never the image: that goes to IndexedDB). Default = key absent.
const resets: (() => void)[] = [];
const store = (k: string, v: string, def: string) => { if (v === def) localStorage.removeItem(k); else localStorage.setItem(k, v); };
const resetBtn = (id: string, fn: () => void) => { $("reset-" + id).onclick = fn; resets.push(fn); };

// Theme reset
resetBtn("theme", () => {
  localStorage.removeItem(THEME_KEY);
  applyTheme(sysLight.matches ? "light" : "dark");
  setThemeSeg("system");
});

// Density
const DENSITY_KEY = "pv.density";
const applyDensity = (d: string) => { if (d === "compact") root.dataset.density = d; else delete root.dataset.density; };
const density = params.get("density") ?? localStorage.getItem(DENSITY_KEY) ?? "comfortable";
applyDensity(density);
const setDensitySeg = segmented($("seg-density"), (d) => { store(DENSITY_KEY, d, "comfortable"); applyDensity(d); });
setDensitySeg(density);
resetBtn("density", () => { store(DENSITY_KEY, "comfortable", "comfortable"); applyDensity("comfortable"); setDensitySeg("comfortable"); });

// A slider pref: apply(v) sets the CSS variable, default restores the stylesheet value.
function slider(id: string, key: string, def: string, apply: (v: string) => void) {
  const el = $<HTMLInputElement>(id);
  const show = (v: string) => { el.value = v; $(id + "-value").textContent = v; apply(v); };
  show(localStorage.getItem(key) ?? def);
  el.oninput = () => { store(key, el.value, def); show(el.value); };
  resetBtn(id, () => { store(key, def, def); show(def); });
  return el;
}
const cssVar = (name: string, def: string, f: (v: string) => string) => (v: string) =>
  v === def ? root.style.removeProperty(name) : root.style.setProperty(name, f(v));
const glass = slider("glass", "pv.glass", "34", (n) => root.style.setProperty("--glass-a", String(Number(n) / 100)));
slider("cardblur", "pv.cardblur", "24", cssVar("--glass-blur", "24", (v) => v + "px"));
slider("radius", "pv.radius", "16", cssVar("--radius", "16", (v) => v + "px"));
slider("fontsize", "pv.fontsize", "14", cssVar("--fs", "14", (v) => v + "px"));
slider("bgdim", "pv.bgdim", "0", cssVar("--bg-dim", "0", (v) => String(Number(v) / 100)));
slider("bgblur", "pv.bgblur", "0", cssVar("--bg-blur", "0", (v) => v + "px"));
// The OS reduce-transparency setting forces solid glass in CSS; the slider would do nothing, so say so.
glass.disabled = matchMedia("(prefers-reduced-transparency: reduce)").matches;

// Background fit
const FIT_KEY = "pv.bgfit";
const applyFit = (v: string) => {
  if (v === "cover") { root.style.removeProperty("--bg-size"); root.style.removeProperty("--bg-repeat"); return; }
  root.style.setProperty("--bg-size", v === "contain" ? "contain" : "auto");
  root.style.setProperty("--bg-repeat", v === "contain" ? "no-repeat" : "repeat");
};
const fit = localStorage.getItem(FIT_KEY) ?? "cover";
applyFit(fit);
const setFitSeg = segmented($("seg-bgfit"), (v) => { store(FIT_KEY, v, "cover"); applyFit(v); });
setFitSeg(fit);
resetBtn("bgfit", () => { store(FIT_KEY, "cover", "cover"); applyFit("cover"); setFitSeg("cover"); });

// Accent colour: the default depends on the theme, so the input mirrors the computed value until overridden.

function syncAccent() {
  const el = document.getElementById("accent") as HTMLInputElement | null;
  if (!el) return;
  const c = localStorage.getItem("pv.accent");
  if (c) {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16));
    root.style.setProperty("--accent", c);
    root.style.setProperty("--on-accent", r * 0.299 + g * 0.587 + b * 0.114 > 150 ? "#06111c" : "#ffffff");
    el.value = c;
  } else {
    root.style.removeProperty("--accent"); root.style.removeProperty("--on-accent");
    el.value = getComputedStyle(root).getPropertyValue("--accent").trim();
  }
}
syncAccent();
$<HTMLInputElement>("accent").oninput = (e) => { localStorage.setItem("pv.accent", (e.target as HTMLInputElement).value); syncAccent(); };
resetBtn("accent", () => { localStorage.removeItem("pv.accent"); syncAccent(); });

// Background image: a Blob in IndexedDB, shown through an object URL. Nothing but the picture lives there.
const bgMsg = $("bg-msg"), bgNote = bgMsg.textContent;
const bgDb = () => new Promise<IDBDatabase>((ok, no) => {
  const r = indexedDB.open("pv-appearance", 1);
  r.onupgradeneeded = () => r.result.createObjectStore("kv");
  r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
});
async function bgIdb<T>(f: (s: IDBObjectStore) => IDBRequest<T>, mode: IDBTransactionMode): Promise<T> {
  const db = await bgDb();
  return new Promise<T>((ok, no) => {
    const r = f(db.transaction("kv", mode).objectStore("kv"));
    r.onsuccess = () => { db.close(); ok(r.result); }; r.onerror = () => { db.close(); no(r.error); };
  });
}
let bgUrl = "";
function showBg(blob: Blob | null) {
  if (bgUrl) URL.revokeObjectURL(bgUrl);
  bgUrl = blob ? URL.createObjectURL(blob) : "";
  if (bgUrl) root.style.setProperty("--bg-img", `url("${bgUrl}")`); else root.style.removeProperty("--bg-img");
  const t = $<HTMLImageElement>("bg-thumb");
  t.hidden = !bgUrl; if (bgUrl) t.src = bgUrl; else t.removeAttribute("src");
}
bgIdb<Blob | undefined>((s) => s.get("bg"), "readonly").then((b) => showBg(b ?? null), () => {});
$("bg-choose").onclick = () => $<HTMLInputElement>("bg-file").click();
$<HTMLInputElement>("bg-file").onchange = async (e) => {
  const inp = e.target as HTMLInputElement, f = inp.files?.[0];
  inp.value = "";
  if (!f) return;
  if (!["image/png", "image/jpeg", "image/webp"].includes(f.type)) { bgMsg.textContent = "That file type is not supported. Choose a PNG, JPEG or WebP image."; return; }
  if (f.size > 8 * 1024 * 1024) { bgMsg.textContent = "That image is larger than 8 MB. Choose a smaller one."; return; }
  try { await bgIdb((s) => s.put(f, "bg"), "readwrite"); showBg(f); bgMsg.textContent = bgNote; }
  catch { bgMsg.textContent = "Could not save the image on this computer."; }
};
resetBtn("bg", () => { bgIdb((s) => s.delete("bg"), "readwrite").catch(() => {}); showBg(null); bgMsg.textContent = bgNote; });

$("reset-all").onclick = () => resets.forEach((f) => f());

// Rail: collapse (desktop) persisted; drawer (mobile).
const RAIL_KEY = "pv.rail";
const toggle = $("toggle");
function setCollapsed(c: boolean) {
  shell.classList.toggle("collapsed", c);
  toggle.setAttribute("aria-expanded", String(!c));
  toggle.querySelector(".label")!.textContent = c ? "Expand" : "Collapse";
  localStorage.setItem(RAIL_KEY, c ? "1" : "0");
}
setCollapsed(localStorage.getItem(RAIL_KEY) === "1");
toggle.onclick = () => setCollapsed(!shell.classList.contains("collapsed"));
const scrim = $("scrim");
function closeDrawer() { shell.classList.remove("drawer-open"); scrim.hidden = true; }
$("menu").onclick = () => { shell.classList.add("drawer-open"); scrim.hidden = false; };
scrim.onclick = closeDrawer;

// Add sheets (secret and action); one open at a time.
let lastFocus: HTMLElement | null = null;
let openEl: HTMLElement | null = null;
const kind = $<HTMLSelectElement>("kind");
const loginFields = $("login-fields");
const nameInput = $<HTMLInputElement>("name");
const KIND_HINT: Record<string, string> = {
  login: "A username and password for a website or app.",
  api_key: "A long-lived key you created on a provider's site, including ones they call API tokens (Cloudflare, GitHub).",
  access_token: "A short-lived token issued when you sign in to a service.",
  service_token: "Used by machines, not people, such as signing keys.",
  database_url: "A full connection address, with the password inside it.",
  ssh_key: "A private key for logging in to servers.",
};
const syncKind = () => {
  loginFields.classList.toggle("hidden", kind.value !== "login");
  $("kind-hint").textContent = KIND_HINT[kind.value] ?? "";
};
kind.onchange = syncKind;
nameInput.oninput = () => { $("ref-preview").textContent = `pvault://${nameInput.value || "STRIPE_KEY"}`; };
// SPEC 8.7: editing is its own op (edit_secret); a blank value or note keeps the stored one.
let editing: SecretInfo | null = null;
function openSheet(s?: SecretInfo) {
  lastFocus = document.activeElement as HTMLElement;
  openEl = sheet;
  editing = s ?? null;
  $("sheet-title").textContent = s ? `Edit ${s.name}` : "Add secret";
  $("value-label").textContent = s ? "New value (leave blank to keep it)" : "Value";
  $("save-secret").textContent = s ? "Save changes" : "Save secret";
  $<HTMLTextAreaElement>("value").required = !s;
  $<HTMLInputElement>("note").placeholder = s ? "Leave blank to keep the note" : "";
  if (s) {
    nameInput.value = s.name; kind.value = s.kind;
    $<HTMLInputElement>("username").value = s.username ?? ""; $<HTMLInputElement>("url").value = s.url ?? "";
    nameInput.dispatchEvent(new Event("input"));
  }
  sheet.hidden = false;
  scrim.hidden = false;
  errorEl.textContent = "";
  syncKind();
  nameInput.focus();
}
function closeSheet() {
  if (openEl === actionSheet) return closeActionSheet();
  if (openEl === keySheet) return closeKeySheet();
  openEl = null;
  sheet.hidden = true;
  if (!shell.classList.contains("drawer-open")) scrim.hidden = true;
  form.reset();
  nameInput.dispatchEvent(new Event("input"));
  lastFocus?.focus();
}
$("open-add").onclick = () => (view === "actions" ? openActionSheet() : openSheet());
$("close-add").onclick = closeSheet;
$("cancel-add").onclick = closeSheet;
scrim.addEventListener("click", () => { if (openEl) closeSheet(); });

const actionSheet = $("action-sheet");
const actionForm = $<HTMLFormElement>("action-form");
const actionError = $("action-error");
const envRows = $("env-rows");
let actionKind = "command";
const secretOptions = (sel: HTMLSelectElement) =>
  sel.replaceChildren(...items.map((i) => { const o = el("option"); o.value = o.textContent = i.name; return o; }));
const setKindSeg = segmented($("seg-kind"), (k) => { actionKind = k; syncActionKind(); });
function syncActionKind() {
  $("cmd-fields").hidden = actionKind !== "command";
  $("http-fields").hidden = actionKind !== "http";
  $<HTMLInputElement>("a-program").required = actionKind === "command";
  $<HTMLInputElement>("a-base").required = actionKind === "http";
}
function addEnvRow(name = "", secret = "") {
  const n = envRows.children.length + 1;
  const r = el("div", "env-row");
  const v = el("input");
  v.placeholder = "VERCEL_TOKEN"; v.spellcheck = false; v.required = true; v.pattern = "[A-Za-z_][A-Za-z0-9_]*";
  v.setAttribute("aria-label", `Variable ${n} name`);
  const s = el("select");
  s.setAttribute("aria-label", `Variable ${n} secret`);
  secretOptions(s);
  v.value = name;
  if (secret) { if (!items.some((i) => i.name === secret)) s.add(new Option(secret, secret)); s.value = secret; } // keep a secret that is no longer listed rather than silently swap it
  r.append(v, text("span", "muted", "="), s, btn("", "icon-btn danger", () => { r.remove(); actionSheet.querySelector<HTMLElement>("#add-env")!.focus(); }, "trash", `Remove variable ${n}`));
  envRows.append(r);
  v.focus();
}
$("add-env").onclick = () => addEnvRow();
const setv = (id: string, v: string) => { $<HTMLInputElement>(id).value = v; };
// With `a`: the same drawer prefilled to edit it. The service replaces an action of the same name; renaming = delete + add.
function openActionSheet(a?: ActionInfo) {
  lastFocus = document.activeElement as HTMLElement;
  openEl = actionSheet;
  actionSheet.hidden = false;
  scrim.hidden = false;
  actionError.textContent = "";
  secretOptions($<HTMLSelectElement>("a-secret"));
  $("action-sheet-title").textContent = a ? "Edit action" : "Add action";
  $<HTMLInputElement>("a-name").readOnly = !!a;
  if (a) {
    const d = a.def;
    actionKind = d.type;
    setv("a-name", a.name); setv("a-desc", a.description);
    $<HTMLInputElement>("a-phone").checked = a.ask_phone;
    $<HTMLInputElement>("a-user").checked = !!a.run_as_user;
    if (d.type === "command") {
      setv("a-program", d.program); setv("a-args", (d.args ?? []).join("\n")); setv("a-cwd", d.cwd ?? ""); setv("a-input", d.input_file ?? "");
      for (const [v, s] of Object.entries<string>(d.env ?? {})) addEnvRow(v, s);
    } else {
      setv("a-method", d.method); setv("a-base", d.base_url); setv("a-header", d.header); setv("a-template", d.template);
      const sel = $<HTMLSelectElement>("a-secret");
      if (!items.some((i) => i.name === d.secret)) sel.add(new Option(d.secret, d.secret));
      sel.value = d.secret;
      setv("a-return", (d.return_fields ?? []).join("\n")); $<HTMLInputElement>("a-body").checked = d.allow_body;
    }
  }
  setKindSeg(actionKind);
  syncActionKind();
  (a ? $("a-desc") : $("a-name")).focus();
}
function closeActionSheet() {
  openEl = null;
  actionSheet.hidden = true;
  if (!shell.classList.contains("drawer-open")) scrim.hidden = true;
  actionForm.reset();
  $<HTMLInputElement>("a-name").readOnly = false;
  envRows.replaceChildren();
  lastFocus?.focus();
}
$("close-action").onclick = closeActionSheet;
$("cancel-action").onclick = closeActionSheet;
actionForm.onsubmit = async (ev) => {
  ev.preventDefault();
  actionError.textContent = "";
  const kind = actionKind === "command"
    ? { Command: {
        program: val("a-program"),
        args: val("a-args").split("\n").map((x) => x.trim()).filter(Boolean),
        cwd: val("a-cwd") || null,
        input_file: val("a-input") || null,
        env: Object.fromEntries(Array.from(envRows.children, (r) => [r.querySelector("input")!.value, r.querySelector("select")!.value])),
      } }
    : { Http: {
        method: val("a-method"), base_url: val("a-base"), header: val("a-header"), template: val("a-template"),
        secret: val("a-secret"), allow_body: $<HTMLInputElement>("a-body").checked,
        return_fields: val("a-return").split("\n").map((x) => x.trim()).filter(Boolean),
      } };
  const name = val("a-name");
  try { await invoke("add_action", { action: { name, description: val("a-desc"), kind, ask_phone: $<HTMLInputElement>("a-phone").checked, run_as_user: actionKind === "command" && $<HTMLInputElement>("a-user").checked } }); }
  catch (e) { actionError.textContent = plain(e); return; }
  closeActionSheet();
  toast(`Saved. Agents can run ${name}`);
  refresh();
};

const val = (id: string) => $<HTMLInputElement>(id).value;
const b64 = (b: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
// Seals the value to a one-shot key the backend made (SPEC 9.10): the clear value never goes through the IPC.
async function seal(value: string): Promise<{ pub: string; iv: string; ct: string }> {
  const peer = await crypto.subtle.importKey("raw", unb64(await invoke<string>("seal_begin")), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const mine = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: peer }, mine.privateKey, 256);
  const hk = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode("pvault-seal-v1") },
    hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = new TextEncoder().encode(value);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
  data.fill(0);
  return { pub: b64(await crypto.subtle.exportKey("raw", mine.publicKey)), iv: b64(iv), ct: b64(ct) };
}
form.onsubmit = async (ev) => {
  ev.preventDefault();
  errorEl.textContent = "";
  const isLogin = kind.value === "login";
  const fields = {
    name: val("name"), kind: kind.value,
    username: isLogin ? val("username") || null : null,
    url: isLogin ? val("url") || null : null,
    note: val("note") || null,
  };
  const old = editing?.name;
  try {
    if (old) await invoke("edit_secret", { ...fields, old, sealed: val("value") ? await seal(val("value")) : null });
    else await invoke("add_secret", { ...fields, sealed: await seal(val("value")) });
  } catch (e) {
    errorEl.textContent = plain(e);
    return;
  }
  const name = val("name");
  closeSheet();
  toast(old && old !== name ? `Renamed. Agents now use pvault://${name}; update anything that used pvault://${old}` : `Saved. Agents can use pvault://${name}`, 8000);
  refresh();
};

// Phones section (Settings). Everything shown is a name or a fingerprint; the service decides, we only forward.
const phoneListEl = $("phone-list"), phonePairEl = $("phone-pair"), approverEl = $<HTMLSelectElement>("approver");
let phoneTimer: number | undefined;
let lastPhones = "";
let pairing: { svg: string } | null = null;

async function loadPhones() {
  let phones: PhoneInfo[];
  try { phones = await invoke<PhoneInfo[]>("phone_list"); } catch { return; }
  if (view !== "settings") return;
  const pending = phones.filter((p) => p.state === "pending");
  const key = JSON.stringify([phones, pairing?.svg]);
  const editing = phoneListEl.contains(document.activeElement) && document.activeElement instanceof HTMLInputElement;
  clearTimeout(phoneTimer);
  if (view === "settings") phoneTimer = window.setTimeout(loadPhones, 2000); // new phones appear without a key press
  if (key === lastPhones || editing) return; // nothing new, or do not wipe a half-typed name
  lastPhones = key;
  const done = (what: string) => { pairing = null; checkService(); loadPhones(); if (what) toast(what); };
  phoneListEl.replaceChildren(...phones.filter((p) => p.state === "active").map((p) => {
    const r = el("div", "phone-row");
    const name = text("span", "grow", p.name);
    const rename = btn("Rename", "btn", () => {
      const inp = el("input") as HTMLInputElement;
      inp.value = p.name; inp.maxLength = 40; inp.className = "grow"; inp.setAttribute("aria-label", "Phone name");
      const save = hello(btn("Save", "btn primary", async () => {
        const n = inp.value.trim();
        if (!n || n.length > 40) { toast("A phone name is 1 to 40 characters", 10000); return; }
        try { await invoke("phone_rename", { id: p.id, name: n }); done(`Renamed to ${n}`); } catch (e) { toast(plain(e), 10000); }
      }));
      inp.onkeydown = (e) => { if (e.key === "Enter") save.click(); else if (e.key === "Escape") { lastPhones = ""; loadPhones(); } };
      name.replaceWith(inp); rename.replaceWith(save); inp.focus();
    });
    const sync = el("label", "check");
    const cb = el("input") as HTMLInputElement;
    cb.type = "checkbox"; cb.setAttribute("role", "switch"); cb.checked = !!p.sync;
    cb.onchange = async () => {
      const on = cb.checked;
      try {
        await invoke("sync_enable", { id: p.id, on });
        toast(on ? `Sending your secrets to ${p.name}` : "The phone keeps the secrets it already has. Rotate any you are worried about.", on ? 4000 : 10000);
        lastPhones = ""; loadPhones();
      } catch (e) { cb.checked = !on; toast(plain(e), 10000); }
    };
    sync.append(cb, "Send my secrets to this phone");
    r.append(name, hello(rename), hello(btn("Remove", "btn danger", async () => {
      try { await invoke("phone_remove", { id: p.id }); toast(`Removed ${p.name}`); done(""); } catch (e) { toast(plain(e), 10000); }
    })), sync);
    return r;
  }));
  const p = pending[0];
  if (p) {
    const codes = el("div", "codes");
    codes.append(text("span", "muted", "First code"), text("code", "", p.sign_fp), text("span", "muted", "Second code"), text("code", "", p.wrap_fp));
    const row = el("div", "phone-row");
    row.append(
      hello(btn("Codes match — add phone", "btn primary", async () => {
        try { await invoke("phone_confirm", { id: p.id }); done(`Added ${p.name}`); } catch (e) { toast(plain(e), 10000); }
      })),
      hello(btn("Cancel", "btn", async () => {
        try { await invoke("phone_remove", { id: p.id }); done(""); } catch (e) { toast(plain(e), 10000); }
      })),
    );
    phonePairEl.replaceChildren(text("p", "", `${p.name} wants to pair. Check that these two codes are the same on your phone.`), codes, row);
    phonePairEl.hidden = false;
  } else if (pairing) {
    const q = el("div", "", pairing.svg); // SVG from our own backend, no values in it
    phonePairEl.replaceChildren(text("p", "", "Scan this with Plexar on your phone"), q);
    phonePairEl.hidden = false;
  } else phonePairEl.hidden = true;
}
$("phone-add").onclick = async () => {
  try { pairing = { svg: (await invoke<{ qr_svg: string }>("phone_add")).qr_svg }; }
  catch (e) { toast(plain(e), 10000); return; }
  loadPhones();
};
approverEl.onchange = async () => {
  try { await invoke("set_approver", { approver: approverEl.value }); toast("Saved"); }
  catch (e) { toast(plain(e), 10000); }
  checkService().then(() => { approverEl.value = approver; });
};
// Signing keys (SPEC 7.5): only the public key ever reaches the page.
const pubs = new Map<string, string>(); // session cache of public keys, by key name
let keyNames: string[] = [];
// A signing key and its password are one thing: keep both out of the plain secret lists.
function plainItems() {
  const hide = new Set(keyNames.flatMap((n) => [n, `${n}_PASSWORD`]));
  return items.filter((i) => !hide.has(i.name));
}
// Candidate = service_token X with X_PASSWORD; get_public_key succeeds only for a really minted key.
async function detectKeys() {
  const names = new Set(items.map((i) => i.name));
  const found: string[] = [];
  for (const i of items) {
    if (i.kind !== "service_token" || !names.has(`${i.name}_PASSWORD`)) continue;
    if (!pubs.has(i.name)) {
      try { pubs.set(i.name, (await invoke<{ pubkey: string }>("get_public_key", { name: i.name })).pubkey); } catch { continue; }
    }
    found.push(i.name);
  }
  keyNames = found.sort();
}
function pubBox(pk: string) {
  const b = el("div", "pubbox");
  b.append(text("code", "", pk), btn("Copy", "btn", async () => { await navigator.clipboard.writeText(pk); toast("Public key copied"); })); // public, safe to copy
  return b;
}
function renderKeys() {
  const q = searchEl.value.trim().toLowerCase();
  const shown = keyNames.filter((n) => !q || n.toLowerCase().includes(q));
  $("key-rows").replaceChildren(...shown.map((n) => {
    const r = el("div", "key-row");
    const pk = pubs.get(n)!;
    const show = btn("Show public key", "btn", () => { show.hidden = true; r.append(text("code", "pubcode", pk)); });
    const head = el("div", "key-actions");
    head.append(show, btn("Copy", "btn", async () => { await navigator.clipboard.writeText(pk); toast("Public key copied"); })); // public, safe to copy
    r.append(text("span", "name", n), text("span", "muted", "Signing key · Tauri updater"), head,
      text("p", "hint", "Private key and its password are kept inside the vault together; you never need them."));
    return r;
  }));
  $("keys-empty").hidden = shown.length > 0;
}
const keySheet = $("key-sheet");
const keyForm = $<HTMLFormElement>("key-form");
const keyError = $("key-error");
function openKeySheet() {
  lastFocus = document.activeElement as HTMLElement;
  openEl = keySheet;
  keySheet.hidden = false;
  scrim.hidden = false;
  keyError.textContent = "";
  $("key-fields").hidden = false; $("key-result").hidden = true;
  $("key-submit").hidden = false; $("cancel-key").textContent = "Cancel";
  $("key-name").focus();
}
function closeKeySheet() {
  openEl = null;
  keySheet.hidden = true;
  if (!shell.classList.contains("drawer-open")) scrim.hidden = true;
  keyForm.reset();
  $("key-made").replaceChildren();
  lastFocus?.focus();
}
$("key-new").onclick = openKeySheet;
$("close-key").onclick = closeKeySheet;
$("cancel-key").onclick = closeKeySheet;
hello($("key-submit") as HTMLButtonElement);
keyForm.onsubmit = async (ev) => {
  ev.preventDefault();
  keyError.textContent = "";
  const name = val("key-name").trim();
  if (!/^[A-Za-z_][A-Za-z0-9_.\-]{0,118}$/.test(name)) { keyError.textContent = "Use letters, digits and underscores, starting with a letter or underscore (up to 119 characters)."; return; }
  let pk: string;
  try { pk = (await invoke<{ pubkey: string }>("mint_signing_key", { name })).pubkey; }
  catch (e) { keyError.textContent = plain(e); return; }
  pubs.set(name, pk);
  $("key-made").replaceChildren(pubBox(pk));
  $("key-fields").hidden = true; $("key-result").hidden = false;
  $("key-submit").hidden = true; $("cancel-key").textContent = "Done";
  toast("Signing key created");
  refresh();
};

function openPhones() { checkService().then(() => { approverEl.value = approver; }); loadPhones(); }

searchEl.oninput = () => {
  const q = searchEl.value.trim().toLowerCase();
  // a search that only a signing key answers opens the Signing keys view
  if (q && view === "secrets" && keyNames.some((n) => n.toLowerCase().includes(q)) &&
    !plainItems().some((i) => [i.name, i.username, i.url].some((v) => v?.toLowerCase().includes(q)))) view = "keys";
  render();
};
document.addEventListener("keydown", (e) => {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key.toLowerCase() === "b") { e.preventDefault(); setCollapsed(!shell.classList.contains("collapsed")); }
  else if (mod && e.key.toLowerCase() === "k") { e.preventDefault(); searchEl.focus(); }
  else if (e.key === "Escape" && openEl) closeSheet();
  else if (e.key === "Escape") closeDrawer();
  else if (e.key === "Tab" && openEl) {
    // keep focus inside the open sheet
    const f = Array.from(openEl.querySelectorAll<HTMLElement>("button, input, select, textarea")).filter((x) => x.offsetParent && x.tabIndex >= 0);
    if (!f.length) return;
    if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
    else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
  }
});

// AI tools: connect MCP clients (names only; the server path is the only thing written to any config)
type McpClient = { id: string; label: string; state: "connected" | "disconnected" | "missing"; note: string };
async function loadAi() {
  const r = await invoke<{ server_present: boolean; server: string; clients: McpClient[] }>("mcp_clients").catch(() => null);
  if (!r) return;
  $("ai-warn").hidden = r.server_present;
  const set = async (c: McpClient, on: boolean) => {
    try { toast((await invoke<string>("mcp_connect", { id: c.id, on })) || (on ? `${c.label} connected` : `${c.label} disconnected`), 6000); }
    catch (e) { toast(plain(e), 10000); }
    loadAi();
  };
  $("ai-rows").replaceChildren(...r.clients.map((c) => {
    const row = el("div", "key-row");
    const text = el("div", "name");
    text.append(el("strong", "", c.label), el("div", "hint", { connected: "Connected", disconnected: "Not connected", missing: "Not installed" }[c.state] + (c.note ? `. ${c.note}` : "")));
    row.append(text);
    if (c.state !== "missing") {
      const on = c.state !== "connected";
      const b = btn(on ? "Connect" : "Disconnect", on ? "btn primary" : "btn", () => set(c, on));
      b.disabled = on && !r.server_present;
      row.append(b);
    }
    return row;
  }));
  const json = JSON.stringify({ mcpServers: { "plexar-vault": { command: r.server, args: [] } } }, null, 2);
  const cmd = `claude mcp add -s user plexar-vault "${r.server}"`;
  $("ai-snippet").textContent = `${json}\n\n${cmd}`;
  $("ai-copy").replaceChildren(
    btn("Copy JSON", "btn", async () => { await navigator.clipboard.writeText(json); toast("JSON copied"); }),
    btn("Copy command", "btn", async () => { await navigator.clipboard.writeText(cmd); toast("Command copied"); }));
}

// SPEC 10.7: sign-in and computers. Only names, e-mails and times reach the page; the token stays in the app.
type AcctMe = {
  account: string;
  identities: { id: string; provider: string; email: string | null }[];
  devices: { id: string; name: string; created: number; last_seen: number; current: boolean }[];
};
type Acct = { signed_in: boolean; error: string | null; me: AcctMe | null };
const PROVIDERS: Record<string, string> = { google: "Google", github: "GitHub" };
const provName = (p: string) => PROVIDERS[p] ?? p;
let acct: Acct = { signed_in: false, error: null, me: null }, acctRaw = "", signing = false, signCancelled = false;
const acctEl = $("account-body");

// In-app confirm; the browser's own dialog would freeze the window. `typed` asks for the word DELETE. Resolves true on OK.
const askModal = $("ask-modal"), askInput = $<HTMLInputElement>("ask-input"), askOk = $<HTMLButtonElement>("ask-ok");
let askDone: ((ok: boolean) => void) | null = null, askFocus: HTMLElement | null = null;
function closeAsk(ok: boolean) {
  askModal.hidden = true; askInput.value = "";
  askFocus?.focus();
  const d = askDone; askDone = null; d?.(ok);
}
function ask(title: string, body: string, okLabel: string, typed = false) {
  askFocus = document.activeElement as HTMLElement;
  $("ask-title").textContent = title; $("ask-text").textContent = body; askOk.textContent = okLabel;
  $("ask-field").hidden = !typed; askInput.value = ""; askOk.disabled = typed;
  askModal.hidden = false;
  (typed ? askInput : $("ask-cancel")).focus();
  return new Promise<boolean>((r) => { askDone = r; });
}
dialogKeys(askModal, () => closeAsk(false));
askInput.oninput = () => { askOk.disabled = askInput.value !== "DELETE"; };
askInput.onkeydown = (e) => { if (e.key === "Enter" && !askOk.disabled) askOk.click(); };
askOk.onclick = () => closeAsk(true);
$("ask-cancel").onclick = () => closeAsk(false);

async function loadAccount(fresh = false, force = false) {
  let a: Acct;
  try { a = await invoke<Acct>("account_state", fresh ? { refresh: true } : {}); } catch { return; }
  acct = a;
  renderStart();
  if (JSON.stringify([a, signing]) !== acctRaw && (force || !acctEl.contains(document.activeElement))) renderAccount(); // never wipe a focused button on a poll
}
const focusAcct = () => (acctEl.querySelector("button:not(:disabled)") as HTMLElement | null)?.focus();
async function acctDo(fn: () => Promise<unknown>, done = "") {
  try { await fn(); if (done) toast(done); } catch (e) { toast(plain(e), 10000); }
  await loadAccount(true, true);
  backupRaw = ""; loadBackup();
  focusAcct();
}
async function signIn(provider: string, link: boolean) {
  signing = true; signCancelled = false; renderAccount();
  $("acct-cancel").focus();
  try { await invoke("account_sign_in", { provider, link }); }
  catch (e) { if (!signCancelled) toast(plain(e), 10000); }
  signing = false;
  renderAccount();
  await loadAccount(true, true);
  backupRaw = ""; loadBackup();
  focusAcct();
}
function renderAccount() {
  acctRaw = JSON.stringify([acct, signing]);
  const body = el("div", "account-body");
  const me = acct.signed_in ? acct.me : null;
  const row = (kids: (Node | string)[]) => { const r = el("div", "row-actions"); r.append(...kids); return r; };
  if (!me) {
    body.append(text("p", "", "Signing in lets you see your computers and sign one out. Your account never holds a copy of your secrets or your backups."),
      row(Object.keys(PROVIDERS).map((p) => btn(`Sign in with ${provName(p)}`, "btn primary", () => signIn(p, false)))));
  } else {
    body.append(text("p", "", "Signed in with"));
    const ids = el("div", "phone-list");
    ids.append(...me.identities.map((i) => {
      const r = el("div", "phone-row");
      r.append(text("span", "grow", `${provName(i.provider)}${i.email ? `, ${i.email}` : ""}`));
      if (me.identities.length > 1) r.append(btn("Remove", "btn danger", () => acctDo(() => invoke("account_unlink", { id: i.id }), "Removed"), undefined, `Remove ${provName(i.provider)}`));
      return r;
    }));
    body.append(ids);
    const missing = Object.keys(PROVIDERS).filter((p) => !me.identities.some((i) => i.provider === p));
    if (missing.length) body.append(row(missing.map((p) => btn(`Add ${provName(p)}`, "btn", () => signIn(p, true)))));
    body.append(text("p", "", "Your computers"));
    const cur = me.devices.find((d) => d.current);
    const dl = el("div", "phone-list");
    dl.append(...me.devices.map((d) => {
      const r = el("div", "phone-row");
      r.append(text("span", "grow", d.name));
      if (d.current) r.append(text("span", "pill", "This computer"));
      r.append(text("span", "hint", `last seen ${ago(d.last_seen)}`));
      if (!d.current) r.append(btn("Sign out", "btn", async () => {
        if (await ask(`Sign out ${d.name}?`, "That computer will need to sign in again.", "Sign out")) await acctDo(() => invoke("account_remove_device", { id: d.id }), `Signed out ${d.name}`);
        else focusAcct();
      }, undefined, `Sign out ${d.name}`));
      return r;
    }));
    body.append(dl);
    if (cur) body.append(text("p", "hint", `You are on ${cur.name}.`));
    body.append(row([btn("Bring my secrets here", "btn", openTransfer)]));
    body.append(row([
      btn("Sign out", "btn", () => acctDo(() => invoke("account_sign_out"), "Signed out")),
      btn("Delete account", "btn danger", async () => {
        if (await ask("Delete account", "This removes your account, your computers list. Your vault on this computer and your backup files stay.", "Delete account", true)) await acctDo(() => invoke("account_delete"), "Account deleted");
        else focusAcct();
      }),
    ]));
  }
  if (acct.error) body.append(text("p", "error", plain(acct.error)));
  if (signing) {
    body.querySelectorAll("button").forEach((b) => { b.disabled = true; });
    const c = btn("Cancel", "btn", () => { signCancelled = true; invoke("account_sign_in_cancel").catch((e) => toast(plain(e), 10000)); });
    c.id = "acct-cancel";
    const st = text("p", "", "Finish signing in in your browser.");
    st.setAttribute("role", "status");
    body.append(st, row([c]));
  }
  acctEl.replaceChildren(...Array.from(body.childNodes));
}
renderAccount();

// SPEC 10.8: copy to a new computer. New side: a modal with the match code. Old side: request cards polled while signed in.
const trModal = $("tr-modal"), trBody = $("tr-body"), trActions = $("tr-actions"), trErr = $("tr-error");
let trWaiting = false, trFocus: HTMLElement | null = null;
const fmtCode = (c: unknown) => String(c).padStart(8, "0").replace(/^(\d{4})(\d{4})$/, "$1 $2");
function trStep(nodes: (Node | string)[], buttons: HTMLElement[]) {
  trErr.textContent = "";
  trBody.replaceChildren(...nodes);
  trActions.replaceChildren(...buttons);
  (buttons[buttons.length - 1] ?? $("tr-title")).focus();
}
function closeTransfer() {
  if (trWaiting) invoke("transfer_cancel").catch(() => {});
  trWaiting = false;
  trModal.hidden = true;
  trFocus?.focus();
}
dialogKeys(trModal, closeTransfer);
async function openTransfer() {
  trFocus = document.activeElement as HTMLElement;
  trModal.hidden = false;
  trStep([text("p", "", "Getting a code…")], [btn("Cancel", "btn", closeTransfer)]);
  try {
    const r = await invoke<{ code: string }>("transfer_start");
    trWaiting = true;
    const wait = text("p", "hint", "Waiting for the other computer…");
    wait.setAttribute("role", "status");
    const code = text("div", "match-code", fmtCode(r.code));
    code.setAttribute("aria-label", `Match code ${fmtCode(r.code).split("").join(" ")}`);
    trStep([code, text("p", "", "On a computer that has your secrets, open Plexar Vault and type this code."), el("div", "bar"), wait], [btn("Cancel", "btn", closeTransfer)]);
  } catch (e) { trFailed(plain(e)); }
}
function trFailed(msg: string) {
  trWaiting = false;
  if (trModal.hidden) return;
  trStep([text("p", "error", msg)], [btn("Close", "btn", closeTransfer), btn("Try again", "btn primary", openTransfer)]);
}
onEvent("transfer-done", (r: { added_secrets: number; added_actions: number; skipped?: string[]; from_name: string }) => {
  if (!trWaiting) return;
  trWaiting = false;
  const n = (k: number, w: string) => `${k} ${w}${k === 1 ? "" : "s"}`;
  const nodes = [text("p", "", `Added ${n(r.added_secrets, "secret")} and ${n(r.added_actions, "action")} from ${r.from_name}.`)];
  if (r.skipped?.length) nodes.push(text("p", "hint", `${r.skipped.length} already here ${r.skipped.length === 1 ? "was" : "were"} kept as ${r.skipped.length === 1 ? "it was" : "they were"}.`));
  trStep(nodes, [btn("Done", "btn primary", closeTransfer)]);
  refresh();
});
onEvent("transfer-failed", (r: { error: string }) => { if (trWaiting) trFailed(plain(r.error)); });

const transferEl = el("div");
bannersEl.before(transferEl);
const tCards = new Map<string, HTMLElement>(), tBusy = new Set<string>();
type TReq = { id: string; from_name: string };
function tCard(r: TReq, err = "") {
  const c = tCards.get(r.id) ?? el("div", "info-strip");
  tCards.set(r.id, c);
  c.setAttribute("role", "status");
  const drop = () => { tCards.delete(r.id); tBusy.delete(r.id); c.remove(); };
  const input = el("input");
  input.inputMode = "numeric"; input.maxLength = 9; input.placeholder = "1234 5678"; input.autocomplete = "off";
  input.setAttribute("aria-label", `Code shown on ${r.from_name}`);
  input.spellcheck = false;
  const digits = () => input.value.replace(/\D/g, "");
  const send = btn("Send", "btn primary", async () => {
    const code = digits();
    input.value = "";
    tBusy.add(r.id);
    c.replaceChildren(`Sending to ${r.from_name}…`);
    try { await invoke("transfer_approve", { id: r.id, code }); c.replaceChildren(`Sent to ${r.from_name}.`); setTimeout(drop, 10000); refresh(); }
    catch (e) { tBusy.delete(r.id); tCard(r, plain(e)); }
  });
  const decline = btn("Decline", "btn", async () => { await invoke("transfer_decline", { id: r.id }).catch(() => {}); drop(); });
  send.disabled = true;
  input.oninput = () => { send.disabled = digits().length !== 8; };
  input.onkeydown = (e) => { if (e.key === "Enter" && !send.disabled) send.click(); };
  c.replaceChildren(`${r.from_name} wants a copy of your secrets. Type the code it shows. `, input, send, decline);
  if (err) c.append(text("span", "error", ` ${err}`));
  if (!c.parentNode) transferEl.append(c);
}
async function pollTransfers() {
  let list: TReq[] = [];
  try {
    if ((await invoke<Acct>("account_state")).signed_in) list = await invoke<TReq[]>("transfer_requests");
  } catch { /* offline or service down: try again in 5 s */ }
  for (const [id, c] of tCards) if (!tBusy.has(id) && !list.some((r) => r.id === id) && !c.textContent!.startsWith("Sent")) { tCards.delete(id); c.remove(); }
  for (const r of list) if (!tCards.has(r.id)) tCard(r);
}
pollTransfers();
setInterval(pollTransfers, 5000);

// SPEC 10.6: recovery kit and backup files. The 24 words exist only in kitWords (and the print block) while the setup modal shows them.
type Backup = { recovery: { kit_id: string; created: number } | null; folder: string | null; last: { generation: number; kit_id: string; at: number; file: string } | null; error: string | null; same_disk: boolean };
const KEEP_APART = "Anyone with these 24 words and a backup file can open your secrets. Keep them apart.";
const NO_RECOVER = "Plexar cannot recover them for you.";
const SAME_DISK = "A copy on this disk does not help if this PC dies. Pick a USB stick, another PC or a cloud-synced folder.";
let backup: Backup | null = null, backupRaw = "";
const backupNoteEl = el("div");
phoneNoteEl.after(backupNoteEl);
const fileName = (p: string) => p.split(/[\\/]/).pop() || p;

// Same keys as the update dialog: Escape closes, Tab stays inside. Capture phase, so the sheet handler never sees it.
function dialogKeys(m: HTMLElement, close: () => void) {
  document.addEventListener("keydown", (e) => {
    if (m.hidden) return;
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
    else if (e.key === "Tab") {
      const f = Array.from(m.querySelectorAll<HTMLElement>("button, input, textarea")).filter((x) => !(x as HTMLButtonElement).disabled && x.offsetParent);
      const first = f[0], last = f[f.length - 1];
      if (!first || (e.shiftKey ? document.activeElement === first : document.activeElement === last) || !m.contains(document.activeElement)) {
        e.preventDefault();
        (e.shiftKey ? last : first)?.focus();
      }
    }
  }, true);
}
const noAssist = (i: HTMLInputElement | HTMLTextAreaElement) => { i.autocomplete = "off"; i.spellcheck = false; i.setAttribute("autocapitalize", "off"); i.setAttribute("autocorrect", "off"); };

async function loadBackup() {
  let b: Backup;
  try { b = await invoke<Backup>("backup_state"); } catch { return; } // service down: the service banner says so
  await loadAccount();
  const raw = JSON.stringify([b, acct.signed_in]) + items.length;
  if (raw === backupRaw) return; // keep buttons stable between polls
  backupRaw = raw;
  backup = b;
  renderStart();
  renderBackup();
  const why = !b.recovery ? "Your secrets have no backup yet. Set up recovery so you can get them back if this PC is lost. "
    : b.folder && b.error ? `The last backup failed: ${plain(b.error)} `
    : !b.folder ? "Backups have no folder yet. Choose where they go. " : "";
  backupNoteEl.replaceChildren(...(why && items.length ? [(() => {
    const n = banner(why);
    n.classList.add("dup");
    n.append(btn("Open Backup", "btn", () => go("backup")));
    return n;
  })()] : []));
}
setInterval(() => { if (!document.hidden) loadBackup(); }, 10000);

async function chooseFolder() {
  try {
    if (!(await invoke<string | null>("backup_choose_folder"))) return false;
    await invoke("backup_now");
    toast("Backup written");
    return true;
  } catch (e) { toast(plain(e), 10000); return false; }
  finally { backupRaw = ""; loadBackup(); }
}

function renderBackup() {
  const b = backup;
  if (!b) return;
  const out: HTMLElement[] = [];
  const local = el("div", "sect");
  local.append(text("h3", "", "On this computer"));
  if (!b.recovery) {
    local.append(
      text("p", "", "A recovery kit gets your secrets back if this PC is lost or broken. You get 24 words to keep on paper. Plexar saves backup files to a folder you choose."),
      text("p", "hint", KEEP_APART), text("p", "hint", NO_RECOVER),
      btn("Set up recovery", "btn primary", openKit));
    out.push(local);
  } else {
    local.append(text("p", "", b.last ? `Last backup: ${whenText(b.last.at)}` : "No backup written yet."),
      text("p", "", b.folder ? `Folder: ${b.folder}` : "No folder chosen yet."));
    if (b.error) local.append(text("p", "error", `The last backup failed: ${plain(b.error)}`));
    if (b.same_disk) local.append(text("p", "hint", SAME_DISK));
    local.append(text("p", "hint", "A new kit does not cancel backup files already written: they still open with the old words."));
    const row = el("div", "row-actions");
    const now = btn("Back up now", "btn primary", async () => {
      try { await invoke("backup_now"); toast("Backup written"); } catch (e) { toast(plain(e), 10000); }
      backupRaw = ""; loadBackup();
    });
    now.disabled = !b.folder;
    row.append(now, btn(b.folder ? "Change folder" : "Choose folder", "btn", chooseFolder),
      btn("Check a backup", "btn", openBackupSheet), btn("Restore from a backup", "btn", openBackupSheet), btn("Make a new kit", "btn", openKit));
    local.append(row);
    out.push(local);
  }
  $("backup-body").replaceChildren(...out);
}

const kitModal = $("kit-modal"), kitBody = $("kit-body"), kitActions = $("kit-actions"), kitErr = $("kit-error"), kitTitle = $("kit-title"), kitPrint = $("kit-print");
let kitWords: string[] | null = null, kitFocus: HTMLElement | null = null;
const wordList = (w: string[]) => { const ol = el("ol", "words"); ol.append(...w.map((x) => text("li", "", x))); return ol; };
function dropWords() { kitWords = null; kitBody.replaceChildren(); kitPrint.replaceChildren(); }
function kitStep(title: string, nodes: HTMLElement[], buttons: HTMLElement[], focus?: HTMLElement) {
  kitErr.textContent = "";
  kitTitle.textContent = title;
  kitBody.replaceChildren(...nodes);
  kitActions.replaceChildren(...buttons);
  (focus ?? kitTitle).focus();
}
function closeKit() {
  if (kitWords) toast("Your words were not saved. Start again when you are ready.", 8000);
  dropWords();
  kitModal.hidden = true;
  kitFocus?.focus();
  backupRaw = ""; loadBackup();
}
dialogKeys(kitModal, closeKit);
function openKit() {
  kitFocus = document.activeElement as HTMLElement;
  kitModal.hidden = false;
  const start = hello(btn("Start", "btn primary", async () => {
    start.disabled = true;
    let r: { kit_id: string; words: string[] };
    try { r = await invoke("recovery_create"); }
    catch (e) { kitErr.textContent = plain(e); start.disabled = false; return; }
    kitWords = r.words;
    kitStep2(r.kit_id);
  }));
  kitStep("Set up recovery", [
    text("p", "", "You will get 24 words. Write them on paper and keep the paper safe."),
    text("p", "", KEEP_APART), text("p", "", NO_RECOVER),
    text("p", "hint", "Windows will ask you to confirm it is you. A kit you already have stays in force until you finish."),
  ], [btn("Cancel", "btn", closeKit), start]);
}
function kitStep2(kitId: string) {
  const words = kitWords!;
  kitPrint.replaceChildren(text("h1", "", "Plexar Vault recovery kit"), text("p", "", new Date().toLocaleDateString()),
    text("p", "", `Kit ${kitId.slice(0, 8)}`), wordList(words), text("p", "", KEEP_APART), text("p", "", NO_RECOVER));
  const next = btn("I have written them down", "btn primary", () => kitStep3(kitId));
  kitStep("Write down your 24 words", [wordList(words), text("p", "", KEEP_APART), text("p", "", NO_RECOVER)],
    [btn("Print", "btn", () => window.print()), btn("Copy words", "btn", () => copyWords(words)), next], next);
}
// Clipboard is a weaker place than paper: clear it after 60 s if it still holds the words.
async function copyWords(words: string[]) {
  const t = words.join(" ");
  await navigator.clipboard.writeText(t);
  toast("Words copied. The clipboard clears in 60 seconds. Paste them somewhere only you can open, not next to the backup files.", 8000);
  setTimeout(async () => { try { if (await navigator.clipboard.readText() === t) await navigator.clipboard.writeText(""); } catch {} }, 60_000);
}
function kitStep3(kitId: string) {
  const words = kitWords!;
  const pos = new Set<number>();
  while (pos.size < 3) pos.add(crypto.getRandomValues(new Uint32Array(1))[0] % 24);
  const ask = [...pos].sort((a, b) => a - b);
  const inputs = ask.map((p) => {
    const i = el("input");
    i.setAttribute("aria-label", `Word number ${p + 1}`);
    noAssist(i);
    const l = el("label", "field");
    l.append(`Word number ${p + 1}`, i);
    return { p, i, l };
  });
  const check = async () => {
    const bad = inputs.find(({ p, i }) => i.value.trim().toLowerCase() !== words[p].toLowerCase());
    if (bad) { kitErr.textContent = `Word ${bad.p + 1} is not right. Check it, or go back to the words.`; bad.i.focus(); return; }
    try { await invoke("recovery_confirm", { kitId }); }
    catch (e) { kitErr.textContent = plain(e); return; }
    dropWords();
    kitStep4();
  };
  inputs.forEach(({ i }) => { i.onkeydown = (e) => { if (e.key === "Enter") check(); }; });
  kitStep("Check your words", [text("p", "", "Type these words from your paper."), ...inputs.map((x) => x.l)],
    [btn("Back to the words", "btn", () => kitStep2(kitId)), btn("Check", "btn primary", check)], inputs[0].i);
}
function kitStep4() {
  kitStep("Choose where backups go", [
    text("p", "", "Your recovery kit is ready. Now choose a folder: Plexar writes a backup file there and keeps it up to date."),
    text("p", "hint", "Plexar never picks a folder for you."),
  ], [btn("Not now", "btn", closeKit), btn("Choose folder", "btn primary", async () => {
    if (!(await chooseFolder())) return;
    const st = await invoke<Backup>("backup_state").catch(() => null);
    const done = btn("Done", "btn primary", closeKit);
    kitStep("Backup done", [text("p", "", "Your first backup is written."), ...(st?.same_disk ? [text("p", "hint", SAME_DISK)] : [])], [done], done);
  })]);
}

// Check and Restore share one sheet. The words are cleared on close and on success.
const bkModal = $("bk-modal"), bkWords = $<HTMLTextAreaElement>("bk-words"), bkResult = $("bk-result"), bkErr = $("bk-error");
let bkPath = "", bkChecked = false, bkFocus: HTMLElement | null = null;
const bkBtn = (id: string) => $<HTMLButtonElement>(id);
const bkShow = (confirm: boolean) => {
  $("bk-main").hidden = confirm; $("bk-confirm").hidden = !confirm;
  bkBtn("bk-close").hidden = confirm; bkBtn("bk-check").hidden = confirm;
  bkBtn("bk-restore").hidden = confirm || !bkChecked;
  bkBtn("bk-back").hidden = !confirm; bkBtn("bk-go").hidden = !confirm;
  bkErr.textContent = "";
};
const bkStale = () => { bkChecked = false; bkResult.replaceChildren(); bkBtn("bk-restore").hidden = true; };
const namesList = (label: string, n: string[]) => [text("p", "", `${label} (${n.length})`), ...(n.length ? [(() => { const u = el("ul"); u.append(...n.map((x) => text("li", "", x))); return u; })()] : [])];
function openBackupSheet() {
  bkFocus = document.activeElement as HTMLElement;
  bkPath = ""; bkWords.value = ""; $("bk-file").textContent = "No file chosen";
  noAssist(bkWords);
  bkStale(); bkShow(false);
  bkModal.hidden = false;
  $("bk-title").focus();
}
function closeBackupSheet() {
  bkWords.value = ""; bkPath = ""; bkStale();
  bkModal.hidden = true;
  bkFocus?.focus();
}
dialogKeys(bkModal, closeBackupSheet);
bkBtn("bk-close").onclick = closeBackupSheet;
bkBtn("bk-choose").onclick = async () => {
  try { const p = await invoke<string | null>("backup_choose_file"); if (p) { bkPath = p; $("bk-file").textContent = fileName(p); bkStale(); } }
  catch (e) { bkErr.textContent = plain(e); }
};
bkWords.oninput = bkStale;
bkBtn("bk-check").onclick = async () => {
  bkErr.textContent = "";
  if (!bkPath) { bkErr.textContent = "Choose a backup file first."; return; }
  if (!bkWords.value.trim()) { bkErr.textContent = "Type or paste your 24 recovery words."; bkWords.focus(); return; }
  try {
    const r = await invoke<{ machine: string; at: number; secrets: string[]; actions: string[] }>("backup_check", { path: bkPath, words: bkWords.value });
    bkResult.replaceChildren(text("p", "", `From ${r.machine}, ${new Date(r.at * 1000).toLocaleDateString()}.`), ...namesList("Secrets", r.secrets), ...namesList("Actions", r.actions));
    bkChecked = true; bkBtn("bk-restore").hidden = false;
  } catch (e) { bkStale(); bkErr.textContent = plain(e); }
};
bkBtn("bk-restore").onclick = () => bkShow(true);
bkBtn("bk-back").onclick = () => bkShow(false);
hello(bkBtn("bk-go")).onclick = async () => {
  try {
    const r = await invoke<{ added_secrets: number; added_actions: number; skipped: string[] }>("backup_restore", { path: bkPath, words: bkWords.value });
    bkWords.value = ""; bkPath = ""; $("bk-file").textContent = "No file chosen";
    bkShow(false); bkStale();
    bkBtn("bk-check").hidden = true;
    bkResult.replaceChildren(text("p", "", `Added ${r.added_secrets} secret${r.added_secrets === 1 ? "" : "s"} and ${r.added_actions} action${r.added_actions === 1 ? "" : "s"}.`),
      ...(r.skipped.length ? namesList("Skipped (already there, or not valid)", r.skipped) : []));
    bkBtn("bk-close").focus();
    refresh();
  } catch (e) { bkShow(false); bkErr.textContent = plain(e); }
};

// Deep links (screenshots, docs): #account-in (mock only) #actions #settings #how #history #backup #backup-new #add #add-action
function route() {
  const h = location.hash.slice(1);
  if (h === "actions" || h === "ai" || h === "keys" || h === "settings" || h === "how" || h === "history" || h === "backup") go(h);
  if (h === "backup-new") go("backup");
  if (h === "account-in") go("settings");
  if (h === "add") openSheet();
  if (h === "add-action") { go("actions"); openActionSheet(); }
}
window.addEventListener("hashchange", route);
// Self-update (SPEC §11). Nothing is shown when the updater is absent or not configured (update_check gives null).
type Avail = { version: string; date?: string; notes_md: string };
const modal = $("update-modal"), uStatus = $("update-status"), uBar = $("update-bar"), uActions = $("update-actions");
const uDot = $("update-dot"), uNow = $("update-now");
let avail: Avail | null = null, shownVersion = "", updating = false, uFocus: HTMLElement | null = null;
const syncUpdate = () => { uDot.hidden = uNow.hidden = !avail; if (avail) uNow.textContent = `Update to ${avail.version}`; };
uNow.onclick = () => avail && openUpdate(avail);

// Tiny markdown subset to DOM nodes: headings, "-"/"*" bullets, **bold**, `code`, paragraphs. Only textContent, never HTML.
function inline(parent: HTMLElement, s: string) {
  for (const p of s.split(/(\*\*[^*]+\*\*|`[^`]+`)/)) {
    if (p.startsWith("**") && p.length > 4) parent.append(text("strong", "", p.slice(2, -2)));
    else if (p.startsWith("`") && p.length > 2) parent.append(text("code", "", p.slice(1, -1)));
    else if (p) parent.append(p);
  }
}
function notesNodes(md: string) {
  const out: HTMLElement[] = [];
  let ul: HTMLElement | null = null;
  for (const line of md.split(/\r?\n/)) {
    const li = /^\s*[-*]\s+(.*)/.exec(line), hd = /^#{1,6}\s+(.*)/.exec(line);
    if (li) { if (!ul) out.push(ul = el("ul")); const i = el("li"); inline(i, li[1]); ul.append(i); continue; }
    ul = null;
    if (hd) { const e = el("h3"); inline(e, hd[1]); out.push(e); }
    else if (line.trim()) { const e = el("p"); inline(e, line.trim()); out.push(e); }
  }
  return out;
}
function closeUpdate() {
  modal.hidden = true;
  uFocus?.focus();
}
function updateButtons(...b: HTMLElement[]) { uActions.replaceChildren(...b); b[0]?.focus(); }
function openUpdate(a: Avail) {
  uFocus = document.activeElement as HTMLElement;
  $("update-title").textContent = `Plexar Vault ${a.version} is ready`;
  $("update-date").textContent = a.date ? `Released ${a.date}` : "";
  $("update-notes").replaceChildren(...notesNodes(a.notes_md));
  uStatus.textContent = "";
  uBar.hidden = true;
  modal.hidden = false;
  updateButtons(btn("Install now", "btn primary", () => installUpdate(a)), btn("Remind me later", "btn", closeUpdate));
}
async function installUpdate(a: Avail) {
  updating = true;
  uBar.hidden = false;
  uStatus.textContent = "Downloading and checking…";
  uActions.replaceChildren();
  const t = window.setTimeout(() => (uStatus.textContent = "Installing…"), 8000); // one call, no progress frames
  try { await invoke("update_install", { version: a.version }); uStatus.textContent = "Updated. Restarting…"; }
  catch (e) {
    uBar.hidden = true;
    uStatus.textContent = `The update did not install: ${plain(e)}`;
    updating = false;
    updateButtons(btn("Try again", "btn primary", () => installUpdate(a)), btn("Close", "btn", closeUpdate));
  }
  clearTimeout(t);
}
// Escape = Remind me later; Tab stays inside the dialog. Capture phase so the sheet handler below never sees it.
document.addEventListener("keydown", (e) => {
  if (modal.hidden) return;
  if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); if (!updating) closeUpdate(); }
  else if (e.key === "Tab") {
    const f = Array.from(modal.querySelectorAll<HTMLButtonElement>("button")).filter((x) => !x.disabled);
    const first = f[0], last = f[f.length - 1];
    if (!first || (e.shiftKey ? document.activeElement === first : document.activeElement === last) || !modal.contains(document.activeElement)) {
      e.preventDefault();
      (e.shiftKey ? last : first)?.focus();
    }
  }
}, true);
async function checkUpdate(manual = false) {
  const r = await invoke<{ current: string; available?: Avail } | null>("update_check").catch((e) => { if (manual) toast(plain(e), 10000); return null; });
  avail = r?.available ?? null;
  syncUpdate();
  if (manual) $("update-result").textContent = !r ? "Updates are not set up on this computer." : avail ? `Version ${avail.version} is available.` : `You are up to date (${r.current}).`;
  // once per app start (a manual check always reopens it); never over an install in progress
  if (avail && !updating && (manual || avail.version !== shownVersion)) { shownVersion = avail.version; openUpdate(avail); }
  return r;
}
$("update-check").onclick = () => checkUpdate(true);
// null = pipe not ready yet (service still starting, or busy): try once more
checkUpdate().then((r) => { if (!r) setTimeout(() => checkUpdate(), 10000); });
setInterval(() => checkUpdate(), 6 * 3600 * 1000);

checkService();
refresh().then(() => { route(); requestAnimationFrame(() => root.classList.remove("preload")); });
