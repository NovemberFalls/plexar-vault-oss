// Claude Code PreToolUse guard: blocks tools from reading env dumps / secret files (SPEC §4).
import { readFileSync } from "node:fs";

export type Verdict = { block: boolean; reason?: string };
type Input = { tool_name?: string; tool_input?: Record<string, unknown> };

const SAFE = /^\.env\.(example|sample|template)$/i;
const SENSITIVE = [/^\.env(\..+)?$/i, /\.pem$/i, /^id_rsa/i, /^id_ed25519/i, /^vault\.bin$/i];
const PROBES = [".env", ".env.local", "a.pem", "id_rsa", "id_ed25519", "vault.bin"];
const READERS = new Set(["cat", "type", "more", "less", "head", "tail", "get-content", "gc", "sed", "awk", "grep", "rg", "findstr"]);

// Agent's own shell reaching the vault or OS keychain directly (SPEC §6.4). Bare `plexar-vault` is the repo name, so require an app-data parent.
const VAULT_DIR = /(appdata|xdg\w*|\.local[\\/]share)[^\s"'`]*[\\/]plexar-vault(?![\w-])/i;
const CMD_HIT: [RegExp, string][] = [
  [VAULT_DIR, "vault directory"],
  [/vault\.bin/i, "vault file"],
  [/\b(import|from)\s+keyring\b|require\(\s*["'`][^"'`]*keyring/i, "keyring access"],
  [/win32cred|CredRead|Get-StoredCredential|PasswordVault|security\s+find-generic-password|secret-tool\s+lookup/i, "OS keychain read"],
];

// Lowercased with quotes/backticks/+ removed, so 'k'+'eyring' still matches (speed bump, SPEC §6.4). Whitespace kept: "password vault" is prose.
const norm = (s: string) => s.toLowerCase().replace(/["'`+]/g, "");
const nows = (s: string) => s.replace(/\s/g, "");
const COMMON = ["vault.bin", "credread", "credenumerate", "win32cred", "get-storedcredential", "securityfind-generic-password", "secret-toollookup"];
// Written content: API-call shapes only, so Cargo.toml `keyring = "3"` or a README naming plexar-vault passes.
const CONTENT = ["keyring.get_password", "keyring::entry", "get_password(", "credreadw", "credread(", "credenumerate", "win32cred", "get-storedcredential"];
const VAULT_READ = /\b(open|readallbytes|readfile\w*|fs::read\w*|read_to_end)\s*\([^\n]{0,40}vault\.bin|\b(get-content|cat|gc|xxd)\s+[^\n|;]{0,40}vault\.bin/;
const KEYRING_CMD = /(import|from)keyring|require\(keyring/;
const CLIPBOARD = /\b(get-clipboard|gcb|pbpaste|wl-paste)\b|pyperclip\.paste|windows\.forms\.clipboard|\bgettext\s*\(|\bx(clip|sel)\b[^;&|\n]*\s-(o|ob|bo|-output)\b/;
const B64 = /[A-Za-z0-9+/]{24,}={0,2}/g;
// Each run decoded at all 3 alignments: the run may start mid-quantum inside a longer blob.
const decoded = (c: string) => (c.match(B64) ?? []).flatMap((r) => [0, 1, 2].map((o) => Buffer.from(r.slice(o), "base64").toString("latin1")));
const contentHit = (c: string) => [c, ...decoded(c)].some((x) => { const n = norm(x); const w = nows(n); return CONTENT.some((m) => w.includes(m)) || n.includes("passwordvault") || VAULT_READ.test(n) || VAULT_DIR.test(x); });
const BAD_HOST = ["localhost", "127.0.0.1", "[::1]", "0.0.0.0", "[::ffff:7f00:1]", "169.254.169.254"];
const urlHit = (u: string) => { try { const x = new URL(u); const h = x.hostname.replace(/\.$/, ""); return x.protocol === "file:" || BAD_HOST.includes(h) || h.endsWith(".localhost"); } catch { return false; } };

const base = (p: string) => p.replace(/[\\/]+$/, "").split(/[\\/]/).pop() ?? "";
const isSensitive = (name: string) => !SAFE.test(name) && SENSITIVE.some((r) => r.test(name));

function pathHit(p: string): boolean {
  const name = base(p);
  if (!/[*?]/.test(name)) return isSensitive(name);
  const re = new RegExp("^" + name.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$", "i");
  // a glob that also matches an ordinary file (e.g. `*`) is not aimed at secrets
  return !re.test("a.txt") && PROBES.some((c) => re.test(c));
}

function segmentHit(seg: string): string | undefined {
  const t = seg.trim().replace(/["'`]/g, "").split(/\s+/).filter(Boolean);
  if (!t.length) return;
  const cmd = base(t[0]).toLowerCase().replace(/\.exe$/, "");
  const args = t.slice(1);
  if (cmd === "printenv") return "printenv dumps the environment";
  if (cmd === "env" && !args.some((a) => !a.startsWith("-"))) return "env dumps the environment";
  if (cmd === "set" && !args.length) return "set dumps the environment";
  if (["gci", "dir", "ls", "get-childitem"].includes(cmd) && args.some((a) => /^env:[\\/]?$/i.test(a))) return "env: drive listing";
  if (/\$env:(?![\w{])/i.test(seg)) return "whole-environment dump";
  if (cmd === "cmdkey" && args.some((a) => /^\/list/i.test(a))) return "cmdkey /list";
  if (cmd === "keyring" && args[0]?.toLowerCase() === "get") return "keyring get";
  if (READERS.has(cmd) && args.some(pathHit)) return "reads a secret file";
}

export function check(input: Input): Verdict {
  const ti = input.tool_input ?? {};
  const s = (k: string) => (typeof ti[k] === "string" ? (ti[k] as string) : "");
  let why: string | undefined;
  switch (input.tool_name) {
    case "Bash":
    case "PowerShell":
      for (const [re, w] of CMD_HIT) if (re.test(s("command"))) why = w;
      if (!why) { const n = norm(s("command")), w = nows(n); if (CLIPBOARD.test(n)) why = "clipboard read"; else if (COMMON.some((m) => w.includes(m)) || n.includes("passwordvault") || KEYRING_CMD.test(w) || VAULT_DIR.test(n)) why = "vault/keychain access"; }
      if (!why) for (const seg of s("command").split(/&&|\|\||[;|&\n]/)) if ((why = segmentHit(seg))) break;
      break;
    case "Read": case "Edit": case "Write": case "MultiEdit": case "NotebookEdit": {
      const p = s("file_path") || s("notebook_path");
      const edits = Array.isArray(ti.edits) ? (ti.edits as { new_string?: unknown }[]).map((e) => e?.new_string) : [];
      if (pathHit(p)) why = "secret file";
      else if (VAULT_DIR.test(p)) why = "vault directory";
      else if (input.tool_name !== "Read" && [s("content"), s("new_string"), s("new_source"), ...edits].some((c) => typeof c === "string" && contentHit(c))) why = "vault/keychain reference in written content";
      break;
    }
    case "WebFetch":
      if (urlHit(s("url"))) why = "local or file URL";
      break;
    case "Grep": case "Glob":
      if ([s("path"), s("glob"), s("pattern")].some((p) => p && (input.tool_name === "Glob" || p !== s("pattern")) && pathHit(p))) why = "secret file";
      else if ([s("path"), s("glob"), input.tool_name === "Glob" ? s("pattern") : ""].some((p) => VAULT_DIR.test(p))) why = "vault directory";
      break;
  }
  return why ? { block: true, reason: `plexar-vault guard: blocked (${why}); use pvault action/import instead` } : { block: false };
}

if (import.meta.main) {
  // Unparsable stdin fails open: a broken hook must not brick the agent.
  let input: Input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    console.error("plexar-vault guard: unparsable stdin, allowing");
    process.exit(0);
  }
  const v = check(input);
  if (v.block) {
    console.error(v.reason);
    process.exit(2);
  }
}
