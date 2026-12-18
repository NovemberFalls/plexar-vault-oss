// "How it works". Card 3 is an illustrative example, not a recorded session; nothing below is a live value.

const esc = (t: string) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;");
const code = (t: string) => `<pre class="code">${t}</pre>`;
const ex = (rows: [string, string][]) =>
  `<div class="exchange">${rows.map(([tag, body]) => `<div class="ex-row"><span class="ex-tag">${tag}</span>${code(body)}</div>`).join("")}</div>`;

export function howItWorks(mcpPath: string): string {
  const config = esc(JSON.stringify({ mcpServers: { "plexar-vault": { command: mcpPath } } }, null, 2));
  return `
  <article class="step">
    <div class="step-head"><span class="step-num">1</span><h3>Store the secret here</h3></div>
    <p>Add it with <b>Add secret</b>, or bring older secrets over with <b>Import from old vault</b>. Your files keep a reference, never the value.</p>
    ${code(`<span class="c"># before</span>\nSTRIPE_KEY=sk_live_…\n\n<span class="c"># after</span>\nSTRIPE_KEY=pvault://STRIPE_KEY`)}
  </article>

  <article class="step">
    <div class="step-head"><span class="step-num">2</span><h3>Connect your agent</h3></div>
    <p>Any MCP client works: Claude Code, Cursor, Codex. Add the server to its config.</p>
    ${code(config)}
    <p>For Claude Code, also install the guard hook so agents cannot read <code>.env</code> files directly.</p>
  </article>

  <article class="step wide">
    <div class="step-head"><span class="step-num">3</span><h3>What the agent sees</h3></div>
    <p>An example exchange. The agent picks an action by name and gets the result; it never sees the key or chooses where it goes.</p>
    ${ex([
      ["agent", `tools/call  list_actions {}`],
      ["vault", `[{"name":"GITHUB_USER","description":"Read GitHub account details",\n  "kind":"http","summary":"GET https://api.github.com/*","secrets":["GITHUB_TOKEN"]}]`],
      ["agent", `tools/call  run_action {"name":"GITHUB_USER","path":"/user"}`],
      ["vault", esc(`{"status":200,"stdout":"{\\"login\\":\\"…\\"}"}`)],
    ])}
  </article>

  <article class="step wide warn">
    <div class="step-head"><span class="step-num">4</span><h3>Why it can't leak</h3></div>
    <p>Agents never choose the code that runs or the address that receives the key: you set both when you create the action. Redirects are refused, and output is masked as a backup.</p>
    <p>What it does not stop: an agent running as you can read this app's memory while a value is being copied, and the clipboard during the 30 seconds before it clears.</p>
    <p>If the agent runs elevated (Administrator without a UAC prompt), none of this holds.</p>
    <p>Command actions run as the service account, so they do not see your own git or npm credentials.</p>
  </article>

  <article class="step wide">
    <div class="step-head"><span class="step-num">5</span><h3>Where your keys live</h3></div>
    <p>The vault belongs to the Plexar Vault Windows service, which runs under its own service account, not as you. Its key is protected with Windows DPAPI for that account, so your agents' shells cannot open the vault file or a keychain entry.</p>
    <p>Reading lists and running actions needs no approval. Removing a secret or action, Copy value, Import from old vault and each new action ask for Windows Hello every time. Adding new secrets asks once; after you approve, this app may add more new secrets for 5 minutes without asking again, and no other program can use that approval. Adding never replaces an existing secret: remove it first.</p>
    <p>Any program running as you can ask Windows Hello to approve something. Approve a Hello prompt only right after you clicked something in Plexar Vault.</p>
  </article>

  <article class="step wide">
    <div class="step-head"><span class="step-num">6</span><h3>History</h3></div>
    <p>Dec 13 test: the old run-any-command tool leaked a reversed and a spaced copy of a test key. That tool is gone.</p>
  </article>`;
}
