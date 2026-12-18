# Plexar Vault

A local secrets vault for AI agents on Windows. Agents work with secret **names** and pre-approved **actions**, never values. A person approves every change with Windows Hello or a paired phone.

> Early alpha. Windows only. Install needs administrator rights.

![Secrets](docs/images/secrets.png)

## Why

Coding agents need API keys to deploy, call APIs and sign builds. Handing them a `.env` puts every key into the model's context, its logs and whatever it runs. Plexar Vault keeps the values in a Windows service the agent cannot read:

- **Names, not values.** An agent sees `pvault://STRIPE_SECRET_KEY`, never the key.
- **Actions, not raw access.** Agents pick an action you set up ("refund a Stripe charge", "deploy a preview"). The vault fills in the key and returns the result, with secret values scrubbed from the output.
- **You approve.** Adding, changing or copying a secret, and any action you mark, waits for Windows Hello or your phone. The phone shows which program asked and why.
- **Agents can suggest, not decide.** An agent can propose an import or a new action; it only takes effect once you approve it.
- **Local first.** Secrets stay on your PC, encrypted with a key held by Windows. Backups are files you keep, opened with 24 recovery words. No cloud copy.

| Actions | AI suggests, you approve |
|---|---|
| ![Actions](docs/images/actions.png) | ![History](docs/images/history.png) |
| **AI tools** | **Backup** |
| ![AI tools](docs/images/ai.png) | ![Backup](docs/images/backup.png) |

## How it fits together

| Part | Folder | What it does |
|---|---|---|
| Service | `crates/vault-service` | Windows service that holds the vault and checks every request |
| Core | `crates/vault-core` | Encrypted store, actions, output scrubbing, recovery |
| MCP server | `crates/vault-mcp` | Connects Claude Code and other MCP clients (`list_secrets`, `run_action`, `propose_import`, ...) |
| CLI | `crates/vault-cli` | `pvault` command line |
| Updater | `crates/vault-updater` | Installs updates only if their list is signed with the release key |
| Desktop app | `apps/desktop` | Tauri app: manage secrets, approve requests, backups |
| Phone relay | `relay` | Cloudflare Worker that passes signed approval messages between PC and phone; it cannot forge them |
| Accounts | `accounts` | Optional Cloudflare Worker for sign-in and the list of your computers; it stores no secrets or backups |
| Claude hook | `hooks/claude` | Guard that stops an agent from reading secret files directly |
| Claude skill | `skills/plexar-vault` | Moves a project's keys into the vault by name and writes rules for later sessions |

## Build and test

Needs Rust (stable), Node 20+ and Microsoft Edge (for the UI tests).

```powershell
.\scripts\check.ps1          # every Rust, TypeScript and UI test; must end with ALL CHECKS PASSED
.\scripts\build-installer.ps1  # builds the NSIS installer
```

`cd apps/desktop; npx vite` serves the app in a browser with mock data. Tests never touch an installed vault.

The relay and accounts workers deploy to your own Cloudflare account (`wrangler.toml` in each folder). The updater trusts the public key in `crates/vault-updater/release.pub`: replace it with your own if you ship builds.

## Known limits

- Any program running as you can raise a Windows Hello prompt that names no app. Pair a phone, which shows who asks.
- "Copy value" leaves the value on the clipboard for 30 seconds.
- An attacker with administrator rights defeats everything.
- A session name on a request is the calling program's own claim.

## Security

Please report vulnerabilities privately through GitHub's "Report a vulnerability" on this repository, not as a public issue.

## License

[GNU Affero General Public License v3.0](LICENSE). If you run a modified version as a network service, you must publish your changes.
