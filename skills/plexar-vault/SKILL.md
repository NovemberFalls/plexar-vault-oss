---
name: plexar-vault
description: Move a project's keys into Plexar Vault and teach its AI sessions to use them. Finds secret names in the current repo (never values), asks the user to approve an import, and writes PLEXAR-VAULT.md so later sessions know the rules and tools. Use when the user says "use the vault", "push keys to the vault", "set up Plexar Vault here", or when a project needs a secret.
---

# Plexar Vault for this project

Plexar Vault keeps secrets on the user's Windows PC. You work with secret **names**. You never see a value, and the user approves every change. That is the design, not an obstacle: do not look for a way round it.

## Rules
- Never open, print, grep or quote a file that holds secrets (`.env`, `secrets.json`, `*.token`, `*.key`). Use the scanner below: it prints names only.
- Never ask the user to paste a secret into the chat. New secrets go in through **Add secret** in the app.
- Never delete or change a source file. Dev servers may still need it, and it may be the only other copy.
- Do not copy a secret into another file to make an import fit.

## Steps
1. **Check the connection.** Call `list_secrets` on the `plexar-vault` MCP server. If it or `propose_import` is missing, ask the user to open Plexar Vault → AI tools and connect this client, then reconnect (`/mcp` in Claude Code) or restart the session. Stop here until it works.
2. **Find the names.** Run from the project root:
   `powershell -NoProfile -ExecutionPolicy Bypass -File "<this skill's folder>/scan.ps1" -Path .`
   It lists each file, the secret-like names in it and warnings. It never prints a value.
3. **Choose names.** `<PROJECT>_<WHAT>`: capitals and digits joined by single underscores, at most 64 characters, e.g. `STUDIO_GOOGLE_CLIENT_SECRET`. The vault refuses anything else. Use the prefix this project already has in `list_secrets`. If a name exists there, the import would **replace** it: pick another name or ask.
   Skip settings that are not secret (ports, public URLs, client IDs), placeholders, and anything marked PUBLIC.
4. **Propose.** One `propose_import {file, items: [{from, to, kind}], reason}` per file, with an absolute path.
   - `from`: the variable name in a KEY=value file; `/path/to/field` in a JSON file; `*` for a file that is just one key. The last two need Plexar Vault 0.2.4 or later.
   - `kind` is only a label: `api_key` (keys made on a provider's site, including "API tokens"), `access_token` (short-lived), `service_token` (signing and encryption keys, machine passwords), `database_url`, `ssh_key`, `login`.
   - One missing name fails the whole request. Values over several lines and values with an inline `# comment` do not import correctly from a .env: leave them out and tell the user.
5. **Ask the user to approve** in Plexar Vault, then check `import_status`. Never repeat a denied request without asking.
6. **Write `PLEXAR-VAULT.md`** in the project root from `PLEXAR-VAULT.template.md` in this skill's folder: fill in the project, prefix, names and where each is used. Names only. If it exists, update it. In a public repo, ask first: the names are not secret, but they show which services the project uses.
7. **Point to it.** If the project has `CLAUDE.md` or `AGENTS.md`, add one line: `Secrets: read PLEXAR-VAULT.md before using any key.` Do not create those files just for this.
8. **Check git.** For each source file run `git check-ignore <file>` and `git ls-files --error-unmatch <file>`. If one is tracked, tell the user plainly: the key is in the git history and should be replaced at the provider.
9. **Report:** what was imported, what was left out and why, and that the source files are untouched.
