# Secrets in this project: Plexar Vault

This project's keys are in Plexar Vault on the owner's PC. Work with names, never values.

- **Project prefix:** `<PREFIX>_`

| Vault name | What it is for | Where the code reads it |
|---|---|---|
| `<PREFIX>_EXAMPLE_KEY` | what it unlocks | `EXAMPLE_KEY` in `.env` |

## Using a key (MCP server `plexar-vault`)
1. `list_secrets` and `list_actions` show what exists.
2. `run_action {name, path?, query?, body?}` runs an action the owner approved. The vault fills in the key; you get the result with secrets removed.
3. No action fits? `propose_action {action, reason}`, ask the owner to approve it in Plexar Vault, then check `proposal_status`.
   - **HTTP:** a fixed `https` address, one header with `{secret}`, and the fields you may read back.
   - **Command:** a program with fixed arguments and `env: {"VAR": "VAULT_NAME"}`. It must finish within 2 minutes. Use absolute paths and a working folder AI sessions cannot edit. It runs as the vault's own Windows account.
   - Set `ask_phone: true` for anything that publishes, deletes, pays or touches production.
4. `get_public_key` gives the public half of a signing key made in the vault.

## Adding or changing a key
- One key: ask the owner to use **Add secret** in the app. Never ask for a value in chat.
- A file of keys: `propose_import`, then `import_status`. Names follow `<PREFIX>_<WHAT>`: capitals, digits and single underscores.
- Update the table above.

## Limits
- The vault never returns a value, and it cannot start a dev server or anything that keeps running. Local development still reads its own `.env`. Do not delete or print that file.
- A denied request is an answer. Ask the owner before trying again.
