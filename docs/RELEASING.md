# Releasing Plexar Vault

A release is four program files, a list of them (`latest.json`) and a signature on that list. The installed app trusts only a list signed with the release key, so nobody who can write to the storage bucket can push a fake update.

## One-time setup

1. **Mint the release key.** In the app, add a signing key named `VAULT_RELEASE_KEY` (the same way as the Studio signing key). Copy its public key.
2. **Put the public key in the code.** Paste it into `crates/vault-updater/release.pub`, then rebuild so the app and updater carry it. Keep this key safe: if it is lost, installed copies can never be updated again.
3. **Add the signing action.** In the app, create an action named `sign-vault-release`. Copy `sign-studio-update`, but: the input file is `C:\ProgramData\PlexarRelease\to-sign\latest.json`, the signing key is `VAULT_RELEASE_KEY`, and the output is `latest.json.sig`. It needs your approval on the phone each time it runs.
4. **Create the storage bucket.** From the `relay` folder: `npx wrangler r2 bucket create plexar-vault-updates`. Then deploy the relay (it is bound to this bucket in `relay/wrangler.toml`). Both steps are yours to run.

## Each release

1. Bump the version (workspace `Cargo.toml`, `apps/desktop/src-tauri/tauri.conf.json`, `apps/desktop/package.json`) and commit.
2. Write the release notes in a markdown file. Plain words: this is what users read under "What's new".
3. Run `.\scripts\release-vault.ps1 -Version 0.2.0 -NotesFile notes.md`. Add `-MinFrom` if older versions must not update directly (default `0.1.0`).
   It builds everything, copies the four files into `target\release-stage\<version>`, writes `latest.json` with the SHA-256 of each file, and asks the vault to sign it. Approve the request on your phone.
4. The script prints the upload commands and never runs them. Run them from the `relay` folder, in the printed order: the four program files first, then `latest.json.sig`, then `latest.json`. Apps only see the release once `latest.json` is in place, so a half-finished upload is never offered.
5. Check it: open `https://vault-remote.plexar.tech/v1/updates/latest.json` and confirm the version. Then start the installed app and look for the "Plexar Vault <version> is available" banner.

Files are stored as `<version>_<file name>` (for example `0.2.0_Plexar Vault.exe`), never overwritten. To take a bad release back, upload the previous `latest.json` and its `.sig` again.
