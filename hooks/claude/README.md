# Claude Code guard hook

PreToolUse hook that blocks the agent from reading env dumps and secret files
(`.env*` except `.env.example|sample|template`, `*.pem`, `id_rsa*`, `id_ed25519*`, `vault.bin`).
`pvault run` / `pvault import` are allowed. Needs Node >= 22.6; no dependencies.

Add to `settings.json`:

```json
{"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell|Read|Edit|Write|MultiEdit|NotebookEdit|WebFetch|Grep|Glob","hooks":[{"type":"command","command":"node C:/path/to/plexar-vault/hooks/claude/guard.ts"}]}]}}
```

Exit 2 + a one-line stderr reason blocks; exit 0 allows. Unparsable stdin exits 0 with a
warning: a broken hook must not brick the agent.

Known limit: a lexical check, not a sandbox. Indirection (`$(...)`, `cp .env x`, scripts) is not caught.

**This is a speed bump, not a wall.** It is a lexical filter (string splicing, base64 runs, quotes and
`+` are normalised, but nothing more); the agent shares your OS user, so a determined agent can still reach
the keychain or `vault.bin`.

Also checked: `NotebookEdit`, `MultiEdit` and `WebFetch` (`file:`, localhost, 127.0.0.1, [::1] blocked); clipboard
reads in shell commands (`Get-Clipboard`, `gcb`, `pbpaste`, `xclip -o`, `xsel -o`); and written content
(Write/Edit/MultiEdit/NotebookEdit) mentioning vault or keychain markers.

Test: `node --test hooks/claude/guard.test.ts`
