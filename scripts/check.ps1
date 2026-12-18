# Regression suite: every test and typecheck in the repo. Run before every commit you hand over, and before any release or push.
# Exits non-zero on the first failure. Never touches the real vault (tests use temp dirs and the UI mock).
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$steps = @(
    @('Rust workspace tests',      $root,                               'cargo test -q --workspace'),
    @('Desktop backend tests',     "$root\apps\desktop\src-tauri",      'cargo test -q --lib'),
    @('Desktop typecheck',         "$root\apps\desktop",                'npx tsc --noEmit'),
    @('Desktop UI tests (Edge)',   "$root\apps\desktop",                'npx playwright test'),
    @('Accounts typecheck',        "$root\accounts",                    'npm run -s typecheck'),
    @('Accounts tests',            "$root\accounts",                    'npm test -s'),
    @('Relay typecheck',           "$root\relay",                       'npm run -s typecheck'),
    @('Relay tests',               "$root\relay",                       'npm test -s')
)
$t0 = Get-Date
foreach ($s in $steps) {
    Write-Host "== $($s[0])" -ForegroundColor Cyan
    if ($s[0] -eq 'Desktop backend tests') {
        # The Tauri build wants the sidecar exes (build-installer.ps1 copies release ones); a fresh clone has none, so use the debug builds from step 1.
        $bin = New-Item -ItemType Directory -Force "$root\apps\desktop\src-tauri\binaries"
        foreach ($n in 'pvault-service', 'pvault', 'pvault-mcp', 'pvault-updater') {
            $dst = Join-Path $bin "$n-x86_64-pc-windows-msvc.exe"
            if (-not (Test-Path $dst)) { Copy-Item "$root\target\debug\$n.exe" $dst }
        }
    }
    Push-Location $s[1]
    try { cmd /c "$($s[2]) 2>&1"; $code = $LASTEXITCODE } finally { Pop-Location }
    if ($code -ne 0) { Write-Host "FAILED: $($s[0]) (exit $code)" -ForegroundColor Red; exit 1 }
}
Write-Host ("ALL CHECKS PASSED in {0:n0}s" -f ((Get-Date) - $t0).TotalSeconds) -ForegroundColor Green
