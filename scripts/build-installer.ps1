# Builds the services and the app, then the NSIS setup (same installer kind as Plexar Studio).
# Output: apps\desktop\src-tauri\target\release\bundle\nsis\Plexar Vault_<version>_x64-setup.exe
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# PS 5.1 treats native stderr as an error under Stop.
function Run($exe) { $ErrorActionPreference = 'Continue'; & $exe @args; if ($LASTEXITCODE) { throw "$exe failed ($LASTEXITCODE)" } }
Push-Location $root
try {
    Run cargo build --release
    # Tauri's externalBin wants <name>-<target triple>.exe; it installs them beside the app as <name>.exe.
    $bin = New-Item -ItemType Directory -Force 'apps\desktop\src-tauri\binaries'
    foreach ($n in 'pvault-service', 'pvault', 'pvault-mcp', 'pvault-updater') {
        Copy-Item "target\release\$n.exe" (Join-Path $bin "$n-x86_64-pc-windows-msvc.exe") -Force
    }
    Push-Location apps\desktop
    try { Run npm.cmd run tauri build } finally { Pop-Location }
} finally { Pop-Location }
$setup = Get-ChildItem (Join-Path $root 'apps\desktop\src-tauri\target\release\bundle\nsis\*-setup.exe') | Sort-Object LastWriteTime | Select-Object -Last 1
Write-Host "$($setup.FullName)  SHA-256 $((Get-FileHash -Algorithm SHA256 $setup.FullName).Hash)"