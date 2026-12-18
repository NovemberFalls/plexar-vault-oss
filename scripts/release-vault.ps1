# Builds a Plexar Vault release, writes latest.json and has it signed. Uploading is left to the release owner.
# Usage: .\scripts\release-vault.ps1 -Version 0.2.0 -NotesFile notes.md [-MinFrom 0.1.0]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$NotesFile,
    [string]$MinFrom = '0.1.0'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# Regression gate: no release unless the full suite passes.
& "$PSScriptRoot\check.ps1"; if ($LASTEXITCODE -ne 0) { throw 'checks failed: release stopped' }
$notes = [IO.File]::ReadAllText((Resolve-Path $NotesFile))
$base = 'https://vault-remote.plexar.tech/v1/updates'
$stage = Join-Path $root "target\release-stage\$Version"
$sign = 'C:\ProgramData\PlexarRelease\to-sign'
# PS 5.1 treats native stderr as an error under Stop.
function Run($exe) { $ErrorActionPreference = 'Continue'; & $exe @args; if ($LASTEXITCODE) { throw "$exe failed ($LASTEXITCODE)" } }

& (Join-Path $PSScriptRoot 'build-installer.ps1')  # services, app and the setup file

# install name -> built file
$src = [ordered]@{
    'pvault-service.exe' = 'target\release\pvault-service.exe'
    'pvault.exe'         = 'target\release\pvault.exe'
    'pvault-mcp.exe'     = 'target\release\pvault-mcp.exe'
    'Plexar Vault.exe'   = 'apps\desktop\src-tauri\target\release\Plexar Vault.exe'
}
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage, $sign | Out-Null

$files = @(); $uploads = @()
foreach ($n in $src.Keys) {
    # The Worker only serves ^[A-Za-z0-9 ._-]{1,80}$, so the version is a name prefix, not a folder.
    $key = "${Version}_$n"
    $dest = Join-Path $stage $key
    Copy-Item (Join-Path $root $src[$n]) $dest
    $files += [ordered]@{
        name   = $n
        sha256 = (Get-FileHash $dest -Algorithm SHA256).Hash.ToLower()
        url    = "$base/files/$([uri]::EscapeDataString($key))"
    }
    $uploads += "npx wrangler r2 object put `"plexar-vault-updates/files/$key`" --file `"$dest`" --content-type application/octet-stream --remote"
}

$manifest = [ordered]@{
    version = $Version; date = (Get-Date -Format 'yyyy-MM-dd'); notes_md = $notes; min_from = $MinFrom; files = $files
}
# UTF-8 without BOM: the signature covers these exact bytes.
$json = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $stage 'latest.json'), ($manifest | ConvertTo-Json -Depth 5), $json)
Copy-Item (Join-Path $stage 'latest.json') (Join-Path $sign 'latest.json') -Force

Write-Host 'Asking the vault to sign latest.json. Approve it on your phone.'
Run (Join-Path $root 'target\release\pvault.exe') action run sign-vault-release --out-dir $stage
if (-not (Test-Path (Join-Path $stage 'latest.json.sig'))) { throw 'no latest.json.sig was produced' }
# tauri signer writes base64 of the minisign box; publish the plain box, which every updater version reads.
$sigPath = Join-Path $stage 'latest.json.sig'
$box = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(([IO.File]::ReadAllText($sigPath)).Trim()))
[IO.File]::WriteAllText($sigPath, $box, [Text.UTF8Encoding]::new($false))

Write-Host "`nSigned. NOT uploaded. Run these from the relay folder (files first, latest.json last):`n"
$uploads
"npx wrangler r2 object put `"plexar-vault-updates/latest.json.sig`" --file `"$stage\latest.json.sig`" --content-type text/plain --remote"
"npx wrangler r2 object put `"plexar-vault-updates/latest.json`" --file `"$stage\latest.json`" --content-type application/json --remote"
