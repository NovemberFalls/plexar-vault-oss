#Requires -RunAsAdministrator
# Installs/uninstalls the PlexarVault and PlexarVaultUpdater services and the desktop app (SPEC §8.3, §8.6, §8.7, §11).
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$BinDir,
    [Parameter(Mandatory, ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$Purge
)
$ErrorActionPreference = 'Stop'
$Name = 'PlexarVault'
$InstallDir = Join-Path $env:ProgramFiles 'PlexarVault'
$DataDir = Join-Path $env:ProgramData 'PlexarVault'
$Bins = 'pvault-service.exe', 'pvault-mcp.exe', 'pvault.exe', 'pvault-updater.exe'
$Updater = 'PlexarVaultUpdater'
$StagingDir = Join-Path $env:ProgramData 'PlexarVaultUpdater'
$Shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Plexar Vault.lnk'
$Trusted = 'S-1-5-32-544', 'S-1-5-18'  # Administrators, SYSTEM

function Invoke-Native { & $args[0] $args[1..($args.Count - 1)]; if ($LASTEXITCODE -ne 0) { throw "$($args[0]) failed ($LASTEXITCODE)" } }
# Stop-Service throws a false "cannot stop" while a service is still stopping; ask sc.exe and wait for STOPPED instead.
function Stop-Svc($n) {
    $s = Get-Service $n -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -eq 'Stopped') { return }
    sc.exe stop $n | Out-Null  # may already be stopping
    try { $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch { throw "$n did not stop within 30 s." }
}

if ($Uninstall) {
    foreach ($n in $Updater, $Name) {
        if (Get-Service $n -ErrorAction SilentlyContinue) {
            Stop-Svc $n
            Invoke-Native sc.exe delete $n
        }
    }
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $StagingDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $Shortcut -Force -ErrorAction SilentlyContinue
    if ($Purge) { Remove-Item $DataDir -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host "Uninstalled $Name$(if ($Purge) { ' and removed its data' })."
    return
}

# A data or staging dir someone else pre-created (or a link to elsewhere) could be read or swapped by them.
foreach ($d in $DataDir, $StagingDir) {
    if (Test-Path -LiteralPath $d) {
        $item = Get-Item -LiteralPath $d -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$d is a reparse point; remove it and rerun." }
        $owner = (Get-Acl -LiteralPath $d).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin $Trusted) { throw "$d is owned by $owner, not Administrators/SYSTEM; remove it and rerun." }
    }
}

# A running service locks its exe; stop both before replacing the binaries.
Stop-Svc $Updater
Stop-Svc $Name
New-Item -ItemType Directory -Force $InstallDir | Out-Null
# The NSIS installer already put the files here (and made its own shortcut); only the services remain.
$inPlace = (Resolve-Path -LiteralPath $BinDir).Path.TrimEnd('\') -eq $InstallDir.TrimEnd('\')
if (-not $inPlace) {
    # Kept beside the binaries so an installed copy can uninstall itself (-Uninstall).
    if ($PSCommandPath -ne (Join-Path $InstallDir 'install.ps1')) { Copy-Item $PSCommandPath $InstallDir -Force }
    foreach ($b in $Bins) {
        $dest = Join-Path $InstallDir $b
        # A running copy (e.g. an open pvault-mcp) blocks overwrite but not rename: move it aside.
        try { Copy-Item (Join-Path $BinDir $b) $dest -Force -ErrorAction Stop }
        catch { Rename-Item -LiteralPath $dest "$b.old.$([DateTime]::UtcNow.Ticks)"; Copy-Item (Join-Path $BinDir $b) $dest -Force }
        Write-Host "SHA-256 $b : $((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $InstallDir $b)).Hash)"
    }
    # The desktop app, if built: the Tauri name or the release name, installed as "Plexar Vault.exe" (SPEC §11).
    $app = 'plexar-vault-desktop.exe', 'Plexar Vault.exe' | ForEach-Object { Join-Path $BinDir $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($app) {
        $appExe = Join-Path $InstallDir 'Plexar Vault.exe'
        try { Copy-Item -LiteralPath $app $appExe -Force -ErrorAction Stop }
        catch { Rename-Item -LiteralPath $appExe "Plexar Vault.exe.old.$([DateTime]::UtcNow.Ticks)"; Copy-Item -LiteralPath $app $appExe -Force }
        Write-Host "SHA-256 Plexar Vault.exe : $((Get-FileHash -Algorithm SHA256 -LiteralPath $appExe).Hash)"
        $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
        $lnk.TargetPath = $appExe
        $lnk.WorkingDirectory = $InstallDir
        $lnk.Save()
    }
}
$exe = Join-Path $InstallDir 'pvault-service.exe'

if (-not (Get-Service $Name -ErrorAction SilentlyContinue)) {
    # binPath needs literal quotes (space in Program Files); --% passes them verbatim on every PowerShell version.
    $env:PV_EXE = $exe
    sc.exe --% create PlexarVault binPath= "\"%PV_EXE%\"" obj= "NT SERVICE\PlexarVault" start= auto DisplayName= "Plexar Vault"
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed ($LASTEXITCODE)" }
}
Invoke-Native sc.exe description $Name 'Plexar Vault secret broker'
Invoke-Native sc.exe failure $Name reset= 86400 actions= restart/5000/restart/5000/restart/5000

# The service SID exists only after sc create, so the ACL comes after it.
New-Item -ItemType Directory -Force $DataDir | Out-Null
# Re-check right after creation: the dir may have been swapped since the check above.
if ((Get-Item -LiteralPath $DataDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$DataDir is a reparse point; remove it and rerun." }
# Owners are read before /setowner /T rewrites them; planted files are deleted after we own the tree.
$ServiceSid = ([Security.Principal.NTAccount]"NT SERVICE\$Name").Translate([Security.Principal.SecurityIdentifier]).Value
$planted = foreach ($f in 'hello.pub', 'key.dpapi', 'vault.bin') {
    $p = Join-Path $DataDir $f
    if ((Test-Path -LiteralPath $p) -and (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value -notin ($Trusted + $ServiceSid)) { $p }
}
Invoke-Native icacls.exe $DataDir /setowner '*S-1-5-32-544' /T
foreach ($p in $planted) { Remove-Item -LiteralPath $p -Force; Write-Host "Removed $p (untrusted owner)." }
Invoke-Native icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "NT SERVICE\${Name}:(OI)(CI)M"
$pub = Join-Path $DataDir 'hello.pub'
if (Test-Path -LiteralPath $pub) {
    Invoke-Native icacls.exe $pub /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "NT SERVICE\${Name}:R"
}

# The updater runs as LocalSystem (the sc.exe default) so it can stop the vault and swap its files (SPEC §11).
if (-not (Get-Service $Updater -ErrorAction SilentlyContinue)) {
    $env:PV_UPD = Join-Path $InstallDir 'pvault-updater.exe'
    sc.exe --% create PlexarVaultUpdater binPath= "\"%PV_UPD%\"" start= auto DisplayName= "Plexar Vault Updater"
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed ($LASTEXITCODE)" }
}
Invoke-Native sc.exe description $Updater 'Installs signed Plexar Vault updates when you click Install'
# Staging holds downloaded binaries before they are verified: SYSTEM and Administrators only.
New-Item -ItemType Directory -Force $StagingDir | Out-Null
if ((Get-Item -LiteralPath $StagingDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$StagingDir is a reparse point; remove it and rerun." }
Invoke-Native icacls.exe $StagingDir /setowner '*S-1-5-32-544' /T
Invoke-Native icacls.exe $StagingDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'

Invoke-Native sc.exe start $Name
Invoke-Native sc.exe start $Updater
if (Test-Path -LiteralPath $pub) { Write-Host 'Installed. Windows Hello is already set up.' }
else { Write-Host 'Installed. Open Plexar Vault and click Set up Windows Hello to finish.' }
