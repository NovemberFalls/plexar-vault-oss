; Installer hooks for Plexar Vault (SPEC §11). Runs elevated (perMachine).
;
; The vault's services, its updater and the app all expect C:\Program Files\PlexarVault,
; so the folder is fixed here whatever the directory page said.
; install.ps1 (shipped as a resource) creates/locks down the two services and the data
; folder; the vault data in C:\ProgramData\PlexarVault is never removed by this installer.
; Paths travel in an environment variable, never inside the command text.

!macro PV_PS CMD
  System::Call 'kernel32::SetEnvironmentVariable(t "PV_DIR", t "$INSTDIR")'
  nsExec::ExecToLog `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "${CMD}"`
  Pop $0
!macroend

!macro NSIS_HOOK_PREINSTALL
  StrCpy $INSTDIR "$PROGRAMFILES64\PlexarVault"
  ; Stop both services; move aside any exe still running from this folder (an open
  ; pvault-mcp in an AI session) so the copy can replace it without killing that session.
  !insertmacro PV_PS "foreach ($$n in 'PlexarVaultUpdater','PlexarVault') { sc.exe stop $$n | Out-Null; $$s = Get-Service $$n -EA SilentlyContinue; if ($$s) { try { $$s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch {} } }; Get-ChildItem -LiteralPath $$env:PV_DIR -Filter *.exe -EA SilentlyContinue | ForEach-Object { try { [IO.File]::Open($$_.FullName, 'Open', 'ReadWrite', 'None').Close() } catch { Rename-Item -LiteralPath $$_.FullName ($$_.Name + '.old.' + [DateTime]::UtcNow.Ticks) -EA SilentlyContinue } }"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro PV_PS "& (Join-Path $$env:PV_DIR 'install.ps1') -BinDir $$env:PV_DIR; exit [int](-not $$?)"
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Plexar Vault's background service could not be set up (code $0). Run this installer again, or ask for help."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Remove the services only; the vault data stays so a reinstall finds it again.
  !insertmacro PV_PS "foreach ($$n in 'PlexarVaultUpdater','PlexarVault') { if (Get-Service $$n -EA SilentlyContinue) { sc.exe stop $$n | Out-Null; try { (Get-Service $$n).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch {}; sc.exe delete $$n | Out-Null } }"
!macroend