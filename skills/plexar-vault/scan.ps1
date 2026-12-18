# Lists secret-like NAMES in a project's key files. Never prints a value or any part of one.
param([string]$Path = '.')
$ErrorActionPreference = 'Stop'
$skip = 'node_modules', '.git', 'target', 'dist', 'build', '.next', '.venv', 'venv', '__pycache__', 'vendor', '.dart_tool'
$secretName = '(?i)(key|secret|token|pass|pwd|cred|dsn|database_url|redis_url|mongo|private|salt|webhook)'
$notSecret = '(?i)(_at|_expire\w*|_hash|_ttl|_path|_file|_name|client_id|key_id|public_key|redirect_uri)$'
$placeholder = '(?i)^(changeme.*|your[-_ ].*|x{3,}.*|<.*>|\.{3}|todo|replace.*|example.*|placeholder.*|none|null|true|false|\d{1,6}|\$\{.*)$'

function Get-Notes([string]$name, [string]$v, [string]$raw) {
    $n = @()
    if ($v -match $placeholder) { $n += 'looks like a placeholder' }
    if ($v.Length -lt 8) { $n += 'under 8 characters, actions cannot use it' }
    if ($raw -match '^[^"''].*\s#') { $n += 'inline # comment, would not import correctly' }
    if ($raw -match '^["''](?!.*["'']\s*$)') { $n += 'value spans several lines, would not import correctly' }
    if ($name -match '^(VITE_|NEXT_PUBLIC_|PUBLIC_|REACT_APP_)') { $n += 'PUBLIC: shipped to browsers, not a secret' }
    if ($n) { ' (' + ($n -join '; ') + ')' }
}
function Read-Json($o, [string]$at) {
    if ($o -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $o.PSObject.Properties) { Read-Json $p.Value ($at + '/' + $p.Name.Replace('~', '~0').Replace('/', '~1')) }
    } elseif ($o -is [string] -and $o -and ($at -split '/')[-1] -match $secretName -and ($at -split '/')[-1] -notmatch $notSecret) {
        "  $at$(Get-Notes $at $o $o)"
    } # lists hold records, not settings: skipped
}
function Find-Files([string]$dir, [int]$depth) {
    foreach ($i in Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue) {
        if ($i.PSIsContainer) {
            if ($depth -lt 6 -and $i.Name -notin $skip -and -not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Find-Files $i.FullName ($depth + 1) }
        } elseif ($i.Length -le 1MB -and $i.Name -notmatch '(?i)(example|sample|template)' -and
            $i.Name -match '(?i)^\.env|^\.dev\.vars|\.env$|^(secrets|credentials)\.json$|\.(token|key|pem)$') { $i }
    }
}
$found = 0
foreach ($f in Find-Files (Resolve-Path -LiteralPath $Path).ProviderPath 0) {
    $out = @()
    try {
        if ($f.Name -match '(?i)\.json$') { $out = @(Read-Json (Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json) '') }
        elseif ($f.Name -match '(?i)\.(token|key|pem)$') { $out = @('  * (the whole file is one value)') }
        else {
            $out = @(foreach ($l in Get-Content -LiteralPath $f.FullName -Encoding UTF8) {
                if ($l -match '^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$') {
                    $name = $Matches[1]; $raw = $Matches[2]; $v = $raw.Trim('"', "'")
                    if (($name -match $secretName -and $name -notmatch $notSecret) -or $v -match '://[^/\s:]*:[^@\s]+@') { "  $name$(Get-Notes $name $v $raw)" }
                }
            })
        }
    } catch { $out = @('  (could not be read)') } # the error text could quote a value
    if ($out) { $found++; $f.FullName; $out; '' }
}
if (-not $found) { 'No key files found.' }
