$ErrorActionPreference = 'Stop'
$projectDir = $PSScriptRoot
$envFile = Join-Path $projectDir '.env'

Get-Content -LiteralPath $envFile | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$') {
        $name = $Matches[1]
        $value = $Matches[2].Trim().Trim('"').Trim("'")
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }
}

# Keep the local server on loopback. Cloud deployments start Python directly.
$env:PR_GUARD_HOST = '127.0.0.1'
$port = if ($null -eq $env:PORT) { '8000' } else { $env:PORT.Trim() }

if ($port -notmatch '^[0-9]{1,5}$' -or [int]$port -lt 1 -or [int]$port -gt 65535) {
    throw 'PORT must be an integer from 1 to 65535.'
}
$env:PORT = [string][int]$port

Start-Process powershell -WorkingDirectory $projectDir -ArgumentList @(
    '-NoExit', '-Command', 'python -m pr_guard.server'
)

Start-Process powershell -WorkingDirectory $projectDir -ArgumentList @(
    '-NoExit', '-Command', 'python -m pr_guard.worker'
)

Start-Process powershell -WorkingDirectory $projectDir -ArgumentList @(
    '-NoExit', '-Command', "ngrok http 127.0.0.1:$env:PORT"
)