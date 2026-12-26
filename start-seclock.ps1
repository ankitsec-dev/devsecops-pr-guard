$projectDir = "D:\devsecops-pr-guard\devsecops-pr-guard"
Set-Location $projectDir

Get-Content ".env" | ForEach-Object {
    if ($_ -match "^\s*([^#][^=]+)=(.*)$") {
        $name = $matches[1].Trim()
        $value = $matches[2].Trim().Trim('"').Trim("'")
        [Environment]::SetEnvironmentVariable($name, $value, "Process")
    }
}

Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$projectDir'; python -m uvicorn pr_guard.webhook:create_app --factory --host 127.0.0.1 --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$projectDir'; python -m pr_guard.worker"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "ngrok http 8000"