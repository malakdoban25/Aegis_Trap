# Starts the lab: backend (dashboard + event receiver) and honeypot, each in its own window,
# and with -Model also the insight model (llama-server) in a third window.
# Run from the repo root:
#   powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1
#   powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1 -Model finetuning\model-Q4_K_M.gguf -LlamaServer C:\path\to\llama-server.exe
# Without -Model, insights stay "pending". Stop: close the windows (or Ctrl+C in each).
param(
    [string]$Model = "",                    # GGUF file: starts llama-server and turns insights on
    [string]$LlamaServer = "llama-server"   # llama-server.exe path, or its name if it is on PATH
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $Py)) {
    Write-Host "No venv found. Create it first:" -ForegroundColor Red
    Write-Host "  python -m venv .venv"
    Write-Host "  .venv\Scripts\python.exe -m pip install -r requirements.txt -r backend\requirements.txt"
    exit 1
}
if (-not (Test-Path (Join-Path $Root "Honeypot\server.key"))) {
    Write-Host "No host key. Create it first:" -ForegroundColor Red
    Write-Host "  ssh-keygen -t rsa -b 2048 -f Honeypot\server.key -N '`"`"'"
    exit 1
}

# 0. Insight model: llama-server on 127.0.0.1:8080, same settings as the CPU evaluation (notebook B4)
$ModelEnv = ""
if ($Model) {
    $ModelPath = (Resolve-Path $Model -ErrorAction SilentlyContinue).Path
    if (-not $ModelPath) { Write-Host "Model file not found: $Model" -ForegroundColor Red; exit 1 }
    $ModelEnv = "`$env:AEGIS_MODEL_PATH='$ModelPath'; "
    if (Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue) {
        Write-Host "Port 8080 is already in use: assuming llama-server is running there with $ModelPath" -ForegroundColor Yellow
    } else {
        $Exe = (Get-Command $LlamaServer -ErrorAction SilentlyContinue).Source
        if (-not $Exe) {
            Write-Host "llama-server not found: $LlamaServer" -ForegroundColor Red
            Write-Host "  Pass its path, e.g. -LlamaServer C:\Users\<you>\aegis\llama.cpp\llama-server.exe"
            exit 1
        }
        Start-Process powershell -WorkingDirectory $Root -ArgumentList @(
            "-NoExit", "-Command",
            "`$host.UI.RawUI.WindowTitle='Aegis model'; & '$Exe' -m '$ModelPath' -c 2048 -np 1 --host 127.0.0.1 --port 8080")
    }
    # /health answers 503 while the model loads, 200 when ready (up to 120 s).
    $ok = $false
    for ($i = 0; $i -lt 240; $i++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8080/health" -TimeoutSec 2 | Out-Null
            $ok = $true; break
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $ok) { Write-Host "Model did not load: check the 'Aegis model' window." -ForegroundColor Red; exit 1 }
    Write-Host "Model up:    http://127.0.0.1:8080/ ($ModelPath)" -ForegroundColor Green
}

# 1. Backend on 127.0.0.1:8000
Start-Process powershell -WorkingDirectory $Root -ArgumentList @(
    "-NoExit", "-Command", "`$host.UI.RawUI.WindowTitle='Aegis backend'; $ModelEnv& '$Py' backend\app.py")

# Wait until it answers (up to 20 s) so no early event is lost.
$ok = $false
for ($i = 0; $i -lt 40; $i++) {
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8000/api/sessions?limit=1" -TimeoutSec 1 | Out-Null
        $ok = $true; break
    } catch { Start-Sleep -Milliseconds 500 }
}
if (-not $ok) { Write-Host "Backend did not start: check the 'Aegis backend' window." -ForegroundColor Red; exit 1 }
Write-Host "Backend up:  http://127.0.0.1:8000/" -ForegroundColor Green

# 2. Honeypot on port 2222, sending live events to the backend
Start-Process powershell -WorkingDirectory (Join-Path $Root "Honeypot") -ArgumentList @(
    "-NoExit", "-Command",
    "`$host.UI.RawUI.WindowTitle='Aegis honeypot'; `$env:AEGIS_EVENT_URL='http://127.0.0.1:8000/events'; & '$Py' main.py")

$ok = $false
for ($i = 0; $i -lt 40; $i++) {
    # Checks for a listening socket without connecting (a probe connection would be logged as an attacker).
    if (Get-NetTCPConnection -LocalPort 2222 -State Listen -ErrorAction SilentlyContinue) { $ok = $true; break }
    Start-Sleep -Milliseconds 500
}
if (-not $ok) { Write-Host "Honeypot did not start: check the 'Aegis honeypot' window." -ForegroundColor Red; exit 1 }
Write-Host "Honeypot up: ssh -p 2222 ubuntu@127.0.0.1" -ForegroundColor Green
Write-Host "Replay attacks: .venv\Scripts\python.exe tools\lab_attacker.py --check-backend"
