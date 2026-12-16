# Starts the lab: backend (dashboard + event receiver) and honeypot, each in its own window,
# with -Model also the insight model (llama-server, port 8080) and with -ReportModel the
# threat-report model (llama-server, port 8081), each in its own window.
# Run from the repo root:
#   powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1
#   powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1 -Model finetuning\model-Q4_K_M.gguf -LlamaServer C:\path\to\llama-server.exe
#   ... -BedrockModel eu.anthropic.claude-sonnet-5-5     threat report by Claude on Amazon Bedrock
#       (needs AWS credentials from aws configure; every report is billed by AWS)
#   ... -ReportModel C:\path\to\Qwen3.5-2B-Q4_K_M.gguf [-ReportServer C:\path\to\llama-server.exe]
#       threat report by the local model (proof of concept)
# Without -Model, insights stay "pending"; without -BedrockModel or -ReportModel, reports hold
# only the code-written sections. Stop: close the windows (or Ctrl+C in each).
param(
    [string]$Model = "",                    # GGUF file: starts llama-server and turns insights on
    [string]$LlamaServer = "llama-server",  # llama-server.exe path, or its name if it is on PATH
    [string]$ReportModel = "",              # GGUF file: starts the report llama-server and turns AI reports on
    [string]$ReportServer = "",             # llama-server.exe for the report model (default: -LlamaServer)
    [string]$BedrockModel = ""              # eu.anthropic.* profile: the report is written by Claude on Bedrock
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

# Starts llama-server in its own window (unless the port already listens) and waits for /health.
function Start-LlamaServer([string]$Title, [string]$Exe, [string]$Gguf, [int]$Port, [int]$Ctx) {
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
        Write-Host "Port $Port is already in use: assuming llama-server is running there with $Gguf" -ForegroundColor Yellow
    } else {
        $ExePath = (Get-Command $Exe -ErrorAction SilentlyContinue).Source
        if (-not $ExePath) {
            Write-Host "llama-server not found: $Exe" -ForegroundColor Red
            Write-Host "  Pass its path, e.g. -LlamaServer C:\Users\<you>\aegis\llama.cpp\llama-server.exe"
            exit 1
        }
        Start-Process powershell -WorkingDirectory $Root -ArgumentList @(
            "-NoExit", "-Command",
            "`$host.UI.RawUI.WindowTitle='$Title'; & '$ExePath' -m '$Gguf' -c $Ctx -np 1 --host 127.0.0.1 --port $Port")
    }
    # /health answers 503 while the model loads, 200 when ready (up to 120 s).
    for ($i = 0; $i -lt 240; $i++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2 | Out-Null
            Write-Host "$Title up: http://127.0.0.1:$Port/ ($Gguf)" -ForegroundColor Green
            return
        } catch { Start-Sleep -Milliseconds 500 }
    }
    Write-Host "Model did not load: check the '$Title' window." -ForegroundColor Red
    exit 1
}

# 0a. Insight model: llama-server on 127.0.0.1:8080, same settings as the CPU evaluation (notebook B4)
$ModelEnv = ""
if ($Model) {
    $ModelPath = (Resolve-Path $Model -ErrorAction SilentlyContinue).Path
    if (-not $ModelPath) { Write-Host "Model file not found: $Model" -ForegroundColor Red; exit 1 }
    $ModelEnv = "`$env:AEGIS_MODEL_PATH='$ModelPath'; "
    Start-LlamaServer "Aegis model" $LlamaServer $ModelPath 8080 2048
}

# 0b. Report model: base Qwen3.5 instruct on 127.0.0.1:8081 (backend/report_model.py)
if ($ReportModel) {
    $ReportPath = (Resolve-Path $ReportModel -ErrorAction SilentlyContinue).Path
    if (-not $ReportPath) { Write-Host "Report model file not found: $ReportModel" -ForegroundColor Red; exit 1 }
    if (-not $ReportServer) { $ReportServer = $LlamaServer }
    $ModelEnv += "`$env:AEGIS_REPORT_URL='http://127.0.0.1:8081'; "
    Start-LlamaServer "Aegis report model" $ReportServer $ReportPath 8081 8192
}

# 0c. Report by Claude on Amazon Bedrock (backend/report_bedrock.py), EU profiles only
if ($BedrockModel) {
    if ($ReportModel) { Write-Host "Give -BedrockModel or -ReportModel, not both." -ForegroundColor Red; exit 1 }
    if (-not $BedrockModel.StartsWith("eu.anthropic.")) {
        Write-Host "-BedrockModel must be an EU inference profile, e.g. eu.anthropic.claude-sonnet-5-5" -ForegroundColor Red
        exit 1
    }
    $ModelEnv += "`$env:AEGIS_REPORT_ENGINE='bedrock'; `$env:AEGIS_BEDROCK_MODEL='$BedrockModel'; "
    Write-Host "Reports:     Claude on Amazon Bedrock ($BedrockModel, eu-central-1)" -ForegroundColor Green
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
