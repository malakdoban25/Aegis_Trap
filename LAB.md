# Lab run

Everything runs on your laptop. The attacker script only connects to
`127.0.0.1` unless you pass `--allow-remote` (for our own EC2 honeypot later).
All attacker IPs and domains in the playbooks are documentation-only
(`203.0.113.x`, `198.51.100.x`, `*.example`), so no real host appears in the data.

## 1. One-time setup (PowerShell, repo root)

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt -r backend\requirements.txt
ssh-keygen -t rsa -b 2048 -f Honeypot\server.key -N '""'
```

## 2. Start backend + honeypot

```powershell
powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1
```

Expected: two new windows ("Aegis backend", "Aegis honeypot") and

```
Backend up:  http://127.0.0.1:8000/
Honeypot up: ssh -p 2222 ubuntu@127.0.0.1
```

Open `http://127.0.0.1:8000/` in a browser to watch the dashboard.

If it says "Backend did not start", read the error in the backend window
(usually port 8000 already in use or a missing package).

### Optional: the AI parts

Add these options to the same command (each model opens its own window):

```powershell
# Insight model: intent, effect, ATT&CK stage and danger per command
powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1 -Model finetuning\model-Q4_K_M.gguf -LlamaServer C:\Users\malak\Report_model\llama.cpp\llama-server.exe

# Threat report by Claude on Amazon Bedrock (needs aws configure; every report is billed)
... -BedrockModel eu.anthropic.claude-sonnet-5-5

# Threat report by the local proof-of-concept model (about 1-2 minutes per report on a laptop CPU)
... -ReportModel C:\Users\malak\Report_model\models\Qwen3.5-2B-Q4_K_M.gguf
```

Without `-Model`, insights show "pending". Without a report option, the Threat report tab
holds only the sections written by code (badge "No AI sections").

## 3. Replay scripted attacks

```powershell
.venv\Scripts\python.exe tools\lab_attacker.py --list
.venv\Scripts\python.exe tools\lab_attacker.py --check-backend
.venv\Scripts\python.exe tools\lab_attacker.py miner_dropper --pace human
.venv\Scripts\python.exe tools\lab_attacker.py dataset --count 20 --seed 7 --check-backend
```

Expected end of a run:

```
===== summary
recon_scanner          sent  15  5.7s  ok
...
[backend] recon_scanner: 127_0_0_1_..._54260a2f stored, 14 commands, ended=True
```

`stored N commands` is one less than `sent` (`exit` is not a command turn).
`N Ctrl+C` means a command waited forever and the script interrupted it, like a person would.
After a run, check `Honeypot\logs\fallback_commands.log` for commands that had no handler.

Note: the honeypot itself makes no AWS call (its old Bedrock report is off unless
`AEGIS_BEDROCK_REPORT=1`). Reports are written by the backend, and only cost money when
started with `-BedrockModel`: then every replayed session is a paid API call.

## 4. Manual "human attacker" session

From a second terminal:

```powershell
ssh -p 2222 ubuntu@127.0.0.1
```

Any password works (root is always rejected). Try a few things by hand
(`sudo -i`, `wget ...`, `crontab -e`, Tab, Ctrl+C, arrow keys) and watch them
appear live on the dashboard. Note anything that looks wrong in `PERSONA_ISSUES.md`.

## 5. Stop

Close the windows (or Ctrl+C in each).
