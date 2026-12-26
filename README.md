# Aegis-Trap

An AI-assisted SSH honeypot (final-year graduation project). It pretends to be a stock
Ubuntu 22.04 server on AWS EC2, records everything an attacker does, and uses AI to
explain each command and to write a threat report for a security analyst.

Based on Grad-LLM-Honeypot by Abdelrahman Shafie (MIT License), used with permission. The original project let a
language model answer the attacker; Aegis-Trap removed that and rebuilt the shell as
deterministic code.

## Design rules

1. **The AI never talks to the attacker.** Every reply the attacker sees comes from
   deterministic Python code. AI only observes and reports.
2. **The shell is a simulation.** Nothing the attacker types is executed. Commands are
   turned into text by Python code working on a virtual filesystem; the real machine's
   files, processes and network are never touched.
3. **Attacker text is hostile data.** It is escaped in logs and the dashboard, model output
   is checked against a fixed schema, and the dashboard is never exposed to the internet.
4. **No secrets in the repo.** AWS access comes from `aws configure` or an IAM role.

## Components

| Part | Where | What it does |
|---|---|---|
| Honeypot | `Honeypot/` | Paramiko SSH server on port 2222, simulated bash shell, virtual filesystem, SFTP uploads (stored, never run), session logs |
| Event stream | `Honeypot/events.py` | Sends `auth`, `session_start`, `command`, `session_end` events as JSON to the backend (fire-and-forget) |
| Backend | `backend/app.py`, `db.py` | FastAPI on 127.0.0.1:8000, SQLite storage, live updates (Server-Sent Events), session library API |
| Insight model | `backend/insight_*.py`, `danger_floor.py` | Fine-tuned Qwen3.5-2B (GGUF, served by llama-server) labels each command: intent, effect, ATT&CK stage, danger |
| IOC extraction | `backend/iocs.py` | Regex extraction of IPs, URLs, domains, hashes, mining pools and wallets (also inside base64) |
| Threat report | `backend/report_worker.py`, `report_bedrock.py` | At session end, Claude on Amazon Bedrock writes a Markdown report (MITRE ATT&CK, Cyber Kill Chain). A local Qwen3.5-2B report model is kept as a proof of concept (`report_model.py`) |
| Dashboard | `backend/static/` | Plain HTML/CSS/JS analyst console served by the backend |
| Lab tools | `tools/` | Lab start script, scripted lab attacker, dataset and labeling tools |

Architecture and data flow: [ARCHITECTURE.md](ARCHITECTURE.md). Lab walkthrough:
[LAB.md](LAB.md). Known differences from a real Ubuntu server:
[PERSONA_ISSUES.md](PERSONA_ISSUES.md).

**Status:** everything runs on a laptop (lab). AWS deployment (one EC2 instance) and the
first real Bedrock report are pending; the Bedrock code is tested with a fake client only.

## Quick start (Windows PowerShell, repo root)

Python 3.14 was used for testing.

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt -r backend\requirements.txt
ssh-keygen -t rsa -b 2048 -f Honeypot\server.key -N '""'
powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1
```

Expected: two new windows ("Aegis backend", "Aegis honeypot") and

```
Backend up:  http://127.0.0.1:8000/
Honeypot up: ssh -p 2222 ubuntu@127.0.0.1
```

Open `http://127.0.0.1:8000/` for the dashboard, then connect from another terminal with
`ssh -p 2222 ubuntu@127.0.0.1` (any password works; root is always refused).

Optional extra host keys (recommended: the handshake then offers the same key types as a
real server):

```powershell
ssh-keygen -t ecdsa -b 256 -f Honeypot\server_ecdsa.key -N '""'
ssh-keygen -t ed25519 -f Honeypot\server_ed25519.key -N '""'
```

### With the AI parts

```powershell
# Insight model (needs llama.cpp's llama-server, commit 63e22e63b, and the fine-tuned GGUF)
powershell -ExecutionPolicy Bypass -File tools\lab_start.ps1 -Model finetuning\model-Q4_K_M.gguf -LlamaServer C:\path\to\llama-server.exe

# Threat report by Claude on Amazon Bedrock (needs aws configure; every report is billed)
... -BedrockModel eu.anthropic.claude-sonnet-5-5

# Threat report by the local proof-of-concept model instead
... -ReportModel C:\path\to\Qwen3.5-2B-Q4_K_M.gguf
```

Without `-Model`, insights stay "pending". Without `-BedrockModel` or `-ReportModel`, the
report holds only the sections written by code.

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `AEGIS_EVENT_URL` | honeypot | Backend event URL, e.g. `http://127.0.0.1:8000/events`. Unset = no live events |
| `AEGIS_MODEL_PATH` | backend | Insight model GGUF (its hash identifies the model). Unset = insights stay pending |
| `AEGIS_LLAMA_URL` | backend | Insight llama-server URL (default `http://127.0.0.1:8080`) |
| `AEGIS_REPORT_ENGINE` | backend | `bedrock`, `local` or `off`. Unset: bedrock if `AEGIS_BEDROCK_MODEL` is set, else local if `AEGIS_REPORT_URL` is set, else off |
| `AEGIS_BEDROCK_MODEL` | backend | EU inference profile, e.g. `eu.anthropic.claude-sonnet-5-5`. No default (no call, no cost) |
| `AEGIS_BEDROCK_REGION` | backend | Default `eu-central-1` |
| `AEGIS_REPORT_URL` | backend | Local report llama-server, e.g. `http://127.0.0.1:8081` |
| `AEGIS_DB_PATH` | backend | SQLite file (default `backend/aegis.db`) |

## Tests

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests
```

Includes a golden snapshot of 1,230 shell commands (`tools/golden.py`). SSH-layer tests
skip unless paramiko and `Honeypot/server.key` exist.

## Logs and data

- `Honeypot/logs/`: `auth.log`, `sessions/*.json` (raw archive; `tools/rebuild_db.py`
  rebuilds the database from it), `uploads/` (SFTP files by SHA-256), `fallback_commands.log`
  (commands with no handler), `download_requests.log`.
- `backend/aegis.db`: the session library (SQLite).
- `insight_data/`: the labeled command dataset for the insight model.
- `finetuning/aegis_finetune_qwen35.ipynb`: the notebook that fine-tunes the insight model (LoRA),
  evaluates it, and converts it to GGUF. It is set up for the 4B run; the deployed model is its
  second run, `MODEL_NAME = "unsloth/Qwen3.5-2B"` (3 epochs, learning rate 2e-4).
- `finetuning/model-Q4_K_M.gguf`: the fine-tuned model itself. It is not in git because of its size
  (1.3 GB). Download it from
  [Hugging Face](https://huggingface.co/MalakDoban/aegis-trap-insight-2b) and put it at that path.
  SHA-256: `41ad93f1eb9d68bf53ba464637bc2f913cfa0029f312154c14eb817e340b4123`

## Repository layout

```
Honeypot/        SSH server, simulated shell (state_manager.py + tool modules), VFS, SFTP, events
backend/         FastAPI app, SQLite, insight worker, IOC extraction, report worker, dashboard
tools/           lab_start.ps1, lab_attacker.py, lab_playbooks.py, dataset/labeling scripts
tests/           unittest suite and golden outputs
insight_data/    commands, labels, labeling prompt
finetuning/      fine-tuning notebook (the model file is not in git)
```

## License

MIT, see [LICENSE](LICENSE). It keeps the copyright notice of the original project.
