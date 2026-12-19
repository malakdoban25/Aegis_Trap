# Aegis-Trap architecture

This file describes the system as it is built today. Setup steps are in
[README.md](README.md) and [LAB.md](LAB.md).

## The one rule that shapes everything

**The attacker only ever talks to deterministic code.** AI models sit behind the honeypot,
read what happened, and explain it to the analyst. No model output ever reaches the
attacker's terminal, so a model cannot be talked into revealing the honeypot, and every
reply is repeatable and testable.

The shell is a **simulation**: Python code turns each typed line into a reply string using a
per-session virtual filesystem (VFS) and fixed persona tables (processes, services, network,
users). Nothing the attacker types is executed and the real machine is never touched.

## Overview

```
 attacker ──SSH :2222──► HONEYPOT (Honeypot/)
                          ssh_server.py   Paramiko server, auth, PTY, SFTP
                          state_manager.py + tool modules   simulated bash
                          vfs.py          per-session virtual filesystem
                          events.py       live events (fire-and-forget)
                               │  HTTP POST JSON: auth, session_start, command, session_end
                               ▼
                         BACKEND (backend/, FastAPI, 127.0.0.1:8000 only)
                          app.py / db.py  validate + store in SQLite (aegis.db)
                          insight_worker  per command: model + danger floor + IOCs
                               │  └──► llama-server :8080  fine-tuned Qwen3.5-2B (GGUF)
                          report_worker   per ended session: threat report
                               │  └──► Claude on Amazon Bedrock (eu-central-1)
                               │       or local llama-server :8081 (proof of concept)
                               │  Server-Sent Events /api/stream + REST /api/sessions
                               ▼
                         DASHBOARD (backend/static/, plain HTML/CSS/JS)
                          analyst browser, reached through an SSH tunnel on EC2
```

Everything runs on one machine: the laptop in the lab, one EC2 instance in deployment
(pending).

## 1. Honeypot (`Honeypot/`)

- **SSH layer** (`ssh_server.py`): Paramiko 5.1.0 on port 2222. Accepts any password for any
  user except root. Shell channels only: exec requests (`ssh host 'cmd'`) are refused. SFTP
  subsystem (`sftp_server.py`): uploads are stored as `logs/uploads/<sha256>` (first 10 MB),
  appear in the VFS, and are never run. Limits: 100 connections, 10 per IP, 1 h idle,
  16,384-character lines. Handles Ctrl+C, Ctrl+D, Tab, bash's `> ` continuation prompt,
  hidden password prompts (sudo, su, passwd) and `sleep`.
- **Simulated shell** (`state_manager.get_response`): parses the line like bash (quotes,
  variables, globs, pipes, redirections, `&&`/`||`, `$(...)`, `$((...))`, aliases, control
  flow in `compound.py`, background jobs) and sends each simple command to a handler.
  Handlers live in tool modules (`sys_tools.py`, `core_tools.py`, `file_tools.py`,
  `net_cmds.py`, `system_tools.py`, `attacker_tools.py`, …). Every line gets a reply string.
- **Fallback**: a command with no handler gets a fixed, realistic reply (root-only tools →
  permission error, tools not on a stock image such as nmap → "command not found",
  otherwise empty output) and is logged to `logs/fallback_commands.log`.
- **Persona**: one consistent stock Ubuntu 22.04 EC2 server (hostname, kernel, process and
  service tables, sockets, users, Africa/Cairo time zone via `persona_clock.py`). The tables
  are shared, so `ps`, `systemctl`, `ss` and `kill` agree with each other. Outputs come from
  a capture on a real EC2 Ubuntu server. Known gaps: `PERSONA_ISSUES.md`.
- **Network commands** (`curl`, `wget`, `ping`, `ssh`, `scp`, `dig`) are simulated: no
  traffic leaves the machine. URLs are logged to `logs/download_requests.log`.
- **Logs**: `auth.log` (attacker text escaped), `sessions/<id>.json` (the full session: logins,
  every command with its reply, file transfers).

## 2. Event stream (`Honeypot/events.py`)

Events: `auth` (every login attempt), `session_start`, `command` (line, reply, typed
password if any), `session_end` (the whole session document). JSON over HTTP POST to
`AEGIS_EVENT_URL`. A bounded in-memory queue and a background thread send them; the reply is
ignored. If the backend is slow or down, events are dropped and the attacker's session is
never delayed (measured about 1 ms per reply with the backend down). `session_end` carries
the full session, so the backend fills in anything that was dropped.

## 3. Backend (`backend/`)

- **`app.py`** (FastAPI 0.162.0, uvicorn 0.54.0), bound to 127.0.0.1:8000. `/events` accepts
  only `application/json`; replays are ignored. Serves `/api/sessions`,
  `/api/sessions/{id}`, the live stream `/api/stream` (Server-Sent Events) and the dashboard.
  Host-header check against DNS rebinding; strict Content-Security-Policy.
- **`db.py`**: one SQLite file (WAL mode, parameterized queries only). Tables `sessions`,
  `auth_attempts`, `commands`, `file_transfers` and `insight_cache`. `tools/rebuild_db.py` rebuilds it from
  `logs/sessions/`.
- **`geo.py`**: offline DB-IP Lite City + ASN lookup, once per session; lab addresses show
  "private address".

## 4. Insight model (per command)

`insight_worker.py` runs in a thread and never blocks `/events`. Commands that arrive live
are analyzed first, in arrival order; older waiting rows come after.

1. **IOCs by code** (`iocs.py`): IPs, URLs, domains, MD5/SHA-1/SHA-256, mining pools and
   Bitcoin/Ethereum/Monero wallets, including ones hidden in inline base64.
2. **Model** (`insight_model.py`): the command line (sanitized, nothing else: no history, no
   reply) goes to llama-server (llama.cpp `63e22e63b`) running the fine-tuned
   Qwen3.5-2B Q4_K_M GGUF. Temperature 0, thinking off, output constrained by a JSON schema.
   Output: `intent`, `effect`, `stage` (none or one of 12 MITRE ATT&CK v20 tactics), `danger`
   (low/medium/high/critical).
3. **Validation** (`insight_schema.validate`): wrong shape or values → "fallback" record.
4. **Danger floor** (`danger_floor.py`, 31 rules): `danger` = max(model, rule). The record
   keeps the model's own level and the rule that raised it.
5. **Cache** by normalized command, so repeated commands are not re-analyzed.

Model down or loading → the command stays queued and is retried. Without
`AEGIS_MODEL_PATH`, insights stay "pending" and IOCs still work.

## 5. Threat report (per session)

`report_worker.py` picks ended sessions (newest first), waits up to 10 minutes for their
insights, makes one model call and always stores a report: `ok`, `partial` (some checks
failed) or `failed` (only the code-written sections).

- **Main engine: Claude on Amazon Bedrock** (`report_bedrock.py`, Anthropic SDK
  `anthropic[bedrock]`, EU inference profiles through `eu-central-1` only). Claude receives the
  whole stored session as JSON and writes the whole report in Markdown using a fixed
  9-section template (MITRE ATT&CK techniques, Cyber Kill Chain). Code then escapes it,
  defangs every URL/IP/domain, and flags (never removes) ATT&CK IDs that do not exist in
  v20.1, IPs/URLs not present in the session and missing sections. Sessions over 2,000,000
  characters are not sent. Credentials come from `aws configure` or the instance's IAM role.
  `AEGIS_BEDROCK_MODEL` has no default, so nothing is billed unless it is set.
- **Proof of concept: local model** (`report_model.py`, base Qwen3.5-2B on llama-server
  :8081). Gets a trimmed brief instead of raw data, answers in a fixed JSON schema, and code
  writes the final Markdown (`report_render.py`). Kept as the data-protection design for when
  there are resources to run a larger model.

## 6. Dashboard (`backend/static/`)

Plain HTML/CSS/JS, no build step, no CDN. Session library (filter by IP, peak-danger
stripe), session header (IP, location, login, times), Commands tab (reply + insight + IOCs
per command, live), Threat report tab, evidence rail (tactics, IOCs, logins, file
transfers), dark and light themes. Attacker text is inserted only with `textContent`;
control and invisible characters are shown as tags such as `[ESC]` or `[U+202E]`; IOCs are
defanged. No login: the dashboard listens on loopback only and is reached through an SSH
tunnel (`ssh -L 8000:127.0.0.1:8000 …`).

## Key design decisions

| Decision | Reason | Rejected |
|---|---|---|
| Deterministic replies, no LLM answering attackers | Repeatable, testable, cannot be prompt-injected or leak | LLM fallback (the original project) |
| Simulated shell instead of a real container | Full control of what the attacker sees; every reply is repeatable and testable | Real shell / container |
| HTTP events + SQLite on the same instance | Simple, free, searchable | Elasticsearch (needs several GB RAM), RDS/DynamoDB (cost) |
| Fine-tuned 2B model for per-command insight | Fast enough on CPU (p50 about 6 s) and far better than the base model | 4B (too slow on CPU, p50 14.7 s), rules only |
| Danger floor after the model | Catches dangerous commands the model under-rates | Trusting the model alone |
| Claude on Bedrock for the report | Report quality; the CPU-only instance cannot run a good local model | Local 2B report model (kept as proof of concept) |
| Dashboard on loopback, no login | Never exposed to the internet | Public dashboard with a login |
