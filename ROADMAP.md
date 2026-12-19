# Aegis-Trap Roadmap

Status snapshot: 2026-10-24 (Phases 1–3 updated 2026-10-27; Phase 3 and 5.4 updated 2026-11-11, incl. section 15; Phases 5 and 7 updated 2026-12-19). Hard deadline: discussion expected 20–24 January 2027 (not confirmed). AWS account planned for early to mid January 2027.
Items marked **[Qn]** wait on a decision (questions at the end). Everything else can start now.

Ordering principle: get a thin **end-to-end slice** working early (honeypot → live events → stub insights → dashboard → report), then deepen each part. The insight model is the biggest schedule risk, so the rest of the pipeline must not wait for it.

---

## Phase 0 — Decisions and housekeeping (week 1)

- [ ] Answer Q1–Q8 below; record each answer in `CLAUDE.md`.
- [ ] Delete the stray nested folder `Grad-LLM-Honeypot-main/` (untracked; holds an identical copy of `state_manager.py`).
- [ ] Rewrite `README.md` and `ARCHITECTURE.md`: they still document `llm.py`, Qwen, BM25/RAG, HF tokens and `aws configure`.
- [ ] Remove the leftover `graphify-out/cache` line from `.gitignore`; remove the "RAG mechanics" sentence from the Bedrock system prompt.
- [ ] Create the AWS account and set billing alarms **before** launching anything (AWS Budgets: alerts at $5, $25, $100).
- [ ] Collect university requirements: supervisor expectations, report template, milestones **[Q8]**.

## Phase 1 — SSH layer (weeks 1–2)

Reviewed with Malak 2026-10-27. Rule: the SSH connection mechanism (banner, algorithms, host keys, channel types) changes only when Malak asks. Check the code before calling something broken.

| # | Item | Status |
|---|------|--------|
| 1 | Server banner | Decided (Malak, 2026-10-27): back to the original (Paramiko's default). |
| 2 | Attacker text escaped in `auth.log` and the console | Done |
| 3 | `exec` channels (`ssh host 'cmd'`) | Decided (Malak, 2026-10-27): not supported; removed. |
| 4 | Auth policy | Decided (Malak, 2026-10-27): accept any password. |
| 5 | KEX/cipher/MAC lists and ECDSA/Ed25519 host keys | Kept (Malak, 2026-10-27). |
| 6 | SFTP uploads | Done 2026-10-27: `Honeypot/sftp_server.py`; files quarantined as `logs/uploads/<sha256>` (first 10 MB), never executed, visible in the VFS, recorded as `file_transfers`. File modes done 2026-10-27: `chmod` (octal, symbolic, `-R/-v/-c/-f`, `--reference`) and SFTP chmod store the mode; `ls -l` and SFTP `stat` show it; `./file` or `/path/file` runs (empty output) only with the x bit, else "Permission denied". Tests: `tests/test_chmod.py`. |
| 7 | Resource limits | Done 2026-10-27: 100 connections total, 10 per IP (extra closed before the banner), 1 h idle timeout, 16384-character lines. |
| 8 | Logged-in user | Not a problem (Malak checked a real Ubuntu server): `id`/`whoami`/`w` show the login name, home stays `/home/ubuntu`. |
| 9 | Public IP | Not a problem: the fixed IP is the honeypot's Elastic IP; the attacker's own IP appears in `w`, `who`, `last`, `ss`, `lsof`. |
| 10 | Unique session IDs | Done |
| 11 | Ctrl+C, Ctrl+D, Tab | Done 2026-10-27. Also fixed: an empty Enter used to end the session. |
| 12 | Bedrock in the honeypot | Not a problem; stays (see CLAUDE.md). |
| 13 | `datetime.utcnow()` | Not a problem: works on Python 3.14 (deprecated, warning hidden by default). |

Tests: `tests/test_ssh_layer.py`.

## Phase 2 — Live event stream (weeks 2–3)

Each command is pushed live; the whole session is sent at the end. Dashboard data (Malak, 2026-10-28, initial): once at start (IP, username, password, geolocation, start time), live per command (command, response, insight), once at the end (end time, full session log, Bedrock report when ready), plus a library of past sessions. Storage: one SQLite file on the instance (decided 2026-10-28).

- [x] Honeypot pushes `auth`, `session_start`, `command` and `session_end` events as JSON over HTTP to `AEGIS_EVENT_URL` (`Honeypot/events.py`). Fire-and-forget: bounded queue, background thread, reply ignored; a dead backend never blocks the attacker (measured). No credentials on the honeypot.
- [x] `report` event when Bedrock finishes (`status` ok/failed + report text), sent after `session_end`; `logs/reports/` keeps a backup copy. The password needs no change: the backend takes it from the `auth` events.
- [x] Backend receiver (`backend/app.py`, FastAPI on 127.0.0.1:8000): validates events, stores them in SQLite (`backend/db.py`), pushes them live over Server-Sent Events (`/api/stream`), serves the library (`/api/sessions`, `/api/sessions/{id}`). `tools/rebuild_db.py` rebuilds the library from `logs/sessions/`. Tested end to end with a real SSH session (2026-10-28).
- [x] Geolocation (2026-10-28): offline DB-IP Lite City + ASN files (CC BY 4.0, `tools/fetch_geoip.py`, ~65 MB download, monthly updates), looked up once per session in `backend/geo.py`, stored in `sessions.geo`. Lab addresses show "private address".
- [x] Feed the insight worker (Phase 5.2, done 2026-11-05).
- [ ] Event-schema version field and a short schema doc for the thesis.

## Phase 3 — Deterministic coverage from the dataset (weeks 2–6, runs alongside)

What the dataset is: 986 `{instruction, input, output}` rows. The `instruction` is a prompt telling the old model "You are an Ubuntu 22.04 bash shell", but every output was captured on a real Ubuntu server on a real EC2 instance (Malak, 2026-10-31); none was model-generated. Use them as ground truth.

Measured today (script: `coverage.py`, to move into `tools/`): **922 of 986 inputs (93.5%) end in the deterministic fallback** (usually empty output). Only 33 outputs match the dataset exactly. Top missing families: `curl` (80), `find` (32), `tcpdump` (30), `systemctl` (28), `netstat` (26), `kill` (25), `df` (23), `awk` (22), `tar` (22), `du` (20), `ss`, `journalctl`, `ping`, `unzip`, `nslookup`, `scp`, `ip`, `zip`, `service`, `pkill`, `dig`, `xargs`.

Status 2026-11-04 (commit `7933222`): every family in the trimmed 395-row dataset has a handler; rows reaching the fallback fell from 394 to 6. Framework: `Honeypot/sys_tools.py` (redirections, pipes, exit status, `$(...)`, `for` loops). Open items, persona gaps and old-command bugs found on the way: `PERSONA_ISSUES.md`.

Deepening beyond the dataset (2026-11-10, branch `deterministic-commands`). Goal: attacker commands that a stock Ubuntu 22.04 server answers must not give "command not found" or a wrong reply. Each batch has tests and a `PERSONA_ISSUES.md` section:

- [x] Shell builtins and background jobs (`4a7712e`, section 9): every bash builtin, `test`/`[`/`[[`, `cmd &` with job table and "Done" notices, `kill %N`, `$((…))`/`let`, alias expansion, `echo` options.
- [x] Control flow (`d3a80a9`, section 10): `if`/`while`/`until`/`for`/`case`/`{}`/`()`/functions in `Honeypot/compound.py`; bash's `> ` prompt for unfinished lines in `ssh_server.py`; `${…}` operators; unset variables expand to nothing; nothing expanded inside `'…'`.
- [x] Attacker tools (`35eecd0`, section 11): `chattr`/`lsattr`, `killall`, `ssh-keygen` (all prompts), `screen`, `tmux`, `dd`, `mkfifo`, `base32`, `chpasswd`, `setsid`, `ssh-copy-id`; programs can ask several echoed or hidden questions (`LINE_SENTINEL`, `state_manager.answer_prompt`); interactive `read` waits for a line.
- [x] Section 12 fixes (`2cc8a29`): real symlinks (`ln`), `ps --sort`, rsyslogd in every process view (persona change, Malak's request), `/proc/*/cgroup`, `/tmp` modes, well-formed seeded SSH keys; plus `id USER`, `rm -rf /` failsafe, `nc -e`, `$(…)` errors shown on the terminal (`5ed76f6`).
- [x] Batch C, coreutils on the VFS (section 13): `Honeypot/core_tools.py` (49 tools: path, line-filter, dump/checksum, diff/cmp, du, file-changing, terminal/locale, process tools, pagers, `sleep`/`timeout`/`watch`); real waiting for `sleep N` in `ssh_server.py`; `<<<` here-strings; `$LANG` = C.UTF-8. Insight dataset 1,297 → 1,345.
- [x] Batch D, persona/system commands (section 14): `Honeypot/system_tools.py` (hostnamectl, localectl, resolvectl, cloud-init, chronyc, swapon, ldd, ec2metadata, systemd-analyze, update-alternatives, iostat/mpstat, blkid, findmnt, fdisk -l, last reboot, list-timers); chronyd replaces timesyncd in every view (Malak); `/etc/machine-id`; `sudo -n`; IMDSv2 401 page. Insight dataset 1,345 → 1,376.
- [x] System daemons + `loginctl` (section 15, 2026-11-11): dbus 453, snapd 457, systemd-logind 460, amazon-ssm-agent 1151 (+ ssm-agent-worker 1166, [verify]) in every process view, unit table and `service --status-all`; `pstree` from one tree table (`-p`/`-u` fixed); `ps` in PID order; banner process count from `_PROCS`; `loginctl` (list-sessions, list-users, show-session, polkit for changes). Insight dataset 1,376 → 1,381.
- [ ] Open: systemd-networkd + `networkctl` (15.2), `snap list` needs a capture (15.3), `systemd --user` for `loginctl user-status` (15.4), captured `dpkg -l` (14.2), 12.11–12.12 (`..` mode, `known_hosts`), background jobs and screen/tmux sessions missing from `ps` (9.2, 11.3), here-docs and arrays (10.3), `du`/binary sizes (13.1, 13.2).
- [ ] Verify on a real 22.04 box: `screen`/`tmux` installed (11.1), `umask` 0022 vs 0002 (9.3), `cal`/`hexdump`/`column`/`ethtool` installed (13.4, 14.7), the `[verify]` texts in sections 9–15.

Method:
1. Group inputs by base command; rank by frequency × attacker value (download, recon, persistence, privilege-escalation commands first).
2. No re-capture (Malak, 2026-10-31): implement each family from the existing dataset outputs.
3. Implement flag-aware handlers (parse arguments), not one string per exact command. Keep them consistent with VFS state (a file created with `touch` shows up in `find`; `kill` on a PID from `ps` behaves accordingly).
4. Network commands (`curl`, `wget`, `ping`, `dig`, `nslookup`): the honeypot has no egress, so responses are simulated; URLs and domains are logged as IOCs **[Q7]**.
5. Every handled family gets golden tests (`pytest`), and the coverage script becomes a regression metric reported in the thesis (e.g. "fallback rate fell from 93.5% to X%").
6. The 986 inputs are reused in Phase 5 as a labeling pool for the insight model (inputs only; outputs are irrelevant there).

## Phase 4 — Lab (weeks 3–4)

The honeypot is a simulation: no attacker input is ever executed, so there is no shell escape to contain (CLAUDE.md hard rule 5). Packaging is for convenience only, not isolation.

- [x] Packaging (Malak, 2026-11-05): plain Python, no Docker for the lab. `tools/lab_start.ps1` starts backend + honeypot in two windows (Docker can be revisited in Phase 8).
- [x] Lab attacker (Malak, 2026-11-05): `tools/lab_attacker.py` (Paramiko client, interactive shell, answers password prompts, Ctrl+C on hangs, `--check-backend`) replays 9 scripted sessions from `tools/lab_playbooks.py` (documentation-only IPs/domains) and a random `dataset` session. Tested end to end 2026-11-05: all sessions stored in the backend. Test: `tests/test_lab_playbooks.py`. Findings → `PERSONA_ISSUES.md` section 6.
- [ ] Manual "human attacker" session (`LAB.md` step 4), by Malak.

## Phase 5 — Insight model (weeks 3–10, the schedule risk)

Spec: CLAUDE.md "Insight model (analyzer)" (Malak's analyzer spec, decided 2026-11-05). Model = Qwen3.5-2B fine-tuned with Unsloth LoRA, served by `llama-server` (llama.cpp `63e22e63b`, GGUF Q4_K_M, JSON-schema constrained decoding; replaced `llama-cpp-python` 2026-12-11) as a separate process on the same EC2 instance. Output: `intent`, `effect`, `stage` (13 values, ATT&CK v20), `danger` (low/medium/high/critical). IOCs, cache, session context and the dashboard record are code. No rule-based stub (Malak, 2026-10-28): model fields show "pending" until 5.7.

- [x] **5.1 Freeze the spec** (2026-11-05): schema, enums, labeling rules, stealth vs defense-impairment and danger tie-breaks, row format, evaluation plan → CLAUDE.md.
- [x] **5.2 Code-only insight worker** (2026-11-05): `backend/insight_worker.py` (thread, rowid order, never blocks `/events`), `iocs.py` (regex + inline base64), `insight_schema.py` (schema, validator, fallback), `insight_model.py` (empty slot), `insight_cache` table, session summary from stored rows, live `insight` SSE event; dashboard shows IOCs + summary, model fields "pending". Tests: `tests/test_insight.py`.
- [x] **5.3 Inference test** (done as part of 5.6: CPU latency measured for 2B and 4B, 2026-11-30) (week 2): Qwen3.5-0.8B and 2B GGUF on the laptop CPU with the fixed system prompt, schema-constrained decoding, thinking off; ~50 commands; measure latency and valid-JSON rate. Picks the model size and the EC2 instance size (≥ 4 GB RAM, e.g. t3.medium; not free tier).
- [x] **5.4 Dataset** (done: `insight_data/dataset.jsonl`, 1,431 rows, split 1,059/133/239 by family) (weeks 2–5). Progress: `tools/extract_commands.py` → `insight_data/commands.jsonl`, 1,381 kept commands in 503 families (2026-11-11, after section 15; 1,376 after Batch D, 1,345 after Batch C, 1,297 on 2026-11-10, 1,189 on 2026-11-08). New source `insight_data/curated_commands.txt`: 168 synthetic attacker one-liners written by Claude (RFC 5737/.example addresses only, every reply reviewed), to cover persistence, stealth, defense impairment, C2, lateral movement and exfiltration. They are not captured data: say so in the report. Next: labeling. Ready (2026-11-11): labeling model = Claude in a separate chat (Malak); family tags fixed (quote-aware split, no URL/redirection details: 503 families); stable ids (`cmd-` + hash); `insight_data/LABELING_PROMPT.md` + `tools/label_batches.py` (28 batches, schema check, merge into `labeled.jsonl`). Done 2026-11-11: 28 batches labeled and every entry reviewed (74/1,381 fixed); merged into `labeled.jsonl` 2026-11-13 (`efc6139`). Rare-tactic fill (2026-11-13, PERSONA_ISSUES 16): lateral movement had 4 families, exfiltration 9, collection 10, so 50 more curated lines → 1,431 kept commands, 537 families, label batch 29 (labeled by Sonnet 5.5, reviewed 2026-11-13: 2/50 fixed; `labeled.jsonl` = 1,431, 1,355 ok + 76 fixed; families per stage now lateral movement 8, collection 12, C2 17, exfiltration 20, defense impairment 23). Next: split. Plan: extract commands already in the repo (dataset `input`s, commands the deterministic code handles, golden test commands); dedupe, tag family, cap per family/tactic; large model labels with the fixed prompt (`SYSTEM_PROMPT` v2 in `backend/insight_schema.py`; v1 approved 2026-11-07, v2 approved 2026-11-11 before labeling) and rules; Claude reviews every entry; validate every row in code; split by family; freeze the test set before training. More sources (Atomic Red Team, GTFOBins, generated fill, injection/obfuscation set) only if needed.
- [x] **5.5 Baseline evaluation** (done 2026-11-30: 2B zero-shot stage acc 0.485, 4B 0.644) (week 5): untouched base model on the test set: valid-JSON rate, stage accuracy/macro-F1, danger accuracy, injection pass rate, latency.
- [x] **5.6 Fine-tuning** (done 2026-11-30 on RunPod RTX 4090, not free Colab/Kaggle; 2B deployed by the pre-registered latency rule; details and all numbers in CLAUDE.md "Fine-tuning process") (weeks 6–7): Unsloth bf16 LoRA on free Colab/Kaggle, `transformers` v5, loss on assistant reply only, thinking off; export GGUF; check the inference chat template matches training. 2–3 runs max.
- [x] **5.7 Integration and final evaluation** (done except AWS latency: `backend/insight_model.py` + danger floor, lab chain verified 2026-12-11; floor v1 test: danger acc 0.845 → 0.908, critical 0/18 → 13/18) (weeks 8–9): plug the GGUF into the 5.2 slot; fine-tuned vs base on the same test set; prompt-injection tests (instructions inside commands, fake JSON, long inputs); latency on the target instance; results chapter.

- [ ] **5.8 Open** (from the 2026-12-06 meeting summary): validate danger floor v1.1/v1.2 on fresh lab sessions; hand audit of ~50 test rows for an intent/effect accuracy figure; latency on the real EC2 instance with explicit llama.cpp threads; strip shell comments before inference (code only); "model interpretation" label in the dashboard. Model stays v1 (Malak, 2026-12-19): data v2 + retrain is future work.

## Phase 6 — Dashboard (weeks 5–9) **[Q2]**

Stack (2026-10-28): plain HTML/CSS/JS in `backend/static/`, served by the backend; no build step, no CDN.

- [x] Live session list and per-command timeline (insight shown as "pending" until Phase 5), project palette. Browser-tested with live SSH sessions 2026-10-28.
- [x] Attacker text only via `textContent`; ANSI/control codes removed, bidi/zero-width characters shown as `[U+XXXX]`; long responses folded; report Markdown built from DOM nodes (no HTML). Strict CSP, Host check (DNS rebinding), `/events` requires `application/json` (no cross-site forgery).
- [x] Session library: list, filter by IP, open any past session; link per session (`#<session_id>`).
- [x] Location and network (ASN) per session, country code in the library, DB-IP credit link in the footer.
- [ ] No login (decided 2026-10-28): bound to a loopback address on the instance, never reachable from the internet.

## Phase 7 — Threat report service (weeks 6–8)

- [x] Report worker in `backend/report_worker.py` (2026-12-12): always stores a report (ok / partial / failed = code-written sections only); dashboard badges.
- [x] Local open-source report model (Qwen3.5-2B, llama-server on 8081), measured 2026-12-12 (prompt v4: 8/9 ok, but only ~19/41 techniques fit their commands): kept as a proof of concept (`AEGIS_REPORT_ENGINE=local`).
- [x] Claude on Amazon Bedrock as the main report engine (Malak with her supervisor, 2026-12-17): `backend/report_bedrock.py`, whole session JSON in, whole Markdown report out; code escapes, defangs and flags (unknown ATT&CK IDs, IPs/URLs not in the session, missing sections). Unit-tested with a fake client only.
- [ ] Choose the Claude model (Opus / Sonnet / Haiku 5.5, EU profile) and decide whether sessions without commands get an AI report.
- [ ] First real Bedrock call once the AWS account exists: model access in `eu-central-1`, cost per report, time, report quality on the 9 playbooks.
- [ ] Verify Bedrock prices and whether the AWS credit covers Anthropic models on Bedrock.

## Phase 8 — AWS deployment (weeks 9–11) (AWS layout is decided when this phase starts)

- [ ] Region, instance size, one instance for everything (decided 2026-10-24); security group opens the honeypot port only, dashboard never public.
- [ ] Cost flags: always-on instances, public IPv4 (charged hourly), data transfer, CloudWatch log volume, Bedrock calls.
- [ ] Lab-only first: honeypot port open to your own IP only.

## Phase 9 — Evaluation, documentation, defense prep (weeks 10–13)

- [ ] Experiments: fingerprinting checks before/after Phase 1, fallback rate, insight model metrics, end-to-end latency, report quality.
- [ ] Academic report chapters, decision log, honest limitations (Paramiko algorithm gaps, simulated network, lab-only data, synthetic curated commands in the insight dataset, bounded loops/fork bombs end in a "waiting" terminal).
- [ ] Committee Q&A prep and a recorded demo as backup.

## Phase 10 — Stretch: public internet exposure (only if time allows)

- [ ] Check AWS acceptable-use policy, data retention, Egyptian law and university rules on collecting attacker data (IPs, credentials) first.

---

## Open questions

- **Q1 Transport and storage.** Decided 2026-10-28: HTTP events → backend → one SQLite file → live push to dashboard. ELK rejected: Elasticsearch needs several GB of RAM, which means a paid instance size.
- **Q2 Dashboard stack.** Any skills or supervisor preference (React, plain HTML, Python)?
- **Q3 Insight model approach.** Does the supervisor require fine-tuning, or is it your choice?
- **Q4 Label schema.** Stage = Cyber Kill Chain stages or MITRE ATT&CK tactics? Danger = 5 levels matching the report (INFORMATIONAL…CRITICAL)?
- **Q5 Auth policy.** Keep "accept any password" or make it realistic (fail N times / small credential list)? And fix the persona: EC2 Ubuntu doesn't allow password login by default.
- **Q6 Dataset origin.** Where did `dataset_cleaned.json` come from? Were the outputs captured on a real machine?
- **Q7 Network commands.** Should `curl`/`wget` pretend to succeed (fake file in the VFS) or fail like a host with no internet?
- **Q8 University.** Supervisor expectations, deliverables, template, intermediate milestones?
