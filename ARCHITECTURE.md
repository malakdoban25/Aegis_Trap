# CLAUDE.md

## Project Overview
LLM-powered SSH honeypot simulating Ubuntu 22.04 on AWS EC2. Attackers connect via SSH (port 2222), commands are handled deterministically where possible, with BidoShafie/honeypot-qwen2.5-1.5b as fallback. Sessions are logged and analyzed for threats post-disconnect.

## Architecture

Processing is layered: **deterministic persona/dynamic handlers** (state_manager.py) → **virtual filesystem** (vfs.py) → **unknown-executable guard** → **RAG-grounded LLM fallback** (llm.py).

### Command Routing Order (exact priority)
1. **PERSONA** — COMMAND_MAP exact match (~154 entries) → PERSONA_DATA (~208 keys, hardcoded dict in state_manager.py)
2. **DYNAMIC** — `_get_dynamic_response()`: time-sensitive, process/resource, piped fingerprinting, recon, history; includes STATIC_RESPONSES (curl, wget, python3/pip3, which) and _PIPED_RESPONSES lookups
3. **PRIVILEGE** — sudo/su/permission-denied simulation
4. **VFS** — file operations via vfs.py (cd, ls, pwd, mkdir, touch, rm, cp, mv, cat, echo, find). `ls`/`rm`/`cp`/`mv` accept multiple operands; `cat` already did.
4.4. **ABSOLUTE-PATH EXECUTION** — when `cmdline` starts with `/` (a path typed as a command), mirror bash: `/root` and sensitive root-only files (`_PERMISSION_DENIED_FILES`) → `bash: <path>: Permission denied`; an existing file **outside** the standard bin dirs (`/bin`,`/usr/bin`,`/sbin`,`/usr/sbin`,`/usr/local/{bin,sbin}`) is non-executable → `Permission denied`; a directory → `Is a directory`; a non-existent path → `No such file or directory`; a binary **inside** a bin dir falls through to normal routing ("runs"). This replaces the earlier behavior where absolute-path invocations all fell through to the LLM.
4.5. **UNKNOWN-EXECUTABLE** — `extract_base_cmd()` applied after the absolute-path guard; if base is in `_LLM_EXCLUDED_BINARIES` or is not in `_KNOWN_DETERMINISTIC ∪ _LLM_SIMULATED_BINARIES`, returns `bash: <cmd>: command not found` deterministically (chain segments use `bash: line 1: <cmd>: command not found`). If stderr is redirected to `/dev/null`, the visible response is empty while the event is still logged to `logs/unknown_commands.log` (JSONL).
5. **LLM** — BidoShafie/honeypot-qwen2.5-1.5b fallback. Five-stage pipeline (see "LLM Inference Pipeline" below): BM25 RAG retrieval (k=_RAG_K=1, same_base_only=True, score≥_RAG_MIN_SCORE=3.5, margin≥_RAG_MIN_MARGIN=0.5) → prompt assembly with example injection → `LlamaRAMCache` KV-prefix reuse → greedy generation under inference lock → response cleaning. Minimal persona-context prompt (hostname, user, OS, kernel, cwd).

### Data Flow
```
SSH client → ssh_server.py (Paramiko, per-connection thread)
  → creates per-session VFS via create_session_vfs()
  → llm.answer(command, username, client_ip, client_port, vfs=session_vfs)
    → state_manager.build_prompt(vfs=) → update_state_and_snapshot(vfs=)
      → unmatched-quote check → variable expansion → glob expansion → persona → dynamic → privilege → VFS → absolute-path guard → unknown-executable check → persona-context LLM prompt
    → if direct response: bypass LLM; else: run BidoShafie/honeypot-qwen2.5-1.5b (thread-locked)
  → send response → accumulate (cmd, response, ts) in-memory transcript → on disconnect: write session JSON → spawn Bedrock report thread
```

### LLM Inference Pipeline

When a command falls through all four deterministic tiers, `llm.answer()` runs the following pipeline in `Honeypot/llm.py`:

1. **BM25 RAG retrieval** (`_find_similar_examples`) — tokenize the incoming command (whitespace + `/` split, kept as a list so term frequency is preserved), then call `BM25Okapi.get_scores()` over the pre-built index of all 1,651 dataset entries. Retrieval applies three gates: (a) `same_base_only=True` — only entries whose base executable matches the input's base are eligible (prevents cross-family contamination e.g. `lz` pulling an `ls` example); (b) `score >= _RAG_MIN_SCORE = 3.5` — absolute floor, tuned 2026-05-07; (c) margin check `top1 - top2 >= _RAG_MIN_MARGIN = 0.5` — rejects tight near-ties. Exact normalized dataset matches bypass score/margin rejection even when BM25 ties rank a sibling command first; verified self-retrieval is 1651/1651 after this fix. Returns `_RAG_K = 1` example (k>1 is unproven). Base commands cached in `self._entry_bases` list at load time. `extract_base_cmd()` shared from `shell_utils.py`.
2. **Prompt assembly** — `state_manager.build_prompt()` constructs: instruction line + persona block (hostname / private IP / instance / CPU / OS / kernel / user / cwd) + `$ {cmdline}\n`. `_augment_prompt_with_examples()` then inserts the retrieved example between the persona block and the final command line as an in-context demonstration.
3. **KV prefix cache reuse** — at model-load time, `Llama.set_cache(LlamaRAMCache(capacity_bytes=2 << 30))` enables automatic prefix caching. On every `__call__`, llama-cpp tokenizes the prompt, finds the longest token-prefix shared with any cached prior prompt, restores the saved KV-cache for that prefix, and skips re-running prefill on it. The instruction + hardcoded persona fields (everything up to `User:`) are byte-identical across all calls — that prefix is prefilled exactly once on the first invocation and reused thereafter. Subsequent commands at the same `(user, cwd)` reuse even more of the prefix. Output is mathematically identical to a fresh evaluation under greedy decoding (`temperature=0.0`).
4. **Greedy generation** — serialized through `inference_lock`. Parameters: `temperature=0.0`, `top_p=1.0`, `repeat_penalty=1.1`, `max_tokens=512`, `stop=["\n$ ", "\nubuntu@", "\n\n\n"]`.
5. **Response cleaning** — truncate at the first stop-token occurrence, drop any line beginning with `$ ` (fabricated next-turn prompt), strip markdown code fences, return `(response, used_llm=True)`.

### Key Design Decisions
- **Per-session VFS**: each SSH session gets an isolated VirtualFileSystem via `create_session_vfs()` in state_manager.py. The `vfs` instance is threaded as a keyword-only param through `answer()` → `build_prompt()` → `update_state_and_snapshot()` and all internal helpers (`_expand_variables`, `_get_dynamic_response`, `_handle_history`). Session VFS is discarded on disconnect.
- **RAG is allowlisted by executable family**: same-base BM25 is only reached after the unknown-executable guard. Correctly spelled real command families in `_LLM_SIMULATED_BINARIES` may use RAG/LLM for unsupported flags, bad arguments, and intentionally trained error cases. Typos/fake binaries such as `ifconfigg`, dropped payload paths, and explicitly absent persona tools are handled before LLM fallback.
- **`client_port` threading**: `client_port` is passed through the same chain as `client_ip` — present in `answer()`, `build_prompt()`, and `update_state_and_snapshot()`.
- **Thread-safe inference**: threading.Lock() serializes LLM generation
- **No os.path.join in VFS**: paths split/joined with `/` to avoid Windows separators
- **Persona data hardcoded**: PERSONA_DATA dict (~208 keys) defined inline in state_manager.py — no external file dependency (read-only, safely shared across sessions)
- **Dynamic prompt CWD**: the shell prompt is rebuilt on every command iteration from `session_vfs.cwd`; `~` is shown when cwd == `/home/ubuntu`.
- **Deterministic response delay**: `time.sleep(random.uniform(0.5, 0.9))` applied before returning any direct (non-LLM) response in `llm.py` to mimic real shell latency.
- **Absolute-path invocation model**: bash-accurate semantics for a path typed as a command (see routing tier 4.4). Only `/root` + sensitive files deny; readable/system binaries do not. The same `_PERMISSION_DENIED_FILES` set governs both `cat` (read) and absolute-path invocation, so sensitive files (e.g. SSH host private keys, `shadow.bak`) never `cat` to a misleading blank.
- **Glob expansion**: `_expand_globs()` (in state_manager.py) runs after variable expansion and expands **unquoted** `*`/`?`/`[` tokens against the VFS, **only** for file commands (`_GLOB_COMMANDS = {ls, cat, rm, cp, mv, echo, find}`), relative to cwd, no-match→literal (no nullglob), dotfiles hidden unless the pattern starts with `.`. Quote-aware (`_glob_tokenize`) so `find -name "*.py"` stays literal. A command line with no wildcard char, or whose base is not a file command, is returned unchanged (provable no-op) — LLM/RAG and security-guard paths are never touched.
- **Authentication**: accepts any non-root credentials immediately on first attempt (`AUTH_SUCCESSFUL`). `root` login is rejected with `AUTH_FAILED` (mirrors real Ubuntu EC2 `PermitRootLogin no`). Brute-force simulation (8–20 attempt requirement, per-IP tracking, 2s delay) is temporarily disabled for testing.

## Instance Persona (AWS EC2 eu-central-1, Frankfurt)

All values hardcoded — never read from real host. New deterministic commands MUST use these:

| Attribute | Value |
|-----------|-------|
| Hostname | ip-172-31-37-204 |
| Private IP | 172.31.37.204 |
| Public IP | 18.157.152.143 |
| Subnet / Gateway / DNS | 172.31.32.0/20 / 172.31.32.1 / 172.31.0.2 |
| MAC | 06:5e:23:8d:81:f1 |
| OS / Kernel | Ubuntu 22.04.5 LTS / 6.8.0-1046-aws |
| Hypervisor | KVM (AWS Nitro) |
| CPU | Intel Xeon Platinum 8259CL @ 2.50GHz, 2 vCPUs (t3.small) |
| RAM / Disk | ~1.9GB / /dev/nvme0n1 20GB NVMe ~2.1GB used |
| User | ubuntu (uid=1000, sudo group, non-root) |
| FQDN | ip-172-31-37-204.eu-central-1.compute.internal |

- All accepted non-root usernames are treated as ubuntu non-root for filesystem/persona purposes; root SSH login is rejected. sudo -l shows ALL:ALL but all sudo attempts fail (intentional engagement bait).
- FAKE_BOOT_TIME: random 15-45 days before now, consistent across all time commands. Minimal server profile (no web/db/GPU).

## Project File Structure

```text
.
|-- CLAUDE.md
|-- README.md
|-- dataset_cleaned.json
|-- Honeypot_Qwen_Training.ipynb
|-- Explanation-Files/
|   |-- 1-Whole-system-architecture.md
|   |-- 2-Command-routing-pipeline.md
|   |-- 3-Persona-and-fake-AWS-Ubuntu-Machine.md
|   |-- 4-Virtual-filesystem.md
|   |-- 5-LLM-fallback-and-RAG.md
|   |-- Dynamic-Command-Simulation.md
|   `-- Unknown-Executable-and-safety-policy.md
|-- Honeypot/
|   |-- main.py
|   |-- ssh_server.py
|   |-- shell_utils.py
|   |-- llm.py
|   |-- state_manager.py
|   |-- vfs.py
|   |-- bedrock_analyzer.py
|   |-- server.key
|   |-- server.key.pub
|   |-- logs/
|   |   |-- auth.log
|   |   |-- unknown_commands.log
|   |   |-- sessions/
|   |   `-- reports/
|   `-- graphify-out/
`-- graphify-out/
```

Generated/cache folders such as `.venv/`, `__pycache__/`, `.git/`, `.agent/`, `.agents/`, and `.claude/` may exist locally but are not part of the runtime source layout above.

## File Reference

| File | Role |
|------|------|
| `Honeypot/main.py` | Entry point |
| `Honeypot/ssh_server.py` | Paramiko SSH server, per-connection threading, per-session VFS creation, root-login rejection, realistic Ubuntu MOTD banner, dynamic CWD shell prompt rebuilt per command, nc-listen hang mode, session logging |
| `Honeypot/shell_utils.py` | Shared `extract_base_cmd(s)` helper — strips env-prefix tokens, normalizes absolute/relative paths to basename, handles semicolon/`&&` separators, handles unmatched-quote input. Used by both `llm.py` (RAG base filtering) and `state_manager.py` (unknown-executable handler) |
| `Honeypot/llm.py` | Model loading with `LlamaRAMCache` (2 GiB KV prefix cache) enabled via `Llama.set_cache()`, RAG retrieval with `same_base_only`, score/margin gating, `_RAG_K`/`_RAG_MIN_SCORE`/`_RAG_MIN_MARGIN` constants, `_augment_prompt_with_examples`, `answer(client_port, vfs=)` with inference lock, `random.uniform(0.5, 0.9)s` delay on direct responses, response cleaning |
| `Honeypot/state_manager.py` | Hardcoded PERSONA_DATA + command routing: persona/dynamic/privilege/VFS/absolute-path/unknown-executable dispatch, pre-gate wget/nc simulations, `_KNOWN_DETERMINISTIC`, `_LLM_EXCLUDED_BINARIES`, and `_LLM_SIMULATED_BINARIES` frozensets, `_PERMISSION_DENIED_FILES` set (governs both `cat` and absolute-path invocation), glob expansion (`_GLOB_COMMANDS`, `_glob_tokenize`, `_expand_globs`), prompt building, `create_session_vfs()` factory, shell variable expansion, `_log_unknown_command()` Phase 5a logger |
| `Honeypot/vfs.py` | In-memory VFS: Directory dataclass tree with subdirs/files/contents/owners/mtimes/subdir modes, user-owned file creation, `create_file()` support for deterministic wget downloads, `glob()` pattern matcher, multi-operand `do_ls`/`do_rm`/`do_cp`/`do_mv` (single-arg paths factored into `_rm_one`/`_cp_one`/`_mv_one`) |
| `Honeypot/bedrock_analyzer.py` | Post-session Bedrock analyst report generator (Claude Sonnet 4.6 via Bedrock Converse API, temperature=0, strict 9-section template). Enriches the prompt with unknown-command events matched by attacker IP, port, and session time. Uses the verified EU inference profile by default and gracefully skips if boto3 missing or AWS unreachable. |
| `Honeypot/logs/auth.log` | Global auth log — one line per attempt from all IPs (Cowrie-style, including root rejections and other failed-only IPs) |
| `Honeypot/logs/sessions/` | Per-session structured JSON: honeypot context, credential history, transcript (command+response+timestamp only — no RAG internals, no nc hang sentinel) |
| `Honeypot/logs/reports/` | Bedrock analyst reports (markdown) — one per authenticated session |
| `Honeypot/logs/unknown_commands.log` | Phase 5a JSONL append-only log — one record per unknown-executable trigger: `{ts, client_ip, client_port, raw, base}` |
| `Honeypot/server.key` / `server.key.pub` | Paramiko RSA host key (checked into repo) |
| `Explanation-Files/` | Long-form architecture and implementation explanation docs prepared for Notion/project documentation |
| `dataset_cleaned.json` | Training dataset used for LLM fine-tuning and BM25 RAG examples (root of repo) |
| `Honeypot_Qwen_Training.ipynb` | Honeypot training notebook |
| `graphify-out/` / `Honeypot/graphify-out/` | Generated Graphify knowledge-graph outputs |

## Deterministic Command Coverage

**Persona (COMMAND_MAP ~154 commands → PERSONA_DATA ~208 keys)**: uname variants (including uname -smr), hostname, whoami, id, cat /etc/passwd, cat /etc/os-release, cat /etc/issue (returns `Ubuntu 22.04.5 LTS \n \l\n`), ip addr, lscpu, dmidecode, /proc files (cpuinfo/meminfo/net/route/cgroup), cat /etc/login.defs, sudo -l, lsblk, lsmod, lshw, lsusb, env, printenv, getent, groups, finger, logname, sestatus, getenforce, capsh, aa-status, echo $VAR variants, `cat /proc/self/exe` → `proc_self_exe` (64-byte ELF header / garbled binary content), etc. All data hardcoded inline in state_manager.py (no external file). PERSONA_DATA has additional keys beyond COMMAND_MAP entries because some responses are shared across exact commands, some are used by `_DYNAMIC_DISPATCH` and pattern-matching handlers (echo $VAR, getent group X, printenv X), and some support other routing in `update_state_and_snapshot()`.

**Dynamic responses**: uptime/date/w/who/last (time-computed from FAKE_BOOT_TIME with attacker IP), ps/df/free/netstat/ss/lsof (static realistic output), systemctl/journalctl (boot-time aware, fallback on error), history (pre-seeded .bash_history + live session commands appended via VFS, supports `history N`, `history | grep`, `history -c`), cat ~/.bash_history.

**Pre-gate dynamic handlers** (run before the `DYNAMIC_COMMANDS` gate in `_get_dynamic_response()`): `wget <url>` — simulates a 200 OK download, creates the file in VFS via `create_file()`, suppresses output with `-q`, uses `-O <path>` for target path; `wget -qO- ifconfig.me` still exact-matches STATIC_RESPONSES first. `nc/ncat/netcat -l[v][p] <port>` — returns `Listening on [0.0.0.0] (family 0, port <port>)` (with `-v`) or empty string (without `-v`), both appended with sentinel `"\x00__HANG__\x00"`; ssh_server.py detects this sentinel, strips it before logging/transcript, then enters a recv loop that echoes printable input and breaks on Ctrl+C (`\x03`). Sentinel must never appear in session JSON transcripts.

**Static responses (STATIC_RESPONSES, 27 entries)**: curl ifconfig.me + 6 variants + `wget -qO- ifconfig.me` (all return fixed public IP 18.157.152.143), python3/pip3/python/pip --version, which (13 binaries): `which nc` → `/usr/bin/nc`, `which ncat` → `/usr/bin/ncat`, `which netcat` → `/usr/bin/nc.openbsd`, others return standard paths. Handled by exact-match lookup before dynamic dispatch, after persona.

**Piped fingerprinting (_PIPED_RESPONSES, 32 entries)**: lscpu|grep, dmidecode|grep, lspci|grep, lsblk|grep, lsmod|grep, dmesg|grep, /proc greps — prevents LLM leaking real host hardware info.

**AWS IMDS simulation (_IMDS_RESPONSES, 10 entries)**: curl/wget requests to `169.254.169.254` — returns fake instance metadata (instance-id, local/public IPv4, hostname, instance-identity document, IAM credentials endpoint, etc.).

**Dynamic dispatch (_DYNAMIC_DISPATCH, 50 handlers)**: time-aware commands (uptime, date variants, w, who, last), process listing (ps aux/ef/forest, pstree), resource commands (df, free, netstat, ss, lsof), systemctl/journalctl (boot-time aware), crontab -l.

**Privilege simulation**: sudo → password fail, su → `Authentication failure` (for `root`/`ubuntu`/no target) or `su: user <name> does not exist` (for unknown users — no password prompt), passwd → token error, `cat` of any path in `_PERMISSION_DENIED_FILES` → permission denied (now covers `/etc/shadow*`/`/etc/gshadow*`, `/etc/sudoers*`, `/var/log/{auth,syslog,kern,btmp}.log`, SSH host **private** keys `/etc/ssh/ssh_host_*_key`, `/var/backups/{shadow,gshadow}.bak`, `/root/.*` secrets), ls/cd /root → permission denied, chmod → silent success for user-owned files/dirs / `Operation not permitted` for system-owned (ownership tracked per-file via `file_owners`/`subdir_owners`); chown → operation not permitted.

**VFS (vfs.py)**: 21 top-level dirs (loop-created + `/proc` with version file). `/root` and `/lost+found` are `drwx------` root-only (`/root` access additionally blocked by the privilege tier); `/tmp` and `/var/tmp` are sticky `drwxrwxrwt`. Populated to look lived-in:
- **Binaries as listing-only empty files**: `/bin`+`/usr/bin` (~200 coreutils/tools), `/sbin`+`/usr/sbin` (~90 admin tools). `ls` shows them but `cat`/invocation of one is blank (size 0 in `ls -l`) — the one deliberate cosmetic gap (real binaries are ELF garbage).
- **/dev** (null, zero, urandom, nvme0n1/nvme0n1p1…, pts/shm/… subdirs), **/sys** (block/class/kernel/… subdirs), **/boot** (vmlinuz/initrd/config/System.map for `6.8.0-1046-aws` + grub/), **/run**, **/snap**, **/tmp** (`.X11-unix`, `systemd-private-*` dirs), **/lib** + **/usr/{lib,share,local}** skeletons.
- **/etc** files + many subdirs (cron.{d,daily,hourly,weekly,monthly}, netplan, pam.d, default, ufw, logrotate.d, ssh/{sshd_config.d,ssh_config.d}+host-key files, …) seeded from PERSONA_DATA, plus readable content files: `apt/sources.list`, `netplan/50-cloud-init.yaml` (interface `ens5`/DHCP, MAC-matched), `mtab` (consistent with `fstab`).
- **/home/ubuntu** (.bashrc/.profile/.bash_logout/.bash_history[20 cmds], .selected_editor, .cache/, .local/, .gnupg/, .viminfo/.lesshst) including **.ssh/** with `authorized_keys`, `known_hosts`, an **id_rsa private-key bait** (`-rw-------`, readable as the ubuntu user) + `id_rsa.pub`.
- **/var** expanded: lib/cache/spool/backups/mail/tmp + /var/log (dpkg.log + `apt/history.log` readable and consistent; auth/syslog/kern/btmp permission-denied; fail2ban.log/ufw.log/cloud-init*/wtmp/lastlog readable).

CWD starts at /home/ubuntu. `vfs.oldpwd` tracks previous cwd (for `$OLDPWD`). Tilde expansion in `_resolve_path`. Supports cd, ls (-l/-a/-la; **multiple operands** — loose files inline, each dir under a `name:` header), pwd, mkdir (-p), touch, rm (-r; **multiple operands**), cp/mv (**multiple sources → destination dir**; single-pair logic in `_cp_one`/`_mv_one`), cat (multiple file args), echo (with >/>>), ln/chown (permission denied), chmod (ownership-aware — see Privilege simulation), find (`find /` → LLM fallthrough; **multiple path operands**; all other paths deterministic; unsupported flags -exec/-perm/-mtime/-ctime/-newer always fall through regardless of path; re-parsed via shlex.split to preserve multi-char flags like -name), and `glob(pattern)` for shell-style wildcard expansion (driven by `_expand_globs` — see Key Design Decisions). Bare `ls` filters dotfiles; `-l` shows permissions/owner/group/size/date. `_RESTRICTED_FILES` (shown `-rw-------`) = `.bash_history`, `authorized_keys`, `id_rsa`, `id_ed25519`, `.viminfo`, `.lesshst`, `.python_history`, `.mysql_history`; `_RESTRICTED_DIRS` (`drwx------`) = `.ssh`, `.gnupg`. Shell variable expansion (`$HOME`, `$PWD`, `$USER`, `$SHELL`, `$PATH`, `$BASH_VERSION`, `$UID`, `$EUID`, etc.) applied before dispatch via `_expand_variables()`. Unmatched quotes return `bash: unexpected EOF while looking for matching` error before dispatch. Directory dataclass fields: `subdirs`, `files`, `contents`, `file_owners` (filename → (owner,group)), `file_mtimes`, `subdir_owners`, `subdir_mtimes`, `subdir_modes` (subdir name → permission string). `do_echo`/`do_cp`/`do_mv` take a `username` kwarg and set `file_owners` on created/destination files. `create_file(path, content, owner)` creates a file at any VFS path with owner attribution (used by wget handler).

## RAG and Unknown-Command Policy

The RAG system is intentionally conservative: it should ground the LLM on nearby dataset examples only when the command's executable family is plausible for this honeypot persona.

- **Base extraction**: `Honeypot/shell_utils.py::extract_base_cmd()` strips environment-prefix tokens (`KEY=VALUE`), normalizes absolute/relative executable paths to basename, and looks only at the first unquoted command segment before `;` or `&&`. This keeps `nproc;free -m;df -h` from being mistaken for executable `nproc;free`.
- **Deterministic first**: exact `COMMAND_MAP`, static/dynamic responses, privilege simulation, and VFS commands always run before the unknown-executable guard. Exact absent-tool responses such as `python --version` and `pip --version` therefore remain deterministic.
- **Explicit denylist**: `_LLM_EXCLUDED_BINARIES` overrides broad deterministic-base membership. This prevents exact deterministic entries like `python --version` from accidentally allowing arbitrary `python exploit.py` or `pip install ...` to reach the LLM. Current excluded persona-absent families include `python`, `pip`, `docker`, `mysql`, `node`, `java`, `npm`, `yum`, `dnf`, `pacman`, `nvidia-smi`, `kubectl`, `traceroute`, `whois`, `locate`, `7z`, and `masscan`.
- **LLM allowlist**: `_LLM_SIMULATED_BINARIES` is a human-reviewed, dataset-derived whitelist of real/plausible command families whose unsupported variants may fall through to RAG/LLM. It includes real commands with trained error cases; an error output in the dataset is not by itself a reason to block the base executable.
- **Typo/fake binaries**: misspelled or fake executable names (`ifconfigg`, `iffconfig`, `fakebinary`, `./xmrig`, `/tmp/payload`, URL strings typed as commands) are not allowlisted. They return shell-level command/path errors deterministically instead of consuming LLM time or hallucinating capabilities.
- **Bad arguments to real commands**: correctly spelled real command families with wrong flags or failing workflows (`ifconfig --wrong`, `stty ...`, `sudoedit ...`, package-manager permission errors, etc.) may reach RAG/LLM if not covered deterministically, because those error behaviors are part of the training corpus.
- **Command sequences**: unquoted `;` and `&&` are split only for deterministic execution. If every segment returns a direct response, outputs are combined. If any segment needs LLM simulation, the whole original command falls through so shell constructs such as `for ...; do ...; done` can be modeled by RAG/LLM.
- **stderr redirection**: unknown/excluded command-not-found output is suppressed when common stderr-to-`/dev/null` forms are present (`2>/dev/null`, `2>>/dev/null`, `&>/dev/null`, `>/dev/null 2>&1`), while the event is still logged for audit.
- **Post-session report enrichment**: `bedrock_analyzer.py` reads `logs/unknown_commands.log`, matches records to the session by attacker IP, port, and time window, and passes those events to Bedrock as `UNKNOWN COMMAND EVENTS`. The report should treat them as attacker behavior evidence (typo/fake/absent executable attempts) in the timeline or Analyst Notes, not as internal routing/RAG implementation details.

**Persona overrides in state_manager.py**: lscpu, ip route/ip r (gateway), /proc/cpuinfo, /proc/meminfo, /proc/net/route — overwritten after PERSONA_DATA dict definition to replace WSL/host artifacts with correct AWS values (KVM/Nitro, 172.31.32.1 gateway, 2-vCPU Xeon Platinum 8259CL, ~1.9GB RAM).

## Rules for Claude Code

1. **Only implement what is explicitly requested** — no improvements, enhancements, refactoring, or "while we're here" changes
2. **Minimal changes only** — modify exact lines/functions requested, preserve existing style
3. **If unclear, ASK and WAIT** — don't guess or implement multiple interpretations
4. **Verify** changes don't break existing functionality
5. **NEVER run git commands** — user handles all version control
6. Explain what you changed in 1-2 sentences max. If you can't implement as requested, explain why and wait.

## graphify

This project has a graphify knowledge graph at graphify-out/.

Rules:
- Before answering architecture or codebase questions, read graphify-out/GRAPH_REPORT.md for god nodes and community structure
- If graphify-out/wiki/index.md exists, navigate it instead of reading raw files
- After modifying code files in this session, run `graphify update .` to keep the graph current (AST-only, no API cost)
