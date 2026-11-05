# Phase 3 — issues found while integrating the dataset commands

Written 2026-11-04, after commit `7933222` (branch `deterministic-commands`).
Items marked **Fixed** were changed at Malak's request (1.1–1.8 on 2026-11-04);
nothing else in sections 1–3 has been changed in code. Each item says what is
wrong, why, and what a fix would touch. Decide per item; nothing here is
urgent for the lab demo except where marked **High**.

Labels: **High** = an attacker notices quickly or the data an analyst sees is
wrong; **Medium** = noticeable on a closer look; **Low** = cosmetic.

## 1. Bugs in commands that existed before Phase 3

| # | Issue | Why it is wrong | Fix would touch |
|---|---|---|---|
| 1.1 | **Fixed 2026-11-04.** `touch`, `mkdir`, `rm`, `cp`, `mv` and `echo > file` never checked write permission (`rm /etc/passwd` worked as ubuntu). | Now checked from the stored modes/owners (`vfs.can_write_dir`, `can_write_file`, `can_unlink`, incl. the sticky bit on `/tmp`); `rm -r` removes what it may and reports the rest. Every non-root login counts as the owner of `ubuntu` files (uid 1000). | Old `touch` also re-owned existing files and `echo >` re-owned overwritten files; both fixed. |
| 1.2 | **Fixed 2026-11-04.** Old commands took `>/dev/null`, `2>&1` as file names. | `state_manager._apply_redirections` now applies `>`, `>>`, `2>`, `2>&1`, `&>`, `<` (also unspaced, e.g. `id>>/tmp/o`) before the command runs; a target it cannot open stops the command (`-bash: /etc/x: Permission denied`). Old handlers return one string, so lines starting with `<cmd>: `, `bash: ` or `-bash: ` count as stderr. | Here-documents/here-strings (`<<`, `<<<`) are still not modelled. `echo '>' x` printed nothing (old echo treated a quoted `>` as a redirect); fixed. |
| 1.3 | **Fixed 2026-11-04.** `history \| tail -3` printed the whole history. | The history list now goes through the normal pipeline, so any filter works. | New finding: real bash lists the `history` command itself as the last entry; `_handle_history` leaves it out on purpose. Not changed — see 1.15. |
| 1.4 | **Fixed 2026-11-04.** `date` with arguments outside the table and `timedatectl` were "command not found". | `Honeypot/time_tools.py`: `date` with any `+FORMAT`, `-u`, `-R`, `-I`, `--rfc-3339`, `-d` (now/yesterday/@epoch/N days ago/ISO dates), `-s` (refused), `-r`; `timedatectl` status/show and polkit-refused `set-*`. Plain `date` printed `Nov 04`; coreutils pads with a space (`Nov  4`) — fixed. | Zone confirmed as `Africa/Cairo` (Malak, 2026-11-04) and now used everywhere (see 2.10). |
| 1.5 | **Fixed 2026-11-04.** `ps -e` printed the `ps -ef` table. | Table entry removed; the `ps` handler prints `PID TTY TIME CMD`, and PID 1 is named `systemd` (its kernel name). | — |
| 1.6 | **Not a bug (re-checked 2026-11-04).** No progress meter on `curl -T …` / `curl -d @- …` when curl's output goes to the terminal. | curl turns the meter off when it writes to a terminal; the honeypot session has a TTY. The capture ran without a TTY, which is why it shows the meter. When curl's output goes into a pipe the meter is now shown (see 1.7). | [verify] on the instance: `curl -T somefile ftp://…` in an interactive SSH session. |
| 1.7 | **Fixed 2026-11-04.** `curl URL \| head` ignored `head`. | In a pipeline curl is now a normal stage (`net_cmds.curl_stage`): its body flows into the next command, the meter and errors go to the terminal, and the fixed curl captures (e.g. `curl -s ipinfo.io`) still apply. | — |
| 1.8 | **Fixed 2026-11-04.** The old `wget` download reported a fake 1024-byte file at 3.81 MB/s with ASCII quotes, connected to any host, and wrote files without permission checks. | It now uses curl's body (empty, or the public IP for IP-echo sites), the same reachability rules (refused / no route / unresolvable / unrouted waits), `‘…’` quotes, and the write permission rules. | [verify] when `-O` points at an unwritable file, real wget may fail before connecting; here it fails after `Saving to:`. |
| 1.9 | **Low.** `nc -lvp 4444` prints `Listening on [0.0.0.0] (family 0, port 4444)`. | That is traditional netcat; the persona's nc is OpenBSD netcat 1.218 (see `nc -h` capture), which prints `Listening on 0.0.0.0 4444`. Unverified, check on the instance. | nc listen block in `_get_dynamic_response`. |
| 1.10 | **Low.** `ls -la` shows `..` as `root root` even when the parent is owned by ubuntu. | `do_ls` uses the seed owner for `..`. | `vfs.do_ls`. |
| 1.13 | **Medium.** `lsof -i` (now reachable with `2>/dev/null`) lists root's `sshd` sockets. | As a normal user lsof only shows the user's own processes; the capture shows only the header line. | Persona `lsof` tables. |
| 1.14 | **Low.** `ls -d DIR` prints nothing. | `-d` is not implemented in `vfs.do_ls`. | `vfs.do_ls`. |
| 1.15 | **Low.** `history` does not list itself as the last entry. | Real bash appends the current command before printing, so `history` ends with `N  history`. | `_handle_history` (removes the last session entry). |
| 1.16 | **Low.** `last` probably prints `Wed Nov 04` where real `last` pads the day with a space (`Wed Nov  4`), the same bug `date` had. | Unverified; the capture dates are all two-digit days. | `_fmt_last`. |
| 1.11 | **Low.** `true`, `false`, `:` were "command not found". **Fixed** because `&&`/`\|\|` depend on them. | Bash builtins. | — |
| 1.12 | **Test.** `test_golden` fails on some days for `ps aux`, `ps -ef`, `ps -e`, `ps aux --forest` (it failed before Phase 3 too). | The boot date prints as `Oct05`; the normaliser only replaces a month name followed by a word boundary, so the month changes the snapshot. | `tools/golden.py` `normalize` (match `\b(Jan|…)(?=\d)`). |

## 2. Persona data that is missing or likely incorrect

| # | Issue | Why it matters | Notes |
|---|---|---|---|
| 2.1 | **High.** No file in the VFS has a SUID/SGID bit. `ls -l /usr/bin/sudo` shows `-rwxr-xr-x`; `find / -perm -4000` returns nothing. | `find / -perm -4000 2>/dev/null` is the standard privilege-escalation check; an empty result on Ubuntu is impossible. | Needs the real list from the instance: `find / -perm -4000 -type f 2>/dev/null` and `-perm -2000`. From memory a stock 22.04 has `su sudo passwd chfn chsh gpasswd newgrp mount umount fusermount3`, `ssh-keysign`, `dbus-daemon-launch-helper`, `polkit-agent-helper-1`, `snap-confine` — **unverified, capture it**. Stored modes go in `Directory.file_modes`. |
| 2.2 | **High.** Only `/root` and `/lost+found` are private. `/tmp/systemd-private-*`, `/tmp/snap-private-tmp`, `/etc/ssl/private`, `/var/spool/cron/crontabs`, `/var/cache/ldconfig`, `/var/lib/polkit-1`, `/etc/polkit-1/localauthority`, `/var/lib/private` etc. are `drwxr-xr-x`. | `find /` as ubuntu should print a "Permission denied" line for each; `ls -l /tmp` shows the systemd-private dirs as world-readable. | Capture `find / -maxdepth 4 -type d ! -perm -o+r 2>/dev/null` (as root) on the instance. |
| 2.3 | **High.** `/etc/shadow` and `/etc/sudoers` show as `-rw-r--r-- root root 0` in `ls -l`, but `cat` says Permission denied. | Real: `-rw-r----- root shadow` (~1 KB) and `-r--r----- root root`. `ls` and `cat` contradict each other. | Store modes/groups/sizes for the sensitive files. |
| 2.4 | **Medium.** Every binary is an empty file: `ls -l /usr/bin/ls` → size `0` (capture: `135K Feb  8 2024`), `stat`, `find -size`, `du` agree with 0. | Sizes of 0 for every program are a tell. | Needs a size table (e.g. `ls -l /usr/bin /usr/sbin` from the instance); the VFS could keep a size without content. |
| 2.5 | **Medium.** `ncat` and `locate` are in `/usr/bin` in the VFS but are in `_ABSENT_BINARIES` (`command not found`). `which ncat` now returns nothing (Phase 3 honours the absent list), but `ls /usr/bin/ncat` still lists it. Also `gcc`, `g++`, `cc`, `make`, `git`, `socat`, `tmux` are in the VFS. | One of the two views is wrong. A stock EC2 22.04 server image does not ship gcc/make (unverified). | Decide per tool; capture `ls /usr/bin` on the instance. |
| 2.6 | **Medium.** `/proc` has no PID directories (`ls /proc` → one file). | `for pid in $(ls /proc/ \| grep -E '^[0-9]+$') …` (in the dataset) returns nothing; `/proc/1/cmdline` etc. are not readable. | Generate `/proc/<pid>/` entries from the `_PROCS` table. |
| 2.7 | **Medium.** `aa-status` (persona): `apparmor filesystem is not mounted.` / `apparmor module is loaded.` and `aa-enabled` = `No - disabled at boot`. | Stock EC2 22.04 runs AppArmor. The capture shows `apparmor module is loaded.` + `You do not have enough privilege to read the profile set.` | Check on the instance (`aa-status; aa-enabled`). |
| 2.8 | **Medium.** The journal shows `systemd-logind[234]`, but PID 234 is `systemd-timesyncd` in `ps`; logind is not in `ps` at all (known gap). | PIDs disagree between tools. | `_fmt_journalctl` / `_PROCS`. |
| 2.9 | **Medium.** `dmesg` alone/piped to tail now says `dmesg: read kernel buffer failed: Operation not permitted` (as the old root-only table already did), but the old fixed entries `dmesg \| grep -i hypervisor`, `dmesg \| grep -i virtual` return kernel lines. | Ubuntu 22.04 sets `kernel.dmesg_restrict=1`, so the error is right for ubuntu and the fixed entries contradict it. | Remove or gate the old `dmesg \| grep` entries. |
| 2.10 | **Fixed 2026-11-04.** The clock was a fixed EET +0200, `/etc/timezone` was empty, and file times (`ls -l`, `stat`, `find -mmin`) and the login banner used the host clock (UTC on EC2). | One zone for everything the attacker sees: `Honeypot/persona_clock.py` (Africa/Cairo, EET +0200 / EEST +0300 from the last Friday of April to the last Thursday of October). `/etc/timezone` reads `Africa/Cairo`. | Uses the host's tz database when present (Ubuntu), else the same rule built in; `tests/test_persona_clock.py` compares the two where both exist. Fixed captures dated February 2026 keep their +0200 (correct for winter). Analyst-side timestamps (session IDs, logs, report) stay on the host clock. |
| 2.11 | **Medium.** `sudo -l` → `(ALL : ALL) ALL` and every sudo asks for a password. | On a stock EC2 image `/etc/sudoers.d/90-cloud-init-users` gives `ubuntu ALL=(ALL) NOPASSWD:ALL`; real `sudo -l` shows `NOPASSWD: ALL` and sudo needs no password. Probably deliberate (no root shell); worth recording as a design choice in the thesis. | — |
| 2.12 | **Low.** Logging in as any name puts that name in `id`, `whoami`, `ps`, but `/etc/passwd` only has `ubuntu` (decided 2026-10-27: home stays `/home/ubuntu`). | `getent passwd $(whoami)` returns nothing for any login other than ubuntu. | Known; listed for completeness. |
| 2.13 | **Low.** `chage -l ubuntu` uses `Feb 10, 2026` (the VFS seed date) because the persona has no `/etc/shadow` content. | Real value is the instance's first-boot date. | Capture `sudo chage -l ubuntu`. |

## 3. Dataset rows that were not copied, and why

These captures are real, but they came from a different machine or state than
the persona. Copying them would make commands contradict each other, so the
persona value was used (your instruction of 2026-11-04).

- **Other machine** (interface `eth0`, MAC `fe80::c3b:7aff:fec1:d452`, gateway `172.31.0.1`, kernel `5.15.0-171-generic`, 4 CPUs / 8 GB, desktop install with `automatic-ubiquity`, logged in on `tty1` running `python3 ./collect.sh`): `ip -6 addr`, `ip -br a`, `ip route show table all`, `sysctl kernel.osrelease`, `uname -a | awk`, `sysctl -a | grep forward` (`eth0` keys), `ps -x`, `ps -aux`, `ps -elf`, `ps faux`, `pstree -u`, `ulimit -a` (8 GB numbers), `w -f/-i/-u`, `df -hh` (125 G disk), `dmesg | tail`, `printenv TERM` (`linux` = console), `LD_LIBRARY_PATH=/tmp id` (only `sudo` group), `getent group adm` (`syslog` only), `getent group lxd`, `lsblk -a` (extra loop devices), `mount -l -t ext4/tmpfs` (sizes), `find / -name '*.pem'` (ruby/twisted packages), `which php`, `which nmap`, `lsof -u root`.
- **Different resolver**: `nslookup` shows `Server: 172.31.0.2`; the persona's `/etc/resolv.conf` points to `127.0.0.53` (systemd-resolved), which is what nslookup prints there.
- **User not in `adm`**: every `journalctl` row ends with the `Hint: You are currently not seeing messages…` text; the persona's ubuntu is in `adm`, which hides that hint.
- **Different files**: `test.txt` existed (empty) during the capture, so `tar -x*f test.txt`, `gzip -d/-l test.txt`, `unzip test.txt`, `stat test.txt`, `file test.txt`, `crontab test.txt` show "corrupt archive" style errors. In the persona `test.txt` does not exist; once it is created, the same errors appear (tested).
- **Different network**: `192.168.1.1` answered ping (ttl 255) and refused SSH. From the persona's VPC, 192.168.x.x is unrouted, so ping times out and ssh hangs.
- **Capture artifacts** (commands run without a shell, so pipes and redirections became arguments): `chage -l root | grep …` (usage text), `tar … | curl … --data-binary` (`unrecognized option '--data-binary'`), `grep x ||`, `grep root \<`, `df -h \>\>`, `nproc; curl -O …; perl bot; mv bot /`, `[STDERR]:` prefix in `lsblk -j`, `\r\n` in ssh/scp output.
- **Random by nature**: `openssl rand`, `openssl passwd -1`, crypt salts, file hashes of `/etc/passwd` (content differs).
- **Interactive commands captured without a TTY**: `ssh root@localhost` / `scp … root@127.0.0.1:` print `Host key verification failed.` (copied as is). With a TTY real ssh asks `Are you sure you want to continue connecting (yes/no/[fingerprint])?` instead. `crontab -e` (`No modification made`) — with a TTY real crontab opens an editor.

## 4. Limits of the Phase 3 implementation

- **Network is simulated, nothing leaves the box.** DNS answers are stable fake addresses (same formula curl already used), except `example.com` and `google.com`, which use the captured real records. Real DNS lookups are possible and low-risk but would change hard rule 5; open decision for you. Every ping/dig/nslookup/host/ssh/scp/nc target is logged through `_log_net_request` into `logs/download_requests.log` (the file name now covers more than downloads).
- **ping** prints all replies at once (no one-per-second pacing). Without `-c` it prints 5 replies and waits for Ctrl+C; the statistics block is not printed on Ctrl+C.
- **ssh/scp** to unrouted or public hosts wait until Ctrl+C (real: "Connection timed out" after about 2 minutes). With `-o ConnectTimeout=N` they fail immediately.
- **Archives** are real VFS files with a tagged container inside, not real tar/gzip/zip bytes. They work within a session (create, list, extract, move, `file`). A real archive uploaded by SFTP cannot be listed or extracted (`not in gzip format`).
- **Interpreters never run attacker code.** `python3 -c` / `perl -e` answer common one-liners: printing a literal, hashing a literal, `crypt`, `os.setuid(0)`, `pty.spawn`. Reverse-shell one-liners (socket/connect) are logged with the callback IP and port, then hang. Anything else prints nothing. Script files (`bash x.sh`, `python3 x.py`) "run" with no output, the same policy as `./x.sh`.
- **awk and sed are subsets** (the common one-liner features); anything outside them gets gawk's/sed's syntax-error message.
- **Exit status** of old commands is guessed from their output (`_guess_status`): errors → 1, "command not found" → 127, grep with no match → 1. Some real values differ (e.g. `ls` on a missing file returns 2, we return 1).
- **crontab** is kept for the session only; it is logged as an event when installed.
- **5 dataset rows still reach the fallback:** `lsof -u root … | head`, `apt rdepends git` (the capture is cut off), `grep root \<`, `df -h \>\>` (both capture artifacts), `timeout 3 netstat -c` (continuous netstat not modelled).
- **`[verify]` strings:** 68 messages in the new modules follow the tools' source or format but were not in the capture (counts per file: sys_info 14, user_tools 17, net_cmds 16, archive_tools 13, others 8). Checking them on the instance would make them `[real]`.

## 5. Not verified in this pass

- The SSH layer tests (12) were skipped: `paramiko` and `fastapi` are not installed in this Python, and no venv exists. `ssh_server.py` was not changed; the new commands only use the existing HANG/PASSWORD/EXIT sentinels. A manual `ssh -p 2222` session is still worth doing before the next lab run.

## 6. Found by the Phase 4 lab playbooks (2026-11-05)

Found by running `tools/lab_playbooks.py` against the honeypot. Not changed in code (your rule of 2026-11-04). Items already listed above (SUID bits 2.1, `/etc/sudoers` mode 2.3, binary sizes 2.4) are not repeated.

| # | Issue | Why it is wrong | Fix would touch |
|---|---|---|---|
| 6.1 | **Fixed 2026-11-05.** `top -bn1` was `bash: top: command not found`. | `Honeypot/top_tool.py`: procps-ng 3.3.17 layout built from the persona's own `uptime`, `free` and `ps aux` (same PIDs, users, VIRT/RES, %MEM), so the tools agree. Options `-b -n -d -c -u/-U -p -o -w -v -h`; pipes and redirects work. Interactive `top` prints one screen and waits; `q` or Ctrl+C returns to the prompt (`ssh_server.py` hang loop, no echo for top). | [verify] on the instance: header/summary spacing, usage and error strings, `top -v`. [derived, not real]: SHR (72% of RES), TIME+ hundredths, %CPU all 0.0. Interactive top does not refresh every 3 s and ignores keys other than `q`. |
| 6.2 | **Fixed 2026-11-05.** `cat /etc/ssh/sshd_config` said `No such file or directory` while `grep -r` read the file. | The stale fixed reply in `state_manager` was removed; `cat` now reads the VFS file like every other tool. | New [verify]: the VFS file is a short 46-line version with most settings uncommented; the stock 22.04 file is mostly commented defaults (`#Port 22` …). Capture `cat /etc/ssh/sshd_config` on the instance and replace it. |
| 6.3 | **Medium.** `(crontab -l 2>/dev/null; echo '…') \| crontab -` stores the line with a trailing `)`; `crontab -l` then shows `… \| sh)`. | Subshell `( … )` in a pipeline is not parsed; this is the most common botnet persistence line. | `sys_tools` pipeline / subshell parsing. |
| 6.4 | **Medium.** `touch -r /bin/ls /tmp/.cache` → `touch: cannot touch '/bin/ls': Permission denied`. | `-r FILE` is the reference file, not a target; real touch succeeds silently (timestomping, `stealth`). | `touch` option parsing. |
| 6.5 | **Medium.** `last` shows `reboot system boot 5.15.0-91-generi`, but `uname -r` is `6.8.0-1046-aws`. | Kernel versions disagree. | `_fmt_last` reboot line. |
| 6.6 | **Medium, [verify].** `systemctl status rsyslog` → `Unit rsyslog.service could not be found.` | A stock 22.04 server image normally runs rsyslog (`/var/log/syslog`, `auth.log` exist in the VFS). Check on the instance. | `_UNITS` and `_PROCS`. |
| 6.7 | **Low, [verify].** `service auditd stop` asks for the polkit password, then says Access denied. | auditd is not installed on stock Ubuntu; real systemctl may answer `Unit auditd.service not loaded.` (unverified whether polkit asks first). | `_UNITS` lookup before the polkit prompt. |
| 6.8 | **Low.** `ls -la /home` shows `.` as `ubuntu ubuntu`. | `/home` is `root root 755`. Related to 1.10. | `vfs.do_ls`. |
| 6.9 | **Low (log noise only).** `unset HISTFILE` and `export HISTFILE=/dev/null` reach the generic fallback. Output is right (empty). | They appear in `fallback_commands.log` as if unhandled. | Treat `unset`/`export` as builtins. |
| 6.10 | **Note (IOCs, Phase 5).** In the miner playbook `iocs.py` extracts the URLs and IP, but not the pool `pool.miner.example:3333` or the Monero wallet after `-u`. | Pool addresses and wallets are the main IOCs of miner sessions. | `backend/iocs.py` (host:port and wallet patterns). |
