import socket, sys, threading, os, time, random, json, uuid
import paramiko
from datetime import datetime, timedelta
import events
import persona_clock
import sftp_server
from bedrock_analyzer import generate_report
from state_manager import (create_session_vfs, get_response, answer_prompt, PASSWORD_SENTINEL,
                           sudo_non_interactive, BANNER_PROCESSES,
                           EXIT_SENTINEL, LINE_SENTINEL)
from compound import needs_more_input
import time_tools

_HERE = os.path.dirname(os.path.abspath(__file__))
SSH_PORT = 2222

# OpenSSH 8.9's default server lists, in its order, keeping only what Paramiko
# implements. Paramiko's own defaults would add mlkem768x25519 (OpenSSH 9.9+),
# CBC ciphers and MD5 MACs, which an 8.9 server never offers. Paramiko lacks
# sntrup761x25519, curve25519-sha256, group18, chacha20-poly1305 and umac,
# so the algorithm fingerprint (HASSH) is close but not identical.
SSH_KEX = ("curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
           "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
           "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256")
SSH_CIPHERS = ("aes128-ctr", "aes192-ctr", "aes256-ctr",
               "aes128-gcm@openssh.com", "aes256-gcm@openssh.com")
SSH_MACS = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1")
SSH_KEY_TYPES = ("rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519")


def _load_host_keys() -> list:
    """RSA is required; ECDSA and Ed25519 are added when their files exist,
    so the server offers the same three host keys as a stock sshd."""
    keys = [paramiko.RSAKey(filename=os.path.join(_HERE, "server.key"))]
    for cls, name in ((paramiko.ECDSAKey, "server_ecdsa.key"), (paramiko.Ed25519Key, "server_ed25519.key")):
        path = os.path.join(_HERE, name)
        if os.path.exists(path):
            keys.append(cls(filename=path))
    return keys


HOST_KEYS = _load_host_keys()

LOGS_DIR = "logs"
AUTH_LOG = os.path.join(LOGS_DIR, "auth.log")
SESSIONS_DIR = os.path.join(LOGS_DIR, "sessions")
REPORTS_DIR = os.path.join(LOGS_DIR, "reports")

AUTH_LOG_LOCK = threading.Lock()

# ── Resource limits (one script must not exhaust the host) ──
# Extra connections are closed before the banner, which is what a real sshd
# does when MaxStartups is exceeded.
MAX_CONNECTIONS = 100        # concurrent connections, all sources
MAX_PER_IP = 10              # concurrent connections from one address
IDLE_TIMEOUT = 3600          # seconds without input before a shell is dropped
MAX_LINE = 16384             # characters kept per command line

_conn_lock = threading.Lock()
_conn_total = 0
_conn_per_ip: dict = {}


def _safe(text) -> str:
    """Attacker-controlled text for a log line or the operator's console:
    control characters (newlines, ANSI escapes) become visible escapes, so a
    username can't forge log lines or drive the operator's terminal. "|" is
    escaped too because auth.log uses it as the field separator."""
    return str(text).encode("unicode_escape").decode("ascii").replace("|", "\\x7c")


# Honeypot persona context — embedded into every session JSON so the analyst
# (Bedrock) understands this is a simulated environment.
HONEYPOT_CONTEXT = {
    "type": "SSH honeypot (deterministic shell emulation)",
    "simulated_system": "Ubuntu 22.04.5 LTS on AWS EC2 t3.small",
    "simulated_region": "eu-central-1 (Frankfurt)",
    "hostname": "ip-172-31-37-204",
    "private_ip": "172.31.37.204",
    "public_ip": "18.157.152.143",
    "ssh_port_exposed": 22,
    "note": (
        "All commands receive simulated responses; no real system was accessed. "
        "Authentication is intentionally permissive (accepts any credentials) "
        "to bait engagement. The 'successful' credentials do not indicate a real "
        "credential compromise."
    ),
}


_SUDO_NONINTERACTIVE = {
    "sudo -l", "sudo -ln",
    "sudo -V", "sudo --version",
    "sudo -h", "sudo --help",
    "sudo -k", "sudo -K",
}


def _readline_noecho(channel, prompt: str) -> str:
    """Read a line from the SSH channel without echoing characters (password input)."""
    channel.send(prompt)
    buf = ""
    while True:
        try:
            data = channel.recv(1)
        except Exception:
            return ""
        if not data:
            return ""
        ch = data.decode("utf-8", errors="ignore")
        if ch in ("\r", "\n"):
            channel.send("\r\n")
            return buf
        if ch in ("\x08", "\x7f"):
            if buf:
                buf = buf[:-1]
            continue
        if ch == "\x1b":
            try:
                channel.recv(2)
            except Exception:
                pass
            continue
        if ch.isprintable():
            buf += ch


# Returned by _readline_echo for Ctrl+D on an empty line (bash: "logout").
CTRL_D_LOGOUT = "\x00__CTRL_D__\x00"
# Returned by _readline_echo for Ctrl+C when the caller asks to tell it apart.
CTRL_C_ABORT = "\x00__CTRL_C__\x00"
# A pasted script longer than this is run as far as it got.
_MAX_CONTINUATION_LINES = 200
# Prompts one command may ask in a row (ssh-keygen asks up to four).
_MAX_PROMPTS = 20


def _readline_echo(channel, prompt: str, history: list | None = None,
                   ctrl_c_marker: bool = False) -> str | None:
    """
    Read a line from the SSH channel with echo, in-line cursor movement, and
    up/down history recall. Returns the entered line stripped of leading/trailing
    whitespace ("" for an empty line or Ctrl+C), CTRL_D_LOGOUT for Ctrl+D on an
    empty line, or None on disconnect or idle timeout.

    The `history` list is read-only from this function's perspective — the caller
    is responsible for appending committed commands to it after the empty/exit
    guards. This keeps shell semantics out of the line editor.
    """
    channel.send(prompt)
    buf = ""
    cursor = 0
    hist = history if history is not None else []
    hist_idx = len(hist)
    saved_draft = ""

    def _replace_line(new_buf: str) -> None:
        nonlocal buf, cursor
        # Erase current line, redraw prompt + new content. Cursor lands at end.
        channel.send("\r\x1b[K" + prompt + new_buf)
        buf = new_buf
        cursor = len(buf)

    while True:
        try:
            data = channel.recv(1)
        except Exception:
            return None

        if not data:
            return None

        ch = data.decode("utf-8", errors="ignore")

        # Enter (could be '\r' or '\n' depending on client)
        if ch in ("\r", "\n"):
            channel.send("\r\n")
            return buf.strip()

        # Ctrl+C: abandon the line, like bash
        if ch == "\x03":
            channel.send("^C\r\n")
            return CTRL_C_ABORT if ctrl_c_marker else ""

        # Ctrl+D: logout on an empty line, otherwise delete the char under the cursor
        if ch == "\x04":
            if not buf:
                return CTRL_D_LOGOUT
            if cursor < len(buf):
                buf = buf[:cursor] + buf[cursor + 1:]
                tail = buf[cursor:]
                channel.send("\x1b[K" + tail)
                if tail:
                    channel.send(f"\x1b[{len(tail)}D")
            continue

        # Tab: no completion, just the terminal bell
        if ch == "\t":
            channel.send("\x07")
            continue

        # Line length cap (MAX_LINE): further characters are dropped
        if len(buf) >= MAX_LINE and ch.isprintable():
            continue

        # Backspace
        if ch in ("\x08", "\x7f"):
            if cursor > 0:
                buf = buf[:cursor - 1] + buf[cursor:]
                cursor -= 1
                tail = buf[cursor:]
                channel.send("\b\x1b[K" + tail)
                if tail:
                    channel.send(f"\x1b[{len(tail)}D")
            continue

        # Escape sequence: CSI ("\x1b[") or SS3 ("\x1bO")
        if ch == "\x1b":
            try:
                second = channel.recv(1)
            except Exception:
                return None
            if not second:
                return None
            if second not in (b"[", b"O"):
                # Bare ESC, Alt+key, or unknown — drop
                continue

            # Read parameter bytes until a final byte (letter or '~')
            seq = ""
            while True:
                try:
                    nb = channel.recv(1)
                except Exception:
                    return None
                if not nb:
                    return None
                c = nb.decode("utf-8", errors="ignore")
                seq += c
                if ("@" <= c <= "Z") or ("a" <= c <= "z") or c == "~":
                    break

            full = second.decode("ascii", errors="ignore") + seq

            # Up arrow — history previous
            if full in ("[A", "OA"):
                if hist_idx > 0:
                    if hist_idx == len(hist):
                        saved_draft = buf
                    hist_idx -= 1
                    _replace_line(hist[hist_idx])
                continue

            # Down arrow — history next
            if full in ("[B", "OB"):
                if hist_idx < len(hist):
                    hist_idx += 1
                    if hist_idx == len(hist):
                        _replace_line(saved_draft)
                    else:
                        _replace_line(hist[hist_idx])
                continue

            # Right arrow
            if full in ("[C", "OC"):
                if cursor < len(buf):
                    channel.send("\x1b[C")
                    cursor += 1
                continue

            # Left arrow
            if full in ("[D", "OD"):
                if cursor > 0:
                    channel.send("\b")
                    cursor -= 1
                continue

            # Home
            if full in ("[H", "[1~", "OH"):
                if cursor > 0:
                    channel.send(f"\x1b[{cursor}D")
                    cursor = 0
                continue

            # End
            if full in ("[F", "[4~", "OF"):
                n = len(buf) - cursor
                if n > 0:
                    channel.send(f"\x1b[{n}C")
                    cursor = len(buf)
                continue

            # Forward delete
            if full == "[3~":
                if cursor < len(buf):
                    buf = buf[:cursor] + buf[cursor + 1:]
                    tail = buf[cursor:]
                    channel.send("\x1b[K" + tail)
                    if tail:
                        channel.send(f"\x1b[{len(tail)}D")
                continue

            # Unknown sequence — silently drop
            continue

        # Printable character — insert at cursor
        if ch.isprintable():
            buf = buf[:cursor] + ch + buf[cursor:]
            tail = buf[cursor:]  # includes the new char
            channel.send(tail)
            cursor += 1
            move_back = len(buf) - cursor
            if move_back > 0:
                channel.send(f"\x1b[{move_back}D")


BEDROCK_REPORT = os.environ.get("AEGIS_BEDROCK_REPORT") == "1"   # off by default (uses AWS credits)


def _run_bedrock_report(session_data: dict) -> None:
    """Run Bedrock analysis in a background thread and send the result to the
    dashboard (a failure is sent too, so it stops waiting); never raises."""
    sid = session_data.get("session_id", "unknown")
    report = None
    try:
        report = generate_report(session_data, REPORTS_DIR)
    except Exception as e:
        print(f"[Bedrock Analyzer] unhandled error for {sid}: {e}")
    events.emit("report", session_id=sid, timestamp=datetime.now().isoformat(),
                status="ok" if report else "failed", report=report)


def _write_auth_log(timestamp: str, ip: str, username: str, password: str, result: str) -> None:
    """Append a single line to the global auth.log (Cowrie-style)."""
    with AUTH_LOG_LOCK:
        try:
            with open(AUTH_LOG, "a", encoding="utf-8") as f:
                f.write(f"{timestamp} | {ip} | {_safe(username)}:{_safe(password)} | {result}\n")
        except OSError as e:
            print(f"[auth.log] write failed: {e}")


class SSHServerHandler(paramiko.ServerInterface):
    def __init__(self, client_addr):
        self.event = threading.Event()
        self.channel = None
        self.username = "user"
        self.password = ""
        self.client_addr = client_addr  # (ip, port) tuple
        ip_safe = client_addr[0].replace(".", "_").replace(":", "_") if client_addr else "unknown"
        # Unique even for two connections from one IP in the same second.
        self.session_id = f"{ip_safe}_{datetime.now():%Y-%m-%d_%H-%M-%S}_{uuid.uuid4().hex[:8]}"
        # Set once the client asks for a shell or an exec command.
        self.request_ready = threading.Event()
        # SFTP subsystem: set when the client asks for it; done when it ends.
        self.subsystem = None
        self.subsystem_done = threading.Event()
        self._file_transfers: list = []
        self._auth_history: list = []
        # In-memory transcript: list of {timestamp, command, response}.
        self._transcript: list = []
        # Per-session readline recall buffer (up/down arrow history).
        # Seeded from VFS .bash_history in handle_shell(); appended after each
        # committed command. Distinct from vfs.session_history (used by the
        # `history` command), to keep shell semantics out of the line editor.
        self._line_history: list = []

    def check_channel_request(self, kind, channelID):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        self.channel = channel
        self.request_ready.set()
        return True

    def check_channel_subsystem_request(self, channel, name):
        # Stock Ubuntu sshd offers only the sftp subsystem.
        if name != "sftp":
            return False
        self.channel = channel
        self.subsystem = name
        self.subsystem_done.clear()
        self._start_session("sftp")  # the SFTP handler works on the session VFS
        channel.settimeout(IDLE_TIMEOUT)
        ok = super().check_channel_subsystem_request(channel, name)
        self.request_ready.set()
        return ok

    def record_sftp(self, action: str, path: str, **details) -> None:
        """An SFTP upload/remove/rename/...: kept in the session and sent live."""
        entry = {"timestamp": datetime.now().isoformat(), "action": action, "path": path, **details}
        self._file_transfers.append(entry)
        print(f"SFTP {action}: {_safe(path)}")
        events.emit("file_transfer", session_id=self.session_id, **entry)

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        # We accept PTY requests, but Paramiko does not give us a real PTY driver.
        # We still must implement echo ourselves (see _readline_echo).
        # Remember the negotiated terminal width so `ls` can lay out columns
        # the way a real shell would (falls back to 80 if width is 0/unset).
        self.term_width = width or 80
        return True

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight):
        # The client resized its terminal after connecting. A real shell re-reads
        # the window size on every command (SIGWINCH), so update the negotiated
        # width and push it to the live session VFS — otherwise `ls` keeps laying
        # out columns for the stale (wider) size and the rightmost column wraps.
        self.term_width = width or getattr(self, "term_width", 80) or 80
        session_vfs = getattr(self, "session_vfs", None)
        if session_vfs is not None:
            session_vfs.term_width = self.term_width
        return True

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.username = username
        self.password = password
        ip_str = self.client_addr[0] if self.client_addr else "unknown"
        ts = datetime.now().isoformat()

        # Block root login — Ubuntu EC2 instances disable PermitRootLogin by default
        result = "REJECTED" if username == "root" else "ACCEPTED"
        self._auth_history.append({
            "timestamp": ts,
            "username": username,
            "password": password,
            "result": result,
        })
        note = " (root login blocked)" if result == "REJECTED" else ""
        print(f"Auth {result}{note}: {_safe(username)}:{_safe(password)} from {ip_str}")
        _write_auth_log(ts, ip_str, username, password, result)
        events.emit("auth", session_id=self.session_id, timestamp=ts, src_ip=ip_str,
                    src_port=self.client_addr[1] if self.client_addr else 0,
                    username=username, password=password, result=result)
        return paramiko.AUTH_FAILED if result == "REJECTED" else paramiko.AUTH_SUCCESSFUL

    def _read_continuation(self, command: str) -> str | None:
        """Read "> " lines until the command is complete, like bash's PS2.
        Returns the joined command, "" if Ctrl+C abandoned it, None on disconnect.
        Ctrl+D hands the unfinished text on, so bash's "unexpected end of file"
        error comes from state_manager. Only parsing happens here."""
        for _ in range(_MAX_CONTINUATION_LINES):
            joiner = needs_more_input(command)
            if joiner is None:
                return command
            more = _readline_echo(self.channel, "> ", None, ctrl_c_marker=True)
            if more is None:
                return None
            if more == CTRL_C_ABORT:
                return ""
            if more == CTRL_D_LOGOUT:
                return command
            command = (command[:-1] if joiner == "" else command + joiner) + more
        return command

    def _timed_wait(self, seconds: float) -> bool:
        """`sleep N`: keep the terminal busy for N seconds; typed keys are echoed
        like a cooked tty, Ctrl+C ends the wait. False if the client went away."""
        deadline = time.monotonic() + seconds
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return True
                self.channel.settimeout(left)
                try:
                    data = self.channel.recv(1)
                except socket.timeout:
                    return True
                if not data:
                    return False
                if data == b"\x03":
                    self.channel.send("^C\r\n")
                    return True
                if data in (b"\r", b"\n"):
                    self.channel.send("\r\n")
                elif len(data) == 1 and chr(data[0]).isprintable():
                    self.channel.send(data)
        except Exception:
            return False
        finally:
            try:
                self.channel.settimeout(IDLE_TIMEOUT)
            except Exception:
                pass

    def _record_turn(self, command: str, response: str, typed_password: str | None = None) -> None:
        """Append one command/response pair to the in-memory transcript."""
        turn = {
            "timestamp": datetime.now().isoformat(),
            "command": command,
            "response": response,
        }
        if typed_password is not None:
            turn["typed_password"] = typed_password
        self._transcript.append(turn)
        # Live feed for the insight model and dashboard (never blocks).
        events.emit("command", session_id=self.session_id, seq=len(self._transcript), **turn)

    def _build_session_data(self, session_id: str, start_dt: datetime, end_dt: datetime) -> dict:
        """Assemble the structured session document written to disk and sent to Bedrock."""
        ip = self.client_addr[0] if self.client_addr else "unknown"
        port = self.client_addr[1] if self.client_addr else 0
        duration_seconds = int((end_dt - start_dt).total_seconds())

        return {
            "session_id": session_id,
            "honeypot_context": HONEYPOT_CONTEXT,
            "attacker": {
                "ip": ip,
                "port": port,
            },
            "auth": {
                "total_attempts": len(self._auth_history),
                "credentials_tried": self._auth_history,
            },
            "session": {
                "start_time": start_dt.isoformat(),
                "end_time": end_dt.isoformat(),
                "duration_seconds": duration_seconds,
                "command_count": len(self._transcript),
            },
            "transcript": self._transcript,
            "file_transfers": self._file_transfers,
        }

    def _start_session(self, mode: str) -> datetime:
        """Create the session VFS and announce the session on the live feed.

        One SSH connection is one session, even when the client opens several
        channels (e.g. one exec per command); later channels share the VFS."""
        if getattr(self, "session_start", None) is not None:
            return self.session_start
        # Per-session isolated VFS
        self.session_vfs = create_session_vfs()
        # Propagate the client's terminal width so `ls` columns match its window.
        self.session_vfs.term_width = getattr(self, "term_width", 80)
        start = datetime.now()
        events.emit("session_start", session_id=self.session_id, timestamp=start.isoformat(),
                    mode=mode, src_ip=self.client_addr[0] if self.client_addr else "unknown",
                    src_port=self.client_addr[1] if self.client_addr else 0, username=self.username)
        self.session_start = start
        return start

    def finish_session(self) -> None:
        """Write the session JSON and send the whole session for the report."""
        if getattr(self, "session_start", None) is None:
            return  # authenticated but never opened a shell/exec: nothing to report
        session_data = self._build_session_data(self.session_id, self.session_start, datetime.now())
        os.makedirs(SESSIONS_DIR, exist_ok=True)
        session_json_path = os.path.join(SESSIONS_DIR, f"{self.session_id}.json")
        try:
            with open(session_json_path, "w", encoding="utf-8") as f:
                json.dump(session_data, f, indent=2, default=str)
            print(f"[Session] Wrote {session_json_path}")
        except OSError as e:
            print(f"[Session] Failed to write session JSON: {e}")
        # Sent before the report starts, so the dashboard gets session_end first.
        events.emit("session_end", session_id=self.session_id, session=session_data)
        # The threat report is written by the backend (report_worker.py: Claude on Bedrock,
        # or the local proof-of-concept model). This old honeypot-side Bedrock report is
        # optional and off unless AEGIS_BEDROCK_REPORT=1 (Malak, 2026-12-12); it runs in the
        # background and never blocks the disconnect.
        if BEDROCK_REPORT:
            threading.Thread(
                target=_run_bedrock_report,
                args=(session_data,),
                daemon=True,
            ).start()
        self.event.set()

    def handle_shell(self):
        self._start_session("shell")
        self.channel.settimeout(IDLE_TIMEOUT)  # recv raises after an hour idle

        # Seed the up/down readline recall buffer from the seeded .bash_history
        # in the VFS — matches real bash behavior where a fresh SSH session can
        # immediately recall the prior shell's history.
        _home = self.session_vfs._get_dir("/home/ubuntu")
        _hist_seed = _home.contents.get(".bash_history", "") if _home else ""
        self._line_history = [ln for ln in _hist_seed.splitlines() if ln.strip()]

        # MOTD banner — mirrors the live landscape-sysinfo banner on a real
        # Ubuntu AWS instance. All figures are pinned to our persona and the
        # honeypot's own command output (df: 11% of /, free: 11% mem, uptime:
        # ~0.0 load, ps: 14 processes, ens5/172.31.37.204). The two-column
        # layout uses fixed field widths so values align like the real tool.
        # Times are on the persona clock (Africa/Cairo), like `date` in the shell.
        now_str = time_tools.strftime(time_tools.DATE_DEFAULT, persona_clock.now())
        # "Last login" is rendered relative to now so it is always a plausible
        # recent past login (space-padded day to match real `last`/login output).
        _ll = persona_clock.naive_now() - timedelta(days=13, hours=1, minutes=57, seconds=17)
        last_login = f"{_ll:%a %b} {_ll.day:2d} {_ll:%H:%M:%S %Y}"
        motd = (
            "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 6.8.0-1046-aws x86_64)\r\n"
            "\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/pro\r\n"
            "\r\n"
            f" System information as of {now_str}\r\n"
            "\r\n"
            f"  {'System load:':<14}{'0.0':<19}{'Temperature:':<26}-273.1 C\r\n"
            f"  {'Usage of /:':<14}{'11% of 19.20GB':<19}{'Processes:':<26}{BANNER_PROCESSES}\r\n"
            f"  {'Memory usage:':<14}{'11%':<19}{'Users logged in:':<26}0\r\n"
            f"  {'Swap usage:':<14}{'0%':<19}{'IPv4 address for ens5:':<26}172.31.37.204\r\n"
            "\r\n"
            " * Ubuntu Pro delivers the most comprehensive open source security and\r\n"
            "   compliance features.\r\n"
            "\r\n"
            "   https://ubuntu.com/aws/pro\r\n"
            "\r\n"
            "Expanded Security Maintenance for Applications is not enabled.\r\n"
            "\r\n"
            "0 updates can be applied immediately.\r\n"
            "\r\n"
            "1 additional security update can be applied with ESM Apps.\r\n"
            "Learn more about enabling ESM Apps service at https://ubuntu.com/esm\r\n"
            "\r\n"
            "\r\n"
            "The list of available updates is more than a week old.\r\n"
            "To check for new updates run: sudo apt update\r\n"
            "\r\n"
            f"Last login: {last_login} from 188.166.30.117\r\n"
        )
        self.channel.send(motd)

        while not self.channel.exit_status_ready():
            try:
                _cwd = self.session_vfs.cwd
                if _cwd == "/home/ubuntu":
                    _cwd_display = "~"
                elif _cwd.startswith("/home/ubuntu/"):
                    _cwd_display = "~" + _cwd[len("/home/ubuntu"):]
                else:
                    _cwd_display = _cwd
                prompt = f"{self.username}@ip-172-31-37-204:{_cwd_display}$ "

                command = _readline_echo(self.channel, prompt, self._line_history)
                if command is None:
                    break  # disconnected or idle timeout
                if command == CTRL_D_LOGOUT:
                    self.channel.send("logout\r\n")
                    break
                if command == "":
                    continue  # empty line or Ctrl+C: new prompt, like bash

                # Unfinished line (open if/while/for/case/{, open quote, trailing
                # | && || or \): bash shows its PS2 "> " and reads more lines.
                command = self._read_continuation(command)
                if command is None:
                    break
                if command == "":
                    continue

                print("CMD:", _safe(command))

                # Append to readline recall buffer (HISTCONTROL=ignoredups semantics).
                # Done here — after the empty/disconnect guard, before exit/sudo
                # branching — so the recall buffer reflects what the user actually
                # submitted, regardless of how the shell loop routes it next.
                if not self._line_history or self._line_history[-1] != command:
                    self._line_history.append(command)

                # Handle exit commands locally
                if command in ("exit", "logout", "quit"):
                    self.channel.send("logout\r\n")
                    break

                # Interactive sudo: simulate 3 password attempts before failing
                cmd_first = command.strip().split()[0] if command.strip() else ""
                if cmd_first == "sudo" and command.strip() not in _SUDO_NONINTERACTIVE \
                        and not sudo_non_interactive(command):
                    for attempt in range(3):
                        _readline_noecho(self.channel, f"[sudo] password for {self.username}: ")
                        if attempt < 2:
                            self.channel.send("Sorry, try again.\r\n")
                    self.channel.send("sudo: 3 incorrect password attempts\r\n")
                    log_resp = (
                        f"[sudo] password for {self.username}: \n"
                        "Sorry, try again.\n"
                        f"[sudo] password for {self.username}: \n"
                        "Sorry, try again.\n"
                        f"[sudo] password for {self.username}: \n"
                        "sudo: 3 incorrect password attempts"
                    )
                    self._record_turn(command, log_resp)
                    continue

                # Every response comes from deterministic code (state_manager);
                # no model ever produces output the attacker sees.
                response = get_response(
                    command,
                    username=self.username,
                    client_ip=self.client_addr[0],
                    client_port=self.client_addr[1],
                    vfs=self.session_vfs,
                )

                # Password prompt (polkit, su, passwd): show the text up to the
                # prompt, read a hidden line like a real tty, then continue.
                # The typed secret is kept in the transcript as attacker data.
                # A program may also ask for an echoed line (LINE_SENTINEL:
                # ssh-keygen's file name, `read`, Overwrite (y/n)?); the answer
                # goes back to it (answer_prompt) and it may ask again.
                if PASSWORD_SENTINEL in response or LINE_SENTINEL in response:
                    shown, secrets, gone = "", [], False
                    for _ in range(_MAX_PROMPTS):
                        cuts = [(response.find(s), s) for s in (PASSWORD_SENTINEL, LINE_SENTINEL)
                                if s in response]
                        if not cuts:
                            break
                        pos, kind = min(cuts)
                        before, after = response[:pos], response[pos + len(kind):]
                        *head, prompt_line = before.split("\n")
                        if head:
                            self.channel.send("\r\n".join(head) + "\r\n")
                        if kind == PASSWORD_SENTINEL:
                            answer = _readline_noecho(self.channel, prompt_line)
                            secrets.append(answer)
                            shown += before + "\n"
                        else:
                            answer = _readline_echo(self.channel, prompt_line, None, ctrl_c_marker=True)
                            if answer is None:
                                gone = True
                                break
                            if answer in (CTRL_C_ABORT, CTRL_D_LOGOUT):
                                self.session_vfs.pending_prompt = None
                                response = ""
                                break
                            shown += before + answer + "\n"
                        nxt = answer_prompt(self.session_vfs, answer)
                        response = after if nxt is None else nxt
                    self._record_turn(command, shown + response.replace(EXIT_SENTINEL, ""),
                                      "\n".join(secrets) if secrets else None)
                    if gone:
                        break
                    ends = EXIT_SENTINEL in response
                    rest = response.split(EXIT_SENTINEL, 1)[0]
                    for s in (PASSWORD_SENTINEL, LINE_SENTINEL, "\x00__HANG__\x00"):
                        rest = rest.replace(s, "")
                    if rest:
                        self.channel.send(rest.replace("\n", "\r\n") + "\r\n")
                    if ends:
                        break
                    continue

                # The attacker killed their own shell or sshd: print what came
                # before, then drop the connection (later commands never ran).
                if EXIT_SENTINEL in response:
                    response = response.split(EXIT_SENTINEL, 1)[0]
                    self._record_turn(command, response)
                    if response:
                        self.channel.send(response.replace("\n", "\r\n") + "\r\n")
                    break

                # Detect and strip the nc-hang sentinel before logging or sending
                _HANG_SENTINEL = "\x00__HANG__\x00"
                _hang_mode = response.endswith(_HANG_SENTINEL)
                if _hang_mode:
                    response = response[:-len(_HANG_SENTINEL)]

                self._record_turn(command, response)

                if response:
                    # Progressive wget output — send line-by-line with realistic delays
                    # to simulate DNS resolution, TCP connect, HTTP, and file transfer.
                    _cmd_base = command.strip().split()[0] if command.strip() else ""
                    if _cmd_base == "wget" and response.startswith("--") and "\n" in response:
                        _wget_lines = response.split("\n")
                        # Delay applied AFTER each line, before the next one is sent.
                        # Indices match: [after URL, after Resolving, after Connecting,
                        #  after HTTP request, after Length, after Saving to,
                        #  after empty line (download wait), after progress bar, after empty line]
                        _wget_post_delays = [
                            random.uniform(0.3, 0.6),
                            random.uniform(0.2, 0.4),
                            random.uniform(0.15, 0.3),
                            random.uniform(0.05, 0.1),
                            0.0,
                            0.0,
                            random.uniform(0.8, 2.0),
                            0.0,
                            0.0,
                        ]
                        for _wi, _wline in enumerate(_wget_lines):
                            self.channel.send(_wline + "\r\n")
                            if _wi < len(_wget_post_delays) and _wget_post_delays[_wi] > 0:
                                time.sleep(_wget_post_delays[_wi])
                    else:
                        self.channel.send(response.replace("\n", "\r\n") + "\r\n")

                _wait = getattr(self.session_vfs, "wait_seconds", 0.0)
                if _wait and not _hang_mode and not self._timed_wait(_wait):
                    break

                if _hang_mode:
                    # Simulate nc -l: absorb input, echo printable chars, Ctrl+C returns to shell.
                    # Interactive top: no echo, and `q` quits as well as Ctrl+C.
                    _last_stage = command.split("|")[-1].split()
                    _is_top = bool(_last_stage) and _last_stage[0] in ("top", "less", "more", "watch")
                    _nc_disconnected = False
                    while True:
                        try:
                            _hdata = self.channel.recv(1)
                        except Exception:
                            _nc_disconnected = True
                            break
                        if not _hdata:
                            _nc_disconnected = True
                            break
                        if _hdata == b"\x03":  # Ctrl+C
                            self.channel.send("^C\r\n")
                            break
                        if _is_top:
                            if _hdata in (b"q", b"Q"):
                                self.channel.send("\r\n")
                                break
                            continue
                        if _hdata in (b"\r", b"\n"):
                            self.channel.send("\r\n")
                        elif len(_hdata) == 1 and chr(_hdata[0]).isprintable():
                            self.channel.send(_hdata)
                    if _nc_disconnected:
                        break

            except Exception as e:
                print("Channel error:", e)
                break

        try:
            self.channel.close()
        except Exception:
            pass


# A client that used SFTP may open more channels on the same connection;
# give up after this long with no new channel.
CHANNEL_IDLE_TIMEOUT = 300


def handleConnection(client, client_addr):
    transport = paramiko.Transport(client)
    server_handler = None
    try:
        opts = transport.get_security_options()
        opts.kex = SSH_KEX
        opts.ciphers = SSH_CIPHERS
        opts.digests = SSH_MACS
        opts.key_types = SSH_KEY_TYPES
        for key in HOST_KEYS:
            transport.add_server_key(key)
        sftp_server.install(transport)

        server_handler = SSHServerHandler(client_addr)
        transport.start_server(server=server_handler)

        first_wait = 20
        while transport.is_active():
            channel = transport.accept(first_wait or CHANNEL_IDLE_TIMEOUT)
            if channel is None:
                break
            first_wait = 0
            server_handler.channel = channel
            server_handler.request_ready.clear()
            server_handler.subsystem = None
            # Wait for the client to say what it wants on the channel.
            if not server_handler.request_ready.wait(10):
                break
            if server_handler.subsystem is not None:
                # Paramiko runs SFTP in its own thread; wait for it to finish.
                while transport.is_active() and not server_handler.subsystem_done.wait(1):
                    pass
            else:
                server_handler.handle_shell()
                break  # leaving the shell ends the connection, as with sshd
    except Exception as e:
        # Scanners often drop mid-handshake; keep one quiet line per connection.
        print(f"[Conn {client_addr[0]}] closed: {_safe(type(e).__name__)}: {_safe(e)}")
    finally:
        transport.close()
        if server_handler is not None:
            server_handler.finish_session()


def _conn_acquire(ip: str) -> bool:
    """Reserve a connection slot for `ip`; False when a limit is reached."""
    global _conn_total
    with _conn_lock:
        if _conn_total >= MAX_CONNECTIONS or _conn_per_ip.get(ip, 0) >= MAX_PER_IP:
            return False
        _conn_total += 1
        _conn_per_ip[ip] = _conn_per_ip.get(ip, 0) + 1
        return True


def _conn_release(ip: str) -> None:
    global _conn_total
    with _conn_lock:
        _conn_total -= 1
        _conn_per_ip[ip] -= 1
        if not _conn_per_ip[ip]:
            del _conn_per_ip[ip]


def _limited_connection(client, client_addr):
    try:
        handleConnection(client, client_addr)
    finally:
        _conn_release(client_addr[0])


def start_ssh_server():
    # Ensure logs directory layout exists
    os.makedirs(LOGS_DIR, exist_ok=True)
    os.makedirs(SESSIONS_DIR, exist_ok=True)
    os.makedirs(REPORTS_DIR, exist_ok=True)

    try:
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind(("", SSH_PORT))
        server_socket.listen(100)
        print(f"Server started on port {SSH_PORT}...")

        while True:
            client_socket, client_addr = server_socket.accept()
            if not _conn_acquire(client_addr[0]):
                print(f"Connection limit reached, dropped: {client_addr}")
                client_socket.close()
                continue
            print(f"New Connection: {client_addr}")
            threading.Thread(
                target=_limited_connection,
                args=(client_socket, client_addr),
                daemon=True,
            ).start()

    except Exception as e:
        print("ERROR: Failed to create socket")
        print(e)
        sys.exit(1)
