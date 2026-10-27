import socket, sys, threading, os, time, random, json
import paramiko
from datetime import datetime, timedelta
from bedrock_analyzer import generate_report
from state_manager import create_session_vfs, get_response, PASSWORD_SENTINEL, EXIT_SENTINEL

_HERE = os.path.dirname(os.path.abspath(__file__))
HOST_KEY = paramiko.RSAKey(filename=os.path.join(_HERE, "server.key"))
SSH_PORT = 2222

LOGS_DIR = "logs"
AUTH_LOG = os.path.join(LOGS_DIR, "auth.log")
SESSIONS_DIR = os.path.join(LOGS_DIR, "sessions")
REPORTS_DIR = os.path.join(LOGS_DIR, "reports")

AUTH_LOG_LOCK = threading.Lock()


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


def _readline_echo(channel, prompt: str, history: list | None = None) -> str:
    """
    Read a line from the SSH channel with echo, in-line cursor movement, and
    up/down history recall. Returns the entered line stripped of leading/trailing
    whitespace, or "" on disconnect.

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
            return ""

        if not data:
            return ""

        ch = data.decode("utf-8", errors="ignore")

        # Enter (could be '\r' or '\n' depending on client)
        if ch in ("\r", "\n"):
            channel.send("\r\n")
            return buf.strip()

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
                return ""
            if not second:
                return ""
            if second not in (b"[", b"O"):
                # Bare ESC, Alt+key, or unknown — drop
                continue

            # Read parameter bytes until a final byte (letter or '~')
            seq = ""
            while True:
                try:
                    nb = channel.recv(1)
                except Exception:
                    return ""
                if not nb:
                    return ""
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


def _write_auth_log(timestamp: str, ip: str, username: str, password: str, result: str) -> None:
    """Append a single line to the global auth.log (Cowrie-style)."""
    with AUTH_LOG_LOCK:
        try:
            with open(AUTH_LOG, "a", encoding="utf-8") as f:
                f.write(f"{timestamp} | {ip} | {username}:{password} | {result}\n")
        except OSError as e:
            print(f"[auth.log] write failed: {e}")


def _run_bedrock_report(session_data: dict) -> None:
    """Run Bedrock analysis in a background thread; never raises."""
    try:
        generate_report(session_data, REPORTS_DIR)
    except Exception as e:
        sid = session_data.get("session_id", "unknown")
        print(f"[Bedrock Analyzer] unhandled error for {sid}: {e}")


class SSHServerHandler(paramiko.ServerInterface):
    def __init__(self, client_addr):
        self.event = threading.Event()
        self.channel = None
        self.username = "user"
        self.password = ""
        self.client_addr = client_addr  # (ip, port) tuple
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
        return True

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
        if username == "root":
            attempt_entry = {
                "timestamp": ts,
                "username": username,
                "password": password,
                "result": "REJECTED",
            }
            self._auth_history = [attempt_entry]
            print(f"Auth REJECTED (root login blocked): {username}:{password} from {ip_str}")
            _write_auth_log(ts, ip_str, username, password, "REJECTED")
            return paramiko.AUTH_FAILED

        attempt_entry = {
            "timestamp": ts,
            "username": username,
            "password": password,
            "result": "ACCEPTED",
        }
        self._auth_history = [attempt_entry]

        print(f"Auth ACCEPTED: {username}:{password} from {ip_str}")
        _write_auth_log(ts, ip_str, username, password, "ACCEPTED")

        return paramiko.AUTH_SUCCESSFUL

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
        }

    def handle_shell(self):
        os.makedirs(SESSIONS_DIR, exist_ok=True)
        os.makedirs(REPORTS_DIR, exist_ok=True)

        ip_safe = self.client_addr[0].replace(".", "_") if self.client_addr else "unknown"
        timestamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
        session_id = f"{ip_safe}_{timestamp}"
        session_json_path = os.path.join(SESSIONS_DIR, f"{session_id}.json")

        # Per-session isolated VFS
        self.session_vfs = create_session_vfs()
        # Propagate the client's terminal width so `ls` columns match its window.
        self.session_vfs.term_width = getattr(self, "term_width", 80)

        # Seed the up/down readline recall buffer from the seeded .bash_history
        # in the VFS — matches real bash behavior where a fresh SSH session can
        # immediately recall the prior shell's history.
        _home = self.session_vfs._get_dir("/home/ubuntu")
        _hist_seed = _home.contents.get(".bash_history", "") if _home else ""
        self._line_history = [ln for ln in _hist_seed.splitlines() if ln.strip()]

        session_start = datetime.now()

        # MOTD banner — mirrors the live landscape-sysinfo banner on a real
        # Ubuntu AWS instance. All figures are pinned to our persona and the
        # honeypot's own command output (df: 11% of /, free: 11% mem, uptime:
        # ~0.0 load, ps: 14 processes, ens5/172.31.37.204). The two-column
        # layout uses fixed field widths so values align like the real tool.
        now_str = datetime.utcnow().strftime("%a %b %d %H:%M:%S UTC %Y")
        # "Last login" is rendered relative to now so it is always a plausible
        # recent past login (space-padded day to match real `last`/login output).
        _ll = datetime.utcnow() - timedelta(days=13, hours=1, minutes=57, seconds=17)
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
            f"  {'Usage of /:':<14}{'11% of 19.20GB':<19}{'Processes:':<26}14\r\n"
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
                if command == "":
                    # disconnected or empty line
                    break

                print("CMD:", command)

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
                if cmd_first == "sudo" and command.strip() not in _SUDO_NONINTERACTIVE:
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
                typed_password = None
                if PASSWORD_SENTINEL in response:
                    before, after = response.split(PASSWORD_SENTINEL, 1)
                    *head, prompt_line = before.split("\n")
                    if head:
                        self.channel.send("\r\n".join(head) + "\r\n")
                    typed_password = _readline_noecho(self.channel, prompt_line)
                    self._record_turn(command, before + "\n" + after, typed_password)
                    if after:
                        self.channel.send(after.replace("\n", "\r\n") + "\r\n")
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

                if _hang_mode:
                    # Simulate nc -l: absorb input, echo printable chars, Ctrl+C returns to shell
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

        session_end = datetime.now()

        # Write structured session JSON
        session_data = self._build_session_data(session_id, session_start, session_end)
        try:
            with open(session_json_path, "w", encoding="utf-8") as f:
                json.dump(session_data, f, indent=2, default=str)
            print(f"[Session] Wrote {session_json_path}")
        except OSError as e:
            print(f"[Session] Failed to write session JSON: {e}")

        # Kick off Bedrock analyst report in background — don't block disconnect
        threading.Thread(
            target=_run_bedrock_report,
            args=(session_data,),
            daemon=True,
        ).start()

        self.event.set()


def handleConnection(client, client_addr):
    transport = paramiko.Transport(client)
    transport.add_server_key(HOST_KEY)

    server_handler = SSHServerHandler(client_addr)
    transport.start_server(server=server_handler)

    channel = transport.accept(20)
    if channel is None:
        transport.close()
        return

    server_handler.channel = channel
    server_handler.handle_shell()
    transport.close()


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
            print(f"New Connection: {client_addr}")
            threading.Thread(
                target=handleConnection,
                args=(client_socket, client_addr),
                daemon=True,
            ).start()

    except Exception as e:
        print("ERROR: Failed to create socket")
        print(e)
        sys.exit(1)
