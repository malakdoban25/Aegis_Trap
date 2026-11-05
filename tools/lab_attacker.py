"""Lab attacker: replays scripted SSH sessions against our own honeypot (Phase 4).

Lab use only: it connects to 127.0.0.1:2222 by default and refuses any other
address unless --allow-remote is given (for our own EC2 honeypot later).

Each playbook (tools/lab_playbooks.py) is one SSH connection: it tries the
playbook's credentials in order, opens an interactive shell (the honeypot
refuses exec channels) and types each command, waiting for the prompt.
Hidden password prompts (sudo, su, polkit) get the playbook's password. A
command that never returns the prompt (nc -l, ping without -c, ssh to an
unrouted host) gets Ctrl+C after --timeout seconds.

    python tools/lab_attacker.py --list
    python tools/lab_attacker.py                       # every playbook
    python tools/lab_attacker.py recon_scanner miner_dropper --pace human
    python tools/lab_attacker.py dataset --count 20 --seed 7
    python tools/lab_attacker.py --check-backend       # also confirm the backend stored them
"""

import argparse
import ipaddress
import json
import os
import random
import re
import socket
import sys
import time
import urllib.request

import paramiko

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab_playbooks import PLAYBOOKS  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET = os.path.join(ROOT, "dataset_cleaned.json")

SHELL_PROMPT = re.compile(r"\S+@\S+:[^\r\n]*[$#] $")
PASSWORD_PROMPT = re.compile(r"[Pp]assword( for \S+)?: $")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# Dataset lines that end the session or wait forever are left out of the
# random dataset session so one run covers many commands.
_DATASET_SKIP = re.compile(r"\b(kill|pkill|killall|exit|logout|reboot|shutdown)\b|\bnc\b.*-l")


class SessionClosed(Exception):
    pass


class Shell:
    def __init__(self, channel, timeout: float, quiet: bool):
        self.ch = channel
        self.timeout = timeout
        self.quiet = quiet
        self.ch.settimeout(0.2)

    def _show(self, text: str) -> None:
        if not self.quiet:
            sys.stdout.write(ANSI.sub("", text).replace("\r", ""))
            sys.stdout.flush()

    def read_until_prompt(self, password: str) -> str:
        """Read until the shell prompt. Answers password prompts; Ctrl+C on a hang.
        Returns 'ok', 'ctrl-c' or raises SessionClosed."""
        buf = ""
        last_data = time.monotonic()
        sent_ctrl_c = False
        while True:
            try:
                data = self.ch.recv(65536)
            except socket.timeout:
                data = None
            if data == b"" or (data is None and self.ch.closed):
                raise SessionClosed()
            if data:
                text = data.decode("utf-8", "replace")
                self._show(text)
                buf += text
                last_data = time.monotonic()
                tail = ANSI.sub("", buf[-300:])
                if SHELL_PROMPT.search(tail):
                    return "ctrl-c" if sent_ctrl_c else "ok"
                if PASSWORD_PROMPT.search(tail):
                    buf = ""
                    time.sleep(random.uniform(0.3, 0.8))
                    self.ch.send(password + "\r")
                continue
            if self.ch.exit_status_ready():
                raise SessionClosed()
            if time.monotonic() - last_data > self.timeout:
                if sent_ctrl_c:
                    raise SessionClosed()  # not even Ctrl+C brought the prompt back
                self.ch.send("\x03")
                sent_ctrl_c = True
                last_data = time.monotonic()

    def type_line(self, line: str, pace: str) -> None:
        if pace == "human":
            for ch in line:
                self.ch.send(ch)
                time.sleep(random.uniform(0.03, 0.15))
        else:
            self.ch.send(line)
        self.ch.send("\r")


def _open(host: str, port: int):
    sock = socket.create_connection((host, port), timeout=10)
    t = paramiko.Transport(sock)
    # Our own lab honeypot: its host key is not pinned (it is regenerated per
    # install). Never point this script at a host you do not run.
    t.start_client(timeout=10)
    return t


def connect(host: str, port: int, credentials, quiet: bool):
    """Try each credential. Passwords for one user share a connection; a new
    user name needs a new connection (sshd refuses a user change mid-auth,
    so real bots reconnect too). Returns (transport, username, src_port) or
    (None, None, None) if no credential was accepted."""
    t, t_user = None, None
    try:
        for user, pw in credentials:
            if t is None or not t.is_active() or user != t_user:
                if t is not None:
                    t.close()
                t, t_user = _open(host, port), user
            try:
                t.auth_password(user, pw)
                if not quiet:
                    print(f"[auth] {user}:{pw} accepted")
                return t, user, t.sock.getsockname()[1]
            except paramiko.AuthenticationException:
                if not quiet:
                    print(f"[auth] {user}:{pw} rejected")
    except BaseException:
        if t is not None:
            t.close()
        raise
    if t is not None:
        t.close()
    return None, None, None


def run_playbook(name: str, pb: dict, args) -> dict:
    result = {"playbook": name, "sent": 0, "ctrl_c": 0, "closed_early": False, "src_port": None}
    start = time.monotonic()
    t, user, result["src_port"] = connect(args.host, args.port, pb["credentials"], args.quiet)
    if t is None:
        print(f"[{name}] no credential accepted")
        return result
    try:
        ch = t.open_session()
        ch.get_pty(term="xterm-256color", width=120, height=40)
        ch.invoke_shell()
        sh = Shell(ch, args.timeout, args.quiet)
        sh.read_until_prompt(pb["password"])  # MOTD + first prompt
        for cmd in pb["commands"]:
            if args.pace == "human":
                time.sleep(random.uniform(1.0, 4.0))
            else:
                time.sleep(random.uniform(0.1, 0.5))
            sh.type_line(cmd, args.pace)
            result["sent"] += 1
            if cmd in ("exit", "logout"):
                break
            if sh.read_until_prompt(pb["password"]) == "ctrl-c":
                result["ctrl_c"] += 1
    except SessionClosed:
        if pb["commands"] and result["sent"] < len(pb["commands"]):
            result["closed_early"] = True
    finally:
        # Give the server a moment to write the session before we hang up.
        time.sleep(0.5)
        t.close()
    result["seconds"] = round(time.monotonic() - start, 1)
    return result


def dataset_playbook(count: int, seed) -> dict:
    with open(DATASET, encoding="utf-8") as f:
        rows = json.load(f)
    inputs = sorted({r["input"].strip() for r in rows if r.get("input", "").strip()})
    inputs = [c for c in inputs if not _DATASET_SKIP.search(c)]
    rng = random.Random(seed)
    picked = rng.sample(inputs, min(count, len(inputs)))
    return {
        "description": f"{len(picked)} random dataset inputs (seed {seed}).",
        "credentials": [("ubuntu", "ubuntu")],
        "password": "ubuntu",
        "commands": picked + ["exit"],
    }


def check_backend(results, url: str) -> None:
    """Find each run's session in the backend by its client port."""
    try:
        with urllib.request.urlopen(f"{url}/api/sessions?limit=500", timeout=5) as r:
            sessions = json.load(r)
    except OSError as e:
        print(f"[backend] not reachable at {url}: {e}")
        return
    by_port = {s.get("src_port"): s for s in sessions}
    for res in results:
        s = by_port.get(res["src_port"])
        if s is None:
            print(f"[backend] {res['playbook']}: session NOT found (client port {res['src_port']})")
        else:
            print(f"[backend] {res['playbook']}: {s['session_id']} stored, "
                  f"{s.get('command_count')} commands, ended={s.get('end_time') is not None}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("playbooks", nargs="*", help="playbook names, 'dataset', or empty for all scripted playbooks")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--allow-remote", action="store_true",
                    help="allow a non-loopback host (only our own honeypot instance)")
    ap.add_argument("--pace", choices=("bot", "human"), default="bot")
    ap.add_argument("--timeout", type=float, default=8.0, help="seconds without output before Ctrl+C")
    ap.add_argument("--count", type=int, default=15, help="commands in the 'dataset' session")
    ap.add_argument("--seed", type=int, default=None, help="seed for the 'dataset' session")
    ap.add_argument("--quiet", action="store_true", help="do not print the session output")
    ap.add_argument("--list", action="store_true", help="list the playbooks and exit")
    ap.add_argument("--check-backend", action="store_true", help="confirm each session reached the backend")
    ap.add_argument("--backend-url", default="http://127.0.0.1:8000")
    args = ap.parse_args()

    if args.list:
        for name, pb in PLAYBOOKS.items():
            print(f"{name:22} {len(pb['commands']):3} cmds  {pb['description']}")
        print(f"{'dataset':22} {args.count:3} cmds  random inputs from dataset_cleaned.json (--count, --seed)")
        return 0

    try:
        is_loopback = ipaddress.ip_address(socket.gethostbyname(args.host)).is_loopback
    except (OSError, ValueError):
        is_loopback = False
    if not is_loopback and not args.allow_remote:
        print(f"refusing to connect to {args.host}: lab only (use --allow-remote for our own instance)")
        return 2

    names = args.playbooks or list(PLAYBOOKS)
    unknown = [n for n in names if n != "dataset" and n not in PLAYBOOKS]
    if unknown:
        print(f"unknown playbook(s): {', '.join(unknown)} (see --list)")
        return 2

    results = []
    for name in names:
        pb = dataset_playbook(args.count, args.seed) if name == "dataset" else PLAYBOOKS[name]
        print(f"\n===== {name}: {pb['description']}")
        try:
            res = run_playbook(name, pb, args)
        except (OSError, paramiko.SSHException) as e:
            print(f"[{name}] connection failed: {e}")
            res = {"playbook": name, "sent": 0, "ctrl_c": 0, "closed_early": True, "src_port": None, "error": str(e)}
        results.append(res)

    print("\n===== summary")
    for r in results:
        flags = []
        if r.get("ctrl_c"):
            flags.append(f"{r['ctrl_c']} Ctrl+C")
        if r.get("closed_early"):
            flags.append("closed early")
        if r.get("error"):
            flags.append("error")
        print(f"{r['playbook']:22} sent {r['sent']:3}  {r.get('seconds', '-')}s  {', '.join(flags) or 'ok'}")

    if args.check_backend:
        time.sleep(1.5)  # session_end is posted in the honeypot's background thread
        check_backend(results, args.backend_url)
    return 1 if any(r.get("error") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
