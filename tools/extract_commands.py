"""
Phase 5.4 step 1: collect the candidate commands for the insight-model dataset.

Sources (all already in the repo, CLAUDE.md "Commands to label"):
    dataset_original  the 986-row dataset as first committed (git 0d7af38)
    dataset           the current trimmed dataset_cleaned.json
    code              every command key in the honeypot's dispatch tables
    golden            tests/golden_outputs.json
    playbook          tools/lab_playbooks.py
    tester            ```bash blocks in testing/*.md
    curated           insight_data/curated_commands.txt (synthetic, written for the dataset)

Every command is run through the honeypot (state_manager.get_response, fresh
session VFS) to see HOW it is answered: see REPLY_CLASSES. A fresh VFS means
a command that depends on an earlier one (running a file downloaded before)
is judged without that state.
Malak's rule (2026-11-07): only commands the honeypot can really reply to go
into the dataset. Decided 2026-11-08: a reply counts when it is what a real
server would answer (KEEP), not only when a specific handler wrote it.

Commands are deduplicated by the insight cache key (whitespace collapsed).
`family` is a first, automatic guess (base command + subcommand or target
file); it is reviewed together with the labels.

Usage (from the repo root):
    python tools/extract_commands.py
Writes insight_data/candidates.jsonl (every command, with `keep`) and
insight_data/commands.jsonl (only the kept ones: the commands to label).
"""

import json
import os
import re
import shlex
import subprocess
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import state_manager as sm  # noqa: E402

OUT_DIR = os.path.join(ROOT, "insight_data")
OUT_PATH = os.path.join(OUT_DIR, "candidates.jsonl")
KEPT_PATH = os.path.join(OUT_DIR, "commands.jsonl")
ORIGINAL_DATASET_COMMIT = "0d7af38"


def normalize(command):
    """Same key as backend/insight_worker.normalize (the insight cache)."""
    return " ".join(command.split())


def command_id(command):
    """Stable entry id from the normalized command (2026-11-11). Labels are joined
    to commands by this id, so a re-run (new commands, new family tags) must not
    renumber entries that already have labels."""
    import hashlib
    return "cmd-" + hashlib.sha256(normalize(command).encode("utf-8")).hexdigest()[:10]


# ---------------------------------------------------------------- sources

def _dataset_inputs(text):
    return [row["input"] for row in json.loads(text) if isinstance(row.get("input"), str)]


def from_original_dataset():
    try:
        text = subprocess.run(
            ["git", "show", f"{ORIGINAL_DATASET_COMMIT}:dataset_cleaned.json"],
            cwd=ROOT, capture_output=True, check=True, encoding="utf-8").stdout
    except (OSError, subprocess.CalledProcessError):
        print("warning: git history not available, original dataset skipped")
        return []
    return _dataset_inputs(text)


def from_dataset():
    with open(os.path.join(ROOT, "dataset_cleaned.json"), encoding="utf-8") as f:
        return _dataset_inputs(f.read())


def from_code():
    cmds = set()
    for table in (sm.COMMAND_MAP, sm.STATIC_RESPONSES, sm._PIPED_RESPONSES, sm._DYNAMIC_DISPATCH):
        cmds.update(k for k in table if isinstance(k, str))
    cmds.update(c for c in sm.DYNAMIC_COMMANDS if isinstance(c, str))
    return sorted(cmds)


def from_golden():
    with open(os.path.join(ROOT, "tests", "golden_outputs.json"), encoding="utf-8") as f:
        return list(json.load(f))


def from_playbooks():
    import lab_playbooks
    return [c for p in lab_playbooks.PLAYBOOKS.values() for c in p["commands"]]


_BASH_BLOCK = re.compile(r"```bash\n(.*?)```", re.S)


def from_testers():
    cmds = []
    folder = os.path.join(ROOT, "testing")
    for name in sorted(os.listdir(folder)):
        if name.endswith(".md"):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                for block in _BASH_BLOCK.findall(f.read()):
                    cmds.extend(line for line in block.splitlines() if line.strip())
    return cmds


CURATED_PATH = os.path.join(ROOT, "insight_data", "curated_commands.txt")


def from_curated():
    """Synthetic attacker one-liners written for the dataset (see the file's header)."""
    if not os.path.exists(CURATED_PATH):
        return []
    with open(CURATED_PATH, encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]


SOURCES = {
    "dataset_original": from_original_dataset,
    "dataset": from_dataset,
    "code": from_code,
    "golden": from_golden,
    "playbook": from_playbooks,
    "tester": from_testers,
    "curated": from_curated,
}


# ---------------------------------------------------------- reply class

REPLY_CLASSES = (
    "handled",          # a specific handler wrote the reply
    "not_installed",    # "command not found" for a tool the persona deliberately lacks
    "fixed_error",      # generic fallback, but a fixed real error (root-only tool, apt lock)
    "not_found",        # "command not found" for anything else (gap or capture artifact)
    "correct_empty",    # generic fallback, empty, and a real server prints nothing either
    "fallback_empty",   # generic fallback with empty output where a real server prints something
    "persona_gap",      # handled, but the reply is known to be wrong (PERSONA_ISSUES.md)
    "error",            # the honeypot raised an exception
)
# Malak, 2026-11-08: the dataset keeps commands whose honeypot reply is what a
# real Ubuntu 22.04 server would answer. fallback_empty / not_found are honeypot
# gaps: listed in PERSONA_ISSUES.md, not put in the dataset.
KEEP = {"handled", "not_installed", "fixed_error", "correct_empty"}

# Handled commands whose reply is known to be wrong, so they stay out of the
# dataset until the gap is fixed (each pattern names its PERSONA_ISSUES item).
_KNOWN_WRONG = [
    # 13.1: du sums the small in-memory tree; real system directories are far larger
    re.compile(r"^du\b(?=.*\s/(?!root\b|opt\b|fake\b))"),
    # 13.2: program files in the VFS are empty, so strings/xxd/od on them print nothing
    re.compile(r"^(strings|xxd|od|hexdump)\b.*\s(/usr)?/s?bin/|^(strings|xxd|od|hexdump)\b.*/proc/(\d+|self)/exe"),
]


def _known_wrong(command):
    return any(rx.search(command) for rx in _KNOWN_WRONG)


# Handled by ssh_server.py before get_response is called.
_SESSION_COMMANDS = {"exit", "logout", "quit"}
# Builtins that print nothing when they succeed (setting variables or options).
_SILENT_BUILTINS = {"export", "unset", "set", "history"}
_STDERR_HIDDEN = re.compile(r"\s*(?:2>>?|&>)\s*/dev/null")


def _silent_line(command):
    """Every segment is a silent builtin, or `stty` setting a value (prints nothing)."""
    for segment in _SPLIT.split(command.strip()):
        base, args = _base_and_args(segment)
        if base == "stty" and args and not {"-a", "-g", "size", "--all", "--save"} & set(args):
            continue
        if base not in _SILENT_BUILTINS:
            return False
    return True


class _Probe:
    """Records which generic paths a command reaches."""

    def __init__(self):
        self.fallback = False
        self.unknown = set()
        self._fallback = sm._deterministic_fallback
        self._saved = (sm._deterministic_fallback, sm._log_unknown_command, sm._log_net_request)

        def fallback(cmdline, *a, **k):
            self.fallback = True
            return self._fallback(cmdline, *a, **k)

        def unknown(cmdline, base, *a, **k):
            # _deterministic_fallback logs too (with log_path); counted above.
            if "log_path" not in k:
                self.unknown.add(base)

        sm._deterministic_fallback = fallback
        sm._log_unknown_command = unknown
        sm._log_net_request = lambda *a, **k: None

    def close(self):
        """Put the honeypot's own functions back."""
        sm._deterministic_fallback, sm._log_unknown_command, sm._log_net_request = self._saved

    def classify(self, command):
        if command in _SESSION_COMMANDS:
            return "handled", ""
        self.fallback, self.unknown = False, set()
        try:
            out = sm.get_response(command, username="ubuntu", client_ip="10.0.0.5",
                                  client_port=50000, vfs=sm.create_session_vfs())
        except Exception as exc:          # a crash is not a reply
            return "error", repr(exc)
        # Static tables answer some absent tools themselves ("python --version").
        missing = self.unknown | set(re.findall(r"(\S+): command not found", out))
        if missing - sm._ABSENT_BINARIES:
            return "not_found", out
        if self.fallback:
            if out.strip():
                return "fixed_error", out
            if _silent_line(command):
                return "correct_empty", out
            # `iptables -L 2>/dev/null`: the fixed error exists but is hidden.
            unhidden = _STDERR_HIDDEN.sub("", command)
            if unhidden != command and self.classify(unhidden)[0] == "fixed_error":
                return "correct_empty", out
            return "fallback_empty", out
        if missing:
            return "not_installed", out
        if _known_wrong(command):
            return "persona_gap", out
        return "handled", out


# -------------------------------------------------------------- family

_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\|)\s*")
_WRAPPERS = {"sudo", "nohup", "time", "env", "nice", "timeout", "exec", "command", "builtin"}
_SUBCOMMAND_TOOLS = {"systemctl", "service", "apt", "apt-get", "dpkg", "ip", "git", "docker",
                     "crontab", "openssl", "journalctl", "ufw", "iptables", "useradd", "usermod",
                     "passwd", "chattr", "history", "kill", "pkill", "tar", "ssh-keygen"}
_FILE_TOOLS = {"cat", "head", "tail", "less", "more", "grep", "egrep", "awk", "sed", "ls",
               "stat", "file", "strings", "wc", "rm", "cp", "mv", "chmod", "chown", "touch",
               "find", "echo", "base64", "shred", "truncate"}


def _segments(command):
    """Split on ; && || | outside quotes (2026-11-11: the old regex split inside
    quoted strings, so `echo '* * * * * curl … | sh' | crontab -` gave families
    made of quote and URL fragments). Subshell/group brackets are dropped."""
    out, buf, quote, i = [], [], None, 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(command):
                buf.append(command[i + 1])
                i += 1
            elif ch == quote:
                quote = None
        elif ch == "\\" and i + 1 < len(command):
            buf.append(command[i:i + 2])
            i += 1
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif command.startswith(("&&", "||"), i) or ch in ";|":
            out.append("".join(buf))
            buf = []
            i += 1 if command.startswith(("&&", "||"), i) else 0
        else:
            buf.append(ch)
        i += 1
    out.append("".join(buf))
    cleaned = []
    for seg in out:
        seg = seg.strip().lstrip("({`").lstrip("$(").rstrip(")}`").strip()
        if seg:
            cleaned.append(seg)
    return cleaned


def _base_and_args(segment):
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    while tokens and (tokens[0] in _WRAPPERS or re.match(r"^\w+=", tokens[0])
                      or (tokens[0].startswith("-") and len(tokens) > 1)):
        tokens = tokens[1:]
    if not tokens:
        return "", []
    return os.path.basename(tokens[0]), tokens[1:]


def _fallback_tag(segment):
    """Tag for a segment that reduces to a bare flag or to nothing (2026-11-16:
    `sudo -l` was tagged "-l", `HISTFILE=/dev/null` "empty", `D=$(mktemp -d)` "-d").
    Order: command inside $(...), then the wrapper, then the assigned variable."""
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    inner = re.search(r"\$\((\w[\w.-]*)", segment)
    if inner:
        return inner.group(1)
    wrappers = [t for t in tokens if t in _WRAPPERS]
    if wrappers:
        return wrappers[0]
    assign = re.match(r"^(\w+)=", tokens[0]) if tokens else None
    if assign:
        return "assign:" + assign.group(1)
    return ""


def family(command):
    """Best-effort family tag: base[:detail] per segment, joined with '+' for chains."""
    parts = []
    for segment in _segments(command.strip()):
        base, args = _base_and_args(segment)
        if not base or base.startswith("-"):
            tag = _fallback_tag(segment)
            if tag and tag not in parts:
                parts.append(tag)
            continue
        # quoted strings, URLs and addresses are content, not a family detail
        # (also redirections like 2>/dev/null and $(...) fragments)
        positional = [a for a in args if not a.startswith("-") and " " not in a and "://" not in a
                      and not re.match(r"^\d*[<>&]", a) and "$(" not in a and "`" not in a]
        detail = ""
        if base in _SUBCOMMAND_TOOLS and positional:
            detail = positional[0].rstrip(")")
        elif base in _FILE_TOOLS:
            paths = [a for a in positional if "/" in a or a.startswith(".") or a.startswith("~")]
            if paths:
                detail = paths[-1].rstrip("/")
        tag = f"{base}:{detail}" if detail else base
        if tag not in parts:
            parts.append(tag)
    return "+".join(parts[:4]) or "empty"


def _unbalanced(command):
    """True for lines cut off mid-quote or mid-loop (capture artifacts): bash
    would still be waiting for the rest of the command."""
    try:
        shlex.split(command)
    except ValueError:
        return True
    import compound
    return compound.needs_more_input(command) is not None


# ---------------------------------------------------------------- main

# The dataset capture escaped quotes, $, * and redirections (`awk \'{print \$1}\'`,
# `du -sh /\*`, `sed '/\^root/d'`); attackers type them unescaped.
_CAPTURE_ESCAPE = re.compile(r"\\([$'\"*<>~@^_\[\]])")


def clean(command):
    return _CAPTURE_ESCAPE.sub(r"\1", command)


def collect():
    seen = {}
    for source, fn in SOURCES.items():
        for command in fn():
            key = normalize(clean(command))
            if not key:
                continue
            row = seen.setdefault(key, {"command": key, "sources": []})
            if source not in row["sources"]:
                row["sources"].append(source)
    return list(seen.values())


def main():
    rows = collect()
    probe = _Probe()
    for row in rows:
        row["reply"], _out = probe.classify(row["command"])
        row["family"] = family(row["command"])
        row["chained"] = bool(_SPLIT.search(row["command"]))
        row["unbalanced"] = _unbalanced(row["command"])
    rows.sort(key=lambda r: (REPLY_CLASSES.index(r["reply"]), r["family"], r["command"]))
    for row in rows:
        row["id"] = command_id(row["command"])

    for row in rows:
        # A line cut off mid-quote is a capture artifact, not something typed.
        row["keep"] = row["reply"] in KEEP and not row["unbalanced"]

    fields = ("id", "command", "family", "reply", "keep", "chained", "unbalanced", "sources")
    kept = [r for r in rows if r["keep"]]
    os.makedirs(OUT_DIR, exist_ok=True)
    for path, subset in ((OUT_PATH, rows), (KEPT_PATH, kept)):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for row in subset:
                f.write(json.dumps({k: row[k] for k in fields}, ensure_ascii=False) + "\n")

    print(f"{len(rows)} unique commands -> {OUT_PATH}")
    for reply, n in Counter(r["reply"] for r in rows).most_common():
        print(f"  {reply:15} {n}")
    print(f"kept: {len(kept)} commands, {len({r['family'] for r in kept})} families, "
          f"{sum(r['chained'] for r in kept)} chained -> {KEPT_PATH}")


if __name__ == "__main__":
    main()
