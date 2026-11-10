"""
bash builtins that are not commands on disk, and background jobs (`cmd &`).

Real bash never answers "command not found" for its own builtins, so every
name in `compgen -b` has a handler here (or elsewhere in sys_tools.HANDLERS).
Nothing runs: builtins only read and change the session's simulated shell
state on the VFS object (aliases, jobs, umask, traps, directory stack).

Error texts use the login shell's "-bash: " prefix, like the existing
builtins (cd, type, kill). Markers: [real] seen on a real box, [derived]
computed from persona facts, [verify] still to be checked on a real 22.04 box.
"""

import fnmatch
import re
import shlex
import time

import arith
from sys_tools import R, HANG_SENTINEL, handler, abspath, can_write
import user_tools

EXIT_SENTINEL = "\x00__EXIT__\x00"
LINE_SENTINEL = "\x00__LINE__\x00"
PASSWORD_SENTINEL = "\x00__PASSWORD__\x00"

_SHELL_PID = 539                      # matches state_manager._SESSION_SHELL_PID
_MAX_OUT = 65536                      # cap for printf-style output

BUILTINS = sorted(user_tools._BUILTINS)   # bash keeps its builtin table sorted


def _e(name: str, msg: str, status: int = 1) -> R:
    return R(err=f"-bash: {name}: {msg}", status=status)


def _usage(name: str, usage: str, status: int = 2) -> R:
    return R(err=f"{name}: usage: {usage}", status=status)


# ── session shell state (lazy attributes on the VFS object) ─────────────

def _state(vfs, attr, default):
    if not hasattr(vfs, attr):
        setattr(vfs, attr, default() if callable(default) else default)
    return getattr(vfs, attr)


def aliases(vfs) -> dict:
    """The session's alias table, first read from ~/.bashrc like a login shell."""
    if not hasattr(vfs, "aliases"):
        table = {}
        d, name, _ = vfs._resolve_file("/home/ubuntu/.bashrc")
        text = d.contents.get(name, "") if d is not None and name in d.files else ""
        for ln in text.split("\n"):
            m = re.match(r"^\s*alias ([\w.-]+)='([^']*)'", ln)
            if m:
                table[m.group(1)] = m.group(2)
        vfs.aliases = table
    return vfs.aliases


_FIRST_WORD = re.compile(r"^(\s*)([^\s;&|<>()'\"\\$`=]+)(.*)$", re.S)


def expand_alias(cmdline: str, vfs) -> str:
    """Alias expansion of the first word. Aliases that only add options to
    a command of the same name (ls='ls --color=auto') change nothing we
    model and are left alone."""
    table = aliases(vfs)
    seen = set()
    for _ in range(8):
        m = _FIRST_WORD.match(cmdline)
        if not m or m.group(2) not in table or m.group(2) in seen:
            return cmdline
        word, value = m.group(2), table[m.group(2)]
        first = value.split()[0] if value.split() else ""
        if first == word:
            return cmdline
        seen.add(word)
        cmdline = m.group(1) + value + m.group(3)
    return cmdline


# ── jobs ────────────────────────────────────────────────────────────────

def _jobs(vfs) -> list:
    return _state(vfs, "jobs", list)


def _next_pid(vfs) -> int:
    # [derived] pids grow with the commands the session has run
    last = getattr(vfs, "last_pid", _SHELL_PID)
    pid = max(last + 1, _SHELL_PID + 1 + 2 * len(vfs.session_history))
    vfs.last_pid = pid
    return pid


def _sleep_seconds(args: list):
    total = 0.0
    for a in args:
        if a == "infinity":
            return None
        m = re.fullmatch(r"(\d+(?:\.\d*)?|\.\d+)([smhd]?)", a)
        if not m:
            return 0.0
        total += float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return total


_WRAPPERS = {"nohup", "setsid", "nice", "exec", "command", "builtin", "stdbuf", "env", "timeout"}


def _job_kind(part: str, ctx_exists):
    """('forever'|'until'|'instant', end_time). A started program (a path, or a
    script handed to an interpreter) keeps running: nothing really ends it."""
    part = part.strip()
    if part.startswith("(") and part.endswith(")") and not part.startswith("(("):
        # `( list ) &`: the subshell lives as long as its last command
        inner = re.split(r"\s*(?:;|&&|\|\|)\s*", part[1:-1].strip())
        return _job_kind(inner[-1], ctx_exists) if inner and inner[-1] else ("instant", None)
    try:
        argv = [a for a in shlex.split(part) if not re.match(r"^(\d|&)?(>>|>|<)", a)]
    except ValueError:
        return "instant", None
    while argv and (argv[0] in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", argv[0])):
        if argv[0] == "timeout" and len(argv) > 1:
            argv = argv[2:]
        else:
            argv = argv[1:]
        while argv and argv[0].startswith("-"):
            argv = argv[1:]
    if not argv:
        return "instant", None
    base = argv[0]
    if base == "sleep":
        secs = _sleep_seconds(argv[1:])
        return ("forever", None) if secs is None else ("until", time.time() + secs)
    if "/" in base:
        return ("forever", None) if ctx_exists(base) else ("instant", None)
    if base in ("bash", "sh", "dash", "python3", "python3.10", "perl") and len(argv) > 1 \
            and not argv[1].startswith("-") and ctx_exists(argv[1]):
        return "forever", None
    return "instant", None


def start_job(vfs, part: str, result: str, status: int, ctx_exists) -> str:
    """Record `part &` as a job; return what the terminal shows for it."""
    jobs = _jobs(vfs)
    n = max((j["n"] for j in jobs), default=0) + 1
    pid = _next_pid(vfs)
    vfs.shell_vars["!"] = str(pid)          # $! = the last background job's pid
    text = " ".join(part.split())
    job = {"n": n, "pid": pid, "cmd": text, "status": status, "end": None,
           "turn": len(vfs.session_history), "state": "Done"}
    head = f"[{n}] {pid}"
    if EXIT_SENTINEL in result:
        return head + "\n" + result
    if PASSWORD_SENTINEL in result:
        # reading the terminal from the background stops the job
        job["state"] = "Stopped"
        jobs.append(job)
        return head + "\n" + _job_line(vfs, job)
    hang = result.endswith(HANG_SENTINEL)
    result = result.replace(HANG_SENTINEL, "")
    kind, end = _job_kind(part, ctx_exists)
    if hang or (kind != "instant" and status == 0):
        job["state"], job["end"] = "Running", end
    jobs.append(job)
    return head + ("\n" + result if result else "")


def _refresh(job):
    if job["state"] == "Running" and job["end"] is not None and time.time() >= job["end"]:
        job["state"], job["status"] = "Done", 0


def _status_text(job) -> str:
    st = job["state"]
    if st == "Done" and job["status"]:
        return f"Exit {job['status']}"
    return st


def _marks(vfs) -> dict:
    ns = sorted(j["n"] for j in _jobs(vfs))
    marks = {n: " " for n in ns}
    if ns:
        marks[ns[-1]] = "+"
    if len(ns) > 1:
        marks[ns[-2]] = "-"
    return marks


def _job_line(vfs, job, with_pid=False) -> str:
    mark = _marks(vfs).get(job["n"], " ")
    cmd = job["cmd"] + (" &" if job["state"] == "Running" else "")
    pid = f" {job['pid']}" if with_pid else " "
    return f"[{job['n']}]{mark}{pid} {_status_text(job):<24}{cmd}"


def job_notifications(vfs) -> str:
    """bash's "[1]+  Done …" lines, shown before the prompt after a job ends.
    Jobs started on this very line are reported on a later line."""
    jobs = _jobs(vfs)
    if not jobs:
        return ""
    turn = len(vfs.session_history)
    lines, keep = [], []
    for j in jobs:
        _refresh(j)
    for j in jobs:
        if j["state"] in ("Done", "Terminated", "Killed") and j["turn"] < turn:
            lines.append(_job_line(vfs, j))
        else:
            keep.append(j)
    vfs.jobs = keep
    return "\n".join(lines)


def _find_job(vfs, spec: str):
    jobs = _jobs(vfs)
    if not jobs:
        return None
    marks = _marks(vfs)
    s = spec[1:] if spec.startswith("%") else spec
    if s in ("", "%", "+"):
        return next((j for j in jobs if marks[j["n"]] == "+"), None)
    if s == "-":
        return next((j for j in jobs if marks[j["n"]] == "-"), None)
    if s.isdigit():
        return next((j for j in jobs if j["n"] == int(s)), None)
    if s.startswith("?"):
        return next((j for j in jobs if s[1:] in j["cmd"]), None)
    return next((j for j in jobs if j["cmd"].startswith(s)), None)


def signal_job(vfs, target: str, sig: int):
    """kill on a %jobspec or a job's pid. Returns (handled, error_text)."""
    if target.startswith("%"):
        job = _find_job(vfs, target)
        if job is None:
            return True, f"-bash: kill: {target}: no such job"
    else:
        job = next((j for j in _jobs(vfs) if str(j["pid"]) == target), None)
        if job is None:
            return False, None
    _refresh(job)
    if job["state"] in ("Done",):
        return True, f"-bash: kill: ({job['pid']}) - No such process"
    if sig in (0, 18, 28, 17, 23):        # 0 tests, CONT/WINCH/CHLD/URG are harmless
        if sig == 18 and job["state"] == "Stopped":
            job["state"] = "Running"
        return True, None
    if sig in (19, 20, 21, 22):            # STOP/TSTP/TTIN/TTOU
        job["state"] = "Stopped"
        return True, None
    job["state"] = "Killed" if sig == 9 else "Terminated"
    return True, None


def _no_job(name, spec=None):
    return _e(name, f"{spec}: no such job" if spec else "current: no such job")


@handler("jobs")
def jobs_cmd(argv, ctx, stdin):
    opts = "".join(a[1:] for a in argv[1:] if a.startswith("-") and len(a) > 1)
    specs = [a for a in argv[1:] if not a.startswith("-")]
    vfs = ctx.vfs
    jobs = _jobs(vfs)
    for j in jobs:
        _refresh(j)
    if specs:
        sel = []
        for s in specs:
            j = _find_job(vfs, s)
            if j is None:
                return _no_job("jobs", s)
            sel.append(j)
    else:
        sel = list(jobs)
    if "r" in opts:
        sel = [j for j in sel if j["state"] == "Running"]
    if "s" in opts:
        sel = [j for j in sel if j["state"] == "Stopped"]
    if "p" in opts:
        return R(out="\n".join(str(j["pid"]) for j in sel))
    out = "\n".join(_job_line(vfs, j, with_pid="l" in opts) for j in sel)  # [verify] -l spacing
    vfs.jobs = [j for j in jobs if j["state"] in ("Running", "Stopped")]
    return R(out=out)


@handler("fg")
def fg_cmd(argv, ctx, stdin):
    spec = next((a for a in argv[1:] if a != "--"), None)
    job = _find_job(ctx.vfs, spec or "%+")
    if job is None:
        return _no_job("fg", spec)
    _refresh(job)
    ctx.vfs.jobs = [j for j in _jobs(ctx.vfs) if j is not job]
    if job["state"] in ("Done", "Terminated", "Killed"):
        return _e("fg", "job has terminated")
    # in the foreground it waits on the terminal until Ctrl+C
    return R(out=job["cmd"], tail=HANG_SENTINEL, status=130)


@handler("bg")
def bg_cmd(argv, ctx, stdin):
    spec = next((a for a in argv[1:] if a != "--"), None)
    job = _find_job(ctx.vfs, spec or "%+")
    if job is None:
        return _no_job("bg", spec)
    _refresh(job)
    if job["state"] == "Running":
        return _e("bg", f"job {job['n']} already in background", 0)
    if job["state"] != "Stopped":
        return _e("bg", "job has terminated")
    job["state"] = "Running"
    mark = _marks(ctx.vfs)[job["n"]]
    return R(out=f"[{job['n']}]{mark} {job['cmd']} &")


@handler("wait")
def wait_cmd(argv, ctx, stdin):
    vfs = ctx.vfs
    targets = [a for a in argv[1:] if not a.startswith("-")]
    jobs = _jobs(vfs)
    for j in jobs:
        _refresh(j)
    if targets:
        sel = []
        for t in targets:
            j = _find_job(vfs, t) if t.startswith("%") else next(
                (x for x in jobs if str(x["pid"]) == t), None)
            if j is None:
                if t.startswith("%"):
                    return _no_job("wait", t)
                return _e("wait", f"pid {t} is not a child of this shell", 127)
            sel.append(j)
    else:
        sel = jobs
    if any(j["state"] == "Running" for j in sel):
        return R(tail=HANG_SENTINEL, status=130)
    return R(status=sel[-1]["status"] if sel and targets else 0)


@handler("disown")
def disown_cmd(argv, ctx, stdin):
    vfs = ctx.vfs
    args = argv[1:]
    if "-a" in args or "-r" in args:
        keep_running = "-r" in args and "-a" not in args
        vfs.jobs = [j for j in _jobs(vfs) if keep_running and j["state"] != "Running"]
        return R()
    specs = [a for a in args if not a.startswith("-")] or [None]
    for s in specs:
        job = _find_job(vfs, s or "%+")
        if job is None:
            return _no_job("disown", s)
        vfs.jobs = [j for j in _jobs(vfs) if j is not job]
    return R()


@handler("suspend")
def suspend_cmd(argv, ctx, stdin):
    return _e("suspend", "cannot suspend a login shell")


# ── aliases ─────────────────────────────────────────────────────────────

def _quote_alias(v: str) -> str:
    return "'" + v.replace("'", "'\\''") + "'"


@handler("alias")
def alias_cmd(argv, ctx, stdin):
    table = aliases(ctx.vfs)
    args = [a for a in argv[1:] if a != "--"]
    if args and args[0] == "-p":
        args = args[1:]
        listing = [f"alias {k}={_quote_alias(table[k])}" for k in sorted(table)]
    else:
        listing = [] if args else [f"alias {k}={_quote_alias(table[k])}" for k in sorted(table)]
    out, errs = list(listing), []
    for a in args:
        if "=" in a:
            name, value = a.split("=", 1)
            if not name or re.search(r"[/$`=\s'\"]", name):
                errs.append(f"-bash: alias: `{name}': invalid alias name")
            else:
                table[name] = value
        elif a in table:
            out.append(f"alias {a}={_quote_alias(table[a])}")
        else:
            errs.append(f"-bash: alias: {a}: not found")
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


@handler("unalias")
def unalias_cmd(argv, ctx, stdin):
    table = aliases(ctx.vfs)
    args = argv[1:]
    if not args:
        return _usage("unalias", "unalias [-a] name [name ...]")
    if "-a" in args:
        table.clear()
        return R()
    errs = []
    for a in args:
        if a in table:
            del table[a]
        else:
            errs.append(f"-bash: unalias: {a}: not found")
    return R(err="\n".join(errs), status=1 if errs else 0)


# ── printf ──────────────────────────────────────────────────────────────

_SIMPLE_ESC = {"\\": "\\", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
               "n": "\n", "r": "\r", "t": "\t", "v": "\v", '"': '"', "'": "'", "?": "?"}


def _escapes(s: str, for_b: bool):
    """Backslash escapes. Returns (text, stopped) where stopped is \\c in %b."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c != "\\" or i + 1 >= len(s):
            out.append(c)
            i += 1
            continue
        n = s[i + 1]
        if n in _SIMPLE_ESC and not (n in "\"'?" and for_b):
            out.append(_SIMPLE_ESC[n])
            i += 2
        elif n == "c" and for_b:
            return "".join(out), True
        elif n in "01234567":
            j = i + 1
            if for_b and n == "0":
                j += 1
            m = re.match(r"[0-7]{1,3}", s[j:])
            if m:
                out.append(chr(int(m.group(0), 8) & 0xFF))
                i = j + len(m.group(0))
            else:
                out.append("\0")
                i = j
        elif n == "x":
            m = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:])
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\x")
                i += 2
        elif n in "uU":
            m = re.match(r"[0-9a-fA-F]{1,%d}" % (4 if n == "u" else 8), s[i + 2:])
            if m:
                cp = int(m.group(0), 16)
                out.append(chr(cp) if cp <= 0x10FFFF else "?")
                i += 2 + len(m.group(0))
            else:
                out.append("\\" + n)
                i += 2
        else:
            out.append("\\" + n)
            i += 2
    return "".join(out), False


def _shell_quote(s: str) -> str:
    """printf %q style (backslash escapes; $'..' for control characters)."""
    if s == "":
        return "''"
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        body = s.replace("\\", "\\\\").replace("'", "\\'")
        body = "".join({"\n": "\\n", "\t": "\\t", "\r": "\\r", "\x1b": "\\E"}.get(c, c) if ord(c) >= 32 and ord(c) != 127
                       else {"\n": "\\n", "\t": "\\t", "\r": "\\r", "\x1b": "\\E"}.get(c, "\\%03o" % ord(c))
                       for c in body)
        return "$'" + body + "'"
    return "".join("\\" + c if not (c.isalnum() or c in "_./-:,=+@%^") else c for c in s)


def _to_int(arg: str, errs: list) -> int:
    a = arg.strip()
    if a[:1] in ("'", '"'):
        return ord(a[1]) if len(a) > 1 else 0
    m = re.match(r"^[+-]?(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*)", a)
    if not m:
        if a:
            errs.append(f"-bash: printf: {arg}: invalid number")
        return 0
    if m.end() != len(a):
        errs.append(f"-bash: printf: {arg}: invalid number")
    t = m.group(0)
    sign = -1 if t.startswith("-") else 1
    t = t.lstrip("+-")
    v = int(t, 16) if t[:2].lower() == "0x" else int(t, 8) if len(t) > 1 and t.startswith("0") else int(t)
    return sign * v


def _to_float(arg: str, errs: list) -> float:
    a = arg.strip()
    if a[:1] in ("'", '"'):
        return float(ord(a[1])) if len(a) > 1 else 0.0
    m = re.match(r"^[+-]?(\d+\.?\d*(e[+-]?\d+)?|\.\d+(e[+-]?\d+)?|inf|nan)", a, re.I)
    if not m:
        if a:
            errs.append(f"-bash: printf: {arg}: invalid number")
        return 0.0
    if m.end() != len(a):
        errs.append(f"-bash: printf: {arg}: invalid number")
    return float(m.group(0))


_CONV = re.compile(r"%([-+ #0']*)(\*|\d+)?(?:\.(\*|\d*))?([diouxXeEfFgGaAcsbq%])?")


def format_printf(fmt: str, args: list):
    """Returns (text, errors, status)."""
    errs, out, status = [], [], 0
    args = list(args)
    first = True
    while first or args:
        first = False
        consumed = False
        i = 0
        while i < len(fmt):
            c = fmt[i]
            if c == "\\":
                j = i + 2
                if i + 1 < len(fmt) and fmt[i + 1] in "01234567":
                    m = re.match(r"[0-7]{1,3}", fmt[i + 1:])
                    j = i + 1 + len(m.group(0))
                elif i + 1 < len(fmt) and fmt[i + 1] == "x":
                    m = re.match(r"[0-9a-fA-F]{0,2}", fmt[i + 2:])
                    j = i + 2 + len(m.group(0))
                elif i + 1 < len(fmt) and fmt[i + 1] in "uU":
                    m = re.match(r"[0-9a-fA-F]{0,%d}" % (4 if fmt[i + 1] == "u" else 8), fmt[i + 2:])
                    j = i + 2 + len(m.group(0))
                out.append(_escapes(fmt[i:j], False)[0])
                i = j
                continue
            if c != "%":
                out.append(c)
                i += 1
                continue
            m = _CONV.match(fmt, i)
            conv = m.group(4)
            if conv is None:
                bad = fmt[m.end():m.end() + 1]
                if not bad:
                    errs.append("-bash: printf: `%': missing format character")
                else:
                    errs.append(f"-bash: printf: `{bad}': invalid format character")
                return "".join(out), errs, 1
            i = m.end()
            if conv == "%":
                out.append("%")
                continue
            flags = m.group(1).replace("'", "")
            width, prec = m.group(2), m.group(3)
            if width == "*":
                consumed = True
                width = str(_to_int(args.pop(0), errs)) if args else "0"
            if prec == "*":
                consumed = True
                prec = str(_to_int(args.pop(0), errs)) if args else "0"
            if width and abs(int(width)) > 4096:
                width = "4096"
            if prec and int(prec) > 4096:
                prec = "4096"
            if width and width.startswith("-"):
                flags, width = flags + "-", width[1:]
            spec = "%" + flags + (width or "") + ("." + prec if prec is not None else "")
            arg = args.pop(0) if args else None
            if arg is not None:
                consumed = True
            if conv in "di":
                out.append((spec + "d") % _to_int(arg or "0", errs))
            elif conv in "ouxX":
                v = _to_int(arg or "0", errs) & ((1 << 64) - 1)
                out.append((spec + ("d" if conv == "u" else conv)) % v)
            elif conv in "eEfFgGaA":
                v = _to_float(arg or "0", errs)
                pc = {"a": "e", "A": "E", "F": "f"}.get(conv, conv)
                out.append((spec + pc) % v)
            elif conv == "c":
                out.append((spec.split(".")[0] + "s") % ((arg or "")[:1]))
            elif conv == "b":
                text, stop = _escapes(arg or "", True)
                out.append((spec + "s") % text)
                if stop:
                    return "".join(out), errs, 0
            elif conv == "q":
                out.append((spec + "s") % _shell_quote(arg or ""))
            else:
                out.append((spec + "s") % (arg or ""))
            if sum(len(x) for x in out) > _MAX_OUT:
                return "".join(out)[:_MAX_OUT], errs, 0
        if not consumed:
            break
    if errs:
        status = 1
    return "".join(out), errs, status


@handler("printf")
def printf_cmd(argv, ctx, stdin):
    args = argv[1:]
    var = None
    if args and args[0] == "-v":
        if len(args) < 2:
            return R(err="-bash: printf: -v: option requires an argument\n"
                         "printf: usage: printf [-v var] format [arguments]", status=2)
        var, args = args[1], args[2:]
    if args and args[0] == "--":
        args = args[1:]
    if args and args[0].startswith("-") and len(args[0]) > 1 and args[0] != "-":
        return R(err=f"-bash: printf: {args[0][:2]}: invalid option\n"
                     "printf: usage: printf [-v var] format [arguments]", status=2)
    if not args:
        return _usage("printf", "printf [-v var] format [arguments]")
    text, errs, status = format_printf(args[0], args[1:])
    if var is not None:
        ctx.vfs.shell_vars[var] = text
        text = ""
    # The terminal output keeps no trailing newline (the shell adds one before
    # the prompt); text without one is a known limit (see PERSONA_ISSUES).
    if text.endswith("\n"):
        text = text[:-1]
    return R(out=text, err="\n".join(errs), status=status)


# ── source / . ──────────────────────────────────────────────────────────

def _source(argv, ctx, stdin):
    name = argv[0]
    args = argv[1:]
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        return R(err=f"-bash: {name}: filename argument required\n"
                     f"{name}: usage: {name} filename [arguments]", status=2)
    path = args[0]
    full = abspath(ctx, path)
    if ctx.vfs._get_dir(full) is not None:
        return _e(name, f"{path}: is a directory")
    _content, err = ctx.fs.read(path)
    if err:
        return R(err=f"-bash: {path}: {err}", status=1)
    # Like `bash script`: the file's lines are data and are never run.
    return R()


handler("source", ".")(_source)


# ── umask ───────────────────────────────────────────────────────────────

# [derived] 0022, matching the 644/755 modes the VFS gives new files.
# A real 22.04 user with pam_umask usergroups may get 0002 [verify].
_DEFAULT_UMASK = 0o022


def _symbolic(mask: int) -> str:
    def part(shift):
        allowed = (~mask >> shift) & 7
        return "".join(ch for bit, ch in ((4, "r"), (2, "w"), (1, "x")) if allowed & bit)
    return f"u={part(6)},g={part(3)},o={part(0)}"


@handler("umask")
def umask_cmd(argv, ctx, stdin):
    vfs = ctx.vfs
    mask = _state(vfs, "umask", _DEFAULT_UMASK)
    args = argv[1:]
    sym = "-S" in args
    pform = "-p" in args
    args = [a for a in args if a not in ("-S", "-p")]
    if not args:
        if sym:
            return R(out=_symbolic(mask))
        return R(out=("umask " if pform else "") + f"{mask:04o}")
    m = args[0]
    if m.isdigit():
        if any(c in "89" for c in m) or int(m, 8) > 0o777:
            return _e("umask", f"{m}: octal number out of range")
        vfs.umask = int(m, 8)
        return R()
    allowed = (~mask) & 0o777
    for clause in m.split(","):
        cm = re.fullmatch(r"([ugoa]*)([=+-])([rwx]*)", clause)
        if not cm:
            bad = next((ch for ch in clause if ch not in "ugoa=+-rwx"), clause[:1])
            return _e("umask", f"`{bad}': invalid symbolic mode character")  # [verify]
        who = cm.group(1) or "a"
        bits = sum({"r": 4, "w": 2, "x": 1}[c] for c in cm.group(3))
        for w, shift in (("u", 6), ("g", 3), ("o", 0)):
            if w in who or "a" in who:
                cur = (allowed >> shift) & 7
                new = bits if cm.group(2) == "=" else cur | bits if cm.group(2) == "+" else cur & ~bits
                allowed = (allowed & ~(7 << shift)) | (new << shift)
    vfs.umask = (~allowed) & 0o777
    return R()


# ── trap ────────────────────────────────────────────────────────────────

_PSEUDO = {"EXIT": "EXIT", "0": "EXIT", "DEBUG": "DEBUG", "ERR": "ERR", "RETURN": "RETURN"}


def _signame(ctx, spec: str):
    if spec.upper() in _PSEUDO:
        return _PSEUDO[spec.upper()]
    s = spec.upper()
    s = s[3:] if s.startswith("SIG") else s
    if spec.isdigit():
        name = ctx.run(f"kill -l {spec}").strip()
        return None if not name or " " in name or ":" in name else "SIG" + name
    num = ctx.run(f"kill -l {s}").strip()
    return "SIG" + s if num.isdigit() else None


@handler("trap")
def trap_cmd(argv, ctx, stdin):
    traps = _state(ctx.vfs, "traps", dict)
    args = argv[1:]
    if args and args[0] == "-l":
        return R(out=ctx.run("kill -l"))
    if not args or args[0] == "-p":
        names = args[1:] if args else []
        sel = [n for n in traps if not names or n in [(_signame(ctx, x) or x) for x in names]]
        return R(out="\n".join(f"trap -- {_quote_alias(traps[n])} {n}" for n in sel))
    if args[0] == "--":
        args = args[1:]
    if len(args) == 1:
        action, sigs = "-", args   # `trap SIG` resets it
    else:
        action, sigs = args[0], args[1:]
    errs = []
    for s in sigs:
        name = _signame(ctx, s)
        if name is None:
            errs.append(f"-bash: trap: {s}: invalid signal specification")
        elif action == "-":
            traps.pop(name, None)
        else:
            traps[name] = action
    return R(err="\n".join(errs), status=1 if errs else 0)


# ── shopt / bind / complete / compopt ───────────────────────────────────

# [verify] bash 5.1.16 option table and an Ubuntu 22.04 login shell's
# defaults after ~/.bashrc and bash-completion.
_SHOPT = ["autocd", "assoc_expand_once", "cdable_vars", "cdspell", "checkhash", "checkjobs",
          "checkwinsize", "cmdhist", "compat31", "compat32", "compat40", "compat41", "compat42",
          "compat43", "compat44", "complete_fullquote", "direxpand", "dirspell", "dotglob",
          "execfail", "expand_aliases", "extdebug", "extglob", "extquote", "failglob",
          "force_fignore", "globasciiranges", "globstar", "gnu_errfmt", "histappend", "histreedit",
          "histverify", "hostcomplete", "huponexit", "inherit_errexit", "interactive_comments",
          "lastpipe", "lithist", "localvar_inherit", "localvar_unset", "login_shell", "mailwarn",
          "no_empty_cmd_completion", "nocaseglob", "nocasematch", "nullglob", "progcomp",
          "progcomp_alias", "promptvars", "restricted_shell", "shift_verbose", "sourcepath",
          "xpg_echo"]
_SHOPT_ON = {"checkwinsize", "cmdhist", "complete_fullquote", "expand_aliases", "extglob",
             "extquote", "force_fignore", "globasciiranges", "histappend", "hostcomplete",
             "interactive_comments", "login_shell", "progcomp", "promptvars", "sourcepath"}
_READONLY_SHOPT = {"login_shell", "restricted_shell"}


def _shopt_state(vfs) -> dict:
    return _state(vfs, "shopt", lambda: {n: n in _SHOPT_ON for n in _SHOPT})


@handler("shopt")
def shopt_cmd(argv, ctx, stdin):
    state = _shopt_state(ctx.vfs)
    opts = "".join(a[1:] for a in argv[1:] if a.startswith("-") and len(a) > 1)
    names = [a for a in argv[1:] if not a.startswith("-")]
    bad = [n for n in names if n not in state]
    if "o" in opts:
        return R(out=ctx.run("set -o")) if not names else R()
    if bad:
        return R(err="\n".join(f"-bash: shopt: {n}: invalid shell option name" for n in bad), status=1)
    if "s" in opts or "u" in opts:
        if not names:
            sel = [n for n in _SHOPT if state[n] == ("s" in opts)]
            return R(out="\n".join(f"{n:<15}\t{'on' if state[n] else 'off'}" for n in sel))
        for n in names:
            if n not in _READONLY_SHOPT:
                state[n] = "s" in opts
        return R()
    sel = names or _SHOPT
    status = 0 if all(state[n] for n in sel) else 1
    if "q" in opts:
        return R(status=status)
    if "p" in opts:
        return R(out="\n".join(f"shopt {'-s' if state[n] else '-u'} {n}" for n in sel), status=status)
    return R(out="\n".join(f"{n:<15}\t{'on' if state[n] else 'off'}" for n in sel), status=status)


@handler("bind")
def bind_cmd(argv, ctx, stdin):
    # [verify] the listing options (-p, -P, -v, -V, -s, -S, -X, -l) print
    # readline's tables on a real shell; here they print nothing.
    return R()


@handler("complete")
def complete_cmd(argv, ctx, stdin):
    # [verify] `complete` / `complete -p` list bash-completion's specs on a
    # real shell; here they print nothing.
    return R()


@handler("compopt")
def compopt_cmd(argv, ctx, stdin):
    return _e("compopt", "not currently executing completion function")


# ── compgen / enable / help ─────────────────────────────────────────────

_KEYWORDS_ORDER = "if then else elif fi case esac for select while until do done in function time { } ! [[ ]] coproc".split()


def _names_from(ctx, path):
    text, _e2 = ctx.fs.read(path)
    return [ln.split(":", 1)[0] for ln in (text or "").split("\n") if ln and not ln.startswith("#")]


def _path_commands(ctx) -> list:
    seen, out = set(), []
    for d in user_tools.PATH_DIRS:
        node = ctx.vfs._get_dir(d)
        if node is None:
            continue
        for f in sorted(node.files):
            if f not in seen:
                seen.add(f)
                out.append(f)
    return out


@handler("compgen")
def compgen_cmd(argv, ctx, stdin):
    args = argv[1:]
    actions, word, i = [], "", 0
    flag_map = {"a": "alias", "b": "builtin", "c": "command", "d": "directory", "e": "export",
                "f": "file", "g": "group", "k": "keyword", "u": "user", "v": "variable",
                "j": "job", "s": "service"}
    while i < len(args):
        a = args[i]
        if a == "-A" and i + 1 < len(args):
            actions.append(args[i + 1])
            i += 2
            continue
        if a in ("-W", "-F", "-C", "-G", "-P", "-S", "-X", "-o") and i + 1 < len(args):
            if a == "-W":
                actions.append(("words", args[i + 1]))
            i += 2
            continue
        if a.startswith("-") and len(a) > 1:
            for ch in a[1:]:
                if ch in flag_map:
                    actions.append(flag_map[ch])
            i += 1
            continue
        word = a
        i += 1
    out = []
    vfs = ctx.vfs
    for act in actions:
        if isinstance(act, tuple):
            out += act[1].split()
        elif act == "alias":
            out += sorted(aliases(vfs))
        elif act == "builtin":
            out += BUILTINS
        elif act == "keyword":
            out += _KEYWORDS_ORDER
        elif act == "user":
            out += _names_from(ctx, "/etc/passwd")
        elif act == "group":
            out += _names_from(ctx, "/etc/group")
        elif act == "job":
            out += [j["cmd"].split()[0] for j in _jobs(vfs)]
        elif act in ("directory", "file"):
            d = vfs._get_dir(vfs.cwd)
            if d is not None:
                names = sorted(d.subdirs) + ([] if act == "directory" else sorted(d.files))
                out += sorted(names)
        elif act == "command":
            # [verify] order on a real shell: aliases, builtins, keywords, then $PATH
            out += sorted(aliases(vfs)) + BUILTINS + _KEYWORDS_ORDER + _path_commands(ctx)
        elif act in ("variable", "export"):
            env = ctx.persona("env") or ""
            names = [ln.split("=", 1)[0] for ln in env.split("\n") if "=" in ln]
            if act == "variable":
                names += list(vfs.shell_vars)
            out += sorted(set(names))
    if word:
        out = [x for x in out if x.startswith(word)]
    return R(out="\n".join(out), status=0 if out else 1)


@handler("enable")
def enable_cmd(argv, ctx, stdin):
    names = [a for a in argv[1:] if not a.startswith("-")]
    if not names:
        return R(out="\n".join(f"enable {b}" for b in BUILTINS))
    errs = [f"-bash: enable: {n}: not a shell builtin" for n in names if n not in BUILTINS]
    return R(err="\n".join(errs), status=1 if errs else 0)


@handler("help")
def help_cmd(argv, ctx, stdin):
    names = [a for a in argv[1:] if not a.startswith("-")]
    bad = [n for n in names if not any(fnmatch.fnmatchcase(b, n) for b in BUILTINS + _KEYWORDS_ORDER)]
    if bad:
        return _e("help", f"no help topics match `{bad[0]}'.  Try `help help' or `man -k {bad[0]}' "
                          f"or `info {bad[0]}'.")
    # [verify] the help texts themselves are not reproduced
    return R()


@handler("builtin")
def builtin_cmd(argv, ctx, stdin):
    if len(argv) < 2:
        return R()
    if argv[1] not in BUILTINS:
        return _e("builtin", f"{argv[1]}: not a shell builtin")
    return R(out=ctx.run(" ".join(shlex.quote(a) for a in argv[1:])))


# ── declare / typeset / readonly / local / let ──────────────────────────

def _env_value(ctx, name):
    env = ctx.persona("env") or ""
    for ln in env.split("\n"):
        if ln.startswith(name + "="):
            return ln.split("=", 1)[1]
    return None


def _assign(ctx, words):
    for w in words:
        if "=" in w:
            name, value = w.split("=", 1)
            if re.fullmatch(r"[A-Za-z_]\w*(\+)?", name):
                if name.endswith("+"):
                    name = name[:-1]
                    value = ctx.vfs.shell_vars.get(name, "") + value
                ctx.vfs.shell_vars[name] = value


def _declare(argv, ctx, stdin):
    name = argv[0]
    opts = "".join(a[1:] for a in argv[1:] if a[:1] in "-+" and len(a) > 1)
    words = [a for a in argv[1:] if not (a[:1] in "-+" and len(a) > 1)]
    readonly = _state(ctx.vfs, "readonly_vars", set)
    if "f" in opts or "F" in opts:
        # no shell functions are defined in this session
        return R(status=1 if words else 0)
    if words and "p" not in opts:
        for w in words:
            var = w.split("=", 1)[0].rstrip("+")
            if var in readonly or var in ("UID", "EUID", "PPID"):
                return _e(name, f"{var}: readonly variable")
        _assign(ctx, words)
        if "r" in opts:
            readonly.update(w.split("=", 1)[0] for w in words)
        return R()
    if words:
        out, errs = [], []
        for w in words:
            if w in ctx.vfs.shell_vars:
                out.append(f'declare -- {w}="{ctx.vfs.shell_vars[w]}"')
            elif _env_value(ctx, w) is not None:
                out.append(f'declare -x {w}="{_env_value(ctx, w)}"')
            else:
                errs.append(f"-bash: {name}: {w}: not found")
        return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)
    if "x" in opts:
        env = ctx.persona("env") or ""
        pairs = sorted(ln.split("=", 1) for ln in env.split("\n") if "=" in ln)
        return R(out="\n".join(f'declare -x {k}="{v}"' for k, v in pairs))  # [verify]
    if "r" in opts:
        return readonly_cmd(["readonly"], ctx, stdin)
    # [verify] bare `declare` / `declare -p` print every variable and function
    return R()


handler("declare", "typeset")(_declare)


@handler("readonly")
def readonly_cmd(argv, ctx, stdin):
    words = [a for a in argv[1:] if not a.startswith("-")]
    readonly = _state(ctx.vfs, "readonly_vars", set)
    if words:
        _assign(ctx, words)
        readonly.update(w.split("=", 1)[0] for w in words)
        return R()
    uid = "0" if ctx.is_root else "1000"
    opts = ":".join(n for n in _SHOPT if _shopt_state(ctx.vfs)[n])
    lines = [  # [verify] bash 5.1.16 interactive login shell
        f'declare -r BASHOPTS="{opts}"',
        'declare -ar BASH_VERSINFO=([0]="5" [1]="1" [2]="16" [3]="1" [4]="release" [5]="x86_64-pc-linux-gnu")',
        f'declare -ir EUID="{uid}"',
        'declare -ir PPID="538"',
        'declare -r SHELLOPTS="braceexpand:emacs:hashall:histexpand:history:interactive-comments:monitor"',
        f'declare -ir UID="{uid}"',
    ]
    lines += [f'declare -r {n}="{ctx.vfs.shell_vars.get(n, "")}"' for n in sorted(readonly)]
    return R(out="\n".join(lines))


@handler("local")
def local_cmd(argv, ctx, stdin):
    return _e("local", "can only be used in a function")


def _let_value(ctx, exprs, label):
    val = 0
    for ex in exprs:
        try:
            val = arith.evaluate(ex, ctx.vfs.shell_vars)
        except arith.ArithError as e:
            return None, R(err=f"-bash: {label}: {e.text}", status=1)
    return val, None


@handler("let")
def let_cmd(argv, ctx, stdin):
    if len(argv) < 2:
        return _e("let", "expression expected")
    val, err = _let_value(ctx, argv[1:], "let")
    if err:
        return err
    return R(status=0 if val else 1)


def run_arith_command(expr: str, vfs) -> tuple:
    """`(( expr ))` as a command: (terminal_text, status)."""
    try:
        val = arith.evaluate(expr, vfs.shell_vars)
    except arith.ArithError as e:
        return f"-bash: ((: {e.text}", 1
    return "", 0 if val else 1


# ── control-flow builtins outside a loop/function ───────────────────────

@handler("break", "continue")
def break_cmd(argv, ctx, stdin):
    return R(err=f"-bash: {argv[0]}: only meaningful in a `for', `while', or `until' loop")


@handler("return")
def return_cmd(argv, ctx, stdin):
    return _e("return", "can only `return' from a function or sourced script")


@handler("shift")
def shift_cmd(argv, ctx, stdin):
    n = argv[1] if len(argv) > 1 else "1"
    if not re.fullmatch(r"-?\d+", n):
        return _e("shift", f"{n}: numeric argument required")
    if int(n) < 0:
        return _e("shift", f"{n}: shift count out of range")
    return R(status=1 if int(n) > 0 else 0)   # no positional parameters


@handler("caller")
def caller_cmd(argv, ctx, stdin):
    return R(status=1)


@handler("getopts")
def getopts_cmd(argv, ctx, stdin):
    if len(argv) < 3:
        return _usage("getopts", "getopts optstring name [arg ...]")
    ctx.vfs.shell_vars[argv[2]] = "?"
    return R(status=1)


@handler("exit", "logout")
def exit_cmd(argv, ctx, stdin):
    # the bare word is handled by ssh_server; this is `…; exit` in a list
    return R(out="logout", tail=EXIT_SENTINEL)


@handler("read")
def read_cmd(argv, ctx, stdin):
    args = argv[1:]
    prompt, silent = "", False
    i = 0
    names = []
    while i < len(args):
        a = args[i]
        if a in ("-p", "-t", "-n", "-N", "-d", "-u", "-a", "-i") and i + 1 < len(args):
            if a == "-p":
                prompt = args[i + 1]
            i += 2
            continue
        if a.startswith("-"):
            silent = silent or "s" in a
        else:
            names.append(a)
        i += 1
    if stdin is not None:
        first = stdin.split("\n", 1)[0]
        for n, v in zip(names or ["REPLY"], first.split(None, max(len(names) - 1, 0))):
            ctx.vfs.shell_vars[n] = v
        return R(status=0 if stdin else 1)
    vfs = ctx.vfs

    def got(line):
        fields = line.split(None, max(len(names) - 1, 0)) if names else [line]
        for k, n in enumerate(names or ["REPLY"]):
            vfs.shell_vars[n] = fields[k] if k < len(fields) else ""
        vfs.last_status = 0
        return ""
    # the terminal waits for a line (hidden with -s; ssh_server keeps it as typed_password)
    vfs.pending_prompt = got
    return R(out=prompt + (PASSWORD_SENTINEL if silent else LINE_SENTINEL))


@handler("mapfile", "readarray")
def mapfile_cmd(argv, ctx, stdin):
    if stdin is not None:
        return R()
    return R(tail=HANG_SENTINEL, status=130)   # waits for end of input


@handler("times")
def times_cmd(argv, ctx, stdin):
    n = len(ctx.vfs.session_history)
    u, s = 0.004 + 0.001 * n, 0.002 + 0.0005 * n           # [derived]
    cu, cs = 0.001 * n, 0.0015 * n
    f = lambda x: f"0m{x:.3f}s"
    return R(out=f"{f(u)} {f(s)}\n{f(cu)} {f(cs)}")


@handler("fc")
def fc_cmd(argv, ctx, stdin):
    if "-l" in argv[1:]:
        hist = ctx.run("history").split("\n")
        rows = [ln.strip().split(None, 1) for ln in hist if ln.strip()][:-1][-16:]
        return R(out="\n".join(f"{r[0]}\t {r[1] if len(r) > 1 else ''}" for r in rows))  # [verify]
    return R()


# ── hash ────────────────────────────────────────────────────────────────

@handler("hash")
def hash_cmd(argv, ctx, stdin):
    vfs = ctx.vfs
    args = argv[1:]
    if "-r" in args:
        vfs.hash_clear = len(vfs.session_history)
        return R()
    names = [a for a in args if not a.startswith("-")]
    if names:
        errs = [f"-bash: hash: {n}: not found" for n in names if not user_tools._lookup(ctx, n)]
        return R(err="\n".join(errs), status=1 if errs else 0)
    hits, order = {}, []
    for line in vfs.session_history[getattr(vfs, "hash_clear", 0):-1]:
        for piece in re.split(r"\|\||&&|[;|&]", line):
            m = _FIRST_WORD.match(expand_alias(piece.strip(), vfs))
            if not m:
                continue
            w = m.group(2)
            if w in BUILTINS or w in user_tools._KEYWORDS or "/" in w:
                continue
            p = user_tools._lookup(ctx, w)
            if p:
                p = "/usr" + p if p.startswith(("/bin/", "/sbin/")) else p
                if p not in hits:
                    order.append(p)
                hits[p] = hits.get(p, 0) + 1
    if not hits:
        return R(out="hash: hash table empty")
    # [verify] bash lists its hash buckets in table order, not first use
    return R(out="hits\tcommand\n" + "\n".join(f"{hits[p]:4d}\t{p}" for p in order))


# ── directory stack ─────────────────────────────────────────────────────

def _tilde(path: str) -> str:
    return "~" + path[len("/home/ubuntu"):] if path == "/home/ubuntu" or path.startswith("/home/ubuntu/") else path


def _stack_line(vfs) -> str:
    return " ".join(_tilde(p) for p in [vfs.cwd] + _state(vfs, "dirstack", list))


@handler("dirs")
def dirs_cmd(argv, ctx, stdin):
    vfs = ctx.vfs
    if "-c" in argv[1:]:
        vfs.dirstack = []
        return R()
    stack = [vfs.cwd] + _state(vfs, "dirstack", list)
    full = "-l" in argv[1:]
    shown = [p if full else _tilde(p) for p in stack]
    if "-v" in argv[1:]:
        return R(out="\n".join(f"{i:2d}  {p}" for i, p in enumerate(shown)))
    if "-p" in argv[1:]:
        return R(out="\n".join(shown))
    return R(out=" ".join(shown))


def _cd(ctx, name, path):
    _out, err = ctx.vfs.do_cd([], [path])
    if err:
        return re.sub(r"^-?bash: cd:", f"-bash: {name}:", err)
    return None


@handler("pushd")
def pushd_cmd(argv, ctx, stdin):
    vfs = ctx.vfs
    stack = _state(vfs, "dirstack", list)
    args = [a for a in argv[1:] if a != "-n"]
    if not args:
        if not stack:
            return _e("pushd", "no other directory")
        old = vfs.cwd
        err = _cd(ctx, "pushd", stack[0])
        if err:
            return R(err=err, status=1)
        stack[0] = old
        return R(out=_stack_line(vfs))
    old = vfs.cwd
    err = _cd(ctx, "pushd", args[0])
    if err:
        return R(err=err, status=1)
    stack.insert(0, old)
    return R(out=_stack_line(vfs))


@handler("popd")
def popd_cmd(argv, ctx, stdin):
    vfs = ctx.vfs
    stack = _state(vfs, "dirstack", list)
    if not stack:
        return _e("popd", "directory stack empty")
    target = stack.pop(0)
    err = _cd(ctx, "popd", target)
    if err:
        return R(err=err, status=1)
    return R(out=_stack_line(vfs))


# ── test / [ / [[ ────────────────────────────────────────────────────────

_CHAR_DEVICES = {"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/full"}
_UNARY = set("abcdefghkprstuwxGLNOSnz") | {"o", "v", "R"}
_BINARY = {"=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef", "=~"}


class _TestError(Exception):
    pass


def _file_test(ctx, op: str, path: str) -> bool:
    if path == "":
        return False
    full = abspath(ctx, path)
    vfs = ctx.vfs
    found = vfs.lookup(full)
    content, err = ctx.fs.read(path)
    is_d = vfs._get_dir(full) is not None
    # A read error other than ENOENT (e.g. Permission denied) still means it exists.
    exists = (found is not None or is_d or full in _CHAR_DEVICES
              or (err is None and content is not None)
              or (err is not None and "No such file" not in err))
    if op in ("e", "a"):
        return exists
    if op == "f":
        return exists and not is_d and full not in _CHAR_DEVICES
    if op == "d":
        return is_d
    if op == "c":
        return full in _CHAR_DEVICES
    if op in ("L", "h"):
        return ctx.vfs.link_of(full) is not None
    if op == "p":
        found_p = ctx.vfs.lookup(full)
        return bool(found_p and found_p[0] is not None and
                    found_p[0].file_modes.get(found_p[1], "").startswith("p"))
    if op in ("b", "S", "k", "u", "g"):
        return False      # [verify] no sockets or special bits modelled
    if not exists:
        return False
    if op == "s":
        return is_d or bool(content)
    if op == "r":
        return ctx.is_root or err is None or (is_d and full != "/root" and not full.startswith("/root/"))
    if op == "w":
        return ctx.is_root or full in _CHAR_DEVICES or can_write(ctx, path)
    if op == "x":
        if ctx.is_root:
            return True
        if is_d:
            return not (full == "/root" or full.startswith("/root/"))
        return vfs.can_execute(full, ctx.username)
    if op in ("O", "G"):
        if found is None:
            return is_d and full.startswith("/home/ubuntu") and ctx.username != "root"
        parent, name, isdir = found
        owners = parent.file_owners.get(name) if not isdir else None
        return bool(owners) and owners[0 if op == "O" else 1] == ctx.username
    if op == "N":
        return False
    return False


def _int(s: str, label: str) -> int:
    if not re.fullmatch(r"\s*[+-]?\d+\s*", s):
        raise _TestError(f"-bash: {label}: {s}: integer expression expected")
    return int(s)


class _TestParser:
    def __init__(self, ctx, toks, label, dbl):
        self.ctx, self.t, self.i, self.label, self.dbl = ctx, toks, 0, label, dbl

    def more(self):
        return self.i < len(self.t)

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else None

    def parse(self) -> bool:
        if not self.t:
            return False
        v = self.or_()
        if self.more():
            raise _TestError(f"-bash: {self.label}: too many arguments" if not self.dbl
                             else f"-bash: syntax error in conditional expression")
        return v

    def or_(self):
        v = self.and_()
        while self.peek() in (("||",) if self.dbl else ("-o",)):
            self.i += 1
            r = self.and_()
            v = v or r
        return v

    def and_(self):
        v = self.not_()
        while self.peek() in (("&&",) if self.dbl else ("-a",)):
            self.i += 1
            r = self.not_()
            v = v and r
        return v

    def not_(self):
        if self.peek() == "!" and (self.i + 1 < len(self.t)):
            self.i += 1
            return not self.not_()
        return self.primary()

    def primary(self):
        tok = self.peek()
        if tok == "(" and self.i + 1 < len(self.t):
            self.i += 1
            v = self.or_()
            if self.peek() != ")":
                raise _TestError(f"-bash: {self.label}: `)' expected")
            self.i += 1
            return v
        nxt = self.peek(1)
        if nxt in _BINARY and self.peek(2) is not None:
            a, op, b = tok, nxt, self.peek(2)
            self.i += 3
            return self.binary(a, op, b)
        if tok and len(tok) == 2 and tok[0] == "-" and tok[1] in _UNARY and nxt is not None \
                and nxt not in (("&&", "||", ")") if self.dbl else ()):
            self.i += 2
            return self.unary(tok[1], nxt)
        if tok and len(tok) == 2 and tok[0] == "-" and nxt is not None and not self.dbl \
                and tok[1] not in _UNARY and len(self.t) - self.i == 2:
            raise _TestError(f"-bash: {self.label}: {tok}: unary operator expected")
        if nxt is not None and nxt not in ("-a", "-o", ")", "&&", "||") and not self.dbl:
            raise _TestError(f"-bash: {self.label}: {nxt}: binary operator expected")
        self.i += 1
        return tok != ""

    def unary(self, op, arg):
        if op == "z":
            return arg == ""
        if op == "n":
            return arg != ""
        if op == "t":
            return arg in ("0", "1", "2")
        if op == "v":
            return arg in self.ctx.vfs.shell_vars
        if op in ("o", "R"):
            return False
        return _file_test(self.ctx, op, arg)

    def binary(self, a, op, b):
        if op in ("=", "=="):
            return fnmatch.fnmatchcase(a, b) if self.dbl else a == b
        if op == "!=":
            return not fnmatch.fnmatchcase(a, b) if self.dbl else a != b
        if op == "<":
            return a < b
        if op == ">":
            return a > b
        if op == "=~":
            if len(a) > 2000 or len(b) > 200:
                return False
            try:
                return re.search(b, a) is not None
            except re.error:
                return False
        if op in ("-nt", "-ot"):
            return False      # [verify] file times are not compared
        if op == "-ef":
            return abspath(self.ctx, a) == abspath(self.ctx, b) and _file_test(self.ctx, "e", a)
        if self.dbl:
            try:
                x = arith.evaluate(a, self.ctx.vfs.shell_vars)
                y = arith.evaluate(b, self.ctx.vfs.shell_vars)
            except arith.ArithError as e:
                raise _TestError(f"-bash: {e.text}")
        else:
            x, y = _int(a, self.label), _int(b, self.label)
        return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y,
                "-gt": x > y, "-ge": x >= y}[op]


def _test(argv, ctx, stdin):
    label = argv[0]
    toks = argv[1:]
    if label == "[":
        if not toks or toks[-1] != "]":
            return R(err="-bash: [: missing `]'", status=2)
        toks = toks[:-1]
    elif label == "[[":
        if not toks or toks[-1] != "]]":
            return R(err="-bash: syntax error in conditional expression: unexpected token `newline'",
                     status=2)  # [verify]
        toks = toks[:-1]
    try:
        ok = _TestParser(ctx, toks, label, label == "[[").parse()
    except _TestError as e:
        return R(err=str(e), status=2 if label != "[[" else 1)
    return R(status=0 if ok else 1)


handler("test", "[", "[[")(_test)
