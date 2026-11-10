"""
Generic handlers for the command families migrated from dataset_cleaned.json.

Each handler is plain Python that turns argv into terminal text. Nothing is
executed and nothing touches the real system or network. Output formats come
from the real Ubuntu 22.04 EC2 captures; names, numbers and addresses come
from the persona (state_manager.PERSONA_DATA and the VFS) so commands agree
with each other.

A handler is `fn(argv, ctx, stdin) -> R | None`, registered with @handler.
None means "not modelled" and the caller falls back to its normal routing.
run_line() applies redirections around one command, run_pipeline() joins
stages with `|`. Markers: [real] copied from a capture, [derived] computed
from persona facts, [verify] still to be checked on a real 22.04 box.
"""

import re
import shlex
from dataclasses import dataclass, field
import persona_clock
import text_tools

HANG_SENTINEL = "\x00__HANG__\x00"
# Ask the attacker for one echoed line (ssh_server reads it and hands it to
# vfs.pending_prompt); PASSWORD_SENTINEL does the same without echo.
LINE_SENTINEL = "\x00__LINE__\x00"
# The persona clock: Africa/Cairo (persona_clock.py), shared with state_manager.
PERSONA_TZ = persona_clock.TZ
_SENTINELS = ("\x00__HANG__\x00", "\x00__PASSWORD__\x00", "\x00__EXIT__\x00", "\x00__LINE__\x00")


@dataclass
class R:
    out: str = ""            # stdout (no trailing newline)
    err: str = ""            # stderr
    status: int = 0          # exit status for $?, && and ||
    err_last: bool = False   # print stderr after stdout
    tail: str = ""           # sentinel appended at the very end


@dataclass
class Ctx:
    vfs: object
    username: str
    client_ip: str
    client_port: int
    persona: object          # persona(cmdline) -> str | None (exact table lookup)
    data: object             # data(label) -> str (PERSONA_DATA)
    run: object              # run(cmdline) -> str (full shell routing)
    fs: object               # text_tools.FileSource
    log_net: object = None
    extra: dict = field(default_factory=dict)

    @property
    def is_root(self) -> bool:
        return self.username == "root"


HANDLERS = {}
# Tools that read stdin when given no file operand (pipeline filters).
FILTERS = set()


def handler(*names, filter=False):
    def deco(fn):
        for n in names:
            HANDLERS[n] = fn
            if filter:
                FILTERS.add(n)
        return fn
    return deco


def usage_err(tool: str, msg: str, status: int = 1) -> R:
    return R(err=f"{tool}: {msg}\nTry '{tool} --help' for more information.", status=status)


# ── VFS helpers ──────────────────────────────────────────────────────────

def abspath(ctx, path: str) -> str:
    return ctx.vfs._resolve_path(path)


def exists(ctx, path: str) -> bool:
    return ctx.vfs.lookup(abspath(ctx, path)) is not None


def is_dir(ctx, path: str) -> bool:
    return ctx.vfs._get_dir(abspath(ctx, path)) is not None


_SHARED_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/var/crash", "/run/lock")


def _under(path: str, roots) -> bool:
    return any(path == r or path.startswith(r + "/") for r in roots)


def can_write(ctx, path: str) -> bool:
    """May the session user create or overwrite `path`?"""
    vfs = ctx.vfs
    full = abspath(ctx, path)
    found = vfs.lookup(full)
    if found is not None and not found[2]:
        return vfs.can_write_file(full, ctx.username)
    parent_path = full.rsplit("/", 1)[0] or "/"
    return vfs.can_write_dir(parent_path, ctx.username)


def write_file(ctx, path: str, content: str, append: bool = False):
    """Write a VFS file. Returns an errno message or None.

    The VFS stores text without its final newline (like `echo > f` does);
    readers add it back where it matters (text_tools._as_file_text).
    """
    content = chomp(content)
    vfs = ctx.vfs
    link = vfs.link_of(abspath(ctx, path)) if hasattr(vfs, "link_of") else None
    if link is not None:
        base = abspath(ctx, path).rsplit("/", 1)[0] or "/"
        path = link if link.startswith("/") else base.rstrip("/") + "/" + link
    full = abspath(ctx, path)
    if full in ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"):
        return None
    if vfs._get_dir(full) is not None:
        return text_tools.EISDIR
    d, name, _ = vfs._resolve_file(path)
    if d is None or not name:
        return text_tools.ENOENT
    if not can_write(ctx, path):
        return text_tools.EACCES
    owner = ctx.username
    if name in d.files:
        owner = d.file_owners.get(name, (owner, owner))[0]
        if append:
            old = d.contents.get(name, "")
            content = old + "\n" + content if old and content else old + content
    vfs.create_file(path, content, owner)
    return None


def as_file(text: str) -> str:
    return text + "\n" if text and not text.endswith("\n") else text


def chomp(text: str) -> str:
    return text[:-1] if text.endswith("\n") else text


def strip_sentinels(text: str) -> str:
    for s in _SENTINELS:
        text = text.replace(s, "")
    return text


# ── redirections ─────────────────────────────────────────────────────────

_REDIR = re.compile(r"^(\d|&)?(>>|>|<)(&\d)?(.*)$")


def split_redirects(argv: list):
    """Remove redirections from argv.

    Returns (argv, red) or None on a missing target. red has out=(path,
    append)|None, err="null"|"out"|(path, append)|None, inp=path|None and
    both=True for &>.
    """
    args, red = [], {"out": None, "err": None, "inp": None, "both": False}
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("<<<"):
            # here-string: the word plus a newline becomes stdin
            word = tok[3:]
            if not word:
                if i + 1 >= len(argv):
                    return None
                word = argv[i + 1]
                i += 1
            red["herestr"] = word
            i += 1
            continue
        m = _REDIR.match(tok)
        if not m:
            args.append(tok)
            i += 1
            continue
        fd, op, dup, target = m.group(1) or "", m.group(2), m.group(3), m.group(4)
        if dup:
            if fd == "2" and dup == "&1":
                red["err"] = "out"
            i += 1
            continue
        if not target:
            if i + 1 >= len(argv):
                return None
            target = argv[i + 1]
            i += 1
        if op == "<":
            red["inp"] = target
        elif fd == "&":
            red["out"], red["both"] = (target, op == ">>"), True
        elif fd == "2":
            red["err"] = "null" if target == "/dev/null" else (target, op == ">>")
        else:
            red["out"] = (target, op == ">>")
        i += 1
    return args, red


def _bash_redirect_error(target: str, errno: str) -> str:
    return f"-bash: {target}: {errno}"


def render(ctx, res: R, red: dict) -> str:
    """Apply redirections to a result; return what reaches the terminal."""
    out, err = res.out, res.err
    if red["both"]:
        merged = "\n".join(x for x in (err, out) if x)
        e = write_file(ctx, red["out"][0], as_file(merged), red["out"][1])
        if e:
            return _bash_redirect_error(red["out"][0], e)
        return res.tail
    if red["err"] == "out":
        out = "\n".join(x for x in ((out, err) if res.err_last else (err, out)) if x)
        err = ""
    elif red["err"] == "null":
        err = ""
    elif red["err"]:
        e = write_file(ctx, red["err"][0], as_file(err), red["err"][1])
        if e:
            return _bash_redirect_error(red["err"][0], e)
        err = ""
    if red["out"]:
        e = write_file(ctx, red["out"][0], as_file(out), red["out"][1])
        if e:
            return _bash_redirect_error(red["out"][0], e)
        out = ""
    parts = [out, err] if res.err_last else [err, out]
    return "\n".join(p for p in parts if p) + res.tail


def call(argv: list, ctx, stdin=None) -> R | None:
    fn = HANDLERS.get(argv[0])
    if fn is None:
        return None
    return fn(argv, ctx, stdin)


def run_line(cmdline: str, ctx):
    """Run one command (no pipe). Returns (terminal_text, status) or None."""
    try:
        argv = shlex.split(cmdline)
    except ValueError:
        return None
    if not argv or argv[0] not in HANDLERS:
        return None
    sp = split_redirects(argv)
    if sp is None:
        return "-bash: syntax error near unexpected token `newline'", 2
    argv, red = sp
    stdin = red["herestr"] + "\n" if red.get("herestr") is not None else None
    if red["inp"] is not None:
        content, e = ctx.fs.read(red["inp"])
        if e:
            return f"-bash: {red['inp']}: {e}", 1
        stdin = content
    ctx.extra["redir"] = red   # e.g. nohup writes nohup.out only when stdout is the terminal
    try:
        res = call(argv, ctx, stdin)
    finally:
        ctx.extra.pop("redir", None)
    if res is None:
        return None
    return render(ctx, res, red), res.status


# ── pipelines ────────────────────────────────────────────────────────────

def _stage_result(stage: str, ctx, stdin):
    """Run one pipeline stage; returns (R, redirections) or (None, None)."""
    try:
        argv = shlex.split(stage)
    except ValueError:
        return None, None
    sp = split_redirects(argv)
    if sp is None or not sp[0]:
        return None, None
    argv, red = sp
    tool = argv[0]
    if red.get("herestr") is not None:
        stdin = red["herestr"] + "\n"
    if tool in HANDLERS:
        res = call(argv, ctx, stdin)
        if res is not None:
            return res, red
    if tool in text_tools.TOOLS:
        tr = text_tools.run(argv, stdin, ctx.fs)
        status = tr.status if tr.status is not None else (0 if tr.out else 1)
        return R(out="\n".join(tr.out), err="\n".join(tr.err), status=status), red
    if tool == "cat" and all(a == "-" for a in argv[1:]) and stdin is not None:
        return R(out=chomp(stdin)), red
    # Anything else ignores its stdin; run it through the normal shell routing.
    text = ctx.run(stage)
    if text.startswith(("bash: ", "-bash: ", tool + ": ")):
        return R(err=text, status=1), {"out": None, "err": None, "inp": None, "both": False}
    return R(out=text), {"out": None, "err": None, "inp": None, "both": False}


def run_pipeline(stages: list, ctx, stdin=None):
    """Run `a | b | c`. Returns (terminal_text, status) or None."""
    errors, data, status = [], stdin, 0
    for idx, stage in enumerate(stages):
        # tools like curl print differently when their stdout is a pipe
        ctx.extra["pipe_out"] = idx < len(stages) - 1
        try:
            res, red = _stage_result(stage, ctx, data)
        finally:
            ctx.extra["pipe_out"] = False
        if res is None:
            return None
        if res.tail == HANG_SENTINEL and idx == 0 and len(stages) > 1 and data is None:
            # first stage waits on the terminal: nothing flows on
            return "\n".join(errors) + HANG_SENTINEL, 130
        last = idx == len(stages) - 1
        if last:
            text = render(ctx, res, red)
            tail = res.tail if res.tail and text.endswith(res.tail) else ""
            text = text[:len(text) - len(tail)]
            return "\n".join(x for x in errors + [text] if x) + tail, res.status
        if red["err"] == "out":
            data = "\n".join(x for x in (res.err, res.out) if x)
        else:
            if res.err and red["err"] != "null":
                errors.append(res.err)
            data = res.out
        if red["out"]:
            write_file(ctx, red["out"][0], as_file(data), red["out"][1])
            data = ""
        data = as_file(data) if data else ""
        status = res.status
    return "\n".join(errors), status
