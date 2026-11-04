"""
find, stat, file, rmdir and shred over the session VFS (findutils 4.8,
coreutils 8.32, file 5.41 formats on Ubuntu 22.04).

Permissions come from the VFS (stored modes and owners, see vfs.mode_of):
directories the session user cannot read produce find's "Permission denied"
line on stderr, exactly like a real non-root `find /`.
"""

import hashlib
import re
import shlex
from datetime import datetime, timedelta
from fnmatch import fnmatch

import persona_clock
import text_tools
from vfs import str_to_mode
from sys_tools import R, handler, abspath, can_write

_NOW = persona_clock.naive_now


# ── VFS metadata ─────────────────────────────────────────────────────────

class Entry:
    __slots__ = ("path", "name", "parent", "node", "is_dir")

    def __init__(self, path, name, parent, node, is_dir):
        self.path, self.name, self.parent, self.node, self.is_dir = path, name, parent, node, is_dir


def entry(vfs, path: str):
    # The shell already expanded an unquoted ~; one that reaches us was quoted
    # or escaped (\~) and names a literal "~" entry.
    if path == "~" or path.startswith("~/"):
        path = "./" + path
    full = vfs._resolve_path(path)
    if full == "/":
        return Entry("/", "/", None, vfs.root, True)
    found = vfs.lookup(full)
    if found is None:
        return None
    parent, name, isd = found
    return Entry(full, name, parent, parent.subdirs.get(name) if isd else None, isd)


def mode_str(vfs, e: Entry) -> str:
    return vfs.mode_of(e.parent, e.name, e.path, e.is_dir)


def owner(vfs, e: Entry) -> tuple:
    if e.parent is None:
        return ("root", "root")
    table = e.parent.subdir_owners if e.is_dir else e.parent.file_owners
    if e.name in table:
        return table[e.name]
    u = vfs.owner_of(e.parent, e.name, e.path, e.is_dir)
    return (u, u)


def size(e: Entry) -> int:
    if e.is_dir:
        return 4096
    return len(e.parent.contents.get(e.name, "").encode("utf-8"))


_SEEDS = {True: "Mar  5 08:47", False: "Feb 10 04:12"}


def mtime_str(e: Entry) -> str:
    if e.parent is None:
        return _SEEDS[False]
    table = e.parent.subdir_mtimes if e.is_dir else e.parent.file_mtimes
    return table.get(e.name, _SEEDS[e.path.startswith("/home")])


def mtime(e: Entry) -> datetime:
    """The VFS stores `ls -l` dates; turn them back into datetimes."""
    s = mtime_str(e)
    now = _NOW()
    for fmt in ("%b %d %H:%M", "%b %d  %Y", "%b %d %Y"):
        try:
            t = datetime.strptime(re.sub(r"\s+", " ", s) if "%Y" not in fmt else s, fmt)
        except ValueError:
            continue
        if "%Y" not in fmt:
            t = t.replace(year=now.year)
            if t > now + timedelta(days=1):
                t = t.replace(year=now.year - 1)
        return t
    return now


def inode(path: str) -> int:
    return 131072 + int(hashlib.md5(path.encode()).hexdigest()[:6], 16) % 2000000


def _ids(ctx, kind: str) -> dict:
    """name -> id from the persona passwd/group files."""
    text = ctx.data("etc_passwd" if kind == "user" else "etc_group")
    out = {}
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            out[parts[0]] = int(parts[2])
    return out


def readable_dir(ctx, e: Entry) -> bool:
    if ctx.is_root:
        return True
    m = mode_str(ctx.vfs, e)
    u, g = owner(ctx.vfs, e)
    if u == ctx.username:
        return m[1] == "r" and m[3] in "xst"
    return m[7] == "r" and m[9] in "xtT"


def readable_file(ctx, e: Entry) -> bool:
    if ctx.is_root:
        return True
    content, err = ctx.fs.read(e.path)
    return err is None


# ── find ─────────────────────────────────────────────────────────────────

class FindError(Exception):
    pass


_TESTS_WITH_ARG = {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-type",
                   "-perm", "-user", "-group", "-uid", "-gid", "-size", "-mtime", "-mmin",
                   "-atime", "-amin", "-ctime", "-cmin", "-newer", "-regex", "-iregex",
                   "-links", "-inum", "-samefile", "-fstype"}
_TESTS_NOARG = {"-empty", "-readable", "-writable", "-executable", "-true", "-false",
                "-nouser", "-nogroup"}
_ACTIONS = {"-print", "-print0", "-ls", "-delete", "-prune", "-quit"}
_OPTIONS_ARG = {"-maxdepth", "-mindepth"}
_OPTIONS_NOARG = {"-xdev", "-mount", "-depth", "-follow", "-noleaf", "-ignore_readdir_race",
                  "-daystart", "-L", "-P", "-H"}


def _parse_find(tokens):
    """Returns (paths, expr, opts). expr is a nested tuple tree."""
    paths = []
    i = 0
    while i < len(tokens) and tokens[i] in ("-L", "-P", "-H"):
        i += 1
    while i < len(tokens) and not (tokens[i].startswith("-") or tokens[i] in ("(", "!", ")")):
        paths.append(tokens[i])
        i += 1
    rest = tokens[i:]
    opts = {"maxdepth": None, "mindepth": 0, "depth": False}
    pos = [0]

    def peek():
        return rest[pos[0]] if pos[0] < len(rest) else None

    def take():
        tok = rest[pos[0]]
        pos[0] += 1
        return tok

    def need_arg(tok):
        if peek() is None:
            raise FindError(f"find: missing argument to `{tok}'")  # [real]
        return take()

    def primary():
        tok = peek()
        if tok is None:
            raise FindError("find: expected an expression after '-o'")
        if tok == "(":
            take()
            e = or_expr()
            if peek() != ")":
                raise FindError("find: invalid expression; I was expecting to find a ')' somewhere but did not see one.")
            take()
            return e
        take()
        if tok in _OPTIONS_ARG:
            v = need_arg(tok)
            if not v.isdigit():
                raise FindError(f"find: Expected a positive decimal integer argument to {tok}, but got `{v}'")
            opts[tok[1:]] = int(v)
            return ("true",)
        if tok in _OPTIONS_NOARG:
            if tok == "-depth":
                opts["depth"] = True
            return ("true",)
        if tok in _TESTS_WITH_ARG:
            return ("test", tok, need_arg(tok))
        if tok in _TESTS_NOARG:
            return ("test", tok, None)
        if tok in _ACTIONS:
            return ("action", tok, None)
        if tok in ("-exec", "-execdir", "-ok", "-okdir"):
            cmd = []
            while True:
                if peek() is None:
                    raise FindError(f"find: missing argument to `{tok}'")
                t = take()
                if t == ";" or (t == "+" and cmd and cmd[-1] == "{}"):
                    return ("exec", t, cmd)
                cmd.append(t)
        if tok in ("-printf", "-fprint", "-fprintf", "-fls"):
            return ("action", tok, need_arg(tok))
        if tok.startswith("-"):
            raise FindError(f"find: unknown predicate `{tok}'")  # [real]
        raise FindError(f"find: paths must precede expression: `{tok}'\n"
                        "find: possible unquoted pattern after predicate `-name'?")  # [real]

    def not_expr():
        if peek() in ("!", "-not"):
            take()
            return ("not", not_expr())
        return primary()

    def and_expr():
        left = not_expr()
        while peek() is not None and peek() not in ("-o", "-or", ")", ","):
            if peek() in ("-a", "-and"):
                take()
            left = ("and", left, not_expr())
        return left

    def or_expr():
        left = and_expr()
        while peek() in ("-o", "-or"):
            take()
            left = ("or", left, and_expr())
        return left

    expr = ("true",) if not rest else or_expr()
    if pos[0] < len(rest):
        raise FindError(f"find: invalid expression; you have used a binary operator '{rest[pos[0]]}' with nothing before it.")
    return paths or ["."], expr, opts


def _has_action(e):
    if e[0] in ("action", "exec"):
        return e[1] != "-prune"
    if e[0] in ("and", "or"):
        return _has_action(e[1]) or _has_action(e[2])
    if e[0] == "not":
        return _has_action(e[1])
    return False


def _perm_match(spec: str, mode: int) -> bool:
    from vfs import apply_chmod_spec
    kind = ""
    if spec[:1] in "-/+":
        kind, spec = spec[0], spec[1:]
    want = apply_chmod_spec(spec, 0, False)
    if want is None:
        raise FindError(f"find: invalid mode `{spec}'")
    mode &= 0o7777
    if kind == "-":
        return mode & want == want
    if kind in "/+":
        return want == 0 or bool(mode & want)
    return mode == want


def _num_cmp(spec: str, value: float) -> bool:
    if spec.startswith("+"):
        return value > float(spec[1:])
    if spec.startswith("-"):
        return value < float(spec[1:])
    return int(value) == int(float(spec))


class _Finder:
    def __init__(self, ctx, expr, opts):
        self.ctx, self.vfs = ctx, ctx.vfs
        self.expr, self.opts = expr, opts
        self.out, self.err = [], []
        self.batches = {}
        self.pruned = False
        self.quit = False
        self.users = _ids(ctx, "user")
        self.groups = _ids(ctx, "group")

    def test(self, op, arg, e, shown, depth):
        vfs = self.vfs
        if op in ("-name", "-iname"):
            name = e.name if e.path != "/" else "/"
            if shown not in ("/",) and depth == 0:
                name = shown.rstrip("/").rsplit("/", 1)[-1] or shown
            return fnmatch(name.lower(), arg.lower()) if op == "-iname" else fnmatch(name, arg)
        if op in ("-path", "-wholename", "-ipath", "-iwholename"):
            return fnmatch(shown.lower(), arg.lower()) if op.startswith("-i") else fnmatch(shown, arg)
        if op in ("-regex", "-iregex"):
            return bool(re.fullmatch(text_tools._posix_to_python(arg, False), shown,
                                     re.I if op == "-iregex" else 0))
        if op == "-type":
            types = arg.split(",")
            bad = [t for t in types if t not in list("bcdpflsD")]
            if bad:
                raise FindError(f"find: Unknown argument to -type: {bad[0]}")
            return ("d" in types) if e.is_dir else ("f" in types)
        if op == "-perm":
            return _perm_match(arg, str_to_mode(mode_str(vfs, e)))
        if op in ("-user", "-group"):
            u, g = owner(vfs, e)
            table = self.users if op == "-user" else self.groups
            if arg not in table and not arg.isdigit():
                raise FindError(f"find: '{arg}' is not the name of a known {op[1:]}")
            val = u if op == "-user" else g
            return val == arg or (arg.isdigit() and table.get(val) == int(arg))
        if op in ("-uid", "-gid"):
            u, g = owner(vfs, e)
            table = self.users if op == "-uid" else self.groups
            return _num_cmp(arg, table.get(u if op == "-uid" else g, -1))
        if op == "-size":
            m = re.match(r"^([+-]?)(\d+)([bcwkMG]?)$", arg)
            if not m:
                raise FindError(f"find: invalid -size type `{arg[-1:]}'")
            unit = {"": 512, "b": 512, "c": 1, "w": 2, "k": 1024, "M": 1 << 20, "G": 1 << 30}[m.group(3)]
            n = -(-size(e) // unit)  # rounds up, like find
            return _num_cmp(m.group(1) + m.group(2), n)
        if op in ("-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin"):
            age = (_NOW() - mtime(e)).total_seconds()
            age = age / 60 if op.endswith("min") else age / 86400
            try:
                return _num_cmp(arg, int(age) if not op.endswith("min") else age)
            except ValueError:
                raise FindError(f"find: invalid argument `{arg}' to `{op}'")
        if op == "-newer":
            ref = entry(vfs, arg)
            if ref is None:
                raise FindError(f"find: '{arg}': No such file or directory")
            return mtime(e) > mtime(ref)
        if op == "-empty":
            if e.is_dir:
                return not e.node.subdirs and not e.node.files
            return size(e) == 0
        if op == "-readable":
            return readable_dir(self.ctx, e) if e.is_dir else readable_file(self.ctx, e)
        if op == "-writable":
            if self.ctx.is_root:
                return True
            m = mode_str(vfs, e)
            u, _g = owner(vfs, e)
            return m[2] == "w" if u == self.ctx.username else m[8] == "w"
        if op == "-executable":
            m = mode_str(vfs, e)
            u, _g = owner(vfs, e)
            return m[3] in "xst" if u == self.ctx.username else m[9] in "xtT"
        if op == "-true":
            return True
        if op == "-false":
            return False
        if op in ("-nouser", "-nogroup"):
            return False
        if op in ("-links",):
            return _num_cmp(arg, 2 if e.is_dir else 1)
        if op == "-inum":
            return _num_cmp(arg, inode(e.path))
        return True

    def ev(self, node, e, shown, depth):
        k = node[0]
        if k == "true":
            return True
        if k == "and":
            return self.ev(node[1], e, shown, depth) and self.ev(node[2], e, shown, depth)
        if k == "or":
            return self.ev(node[1], e, shown, depth) or self.ev(node[2], e, shown, depth)
        if k == "not":
            return not self.ev(node[1], e, shown, depth)
        if k == "test":
            return self.test(node[1], node[2], e, shown, depth)
        if k == "action":
            return self.action(node[1], node[2], e, shown)
        if k == "exec":
            return self.exec(node, e, shown)
        return False

    def action(self, op, arg, e, shown):
        if op == "-print":
            self.out.append(shown)
        elif op == "-print0":
            self.out.append(shown + "\0")
        elif op == "-ls":
            self.out.append(_ls_line(self.vfs, e, shown))
        elif op == "-prune":
            if e.is_dir:
                self.pruned = True
        elif op == "-quit":
            self.quit = True
        elif op == "-delete":
            return self.delete(e, shown)
        elif op == "-printf":
            self.out.append(_printf(arg, self.vfs, e, shown))
        return True

    def exec(self, node, e, shown):
        _k, term, cmd = node
        if term == "+":
            self.batches.setdefault(id(node), (cmd, []))[1].append(shown)
            return True
        words = [w.replace("{}", shown) for w in cmd]
        if not words:
            return True
        text = self.ctx.run(" ".join(shlex.quote(w) for w in words))
        if text:
            self.out.append(text)
        return True

    def delete(self, e, shown):
        parent_path = e.path.rsplit("/", 1)[0] or "/"
        if not can_write(self.ctx, e.path) or not self.ctx.is_root and not _writable_dir(self.ctx, parent_path):
            self.err.append(f"find: cannot delete ‘{shown}’: Permission denied")
            return False
        if e.is_dir:
            if e.node.subdirs or e.node.files:
                self.err.append(f"find: cannot delete ‘{shown}’: Directory not empty")
                return False
            del e.parent.subdirs[e.name]
        else:
            e.parent.files.discard(e.name)
            e.parent.contents.pop(e.name, None)
        return True

    def visit(self, e, shown, depth):
        if self.quit:
            return
        maxd, mind = self.opts["maxdepth"], self.opts["mindepth"]
        self.pruned = False
        if not self.opts["depth"] and depth >= mind:
            self.ev(self.expr, e, shown, depth)
        if not e.is_dir or (maxd is not None and depth >= maxd) or self.pruned:
            return
        if not readable_dir(self.ctx, e):
            self.err.append(f"find: '{shown}': Permission denied")
            return
        node = e.node
        base = shown.rstrip("/") if shown != "/" else ""
        for name in sorted(node.subdirs):
            child = Entry(e.path.rstrip("/") + "/" + name, name, node, node.subdirs[name], True)
            self.visit(child, f"{base}/{name}", depth + 1)
        for name in sorted(node.files):
            child = Entry(e.path.rstrip("/") + "/" + name, name, node, None, False)
            if self.quit:
                return
            if depth + 1 >= mind:
                self.ev(self.expr, child, f"{base}/{name}", depth + 1)
        if self.opts["depth"] and depth >= mind:
            self.ev(self.expr, e, shown, depth)

    def flush_batches(self):
        for cmd, items in self.batches.values():
            words = [x for w in cmd for x in (items if w == "{}" else [w])]
            text = self.ctx.run(" ".join(shlex.quote(w) for w in words))
            if text:
                self.out.append(text)


def _writable_dir(ctx, path: str) -> bool:
    e = entry(ctx.vfs, path)
    if e is None:
        return False
    m = mode_str(ctx.vfs, e)
    u, _g = owner(ctx.vfs, e)
    return m[2] == "w" if u == ctx.username else m[8] == "w"


def _ls_line(vfs, e, shown):
    m = mode_str(vfs, e)
    u, g = owner(vfs, e)
    sz = size(e)
    blocks = 4 if e.is_dir else (-(-sz // 4096)) * 4
    when = mtime(e)
    if abs((_NOW() - when).days) > 180:
        date = when.strftime("%b %e  %Y")
    else:
        date = when.strftime("%b %e %H:%M")
    links = 2 if e.is_dir else 1
    return f"{inode(e.path):>9} {blocks:>6} {m}  {links:>2} {u:<8} {g:<8} {sz:>8} {date} {shown}"


def _printf(fmt, vfs, e, shown):
    def sub(m):
        c = m.group(1)
        return {"p": shown, "f": shown.rsplit("/", 1)[-1], "h": shown.rsplit("/", 1)[0] or "/",
                "s": str(size(e)), "u": owner(vfs, e)[0], "g": owner(vfs, e)[1],
                "m": oct(str_to_mode(mode_str(vfs, e)))[2:], "M": mode_str(vfs, e),
                "%": "%"}.get(c, "")
    text = re.sub(r"%(.)", sub, fmt)
    return text.replace("\\n", "\n").replace("\\t", "\t").rstrip("\n")


@handler("find")
def find(argv, ctx, stdin):
    try:
        paths, expr, opts = _parse_find(argv[1:])
    except FindError as e:
        return R(err=str(e), status=1)
    if not _has_action(expr):
        expr = ("and", expr, ("action", "-print", None))
    f = _Finder(ctx, expr, opts)
    status = 0
    try:
        for p in paths:
            e = entry(ctx.vfs, p)
            if e is None:
                parent = abspath(ctx, p).rsplit("/", 1)[0] or "/"
                pe = entry(ctx.vfs, parent)
                if pe is not None and pe.is_dir and not readable_dir(ctx, pe):
                    f.err.append(f"find: '{p}': Permission denied")
                else:
                    f.err.append(f"find: '{p}': No such file or directory")
                status = 1
                continue
            f.visit(e, p, 0)
            if f.quit:
                break
        f.flush_batches()
    except FindError as e:
        return R(out="\n".join(f.out), err=str(e), status=1)
    if f.err:
        status = 1
    out = "\n".join(f.out).replace("\0\n", "\0")
    # Real find interleaves stdout and stderr as it walks; errors are listed
    # after the matches here, which is what a terminal shows for small trees.
    return R(out=out, err="\n".join(f.err), status=status, err_last=True)


# ── stat ─────────────────────────────────────────────────────────────────

_FTYPE = {True: "directory", False: "regular file"}


def _stat_time(t: datetime, path: str) -> str:
    ns = int(hashlib.md5(path.encode()).hexdigest()[:8], 16) % 1000000000
    local = t.replace(tzinfo=persona_clock.TZ)
    return t.strftime("%Y-%m-%d %H:%M:%S.") + f"{ns:09d} {persona_clock.offset(local)}"


@handler("stat")
def stat(argv, ctx, stdin):
    files = [a for a in argv[1:] if not a.startswith("-") or a == "-"]
    flags = [a for a in argv[1:] if a.startswith("-") and a != "-"]
    fmt = None
    for fl in flags:
        if fl.startswith("--format=") or fl.startswith("-c"):
            fmt = fl.split("=", 1)[1] if "=" in fl else None
    if "-c" in argv:
        idx = argv.index("-c")
        if idx + 1 < len(argv):
            fmt = argv[idx + 1]
            files = [a for a in files if a != fmt]
    if not files:
        return R(err="stat: missing operand\nTry 'stat --help' for more information.", status=1)
    users, groups = _ids(ctx, "user"), _ids(ctx, "group")
    out, errs = [], []
    for f in files:
        e = entry(ctx.vfs, f)
        if e is None:
            errs.append(f"stat: cannot statx '{f}': No such file or directory")  # [real]
            continue
        m = mode_str(ctx.vfs, e)
        octal = f"{str_to_mode(m):04o}"
        u, g = owner(ctx.vfs, e)
        sz = size(e)
        t = mtime(e)
        if fmt is not None:
            out.append(re.sub(r"%(.)", lambda mm: {
                "n": f, "s": str(sz), "a": octal.lstrip("0") or "0", "A": m, "U": u, "G": g,
                "u": str(users.get(u, 0)), "g": str(groups.get(g, 0)), "F": _FTYPE[e.is_dir],
                "i": str(inode(e.path)), "y": _stat_time(t, e.path), "%": "%"}.get(mm.group(1), "?"), fmt))
            continue
        blocks = 8 if e.is_dir else (-(-sz // 4096)) * 8
        ftype = _FTYPE[e.is_dir] if sz or e.is_dir else "regular empty file"
        out.append(
            f"  File: {f}\n"
            f"  Size: {sz:<10}\tBlocks: {blocks:<10} IO Block: 4096   {ftype}\n"
            f"Device: 10301h/66305d\tInode: {inode(e.path):<11} Links: {2 if e.is_dir else 1}\n"
            f"Access: ({octal}/{m})  Uid: ({users.get(u, 0):5d}/{u:>8})   Gid: ({groups.get(g, 0):5d}/{g:>8})\n"
            f"Access: {_stat_time(t, e.path)}\n"
            f"Modify: {_stat_time(t, e.path)}\n"
            f"Change: {_stat_time(t, e.path)}\n"
            f" Birth: {_stat_time(t, e.path)}"
        )
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


# ── file ─────────────────────────────────────────────────────────────────

_BASH_ELF = ("ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, "
             "interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=7a6408ba82a2d86dd98f1f75ac8edcb695f6fd60, "
             "for GNU/Linux 3.2.0, stripped")  # [real] `file /bin/bash`
_SYMLINKS = {"/sbin/init": "/lib/systemd/systemd"}  # [real]
_BIN_PREFIXES = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/lib/", "/usr/libexec/")


def _describe(ctx, path, e):
    if e.path in _SYMLINKS:
        return f"symbolic link to {_SYMLINKS[e.path]}"
    if e.is_dir:
        return "directory"
    if not readable_file(ctx, e):
        return "regular file, no read permission"
    content = e.parent.contents.get(e.name, "")
    if not content:
        if e.path.startswith(_BIN_PREFIXES) and e.path in ("/bin/bash", "/usr/bin/bash"):
            return _BASH_ELF
        if e.path.startswith(_BIN_PREFIXES[:4]):
            bid = hashlib.sha1(e.path.encode()).hexdigest()  # [derived] not the real package BuildID
            return _BASH_ELF.replace("7a6408ba82a2d86dd98f1f75ac8edcb695f6fd60", bid)
        return "empty"
    if content.startswith("\x7fELF"):
        return "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped"
    if content.startswith("\x1f\x8b"):
        return "gzip compressed data, from Unix"
    if content.startswith("PK\x03\x04"):
        return "Zip archive data, at least v2.0 to extract"
    first = content.split("\n", 1)[0]
    kind = "ASCII text" if all(ord(c) < 128 for c in content) else "Unicode text, UTF-8 text"
    if first.startswith("#!"):
        interp = first[2:].strip().split()
        prog = interp[-1] if interp and interp[0].endswith("env") and len(interp) > 1 else (interp[0] if interp else "")
        prog = prog.rsplit("/", 1)[-1]
        label = {"bash": "Bourne-Again shell script", "sh": "POSIX shell script", "dash": "POSIX shell script",
                 "python3": "Python script", "python": "Python script", "perl": "Perl script"}.get(prog)
        if label:
            return f"{label}, {kind} executable"
        return f"a {first[2:].strip()} script, {kind} executable"
    longest = max(len(x) for x in content.split("\n"))
    if longest > 300:
        kind += f", with very long lines ({longest})"
    if "\r\n" in content:
        kind += ", with CRLF line terminators"
    return kind


@handler("file")
def file_cmd(argv, ctx, stdin):
    files = [a for a in argv[1:] if not a.startswith("-")]
    if not files:
        return R(err="Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n"
                     "            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n"
                     "            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n"
                     "            <file> ...\n"
                     "       file -C [-m <magicfiles>]\n"
                     "       file [--help]", status=1)  # [verify]
    brief = any(a in ("-b", "--brief") for a in argv[1:])
    out = []
    for f in files:
        e = entry(ctx.vfs, f)
        if e is None:
            desc = f"cannot open `{f}' (No such file or directory)"  # [real]
        else:
            desc = _describe(ctx, f, e)
        out.append(desc if brief else f"{f}: {desc}")
    return R(out="\n".join(out))


# ── rmdir / shred ────────────────────────────────────────────────────────

@handler("rmdir")
def rmdir(argv, ctx, stdin):
    dirs = [a for a in argv[1:] if not a.startswith("-")]
    if not dirs:
        return R(err="rmdir: missing operand\nTry 'rmdir --help' for more information.", status=1)
    errs = []
    for d in dirs:
        e = entry(ctx.vfs, d)
        if e is None:
            errs.append(f"rmdir: failed to remove '{d}': No such file or directory")  # [real]
        elif not e.is_dir:
            errs.append(f"rmdir: failed to remove '{d}': Not a directory")
        elif e.node.subdirs or e.node.files:
            errs.append(f"rmdir: failed to remove '{d}': Directory not empty")
        elif not ctx.is_root and not _writable_dir(ctx, e.path.rsplit("/", 1)[0] or "/"):
            errs.append(f"rmdir: failed to remove '{d}': Permission denied")
        else:
            del e.parent.subdirs[e.name]
    return R(err="\n".join(errs), status=1 if errs else 0)


@handler("shred")
def shred(argv, ctx, stdin):
    files = [a for a in argv[1:] if not a.startswith("-")]
    remove = any(a in ("-u", "--remove") or (a.startswith("-") and not a.startswith("--") and "u" in a)
                 for a in argv[1:])
    if not files:
        return R(err="shred: missing file operand\nTry 'shred --help' for more information.", status=1)
    errs = []
    for f in files:
        e = entry(ctx.vfs, f)
        if e is None:
            errs.append(f"shred: {f}: failed to open for writing: No such file or directory")
        elif e.is_dir:
            errs.append(f"shred: {f}: failed to open for writing: Is a directory")
        elif not can_write(ctx, f):
            errs.append(f"shred: {f}: failed to open for writing: Permission denied")  # [real]
        else:
            n = size(e)
            e.parent.contents[e.name] = "\0" * n
            if remove:
                e.parent.files.discard(e.name)
                e.parent.contents.pop(e.name, None)
    return R(err="\n".join(errs), status=1 if errs else 0)
