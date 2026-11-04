"""
tar, gzip/gunzip/zcat, zip and unzip over the session VFS (GNU tar 1.34,
gzip 1.10, Zip 3.0, UnZip 6.00 on Ubuntu 22.04).

Archives are real VFS files whose content is a small tagged container
(member paths, contents, modes), so they can be listed, extracted, moved,
uploaded or found later in the session. They are not byte-compatible with
the real formats; `cat` on one shows the tag, not real compressed bytes.
Reading an archive applies the same permission rules as cat; writing one
the same rules as any other file write.
"""

import json
import re

import text_tools
from file_tools import entry, mode_str, readable_dir
from sys_tools import R, handler, abspath, can_write, write_file, is_dir, exists

GZ_TAG = "\x1f\x8b\x08\x00AEGIS-GZ\n"
TAR_TAG = "AEGIS-TAR\x00\n"
ZIP_TAG = "PK\x03\x04AEGIS-ZIP\n"
BZ_TAG = "BZh91AY&SY AEGIS-BZ\n"
XZ_TAG = "\xfd7zXZ\x00AEGIS-XZ\n"

_TRY_TAR = "Try 'tar --help' or 'tar --usage' for more information."  # [real]


def _wrap(tag, payload) -> str:
    return tag + json.dumps(payload, separators=(",", ":"))


def _unwrap(tag, text):
    if not text.startswith(tag):
        return None
    try:
        return json.loads(text[len(tag):])
    except ValueError:
        return None


def _gz_size(n: int) -> int:
    """Plausible deflate size for n bytes of text (shown by gzip -l / zip)."""
    return max(20, int(n * 0.42) + 20) if n else 20


# ── members from the VFS ─────────────────────────────────────────────────

def _collect(ctx, path, errors, strip_note):
    """Members under path: list of dicts. Errors go to `errors` (tar wording)."""
    e = entry(ctx.vfs, path)
    shown = path.lstrip("/") if path.startswith("/") else path
    if path.startswith("/") and path != "/":
        strip_note[0] = True
    if e is None:
        errors.append(f"tar: {path}: Cannot stat: No such file or directory")
        return []
    if e.is_dir:
        out = [{"p": shown.rstrip("/") + "/", "t": "d", "m": mode_str(ctx.vfs, e)}]
        if not readable_dir(ctx, e):
            errors.append(f"tar: {path}: Cannot open: Permission denied")  # [real]
            return out
        for name in sorted(e.node.subdirs):
            out += _collect(ctx, path.rstrip("/") + "/" + name, errors, strip_note)
        for name in sorted(e.node.files):
            out += _collect(ctx, path.rstrip("/") + "/" + name, errors, strip_note)
        return out
    content, err = ctx.fs.read(path)
    if err:
        errors.append(f"tar: {path}: Cannot open: {err}")
        return []
    return [{"p": shown, "t": "f", "c": content, "m": mode_str(ctx.vfs, e)}]


def _make_dirs(ctx, full) -> bool:
    """mkdir -p, if the deepest existing ancestor is writable for the user."""
    if is_dir(ctx, full):
        return True
    anc = full
    while anc not in ("", "/") and not is_dir(ctx, anc):
        anc = anc.rsplit("/", 1)[0] or "/"
    if not can_write(ctx, anc.rstrip("/") + "/.probe"):
        return False
    ctx.vfs.do_mkdir(["-p"], [full], ctx.username)
    return True


def _extract(ctx, members, dest, verbose_names, errors, tool="tar"):
    for m in members:
        rel = m["p"].lstrip("/")
        target = (dest.rstrip("/") + "/" + rel) if dest else rel
        if m["t"] == "d":
            full = abspath(ctx, target.rstrip("/"))
            if not _make_dirs(ctx, full):
                errors.append(f"{tool}: {rel.rstrip('/')}: Cannot mkdir: Permission denied")
                continue
        else:
            full = abspath(ctx, target)
            parent = full.rsplit("/", 1)[0] or "/"
            if not _make_dirs(ctx, parent):
                errors.append(f"{tool}: {rel}: Cannot open: Permission denied")
                continue
            e = write_file(ctx, full, m.get("c", ""))
            if e:
                errors.append(f"{tool}: {rel}: Cannot open: {e}")
                continue
            d, name, _ = ctx.vfs._resolve_file(full)
            if d is not None and m.get("m"):
                d.file_modes[name] = m["m"]
        verbose_names.append(m["p"])


# ── tar ──────────────────────────────────────────────────────────────────

_TAR_SHORT_ARG = set("fCTXbgKLNVHI")


def _tar_args(argv):
    """GNU tar option parsing incl. old style (`tar czf x.tgz dir`)."""
    args = list(argv[1:])
    opts, operands = {}, []
    if args and not args[0].startswith("-") and re.fullmatch(r"[A-Za-z]+", args[0]):
        letters = args.pop(0)
        vals = []
        for ch in letters:
            if ch in _TAR_SHORT_ARG:
                if not args:
                    return None, f"tar: option requires an argument -- '{ch}'\n{_TRY_TAR}"
                vals.append((ch, args.pop(0)))
            else:
                opts[ch] = True
        for ch, v in vals:
            opts[ch] = v
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            operands += args[i + 1:]
            break
        if a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            longmap = {"create": "c", "extract": "x", "get": "x", "list": "t", "file": "f", "gzip": "z",
                       "gunzip": "z", "bzip2": "j", "xz": "J", "verbose": "v", "directory": "C",
                       "append": "r", "update": "u", "to-stdout": "O", "auto-compress": "a",
                       "exclude": None, "overwrite": None, "no-same-owner": None, "strip-components": None,
                       "absolute-names": "P", "keep-old-files": "k", "preserve-permissions": "p",
                       "remove-files": None, "totals": None, "wildcards": None, "anchored": None,
                       "warning": None, "one-file-system": None, "numeric-owner": None, "checkpoint": None}
            if name not in longmap:
                return None, f"tar: unrecognized option '{a}'\n{_TRY_TAR}"  # [real]
            key = longmap[name]
            if key in ("f", "C") and not eq:
                if i + 1 >= len(args):
                    return None, f"tar: option '--{name}' requires an argument\n{_TRY_TAR}"
                val = args[i + 1]
                i += 1
            if key:
                opts[key] = val if key in ("f", "C") else True
        elif a.startswith("-") and len(a) > 1:
            j = 1
            while j < len(a):
                ch = a[j]
                if ch in _TAR_SHORT_ARG:
                    val = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else None)
                    if val is None:
                        return None, f"tar: option requires an argument -- '{ch}'\n{_TRY_TAR}"  # [real]
                    if not a[j + 1:]:
                        i += 1
                    opts[ch] = val
                    break
                if not ch.isalnum():
                    return None, f"tar: invalid option -- '{ch}'\n{_TRY_TAR}"
                opts[ch] = True
                j += 1
        else:
            operands.append(a)
        i += 1
    return (opts, operands), None


def _decompress_error(kind, text):
    """Error text when the archive is not in the format the flag asks for."""
    empty = text == ""
    if kind == "z":
        msg = "\ngzip: stdin: unexpected end of file" if empty else "\ngzip: stdin: not in gzip format"
        return msg + "\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now"  # [real]
    if kind == "j":
        if empty:
            return ("\nbzip2: Compressed file ends unexpectedly;\n\tperhaps it is corrupted?  *Possible* reason follows.\n"
                    "bzip2: Inappropriate ioctl for device\n\tInput file = (stdin), output file = (stdout)\n\n"
                    "It is possible that the compressed file(s) have become corrupted.\n"
                    "You can use the -tvv option to test integrity of such files.\n\n"
                    "You can use the `bzip2recover' program to attempt to recover\n"
                    "data from undamaged sections of corrupted files.\n\n"
                    "tar: Child returned status 2\ntar: Error is not recoverable: exiting now")  # [real]
        return "bzip2: (stdin) is not a bzip2 file.\ntar: Child returned status 2\ntar: Error is not recoverable: exiting now"  # [verify]
    return "xz: (stdin): File format not recognized\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now"  # [real]


def _open_tar(text):
    """(members, compression) from archive text, or (None, None)."""
    for tag, kind in ((GZ_TAG, "z"), (BZ_TAG, "j"), (XZ_TAG, "J")):
        inner = _unwrap(tag, text)
        if inner is not None:
            members = _unwrap(TAR_TAG, inner.get("d", ""))
            return members, kind
    members = _unwrap(TAR_TAG, text)
    return members, (None if members is not None else "?")


@handler("tar")
def tar(argv, ctx, stdin):
    parsed, err = _tar_args(argv)
    if err:
        return R(err=err, status=2)
    opts, operands = parsed
    modes = [m for m in "ctxru" if opts.get(m)]
    if not modes:
        return R(err="tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n" + _TRY_TAR,
                 status=2)  # [real]
    if len(modes) > 1:
        return R(err="tar: You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' option\n"
                     + _TRY_TAR, status=2)  # [verify]
    mode = modes[0]
    comp = "z" if opts.get("z") else "j" if opts.get("j") else "J" if opts.get("J") else None
    archive = opts.get("f", "-")
    verbose = bool(opts.get("v"))
    if mode in ("c", "r", "u"):
        if not operands:
            return R(err="tar: Cowardly refusing to create an empty archive\n" + _TRY_TAR, status=2)  # [real]
        if comp is None and opts.get("a") and archive != "-":
            comp = "z" if re.search(r"\.(tgz|gz)$", archive) else "j" if archive.endswith(".bz2") else \
                "J" if archive.endswith(".xz") else None
        errors, note = [], [False]
        members = []
        for p in operands:
            members += _collect(ctx, p, errors, note)
        if ctx.log_net:
            ctx.log_net({"tool": "tar", "event": "archive", "archive": archive, "paths": operands})
        data = _wrap(TAR_TAG, members)
        if comp:
            data = _wrap({"z": GZ_TAG, "j": BZ_TAG, "J": XZ_TAG}[comp], {"d": data})
        names = [m["p"] for m in members]
        lines = []
        if note[0]:
            lines.append("tar: Removing leading `/' from member names")  # [real]
        lines += errors
        out = ""
        if archive == "-":
            out = data
        else:
            e = write_file(ctx, archive, data)
            if e:
                pre = "tar (child)" if comp else "tar"
                return R(err=f"{pre}: {archive}: Cannot open: {e}\n{pre}: Error is not recoverable: exiting now"
                         + ("\ntar: Child returned status 2\ntar: Error is not recoverable: exiting now" if comp else ""),
                         status=2)
        if errors:
            lines.append("tar: Exiting with failure status due to previous errors")  # [real]
        v = "\n".join(names) if verbose else ""
        # with -f -, the verbose listing goes to stderr
        if archive == "-":
            return R(out=out, err="\n".join(([v] if v else []) + lines), status=2 if errors else 0)
        return R(out=v, err="\n".join(lines), status=2 if errors else 0)

    # t / x: read the archive
    if archive == "-":
        if stdin is None:
            return R(err="tar: Refusing to read archive contents from terminal (missing -f option?)\n"
                         "tar: Error is not recoverable: exiting now", status=2)  # [real]
        text = stdin
    else:
        text, e = ctx.fs.read(archive)
        if e:
            if comp:
                return R(err=f"tar (child): {archive}: Cannot open: {e}\ntar (child): Error is not recoverable: "
                             "exiting now\ntar: Child returned status 2\ntar: Error is not recoverable: exiting now",
                         status=2)  # [verify]
            return R(err=f"tar: {archive}: Cannot open: {e}\ntar: Error is not recoverable: exiting now",
                     status=2)
    members, kind = _open_tar(text)
    if comp and kind != comp:
        return R(err=_decompress_error(comp, text), status=2)
    if members is None:
        return R(err="tar: This does not look like a tar archive\n"
                     "tar: Exiting with failure status due to previous errors", status=2)  # [real]
    wanted = [o.rstrip("/") for o in operands]
    if wanted:
        members = [m for m in members if any(m["p"].rstrip("/") == w or m["p"].startswith(w + "/") for w in wanted)]
    if mode == "t":
        if verbose:
            rows = []
            for m in members:
                sz = len(m.get("c", "").encode()) if m["t"] == "f" else 0
                rows.append(f"{m.get('m', '-rw-r--r--')} {ctx.username}/{ctx.username} {sz:>9} "
                            f"2026-02-10 04:12 {m['p']}")  # [verify] date
            return R(out="\n".join(rows))
        return R(out="\n".join(m["p"] for m in members))
    if opts.get("O"):
        return R(out="".join(m.get("c", "") for m in members if m["t"] == "f").rstrip("\n"))
    dest = opts.get("C")
    if dest and not is_dir(ctx, dest):
        return R(err=f"tar: {dest}: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now",
                 status=2)
    names, errors = [], []
    _extract(ctx, members, dest, names, errors)
    if errors:
        errors.append("tar: Exiting with failure status due to previous errors")
    return R(out="\n".join(names) if verbose else "", err="\n".join(errors), status=2 if errors else 0)


# ── gzip / gunzip / zcat ────────────────────────────────────────────────

def _gzip_opts(argv):
    flags, files = set(), []
    for a in argv[1:]:
        if a.startswith("--"):
            long = {"--decompress": "d", "--uncompress": "d", "--keep": "k", "--stdout": "c",
                    "--to-stdout": "c", "--list": "l", "--verbose": "v", "--force": "f",
                    "--quiet": "q", "--recursive": "r", "--test": "t", "--best": "9", "--fast": "1"}
            if a not in long:
                return None, f"gzip: unrecognized option '{a}'\nTry `gzip --help' for more information."  # [real]
            flags.add(long[a])
        elif a.startswith("-") and len(a) > 1:
            for ch in a[1:]:
                if ch not in "dkclvfqrt123456789n NS":
                    return None, f"gzip: invalid option -- '{ch}'\nTry `gzip --help' for more information."
                flags.add(ch)
        else:
            files.append(a)
    return (flags, files), None


@handler("gzip", "gunzip", "zcat")
def gzip(argv, ctx, stdin):
    parsed, err = _gzip_opts(argv)
    if err:
        return R(err=err, status=1)
    flags, files = parsed
    tool = argv[0]
    if tool == "gunzip":
        flags.add("d")
    if tool == "zcat":
        flags |= {"d", "c"}
    if not files:
        if stdin is None:
            if "d" in flags:
                return R(err="gzip: compressed data not read from a terminal. Use -f to force decompression.\n"
                             "For help, type: gzip -h", status=1)  # [verify]
            return R(err="gzip: compressed data not written to a terminal. Use -f to force compression.\n"
                         "For help, type: gzip -h", status=1)  # [verify]
        if "d" in flags:
            inner = _unwrap(GZ_TAG, stdin)
            if inner is None:
                return R(err="\ngzip: stdin: not in gzip format", status=1)
            return R(out=inner.get("d", "").rstrip("\n"))
        return R(out=_wrap(GZ_TAG, {"n": "", "d": stdin}))
    out, errs = [], []
    if "l" in flags:
        rows = ["         compressed        uncompressed  ratio uncompressed_name"]  # [real]
        for f in files:
            text, e = ctx.fs.read(f)
            if e:
                errs.append(f"gzip: {f}: {e}")
                continue
            inner = _unwrap(GZ_TAG, text)
            if inner is None:
                errs.append(f"gzip: {f}: not in gzip format")
                continue
            u = len(inner.get("d", "").encode())
            c = len(text.encode())
            ratio = (1 - c / u) * 100 if u else 0.0
            name = re.sub(r"\.(gz|tgz|z)$", "", f) if not f.endswith(".tgz") else f[:-4] + ".tar"
            rows.append(f"{c:>19} {u:>19} {ratio:5.1f}% {name}")
        return R(out="\n".join(rows) if len(rows) > 1 else "", err="\n".join(errs), status=1 if errs else 0)
    for f in files:
        e_ = entry(ctx.vfs, f)
        if e_ is None:
            errs.append(f"gzip: {f}: No such file or directory")  # [real]
            continue
        if e_.is_dir:
            errs.append(f"gzip: {f} is a directory -- ignored")
            continue
        text, e = ctx.fs.read(f)
        if e:
            errs.append(f"gzip: {f}: {e}")
            continue
        if "d" in flags:
            if not re.search(r"\.(gz|z|tgz|taz)$", f, re.I) and "c" not in flags:
                errs.append(f"gzip: {f}: unknown suffix -- ignored")  # [real]
                continue
            inner = _unwrap(GZ_TAG, text)
            if inner is None:
                errs.append(f"\ngzip: {f}: unexpected end of file" if text == "" else f"gzip: {f}: not in gzip format")
                continue
            data = inner.get("d", "")
            if "c" in flags:
                out.append(data.rstrip("\n"))
                continue
            target = f[:-4] + ".tar" if f.endswith(".tgz") else re.sub(r"\.(gz|z)$", "", f, flags=re.I)
            if exists(ctx, target) and "f" not in flags:
                errs.append(f"gzip: {target} already exists;\tnot overwritten")  # [verify]
                continue
        else:
            if f.endswith(".gz") and "c" not in flags:
                errs.append(f"gzip: {f} already has .gz suffix -- unchanged")
                continue
            data = _wrap(GZ_TAG, {"n": f.rsplit("/", 1)[-1], "d": text})
            if "c" in flags:
                out.append(data)
                continue
            target = f + ".gz"
        e = write_file(ctx, target, data)
        if e:
            errs.append(f"gzip: {target}: {e}")
            continue
        if "k" not in flags:
            if not can_write(ctx, f):
                errs.append(f"gzip: {f}: Permission denied")
            else:
                e_.parent.files.discard(e_.name)
                e_.parent.contents.pop(e_.name, None)
        if "v" in flags:
            u, c = len(text.encode()), len(data.encode())
            pct = (1 - min(c, u) / u) * 100 if u else 0.0
            out.append(f"{f}:\t{pct:5.1f}% -- {'created' if 'k' in flags else 'replaced with'} {target}")  # [verify]
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


# ── zip / unzip ──────────────────────────────────────────────────────────

@handler("zip")
def zip_cmd(argv, ctx, stdin):
    args = argv[1:]
    flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    pos = [a for a in args if not a.startswith("-")]
    if "P" in flags or "-P" in args:
        # -P password: drop the password operand
        if "-P" in args:
            i = args.index("-P")
            pw = args[i + 1] if i + 1 < len(args) else None
            if pw in pos:
                pos.remove(pw)
    if len(pos) < 1:
        return R(out="Copyright (c) 1990-2008 Info-ZIP - Type 'zip \"-L\"' for software license.\n"
                     "Zip 3.0 (July 5th 2008). Usage:", status=0)  # [verify]
    archive, srcs = pos[0], pos[1:]
    if not archive.endswith(".zip") and "." not in archive.rsplit("/", 1)[-1]:
        archive += ".zip"
    if not srcs:
        return R(err=f"\nzip error: Nothing to do! ({archive})", status=12)  # [verify]
    existing = _unwrap(ZIP_TAG, ctx.fs.read(archive)[0] or "") or []
    out, warns = [], []
    members = []
    for s in srcs:
        e = entry(ctx.vfs, s)
        if e is None:
            warns.append(f"\tzip warning: name not matched: {s}")
            continue
        if e.is_dir:
            members.append({"p": s.lstrip("/").rstrip("/") + "/", "t": "d"})
            out.append(f"  adding: {s.lstrip('/').rstrip('/')}/ (stored 0%)")
            if "r" in flags:
                errs, note = [], [False]
                for m in _collect(ctx, s, errs, note)[1:]:
                    members.append(m)
                    n = len(m.get("c", "").encode())
                    out.append(f"  adding: {m['p']} (" + ("stored 0%" if not n or m["t"] == "d"
                                                          else f"deflated {max(1, 100 - int(_gz_size(n) * 100 / n))}%") + ")")
            continue
        content, err = ctx.fs.read(s)
        if err:
            warns.append(f"\tzip warning: could not open for reading: {s}")
            continue
        members.append({"p": s.lstrip("/"), "t": "f", "c": content, "m": mode_str(ctx.vfs, e)})
        n = len(content.encode())
        out.append(f"  adding: {s.lstrip('/')} (" + ("stored 0%" if n < 40 else
                                                       f"deflated {max(1, 100 - int(_gz_size(n) * 100 / n))}%") + ")")
    if not members:
        return R(err="\n".join(warns) + f"\n\nzip error: Nothing to do! ({archive})", status=12)  # [verify]
    names = {m["p"] for m in members}
    data = _wrap(ZIP_TAG, [m for m in existing if m["p"] not in names] + members)
    e = write_file(ctx, archive, data)
    if e:
        return R(err=f"zip I/O error: {e}\nzip error: Could not create output file ({archive})", status=15)
    if ctx.log_net:
        ctx.log_net({"tool": "zip", "event": "archive", "archive": archive, "paths": srcs})
    return R(out="\n".join(out), err="\n".join(warns), err_last=False)


_UNZIP_USAGE = ("UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP.\n\n"
                "Usage: unzip [-Z] [-opts[modifiers]] file[.zip] [list] [-x xlist] [-d exdir]\n"
                "  Default action is to extract files in list, except those in xlist, to exdir;\n"
                "  file[.zip] may be a wildcard.  -Z => ZipInfo mode (\"unzip -Z\" for usage).")  # [real]
_NOT_ZIP = ("  End-of-central-directory signature not found.  Either this file is not\n"
            "  a zipfile, or it constitutes one disk of a multi-part archive.  In the\n"
            "  latter case the central directory and zipfile comment will be found on\n"
            "  the last disk(s) of this archive.\n"
            "unzip:  cannot find zipfile directory in one of {f} or\n"
            "        {f}.zip, and cannot find {f}.ZIP, period.")  # [real]


@handler("unzip")
def unzip(argv, ctx, stdin):
    args = argv[1:]
    if not args:
        return R(out=_UNZIP_USAGE)
    dest, files, flags = None, [], ""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-d":
            if i + 1 >= len(args):
                return R(err="error:  must specify directory to which to extract with -d option", status=10)  # [real]
            dest = args[i + 1]
            i += 1
        elif a == "-P":
            i += 1
        elif a == "-":
            return R(out=_UNZIP_USAGE.split("\n  Default")[0], status=10)  # [real]
        elif a.startswith("--"):
            if a == "--bad":
                return R(err="error:  must specify directory to which to extract with -d option", status=10)  # [real]
            return R(out=_UNZIP_USAGE.split("\n  Default")[0], status=10)  # [real]
        elif a.startswith("-"):
            flags += a[1:]
        else:
            files.append(a)
        i += 1
    if not files:
        return R(out=_UNZIP_USAGE)
    archive = files[0]
    quiet2 = flags.count("q") >= 2
    text, e = ctx.fs.read(archive)
    if e and e == text_tools.ENOENT:
        alt, e2 = ctx.fs.read(archive + ".zip")
        if e2:
            return R(err=f"unzip:  cannot find or open {archive}, {archive}.zip or {archive}.ZIP.", status=9)  # [verify]
        text, archive = alt, archive + ".zip"
    elif e:
        return R(err=f"unzip:  cannot find or open {archive}, {archive}.zip or {archive}.ZIP.", status=9)
    members = _unwrap(ZIP_TAG, text)
    if members is None:
        head = f"[{archive}]" if quiet2 else f"Archive:  {archive}"
        return R(out=head + "\n" + _NOT_ZIP.format(f=archive), status=9)  # [real]
    if "l" in flags:
        rows = ["Archive:  " + archive, "  Length      Date    Time    Name",
                "---------  ---------- -----   ----"]
        total = 0
        for m in members:
            n = len(m.get("c", "").encode())
            total += n
            rows.append(f"{n:>9}  2026-02-10 04:12   {m['p']}")  # [verify] date
        rows += ["---------                     -------", f"{total:>9}                     {len(members)} file"
                 + ("s" if len(members) != 1 else "")]
        return R(out="\n".join(rows))
    if "j" in flags:
        members = [dict(m, p=m["p"].rsplit("/", 1)[-1]) for m in members if m["t"] == "f"]
    out = [] if "q" in flags else [f"Archive:  {archive}"]
    names, errors = [], []
    pending = []
    for m in members:
        target = ((dest.rstrip("/") + "/") if dest else "") + m["p"]
        if m["t"] == "f" and exists(ctx, target) and "o" not in flags:
            if "n" in flags:
                continue
            # unzip stops to ask; the prompt waits for the user
            out.append(f"replace {target}? [y]es, [n]o, [A]ll, [N]one, [r]ename: ")
            return R(out="\n".join(out), tail="\x00__HANG__\x00")
        pending.append(m)
        if "q" not in flags:
            out.append(("   creating: " if m["t"] == "d" else "  inflating: ") + target)
    _extract(ctx, pending, dest, names, errors, tool="unzip")
    if errors:
        out += [f"checkdir error:  cannot create {x.split(': ')[1]}\n                 Permission denied" for x in errors[:1]]
    return R(out="\n".join(out), status=1 if errors else 0)
