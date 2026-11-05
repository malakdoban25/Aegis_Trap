"""
top (procps-ng 3.3.17, Ubuntu 22.04).

Nothing is measured: every number is taken from the persona's own `uptime`,
`free` and `ps aux` output, so top agrees with them. Markers as in sys_tools:
[derived] computed from persona facts, [verify] format still to be checked on
a real 22.04 box (no top capture exists in the dataset).

Batch mode (`-b`) prints the frames and returns. Interactive top prints one
screen and waits like the real tool; the shell loop ends it on `q` or Ctrl+C.
"""

import shlex
from datetime import datetime, timedelta

from sys_tools import R, handler, HANG_SENTINEL

_USAGE = "Usage:\n  top -hv | -bcEeHiOSs1 -d secs -n max -u|U user -p pid(s) -o field -w [cols]"  # [verify]
_VERSION = "  procps-ng 3.3.17"  # [verify]
_HEADER = "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND"
_FLAGS = set("bcEeHiOSs1")
_WITH_ARG = set("dnuUpow")
_CLEAR = "\x1b[H\x1b[2J"
_TOP_PID = 612  # same PID `ps` gives itself


def _parse(argv):
    """Returns (opts dict, None) or (None, error R)."""
    opts = {"b": False, "c": False, "n": None, "d": 3.0, "user": None, "pids": None}
    i = 1
    while i < len(argv):
        tok = argv[i]
        if not tok.startswith("-") or tok == "-":
            return None, R(err=f"top: unknown option '{tok[:1] or tok}'\n{_USAGE}", status=1)
        body, j = tok[1:], 0
        while j < len(body):
            c = body[j]
            if c in ("h", "v"):
                return None, R(out=_VERSION + "\n" + _USAGE if c == "h" else _VERSION)
            if c in _FLAGS:
                if c in "bc":
                    opts[c] = True
                j += 1
                continue
            if c in _WITH_ARG:
                val = body[j + 1:]
                if not val and c != "w":
                    i += 1
                    if i >= len(argv):
                        return None, R(err=f"top: -{c} requires argument\n{_USAGE}", status=1)
                    val = argv[i]
                err = _apply(opts, c, val)
                if err:
                    return None, err
                break
            return None, R(err=f"top: unknown option '{c}'\n{_USAGE}", status=1)
        i += 1
    return opts, None


def _apply(opts, c, val):
    if c == "n":
        if not val.isdigit():
            return R(err=f"top: bad iterations argument '{val}'", status=1)  # [verify]
        opts["n"] = max(int(val), 1)
    elif c == "d":
        try:
            opts["d"] = float(val)
        except ValueError:
            return R(err=f"top: bad delay interval '{val}'", status=1)  # [verify]
    elif c in ("u", "U"):
        opts["user"] = val
    elif c == "p":
        try:
            opts["pids"] = {int(p) for p in val.split(",") if p}
        except ValueError:
            return R(err=f"top: bad pid '{val}'", status=1)  # [verify]
    return None  # -o / -w accepted and ignored


def _rows(ctx):
    """One row per `ps aux` line, top itself in place of ps. [derived]"""
    import state_manager as sm  # late import: state_manager imports this module
    comm = {pid: c for pid, _u, c, _a in sm._procs_for(ctx.username)}
    rows = []
    for line in ctx.run("ps aux").splitlines()[1:]:
        f = line.split(None, 10)
        if len(f) < 11:
            continue
        user, pid, cpu, mem, vsz, rss, _tty, stat, _start, tm, args = f
        pid = int(pid)
        if args.startswith("ps"):
            pid, args, name, stat, tm = _TOP_PID, "top" + _cmd_suffix(ctx), "top", "R", "0:00"
        else:
            name = comm.get(pid, args.split()[0].strip("[]-").rsplit("/", 1)[-1][:15])
        pr, ni = ("0", "-20") if "<" in stat else ("39", "19") if "N" in stat else ("20", "0")
        rss_i = int(rss)
        shr = 0 if args.startswith("[") else round(rss_i * 0.72)  # [derived] no SHR in ps
        mins, _, secs = tm.partition(":")
        cs = 0 if pid == _TOP_PID else (pid * 7) % 100  # [derived] ps has whole seconds only
        rows.append({
            "pid": pid, "user": user, "pr": pr, "ni": ni, "virt": vsz, "res": rss, "shr": shr,
            "s": stat[0], "cpu": cpu, "mem": mem, "time": f"{mins}:{secs}.{cs:02d}",
            "comm": name, "args": args,
        })
    return rows


def _cmd_suffix(ctx):
    argv = ctx.extra.get("top_argv") or []
    return (" " + " ".join(shlex.quote(a) for a in argv[1:])) if len(argv) > 1 else ""


def _mib(kb: int) -> float:
    return kb / 1024


def _frame(ctx, opts, rows, when_shift: float) -> str:
    up = ctx.run("uptime").strip()
    if when_shift:
        hh = datetime.strptime(up[:8], "%H:%M:%S") + timedelta(seconds=when_shift)
        up = hh.strftime("%H:%M:%S") + up[8:]
    mem = next((ln.split() for ln in ctx.run("free").splitlines() if ln.startswith("Mem:")), None)
    swap = next((ln.split() for ln in ctx.run("free").splitlines() if ln.startswith("Swap:")), None)
    total, used, free, _sh, buff, avail = (int(x) for x in mem[1:7])
    s_total, s_used, s_free = (int(x) for x in swap[1:4])
    running = sum(1 for r in rows if r["s"] == "R")
    sleeping = sum(1 for r in rows if r["s"] in "SID")
    lines = [
        f"top - {up}",
        f"Tasks:{len(rows):4d} total,{running:4d} running,{sleeping:4d} sleeping,{0:4d} stopped,{0:4d} zombie",
        f"%Cpu(s):{0.0:5.1f} us,{0.0:5.1f} sy,{0.0:5.1f} ni,{100.0:5.1f} id,{0.0:5.1f} wa,"
        f"{0.0:5.1f} hi,{0.0:5.1f} si,{0.0:5.1f} st",
        f"MiB Mem :{_mib(total):9.1f} total,{_mib(free):9.1f} free,{_mib(used):9.1f} used,"
        f"{_mib(buff):9.1f} buff/cache",
        f"MiB Swap:{_mib(s_total):9.1f} total,{_mib(s_free):9.1f} free,{_mib(s_used):9.1f} used."
        f"{_mib(avail):9.1f} avail Mem ",
        "",
        _HEADER,
    ]
    for r in rows:
        cmd = r["args"] if opts["c"] else r["comm"]
        lines.append(f"{r['pid']:>7} {r['user'][:8]:<8} {r['pr']:>3} {r['ni']:>3} {r['virt']:>7} "
                     f"{r['res']:>6} {r['shr']:>6} {r['s']} {r['cpu']:>5} {r['mem']:>5} {r['time']:>9} {cmd}")
    return "\n".join(lines)


@handler("top")
def top(argv, ctx, stdin):
    opts, err = _parse(argv)
    if err:
        return err
    ctx.extra["top_argv"] = argv
    try:
        rows = _rows(ctx)
    finally:
        ctx.extra.pop("top_argv", None)
    if opts["user"] is not None:
        if opts["user"] not in {r["user"] for r in rows} | {"root", ctx.username}:
            return R(err="top: Invalid user", status=1)  # [verify]
        rows = [r for r in rows if r["user"] == opts["user"]]
    if opts["pids"] is not None:
        rows = [r for r in rows if r["pid"] in opts["pids"]]
    piped = ctx.extra.get("pipe_out")
    n = opts["n"] or 1
    frames = [_frame(ctx, opts, rows, k * opts["d"]) for k in range(n)]
    if opts["b"] or piped:
        return R(out="\n\n".join(frames))
    out = "\n".join(_CLEAR + f for f in frames)
    if opts["n"] is None:
        return R(out=out, tail=HANG_SENTINEL)  # waits for q / Ctrl+C
    return R(out=out)
