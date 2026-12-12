"""
The brief: everything the local report model reads about one session
(CLAUDE.md "Local report model", Malak 2026-12-11).

Never the raw session JSON and never the honeypot's replies. Per command the
model gets #seq, time since the session started, the sanitized and shortened
command, the insight model's stage, final danger (after the rule floor) and
intent, and a reply tag computed here ("no output", "permission denied",
"command not found", "no such file", "N lines"). IOCs come from iocs.py (code)
and get ids IOC1, IOC2, ...: the model cites #seq and IOC<n>, and the report
code swaps in the real, defanged values, so the model never types an IP, URL,
hash or wallet itself.

Commands, usernames and insight intents are attacker data (an intent is written
by a model that read attacker text). clean() puts each on one line, tags
hidden characters, replaces backticks, breaks chat-control tokens and the
brief's own section markers, and caps the length.

Loopback, private, link-local (169.254.x.x, the metadata service) and similar
addresses are context, not IOCs. RFC 5737 documentation ranges count as
external, so lab sessions keep their IOCs.
"""

import datetime
import ipaddress
import json
import os
import re
import unicodedata

import insight_schema
import iocs

MAX_COMMAND_CHARS = 200        # per command in the brief
MAX_INTENT_CHARS = 200         # same cap as the insight schema
MAX_VALUE_CHARS = 120          # per IOC value in the brief
MAX_USERNAMES = 10
MAX_BRIEF_COMMANDS = 40        # step 6: a real 500-command session at 60 needed 6,141 prompt tokens, at 40 5,117
KEEP_FIRST = 10
KEEP_LAST = 5
MAX_BRIEF_IOCS = 40

_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]
_INTERNAL_SUFFIXES = (".internal", ".local", ".localdomain", ".lan", ".home.arpa")
_ERROR_TAGS = (
    ("command not found", ("command not found",)),
    ("permission denied", ("permission denied", "operation not permitted", "must be root",
                           "are you root", "only root can")),
    ("no such file", ("no such file or directory",)),
)
_CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "prompt_config.json")
with open(_CONFIG, encoding="utf-8") as _f:
    # Qwen3.5's special tokens (<|im_end|>, </think>, <tool_call>, ...), same
    # list the insight model uses; the report model is the same family.
    SPECIAL_STRINGS = sorted(json.load(_f)["special_strings"], key=len, reverse=True)


def clean(text, cap, backtick="'", break_tokens=True):
    """One line of attacker (or model) text, safe to put in a prompt or report.

    Newlines and tabs become spaces, ESC and other control/format characters
    (bidi overrides, zero-width marks) become visible tags like [ESC] or
    [U+202E], backticks become `backtick`, whitespace runs collapse, and text
    longer than `cap` is cut with a note of its full length."""
    if text is None:
        return ""
    text = str(text)
    parts = []
    for ch in text:
        if ch in "\r\n\t\v\f  \x85":
            parts.append(" ")
        elif ch == "\x1b":
            parts.append("[ESC]")
        elif ch == "`":
            parts.append(backtick)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co"):
            parts.append(f"[U+{ord(ch):04X}]")
        else:
            parts.append(ch)
    out = " ".join("".join(parts).split())
    if break_tokens:
        for token in SPECIAL_STRINGS:
            out = out.replace(token, token[0] + " " + token[1:])
        out = out.replace("<|", "< |").replace("|>", "| >").replace("===", "= = =")
    if len(out) > cap:
        out = out[:cap].rstrip() + f" ...(cut, {len(text)} chars)"
    return out


def reply_tag(response, typed_password=None):
    """What the honeypot answered, as a short tag (code, not the model)."""
    text = response if isinstance(response, str) else ""
    lines = [ln for ln in text.replace("\r\n", "\n").split("\n") if ln.strip()]
    if not lines:
        tag = "no output"
    else:
        tag = None
        if len(lines) <= 3:
            low = text.lower()
            tag = next((name for name, needles in _ERROR_TAGS if any(n in low for n in needles)), None)
        tag = tag or f"{len(lines)} line{'s' if len(lines) != 1 else ''}"
    if typed_password is not None:
        tag += ", answered a password prompt"
    return tag


def _parse_time(ts):
    try:
        return datetime.datetime.fromisoformat(str(ts))
    except (TypeError, ValueError):
        return None


def relative_time(ts, start):
    """'+1:05' (minutes:seconds) or '+1:02:05' since the session started; '+?' if unknown."""
    t, s = _parse_time(ts), _parse_time(start)
    if t is None or s is None:
        return "+?"
    secs = max(0, int((t - s).total_seconds()))
    h, rest = divmod(secs, 3600)
    m, sec = divmod(rest, 60)
    return f"+{h}:{m:02d}:{sec:02d}" if h else f"+{m}:{sec:02d}"


def duration_text(seconds):
    if not isinstance(seconds, (int, float)) or seconds < 0:
        return "unknown"
    seconds = int(seconds)
    h, rest = divmod(seconds, 3600)
    m, s = divmod(rest, 60)
    if h:
        return f"{h}h {m}m {s}s"
    return f"{m}m {s}s" if m else f"{s}s"


def session_start(session):
    if session.get("start_time"):
        return session["start_time"]
    cmds = session.get("commands") or []
    return cmds[0].get("timestamp") if cmds else None


def _insight(c):
    rec = c.get("insight")
    if isinstance(rec, str):
        try:
            rec = json.loads(rec)
        except ValueError:
            rec = None
    return rec if isinstance(rec, dict) else None


def command_facts(session):
    """Per command, the facts code knows (used by the brief and the report)."""
    start = session_start(session)
    facts = []
    for c in session.get("commands") or []:
        rec = _insight(c)
        ok = bool(rec) and rec.get("status") == "ok" and rec.get("stage") in insight_schema.STAGES \
            and rec.get("danger") in insight_schema.DANGERS
        facts.append({
            "seq": c.get("seq"),
            "timestamp": c.get("timestamp"),
            "rel": relative_time(c.get("timestamp"), start),
            "command": c.get("command") if isinstance(c.get("command"), str) else "",
            "reply": reply_tag(c.get("response"), c.get("typed_password")),
            "analyzed": ok,
            "stage": rec["stage"] if ok else None,
            "danger": rec["danger"] if ok else None,
            "model_danger": rec.get("model_danger") if ok else None,
            "danger_rules": (rec.get("danger_rules") or []) if ok else [],
            "intent": rec.get("intent") if ok else None,
        })
    return facts


# ---- IOCs ----------------------------------------------------------------------

def _internal_ip(text):
    try:
        addr = ipaddress.ip_address(str(text).strip("[]"))
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS if net.version == addr.version)


def _internal_host(host):
    host = str(host).lower().strip("[]")
    return _internal_ip(host) or host == "localhost" or host.endswith(_INTERNAL_SUFFIXES)


def is_context(ioc):
    """Loopback/private/link-local/metadata addresses: context, not an IOC."""
    kind, value = ioc.get("type"), str(ioc.get("value", ""))
    if kind in ("ipv4", "ipv6"):
        return _internal_ip(value)
    if kind == "domain":
        return _internal_host(value)
    if kind == "url":
        return _internal_host(iocs._url_host(value)) if "://" in value else False
    if kind == "pool":                               # host:port, [v6]:port or host
        host = value[1:].split("]")[0] if value.startswith("[") else \
            value.split(":")[0] if value.count(":") == 1 else value
        return _internal_host(host)
    return False


def defang(ioc):
    """Same as the dashboard's defang() (static/app.js): a copy-paste never becomes a link."""
    v = str(ioc.get("value", ""))
    kind = ioc.get("type")

    def host(h):
        i = h.rfind(".")
        return f"{h[:i]}[.]{h[i + 1:]}" if i > 0 else h

    if kind == "url":
        m = re.match(r"^([a-z][a-z0-9+.-]*)://([^/:?#]*)(.*)$", v, re.I)
        if not m:
            return v
        return f"{re.sub(r'^http', 'hxxp', m.group(1), flags=re.I)}://{host(m.group(2))}{m.group(3)}"
    if kind in ("ipv4", "domain"):
        return host(v)
    if kind == "pool":
        i = v.rfind(":")
        return host(v[:i]) + v[i:] if i > 0 else host(v)
    return v


def collect_iocs(session):
    """(iocs, context): iocs get ids IOC1.. in first-seen order; context holds the
    internal addresses. Sources: the attacker's address (if public), every
    command line (iocs.py) and the sha256 of each uploaded file."""
    found, context, seen = [], [], set()

    def add(item):
        key = (item["type"], str(item["value"]).lower())
        if key in seen:
            return
        seen.add(key)
        (context if is_context(item) else found).append(item)

    ip = session.get("src_ip")
    if isinstance(ip, str) and ip:
        try:
            kind = f"ipv{ipaddress.ip_address(ip).version}"
            add({"type": kind, "value": ip, "source": "attacker address", "first_seq": None})
        except ValueError:
            pass
    for c in session.get("commands") or []:
        for item in iocs.extract(c.get("command")):
            add({**item, "first_seq": c.get("seq")})
    for t in session.get("file_transfers") or []:
        details = t.get("details")
        if isinstance(details, str):
            try:
                details = json.loads(details)
            except ValueError:
                details = {}
        sha = (details or {}).get("sha256") if isinstance(details, dict) else None
        if t.get("action") == "upload" and isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):
            add({"type": "sha256", "value": sha, "source": "uploaded file", "first_seq": None,
                 "path": t.get("path"), "size": details.get("size")})
    for n, item in enumerate(found, start=1):
        item["id"] = f"IOC{n}"
    return found, context


def allowed_values(found, context):
    """Every IOC-like value the report may mention (lowercased), including the
    hosts and addresses inside URLs and pools."""
    allowed = set()
    for item in found + context:
        v = str(item["value"]).lower()
        allowed.add(v)
        for sub in iocs.extract(v, decode_base64=False):
            allowed.add(str(sub["value"]).lower())
    return allowed


# ---- selection -----------------------------------------------------------------

def select_commands(facts, max_n=MAX_BRIEF_COMMANDS):
    """Seqs to show: all if they fit, else the first and last few, then every
    high/critical line, the first line of each stage, medium lines, the rest."""
    if len(facts) <= max_n:
        return [f["seq"] for f in facts]
    keep = {f["seq"] for f in facts[:KEEP_FIRST]} | {f["seq"] for f in facts[-KEEP_LAST:]}
    seen_stages = set()
    ranked = []
    for f in facts:
        if f["danger"] in ("high", "critical"):
            rank = 0
        elif f["stage"] and f["stage"] not in seen_stages:
            rank = 1
        elif f["danger"] == "medium":
            rank = 2
        else:
            rank = 3
        if f["stage"]:
            seen_stages.add(f["stage"])
        ranked.append((rank, f["seq"]))
    for _rank, seq in sorted(ranked):
        if len(keep) >= max_n:
            break
        keep.add(seq)
    return [f["seq"] for f in facts if f["seq"] in keep]


# ---- the brief -------------------------------------------------------------------

def _login_lines(session):
    attempts = session.get("auth_attempts") or []
    accepted = [a for a in attempts if a.get("result") == "ACCEPTED"]
    rejected = [a for a in attempts if a.get("result") != "ACCEPTED"]

    def names(rows):
        uniq = []
        for a in rows:
            name = clean(a.get("username"), 40)
            if name not in uniq:
                uniq.append(name)
        more = len(uniq) - MAX_USERNAMES
        shown = ", ".join(f'"{n}"' for n in uniq[:MAX_USERNAMES])
        return shown + (f" and {more} more" if more > 0 else "") if uniq else "none"

    return [f"- login attempts: {len(attempts)} ({len(accepted)} accepted, {len(rejected)} rejected)",
            f"- accepted user names: {names(accepted)}",
            f"- rejected user names: {names(rejected)}"]


def build(session, max_commands=MAX_BRIEF_COMMANDS, max_iocs=MAX_BRIEF_IOCS):
    """The brief for one session (a dict from db.get_session):
        text      what the model reads
        facts     command_facts(session)
        seqs      every seq in the session (citations are checked against it)
        shown     seqs shown in the brief
        iocs      [{id, type, value, source, first_seq, ...}]   context: internal addresses
        allowed   IOC-like values the model's text may contain"""
    facts = command_facts(session)
    shown = select_commands(facts, max_commands)
    found, context = collect_iocs(session)
    uploads = [t for t in session.get("file_transfers") or [] if t.get("action") == "upload"]
    analyzed = sum(f["analyzed"] for f in facts)

    lines = ["SESSION",
             f"- duration: {duration_text(session.get('duration_s'))}",
             f"- commands received: {len(facts)} ({len(shown)} shown below)",
             f"- commands analyzed by the insight model: {analyzed} of {len(facts)}",
             f"- files uploaded over SFTP: {len(uploads)}",
             "LOGINS", *_login_lines(session),
             "IOCS (cite them only as IOC1, IOC2, ...)"]
    for item in found[:max_iocs]:
        where = f"#{item['first_seq']}" if item.get("first_seq") is not None else item["source"]
        via = " (decoded from base64)" if item.get("source") == "base64" else ""
        lines.append(f"{item['id']} {item['type']}, first seen {where}{via}: "
                     f"{clean(defang(item), MAX_VALUE_CHARS)}")
    if len(found) > max_iocs:
        lines.append(f"({len(found) - max_iocs} more IOCs not listed)")
    if not found:
        lines.append("none")
    if context:
        lines.append("INTERNAL ADDRESSES (context, not IOCs): " + ", ".join(
            f"{clean(c['value'], 100)} (#{c['first_seq']})" if c.get("first_seq") is not None
            else clean(c["value"], 100) for c in context[:10]))
    lines.append("COMMANDS (#seq time-since-start | insight stage | danger | honeypot reply | intent | command)")
    shown_set = set(shown)
    hidden = 0
    for f in facts:
        if f["seq"] not in shown_set:
            hidden += 1
            continue
        if hidden:
            lines.append(f"[{hidden} lower-danger command{'s' if hidden != 1 else ''} not shown]")
            hidden = 0
        intent = clean(f["intent"], MAX_INTENT_CHARS) if f["analyzed"] else "not analyzed"
        lines.append(f"#{f['seq']} {f['rel']} | {f['stage'] or 'unknown'} | {f['danger'] or 'unknown'} | "
                     f"{f['reply']} | {intent} | {clean(f['command'], MAX_COMMAND_CHARS) or '(empty line)'}")
    if hidden:
        lines.append(f"[{hidden} lower-danger command{'s' if hidden != 1 else ''} not shown]")
    return {"text": "\n".join(lines), "facts": facts, "seqs": {f["seq"] for f in facts},
            "shown": shown, "iocs": found, "context": context,
            "allowed": allowed_values(found, context)}
