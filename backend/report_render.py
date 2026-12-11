"""
Turns one session + the checked model answer into the threat report (Markdown).

Only the Markdown the dashboard renders (static/app.js renderMarkdown): headings,
lists, pipe tables, fenced code, **bold** and `code`. No italics or quotes, and
no tables for attacker text (it can contain |): commands are list items. The
only table is the ATT&CK mapping, whose cells come from code and MITRE.

Code writes the facts: session overview, login activity, the key commands,
the tactics the insight model saw, the IOC list (defanged like the dashboard)
and the risk level (highest final danger). The model writes the summary, the
phase stories, the technique choice, intent, risk explanation, notes and
recommendations; its #seq and IOC<n> citations are filled in here. The footer
says which sections the model wrote.

Attacker text (commands, user names, passwords, paths) goes through
report_brief.clean(): one line, hidden characters tagged, backticks shown as
the look-alike U+2035 so a `code` span can't be broken.
"""

import re

import insight_schema
import report_brief
import report_schema

BACKTICK = "‵"            # shown instead of ` inside attacker text
MAX_COMMAND_CHARS = 300
LOGIN_LIST_MAX = 10            # up to this many attempts: one line each; more: grouped by user
MAX_LOGIN_USERS = 20
MAX_LOGIN_PASSWORDS = 5
KEY_COMMANDS = 3               # per phase in section 4: medium or higher only
STAGE_LABEL = {
    "none": "None", "discovery": "Discovery", "credential-access": "Credential access",
    "collection": "Collection", "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege escalation", "stealth": "Stealth",
    "defense-impairment": "Defense impairment", "command-and-control": "Command and control",
    "lateral-movement": "Lateral movement", "exfiltration": "Exfiltration", "impact": "Impact",
}
IOC_LABEL = {
    "ipv4": "IP", "ipv6": "IPv6", "url": "URL", "domain": "Domain", "md5": "MD5", "sha1": "SHA-1",
    "sha256": "SHA-256", "pool": "Pool", "wallet_monero": "XMR wallet",
    "wallet_bitcoin": "BTC wallet", "wallet_ethereum": "ETH wallet",
}


def code(text, cap=MAX_COMMAND_CHARS):
    """Attacker text as an inline `code` span."""
    shown = report_brief.clean(text, cap, backtick=BACKTICK, break_tokens=False)
    return f"`{shown}`" if shown else "(empty)"


def when(ts):
    s = str(ts or "")
    return s.replace("T", " ")[:19] if s else "unknown"


def _ioc_code(item):
    return code(report_brief.defang(item), 200) + (" (cut)" if item.get("truncated") else "")


def _short_code(item):
    """In prose, wallets and hashes are shortened (full value in section 6)."""
    v = str(item["value"])
    if item["type"].startswith("wallet_") or item["type"] in ("md5", "sha1", "sha256"):
        if len(v) > 20:
            return code(f"{v[:8]}...{v[-6:]}")
    return _ioc_code(item)


def fill(text, brief):
    """Model text -> report text: IOC<n> becomes the defanged value; a raw value
    the model typed anyway (already checked to be in the session) is defanged."""
    by_id = {i["id"]: i for i in brief["iocs"]}
    out = re.sub(r"\bIOC(\d{1,5})\b",
                 lambda m: _short_code(by_id[m.group(0)]) if m.group(0) in by_id else m.group(0), text)
    for item in sorted(brief["iocs"], key=lambda i: len(str(i["value"])), reverse=True):
        raw = str(item["value"])
        if item["type"] in ("url", "ipv4", "domain", "pool") and raw in out:
            out = out.replace(raw, _ioc_code(item))
    return out


def _ai(result, key):
    report = (result or {}).get("report") or {}
    return report.get(key)


def _unavailable(meta):
    return f"Not available: {meta.get('ai_note') or 'the report model gave no usable answer for this part.'}"


def _risk(facts):
    analyzed = [f["danger"] for f in facts if f["analyzed"]]
    if not analyzed:
        return None
    return max(analyzed, key=insight_schema.DANGERS.index)


def _location(session):
    geo = session.get("geo")
    if not geo:
        return "no location (GeoIP database not installed)"
    if geo.get("status") == "private":
        return "private address, no location"
    if geo.get("status") != "ok":
        return "unknown location"
    where = ", ".join(x for x in (geo.get("city"), geo.get("country")) if x) or "unknown location"
    asn = f"; AS{geo['asn']} {geo.get('as_org') or ''}".rstrip() if geo.get("asn") else ""
    return report_brief.clean(where + asn, 160, break_tokens=False)


# ---- sections ------------------------------------------------------------------

def _overview(session, brief, risk):
    facts = brief["facts"]
    uploads = [t for t in session.get("file_transfers") or [] if t.get("action") == "upload"]
    port = session.get("src_port")
    return [
        "## 2. Session overview",
        f"- **Session ID:** {code(session.get('session_id'), 140)}",
        f"- **Source:** {code(session.get('src_ip') or 'unknown', 60)}"
        + (f" port {port}" if isinstance(port, int) else "") + f" ({_location(session)})",
        f"- **Mode:** {report_brief.clean(session.get('mode') or 'unknown', 20, break_tokens=False)}",
        f"- **Start:** {when(session.get('start_time'))}  **End:** {when(session.get('end_time'))} (server clock)",
        f"- **Duration:** {report_brief.duration_text(session.get('duration_s'))}",
        f"- **Commands received:** {len(facts)} (the honeypot simulates a shell: nothing was executed)",
        f"- **Files uploaded over SFTP:** {len(uploads)} (stored, never opened)",
        f"- **Commands analyzed by the insight model:** {sum(f['analyzed'] for f in facts)} of {len(facts)}",
        f"- **Risk level:** {risk.upper() if risk else 'UNKNOWN'} (section 7)",
    ]


def _logins(session):
    attempts = session.get("auth_attempts") or []
    out = ["## 3. Login activity",
           "The honeypot accepts any password for every user except root and always rejects root, "
           "so an accepted login does not show that the attacker knew a real password."]
    if not attempts:
        return out + ["No login attempts were recorded for this connection."]
    if len(attempts) <= LOGIN_LIST_MAX:
        for a in attempts:
            result = "accepted" if a.get("result") == "ACCEPTED" else "rejected"
            out.append(f"- {when(a.get('timestamp'))}: user {code(a.get('username'), 80)}, "
                       f"password {code(a.get('password'), 80)}, {result}")
        return out
    # Many attempts (brute force): one line per user name, most attempts first.
    users = {}
    for a in attempts:
        u = users.setdefault(str(a.get("username")), {"n": 0, "ok": 0, "pw": [], "first": None, "last": None})
        u["n"] += 1
        u["ok"] += a.get("result") == "ACCEPTED"
        if a.get("password") not in u["pw"]:
            u["pw"].append(a.get("password"))
        ts = str(a.get("timestamp") or "")
        u["first"] = min(filter(None, (u["first"], ts)), default=None)
        u["last"] = max(filter(None, (u["last"], ts)), default=None)
    out.append(f"{len(attempts)} attempts with {len(users)} user name{'s' if len(users) != 1 else ''}:")
    ranked = sorted(users.items(), key=lambda kv: -kv[1]["n"])
    for name, u in ranked[:MAX_LOGIN_USERS]:
        result = ("all rejected" if not u["ok"] else "all accepted" if u["ok"] == u["n"]
                  else f"{u['ok']} accepted, {u['n'] - u['ok']} rejected")
        pws = ", ".join(code(p, 40) for p in u["pw"][:MAX_LOGIN_PASSWORDS])
        more = len(u["pw"]) - MAX_LOGIN_PASSWORDS
        out.append(f"- user {code(name, 80)}: {u['n']} attempt{'s' if u['n'] != 1 else ''}, {result}, "
                   f"{when(u['first'])} to {when(u['last'])}; passwords: {pws}"
                   + (f" and {more} more" if more > 0 else ""))
    if len(ranked) > MAX_LOGIN_USERS:
        rest = sum(u["n"] for _n, u in ranked[MAX_LOGIN_USERS:])
        out.append(f"- {len(ranked) - MAX_LOGIN_USERS} more user names ({rest} attempts)")
    return out


def _key_commands(facts, n=KEY_COMMANDS, floor="medium"):
    """Up to n commands of danger `floor` or higher, highest first, shown in
    session order (floor=None: any analyzed or not)."""
    rank = {d: i for i, d in enumerate(insight_schema.DANGERS)}
    pool = [f for f in facts if floor is None or rank.get(f["danger"], -1) >= rank[floor]]
    top = sorted(pool, key=lambda f: (-rank.get(f["danger"], -1), f["seq"]))[:n]
    return sorted(top, key=lambda f: f["seq"])


def _key_line(f):
    if f["analyzed"]:
        danger = f["danger"]
        if f.get("danger_rules") and f.get("model_danger") and f["model_danger"] != danger:
            danger += f", raised from {f['model_danger']} by rule"
        label = f"{STAGE_LABEL.get(f['stage'], f['stage'])}, {danger}"
    else:
        label = "not analyzed"
    return f"- #{f['seq']} {code(f['command'])} ({label}; reply: {f['reply']})"


def _progression(brief, result, meta, techniques):
    """Section 4: the attack as phases (model's story, Kill Chain phase and
    techniques, checked) with the medium-or-higher commands of each phase (code).
    The full command list is the dashboard's Commands tab."""
    facts = brief["facts"]
    out = ["## 4. Attack progression"]
    if not facts:
        return out + ["The attacker typed no commands."]
    phases = _ai(result, "phases") or []
    if not phases:
        return out + [_unavailable(meta), "Highest-danger commands:"] + \
            [_key_line(f) for f in _key_commands(facts, 5, floor=None)]
    order = []
    for p in phases:
        name = report_schema.KILL_CHAIN[p["kill_chain_phase"]]
        if name not in order:
            order.append(name)
    out.append(f"**Kill Chain:** {' > '.join(order)}")
    for n, p in enumerate(phases, start=1):
        chain = report_schema.KILL_CHAIN[p["kill_chain_phase"]]
        out.append(f"### {n}. {fill(p['title'], brief)} ({chain}, #{p['first_seq']} to #{p['last_seq']})")
        out.append(fill(p["story"], brief))
        for t in p["techniques"]:
            seqs = ", ".join(f"#{s}" for s in t["evidence_seqs"])
            out.append(f"- **{t['id']}** {report_schema.technique_name(t['id'], techniques)}: {seqs}")
        in_phase = [f for f in facts if p["first_seq"] <= f["seq"] <= p["last_seq"]]
        out += [_key_line(f) for f in _key_commands(in_phase)]
    covered = {f["seq"] for p in phases for f in facts if p["first_seq"] <= f["seq"] <= p["last_seq"]}
    left = [f for f in facts if f["seq"] not in covered]
    if left:
        key = _key_commands(left)
        out.append(f"{len(left)} command{'s' if len(left) != 1 else ''} outside these phases"
                   + (", the most dangerous:" if key else ", all low danger."))
        out += [_key_line(f) for f in key]
    return out


def _attack(brief, result, techniques):
    """Section 5: one table of the techniques (model's choice, MITRE names) and
    the tactics the insight model assigned (code)."""
    out = ["## 5. MITRE ATT&CK mapping"]
    merged = {}
    for p in _ai(result, "phases") or []:
        for t in p["techniques"]:
            entry = merged.setdefault(t["id"], {"seqs": set(), "chain": []})
            entry["seqs"].update(t["evidence_seqs"])
            chain = report_schema.KILL_CHAIN[p["kill_chain_phase"]]
            if chain not in entry["chain"]:
                entry["chain"].append(chain)
    if merged:
        out.append("| **Technique** | **Name** | **Tactic** | **Kill Chain** | **Evidence** |")
        out.append("|---|---|---|---|---|")
        for tid in sorted(merged):
            tactics = ", ".join(STAGE_LABEL.get(t, t) for t in techniques.get(tid, {}).get("tactics", []))
            seqs = ", ".join(f"#{s}" for s in sorted(merged[tid]["seqs"]))
            out.append(f"| {tid} | {report_schema.technique_name(tid, techniques)} | {tactics or '-'} | "
                       f"{', '.join(merged[tid]['chain'])} | {seqs} |")
    else:
        out.append("No techniques available.")
    first = {}
    for f in brief["facts"]:
        if f["analyzed"] and f["stage"] != "none" and f["stage"] not in first:
            first[f["stage"]] = f["seq"]
    out.append("**Tactics from the insight model** (first command with each): " + (
        ", ".join(f"{STAGE_LABEL[st]} {insight_schema.STAGES[st]} (#{seq})" for st, seq in first.items())
        if first else "none"))
    return out


def _iocs(brief):
    out = ["## 6. Indicators of compromise",
           "Seen in the attacker's commands or uploads; nothing was looked up or verified. Shown defanged."]
    if not brief["iocs"]:
        out.append("- none")
    for item in brief["iocs"]:
        where = f"first seen #{item['first_seq']}" if item.get("first_seq") is not None else item["source"]
        extra = " (decoded from base64)" if item.get("source") == "base64" else ""
        if item.get("source") == "uploaded file":
            extra = f" (file {code(item.get('path'), 120)}, {item.get('size')} bytes)"
        out.append(f"- **{item['id']} {IOC_LABEL.get(item['type'], item['type'])}** {_ioc_code(item)}: "
                   f"{where}{extra}")
    if brief["context"]:
        out.append("Internal and metadata addresses (context, not IOCs): "
                   + ", ".join(code(c["value"], 120) for c in brief["context"]))
    return out


def _ai_list(title, items, brief, meta, result):
    out = [title]
    if result is None or result.get("report") is None:
        return out + [_unavailable(meta)]
    if not items:
        return out + ["None."]
    return out + [f"- {fill(t, brief)}" for t in items]


def render(session, brief, result=None, meta=None, techniques=None):
    """The report Markdown. result: report_schema.validate() output, or None when
    there is no usable model answer (the AI sections then say why)."""
    meta = meta or {}
    techniques = techniques if techniques is not None else report_schema.load_techniques()
    facts = brief["facts"]
    risk = _risk(facts)
    status = (result or {}).get("status", "failed")
    problems = (result or {}).get("problems") or []
    status_text = {"ok": "complete",
                   "partial": f"partial ({len(problems)} item{'s' if len(problems) != 1 else ''} dropped by the checks)",
                   "failed": "AI sections unavailable"}[status]

    md = [f"# Threat report: {code(session.get('session_id'), 140)}",
          f"**Generated:** {when(meta.get('generated_at'))}  **AI sections:** {status_text}"]
    if meta.get("stub"):
        md.append("**Layout check only:** the AI-written parts below come from a stub, not from the report model.")
    label = _ai(result, "intent_label")
    md.append(" · ".join([
        f"**Risk:** {risk.upper() if risk else 'UNKNOWN'}",
        f"**Intent:** {report_schema.INTENT_LABELS[label] if label else 'unknown'}",
        f"**Source:** {code(session.get('src_ip') or 'unknown', 60)}",
        f"**Duration:** {report_brief.duration_text(session.get('duration_s'))}",
        f"**Commands:** {len(facts)}",
        f"**IOCs:** {len(brief['iocs'])}"]))

    summary = _ai(result, "summary")
    md += ["## 1. Executive summary", fill(summary, brief) if summary else _unavailable(meta)]
    md += _overview(session, brief, risk)
    md += _logins(session)
    md += _progression(brief, result, meta, techniques)
    md += _attack(brief, result, techniques)
    md += _iocs(brief)

    why = _ai(result, "intent_explanation")
    md += ["## 7. Assessment",
           f"**Intent:** {report_schema.INTENT_LABELS[label]}" if label else f"**Intent:** {_unavailable(meta)}"]
    if why:
        md.append(fill(why, brief))
    md.append(f"**Risk level:** {risk.upper()} (the highest danger the insight model gave any command, "
              f"after the rule floor; computed by code)" if risk else
              "**Risk level:** UNKNOWN (no command was analyzed by the insight model)")
    risk_why = _ai(result, "risk_explanation")
    md.append(fill(risk_why, brief) if risk_why else _unavailable(meta))

    md += _ai_list("## 8. Analyst notes", _ai(result, "notes"), brief, meta, result)
    md += _ai_list("## 9. Recommended detections", _ai(result, "recommendations"),
                   brief, meta, result)

    model = meta.get("model") or "none"
    md += ["## How this report was made",
           "- Written by code from the stored session: the line under the title (except the intent), "
           "sections 2, 3 and 6, the key commands in section 4, the insight model's tactics in "
           "section 5 and the risk level in section 7.",
           f"- Written by a local language model ({report_brief.clean(model, 120, break_tokens=False)}) "
           "from a trimmed brief: sections 1, 8 and 9, the phase titles, stories and techniques in "
           "sections 4 and 5, and the intent and both explanations in section 7. The model never saw the honeypot's "
           "replies. Code checked that every command number, IOC id and technique ID it cites exists "
           "and that any address, URL or hash in its text appears in the session.",
           "- Stage and danger per command come from the fine-tuned insight model and can be wrong. "
           "The ATT&CK and Kill Chain mapping is approximate.",
           f"- In attacker text, a backtick is shown as {BACKTICK} and hidden characters as tags such as [ESC]."]
    if problems:
        md.append("- Dropped by the checks: " + "; ".join(
            report_brief.clean(p, 200, break_tokens=False) for p in problems[:20])
            + (f"; and {len(problems) - 20} more" if len(problems) > 20 else ""))
    # Blank line between blocks, none between the items of one list or the rows
    # of one table (the dashboard starts a new list/table after a blank line).
    return "\n\n".join(md).replace("\n\n- ", "\n- ").replace("\n\n|", "\n|") + "\n"
