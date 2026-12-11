"""
The fixed output schema of the local report model and the checks run on its
answer before anything is stored (CLAUDE.md "Local report model").

The model answers with ONE JSON object, keys in this order:

    summary              2-3 sentences
    phases[]             {title, first_seq, last_seq, story, kill_chain_phase,
                          techniques[] {id, name, evidence_seqs[]}}
    intent_label         one of INTENT_LABELS
    intent_explanation
    risk_explanation
    notes[]
    recommendations[]

The model read attacker text, so its answer is untrusted. validate() checks
each field on its own and drops only the field (or the phase, technique, note)
that fails, so one bad sentence never costs the whole report:

  - shape: types, enums, length limits (SCHEMA is also sent to llama-server,
    whose grammar sampler then can only produce this shape);
  - references: every #seq must be a command of this session, every IOC<n> an
    id from the brief, every technique ID a current ATT&CK v20.1 technique
    (backend/attack_techniques.json, from tools/fetch_attack.py) whose official
    name matches the name the model wrote (a real ID with a made-up name is dropped);
  - grounding: any IP, URL, domain, hash or wallet in the text (also defanged
    ones like 203.0.113[.]5) must be one the session contains.

Status: "ok" (nothing dropped), "partial" (something dropped), "failed" (no
usable JSON at all). The code-written sections of the report exist in every case.
"""

import json
import os
import re

import iocs

HERE = os.path.dirname(os.path.abspath(__file__))
TECHNIQUES_PATH = os.path.join(HERE, "attack_techniques.json")

KILL_CHAIN = {                           # Lockheed Martin Cyber Kill Chain, in order
    "reconnaissance": "Reconnaissance",
    "weaponization": "Weaponization",
    "delivery": "Delivery",
    "exploitation": "Exploitation",
    "installation": "Installation",
    "command-and-control": "Command and Control",
    "actions-on-objectives": "Actions on Objectives",
}
INTENT_LABELS = {
    "reconnaissance": "Reconnaissance only",
    "credential-theft": "Credential theft",
    "cryptomining": "Cryptomining",
    "persistent-access": "Persistent access (backdoor)",
    "malware-deployment": "Malware deployment",
    "botnet-or-ddos": "Botnet recruitment or DDoS",
    "data-theft": "Data theft",
    "destruction": "Destruction or sabotage",
    "lateral-movement": "Lateral movement",
    "privilege-escalation": "Privilege escalation",
    "defense-evasion": "Hiding activity or disabling defenses",
    "unclear": "Unclear",
}
KEYS = ("summary", "phases", "intent_label", "intent_explanation", "risk_explanation",
        "notes", "recommendations")
# Shortened 2026-12-12 (Malak): output tokens are ~90% of the report time on CPU.
LIMITS = {"summary": 600, "title": 80, "story": 350, "technique_name": 120,
          "intent_explanation": 400, "risk_explanation": 400, "note": 300, "recommendation": 300}
MAX_PHASES = 5
MAX_TECHNIQUES = 3           # per phase
MAX_EVIDENCE = 12            # seqs per technique
MAX_NOTES = 3
MAX_RECOMMENDATIONS = 3
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _text(limit):
    return {"type": "string", "minLength": 1, "maxLength": limit}


SEQ = {"type": "integer", "minimum": 1}
SCHEMA = {
    "type": "object",
    "properties": {
        "summary": _text(LIMITS["summary"]),
        "phases": {"type": "array", "minItems": 1, "maxItems": MAX_PHASES, "items": {
            "type": "object",
            "properties": {
                "title": _text(LIMITS["title"]),
                "first_seq": SEQ,
                "last_seq": SEQ,
                "story": _text(LIMITS["story"]),
                "kill_chain_phase": {"type": "string", "enum": list(KILL_CHAIN)},
                "techniques": {"type": "array", "maxItems": MAX_TECHNIQUES, "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "pattern": "^T[0-9]{4}(\\.[0-9]{3})?$"},
                        "name": _text(LIMITS["technique_name"]),
                        "evidence_seqs": {"type": "array", "minItems": 1, "maxItems": MAX_EVIDENCE,
                                          "items": SEQ},
                    },
                    "required": ["id", "name", "evidence_seqs"],
                    "additionalProperties": False,
                }},
            },
            "required": ["title", "first_seq", "last_seq", "story", "kill_chain_phase", "techniques"],
            "additionalProperties": False,
        }},
        "intent_label": {"type": "string", "enum": list(INTENT_LABELS)},
        "intent_explanation": _text(LIMITS["intent_explanation"]),
        "risk_explanation": _text(LIMITS["risk_explanation"]),
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": _text(LIMITS["note"])},
        "recommendations": {"type": "array", "maxItems": MAX_RECOMMENDATIONS,
                            "items": _text(LIMITS["recommendation"])},
    },
    "required": list(KEYS),
    "additionalProperties": False,
}


def load_techniques(path=TECHNIQUES_PATH):
    """{id: {"name", "tactics"}} for current ATT&CK techniques; {} if the file is missing
    (then every technique is dropped and the report says why)."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)["techniques"]
    except (OSError, ValueError, KeyError):
        return {}


def technique_name(tid, techniques):
    """Official name; sub-techniques as 'Parent: Sub' (T1070.003 -> Indicator Removal: Clear Command History)."""
    t = techniques.get(tid)
    if not t:
        return None
    parent = techniques.get(tid.split(".")[0]) if "." in tid else None
    return f"{parent['name']}: {t['name']}" if parent else t["name"]


_STOPWORDS = {"and", "or", "the", "a", "an", "of", "for", "to", "from", "with", "in", "on", "via", "by"}


def _words(text):
    return {w for w in re.findall(r"[a-z0-9]+", str(text).lower()) if w not in _STOPWORDS}


def name_matches(tid, model_name, techniques):
    """True if the model's name fits the technique's real name: at least half the
    words of the official name, the sub-technique name or the parent name appear
    in it. A real ID with a made-up name (T1059.006 "Run a binary in the
    background") means the model picked the ID blindly."""
    t = techniques.get(tid)
    if not t:
        return False
    given = _words(model_name)
    candidates = [t["name"], technique_name(tid, techniques)]
    if "." in tid and tid.split(".")[0] in techniques:
        candidates.append(techniques[tid.split(".")[0]]["name"])
    for cand in candidates:
        want = _words(cand)
        if want and len(want & given) * 2 >= len(want):
            return True
    return False


# ---- checks on the model's prose ---------------------------------------------

_SEQ_REF = re.compile(r"#(\d{1,7})\b")
_IOC_REF = re.compile(r"\bIOC(\d{1,5})\b")
_TECH_REF = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# A heading (#, then a space: "#4" is a citation), table, quote, list item or numbered item.
_LEADING_MARKUP = re.compile(r"^(?:#+\s+|[|>]+\s*|[-*+]\s+|\d+[.)]\s+)+")


def _refang(text):
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", text, flags=re.I)
    text = re.sub(r"\[:\]", ":", text)
    return re.sub(r"\bhxxp", "http", text, flags=re.I)


def tidy(text):
    """One line, no control characters, no backticks or bold markers (the report
    code adds its own `code` spans), no leading Markdown that would turn a
    paragraph into a heading, list or table."""
    text = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in text)
    text = " ".join(text.replace("`", "'").replace("**", "").split())
    return _LEADING_MARKUP.sub("", text).strip()


def check_text(text, brief, techniques, limit):
    """(tidied text, None) or (None, reason)."""
    if not isinstance(text, str):
        return None, "not a string"
    if len(text) > limit:
        return None, f"longer than {limit} characters"
    text = tidy(text)
    if not text:
        return None, "empty"
    for m in _SEQ_REF.finditer(text):
        if int(m.group(1)) not in brief["seqs"]:
            return None, f"cites #{m.group(1)}, which is not a command of this session"
    ids = {i["id"] for i in brief["iocs"]}
    for m in _IOC_REF.finditer(text):
        if m.group(0) not in ids:
            return None, f"cites {m.group(0)}, which is not in the IOC list"
    for m in _TECH_REF.finditer(text):
        if m.group(0) not in techniques:
            return None, f"names {m.group(0)}, which is not a current ATT&CK technique"
    for found in iocs.extract(_refang(text), decode_base64=False):
        if str(found["value"]).lower() not in brief["allowed"]:
            return None, f"contains a {found['type']} that is not in the session"
    return text, None


def _check_seq(value, brief):
    return isinstance(value, int) and not isinstance(value, bool) and value in brief["seqs"]


def _check_phase(n, phase, brief, techniques, problems):
    where = f"phase {n}"
    if not isinstance(phase, dict):
        problems.append(f"{where}: not an object")
        return None
    out = {}
    for key, limit in (("title", LIMITS["title"]), ("story", LIMITS["story"])):
        out[key], why = check_text(phase.get(key), brief, techniques, limit)
        if why:
            problems.append(f"{where} {key}: {why}")
            return None
    first, last = phase.get("first_seq"), phase.get("last_seq")
    if not (_check_seq(first, brief) and _check_seq(last, brief) and first <= last):
        problems.append(f"{where}: first_seq/last_seq are not commands of this session in order")
        return None
    if phase.get("kill_chain_phase") not in KILL_CHAIN:
        problems.append(f"{where}: unknown kill_chain_phase")
        return None
    out.update(first_seq=first, last_seq=last, kill_chain_phase=phase["kill_chain_phase"],
               techniques=[])
    raw = phase.get("techniques")
    if not isinstance(raw, list):
        problems.append(f"{where}: techniques is not a list")
        raw = []
    for t in raw[:MAX_TECHNIQUES]:
        tid = t.get("id") if isinstance(t, dict) else None
        if not isinstance(tid, str) or not TECHNIQUE_ID.match(tid):
            problems.append(f"{where}: technique without a valid ID dropped")
            continue
        if tid not in techniques:
            problems.append(f"{where}: {tid} is not a current ATT&CK technique, dropped")
            continue
        seqs = t.get("evidence_seqs")
        if not isinstance(seqs, list) or not seqs or not all(_check_seq(s, brief) for s in seqs):
            problems.append(f"{where}: {tid} cites commands that do not exist, dropped")
            continue
        name = t.get("name")
        if not isinstance(name, str) or len(name) > LIMITS["technique_name"]:
            problems.append(f"{where}: {tid} has a bad name, dropped")
            continue
        if not name_matches(tid, name, techniques):
            problems.append(f"{where}: {tid} does not match the name the model gave, dropped")
            continue
        out["techniques"].append({"id": tid, "model_name": tidy(name),
                                  "evidence_seqs": sorted(set(seqs))[:MAX_EVIDENCE]})
    if len(raw) > MAX_TECHNIQUES:
        problems.append(f"{where}: more than {MAX_TECHNIQUES} techniques, extra ones dropped")
    return out


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def validate(output, brief, techniques):
    """Check the model's answer against the schema and the session.

    Returns {"status": ok|partial|failed, "report": {key: value or None}, "problems": [...]}.
    A field that fails is None (lists keep only their valid items)."""
    if isinstance(output, (str, bytes)):
        try:
            output = json.loads(output, object_pairs_hook=_no_duplicates)
        except (ValueError, RecursionError):
            return {"status": "failed", "report": None, "problems": ["the answer is not valid JSON"]}
    if not isinstance(output, dict):
        return {"status": "failed", "report": None, "problems": ["the answer is not a JSON object"]}

    problems, report = [], {}
    extra = [k for k in output if k not in KEYS]
    if extra:
        problems.append(f"unexpected keys ignored: {', '.join(map(str, extra[:5]))}")

    for key in ("summary", "intent_explanation", "risk_explanation"):
        report[key], why = check_text(output.get(key), brief, techniques, LIMITS[key])
        if why:
            problems.append(f"{key}: {why}")

    label = output.get("intent_label")
    report["intent_label"] = label if isinstance(label, str) and label in INTENT_LABELS else None
    if report["intent_label"] is None:
        problems.append("intent_label: not one of the fixed labels")

    phases = output.get("phases")
    report["phases"] = []
    if not isinstance(phases, list) or not phases:
        problems.append("phases: missing or empty")
    else:
        for n, phase in enumerate(phases[:MAX_PHASES], start=1):
            checked = _check_phase(n, phase, brief, techniques, problems)
            if checked:
                report["phases"].append(checked)
        if len(phases) > MAX_PHASES:
            problems.append(f"phases: more than {MAX_PHASES}, extra ones dropped")
        report["phases"].sort(key=lambda p: (p["first_seq"], p["last_seq"]))

    for key, limit, cap in (("notes", LIMITS["note"], MAX_NOTES),
                            ("recommendations", LIMITS["recommendation"], MAX_RECOMMENDATIONS)):
        items = output.get(key)
        report[key] = []
        if not isinstance(items, list):
            problems.append(f"{key}: not a list")
            continue
        seen = set()
        for n, item in enumerate(items[:cap], start=1):
            text, why = check_text(item, brief, techniques, limit)
            if not why and " ".join(text.lower().split()) in seen:
                why = "repeats an earlier item"
            if why:
                problems.append(f"{key} {n}: {why}")
            else:
                seen.add(" ".join(text.lower().split()))
                report[key].append(text)
        if len(items) > cap:
            problems.append(f"{key}: more than {cap}, extra ones dropped")

    return {"status": "partial" if problems else "ok", "report": report, "problems": problems}
