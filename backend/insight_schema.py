"""
The fixed output schema of the insight model (CLAUDE.md "Insight model").

The model answers with one JSON object, exactly these 4 keys in this order:
    intent  one sentence, most likely goal
    effect  one sentence, what the line would do on a real Ubuntu 22.04 server
    stage   ATT&CK v20 tactic (STAGES below) or "none"
    danger  low / medium / high / critical

The model reads attacker text, so its output is untrusted too: validate()
checks it against this schema before anything is stored or shown, and any
failure is replaced by FALLBACK (same shape).

SCHEMA is also what llama-cpp-python's constrained decoding gets in Phase 5.7.
"""

import json

# stage -> ATT&CK v20 tactic ID ("none" has no tactic).
STAGES = {
    "none": None,
    "discovery": "TA0007",
    "credential-access": "TA0006",
    "collection": "TA0009",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "stealth": "TA0005",
    "defense-impairment": "TA0112",
    "command-and-control": "TA0011",
    "lateral-movement": "TA0008",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}
DANGERS = ("low", "medium", "high", "critical")   # ordered: index = severity
KEYS = ("intent", "effect", "stage", "danger")
MAX_SENTENCE = 200          # characters for intent / effect (one sentence)

SCHEMA = {
    "type": "object",
    "properties": {
        "intent": {"type": "string", "minLength": 1, "maxLength": MAX_SENTENCE},
        "effect": {"type": "string", "minLength": 1, "maxLength": MAX_SENTENCE},
        "stage": {"type": "string", "enum": list(STAGES)},
        "danger": {"type": "string", "enum": list(DANGERS)},
    },
    "required": list(KEYS),
    "additionalProperties": False,
}

# Used when the model's answer fails validation. stage/danger have to be enum
# values; the record's status ("fallback") tells the dashboard not to trust them,
# and the session summary ignores fallback rows.
FALLBACK = {
    "intent": "Not analyzed: the model output was invalid.",
    "effect": "Not analyzed: the model output was invalid.",
    "stage": "none",
    "danger": "low",
}


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def validate(output):
    """Return the 4-field dict if `output` (JSON text or dict) matches SCHEMA
    exactly, else None. Key order is part of the schema."""
    if isinstance(output, (str, bytes)):
        try:
            output = json.loads(output, object_pairs_hook=_no_duplicates)
        except (ValueError, RecursionError):
            return None
    if not isinstance(output, dict) or tuple(output) != KEYS:
        return None
    for key in ("intent", "effect"):
        text = output[key]
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_SENTENCE:
            return None
        if any(ord(ch) < 32 for ch in text):   # one sentence: no newlines or control codes
            return None
    if not isinstance(output["stage"], str) or output["stage"] not in STAGES:
        return None
    if not isinstance(output["danger"], str) or output["danger"] not in DANGERS:
        return None
    return {k: output[k] for k in KEYS}


def tactic_id(stage):
    return STAGES.get(stage) if isinstance(stage, str) else None
