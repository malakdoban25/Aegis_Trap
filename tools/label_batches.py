"""
Phase 5.4 labeling helper (2026-11-11). Labels are made by Claude in a
separate chat (Malak's choice); see insight_data/LABELING_PROMPT.md.

    python tools/label_batches.py make      # write insight_data/label_batches/batch_NN.jsonl
    python tools/label_batches.py check     # validate insight_data/labels/batch_NN.jsonl
    python tools/label_batches.py merge     # write insight_data/labeled.jsonl (all valid labels)

make   Splits insight_data/commands.jsonl into batches of BATCH_SIZE, sorted by
       family so variants of one family sit together (and get consistent labels).
       Each line: {"id": ..., "command": ...}. Commands already labeled are left out,
       so `make` can be re-run after the entries change.
check  Every reply file must contain exactly the batch's ids, once each, and every
       label must pass backend/insight_schema.validate (same check as inference).
       Reports problems per batch; nothing is written.
merge  Joins the valid labels with their commands into labeled.jsonl:
       {"id", "command", "family", "label": {intent, effect, stage, danger},
        "prompt_version", "review": "pending"}. The review status is changed when
       Claude reviews the entry (next step); the split and train.jsonl come after.

Labels are untrusted text from a model: they are only parsed as JSON and checked
against the schema, never executed or rendered.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import insight_schema  # noqa: E402

DATA = os.path.join(ROOT, "insight_data")
COMMANDS = os.path.join(DATA, "commands.jsonl")
BATCH_DIR = os.path.join(DATA, "label_batches")
LABEL_DIR = os.path.join(DATA, "labels")
LABELED = os.path.join(DATA, "labeled.jsonl")
BATCH_SIZE = 50


def _read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _write_jsonl(path, rows):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def _labeled_ids():
    return {r["id"] for r in _read_jsonl(LABELED)} if os.path.exists(LABELED) else set()


def make_batches(commands, done=frozenset(), size=BATCH_SIZE):
    todo = sorted((c for c in commands if c["id"] not in done),
                  key=lambda c: (c["family"], c["command"]))
    return [[{"id": c["id"], "command": c["command"]} for c in todo[i:i + size]]
            for i in range(0, len(todo), size)]


def parse_reply(text):
    """Label lines from a pasted reply. Code fences, blank lines and the END line
    are skipped; any other non-JSON line is an error."""
    labels, errors = [], []
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("```") or s.upper().startswith("END"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            errors.append(f"line {n}: not JSON: {s[:60]}")
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("id"), str):
            errors.append(f"line {n}: no id")
            continue
        labels.append(obj)
    return labels, errors


def check_batch(batch, labels):
    """Return (valid {id: label}, errors) for one batch."""
    errors, valid, seen = [], {}, set()
    want = [b["id"] for b in batch]
    for obj in labels:
        cid = obj["id"]
        if cid in seen:
            errors.append(f"{cid}: labeled twice")
            continue
        seen.add(cid)
        if cid not in want:
            errors.append(f"{cid}: not in this batch")
            continue
        fields = {k: v for k, v in obj.items() if k != "id"}
        label = insight_schema.validate(fields)
        if label is None:
            errors.append(f"{cid}: fails the schema (keys/order, enums, one sentence <= "
                          f"{insight_schema.MAX_SENTENCE} chars): {json.dumps(fields)[:120]}")
            continue
        valid[cid] = label
    errors += [f"{cid}: missing" for cid in want if cid not in seen]
    return valid, errors


def _batches_on_disk():
    if not os.path.isdir(BATCH_DIR):
        return []
    return sorted(f for f in os.listdir(BATCH_DIR) if f.startswith("batch_") and f.endswith(".jsonl"))


def cmd_make():
    os.makedirs(BATCH_DIR, exist_ok=True)
    os.makedirs(LABEL_DIR, exist_ok=True)
    old = _batches_on_disk()
    if old:
        sys.exit(f"{BATCH_DIR} already has {len(old)} batch files; move them away first")
    batches = make_batches(_read_jsonl(COMMANDS), _labeled_ids())
    for i, batch in enumerate(batches, 1):
        _write_jsonl(os.path.join(BATCH_DIR, f"batch_{i:02d}.jsonl"), batch)
    print(f"{sum(map(len, batches))} commands in {len(batches)} batches -> {BATCH_DIR}")


def _check_all():
    results = {}
    for name in _batches_on_disk():
        batch = _read_jsonl(os.path.join(BATCH_DIR, name))
        reply = os.path.join(LABEL_DIR, name)
        if not os.path.exists(reply):
            results[name] = (batch, {}, None)
            continue
        with open(reply, encoding="utf-8") as f:
            labels, errors = parse_reply(f.read())
        valid, more = check_batch(batch, labels)
        results[name] = (batch, valid, errors + more)
    return results


def cmd_check():
    total = ok = 0
    for name, (batch, valid, errors) in _check_all().items():
        total += len(batch)
        if errors is None:
            print(f"{name}: no reply yet")
            continue
        ok += len(valid)
        print(f"{name}: {len(valid)}/{len(batch)} valid" + ("" if not errors else f", {len(errors)} problems"))
        for e in errors:
            print("   ", e)
    print(f"total: {ok}/{total} valid labels")


def cmd_merge():
    commands = {c["id"]: c for c in _read_jsonl(COMMANDS)}
    rows = _read_jsonl(LABELED) if os.path.exists(LABELED) else []
    have = {r["id"] for r in rows}
    added = 0
    for _name, (_batch, valid, _errors) in _check_all().items():
        for cid, label in valid.items():
            if cid in have or cid not in commands:
                continue
            c = commands[cid]
            rows.append({"id": cid, "command": c["command"], "family": c["family"], "label": label,
                         "prompt_version": insight_schema.PROMPT_VERSION, "review": "pending"})
            have.add(cid)
            added += 1
    _write_jsonl(LABELED, rows)
    print(f"added {added}; {len(rows)} labeled entries -> {LABELED}")


if __name__ == "__main__":
    actions = {"make": cmd_make, "check": cmd_check, "merge": cmd_merge}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        sys.exit("usage: python tools/label_batches.py make|check|merge")
    actions[sys.argv[1]]()
