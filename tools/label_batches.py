"""
Phase 5.4 labeling helper (2026-11-11). Labels are made by Claude in a
separate chat (Malak's choice); see insight_data/LABELING_PROMPT.md.

    python tools/label_batches.py make      # write insight_data/label_batches/batch_NN.jsonl
    python tools/label_batches.py check     # validate insight_data/labels/batch_NN.jsonl
    python tools/label_batches.py merge     # write insight_data/labeled.jsonl (all valid labels)

make   Splits insight_data/commands.jsonl into batches of BATCH_SIZE, sorted by
       family so variants of one family sit together (and get consistent labels).
       Each line: {"id": ..., "command": ...}. Commands already labeled or already in a
       batch file are left out, and new batches are numbered after the last existing
       one (2026-11-13: batch_29 for the curated fill), so `make` can be re-run after
       commands are added. To rebuild from batch_01, move label_batches/ away first.
check  Every reply file must contain exactly the batch's ids, once each, and every
       label must pass backend/insight_schema.validate (same check as inference).
       Reports problems per batch; nothing is written.
merge  Rebuilds labeled.jsonl from the label files and the review files
       (insight_data/reviews/batch_NN.jsonl, written by the reviewer):
       {"id", "command", "family", "label": {intent, effect, stage, danger},
        "prompt_version", "review": "ok" | "fixed" | "pending"}; a fixed entry also
       keeps "labeler_label" and "review_note". The split and train.jsonl come after.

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
REVIEW_DIR = os.path.join(DATA, "reviews")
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
    batched = {r["id"] for name in old for r in _read_jsonl(os.path.join(BATCH_DIR, name))}
    batches = make_batches(_read_jsonl(COMMANDS), _labeled_ids() | batched)
    if not batches:
        print(f"nothing to add: every command is labeled or in one of {len(old)} batch files")
        return
    first = max((int(name[6:-6]) for name in old), default=0) + 1
    for i, batch in enumerate(batches, first):
        _write_jsonl(os.path.join(BATCH_DIR, f"batch_{i:02d}.jsonl"), batch)
    print(f"{sum(map(len, batches))} commands in {len(batches)} new batches "
          f"(batch_{first:02d}..batch_{first + len(batches) - 1:02d}) -> {BATCH_DIR}")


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


def check_review(batch, rows):
    """Review file of one batch (insight_data/reviews/batch_NN.jsonl), one line per id:
    {"id", "review": "ok"} or {"id", "review": "fixed", "label": {4 fields}, "note": "..."}.
    Returns ({id: (status, corrected label or None, note)}, errors)."""
    want = {b["id"] for b in batch}
    out, errors = {}, []
    for r in rows:
        cid, status = r.get("id"), r.get("review")
        if cid not in want:
            errors.append(f"review {cid}: not in this batch")
        elif cid in out:
            errors.append(f"review {cid}: reviewed twice")
        elif status == "ok":
            out[cid] = ("ok", None, r.get("note", ""))
        elif status == "fixed":
            label = insight_schema.validate(r.get("label"))
            if label is None or not r.get("note"):
                errors.append(f"review {cid}: a fix needs a schema-valid label and a note")
            else:
                out[cid] = ("fixed", label, r["note"])
        else:
            errors.append(f"review {cid}: review must be ok or fixed")
    errors += [f"review {cid}: missing" for cid in sorted(want - set(out))] if rows else []
    return out, errors


def _reviews(name, batch):
    path = os.path.join(REVIEW_DIR, name)
    return check_review(batch, _read_jsonl(path)) if os.path.exists(path) else (None, [])


def cmd_check():
    total = ok = 0
    for name, (batch, valid, errors) in _check_all().items():
        total += len(batch)
        if errors is None:
            print(f"{name}: no reply yet")
            continue
        ok += len(valid)
        reviews, rerrors = _reviews(name, batch)
        status = "not reviewed" if reviews is None else \
            f"reviewed, {sum(1 for s, _l, _n in reviews.values() if s == 'fixed')} fixed"
        print(f"{name}: {len(valid)}/{len(batch)} valid, {status}"
              + ("" if not errors + rerrors else f", {len(errors + rerrors)} problems"))
        for e in errors + rerrors:
            print("   ", e)
    print(f"total: {ok}/{total} valid labels")


def cmd_merge():
    """Rebuild labeled.jsonl from the label and review files (they are the source of truth)."""
    commands = {c["id"]: c for c in _read_jsonl(COMMANDS)}
    rows, counts = [], {"ok": 0, "fixed": 0, "pending": 0}
    for name, (batch, valid, _errors) in _check_all().items():
        reviews, rerrors = _reviews(name, batch)
        if rerrors:
            sys.exit(f"{name}: fix the review file first ({rerrors[0]})")
        for cid, label in valid.items():
            if cid not in commands:
                continue
            c = commands[cid]
            status, fixed, note = (reviews or {}).get(cid, ("pending", None, ""))
            row = {"id": cid, "command": c["command"], "family": c["family"], "label": fixed or label,
                   "prompt_version": insight_schema.PROMPT_VERSION, "review": status}
            if fixed:
                row["labeler_label"] = label      # kept to measure the labeler's accuracy
                row["review_note"] = note
            rows.append(row)
            counts[status] += 1
    _write_jsonl(LABELED, rows)
    print(f"{len(rows)} labeled entries ({counts['ok']} ok, {counts['fixed']} fixed, "
          f"{counts['pending']} pending review) -> {LABELED}")


if __name__ == "__main__":
    actions = {"make": cmd_make, "check": cmd_check, "merge": cmd_merge}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        sys.exit("usage: python tools/label_batches.py make|check|merge")
    actions[sys.argv[1]]()
