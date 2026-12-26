"""
Phase 5.4 step 3 (2026-11-16): turn the reviewed labels into training rows.

    python tools/build_train.py build                   # write dataset.jsonl (all rows, no split)
    python tools/build_train.py build --split --dry-run # show the family split, write nothing
    python tools/build_train.py build --split           # write train.jsonl, test.jsonl, split_summary.json
    python tools/build_train.py check                   # re-read the written file(s) and verify every row

Malak, 2026-11-17: one file without a split for now (dataset.jsonl). The split
mode stays for the held-out evaluation; it is deterministic, so it can be made
later from the same labels. Each mode deletes the other mode's files, so only
one layout exists at a time.

Input:  insight_data/labeled.jsonl (reviewed labels) + insight_data/commands.jsonl (sources).
Output: insight_data/dataset.jsonl (or train.jsonl + test.jsonl), one row per line:
    {"messages": [{"role": "system", "content": SYSTEM_PROMPT},
                  {"role": "user", "content": <command, unchanged>},
                  {"role": "assistant", "content": <label as minified JSON>}],
     "meta": {"id", "source", "family", "prompt_version"}}
`meta` is for dedup, balancing and the split; the notebook removes it before training.
Review fields (review, labeler_label, review_note) stay only in labeled.jsonl.

family: recomputed with family() below (fixed 2026-11-16, so `sudo -l`
is "sudo", not "-l"); labeled.jsonl keeps the older tags.
source: one name per command, most trustworthy first: captured (dataset from the
real EC2 server) > code (handled by the honeypot / golden tests) > lab-tester
(testing/*.md) > synthetic (curated list, lab playbooks; written by Claude).

Split: whole families go to one side, never both. About TEST_SHARE of the rows go
to test; for each stage, families are moved to test until it holds ~TEST_SHARE of
that stage's rows (at least one family), rarest stage first, while train keeps at
least one row of every stage. Fixed SEED, so the split is the same on every run.

Labels are untrusted model text: only parsed as JSON and checked against the schema.
"""

import argparse
import json
import math
import os
import random
import re
import shlex
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from insight_schema import DANGERS, KEYS, PROMPT_VERSION, STAGES, SYSTEM_PROMPT, validate  # noqa: E402

DATA = os.path.join(ROOT, "insight_data")
LABELED = os.path.join(DATA, "labeled.jsonl")
COMMANDS = os.path.join(DATA, "commands.jsonl")
TRAIN = os.path.join(DATA, "train.jsonl")
TEST = os.path.join(DATA, "test.jsonl")
DATASET = os.path.join(DATA, "dataset.jsonl")
SUMMARY = os.path.join(DATA, "split_summary.json")

TEST_SHARE = 0.15
SEED = 20261116
META_KEYS = ("id", "source", "family", "prompt_version")
SOURCE_ORDER = (("dataset_original", "captured"), ("dataset", "captured"),
                ("code", "code"), ("golden", "code"), ("tester", "lab-tester"),
                ("playbook", "synthetic"), ("curated", "synthetic"))


_WRAPPERS = {"sudo", "nohup", "time", "env", "nice", "timeout", "exec", "command", "builtin"}
_SUBCOMMAND_TOOLS = {"systemctl", "service", "apt", "apt-get", "dpkg", "ip", "git", "docker",
                     "crontab", "openssl", "journalctl", "ufw", "iptables", "useradd", "usermod",
                     "passwd", "chattr", "history", "kill", "pkill", "tar", "ssh-keygen"}
_FILE_TOOLS = {"cat", "head", "tail", "less", "more", "grep", "egrep", "awk", "sed", "ls",
               "stat", "file", "strings", "wc", "rm", "cp", "mv", "chmod", "chown", "touch",
               "find", "echo", "base64", "shred", "truncate"}


def _segments(command):
    """Split on ; && || | outside quotes (2026-11-11: the old regex split inside
    quoted strings, so `echo '* * * * * curl … | sh' | crontab -` gave families
    made of quote and URL fragments). Subshell/group brackets are dropped."""
    out, buf, quote, i = [], [], None, 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(command):
                buf.append(command[i + 1])
                i += 1
            elif ch == quote:
                quote = None
        elif ch == "\\" and i + 1 < len(command):
            buf.append(command[i:i + 2])
            i += 1
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif command.startswith(("&&", "||"), i) or ch in ";|":
            out.append("".join(buf))
            buf = []
            i += 1 if command.startswith(("&&", "||"), i) else 0
        else:
            buf.append(ch)
        i += 1
    out.append("".join(buf))
    cleaned = []
    for seg in out:
        seg = seg.strip().lstrip("({`").lstrip("$(").rstrip(")}`").strip()
        if seg:
            cleaned.append(seg)
    return cleaned


def _base_and_args(segment):
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    while tokens and (tokens[0] in _WRAPPERS or re.match(r"^\w+=", tokens[0])
                      or (tokens[0].startswith("-") and len(tokens) > 1)):
        tokens = tokens[1:]
    if not tokens:
        return "", []
    return os.path.basename(tokens[0]), tokens[1:]


def _fallback_tag(segment):
    """Tag for a segment that reduces to a bare flag or to nothing (2026-11-16:
    `sudo -l` was tagged "-l", `HISTFILE=/dev/null` "empty", `D=$(mktemp -d)` "-d").
    Order: command inside $(...), then the wrapper, then the assigned variable."""
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    inner = re.search(r"\$\((\w[\w.-]*)", segment)
    if inner:
        return inner.group(1)
    wrappers = [t for t in tokens if t in _WRAPPERS]
    if wrappers:
        return wrappers[0]
    assign = re.match(r"^(\w+)=", tokens[0]) if tokens else None
    if assign:
        return "assign:" + assign.group(1)
    return ""


def family(command):
    """Best-effort family tag: base[:detail] per segment, joined with '+' for chains."""
    parts = []
    for segment in _segments(command.strip()):
        base, args = _base_and_args(segment)
        if not base or base.startswith("-"):
            tag = _fallback_tag(segment)
            if tag and tag not in parts:
                parts.append(tag)
            continue
        # quoted strings, URLs and addresses are content, not a family detail
        # (also redirections like 2>/dev/null and $(...) fragments)
        positional = [a for a in args if not a.startswith("-") and " " not in a and "://" not in a
                      and not re.match(r"^\d*[<>&]", a) and "$(" not in a and "`" not in a]
        detail = ""
        if base in _SUBCOMMAND_TOOLS and positional:
            detail = positional[0].rstrip(")")
        elif base in _FILE_TOOLS:
            paths = [a for a in positional if "/" in a or a.startswith(".") or a.startswith("~")]
            if paths:
                detail = paths[-1].rstrip("/")
        tag = f"{base}:{detail}" if detail else base
        if tag not in parts:
            parts.append(tag)
    return "+".join(parts[:4]) or "empty"


def read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def primary_source(sources):
    for key, name in SOURCE_ORDER:
        if key in sources:
            return name
    raise ValueError(f"unknown sources: {sources}")


def assistant_text(label):
    return json.dumps({k: label[k] for k in KEYS}, ensure_ascii=False, separators=(",", ":"))


def to_row(entry, source):
    return {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": entry["command"]},
            {"role": "assistant", "content": assistant_text(entry["label"])},
        ],
        "meta": {"id": entry["id"], "source": source, "family": family(entry["command"]),
                 "prompt_version": entry["prompt_version"]},
    }


def check_row(row, entry=None):
    """List of problems with one training row (empty = fine). With `entry`, also
    compare against the reviewed label it was built from."""
    errs = []
    if not isinstance(row, dict) or list(row) != ["messages", "meta"]:
        return ["top-level keys must be exactly messages, meta"]
    msgs = row["messages"]
    if not isinstance(msgs, list) or [m.get("role") for m in msgs] != ["system", "user", "assistant"]:
        return ["messages must be system, user, assistant in that order"]
    if any(list(m) != ["role", "content"] or not isinstance(m["content"], str) for m in msgs):
        errs.append("each message must have exactly role, content (string)")
    if msgs[0]["content"] != SYSTEM_PROMPT:
        errs.append("system prompt is not SYSTEM_PROMPT v%d" % PROMPT_VERSION)
    if not msgs[1]["content"].strip():
        errs.append("empty user message")
    label = validate(msgs[2]["content"])
    if label is None:
        errs.append("assistant reply fails the schema")
    elif msgs[2]["content"] != assistant_text(label):
        errs.append("assistant reply is not minified in key order")
    meta = row["meta"]
    if not isinstance(meta, dict) or list(meta) != list(META_KEYS):
        errs.append("meta keys must be exactly " + ", ".join(META_KEYS))
    else:
        if meta["prompt_version"] != PROMPT_VERSION:
            errs.append("prompt_version is not %d" % PROMPT_VERSION)
        if meta["source"] not in {name for _, name in SOURCE_ORDER}:
            errs.append("unknown source")
        if not meta["family"] or meta["family"] == "empty" or meta["family"].startswith("-"):
            errs.append("broken family tag")
    if entry is not None:
        if msgs[1]["content"] != entry["command"]:
            errs.append("user message differs from the command")
        if label is not None and label != entry["label"]:
            errs.append("assistant reply differs from the reviewed label")
        if isinstance(meta, dict) and meta.get("id") != entry["id"]:
            errs.append("id differs")
    return errs


def load_entries():
    labeled = read_jsonl(LABELED)
    sources = {c["id"]: c["sources"] for c in read_jsonl(COMMANDS)}
    problems = []
    ids = Counter(e["id"] for e in labeled)
    problems += [f"duplicate id {i}" for i, n in ids.items() if n > 1]
    for e in labeled:
        if e.get("review") not in ("ok", "fixed"):
            problems.append(f"{e['id']}: review is {e.get('review')!r}, not ok/fixed")
        if e.get("prompt_version") != PROMPT_VERSION:
            problems.append(f"{e['id']}: labeled with prompt v{e.get('prompt_version')}")
        if validate(e.get("label")) != e.get("label"):
            problems.append(f"{e['id']}: label fails the schema")
        if e["id"] not in sources:
            problems.append(f"{e['id']}: not in commands.jsonl")
    return labeled, sources, problems


def split(rows, share=TEST_SHARE, seed=SEED):
    """Return the set of families that go to test."""
    by_fam = defaultdict(list)
    for r in rows:
        by_fam[r["meta"]["family"]].append(json.loads(r["messages"][2]["content"])["stage"])
    fam_stages = {f: Counter(s) for f, s in by_fam.items()}
    order = sorted(by_fam)
    random.Random(seed).shuffle(order)

    total = Counter()
    for c in fam_stages.values():
        total.update(c)
    test, in_test = set(), Counter()
    need = {s: max(1, round(share * n)) for s, n in total.items()}
    # a big family (curl: 89 rows) must not drag a rare stage far past its share
    cap = {s: max(need[s] + 1, math.ceil(1.5 * share * n)) for s, n in total.items()}

    def can_move(f):
        # train keeps at least one row of every stage; no stage goes past its cap
        return all(total[s] - in_test[s] - n >= 1 and in_test[s] + n <= cap[s]
                   for s, n in fam_stages[f].items())

    def move(f):
        test.add(f)
        in_test.update(fam_stages[f])

    for stage in sorted(total, key=lambda s: (total[s], s)):        # rarest stage first
        stage_need = need[stage]
        candidates = [f for f in order if stage in fam_stages[f]]
        for small_only in (True, False):                           # prefer families that don't overshoot
            for f in candidates:
                if in_test[stage] >= stage_need:
                    break
                if f in test or not can_move(f):
                    continue
                if small_only and in_test[stage] + fam_stages[f][stage] > stage_need:
                    continue
                move(f)

    target = round(share * len(rows))
    for f in order:                                                # top up to the overall share
        size = sum(fam_stages[f].values())
        if f not in test and sum(in_test.values()) + size <= target and can_move(f):
            move(f)
    return test


def summarize(train, test):
    def counts(rows, key):
        c = Counter()
        for r in rows:
            if key in ("stage", "danger"):
                c[json.loads(r["messages"][2]["content"])[key]] += 1
            else:
                c[r["meta"][key]] += 1
        return c
    out = {"seed": SEED, "test_share": TEST_SHARE, "prompt_version": PROMPT_VERSION,
           "rows": {"train": len(train), "test": len(test)},
           "families": {"train": len({r["meta"]["family"] for r in train}),
                        "test": len({r["meta"]["family"] for r in test})}}
    for key, order in (("stage", list(STAGES)), ("danger", list(DANGERS)),
                       ("source", [n for n in dict.fromkeys(n for _, n in SOURCE_ORDER)])):
        tr, te = counts(train, key), counts(test, key)
        out[key] = {k: {"train": tr[k], "test": te[k]} for k in order}
    return out


def print_summary(s):
    print(f"rows:     train {s['rows']['train']:5}   test {s['rows']['test']:5}")
    print(f"families: train {s['families']['train']:5}   test {s['families']['test']:5}")
    for key in ("stage", "danger", "source"):
        print(f"\n{key:22} train  test")
        for k, v in s[key].items():
            print(f"  {k:20} {v['train']:5} {v['test']:5}")


def write_jsonl(path, rows):
    """Rows are written in a shuffled order (Malak, 2026-11-17): labeled.jsonl is
    sorted by command, so neighbouring rows would all be one family. The shuffle
    uses SEED, so every build writes the same order."""
    rows = list(rows)
    random.Random(SEED).shuffle(rows)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")


def _remove(*paths):
    for path in paths:
        if os.path.exists(path):
            os.remove(path)
            print(f"removed {os.path.relpath(path, ROOT)}")


def build(dry_run, do_split):
    labeled, sources, problems = load_entries()
    if problems:
        print("NOT BUILT, input problems:")
        print("\n".join("  " + p for p in problems[:50]))
        return 1
    rows = []
    for e in labeled:
        row = to_row(e, primary_source(sources[e["id"]]))
        errs = check_row(row, e)
        if errs:
            problems.append(f"{e['id']}: {'; '.join(errs)}")
        rows.append(row)
    if problems:
        print("NOT BUILT, row problems:")
        print("\n".join("  " + p for p in problems[:50]))
        return 1
    if not do_split:
        counts = {key: Counter() for key in ("stage", "danger", "source")}
        for r in rows:
            label = json.loads(r["messages"][2]["content"])
            counts["stage"][label["stage"]] += 1
            counts["danger"][label["danger"]] += 1
            counts["source"][r["meta"]["source"]] += 1
        print(f"rows: {len(rows)}   families: {len({r['meta']['family'] for r in rows})}")
        for key, c in counts.items():
            print(f"\n{key}")
            for k, n in c.most_common():
                print(f"  {k:22} {n:5}")
        if dry_run:
            print("\nDry run: nothing written.")
            return 0
        write_jsonl(DATASET, rows)
        _remove(TRAIN, TEST, SUMMARY)
        print(f"\nWrote {os.path.relpath(DATASET, ROOT)}")
        return 0
    test_fams = split(rows)
    train = [r for r in rows if r["meta"]["family"] not in test_fams]
    test = [r for r in rows if r["meta"]["family"] in test_fams]
    summary = summarize(train, test)
    print_summary(summary)
    if dry_run:
        print("\nDry run: nothing written.")
        return 0
    write_jsonl(TRAIN, train)
    write_jsonl(TEST, test)
    _remove(DATASET)
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        json.dump(summary, f, indent=1)
        f.write("\n")
    print(f"\nWrote {os.path.relpath(TRAIN, ROOT)}, {os.path.relpath(TEST, ROOT)}, "
          f"{os.path.relpath(SUMMARY, ROOT)}")
    return 0


def check():
    """Re-read the written file(s) and verify them against labeled.jsonl."""
    if os.path.exists(DATASET):
        files = (("dataset", DATASET),)
    elif os.path.exists(TRAIN) and os.path.exists(TEST):
        files = (("train", TRAIN), ("test", TEST))
    else:
        print("nothing to check: run `build` first")
        return 1
    is_split = len(files) == 2
    labeled = {e["id"]: e for e in read_jsonl(LABELED)}
    problems, seen, fams, test_stages = [], Counter(), {}, set()
    for name, path in files:
        with open(path, "rb") as f:
            raw = f.read()
        if b"\r" in raw:
            problems.append(f"{name}: Windows line endings (\\r\\n)")
        for n, line in enumerate(raw.decode("utf-8").split("\n"), 1):
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                problems.append(f"{name}:{n}: not valid JSON")
                continue
            rid = row.get("meta", {}).get("id") if isinstance(row.get("meta"), dict) else None
            errs = check_row(row, labeled.get(rid))
            if rid not in labeled:
                errs.append("id not in labeled.jsonl")
            problems += [f"{name}:{n} ({rid}): {e}" for e in errs]
            seen[rid] += 1
            if not errs:
                fams.setdefault(row["meta"]["family"], set()).add(name)
                if name == "test":
                    test_stages.add(json.loads(row["messages"][2]["content"])["stage"])
    problems += [f"id {i} appears {n} times" for i, n in seen.items() if n > 1]
    missing = set(labeled) - set(seen)
    if missing:
        problems.append(f"{len(missing)} labeled entries missing, e.g. {sorted(missing)[:3]}")
    if not is_split:
        if problems:
            print(f"CHECK FAILED: {len(problems)} problems")
            print("\n".join("  " + p for p in problems[:50]))
            return 1
        print(f"CHECK OK: {sum(seen.values())} rows ({len(labeled)} labeled) in "
              f"{os.path.relpath(DATASET, ROOT)}, every row valid.")
        return 0
    leaked = sorted(f for f, sides in fams.items() if len(sides) > 1)
    if leaked:
        problems.append(f"families in both train and test: {leaked[:10]}")
    absent = [s for s in STAGES if s not in test_stages and any(
        e["label"]["stage"] == s for e in labeled.values())]
    if absent:
        problems.append(f"stages with no test row: {absent}")
    if problems:
        print(f"CHECK FAILED: {len(problems)} problems")
        print("\n".join("  " + p for p in problems[:50]))
        return 1
    print(f"CHECK OK: {sum(seen.values())} rows ({len(labeled)} labeled), every row valid, "
          f"no family in both files, every stage in test.")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--dry-run", action="store_true", help="show the counts, write nothing")
    b.add_argument("--split", action="store_true", help="write train.jsonl + test.jsonl instead")
    sub.add_parser("check")
    args = p.parse_args(argv)
    return build(args.dry_run, args.split) if args.cmd == "build" else check()


if __name__ == "__main__":
    sys.exit(main())
