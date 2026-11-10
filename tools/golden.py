"""
Golden-output snapshot of the deterministic shell.

Runs every command we know about (all dispatch-table keys plus every dataset
input) through state_manager.get_response, each in a fresh session VFS, and
records the output. tests/test_golden.py compares the live code against the
stored snapshot so a change in one handler can't silently break another.

Usage (from the repo root):
    python tools/golden.py --write     # regenerate tests/golden_outputs.json
    python tools/golden.py --diff      # list commands whose output changed
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import state_manager as sm  # noqa: E402

GOLDEN_PATH = os.path.join(ROOT, "tests", "golden_outputs.json")
DATASET_PATH = os.path.join(ROOT, "dataset_cleaned.json")

# Uptime, dates, PIDs and sizes change between runs. Collapse them so the
# comparison catches structural changes (wrong handler, missing lines, new
# error text) without failing on the clock.
_DAY_MONTH = re.compile(
    r"\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b"
)


def normalize(text: str) -> str:
    # Africa/Cairo switches EET <-> EEST with the season of the run date.
    text = re.sub(r"\bEEST\b", "EET", text)
    text = re.sub(r"\d+", "0", _DAY_MONTH.sub("Xxx", text))
    # `date` pads a one-digit day ("Nov  5"), so the width changes on the 10th
    return re.sub(r"(?<=Xxx)  (?=0 )", " ", text)


# Login history is generated from an RNG seeded with the fake boot time, which
# moves with the clock, so the rows themselves differ between runs. Only the
# row count is compared for these.
VOLATILE = {"last", "last -n 5", "last -n 10", "last ubuntu", "journalctl --list-boots",
            # random salts / random bytes, by design
            "openssl passwd -1 password", "openssl rand -base64 32", "openssl rand -hex 32",
            "python3 -c \"import crypt; print(crypt.crypt('password'))\""}


def same(cmd: str, a: str, b: str) -> bool:
    if cmd in VOLATILE:
        return len(a.splitlines()) == len(b.splitlines())
    return normalize(a) == normalize(b)


def collect_commands() -> list:
    cmds = set()
    for table in (sm.COMMAND_MAP, sm.STATIC_RESPONSES, sm._PIPED_RESPONSES, sm._DYNAMIC_DISPATCH):
        cmds.update(table)
    cmds.update(sm.DYNAMIC_COMMANDS)
    if os.path.exists(DATASET_PATH):
        with open(DATASET_PATH, encoding="utf-8") as f:
            cmds.update(row["input"] for row in json.load(f))
    return sorted(c for c in cmds if c.strip())


def run_all(commands: list) -> dict:
    # Keep the snapshot run from appending to the real fallback/unknown logs.
    sm._log_unknown_command = lambda *a, **k: None
    sm._log_net_request = lambda *a, **k: None
    # The fake boot time is random per process; pin its offset so uptime-style
    # output is comparable across runs.
    sm.FAKE_BOOT_TIME = datetime.now(timezone.utc) - timedelta(days=30, hours=5, minutes=17)
    out = {}
    for cmd in commands:
        out[cmd] = sm.get_response(
            cmd, username="ubuntu", client_ip="10.0.0.5", client_port=50000,
            vfs=sm.create_session_vfs(),
        )
    return out


def diff(stored: dict, live: dict) -> list:
    return sorted(
        c for c in stored
        if c in live and not same(c, stored[c], live[c])
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--diff", action="store_true")
    a = ap.parse_args()

    if a.write:
        # Commands already in the snapshot stay in it even after they leave the
        # dataset (trimmed rows are exactly the ones the code must keep answering).
        cmds = set(collect_commands())
        if os.path.exists(GOLDEN_PATH):
            with open(GOLDEN_PATH, encoding="utf-8") as f:
                cmds.update(json.load(f))
        live = run_all(sorted(cmds))
        os.makedirs(os.path.dirname(GOLDEN_PATH), exist_ok=True)
        with open(GOLDEN_PATH, "w", encoding="utf-8") as f:
            json.dump(live, f, indent=1, ensure_ascii=False, sort_keys=True)
        print(f"wrote {len(live)} commands to {GOLDEN_PATH}")
    else:
        with open(GOLDEN_PATH, encoding="utf-8") as f:
            stored = json.load(f)
        changed = diff(stored, run_all(sorted(stored)))
        for c in changed:
            print(c)
        print(f"{len(changed)} of {len(stored)} commands changed")


if __name__ == "__main__":
    main()
