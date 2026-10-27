"""
Trim dataset_cleaned.json to the rows that still need migrating into code.

Drops, in order:
  1. rows whose output the code already reproduces exactly (duplicates);
  2. rows whose output is an artifact of the capture script, not terminal
     output (timeout markers, /bin/sh or `bash -c` error prefixes, pipes that
     never went through a shell);
  3. rows for tools the persona deliberately does not have (stock Ubuntu
     image: the code's "command not found" wins, decided 2026-10-27);
  4. rows reviewed by hand where the code is right (CODE_WINS);
  5. rows for command families now emulated in code (IMPLEMENTED_FAMILIES);
  6. rows for families attackers rarely use (DROP_FAMILIES).
Keeps only the `input` and `output` fields.

Every other mismatch is kept, so a new handler that disagrees with the
dataset shows up instead of being dropped silently.

Usage (from the repo root):  python tools/trim_dataset.py
"""

import collections
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import state_manager as sm  # noqa: E402

DATASET_PATH = os.path.join(ROOT, "dataset_cleaned.json")

# Families whose behaviour is written from the real tool's rules rather than
# copied row by row (their dataset rows were checked while writing them).
IMPLEMENTED_FAMILIES = {"curl", "systemctl", "service", "kill", "pgrep", "pkill", "pidof", "netstat", "ss"}

# Agreed with Malak on 2026-10-24: rarely used by attackers on SSH honeypots.
DROP_FAMILIES = {
    "tcpdump", "du", "zip", "strings", "blkid", "iostat", "pip3", "xxd",
    "ltrace", "xz", "umount", "tracepath", "mtr", "fdisk", "stty", "bzip2",
    "findmnt", "chgrp", "groupadd", "rsync", "strace", "ldconfig",
    "apt-cache", "bunzip2", "unxz", "ping6", "shutdown", "nano", "vi", "less",
}

# Reviewed 2026-10-27: the code's answer is the realistic one.
CODE_WINS = {
    # Shows the connecting attacker's own IP; the dataset froze the capture's.
    "netstat -an | grep ESTABLISHED",
    # virt-what needs root; as the persona user the error is hidden by 2>/dev/null.
    "virt-what 2>/dev/null",
}

_ARTIFACT = re.compile(
    r"\[timeout[^\]]*\]|\[TIMEOUT\]"          # capture script's own timeout marker
    r"|^/bin/sh: \d+: "                       # ran through dash, not interactive bash
    r"|^bash: (?:line \d+|-c): "              # ran as `bash -c`, not typed
    r"|bison bellows",                        # `| grep` was passed to ss as an argument
    re.MULTILINE,
)


def main() -> None:
    sm._log_unknown_command = lambda *a, **k: None
    sm._log_net_request = lambda *a, **k: None
    with open(DATASET_PATH, encoding="utf-8") as f:
        rows = json.load(f)

    kept, reasons = [], collections.Counter()
    for row in rows:
        cmd, expected = row["input"], row["output"]
        base = sm.extract_base_cmd(cmd)
        live = sm.get_response(cmd, username="ubuntu", client_ip="10.0.0.5",
                               client_port=50000, vfs=sm.create_session_vfs())
        if live.strip() == expected.strip():
            reasons["already in code (duplicate)"] += 1
        elif _ARTIFACT.search(expected) or '\\"' in cmd:
            reasons["capture artifact"] += 1
        elif base in sm._ABSENT_BINARIES:
            reasons["tool absent on stock image"] += 1
        elif cmd in CODE_WINS:
            reasons["reviewed: code is right"] += 1
        elif base in IMPLEMENTED_FAMILIES:
            reasons["family emulated in code"] += 1
        elif base in DROP_FAMILIES:
            reasons["rare family"] += 1
        else:
            kept.append({"input": cmd, "output": expected})

    with open(DATASET_PATH, "w", encoding="utf-8") as f:
        json.dump(kept, f, indent=2, ensure_ascii=False)
    for reason, n in reasons.items():
        print(f"dropped {n:4d}  {reason}")
    print(f"kept    {len(kept):4d}  of {len(rows)}")


if __name__ == "__main__":
    main()
