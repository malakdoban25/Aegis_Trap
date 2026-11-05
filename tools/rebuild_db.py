"""
Rebuild (or top up) the backend's SQLite library from the honeypot's session
archive, Honeypot/logs/sessions/*.json. Safe to run on a live database:
sessions already stored are left as they are.

    python tools/rebuild_db.py [sessions_dir]

Rebuilt commands have no insight yet; the backend's insight worker analyzes
them (IOCs, session summary) the next time it runs, or within a few seconds
if it is running now.

Reports are not restored (their file names don't carry the session ID); the
backups stay in Honeypot/logs/reports/.
"""

import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import db  # noqa: E402
import geo  # noqa: E402


def main() -> None:
    sessions_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "Honeypot", "logs", "sessions")
    conn = db.connect()
    done = skipped = 0
    for path in sorted(glob.glob(os.path.join(sessions_dir, "*.json"))):
        try:
            with open(path, encoding="utf-8") as f:
                session = json.load(f)
            sid = session["session_id"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"skipped {os.path.basename(path)}: {e}")
            skipped += 1
            continue
        db.store_event(conn, {"type": "session_end", "session_id": sid, "session": session}, geo.lookup)
        done += 1
    print(f"{done} sessions stored in {db.DB_PATH}, {skipped} skipped")


if __name__ == "__main__":
    main()
