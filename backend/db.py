"""
SQLite storage for the session library.

One file on the instance (default backend/aegis.db, override with AEGIS_DB_PATH).
Every value comes from the honeypot's events, so every value is attacker data:
it is only ever passed as a query parameter, never formatted into SQL.
"""

import json
import os

import insight_schema
import sqlite3
import threading

DB_PATH = os.environ.get("AEGIS_DB_PATH",
                         os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id     TEXT PRIMARY KEY,
    src_ip         TEXT,
    src_port       INTEGER,
    username       TEXT,     -- last ACCEPTED login (falls back to the last attempt)
    password       TEXT,
    mode           TEXT,     -- shell / sftp
    start_time     TEXT,     -- NULL: the client only tried to log in
    end_time       TEXT,     -- NULL: session still open (or session_end was lost)
    duration_s     INTEGER,
    command_count  INTEGER,
    session_json   TEXT,     -- full session document from session_end
    report_status  TEXT,     -- local report (report_worker.py): NULL pending / ok / partial / failed
    report         TEXT,     -- its Markdown (also when failed: the code-written sections)
    geo            TEXT,     -- geo.lookup() result as JSON; NULL: no GeoIP database yet
    report_info    TEXT,     -- JSON: model, timings, what the checks dropped
    bedrock_status TEXT,     -- old honeypot-side Bedrock report (removed 2026-12-26), kept for older databases
    bedrock_report TEXT
);
CREATE TABLE IF NOT EXISTS auth_attempts (
    session_id  TEXT NOT NULL,
    timestamp   TEXT NOT NULL,
    username    TEXT,
    password    TEXT,
    result      TEXT,
    UNIQUE (session_id, timestamp, username, password)
);
CREATE TABLE IF NOT EXISTS commands (
    session_id      TEXT NOT NULL,
    seq             INTEGER NOT NULL,
    timestamp       TEXT,
    command         TEXT,
    response        TEXT,
    typed_password  TEXT,
    insight         TEXT,    -- insight record JSON (insight_worker.py), NULL: not analyzed yet
    PRIMARY KEY (session_id, seq)
);
CREATE TABLE IF NOT EXISTS file_transfers (
    session_id  TEXT NOT NULL,
    timestamp   TEXT,
    action      TEXT,
    path        TEXT,
    details     TEXT,        -- remaining fields as JSON (sha256, size, ...)
    UNIQUE (session_id, timestamp, action, path)
);
CREATE TABLE IF NOT EXISTS insight_cache (
    model       TEXT NOT NULL,   -- insight_model.MODEL_ID: a new model never reuses old answers
    command     TEXT NOT NULL,   -- normalized command line (whitespace collapsed)
    result      TEXT NOT NULL,   -- {"status": ok/fallback, "fields": {4 model fields}}
    PRIMARY KEY (model, command)
);
CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions (start_time);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions (src_ip);
"""

_lock = threading.Lock()  # one writer at a time (SQLite allows only one anyway)


def connect(path: str = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # readers don't block the writer
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(SCHEMA)
    columns = {r["name"] for r in conn.execute("PRAGMA table_info(sessions)")}
    if "geo" not in columns:  # database created before geolocation existed
        conn.execute("ALTER TABLE sessions ADD COLUMN geo TEXT")
    if "bedrock_report" not in columns:
        # Database from before the local report (2026-12-12): report/report_status held
        # the honeypot's Bedrock report. Move it aside; the report worker writes new ones.
        had_report = "report_status" in columns and "report" in columns
        with conn:
            for col in ("report_status", "report", "report_info", "bedrock_status", "bedrock_report"):
                if col not in columns:
                    conn.execute(f"ALTER TABLE sessions ADD COLUMN {col} TEXT")
            if had_report:
                conn.execute("UPDATE sessions SET bedrock_status = report_status, bedrock_report = report, "
                             "report_status = NULL, report = NULL")
    return conn


def _ensure_session(conn, sid: str) -> None:
    conn.execute("INSERT OR IGNORE INTO sessions (session_id) VALUES (?)", (sid,))


def _refresh_login(conn, sid: str) -> None:
    """Username/password shown on the dashboard: last accepted attempt, else last attempt."""
    row = conn.execute(
        "SELECT username, password FROM auth_attempts WHERE session_id = ? "
        "ORDER BY (result = 'ACCEPTED') DESC, timestamp DESC LIMIT 1", (sid,)).fetchone()
    if row:
        conn.execute("UPDATE sessions SET username = ?, password = ? WHERE session_id = ?",
                     (row["username"], row["password"], sid))


def _add_auth(conn, sid, a: dict) -> None:
    conn.execute("INSERT OR IGNORE INTO auth_attempts VALUES (?, ?, ?, ?, ?)",
                 (sid, a.get("timestamp"), a.get("username"), a.get("password"), a.get("result")))


def _add_command(conn, sid, seq, t: dict) -> None:
    conn.execute("INSERT OR IGNORE INTO commands (session_id, seq, timestamp, command, response, "
                 "typed_password) VALUES (?, ?, ?, ?, ?, ?)",
                 (sid, seq, t.get("timestamp"), t.get("command"), t.get("response"),
                  t.get("typed_password")))


def _add_transfer(conn, sid, t: dict) -> None:
    known = ("type", "session_id", "timestamp", "action", "path")
    details = {k: v for k, v in t.items() if k not in known}
    conn.execute("INSERT OR IGNORE INTO file_transfers VALUES (?, ?, ?, ?, ?)",
                 (sid, t.get("timestamp"), t.get("action"), t.get("path"),
                  json.dumps(details, default=str)))


def _fill_geo(conn, sid: str, geolocate) -> None:
    row = conn.execute("SELECT src_ip, geo FROM sessions WHERE session_id = ?", (sid,)).fetchone()
    if row["src_ip"] and row["geo"] is None:
        found = geolocate(row["src_ip"])
        if found is not None:
            conn.execute("UPDATE sessions SET geo = ? WHERE session_id = ?", (json.dumps(found), sid))


def store_event(conn, event: dict, geolocate=None) -> None:
    """Apply one honeypot event. Safe to replay: duplicates are ignored.
    geolocate(ip) -> dict|None fills in the location once the IP is known."""
    etype, sid = event["type"], event["session_id"]
    with _lock, conn:
        _ensure_session(conn, sid)
        if etype == "auth":
            conn.execute("UPDATE sessions SET src_ip = ?, src_port = ? WHERE session_id = ?",
                         (event.get("src_ip"), event.get("src_port"), sid))
            _add_auth(conn, sid, event)
            _refresh_login(conn, sid)
        elif etype == "session_start":
            conn.execute("UPDATE sessions SET src_ip = ?, src_port = ?, mode = ?, start_time = ? "
                         "WHERE session_id = ?",
                         (event.get("src_ip"), event.get("src_port"), event.get("mode"),
                          event.get("timestamp"), sid))
            # The password comes from the auth events; this covers a lost auth event.
            conn.execute("UPDATE sessions SET username = ? WHERE session_id = ? AND username IS NULL",
                         (event.get("username"), sid))
        elif etype == "command":
            _add_command(conn, sid, event.get("seq"), event)
        elif etype == "file_transfer":
            _add_transfer(conn, sid, event)
        elif etype == "session_end":
            _store_session_end(conn, sid, event.get("session") or {})
        elif etype == "report":     # old honeypot-side Bedrock report (removed 2026-12-26); nothing sends it now
            conn.execute("UPDATE sessions SET bedrock_status = ?, bedrock_report = ? WHERE session_id = ?",
                         (event.get("status"), event.get("report"), sid))
        if geolocate and etype in ("auth", "session_start", "session_end"):
            _fill_geo(conn, sid, geolocate)


def _store_session_end(conn, sid: str, s: dict) -> None:
    """The full session also fills in anything whose live event was dropped."""
    attacker, info = s.get("attacker") or {}, s.get("session") or {}
    conn.execute(
        "UPDATE sessions SET src_ip = COALESCE(src_ip, ?), src_port = COALESCE(src_port, ?), "
        "start_time = COALESCE(start_time, ?), end_time = ?, duration_s = ?, command_count = ?, "
        "session_json = ? WHERE session_id = ?",
        (attacker.get("ip"), attacker.get("port"), info.get("start_time"), info.get("end_time"),
         info.get("duration_seconds"), info.get("command_count"),
         json.dumps(s, default=str), sid))
    for a in (s.get("auth") or {}).get("credentials_tried") or []:
        _add_auth(conn, sid, a)
    _refresh_login(conn, sid)
    for seq, turn in enumerate(s.get("transcript") or [], start=1):
        _add_command(conn, sid, seq, turn)
    for t in s.get("file_transfers") or []:
        _add_transfer(conn, sid, t)


# ---- reads for the dashboard ------------------------------------------------

LIST_COLUMNS = ("session_id, src_ip, src_port, username, password, mode, start_time, end_time, "
                "duration_s, command_count, report_status, geo")


def _decode(row) -> dict:
    out = dict(row)
    out["geo"] = json.loads(out["geo"]) if out.get("geo") else None
    return out


def list_sessions(conn, ip: str = None, limit: int = 100, offset: int = 0) -> list:
    """Library view: sessions that opened a shell or SFTP, newest first."""
    sql = f"SELECT {LIST_COLUMNS} FROM sessions WHERE start_time IS NOT NULL"
    args = []
    if ip:
        sql += " AND src_ip = ?"
        args.append(ip)
    sql += " ORDER BY start_time DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    with _lock:  # one shared connection: reads wait for the writer too
        rows = [_decode(r) for r in conn.execute(sql, args)]
        peaks = _max_dangers(conn, [r["session_id"] for r in rows])
    for r in rows:
        r["max_danger"] = peaks.get(r["session_id"])
    return rows


def _max_dangers(conn, sids: list) -> dict:
    """Highest danger per session (the library's colour stripe). Same rule as
    _summary(): only "ok" model answers with a valid danger count."""
    peaks = {}
    if not sids:
        return peaks
    marks = ",".join("?" * len(sids))
    for sid, raw in conn.execute(f"SELECT session_id, insight FROM commands "
                                 f"WHERE insight IS NOT NULL AND session_id IN ({marks})", sids):
        rec = _decode_insight(raw)
        if not isinstance(rec, dict) or rec.get("status") != "ok":
            continue
        danger = rec.get("danger")
        if danger in insight_schema.DANGERS and (
                sid not in peaks or insight_schema.DANGERS.index(danger)
                > insight_schema.DANGERS.index(peaks[sid])):
            peaks[sid] = danger
    return peaks


def get_session(conn, sid: str):
    with _lock:
        return _get_session(conn, sid)


def _decode_insight(raw):
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def _get_session(conn, sid: str):
    row = conn.execute(f"SELECT {LIST_COLUMNS}, report, report_info FROM sessions WHERE session_id = ?",
                       (sid,)).fetchone()
    if row is None:
        return None
    out = _decode(row)
    out["report_info"] = _decode_insight(out.get("report_info"))
    q = lambda sql: [dict(r) for r in conn.execute(sql, (sid,))]
    out["auth_attempts"] = q("SELECT timestamp, username, password, result FROM auth_attempts "
                             "WHERE session_id = ? ORDER BY timestamp")
    out["commands"] = q("SELECT seq, timestamp, command, response, typed_password, insight "
                        "FROM commands WHERE session_id = ? ORDER BY seq")
    for c in out["commands"]:
        c["insight"] = _decode_insight(c["insight"])
    out["file_transfers"] = q("SELECT timestamp, action, path, details FROM file_transfers "
                              "WHERE session_id = ? ORDER BY timestamp")
    out["insight_summary"] = _summary(out["commands"])
    return out


# ---- report worker -------------------------------------------------------------

def sessions_needing_report(conn, limit: int = 50) -> list:
    """Ended shell/SFTP sessions without a local report, most recently ended first
    (a session that just ended goes before an old backlog)."""
    with _lock:
        return [r[0] for r in conn.execute(
            "SELECT session_id FROM sessions WHERE start_time IS NOT NULL AND end_time IS NOT NULL "
            "AND report_status IS NULL ORDER BY end_time DESC LIMIT ?", (limit,))]


def unanalyzed_count(conn, sid: str) -> int:
    """Commands the insight worker has not reached yet ("pending" records count as done)."""
    with _lock:
        return conn.execute("SELECT COUNT(*) FROM commands WHERE session_id = ? AND insight IS NULL",
                            (sid,)).fetchone()[0]


def save_report(conn, sid: str, status: str, report: str, info: dict) -> None:
    with _lock, conn:
        conn.execute("UPDATE sessions SET report_status = ?, report = ?, report_info = ? WHERE session_id = ?",
                     (status, report, json.dumps(info, default=str), sid))


# ---- insight worker ----------------------------------------------------------

def commands_to_analyze(conn, after_rowid: int, limit: int, upto_rowid=None) -> list:
    """Commands without an insight, in the order they were stored."""
    upper = -1 if upto_rowid is None else upto_rowid      # -1: no upper bound
    with _lock:
        return [dict(r) for r in conn.execute(
            "SELECT rowid, session_id, seq, command FROM commands "
            "WHERE rowid > ? AND (? < 0 OR rowid <= ?) AND insight IS NULL ORDER BY rowid LIMIT ?",
            (after_rowid, upper, upper, limit))]


def max_command_rowid(conn) -> int:
    with _lock:
        return conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM commands").fetchone()[0]


def save_insight(conn, sid: str, seq: int, record: dict) -> None:
    with _lock, conn:
        conn.execute("UPDATE commands SET insight = ? WHERE session_id = ? AND seq = ?",
                     (json.dumps(record), sid, seq))


def requeue_pending(conn) -> None:
    """Once a model exists, commands stored as "pending" are analyzed again."""
    with _lock, conn:
        conn.execute("UPDATE commands SET insight = NULL "
                     "WHERE json_extract(insight, '$.status') = 'pending'")


def cache_get(conn, model: str, command: str):
    with _lock:
        row = conn.execute("SELECT result FROM insight_cache WHERE model = ? AND command = ?",
                           (model, command)).fetchone()
    return json.loads(row["result"]) if row else None


def cache_put(conn, model: str, command: str, result: dict) -> None:
    with _lock, conn:
        conn.execute("INSERT OR REPLACE INTO insight_cache VALUES (?, ?, ?)",
                     (model, command, json.dumps(result)))


def _summary(commands: list) -> dict:
    """Session context, computed from the stored rows: tactics in order of first
    appearance, maximum danger and all IOCs. Only "ok" model answers count;
    pending and fallback rows add their IOCs but no tactic or danger."""
    tactics, iocs, seen_iocs, timeline = [], [], set(), []
    counts = {"pending": 0, "ok": 0, "fallback": 0, "queued": 0}
    max_danger = None
    for c in commands:
        rec = c.get("insight")
        if not isinstance(rec, dict):
            counts["queued"] += 1
            timeline.append({"seq": c["seq"], "timestamp": c["timestamp"], "status": "queued",
                             "stage": None, "danger": None})
            continue
        status = rec.get("status")
        counts[status] = counts.get(status, 0) + 1
        ok = status == "ok"
        stage, danger = (rec.get("stage"), rec.get("danger")) if ok else (None, None)
        timeline.append({"seq": c["seq"], "timestamp": c["timestamp"], "status": status,
                         "stage": stage, "danger": danger})
        if ok and stage in insight_schema.STAGES and stage != "none"                 and stage not in (t["stage"] for t in tactics):
            tactics.append({"stage": stage, "tactic_id": insight_schema.STAGES[stage],
                            "first_seq": c["seq"]})
        if ok and danger in insight_schema.DANGERS and (
                max_danger is None or insight_schema.DANGERS.index(danger)
                > insight_schema.DANGERS.index(max_danger)):
            max_danger = danger
        for ioc in rec.get("iocs") or []:
            key = (ioc.get("type"), ioc.get("value"))
            if key not in seen_iocs:
                seen_iocs.add(key)
                iocs.append({**ioc, "first_seq": c["seq"]})
    return {"counts": counts, "tactics": tactics, "max_danger": max_danger,
            "iocs": iocs, "timeline": timeline}


def session_context(conn, sid: str) -> dict:
    with _lock:
        rows = [dict(r) for r in conn.execute(
            "SELECT seq, timestamp, insight FROM commands WHERE session_id = ? ORDER BY seq", (sid,))]
    for r in rows:
        r["insight"] = _decode_insight(r["insight"])
    return _summary(rows)
