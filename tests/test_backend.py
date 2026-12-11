"""Backend: events are stored in SQLite, replays are harmless, attacker text stays data."""

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))
_TMP = tempfile.mkdtemp()
os.environ["AEGIS_DB_PATH"] = os.path.join(_TMP, "test.db")

import db  # noqa: E402

try:
    from fastapi.testclient import TestClient
    import app as backend_app
    HAVE_FASTAPI = True
except (ImportError, RuntimeError):   # RuntimeError: starlette's test client needs httpx2
    HAVE_FASTAPI = False

SID = "10_0_0_5_2026-10-28_10-00-00_abcd1234"


def session_events(sid=SID):
    """The events the honeypot sends for one short session, in order."""
    session = {
        "session_id": sid,
        "attacker": {"ip": "10.0.0.5", "port": 5555},
        "auth": {"total_attempts": 2, "credentials_tried": [
            {"timestamp": "2026-10-28T10:00:00", "username": "root", "password": "toor", "result": "REJECTED"},
            {"timestamp": "2026-10-28T10:00:01", "username": "admin", "password": "123456", "result": "ACCEPTED"},
        ]},
        "session": {"start_time": "2026-10-28T10:00:02", "end_time": "2026-10-28T10:01:00",
                    "duration_seconds": 58, "command_count": 2},
        "transcript": [
            {"timestamp": "2026-10-28T10:00:05", "command": "whoami", "response": "admin"},
            {"timestamp": "2026-10-28T10:00:09", "command": "uname -a", "response": "Linux ..."},
        ],
        "file_transfers": [],
    }
    creds = session["auth"]["credentials_tried"]
    return [
        {"type": "auth", "session_id": sid, "src_ip": "10.0.0.5", "src_port": 5555, **creds[0]},
        {"type": "auth", "session_id": sid, "src_ip": "10.0.0.5", "src_port": 5555, **creds[1]},
        {"type": "session_start", "session_id": sid, "timestamp": "2026-10-28T10:00:02", "mode": "shell",
         "src_ip": "10.0.0.5", "src_port": 5555, "username": "admin"},
        {"type": "command", "session_id": sid, "seq": 1, **session["transcript"][0]},
        {"type": "command", "session_id": sid, "seq": 2, **session["transcript"][1]},
        {"type": "session_end", "session_id": sid, "session": session},
        {"type": "report", "session_id": sid, "timestamp": "2026-10-28T10:01:30",
         "status": "ok", "report": "# Report"},
    ]


class Storage(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")

    def test_full_session(self):
        for e in session_events():
            db.store_event(self.conn, e)
        s = db.get_session(self.conn, SID)
        self.assertEqual((s["username"], s["password"]), ("admin", "123456"))  # last ACCEPTED
        self.assertEqual(len(s["auth_attempts"]), 2)
        self.assertEqual([c["command"] for c in s["commands"]], ["whoami", "uname -a"])
        self.assertEqual(s["end_time"], "2026-10-28T10:01:00")
        # A `report` event is the honeypot's optional Bedrock report: stored aside, the
        # dashboard's report comes from the backend's report worker.
        self.assertEqual((s["report_status"], s["report"]), (None, None))
        row = self.conn.execute("SELECT bedrock_status, bedrock_report FROM sessions WHERE session_id = ?",
                                (SID,)).fetchone()
        self.assertEqual(tuple(row), ("ok", "# Report"))

    def test_replay_adds_nothing(self):
        for _ in range(2):
            for e in session_events():
                db.store_event(self.conn, e)
        s = db.get_session(self.conn, SID)
        self.assertEqual((len(s["auth_attempts"]), len(s["commands"])), (2, 2))

    def test_session_end_fills_lost_events(self):
        events = session_events()
        db.store_event(self.conn, events[2])   # only session_start ...
        db.store_event(self.conn, events[5])   # ... and session_end arrived
        s = db.get_session(self.conn, SID)
        self.assertEqual(s["password"], "123456")
        self.assertEqual(len(s["commands"]), 2)

    def test_login_only_not_in_library(self):
        db.store_event(self.conn, session_events()[0])
        self.assertEqual(db.list_sessions(self.conn), [])

    def test_attacker_text_is_data(self):
        evil = "'; DROP TABLE sessions;--"
        events = session_events()
        events[3]["command"] = evil
        for e in events:
            db.store_event(self.conn, e)
        self.assertEqual(db.get_session(self.conn, SID)["commands"][0]["command"], evil)
        self.assertEqual(len(db.list_sessions(self.conn, ip="10.0.0.5")), 1)


@unittest.skipUnless(HAVE_FASTAPI, "fastapi not installed")
class Api(unittest.TestCase):
    def setUp(self):
        backend_app.conn = db.connect(":memory:")
        self.client = TestClient(backend_app.app, base_url="http://127.0.0.1")

    def test_events_then_library(self):
        for e in session_events():
            self.assertEqual(self.client.post("/events", json=e).status_code, 200)
        lib = self.client.get("/api/sessions").json()
        self.assertEqual([s["session_id"] for s in lib], [SID])
        one = self.client.get(f"/api/sessions/{SID}").json()
        self.assertIsNone(one["report"])          # written later by the report worker
        self.assertEqual(self.client.get("/api/sessions/nope").status_code, 404)

    def test_rejects_bad_events(self):
        bad = [{"type": "evil", "session_id": SID},
               {"type": "auth", "session_id": "../../etc"},
               {"type": "command", "session_id": SID, "seq": "1"},
               ["not", "an", "object"]]
        for e in bad:
            self.assertEqual(self.client.post("/events", json=e).status_code, 400)
        json_header = {"Content-Type": "application/json"}
        self.assertEqual(self.client.post("/events", content=b"{not json", headers=json_header).status_code, 400)

    def test_web_pages_cannot_forge_events(self):
        # A cross-site form or fetch can only send simple content types.
        r = self.client.post("/events", content=json.dumps(session_events()[0]),
                             headers={"Content-Type": "text/plain"})
        self.assertEqual(r.status_code, 415)
        # DNS rebinding: the Host header names the attacker's domain.
        evil = TestClient(backend_app.app, base_url="http://evil.example")
        self.assertEqual(evil.get("/api/sessions").status_code, 400)

    def test_dashboard_served_with_csp(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("/static/app.js", r.text)
        self.assertIn("script-src 'self'", r.headers["content-security-policy"])
        self.assertEqual(self.client.get("/static/app.js").status_code, 200)

    def test_live_view_drops_full_session(self):
        view = backend_app._live_view(session_events()[5])
        self.assertNotIn("session", view)
        self.assertEqual(view["end_time"], "2026-10-28T10:01:00")
        # Newlines in attacker text can't break an SSE frame.
        self.assertNotIn("\n", json.dumps({"command": "a\n\ndata: fake"}))


class Geolocation(unittest.TestCase):
    def test_lab_addresses_are_private(self):
        import geo
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.9", "::1"):
            self.assertEqual(geo.lookup(ip), {"status": "private"})
        self.assertIsNone(geo.lookup("not-an-ip"))

    def test_stored_once_ip_is_known(self):
        conn = db.connect(":memory:")
        calls = []
        fake = lambda ip: calls.append(ip) or {"status": "ok", "country_code": "EG"}
        for e in session_events():
            db.store_event(conn, e, fake)
        self.assertEqual(calls, ["10.0.0.5"])          # looked up once, not per event
        self.assertEqual(db.list_sessions(conn)[0]["geo"]["country_code"], "EG")

    def test_no_database_retries_later(self):
        conn = db.connect(":memory:")
        events = session_events()
        db.store_event(conn, events[0], lambda ip: None)
        self.assertIsNone(db.get_session(conn, SID)["geo"])
        db.store_event(conn, events[2], lambda ip: {"status": "ok"})
        self.assertEqual(db.get_session(conn, SID)["geo"], {"status": "ok"})

    @unittest.skipUnless(os.environ.get("AEGIS_GEOIP_DIR"), "set AEGIS_GEOIP_DIR to test the real DB-IP files")
    def test_real_database(self):
        import geo
        found = geo.lookup("8.8.8.8")
        self.assertEqual((found["status"], found["country_code"], found["asn"]), ("ok", "US", 15169))

    def test_old_database_gets_geo_column(self):
        path = os.path.join(_TMP, "old.db")
        import sqlite3
        old = sqlite3.connect(path)
        old.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, src_ip TEXT, start_time TEXT)")
        old.commit(); old.close()
        conn = db.connect(path)
        self.assertIn("geo", {r["name"] for r in conn.execute("PRAGMA table_info(sessions)")})


if __name__ == "__main__":
    unittest.main()
