"""
Aegis-Trap backend: receives the honeypot's events, stores them in SQLite and
pushes them live to the dashboard (Server-Sent Events).

Runs on the same instance as the honeypot, bound to loopback only:
    python backend/app.py            -> http://127.0.0.1:8000

Endpoints
    POST /events                 honeypot -> backend (AEGIS_EVENT_URL)
    GET  /api/sessions           session library (?ip=, ?limit=, ?offset=)
    GET  /api/sessions/{id}      one session: logins, commands, transfers, report
    GET  /api/stream             live events for the dashboard (text/event-stream)

Everything in an event is attacker data. It is checked for shape here, stored
as plain values, and sent to the browser as JSON; the dashboard must escape it.
"""

import asyncio
import json
import os
import re

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

import db

HOST = "127.0.0.1"   # never 0.0.0.0: the dashboard has no login
PORT = int(os.environ.get("AEGIS_BACKEND_PORT", "8000"))
MAX_BODY = 16 * 1024 * 1024        # a session_end carries the whole session
EVENT_TYPES = {"auth", "session_start", "command", "file_transfer", "session_end", "report"}
SESSION_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
CLIENT_QUEUE = 1000                # events buffered per dashboard tab
HEARTBEAT = 15.0                   # seconds; keeps idle SSE connections open

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
conn = db.connect()
_subscribers: set = set()


def _validate(event) -> dict:
    if not isinstance(event, dict):
        raise HTTPException(400, "event must be a JSON object")
    if event.get("type") not in EVENT_TYPES:
        raise HTTPException(400, "unknown event type")
    sid = event.get("session_id")
    if not isinstance(sid, str) or not SESSION_ID.match(sid):
        raise HTTPException(400, "bad session_id")
    if event["type"] == "command" and not isinstance(event.get("seq"), int):
        raise HTTPException(400, "bad seq")
    return event


def _live_view(event: dict) -> dict:
    """What the dashboard receives live. session_end drops the full document
    (the dashboard fetches /api/sessions/{id} for it)."""
    if event["type"] != "session_end":
        return event
    info = (event.get("session") or {}).get("session") or {}
    return {"type": "session_end", "session_id": event["session_id"],
            "end_time": info.get("end_time"), "duration_seconds": info.get("duration_seconds"),
            "command_count": info.get("command_count")}


def _publish(event: dict) -> None:
    for q in list(_subscribers):
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            _subscribers.discard(q)  # a stuck tab is dropped; it reloads from the library


@app.post("/events")
async def receive_event(request: Request):
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(413, "event too large")
    try:
        event = _validate(json.loads(body))
    except ValueError:
        raise HTTPException(400, "invalid JSON")
    await run_in_threadpool(db.store_event, conn, event)
    _publish(_live_view(event))
    return {"ok": True}


@app.get("/api/sessions")
def sessions(ip: str = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    return db.list_sessions(conn, ip=ip, limit=limit, offset=offset)


@app.get("/api/sessions/{session_id}")
def session(session_id: str):
    found = db.get_session(conn, session_id)
    if found is None:
        raise HTTPException(404, "no such session")
    return found


@app.get("/api/stream")
async def stream(request: Request):
    q: asyncio.Queue = asyncio.Queue(maxsize=CLIENT_QUEUE)
    _subscribers.add(q)

    async def gen():
        try:
            while not await request.is_disconnected():
                try:
                    event = await asyncio.wait_for(q.get(), timeout=HEARTBEAT)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                # json.dumps escapes newlines, so attacker text can't end the SSE frame.
                yield f"data: {json.dumps(event, default=str)}\n\n"
        finally:
            _subscribers.discard(q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT)
