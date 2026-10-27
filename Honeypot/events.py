"""
Live event stream from the honeypot to the analysis backend.

Every auth attempt, command and session end is pushed as one JSON object
(HTTP POST) to AEGIS_EVENT_URL, e.g. http://127.0.0.1:8000/events on the same
host. Nothing is written to disk here.

Rules this module keeps:
  * The attacker's session never waits on it: emit() only puts the event on a
    bounded in-memory queue; a background thread does the network I/O.
  * A slow or dead backend loses events, never blocks or crashes a session.
  * The backend's reply is ignored, so nothing it says can reach the attacker.
  * No credentials: the endpoint is an internal URL the honeypot posts to.
    If AEGIS_EVENT_URL is unset, events are dropped (the honeypot still works).
"""

import json
import os
import queue
import threading
import urllib.request

EVENT_URL = os.environ.get("AEGIS_EVENT_URL", "").strip()
MAX_QUEUE = 10000          # events held while the backend is slow
MAX_FIELD = 64 * 1024      # attacker output is capped before it is sent
POST_TIMEOUT = 2.0         # seconds per request

_queue: "queue.Queue[dict]" = queue.Queue(maxsize=MAX_QUEUE)
_stats = {"sent": 0, "dropped": 0, "failed": 0}
_worker = None
_worker_lock = threading.Lock()


def _cap(value):
    if isinstance(value, str) and len(value) > MAX_FIELD:
        return value[:MAX_FIELD] + f"...[truncated {len(value) - MAX_FIELD} chars]"
    return value


def emit(event_type: str, **fields) -> None:
    """Queue one event. Never raises, never blocks."""
    if not EVENT_URL:
        return
    _ensure_worker()
    event = {"type": event_type, **{k: _cap(v) for k, v in fields.items()}}
    try:
        _queue.put_nowait(event)
    except queue.Full:
        _stats["dropped"] += 1


def stats() -> dict:
    return dict(_stats, queued=_queue.qsize())


def _ensure_worker() -> None:
    global _worker
    if _worker is not None:
        return
    with _worker_lock:
        if _worker is None:
            _worker = threading.Thread(target=_run, name="aegis-events", daemon=True)
            _worker.start()


def _run() -> None:
    while True:
        event = _queue.get()
        try:
            # Inside the try: a malformed URL must not kill the worker thread.
            body = json.dumps(event, default=str).encode("utf-8")
            req = urllib.request.Request(EVENT_URL, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=POST_TIMEOUT) as resp:
                resp.read(0)  # the reply is deliberately ignored
            _stats["sent"] += 1
        except Exception:
            _stats["failed"] += 1
