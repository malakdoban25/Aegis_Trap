"""
Background insight worker (Phase 5.2).

Picks up stored commands that have no insight yet, one at a time, in the order
they were stored (rowid): live `command` events and commands that only arrived
with `session_end`. Commands stored since the backend started go before older
waiting rows (the backlog), so a live session is never stuck behind old ones.
For each it writes one record into commands.insight:

    {"status": "pending" | "ok" | "fallback", "model": MODEL_ID or null,
     "intent": ..., "effect": ..., "stage": ..., "danger": ...,   (null while pending)
     "model_danger": the model's own danger or null, "danger_rules": [...],
     "tactic_id": "TA0002" or null, "iocs": [...]}

and calls publish(event) with an `insight` event for the dashboard.

danger is the final danger: for valid model answers, max(model, rule-based floor)
(danger_floor.py, Malak 2026-12-11). danger_rules names the floor rules that raised
it ([] when the model's own danger stands). The cache keeps the model's answer, so
a floor change applies without asking the model again.

/events never waits for it: the endpoint only stores the command and calls
notify(). The model call runs outside the database lock. A crash on one
command is logged, that command gets a fallback record, and the worker moves on.
When llama-server is down (ModelUnavailable) nothing is written: the command
stays queued and the worker tries again at the next notify or poll.
"""

import logging
import threading

import danger_floor
import db
import insight_model
import insight_schema
import iocs

log = logging.getLogger("aegis.insight")
POLL_SECONDS = 5.0        # also picks up rows written by tools/rebuild_db.py


def normalize(command):
    """Cache key: whitespace runs collapsed, nothing else changed."""
    return " ".join(command.split()) if isinstance(command, str) else ""


def _model_fields(command, model_id, predict, conn):
    """(status, 4 fields or None). Cached per model and normalized command."""
    if model_id is None:
        return "pending", None
    key = normalize(command)
    cached = db.cache_get(conn, model_id, key)
    if cached is not None:
        return cached["status"], cached["fields"]
    try:
        fields = insight_schema.validate(predict(command))
    except insight_model.ModelUnavailable:
        raise                                  # not this command's fault: retry later, cache nothing
    except insight_model.ModelError as e:
        log.warning("model could not analyze a command: %s", e)
        fields = None
    except Exception:
        log.exception("model failed")
        fields = None
    status = "ok" if fields else "fallback"
    fields = fields or dict(insight_schema.FALLBACK)
    db.cache_put(conn, model_id, key, {"status": status, "fields": fields})
    return status, fields


def build_record(command, conn, model_id=None, predict=None):
    status, fields = _model_fields(command, model_id, predict, conn)
    record = {"status": status, "model": model_id}
    for key in insight_schema.KEYS:
        record[key] = fields[key] if fields else None
    record["model_danger"], record["danger_rules"] = record["danger"], []
    if status == "ok":
        record["danger"], rules = danger_floor.apply_floor(command, fields["danger"])
        record["danger_rules"] = rules
    record["tactic_id"] = insight_schema.tactic_id(record["stage"]) if status == "ok" else None
    record["iocs"] = iocs.extract(command)
    return record


def _error_record(model_id):
    record = {"status": "fallback", "model": model_id}
    record.update(insight_schema.FALLBACK)
    record.update({"model_danger": insight_schema.FALLBACK["danger"], "danger_rules": [],
                   "tactic_id": None, "iocs": []})
    return record


class InsightWorker:
    def __init__(self, conn, publish=None, model_id=None, predict=None):
        self.conn = conn
        self.publish = publish
        self.model_id = insight_model.MODEL_ID if model_id is None else model_id
        self.predict = predict or insight_model.predict
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        # Commands stored after start() are live and go first, oldest first; rows that
        # were already waiting (e.g. old "pending" rows requeued once a model exists)
        # are the backlog, analyzed when no live command waits. Without start(),
        # every row counts as live.
        self._backlog_end = 0       # highest rowid that existed at start()
        self._live_rowid = 0        # last live row handled
        self._backlog_rowid = 0     # last backlog row handled
        self._model_down = False

    def notify(self):
        """Called after a command or session_end is stored. Never blocks."""
        self._wake.set()

    def start(self):
        if self.model_id is not None:
            db.requeue_pending(self.conn)     # a model now exists: analyze old pending rows
        self._backlog_end = self._live_rowid = db.max_command_rowid(self.conn)
        self._thread = threading.Thread(target=self._run, name="insight-worker", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _run(self):
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:
                log.exception("insight worker loop failed")
            self._wake.wait(POLL_SECONDS)
            self._wake.clear()

    def _next_row(self):
        """(row, is_live): the oldest live command waiting, else the oldest backlog row."""
        rows = db.commands_to_analyze(self.conn, self._live_rowid, 1)
        if rows:
            return rows[0], True
        rows = db.commands_to_analyze(self.conn, self._backlog_rowid, 1, upto_rowid=self._backlog_end)
        return (rows[0], False) if rows else (None, False)

    def run_once(self):
        """Analyze everything waiting: live commands first, then the backlog, each
        oldest first. Returns how many rows were done."""
        done = 0
        while not self._stop.is_set():
            row, live = self._next_row()
            if row is None:
                return done
            try:
                self._analyze(row)
            except insight_model.ModelUnavailable as e:
                if not self._model_down:
                    log.warning("insight model unavailable, commands wait in the queue: %s", e)
                    self._model_down = True
                return done                       # same row again at the next notify or poll
            if self._model_down:
                log.warning("insight model reachable again")
                self._model_down = False
            # never retried in a loop, even if it fails
            if live:
                self._live_rowid = row["rowid"]
            else:
                self._backlog_rowid = row["rowid"]
            done += 1
        return done

    def _analyze(self, row):
        sid, seq = row["session_id"], row["seq"]
        try:
            record = build_record(row["command"], self.conn, self.model_id, self.predict)
        except insight_model.ModelUnavailable:
            raise
        except Exception:
            log.exception("insight failed for %s #%s", sid, seq)
            record = _error_record(self.model_id)
        try:
            db.save_insight(self.conn, sid, seq, record)
        except Exception:
            log.exception("could not store insight for %s #%s", sid, seq)
            return
        if self.publish:
            try:
                self.publish({"type": "insight", "session_id": sid, "seq": seq,
                              "insight": record, "summary": db.session_context(self.conn, sid)})
            except Exception:
                log.exception("could not publish insight for %s #%s", sid, seq)
