"""
Background report worker (step 5 of the local report, Malak 2026-12-12: runs in the
backend, not the honeypot, so the report model never slows attacker-facing replies).

For each ended shell/SFTP session without a report (most recently ended first):

  1. wait until the insight worker has reached every command of the session
     (at most INSIGHT_WAIT seconds; then go on with what is there);
  2. ask the report model once:
     - Claude on Amazon Bedrock (report_bedrock.py, the main engine since 2026-12-17)
       reads the whole stored session as JSON and writes the whole report; code
       only defangs it and flags problems (report_bedrock.check_report);
     - the local llama-server model (report_model.py, kept as a proof of concept)
       reads the brief (report_brief.py) and answers in the report schema, which
       report_schema.validate checks before report_render.py writes the Markdown;
  3. if the model gives no usable answer, the report holds only the
     code-written sections (report_render.py on the brief);
  4. store it (sessions.report / report_status / report_info) and publish a
     `report` event so the dashboard reloads the session.

report_status: ok (all AI parts passed the checks), partial (some were dropped),
failed (no usable model answer: the report then holds only the code-written
sections, and report_info.ai_note says why). A report is always written; the
model only adds to it.

Model not reachable or still loading: the session waits and is retried at the
next notify or poll, for at most MODEL_WAIT seconds; then the report is written
without the AI parts. Only one model call runs at a time.

Engine (configured_engine): AEGIS_REPORT_ENGINE = bedrock | local | off; when it is
not set, bedrock if AEGIS_BEDROCK_MODEL is set, else local if AEGIS_REPORT_URL is
set, else off (reports hold only the code-written sections).
"""

import datetime
import logging
import os
import threading
import time

import db
import report_bedrock
import report_brief
import report_model
import report_render
import report_schema

log = logging.getLogger("aegis.report")
POLL_SECONDS = 10.0
INSIGHT_WAIT = 600.0        # seconds to wait for the insight worker
MODEL_WAIT = 1800.0         # seconds to keep retrying an unreachable report model
ENGINES = ("bedrock", "local", "off")


def configured_engine():
    chosen = (os.environ.get("AEGIS_REPORT_ENGINE") or "").strip().lower()
    if chosen in ENGINES:
        return chosen
    if chosen:
        log.warning("AEGIS_REPORT_ENGINE=%r is not one of %s: reports are off", chosen, ", ".join(ENGINES))
        return "off"
    if report_bedrock.MODEL:
        return "bedrock"
    return "local" if report_model.REPORT_URL else "off"


class ReportWorker:
    def __init__(self, conn, publish=None, url=None, generate=None, clock=time.monotonic,
                 insight_wait=INSIGHT_WAIT, model_wait=MODEL_WAIT, techniques=None, engine=None):
        self.conn = conn
        self.publish = publish
        self.engine = engine or configured_engine()
        self.url = None
        if self.engine == "bedrock":
            self.target = report_bedrock.describe()
            self.generate = generate or report_bedrock.generate
        elif self.engine == "local":
            self.url = report_model.REPORT_URL if url is None else (url or None)
            self.target = self.url
            self.generate = generate or report_model.generate
        else:
            self.target = None
            self.generate = generate or report_model.generate
        self.clock = clock
        self.insight_wait = insight_wait
        self.model_wait = model_wait
        self.techniques = techniques if techniques is not None else report_schema.load_techniques()
        self._first_seen = {}       # sid -> clock() when the worker first saw it waiting
        self._model_down = {}       # sid -> clock() of the first "model unavailable"
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        if not self.techniques:
            log.warning("backend/attack_techniques.json missing: every technique will be dropped "
                        "(run tools/fetch_attack.py)")

    def notify(self):
        """Called after session_end is stored. Never blocks."""
        self._wake.set()

    def start(self):
        log.info("report worker started; engine %s, report model: %s", self.engine, self.target or "none")
        self._thread = threading.Thread(target=self._run, name="report-worker", daemon=True)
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
                log.exception("report worker loop failed")
            self._wake.wait(POLL_SECONDS)
            self._wake.clear()

    def run_once(self):
        """Try every session waiting for a report once. Returns how many were written."""
        done = 0
        for sid in db.sessions_needing_report(self.conn):
            if self._stop.is_set():
                break
            try:
                done += self._try(sid)
            except Exception:
                log.exception("report failed for %s", sid)
                self._store(sid, None, None, None, "the report could not be built (see the backend log)",
                            {}, crashed=True)
                done += 1
        return done

    def _try(self, sid):
        now = self.clock()
        first = self._first_seen.setdefault(sid, now)
        if db.unanalyzed_count(self.conn, sid) and now - first < self.insight_wait:
            return 0                                        # insights still coming
        session = db.get_session(self.conn, sid)
        if session is None:
            return 0
        brief = report_model.fit_brief(session)
        result, info, note = None, {}, None
        if not self.target:
            note = {"bedrock": "no Bedrock model is configured (AEGIS_BEDROCK_MODEL is not set).",
                    "local": "no report model is configured (AEGIS_REPORT_URL is not set)."
                    }.get(self.engine, "no report model is configured.")
        else:
            try:
                if self.engine == "bedrock":            # Claude reads the whole session, writes the report
                    written, info = self.generate(session)
                else:                                    # local model: brief in, checked JSON out
                    answer, info = self.generate(brief["text"], url=self.url)
            except report_model.ModelUnavailable as e:
                down = self._model_down.setdefault(sid, now)
                if now - down < self.model_wait:
                    if down == now:
                        log.warning("report model unavailable, %s waits: %s", sid, e)
                    return 0
                note = "the report model was not reachable."
            except report_model.ModelError as e:
                log.warning("report model could not write %s: %s", sid, e)
                note = f"the report model gave no answer ({e})."
            else:
                if self.engine == "bedrock":
                    text, problems = report_bedrock.check_report(written, session, self.techniques)
                    result = {"status": "partial" if problems else "ok", "report": None,
                              "problems": problems, "markdown": text}
                else:
                    result = report_schema.validate(answer, brief, self.techniques)
                if result["status"] == "failed":
                    note = "the report model's answer was not valid JSON."
                    log.warning("report model answer for %s rejected: %s", sid, result["problems"])
                    result = None
        self._store(sid, session, brief, result, note, info)
        return 1

    def _store(self, sid, session, brief, result, note, info, crashed=False):
        status = result["status"] if result else "failed"
        generated = datetime.datetime.now().isoformat(timespec="seconds")
        if crashed:
            markdown = f"# Threat report\n\nNot available: {note}\n"
        elif result and result.get("markdown"):
            markdown = result["markdown"]                # written by Claude, defanged, not rewritten
        else:
            meta = {"generated_at": generated, "ai_note": note,
                    "model": info.get("model") if info else None}
            markdown = report_render.render(session, brief, result, meta, self.techniques)
        record = {"generated_at": generated, "engine": self.engine, "model_url": self.url, "ai_note": note,
                  "prompt_version": report_model.PROMPT_VERSION,
                  "problems": (result or {}).get("problems", []), **(info or {})}
        db.save_report(self.conn, sid, status, markdown, record)
        self._first_seen.pop(sid, None)
        self._model_down.pop(sid, None)
        log.info("report for %s: %s%s", sid, status,
                 f" ({len(record['problems'])} problem(s): {'; '.join(record['problems'][:5])})"
                 if record["problems"] else "")
        if self.publish:
            try:
                self.publish({"type": "report", "session_id": sid, "status": status})
            except Exception:
                log.exception("could not publish report for %s", sid)
