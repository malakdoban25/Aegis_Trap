"""
Build the threat report for one session from the command line.

    python tools/make_report.py <session_id>                  stored session (backend/aegis.db)
    python tools/make_report.py <session_id> --brief          print only what the model would read
    python tools/make_report.py --playbook miner_dropper      lab playbook replayed offline:
                                                              replies from state_manager, insights
                                                              from the gold labels (labeled.jsonl)
    ... --bedrock-model ID  ask Claude on Amazon Bedrock (an eu.anthropic.* profile; default:
                         AEGIS_BEDROCK_MODEL); needs AWS credentials (aws configure) and costs money
    ... --model URL      ask the local report model's llama-server (default: AEGIS_REPORT_URL)
    ... --save-answer F  also save the model's raw answer to F (to reuse with --stub)
    ... --stub FILE      use a saved model answer (JSON) instead of the model (layout checks)
    ... --stub auto      a trivial generated answer (one phase, no techniques)
    ... --out FILE       write the Markdown to FILE instead of printing it
    ... --db PATH        another database (default: AEGIS_DB_PATH or backend/aegis.db)

Without --bedrock-model/AEGIS_BEDROCK_MODEL, --model/AEGIS_REPORT_URL or --stub the AI
sections say "not available". AEGIS_REPORT_ENGINE=local|bedrock picks one when both are set.
Timing and token counts go to stderr. Nothing is written to the database.
"""

import argparse
import datetime
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import report_bedrock  # noqa: E402
import report_brief    # noqa: E402
import report_model    # noqa: E402
import report_render   # noqa: E402
import report_schema   # noqa: E402

LABELS = os.path.join(ROOT, "insight_data", "labeled.jsonl")
PLAYBOOK_START = datetime.datetime(2026, 12, 12, 10, 0, 0)
SECONDS_PER_COMMAND = 7


def _gold_labels():
    gold = {}
    with open(LABELS, encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            gold[row["command"]] = row["label"]
    return gold


def playbook_session(name):
    """A session dict shaped like db.get_session(), from a lab playbook replayed
    through the honeypot's state_manager (no SSH, nothing executed or fetched)."""
    sys.path.insert(0, os.path.join(ROOT, "Honeypot"))
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import db
    import insight_worker
    import state_manager as sm
    from lab_playbooks import PLAYBOOKS

    if name not in PLAYBOOKS:
        sys.exit(f"unknown playbook {name!r}; one of: {', '.join(PLAYBOOKS)}")
    pb = PLAYBOOKS[name]
    sm._log_unknown_command = lambda *a, **k: None      # keep the honeypot's logs clean
    sm._log_net_request = lambda *a, **k: None
    gold = _gold_labels()
    conn = db.connect(":memory:")
    vfs = sm.create_session_vfs()
    sentinels = (sm.PASSWORD_SENTINEL, sm.LINE_SENTINEL, sm.EXIT_SENTINEL, "\x00__HANG__\x00")
    t = PLAYBOOK_START
    auth = []
    for user, password in pb["credentials"]:
        auth.append({"timestamp": t.isoformat(), "username": user, "password": password,
                     "result": "REJECTED" if user == "root" else "ACCEPTED"})
        t += datetime.timedelta(seconds=2)
    start = t
    commands = []
    for cmd in pb["commands"]:
        if cmd in ("exit", "logout"):
            break
        t += datetime.timedelta(seconds=SECONDS_PER_COMMAND)
        out = sm.get_response(cmd, username="ubuntu", client_ip="127.0.0.1", client_port=50000, vfs=vfs)
        typed = None
        for _ in range(5):                       # answer password/line prompts like lab_attacker
            if sm.PASSWORD_SENTINEL not in out and sm.LINE_SENTINEL not in out:
                break
            typed = pb["password"]
            nxt = sm.answer_prompt(vfs, pb["password"])
            out = out + "\n" + (nxt or "")
        for s in sentinels:
            out = out.replace(s, "")
        label = gold.get(cmd)
        if label:
            record = insight_worker.build_record(cmd, conn, "gold-labels",
                                                 predict=lambda _c, lab=label: json.dumps(lab))
        else:
            record = insight_worker.build_record(cmd, conn, None)
        commands.append({"seq": len(commands) + 1, "timestamp": t.isoformat(), "command": cmd,
                         "response": out.strip("\n"), "typed_password": typed, "insight": record})
    end = t + datetime.timedelta(seconds=3)
    return {"session_id": f"lab-{name}", "src_ip": "127.0.0.1", "src_port": 50000,
            "username": "ubuntu", "mode": "shell", "start_time": start.isoformat(),
            "end_time": end.isoformat(), "duration_s": int((end - start).total_seconds()),
            "command_count": len(commands), "geo": {"status": "private"},
            "auth_attempts": auth, "commands": commands, "file_transfers": []}


def stored_session(sid, db_path):
    if db_path:
        os.environ["AEGIS_DB_PATH"] = db_path
    import db
    found = db.get_session(db.connect(), sid)
    if found is None:
        sys.exit(f"no session {sid!r} in {db.DB_PATH}")
    return found


def auto_stub(brief):
    seqs = sorted(brief["seqs"])
    if not seqs:
        return {}
    return {"summary": "Stub answer for a layout check.",
            "phases": [{"title": "Whole session", "first_seq": seqs[0], "last_seq": seqs[-1],
                        "story": "Stub story.", "kill_chain_phase": "reconnaissance", "techniques": []}],
            "intent_label": "unclear", "intent_explanation": "Stub.", "risk_explanation": "Stub.",
            "notes": [], "recommendations": []}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("session_id", nargs="?")
    ap.add_argument("--playbook")
    ap.add_argument("--db")
    ap.add_argument("--brief", action="store_true")
    ap.add_argument("--stub")
    ap.add_argument("--model")
    ap.add_argument("--bedrock-model")
    ap.add_argument("--save-answer")
    ap.add_argument("--n-predict", type=int)
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    if bool(args.session_id) == bool(args.playbook):
        ap.error("give a session_id or --playbook NAME")

    session = playbook_session(args.playbook) if args.playbook else stored_session(args.session_id, args.db)
    brief = report_model.fit_brief(session)
    if args.brief:
        text = brief["text"] + "\n"
    else:
        techniques = report_schema.load_techniques()
        text = None             # set when Claude on Bedrock wrote the whole report
        result, meta = None, {"generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
                              "ai_note": "no report model was used for this run."}
        if args.stub:
            if args.stub == "auto":
                answer = auto_stub(brief)
            else:
                with open(args.stub, encoding="utf-8") as f:
                    answer = f.read()
            result = report_schema.validate(answer, brief, techniques)
            meta.update(stub=True, model="stub: saved answer, layout check", ai_note=None)
        elif args.bedrock_model or args.model or report_bedrock.MODEL or report_model.REPORT_URL:
            engine = os.environ.get("AEGIS_REPORT_ENGINE", "").strip().lower()
            use_bedrock = bool(args.bedrock_model) or (
                not args.model and report_bedrock.MODEL and engine != "local")
            try:
                if use_bedrock:     # Claude reads the whole session JSON and writes the whole report
                    answer, info = report_bedrock.generate(session, model=args.bedrock_model)
                else:
                    answer, info = report_model.generate(brief["text"], url=args.model, n_predict=args.n_predict)
            except (report_model.ModelUnavailable, report_model.ModelError) as e:
                sys.exit(f"report model: {e}")
            print("model: " + json.dumps(info), file=sys.stderr)
            if args.save_answer:
                with open(args.save_answer, "w", encoding="utf-8", newline="\n") as f:
                    f.write(answer)
            if use_bedrock:
                text, problems = report_bedrock.check_report(answer, session, techniques)
                print(f"checks: {'partial' if problems else 'ok'}", file=sys.stderr)
                if problems:
                    print("checks flagged: " + "; ".join(problems), file=sys.stderr)
            else:
                result = report_schema.validate(answer, brief, techniques)
                print(f"checks: {result['status']}", file=sys.stderr)
                meta.update(model=info.get("model") or "report model", ai_note=None)
        if text is None:
            text = report_render.render(session, brief, result, meta, techniques)
            if result and result["problems"]:
                print("checks dropped: " + "; ".join(result["problems"]), file=sys.stderr)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
