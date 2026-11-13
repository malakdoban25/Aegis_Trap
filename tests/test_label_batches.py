"""Labeling helper (tools/label_batches.py) and the labeling prompt file."""

import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import insight_schema  # noqa: E402
import label_batches as lb  # noqa: E402

PROMPT_FILE = os.path.join(ROOT, "insight_data", "LABELING_PROMPT.md")


class PromptFile(unittest.TestCase):
    def setUp(self):
        with open(PROMPT_FILE, encoding="utf-8") as f:
            self.text = f.read()

    def test_system_prompt_is_verbatim(self):
        self.assertIn(insight_schema.SYSTEM_PROMPT, self.text)
        self.assertIn(f"`SYSTEM_PROMPT` v{insight_schema.PROMPT_VERSION}", self.text)

    # stage/danger of every worked example, checked by hand against SYSTEM_PROMPT v2
    # and the tie-break rules (CLAUDE.md); a change here is a labeling-policy change.
    EXPECTED = {
        "ex-1": ("discovery", "low"), "ex-2": ("credential-access", "high"),
        "ex-3": ("stealth", "medium"), "ex-4": ("stealth", "high"),
        "ex-5": ("defense-impairment", "critical"), "ex-6": ("execution", "critical"),
        "ex-7": ("persistence", "critical"), "ex-8": ("none", "low"),
        "ex-9": ("exfiltration", "high"), "ex-10": ("command-and-control", "critical"),
        "ex-11": ("lateral-movement", "high"), "ex-12": ("discovery", "medium"),
        "ex-13": ("privilege-escalation", "low"), "ex-14": ("impact", "critical"),
        "ex-15": ("impact", "medium"), "ex-16": ("defense-impairment", "critical"),
        "ex-17": ("none", "low"),
    }

    def test_examples_pass_the_schema_and_policy(self):
        lines = [ln for ln in self.text.splitlines() if ln.startswith('{"id":"ex-')]
        inputs = [json.loads(ln) for ln in lines if '"command"' in ln]
        outputs = [json.loads(ln) for ln in lines if '"intent"' in ln]
        self.assertEqual([i["id"] for i in inputs], [o["id"] for o in outputs])
        self.assertEqual(lines, [ln for pair in zip(
            [ln for ln in lines if '"command"' in ln], [ln for ln in lines if '"intent"' in ln]) for ln in pair])
        self.assertEqual([o["id"] for o in outputs], list(self.EXPECTED))
        for obj in outputs:
            cid = obj.pop("id")
            label = insight_schema.validate(obj)
            self.assertIsNotNone(label, cid)
            self.assertEqual((label["stage"], label["danger"]), self.EXPECTED[cid], cid)
            for text in (label["intent"], label["effect"]):   # rule 4: no IPs/URLs in the sentences
                self.assertNotRegex(text, r"\d+\.\d+\.\d+\.\d+|://|\.example", cid)
        for i in inputs:   # documentation addresses only (RFC 5737, .example)
            for ip in __import__("re").findall(r"\b\d+\.\d+\.\d+\.\d+", i["command"]):
                self.assertRegex(ip, r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.", i["id"])


CMDS = [{"id": f"cmd-{i}", "command": f"c{i}", "family": "b" if i % 2 else "a"} for i in range(5)]
LABEL = '{"id":"%s","intent":"Do x.","effect":"Does x.","stage":"discovery","danger":"low"}'


class Batches(unittest.TestCase):
    def test_grouped_by_family_and_skip_done(self):
        batches = lb.make_batches(CMDS, done={"cmd-0"}, size=3)
        self.assertEqual([[b["id"] for b in batch] for batch in batches],
                         [["cmd-2", "cmd-4", "cmd-1"], ["cmd-3"]])
        self.assertEqual(set(batches[0][0]), {"id", "command"})

    def test_reply_parsing_and_check(self):
        batch = [{"id": "cmd-1", "command": "x"}, {"id": "cmd-2", "command": "y"}, {"id": "cmd-3", "command": "z"}]
        reply = "```json\n" + LABEL % "cmd-1" + "\n" + LABEL % "cmd-1" + "\n" \
                + '{"id":"cmd-2","effect":"e.","intent":"i.","stage":"discovery","danger":"low"}\n' \
                + LABEL % "cmd-9" + "\nnot json\n```\nEND batch 01: 3 entries"
        labels, errors = lb.parse_reply(reply)
        self.assertEqual(len(errors), 1)                 # "not json"
        valid, problems = lb.check_batch(batch, labels)
        self.assertEqual(list(valid), ["cmd-1"])
        text = "\n".join(problems)
        self.assertIn("cmd-1: labeled twice", text)
        self.assertIn("cmd-2: fails the schema", text)   # wrong key order
        self.assertIn("cmd-9: not in this batch", text)
        self.assertIn("cmd-3: missing", text)

    def test_review_file(self):
        batch = [{"id": "cmd-1", "command": "x"}, {"id": "cmd-2", "command": "y"}]
        good = {"intent": "Do x.", "effect": "Does x.", "stage": "discovery", "danger": "low"}
        out, errors = lb.check_review(batch, [
            {"id": "cmd-1", "review": "ok"},
            {"id": "cmd-2", "review": "fixed", "label": good, "note": "why"}])
        self.assertEqual(errors, [])
        self.assertEqual(out["cmd-2"], ("fixed", good, "why"))
        _out, errors = lb.check_review(batch, [
            {"id": "cmd-1", "review": "fixed", "label": dict(good, stage="recon"), "note": "x"}])
        self.assertIn("review cmd-1: a fix needs a schema-valid label and a note", errors)
        self.assertIn("review cmd-2: missing", errors)

    def test_make_appends_after_existing_batches(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            paths = {"BATCH_DIR": os.path.join(tmp, "b"), "LABEL_DIR": os.path.join(tmp, "l"),
                     "COMMANDS": os.path.join(tmp, "c.jsonl"), "LABELED": os.path.join(tmp, "x.jsonl")}
            with mock.patch.multiple(lb, **paths), mock.patch("builtins.print"):
                lb._write_jsonl(paths["COMMANDS"], CMDS)
                os.makedirs(paths["BATCH_DIR"])
                lb._write_jsonl(os.path.join(paths["BATCH_DIR"], "batch_07.jsonl"),
                                [{"id": "cmd-1", "command": "c1"}])
                lb._write_jsonl(paths["LABELED"], [{"id": "cmd-0"}])
                lb.cmd_make()
                self.assertEqual(lb._batches_on_disk(), ["batch_07.jsonl", "batch_08.jsonl"])
                new = lb._read_jsonl(os.path.join(paths["BATCH_DIR"], "batch_08.jsonl"))
                self.assertEqual([r["id"] for r in new], ["cmd-2", "cmd-4", "cmd-3"])
                lb.cmd_make()                       # nothing new: no extra file
                self.assertEqual(len(lb._batches_on_disk()), 2)

    def test_bad_enum_rejected(self):
        labels, _ = lb.parse_reply('{"id":"cmd-1","intent":"a.","effect":"b.","stage":"recon","danger":"low"}')
        valid, problems = lb.check_batch([{"id": "cmd-1", "command": "x"}], labels)
        self.assertEqual(valid, {})
        self.assertIn("fails the schema", problems[0])


if __name__ == "__main__":
    unittest.main()
