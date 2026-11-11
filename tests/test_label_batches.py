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

    def test_examples_pass_the_schema(self):
        outs = [ln for ln in self.text.splitlines() if ln.startswith('{"id":"ex-') and '"intent"' in ln]
        self.assertEqual(len(outs), 8)
        for ln in outs:
            obj = json.loads(ln)
            obj.pop("id")
            self.assertIsNotNone(insight_schema.validate(obj), ln)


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

    def test_bad_enum_rejected(self):
        labels, _ = lb.parse_reply('{"id":"cmd-1","intent":"a.","effect":"b.","stage":"recon","danger":"low"}')
        valid, problems = lb.check_batch([{"id": "cmd-1", "command": "x"}], labels)
        self.assertEqual(valid, {})
        self.assertIn("fails the schema", problems[0])


if __name__ == "__main__":
    unittest.main()
