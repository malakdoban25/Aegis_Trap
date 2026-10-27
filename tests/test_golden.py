"""Every known command must keep printing what tests/golden_outputs.json recorded.

After an intentional change, review `python tools/golden.py --diff`, then
regenerate with `python tools/golden.py --write`.
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import golden  # noqa: E402


class GoldenOutputs(unittest.TestCase):
    def test_outputs_unchanged(self):
        with open(golden.GOLDEN_PATH, encoding="utf-8") as f:
            stored = json.load(f)
        changed = golden.diff(stored, golden.run_all(sorted(stored)))
        self.assertEqual(changed, [], f"{len(changed)} commands changed output")


if __name__ == "__main__":
    unittest.main()
