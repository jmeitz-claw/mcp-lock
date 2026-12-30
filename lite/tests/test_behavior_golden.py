"""Exact-output behavior snapshot (round 1). Regenerate only for intended changes."""
import json, os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import golden_compute  # noqa: E402

class BehaviorGoldenTests(unittest.TestCase):
    def test_exact_behavior_matches_golden(self):
        with open(os.path.join(HERE, "golden", "behavior_golden.json"), encoding="utf-8") as fh:
            golden = fh.read()
        actual = golden_compute.normalize(json.dumps(golden_compute.compute(), sort_keys=True, indent=1, ensure_ascii=True)) + "\n"
        self.assertEqual(json.loads(actual), json.loads(golden))
