import json
import unittest
from pathlib import Path

from htb_reconciler.compiler import build_generation_plan
from htb_reconciler.model import PolicySpec

ROOT = Path(__file__).resolve().parents[1]


class ExampleTests(unittest.TestCase):
    def test_example_policies_compile(self):
        for name in ("htb-policy-v1.json", "htb-policy-v2.json"):
            path = ROOT / "examples" / name
            data = json.loads(path.read_text(encoding="utf-8"))
            spec = PolicySpec.from_dict(data)
            plan = build_generation_plan(spec, 10, spec.selector_pref_start)
            self.assertTrue(plan.install_steps)
            self.assertIsNotNone(plan.selector_step)
            targets = {
                step.args[step.args.index("flowid") + 1]
                for step in plan.install_steps
                if "flowid" in step.args
            }
            for class_spec in spec.classes:
                if not class_spec.filters:
                    continue
                self.assertIn(plan.classid_for(class_spec.id), targets)


if __name__ == "__main__":
    unittest.main()
