import unittest

from htb_reconciler.audit import audit_generation, find_dangling_filters
from htb_reconciler.compiler import choose_generation_major
from htb_reconciler.model import (
    PolicySpec,
    SpecValidationError,
    parse_burst_bytes,
    parse_rate_bits,
)
from htb_reconciler.tc import parse_class_stats, parse_filter_text
from tests.support import StubBackend, expected_snapshot, make_plan, make_spec


class ModelTests(unittest.TestCase):
    def test_rate_and_burst_units(self):
        self.assertEqual(parse_rate_bits("100mbit"), 100_000_000)
        self.assertEqual(parse_rate_bits("1gbit"), 1_000_000_000)
        self.assertEqual(parse_rate_bits("800kbit"), 800_000)
        self.assertEqual(parse_burst_bytes("64k"), 65536)
        self.assertEqual(parse_burst_bytes("64kbit"), 8192)
        self.assertEqual(parse_burst_bytes(1514), 1514)

    def test_invalid_ceil_and_duplicate_minor(self):
        with self.assertRaises(SpecValidationError):
            PolicySpec.from_dict(
                {
                    "version": "bad",
                    "interface": "ut0",
                    "classes": [
                        {"id": "a", "minor": 10, "rate": "10mbit", "ceil": "1mbit"},
                    ],
                }
            )
        with self.assertRaises(SpecValidationError):
            PolicySpec.from_dict(
                {
                    "version": "bad",
                    "interface": "ut0",
                    "classes": [
                        {"id": "a", "minor": 10, "rate": "10mbit"},
                        {"id": "b", "minor": 10, "rate": "10mbit"},
                    ],
                }
            )

    def test_choose_major_avoids_kernel_and_state(self):
        major = choose_generation_major(["1:", "10:", "11:"], [12])
        self.assertEqual(major, 13)


class CompilerAuditTests(unittest.TestCase):
    def test_plan_has_safe_order_and_resolved_filters(self):
        spec = make_spec()
        plan = make_plan(spec)
        all_args = [" ".join(step.args) for step in plan.all_steps()]
        joined = "\n".join(all_args)
        self.assertNotIn("qdisc del dev ut0 root", joined)
        self.assertIn("class replace dev ut0 parent 1: classid 1:10", joined)
        self.assertIn("qdisc add dev ut0 parent 1:10 handle 10: htb default 99", joined)
        self.assertIn("flowid 10:10", joined)
        self.assertIn("flowid 10:20", joined)
        self.assertIn("burst 1514", joined)
        self.assertIn("burst 2048", joined)
        self.assertEqual(plan.selector_step.args[-2:], ["flowid", "1:10"])

        snapshot = expected_snapshot(spec, plan, selector=True)
        report = audit_generation(spec, snapshot, plan, expect_active=True)
        self.assertTrue(report.ok, report.violations)
        self.assertEqual(find_dangling_filters(snapshot), [])

    def test_pre_cutover_audit_does_not_require_selector(self):
        spec = make_spec()
        plan = make_plan(spec)
        snapshot = expected_snapshot(spec, plan, selector=False)
        report = audit_generation(spec, snapshot, plan, expect_active=False)
        self.assertTrue(report.ok, report.violations)

    def test_dangling_filter_detected(self):
        spec = make_spec()
        plan = make_plan(spec)
        snapshot = expected_snapshot(spec, plan, selector=True)
        snapshot.filter_blocks[0].flowid = "10:999"
        dangling = find_dangling_filters(snapshot)
        self.assertTrue(any(item["target"] == "10:999" for item in dangling))

    def test_filter_and_class_text_parsers(self):
        text = """
filter protocol ip pref 10 u32 chain 0
filter protocol ip pref 10 u32 chain 0 fh 800::800 flowid 10:10 not_in_hw (rule hit 3)
  match 00002ee3/0000ffff at 20
class htb 10:10 parent 10: leaf 8002: prio 0 rate 100Mbit ceil 120Mbit
 Sent 123456 bytes 987 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 0b 0p requeues 0
"""
        blocks = parse_filter_text(text, default_parent="10:")
        detail = [block for block in blocks if block.flowid == "10:10"]
        self.assertTrue(detail)
        self.assertEqual(detail[0].rule_hits, 3)
        stats = parse_class_stats(text)
        self.assertEqual(stats["10:10"]["bytes"], 123456)
        self.assertEqual(stats["10:10"]["packets"], 987)
        self.assertEqual(stats["10:10"]["dropped"], 2)

    def test_stub_backend_records_cutover(self):
        spec = make_spec()
        backend = StubBackend(spec)
        self.assertFalse(backend.selector_installed)
        backend.tc(["filter", "add", "dev", "ut0", "parent", "1:", "pref", "60000", "matchall", "flowid", "1:10"])
        self.assertTrue(backend.selector_installed)


if __name__ == "__main__":
    unittest.main()
