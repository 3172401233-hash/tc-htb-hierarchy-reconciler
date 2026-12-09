import json
import tempfile
import unittest
from pathlib import Path

from htb_reconciler.reconciler import Reconciler
from htb_reconciler.store import StateStore
from tests.support import StubBackend, make_plan, make_spec


class ReconcilerStateTests(unittest.TestCase):
    def test_apply_commits_and_is_idempotent(self):
        spec = make_spec()
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(td)
            backend = StubBackend(spec)
            reconciler = Reconciler(backend, store)
            result = reconciler.apply(spec)
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.generation_id, "unit-v1-g10")
            self.assertTrue(result.audit["ok"])

            state = store.load()
            self.assertEqual(state["committed_version"], "unit-v1")
            self.assertEqual(state["active_generation_id"], "unit-v1-g10")
            self.assertIsNone(state["transaction"])
            self.assertTrue(Path(result.state_path).exists())

            second = reconciler.apply(spec)
            self.assertTrue(second.ok, second.error)
            self.assertTrue(second.reused)

            journal = list(store.read_journal())
            self.assertTrue(any(record.get("type") == "committed" for record in journal))

    def test_recover_completes_verified_cutover_after_kill(self):
        spec = make_spec(version="crash-v1")
        plan = make_plan(spec, major=10, pref=60000)
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(td)
            spec_path = store.save_spec(spec)
            state = store.load()
            state["interface"] = spec.interface
            state["root_handle"] = spec.root_handle
            generation_id = plan.generation_id
            state["generations"][generation_id] = {
                "id": generation_id,
                "version": spec.version,
                "fingerprint": spec.fingerprint(),
                "spec_path": str(spec_path),
                "major": plan.major,
                "selector_pref": plan.selector_pref,
                "gate_classid": plan.gate_classid,
                "qdisc_handle": plan.qdisc_handle,
                "status": "cut-over",
            }
            state["transaction"] = {
                "id": "tx-crash",
                "target_version": spec.version,
                "target_fingerprint": spec.fingerprint(),
                "target_generation_id": generation_id,
                "base_generation_id": None,
                "selector_pref": plan.selector_pref,
                "phase": "cut-over",
            }
            store.save(state)

            backend = StubBackend(spec, plan=plan, selector=True)
            result = Reconciler(backend, store).recover()
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.recovery_mode, "crash-forward")
            self.assertTrue(result.audit["ok"])

            recovered = store.load()
            self.assertEqual(recovered["active_generation_id"], generation_id)
            self.assertIsNone(recovered["transaction"])

    def test_state_atomic_json_is_valid(self):
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(td)
            state = store.load()
            state["committed_version"] = "x"
            store.save(state)
            self.assertEqual(json.loads(Path(td, "state.json").read_text())["committed_version"], "x")


if __name__ == "__main__":
    unittest.main()
