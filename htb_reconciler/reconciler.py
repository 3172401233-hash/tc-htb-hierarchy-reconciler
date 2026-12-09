"""Transactional HTB reconciliation and fast rollback."""

from __future__ import annotations

import json
import logging
import os
import signal
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import AuditReport, _selector_blocks, audit_generation, find_dangling_filters
from .compiler import (
    GenerationPlan,
    TcStep,
    build_generation_plan,
    build_root_fallback_steps,
    choose_generation_major,
)
from .model import PolicySpec, ReconcileError, sanitize_generation_id
from .store import StateStore
from .tc import CommandResult, TcBackend, TopologySnapshot

LOGGER = logging.getLogger("htb_reconciler")


class FaultInjected(ReconcileError):
    """A deterministic test fault at a named protocol point."""

    def __init__(self, point: str):
        self.point = point
        super().__init__(f"injected fault at {point}")


@dataclass
class FaultPolicy:
    point: Optional[str] = None
    mode: str = "exception"

    def hit(self, point: str) -> None:
        if not self.point or self.point != point:
            return
        if self.mode == "kill":
            LOGGER.error("fault injection %s: sending SIGKILL", point)
            os.kill(os.getpid(), signal.SIGKILL)
        raise FaultInjected(point)


@dataclass
class ApplyResult:
    ok: bool
    spec_version: str
    fingerprint: str
    generation_id: Optional[str] = None
    major: Optional[int] = None
    selector_pref: Optional[int] = None
    elapsed_ms: float = 0.0
    commands_executed: int = 0
    reused: bool = False
    rolled_back: bool = False
    rollback_elapsed_ms: Optional[float] = None
    audit: Optional[Dict[str, Any]] = None
    recovery_mode: Optional[str] = None
    error: Optional[str] = None
    state_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RollbackResult:
    ok: bool
    mode: str
    from_generation_id: Optional[str]
    to_generation_id: Optional[str]
    gate: Optional[str]
    elapsed_ms: float
    audit: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class Reconciler:
    """Apply versioned HTB trees with generation indirection."""

    def __init__(
        self,
        backend: TcBackend,
        store: StateStore,
        fault: Optional[FaultPolicy] = None,
        logger: Optional[logging.Logger] = None,
    ):
        self.backend = backend
        self.store = store
        self.fault = fault or FaultPolicy()
        self.logger = logger or LOGGER

    # ------------------------------------------------------------------ public

    def apply(self, spec: PolicySpec, *, rollback_on_failure: bool = True) -> ApplyResult:
        started = time.monotonic()
        with self.store.lock():
            return self._apply_locked(spec, started, rollback_on_failure)

    def rollback(self, *, generation_id: Optional[str] = None) -> RollbackResult:
        started = time.monotonic()
        with self.store.lock():
            state = self.store.load()
            target_id = generation_id or state.get("rollback_generation_id")
            if not target_id:
                return RollbackResult(
                    ok=False,
                    mode="rollback",
                    from_generation_id=state.get("active_generation_id"),
                    to_generation_id=None,
                    gate=None,
                    elapsed_ms=(time.monotonic() - started) * 1000,
                    error="no rollback generation is recorded",
                )
            return self._rollback_locked(state, target_id, mode="explicit-rollback", started=started)

    def recover(self, config: Optional[str | Path] = None, *, mode: str = "auto") -> ApplyResult:
        started = time.monotonic()
        with self.store.lock():
            state = self.store.load()
            spec: Optional[PolicySpec] = None
            if config is not None:
                spec = config if isinstance(config, PolicySpec) else self.store.load_spec_file(config)

            if spec is not None:
                transaction = state.get("transaction")
                if transaction and transaction.get("target_fingerprint") != spec.fingerprint():
                    base_id = transaction.get("base_generation_id")
                    if base_id and state.get("generations", {}).get(base_id):
                        self._rollback_locked(
                            state, base_id, mode="recovery-superseded", started=time.monotonic()
                        )
                    state["transaction"] = None
                    self.store.save(state)
                return self._apply_locked(spec, started, True, recovery_mode="config-recover")

            transaction = state.get("transaction")
            if not transaction:
                return self._healthy_state_result(state, started)

            target_id = transaction.get("target_generation_id")
            target = state.get("generations", {}).get(target_id) if target_id else None
            if not target:
                state["transaction"] = None
                self.store.save(state)
                return self._healthy_state_result(state, started)

            snapshot = self.backend.snapshot(state.get("interface") or target.get("interface"))
            effective = self._effective_selector(snapshot, state.get("root_handle", "1:"))
            if effective and effective.flowid == target.get("gate_classid"):
                target_spec = self._load_record_spec(target)
                if target_spec is not None:
                    plan = self._plan_for_record(target_spec, target)
                    report = audit_generation(target_spec, snapshot, plan, expect_active=True)
                    if report.ok:
                        self._commit_generation(state, target, target_spec, transaction, report)
                        self.store.save(state)
                        self.store.append_journal({"type": "recovery-committed", "generation": target_id})
                        return ApplyResult(
                            ok=True,
                            spec_version=target_spec.version,
                            fingerprint=target_spec.fingerprint(),
                            generation_id=target_id,
                            major=target.get("major"),
                            selector_pref=target.get("selector_pref"),
                            elapsed_ms=(time.monotonic() - started) * 1000,
                            audit=report.to_dict(),
                            recovery_mode="crash-forward",
                            state_path=str(self.store.state_path),
                        )
                if mode == "forward":
                    target_spec = self._load_record_spec(target)
                    if target_spec is not None:
                        return self._apply_locked(target_spec, started, True, recovery_mode="crash-resume")

            base_id = transaction.get("base_generation_id")
            if mode == "forward" and target.get("spec_path"):
                target_spec = self._load_record_spec(target)
                if target_spec is not None:
                    return self._apply_locked(target_spec, started, True, recovery_mode="crash-resume")
            if base_id and state.get("generations", {}).get(base_id):
                rb = self._rollback_locked(
                    state, base_id, mode="crash-rollback", started=started
                )
                return ApplyResult(
                    ok=rb.ok,
                    spec_version=state.get("committed_version") or "unknown",
                    fingerprint=state.get("committed_fingerprint") or "",
                    generation_id=base_id,
                    elapsed_ms=(time.monotonic() - started) * 1000,
                    rolled_back=True,
                    rollback_elapsed_ms=rb.elapsed_ms,
                    audit=rb.audit,
                    recovery_mode="crash-rollback",
                    error=rb.error,
                    state_path=str(self.store.state_path),
                )
            state["transaction"] = None
            self.store.save(state)
            return ApplyResult(
                ok=False,
                spec_version="unknown",
                fingerprint="",
                elapsed_ms=(time.monotonic() - started) * 1000,
                error="interrupted transaction has no recoverable base generation",
                state_path=str(self.store.state_path),
            )

    def status(self, spec: Optional[PolicySpec] = None) -> Dict[str, Any]:
        state = self.store.load()
        interface = (spec.interface if spec else state.get("interface")) or "lo"
        snapshot = self.backend.snapshot(interface)
        result: Dict[str, Any] = {
            "state_path": str(self.store.state_path),
            "interface": interface,
            "committed_version": state.get("committed_version"),
            "committed_fingerprint": state.get("committed_fingerprint"),
            "active_generation_id": state.get("active_generation_id"),
            "rollback_generation_id": state.get("rollback_generation_id"),
            "transaction": state.get("transaction"),
            "generations": state.get("generations", {}),
            "dangling_filters": find_dangling_filters(snapshot),
        }
        active_id = state.get("active_generation_id")
        active = state.get("generations", {}).get(active_id) if active_id else None
        if spec is not None and active is not None and active.get("fingerprint") == spec.fingerprint():
            plan = self._plan_for_record(spec, active)
            result["audit"] = audit_generation(spec, snapshot, plan, expect_active=True).to_dict()
        elif active is not None:
            active_spec = self._load_record_spec(active)
            if active_spec is not None:
                plan = self._plan_for_record(active_spec, active)
                result["audit"] = audit_generation(active_spec, snapshot, plan, expect_active=True).to_dict()
        else:
            result["audit"] = None
        return result

    # ------------------------------------------------------------- apply core

    def _apply_locked(
        self,
        spec: PolicySpec,
        started: float,
        rollback_on_failure: bool,
        *,
        recovery_mode: Optional[str] = None,
    ) -> ApplyResult:
        commands = 0
        rollback_ms: Optional[float] = None
        try:
            spec_path = self.store.save_spec(spec)
            state = self.store.load()
            state["interface"] = spec.interface
            state["root_handle"] = spec.root_handle

            if (
                not recovery_mode
                and state.get("committed_fingerprint") == spec.fingerprint()
                and state.get("active_generation_id")
            ):
                active = state["generations"].get(state["active_generation_id"])
                if active:
                    snapshot = self.backend.snapshot(spec.interface)
                    plan = self._plan_for_record(spec, active)
                    report = audit_generation(spec, snapshot, plan, expect_active=True)
                    if report.ok:
                        self.store.add_event(
                            state,
                            {"type": "apply-noop", "version": spec.version, "generation": active["id"]},
                        )
                        self.store.save(state)
                        return ApplyResult(
                            ok=True,
                            spec_version=spec.version,
                            fingerprint=spec.fingerprint(),
                            generation_id=active["id"],
                            major=active.get("major"),
                            selector_pref=active.get("selector_pref"),
                            elapsed_ms=(time.monotonic() - started) * 1000,
                            reused=True,
                            audit=report.to_dict(),
                            state_path=str(self.store.state_path),
                        )

            existing_tx = state.get("transaction")
            resuming = bool(existing_tx and existing_tx.get("target_fingerprint") == spec.fingerprint())
            if resuming:
                transaction = existing_tx
                target = state["generations"][transaction["target_generation_id"]]
                major = int(target["major"])
                selector_pref = int(transaction.get("selector_pref") or target.get("selector_pref"))
                plan = build_generation_plan(
                    spec, major, selector_pref, generation_id=target["id"]
                )
                base_id = transaction.get("base_generation_id")
            else:
                snapshot = self.backend.snapshot(spec.interface)
                base_id = state.get("active_generation_id")
                used_majors = [int(item.get("major", 0)) for item in state.get("generations", {}).values()]
                major = choose_generation_major(
                    [item.get("handle", "") for item in snapshot.qdiscs], used_majors
                )
                base = state.get("generations", {}).get(base_id) if base_id else None
                if base and base.get("selector_pref") is not None:
                    selector_pref = max(1, int(base["selector_pref"]) - 1)
                else:
                    selector_pref = int(spec.selector_pref_start)
                generation_id = sanitize_generation_id(spec.version, major)
                plan = build_generation_plan(
                    spec, major, selector_pref, generation_id=generation_id
                )
                target = {
                    "id": generation_id,
                    "version": spec.version,
                    "fingerprint": spec.fingerprint(),
                    "spec_path": str(spec_path),
                    "major": major,
                    "selector_pref": selector_pref,
                    "gate_classid": plan.gate_classid,
                    "qdisc_handle": plan.qdisc_handle,
                    "class_minors": plan.class_minors,
                    "status": "planned",
                    "created_at": time.time(),
                }
                state["generations"][generation_id] = target
                transaction = {
                    "id": f"tx-{int(time.time() * 1000)}-{major}",
                    "target_version": spec.version,
                    "target_fingerprint": spec.fingerprint(),
                    "target_generation_id": generation_id,
                    "base_generation_id": base_id,
                    "selector_pref": selector_pref,
                    "phase": "planned",
                    "started_at": time.time(),
                    "fault_point": self.fault.point,
                }
                state["transaction"] = transaction
                self.store.save(state)
                self.store.append_journal(
                    {
                        "type": "transaction-started",
                        "tx": transaction["id"],
                        "version": spec.version,
                        "generation": generation_id,
                        "major": major,
                    }
                )

            for step in build_root_fallback_steps(spec):
                self._execute_step(step)
                commands += 1

            for step in plan.install_steps:
                self._execute_step(step)
                commands += 1

            self.fault.hit("after-install")
            transaction["phase"] = "tree-installed"
            transaction["installed_at"] = time.time()
            self.store.save(state)

            snapshot = self.backend.snapshot(spec.interface)
            pre_report = audit_generation(spec, snapshot, plan, expect_active=False)
            if not pre_report.ok:
                raise ReconcileError(
                    "pre-cutover audit failed: " + "; ".join(pre_report.violations[:8])
                )

            self._write_tc_backup(spec, f"pre-cutover-{plan.generation_id}")

            self.fault.hit("cutover")
            if plan.selector_step is None:
                raise ReconcileError("compiled plan is missing cutover selector")
            self._execute_step(plan.selector_step)
            commands += 1
            transaction["phase"] = "cut-over"
            transaction["cutover_at"] = time.time()
            self.store.save(state)
            self.store.append_journal(
                {
                    "type": "cutover",
                    "tx": transaction["id"],
                    "generation": plan.generation_id,
                    "selector_pref": plan.selector_pref,
                    "gate": plan.gate_classid,
                }
            )

            self.fault.hit("after-cutover")
            if spec.transition_drain_seconds:
                time.sleep(min(float(spec.transition_drain_seconds), 0.25))

            snapshot = self.backend.snapshot(spec.interface)
            report = audit_generation(spec, snapshot, plan, expect_active=True)
            if not report.ok:
                raise ReconcileError(
                    "post-cutover audit failed: " + "; ".join(report.violations[:8])
                )

            transaction["phase"] = "verified"
            transaction["verified_at"] = time.time()
            self.store.save(state)

            self._commit_generation(state, target, spec, transaction, report)
            keep = {target["id"]}
            if base_id:
                keep.add(base_id)
            self._garbage_collect(state, keep=keep)
            self.store.save(state)
            self.store.append_journal(
                {
                    "type": "committed",
                    "version": spec.version,
                    "generation": target["id"],
                    "elapsed_ms": (time.monotonic() - started) * 1000,
                }
            )
            self.logger.info(
                "HTB generation %s active for %s (%.1fms)",
                target["id"], spec.interface, (time.monotonic() - started) * 1000,
            )
            return ApplyResult(
                ok=True,
                spec_version=spec.version,
                fingerprint=spec.fingerprint(),
                generation_id=target["id"],
                major=target.get("major"),
                selector_pref=target.get("selector_pref"),
                elapsed_ms=(time.monotonic() - started) * 1000,
                commands_executed=commands,
                audit=report.to_dict(),
                recovery_mode=recovery_mode,
                state_path=str(self.store.state_path),
            )
        except Exception as exc:  # operational failure -> safe rollback result
            self.logger.exception("HTB apply failed")
            rollback_performed = False
            rollback_audit: Optional[Dict[str, Any]] = None
            if rollback_on_failure:
                try:
                    state = self.store.load()
                    tx = state.get("transaction") or locals().get("transaction")
                    base_id = (tx or {}).get("base_generation_id") if isinstance(tx, dict) else None
                    if base_id and state.get("generations", {}).get(base_id):
                        rb_started = time.monotonic()
                        rb = self._rollback_locked(
                            state, base_id, mode="apply-failure", started=rb_started
                        )
                        rollback_ms = rb.elapsed_ms
                        rollback_performed = rb.ok
                        rollback_audit = rb.audit
                    else:
                        state["transaction"] = None
                        self.store.save(state)
                except Exception as rollback_exc:  # pragma: no cover - defensive
                    self.logger.error("rollback failed: %s", rollback_exc)
            try:
                state = self.store.load()
                state["last_apply"] = {
                    "ok": False,
                    "version": spec.version,
                    "error": str(exc),
                    "rolled_back": rollback_performed,
                    "rollback_elapsed_ms": rollback_ms,
                    "at": time.time(),
                }
                state["transaction"] = None if rollback_performed else state.get("transaction")
                self.store.save(state)
                self.store.append_journal(
                    {
                        "type": "apply-failed",
                        "version": spec.version,
                        "error": str(exc),
                        "rolled_back": rollback_performed,
                        "rollback_elapsed_ms": rollback_ms,
                    }
                )
            except Exception:
                pass
            return ApplyResult(
                ok=False,
                spec_version=spec.version,
                fingerprint=spec.fingerprint(),
                elapsed_ms=(time.monotonic() - started) * 1000,
                commands_executed=commands,
                rolled_back=rollback_performed,
                rollback_elapsed_ms=rollback_ms,
                audit=rollback_audit,
                error=f"{type(exc).__name__}: {exc}",
                state_path=str(self.store.state_path),
            )

    # --------------------------------------------------------------- rollback

    def _rollback_locked(
        self,
        state: Dict[str, Any],
        target_id: str,
        *,
        mode: str,
        started: float,
    ) -> RollbackResult:
        target = state.get("generations", {}).get(target_id)
        current_id = state.get("active_generation_id")
        if not target:
            return RollbackResult(
                ok=False,
                mode=mode,
                from_generation_id=current_id,
                to_generation_id=target_id,
                gate=None,
                elapsed_ms=(time.monotonic() - started) * 1000,
                error=f"unknown generation {target_id}",
            )
        interface = state.get("interface") or target.get("interface")
        root_handle = state.get("root_handle") or "1:"
        snapshot = self.backend.snapshot(interface)
        selectors = _selector_blocks(snapshot, root_handle)
        effective = min(selectors, key=lambda block: int(block.pref or 65535)) if selectors else None
        target_gate = target["gate_classid"]

        if not (effective and effective.flowid == target_gate):
            target_has_selector = any(
                block.pref == target.get("selector_pref") and block.flowid == target_gate
                for block in selectors
            )
            if target_has_selector:
                # Delete every selector that is not the target.  The retained
                # target rule is already present and becomes effective immediately.
                for block in selectors:
                    if block.flowid == target_gate:
                        continue
                    self.backend.tc(
                        [
                            "filter", "del", "dev", interface,
                            "parent", root_handle,
                            "protocol", block.protocol or "all",
                            "pref", str(block.pref), block.kind,
                        ],
                        check=False,
                    )
            else:
                new_pref = self._next_selector_pref(state, selectors)
                self.backend.tc(
                    [
                        "filter", "add", "dev", interface,
                        "parent", root_handle,
                        "protocol", "all",
                        "pref", str(new_pref),
                        "matchall",
                        "flowid", target_gate,
                    ]
                )
                target["selector_pref"] = new_pref

            snapshot = self.backend.snapshot(interface)
            selectors = _selector_blocks(snapshot, root_handle)
            effective = min(selectors, key=lambda block: int(block.pref or 65535)) if selectors else None
            if not (effective and effective.flowid == target_gate):
                new_pref = self._next_selector_pref(state, selectors)
                self.backend.tc(
                    [
                        "filter", "add", "dev", interface,
                        "parent", root_handle,
                        "protocol", "all",
                        "pref", str(new_pref), "matchall", "flowid", target_gate,
                    ]
                )
                target["selector_pref"] = new_pref
                snapshot = self.backend.snapshot(interface)
                selectors = _selector_blocks(snapshot, root_handle)
                effective = min(selectors, key=lambda block: int(block.pref or 65535)) if selectors else None

        audit_dict: Optional[Dict[str, Any]] = None
        target_spec = self._load_record_spec(target)
        if target_spec is not None and effective and effective.flowid == target_gate:
            plan = self._plan_for_record(target_spec, target)
            report = audit_generation(target_spec, snapshot, plan, expect_active=True)
            audit_dict = report.to_dict()
            if not report.ok:
                return RollbackResult(
                    ok=False,
                    mode=mode,
                    from_generation_id=current_id,
                    to_generation_id=target_id,
                    gate=target_gate,
                    elapsed_ms=(time.monotonic() - started) * 1000,
                    audit=audit_dict,
                    error="rollback target audit failed: " + "; ".join(report.violations[:5]),
                )

        previous_active = state.get("active_generation_id")
        state["active_generation_id"] = target_id
        state["rollback_generation_id"] = previous_active if previous_active and previous_active != target_id else state.get("rollback_generation_id")
        state["committed_version"] = target.get("version") or state.get("committed_version")
        state["committed_fingerprint"] = target.get("fingerprint") or state.get("committed_fingerprint")
        state["committed_spec_path"] = target.get("spec_path") or state.get("committed_spec_path")
        target["status"] = "active"
        if previous_active and previous_active in state.get("generations", {}):
            state["generations"][previous_active]["status"] = "retained"
        state["last_rollback"] = {
            "mode": mode,
            "from": previous_active,
            "to": target_id,
            "elapsed_ms": (time.monotonic() - started) * 1000,
            "at": time.time(),
        }
        self.store.save(state)
        self.store.append_journal(
            {
                "type": "rollback",
                "mode": mode,
                "from": previous_active,
                "to": target_id,
                "elapsed_ms": (time.monotonic() - started) * 1000,
            }
        )
        elapsed = (time.monotonic() - started) * 1000
        self.logger.warning("rollback %s -> %s in %.1fms", previous_active, target_id, elapsed)
        return RollbackResult(
            ok=bool(effective and effective.flowid == target_gate),
            mode=mode,
            from_generation_id=previous_active,
            to_generation_id=target_id,
            gate=target_gate,
            elapsed_ms=elapsed,
            audit=audit_dict,
        )

    # ------------------------------------------------------------- internals

    def _execute_step(self, step: TcStep) -> Optional[CommandResult]:
        self.fault.hit(step.phase)
        result = self.backend.tc(step.args, check=not step.ignore_failure)
        if not result.ok and not step.ignore_failure:
            raise ReconcileError(
                f"step {step.phase} failed: {' '.join(step.args)}: {result.stderr.strip() or result.stdout.strip()}"
            )
        return result

    def _commit_generation(
        self,
        state: Dict[str, Any],
        target: Dict[str, Any],
        spec: PolicySpec,
        transaction: Dict[str, Any],
        report: AuditReport,
    ) -> None:
        base_id = transaction.get("base_generation_id")
        target["status"] = "active"
        target["committed_at"] = time.time()
        target["audit_ok"] = report.ok
        state["committed_version"] = spec.version
        state["committed_fingerprint"] = spec.fingerprint()
        state["committed_spec_path"] = target.get("spec_path")
        state["active_generation_id"] = target["id"]
        state["rollback_generation_id"] = base_id
        if base_id and base_id in state.get("generations", {}):
            state["generations"][base_id]["status"] = "retained"
        transaction["phase"] = "committed"
        transaction["committed_at"] = time.time()
        state["transaction"] = None
        state["last_apply"] = {
            "ok": True,
            "version": spec.version,
            "generation": target["id"],
            "elapsed_ms": transaction.get("elapsed_ms"),
            "at": time.time(),
        }

    def _garbage_collect(self, state: Dict[str, Any], *, keep: set[str]) -> None:
        for generation_id, record in list(state.get("generations", {}).items()):
            if generation_id in keep:
                continue
            try:
                self._delete_generation_record(state, record)
                state["generations"].pop(generation_id, None)
                self.store.append_journal({"type": "generation-deleted", "generation": generation_id})
            except Exception as exc:  # GC is best effort and cannot block commit
                record["delete_error"] = str(exc)
                self.logger.warning("failed to garbage collect %s: %s", generation_id, exc)

    def _delete_generation_record(self, state: Dict[str, Any], record: Dict[str, Any]) -> None:
        interface = state.get("interface") or record.get("interface")
        root_handle = state.get("root_handle") or "1:"
        selector_pref = record.get("selector_pref")
        if selector_pref is not None:
            self.backend.tc(
                [
                    "filter", "del", "dev", interface,
                    "parent", root_handle,
                    "protocol", "all", "pref", str(selector_pref), "matchall",
                ],
                check=False,
            )
        gate = record["gate_classid"]
        self.backend.tc(
            ["qdisc", "del", "dev", interface, "parent", gate], check=False
        )
        self.backend.tc(
            [
                "class", "del", "dev", interface,
                "parent", root_handle, "classid", gate,
            ],
            check=False,
        )

    def _write_tc_backup(self, spec: PolicySpec, name: str) -> None:
        try:
            parts = []
            for args in (
                ["-s", "qdisc", "show", "dev", spec.interface],
                ["-s", "class", "show", "dev", spec.interface],
                ["-s", "filter", "show", "dev", spec.interface],
            ):
                result = self.backend.tc(args, check=False)
                parts.append(f"$ tc {' '.join(args)}\n{result.stdout}\n{result.stderr}")
            self.store.write_backup(name, "\n".join(parts))
        except Exception:
            pass

    def _load_record_spec(self, record: Dict[str, Any]) -> Optional[PolicySpec]:
        path = record.get("spec_path")
        if not path:
            return None
        try:
            if Path(path).exists():
                return self.store.load_spec_file(path)
        except Exception as exc:
            self.logger.warning("cannot load spec for generation %s: %s", record.get("id"), exc)
        return None

    def _plan_for_record(self, spec: PolicySpec, record: Dict[str, Any]) -> GenerationPlan:
        return build_generation_plan(
            spec,
            int(record["major"]),
            int(record.get("selector_pref") or spec.selector_pref_start),
            generation_id=record["id"],
        )

    @staticmethod
    def _effective_selector(snapshot: TopologySnapshot, root_handle: str):
        selectors = _selector_blocks(snapshot, root_handle)
        if not selectors:
            return None
        return min(selectors, key=lambda block: int(block.pref or 65535))

    @staticmethod
    def _next_selector_pref(state: Dict[str, Any], selectors) -> int:
        prefs = [int(block.pref) for block in selectors if block.pref is not None]
        stored = state.get("next_selector_pref")
        if stored is not None:
            candidate = int(stored)
        elif prefs:
            candidate = min(prefs) - 1
        else:
            candidate = 60000
        candidate = max(1, min(65535, candidate))
        state["next_selector_pref"] = max(1, candidate - 1)
        return candidate

    def _healthy_state_result(self, state: Dict[str, Any], started: float) -> ApplyResult:
        active_id = state.get("active_generation_id")
        if not active_id:
            return ApplyResult(
                ok=False,
                spec_version=state.get("committed_version") or "unknown",
                fingerprint=state.get("committed_fingerprint") or "",
                elapsed_ms=(time.monotonic() - started) * 1000,
                error="no committed HTB generation",
                state_path=str(self.store.state_path),
            )
        active = state["generations"][active_id]
        spec = self._load_record_spec(active)
        audit_dict = None
        ok = True
        if spec is not None:
            snapshot = self.backend.snapshot(state.get("interface") or spec.interface)
            plan = self._plan_for_record(spec, active)
            report = audit_generation(spec, snapshot, plan, expect_active=True)
            audit_dict = report.to_dict()
            ok = report.ok
        return ApplyResult(
            ok=ok,
            spec_version=state.get("committed_version") or active.get("version", "unknown"),
            fingerprint=state.get("committed_fingerprint") or "",
            generation_id=active_id,
            major=active.get("major"),
            selector_pref=active.get("selector_pref"),
            elapsed_ms=(time.monotonic() - started) * 1000,
            audit=audit_dict,
            recovery_mode="healthy",
            state_path=str(self.store.state_path),
        )

