"""Compare desired HTB configuration with real ``tc`` topology."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from .compiler import GenerationPlan
from .model import PolicySpec
from .tc import FilterBlock, TopologySnapshot


@dataclass
class AuditReport:
    ok: bool
    interface: str
    expected_version: Optional[str]
    generation_id: Optional[str]
    active_gate: Optional[str]
    effective_selector_pref: Optional[int]
    checks: List[Dict[str, Any]] = field(default_factory=list)
    violations: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def add_check(self, name: str, ok: bool, detail: Any = None) -> None:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            self.violations.append(f"{name}: {detail}")
            self.ok = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "interface": self.interface,
            "expected_version": self.expected_version,
            "generation_id": self.generation_id,
            "active_gate": self.active_gate,
            "effective_selector_pref": self.effective_selector_pref,
            "checks": self.checks,
            "violations": self.violations,
            "warnings": self.warnings,
        }


def find_dangling_filters(snapshot: TopologySnapshot) -> List[Dict[str, str]]:
    """Return filters whose ``flowid``/classid target no existing class."""

    class_ids = snapshot.class_ids()
    dangling: List[Dict[str, str]] = []
    seen: Set[tuple[str, str, str]] = set()
    for block in snapshot.filter_blocks:
        target = block.flowid
        if not target or target in class_ids:
            continue
        key = (block.parent, str(block.pref), target)
        if key in seen:
            continue
        seen.add(key)
        dangling.append(
            {
                "parent": block.parent,
                "pref": str(block.pref),
                "kind": block.kind,
                "target": target,
                "raw": block.raw,
            }
        )
    for item in snapshot.filters_json:
        options = item.get("options") or {}
        target = options.get("flowid") or options.get("classid")
        parent = str(item.get("parent", ""))
        if target and target not in class_ids:
            key = (parent, str(item.get("pref")), str(target))
            if key not in seen:
                seen.add(key)
                dangling.append(
                    {
                        "parent": parent,
                        "pref": str(item.get("pref")),
                        "kind": str(item.get("kind", "")),
                        "target": str(target),
                        "raw": "json-filter",
                    }
                )
    return dangling


def _selector_blocks(snapshot: TopologySnapshot, root_handle: str) -> List[FilterBlock]:
    return [
        block
        for block in snapshot.filter_blocks
        if block.kind == "matchall"
        and block.parent == root_handle
        and block.flowid
        and block.pref is not None
    ]


def _rates_match(actual_bytes_per_second: Any, expected_bits: int, tolerance: float = 0.01) -> bool:
    try:
        actual_bits = float(actual_bytes_per_second or 0) * 8.0
    except (TypeError, ValueError):
        return False
    if expected_bits <= 0:
        return False
    return abs(actual_bits - expected_bits) <= max(8.0, expected_bits * tolerance)


def audit_generation(
    spec: PolicySpec,
    snapshot: TopologySnapshot,
    plan: GenerationPlan,
    *,
    expect_active: bool = True,
) -> AuditReport:
    """Audit one compiled generation against the live kernel state."""

    report = AuditReport(
        ok=True,
        interface=spec.interface,
        expected_version=spec.version,
        generation_id=plan.generation_id,
        active_gate=plan.gate_classid if expect_active else None,
        effective_selector_pref=None,
    )

    root_qdisc = snapshot.qdisc(spec.root_handle)
    report.add_check(
        "stable-root-htb",
        bool(root_qdisc and root_qdisc.get("kind") == "htb"),
        root_qdisc or f"missing qdisc {spec.root_handle}",
    )

    fallback_id = f"{spec.root_major}:{spec.fallback_minor}"
    fallback_class = snapshot.get_class(fallback_id)
    report.add_check(
        "explicit-fallback-class",
        bool(fallback_class),
        fallback_id if fallback_class else f"missing class {fallback_id}",
    )
    if fallback_class:
        report.add_check(
            "fallback-rate",
            _rates_match(fallback_class.get("rate"), parse_safe(spec.fallback_rate)),
            {"actual_rate_bytes_s": fallback_class.get("rate"), "expected_bits": parse_safe(spec.fallback_rate)},
        )

    gate = snapshot.get_class(plan.gate_classid)
    report.add_check(
        "generation-gate-class",
        bool(gate),
        plan.gate_classid if gate else f"missing gate class {plan.gate_classid}",
    )
    inner_qdisc = snapshot.qdisc(plan.qdisc_handle)
    report.add_check(
        "inner-htb-qdisc",
        bool(inner_qdisc and inner_qdisc.get("kind") == "htb" and inner_qdisc.get("parent") == plan.gate_classid),
        inner_qdisc or f"missing qdisc {plan.qdisc_handle} parent {plan.gate_classid}",
    )

    for class_spec in spec.classes:
        class_id = plan.classid_for(class_spec.id)
        actual = snapshot.get_class(class_id)
        if not actual:
            report.add_check(f"class:{class_spec.id}:exists", False, class_id)
            continue
        report.add_check(
            f"class:{class_spec.id}:rate",
            _rates_match(actual.get("rate"), class_spec.rate_bits),
            {"classid": class_id, "actual_rate_bytes_s": actual.get("rate"), "expected_bits": class_spec.rate_bits},
        )
        report.add_check(
            f"class:{class_spec.id}:ceil",
            _rates_match(actual.get("ceil"), class_spec.ceil_bits),
            {"classid": class_id, "actual_ceil_bytes_s": actual.get("ceil"), "expected_bits": class_spec.ceil_bits},
        )
        expected_burst = class_spec.burst_bytes(spec.default_burst_bytes)
        expected_cburst = class_spec.cburst_bytes(spec.default_burst_bytes)
        actual_burst = int(actual.get("burst") or -1)
        actual_cburst = int(actual.get("cburst") or -1)
        burst_tolerance = max(8, int(expected_burst * 0.02))
        cburst_tolerance = max(8, int(expected_cburst * 0.02))
        report.add_check(
            f"class:{class_spec.id}:burst",
            abs(actual_burst - expected_burst) <= burst_tolerance
            and abs(actual_cburst - expected_cburst) <= cburst_tolerance
            and actual_burst <= expected_burst + max(64, burst_tolerance)
            and actual_cburst <= expected_cburst + max(64, cburst_tolerance),
            {
                "classid": class_id,
                "actual": {"burst": actual_burst, "cburst": actual_cburst},
                "expected": {"burst": expected_burst, "cburst": expected_cburst},
            },
        )

    expected_filter_keys: Set[tuple[int, str, str]] = set()
    global_index = 0
    for class_spec in spec.classes:
        for filt in class_spec.filters:
            pref = filt.effective_priority(global_index)
            target = plan.classid_for(filt.class_id)
            expected_filter_keys.add((pref, filt.kind, target))
            matches = [
                block
                for block in snapshot.filters_for_parent(plan.qdisc_handle)
                if block.pref == pref and block.kind == filt.kind and block.flowid == target
            ]
            report.add_check(
                f"filter:{filt.id}:target",
                bool(matches),
                {
                    "parent": plan.qdisc_handle,
                    "pref": pref,
                    "kind": filt.kind,
                    "target": target,
                    "blocks": [block.raw for block in matches[:3]],
                },
            )
            global_index += 1

    dangling = find_dangling_filters(snapshot)
    active_tree_dangling = [
        item
        for item in dangling
        if item["parent"].startswith(plan.major + ":") or item["target"].startswith(plan.major + ":")
    ]
    report.add_check(
        "no-dangling-filters-in-generation",
        not active_tree_dangling,
        active_tree_dangling,
    )
    if dangling:
        report.warnings.append(f"{len(dangling)} device-wide dangling filter reference(s): {dangling[:5]}")

    if expect_active:
        selectors = _selector_blocks(snapshot, spec.root_handle)
        if selectors:
            effective = min(selectors, key=lambda block: int(block.pref or 65535))
            report.effective_selector_pref = effective.pref
            report.add_check(
                "effective-selector-exists",
                effective.flowid in {plan.gate_classid, f"{spec.root_major}:{spec.fallback_minor}"},
                {"effective": effective.raw, "expected_gate": plan.gate_classid},
            )
            matching = [
                block
                for block in selectors
                if block.pref == plan.selector_pref and block.flowid == plan.gate_classid
            ]
            report.add_check(
                "generation-selector-present",
                bool(matching),
                {"pref": plan.selector_pref, "gate": plan.gate_classid, "selectors": [b.raw for b in selectors]},
            )
            report.add_check(
                "generation-is-effective",
                effective.pref == plan.selector_pref and effective.flowid == plan.gate_classid,
                {"effective_pref": effective.pref, "effective_flowid": effective.flowid},
            )
        else:
            report.add_check("outer-catchall-selector", False, "no matchall selector on stable root")

    report.ok = not report.violations
    return report


def audit_topology(
    spec: PolicySpec,
    snapshot: TopologySnapshot,
    plan: Optional[GenerationPlan] = None,
    *,
    expect_active: bool = True,
) -> AuditReport:
    """Audit a supplied plan, or infer the active generation from selectors."""

    if plan is not None:
        return audit_generation(spec, snapshot, plan, expect_active=expect_active)

    selectors = _selector_blocks(snapshot, spec.root_handle)
    if not selectors:
        report = AuditReport(
            ok=False,
            interface=spec.interface,
            expected_version=spec.version,
            generation_id=None,
            active_gate=None,
        )
        report.add_check("outer-catchall-selector", False, "no matchall selector")
        report.violations.extend(find_dangling_filters(snapshot))
        return report
    effective = min(selectors, key=lambda block: int(block.pref or 65535))
    gate = effective.flowid or ""
    try:
        major_text = gate.split(":", 1)[1]
        major = int(major_text)
    except (IndexError, ValueError):
        report = AuditReport(
            ok=False,
            interface=spec.interface,
            expected_version=spec.version,
            generation_id=None,
            active_gate=gate,
            effective_selector_pref=effective.pref,
        )
        report.add_check("active-gate-id", False, gate)
        return report
    from .compiler import build_generation_plan

    inferred_plan = build_generation_plan(
        spec,
        major,
        effective.pref or 0,
        generation_id=f"inferred-g{major}",
    )
    return audit_generation(spec, snapshot, inferred_plan, expect_active=True)


def parse_safe(value: Any) -> int:
    from .model import parse_rate_bits

    return parse_rate_bits(value)
