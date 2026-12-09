"""Compile a validated :class:`PolicySpec` into ordered ``tc`` operations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .model import (
    ClassSpec,
    FilterSpec,
    PolicySpec,
    format_tc_rate,
    parse_burst_bytes,
    parse_rate_bits,
    sanitize_generation_id,
)


@dataclass
class TcStep:
    phase: str
    args: List[str]
    description: str = ""
    ignore_failure: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase": self.phase,
            "args": self.args,
            "description": self.description,
            "ignore_failure": self.ignore_failure,
        }


@dataclass
class GenerationPlan:
    spec: PolicySpec
    generation_id: str
    major: int
    selector_pref: int
    class_minors: Dict[str, int]
    install_steps: List[TcStep] = field(default_factory=list)
    selector_step: Optional[TcStep] = None

    @property
    def root_major(self) -> int:
        return self.spec.root_major

    @property
    def gate_classid(self) -> str:
        return f"{self.root_major}:{self.major}"

    @property
    def qdisc_handle(self) -> str:
        return f"{self.major}:"

    @property
    def default_classid(self) -> str:
        return f"{self.major}:{self.spec.fallback_minor}"

    def classid_for(self, class_id: str) -> str:
        return f"{self.major}:{self.class_minors[class_id]}"

    def selector_args(self, *, pref: Optional[int] = None, gate_classid: Optional[str] = None) -> List[str]:
        return [
            "filter", "add",
            "dev", self.spec.interface,
            "parent", self.spec.root_handle,
            "protocol", "all",
            "pref", str(self.selector_pref if pref is None else pref),
            "matchall",
            "flowid", gate_classid or self.gate_classid,
        ]

    def selector_delete_args(self, *, pref: Optional[int] = None) -> List[str]:
        return [
            "filter", "del",
            "dev", self.spec.interface,
            "parent", self.spec.root_handle,
            "protocol", "all",
            "pref", str(self.selector_pref if pref is None else pref),
            "matchall",
        ]

    def deletion_steps(self, *, delete_selector: bool = True) -> List[TcStep]:
        steps: List[TcStep] = []
        if delete_selector:
            steps.append(
                TcStep(
                    "generation-selector-delete",
                    self.selector_delete_args(),
                    f"remove outer selector for generation {self.generation_id}",
                    ignore_failure=True,
                )
            )
        steps.append(
            TcStep(
                "generation-qdisc-delete",
                [
                    "qdisc", "del",
                    "dev", self.spec.interface,
                    "parent", self.gate_classid,
                ],
                f"delete inner HTB qdisc {self.qdisc_handle} and its classes/filters",
                ignore_failure=True,
            )
        )
        steps.append(
            TcStep(
                "generation-gate-delete",
                [
                    "class", "del",
                    "dev", self.spec.interface,
                    "parent", self.spec.root_handle,
                    "classid", self.gate_classid,
                ],
                f"delete outer gate class {self.gate_classid}",
                ignore_failure=True,
            )
        )
        return steps

    def all_steps(self) -> List[TcStep]:
        steps = list(self.install_steps)
        if self.selector_step is not None:
            steps.append(self.selector_step)
        return steps

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generation_id": self.generation_id,
            "major": self.major,
            "selector_pref": self.selector_pref,
            "gate_classid": self.gate_classid,
            "qdisc_handle": self.qdisc_handle,
            "default_classid": self.default_classid,
            "class_minors": self.class_minors,
            "install_steps": [step.to_dict() for step in self.install_steps],
            "selector_step": self.selector_step.to_dict() if self.selector_step else None,
        }


def choose_generation_major(
    existing_qdisc_handles: Iterable[str] = (),
    used_majors: Iterable[int] = (),
    *,
    start: int = 10,
) -> int:
    """Choose an unused qdisc major number for a new generation."""

    used = {int(major) for major in used_majors}
    for handle in existing_qdisc_handles:
        text = str(handle).strip()
        if ":" in text:
            major_text = text.split(":", 1)[0]
            try:
                used.add(int(major_text, 0))
            except ValueError:
                continue
    candidate = max(start, 1)
    while candidate in used:
        candidate += 1
    return candidate


def ordered_classes(spec: PolicySpec) -> List[ClassSpec]:
    """Return classes with parents before children."""

    by_id = {item.id: item for item in spec.classes}
    ordered: List[ClassSpec] = []
    completed: set[str] = set()
    visiting: set[str] = set()

    def visit(item: ClassSpec) -> None:
        if item.id in completed:
            return
        if item.id in visiting:
            raise ValueError(f"cycle in HTB class parents at {item.id}")
        visiting.add(item.id)
        if item.parent:
            visit(by_id[item.parent])
        visiting.remove(item.id)
        completed.add(item.id)
        ordered.append(item)

    for item in spec.classes:
        visit(item)
    return ordered


def _aggregate_top_level_bits(spec: PolicySpec, attribute: str) -> int:
    total = 0
    for item in spec.classes:
        if item.parent is None:
            total += getattr(item, f"{attribute}_bits")
    if total <= 0:
        raise ValueError("top-level HTB classes must have positive rates")
    return total


def build_root_fallback_steps(spec: PolicySpec) -> List[TcStep]:
    """Desired stable outer root and strict fallback class."""

    fallback_rate = parse_rate_bits(spec.fallback_rate)
    fallback_ceil = parse_rate_bits(spec.fallback_ceil or spec.fallback_rate)
    fallback_burst = parse_burst_bytes(spec.fallback_burst, default=1514)
    return [
        TcStep(
            "root-qdisc",
            [
                "qdisc", "add",
                "dev", spec.interface,
                "root",
                "handle", spec.root_handle,
                "htb",
                "default", str(spec.fallback_minor),
                "r2q", "1",
            ],
            "create stable outer HTB root",
            ignore_failure=True,
        ),
        TcStep(
            "root-fallback-class",
            [
                "class", "replace",
                "dev", spec.interface,
                "parent", spec.root_handle,
                "classid", f"{spec.root_major}:{spec.fallback_minor}",
                "htb",
                "rate", format_tc_rate(fallback_rate),
                "ceil", format_tc_rate(max(fallback_ceil, fallback_rate)),
                "burst", str(fallback_burst),
                "cburst", str(fallback_burst),
                "quantum", "1514",
            ],
            "configure explicit fallback class",
        ),
    ]


def _class_command(spec: PolicySpec, plan: GenerationPlan, item: ClassSpec) -> List[str]:
    if item.parent is None:
        parent = plan.qdisc_handle
    else:
        parent = f"{plan.major}:{plan.class_minors[item.parent]}"
    burst = item.burst_bytes(spec.default_burst_bytes)
    cburst = item.cburst_bytes(spec.default_burst_bytes)
    args = [
        "class", "replace",
        "dev", spec.interface,
        "parent", parent,
        "classid", plan.classid_for(item.id),
        "htb",
        "rate", format_tc_rate(item.rate_bits),
        "ceil", format_tc_rate(item.ceil_bits),
        "burst", str(burst),
        "cburst", str(cburst),
    ]
    if item.quantum is not None:
        args.extend(["quantum", str(int(item.quantum))])
    if item.priority is not None:
        args.extend(["prio", str(int(item.priority))])
    if item.mtu is not None:
        args.extend(["mtu", str(int(item.mtu))])
    return args


def _filter_commands(
    spec: PolicySpec,
    plan: GenerationPlan,
    class_item: ClassSpec,
    filt: FilterSpec,
    global_index: int,
) -> Tuple[Optional[TcStep], TcStep]:
    priority = filt.effective_priority(global_index)
    target = plan.classid_for(filt.class_id)
    delete_args = [
        "filter", "del",
        "dev", spec.interface,
        "parent", plan.qdisc_handle,
        "protocol", filt.protocol,
        "pref", str(priority),
        filt.kind,
    ]
    add_args = [
        "filter", "add",
        "dev", spec.interface,
        "parent", plan.qdisc_handle,
        "protocol", filt.protocol,
        "pref", str(priority),
        filt.kind,
    ]
    for clause in filt.matches:
        if filt.kind == "fw" and clause.kind == "fw_mark":
            add_args.extend(clause.tc_tokens())
        else:
            add_args.extend(clause.tc_tokens())
    add_args.extend(filt.raw_args)
    if filt.kind == "fw":
        add_args.extend(["classid", target])
    else:
        add_args.extend(["flowid", target])
    cleanup = TcStep(
        "filter-cleanup",
        delete_args,
        f"remove stale filter {filt.id} at pref {priority}",
        ignore_failure=True,
    )
    add = TcStep(
        "filter-add",
        add_args,
        f"install filter {filt.id} -> {target}",
    )
    return cleanup, add


def build_generation_plan(
    spec: PolicySpec,
    major: int,
    selector_pref: int,
    *,
    generation_id: Optional[str] = None,
) -> GenerationPlan:
    """Compile all operations for one new traffic generation."""

    class_minors = {item.id: int(item.minor or 0) for item in spec.classes}
    if any(minor <= 0 for minor in class_minors.values()):
        raise ValueError("all class minors must be assigned before compiling")
    gen_id = generation_id or sanitize_generation_id(spec.version, major)
    plan = GenerationPlan(
        spec=spec,
        generation_id=gen_id,
        major=int(major),
        selector_pref=int(selector_pref),
        class_minors=class_minors,
    )

    gate_rate = _aggregate_top_level_bits(spec, "rate")
    gate_ceil = _aggregate_top_level_bits(spec, "ceil")
    gate_burst = max(int(spec.default_burst_bytes), 1514)
    plan.install_steps.append(
        TcStep(
            "gate-class",
            [
                "class", "replace",
                "dev", spec.interface,
                "parent", spec.root_handle,
                "classid", plan.gate_classid,
                "htb",
                "rate", format_tc_rate(gate_rate),
                "ceil", format_tc_rate(max(gate_ceil, gate_rate)),
                "burst", str(gate_burst),
                "cburst", str(gate_burst),
                "quantum", "1514",
            ],
            f"create stable outer gate {plan.gate_classid} for generation {gen_id}",
        )
    )
    plan.install_steps.append(
        TcStep(
            "inner-qdisc",
            [
                "qdisc", "add",
                "dev", spec.interface,
                "parent", plan.gate_classid,
                "handle", plan.qdisc_handle,
                "htb",
                "default", str(spec.fallback_minor),
                "r2q", "1",
            ],
            f"attach inner HTB {plan.qdisc_handle} to gate",
            ignore_failure=True,
        )
    )

    for item in ordered_classes(spec):
        plan.install_steps.append(
            TcStep(
                "class-add",
                _class_command(spec, plan, item),
                f"configure class {item.id} ({plan.classid_for(item.id)})",
            )
        )

    global_filter_index = 0
    for class_item in spec.classes:
        for filt in class_item.filters:
            cleanup, add = _filter_commands(
                spec, plan, class_item, filt, global_filter_index
            )
            plan.install_steps.append(cleanup)
            plan.install_steps.append(add)
            global_filter_index += 1

    plan.selector_step = TcStep(
        "cutover-selector-add",
        plan.selector_args(),
        f"atomically shadow previous generation with selector pref {selector_pref}",
    )
    return plan
