"""Shared in-memory topology helpers for unit tests."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from htb_reconciler.compiler import GenerationPlan, build_generation_plan
from htb_reconciler.model import PolicySpec, parse_rate_bits
from htb_reconciler.tc import CommandResult, FilterBlock, TopologySnapshot


ROOT = Path(__file__).resolve().parents[1]


def make_spec(version: str = "unit-v1", interface: str = "ut0") -> PolicySpec:
    return PolicySpec.from_dict(
        {
            "version": version,
            "name": "unit",
            "interface": interface,
            "selector_pref_start": 60000,
            "classes": [
                {
                    "id": "default",
                    "minor": 99,
                    "default": True,
                    "rate": "1mbit",
                    "ceil": "1mbit",
                    "burst": 1514,
                },
                {
                    "id": "business",
                    "minor": 10,
                    "rate": "100mbit",
                    "ceil": "120mbit",
                    "burst": 1514,
                    "quantum": 1514,
                    "filters": [
                        {
                            "id": "biz",
                            "priority": 10,
                            "class": "business",
                            "matches": [
                                {"kind": "dport", "value": 12003},
                                {"kind": "ip_proto", "value": 6},
                            ],
                        }
                    ],
                },
                {
                    "id": "bulk",
                    "minor": 20,
                    "rate": "80mbit",
                    "ceil": "90mbit",
                    "burst": 2048,
                    "filters": [
                        {
                            "id": "bulk",
                            "priority": 20,
                            "class": "bulk",
                            "matches": [{"kind": "dport", "value": 12001}],
                        }
                    ],
                },
            ],
        }
    )


def make_plan(spec: Optional[PolicySpec] = None, major: int = 10, pref: int = 60000) -> GenerationPlan:
    spec = spec or make_spec()
    return build_generation_plan(spec, major, pref, generation_id=f"{spec.version}-g{major}")


def expected_snapshot(spec: PolicySpec, plan: GenerationPlan, *, selector: bool = True) -> TopologySnapshot:
    qdiscs: List[Dict[str, Any]] = [
        {
            "kind": "htb",
            "handle": spec.root_handle,
            "root": True,
            "options": {"default": f"0x{spec.fallback_minor:x}", "r2q": 1},
        }
    ]
    classes: List[Dict[str, Any]] = [
        {
            "class": "htb",
            "handle": f"{spec.root_major}:{spec.fallback_minor}",
            "rate": parse_rate_bits(spec.fallback_rate) // 8,
            "ceil": parse_rate_bits(spec.fallback_ceil or spec.fallback_rate) // 8,
            "burst": 1514,
            "cburst": 1514,
        }
    ]
    top_rate = sum(item.rate_bits for item in spec.classes if item.parent is None)
    top_ceil = sum(item.ceil_bits for item in spec.classes if item.parent is None)
    qdiscs.append({"kind": "htb", "handle": plan.qdisc_handle, "parent": plan.gate_classid})
    classes.append(
        {
            "class": "htb",
            "handle": plan.gate_classid,
            "rate": top_rate // 8,
            "ceil": top_ceil // 8,
            "burst": 1514,
            "cburst": 1514,
        }
    )
    for class_spec in spec.classes:
        classes.append(
            {
                "class": "htb",
                "handle": plan.classid_for(class_spec.id),
                "rate": class_spec.rate_bits // 8,
                "ceil": class_spec.ceil_bits // 8,
                "burst": class_spec.burst_bytes(spec.default_burst_bytes),
                "cburst": class_spec.cburst_bytes(spec.default_burst_bytes),
            }
        )
    blocks: List[FilterBlock] = []
    global_index = 0
    for class_spec in spec.classes:
        for filt in class_spec.filters:
            pref_value = filt.effective_priority(global_index)
            target = plan.classid_for(filt.class_id)
            blocks.append(
                FilterBlock(
                    parent=plan.qdisc_handle,
                    protocol=filt.protocol,
                    pref=pref_value,
                    kind=filt.kind,
                    raw=f"filter parent {plan.qdisc_handle} protocol {filt.protocol} pref {pref_value} {filt.kind}",
                    flowid=target,
                )
            )
            global_index += 1
    if selector:
        blocks.append(
            FilterBlock(
                parent=spec.root_handle,
                protocol="all",
                pref=plan.selector_pref,
                kind="matchall",
                raw=f"filter parent {spec.root_handle} protocol all pref {plan.selector_pref} matchall",
                flowid=plan.gate_classid,
            )
        )
    return TopologySnapshot(
        interface=spec.interface,
        qdiscs=qdiscs,
        classes=classes,
        filters_json=[],
        filter_blocks=blocks,
        fetched_at=time.time(),
    )


class StubBackend:
    """Record tc arguments and return synthetic kernel state."""

    def __init__(self, spec: Optional[PolicySpec] = None, plan: Optional[GenerationPlan] = None, *, selector: bool = False):
        self.spec = spec or make_spec()
        self.plan = plan or make_plan(self.spec)
        self.selector_installed = selector
        self.commands: List[List[str]] = []

    def tc(self, args: List[str], *, check: bool = True) -> CommandResult:
        self.commands.append(list(args))
        if args[:2] == ["filter", "add"] and "matchall" in args and "flowid" in args:
            self.selector_installed = True
        return CommandResult(argv=["tc", *args], returncode=0, stdout="", stderr="", elapsed_ms=0.1)

    def snapshot(self, interface: Optional[str] = None) -> TopologySnapshot:
        if not self.selector_installed and not self._tree_commands_recorded():
            return TopologySnapshot(
                interface=interface or self.spec.interface,
                qdiscs=[{"kind": "htb", "handle": self.spec.root_handle, "root": True}],
                classes=[],
                filters_json=[],
                filter_blocks=[],
                fetched_at=time.time(),
            )
        return expected_snapshot(self.spec, self.plan, selector=self.selector_installed)

    def _tree_commands_recorded(self) -> bool:
        return any(args and args[0] in {"class", "qdisc", "filter"} for args in self.commands)
