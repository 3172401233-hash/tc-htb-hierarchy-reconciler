"""Atomic, recoverable HTB hierarchy reconciliation for Linux ``tc``."""

from .audit import AuditReport, audit_topology, find_dangling_filters
from .compiler import GenerationPlan, build_generation_plan, choose_generation_major
from .model import (
    ClassSpec,
    FilterSpec,
    MatchClause,
    PolicySpec,
    ReconcileError,
    load_spec,
    parse_rate_bits,
)
from .reconciler import ApplyResult, Reconciler, RollbackResult
from .store import StateError, StateStore
from .tc import CommandResult, TcBackend, TopologySnapshot, parse_filter_text

__all__ = [
    "ApplyResult",
    "AuditReport",
    "ClassSpec",
    "CommandResult",
    "FilterSpec",
    "GenerationPlan",
    "MatchClause",
    "PolicySpec",
    "ReconcileError",
    "Reconciler",
    "RollbackResult",
    "StateError",
    "StateStore",
    "TcBackend",
    "TopologySnapshot",
    "audit_topology",
    "build_generation_plan",
    "choose_generation_major",
    "find_dangling_filters",
    "load_spec",
    "parse_filter_text",
    "parse_rate_bits",
]

__version__ = "1.0.0"
