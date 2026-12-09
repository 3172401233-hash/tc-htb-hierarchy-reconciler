"""Declarative HTB policy model and strict configuration parsing."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import yaml
except ImportError:  # pragma: no cover - JSON remains the canonical format
    yaml = None


class ReconcileError(RuntimeError):
    """Base class for expected reconciliation failures."""


class SpecValidationError(ReconcileError, ValueError):
    """The policy specification is invalid."""


_RATE_FACTORS: Dict[str, int] = {
    "": 1,
    "b": 1,
    "bit": 1,
    "bps": 1,
    "k": 1_000,
    "kbit": 1_000,
    "kbps": 1_000,
    "m": 1_000_000,
    "mbit": 1_000_000,
    "mbps": 1_000_000,
    "g": 1_000_000_000,
    "gbit": 1_000_000_000,
    "gbps": 1_000_000_000,
}

_BYTE_FACTORS: Dict[str, int] = {
    "": 1,
    "b": 1,
    "byte": 1,
    "bytes": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "kbyte": 1024,
    "kbytes": 1024,
    "m": 1024 ** 2,
    "mb": 1024 ** 2,
    "mib": 1024 ** 2,
    "mbyte": 1024 ** 2,
    "mbytes": 1024 ** 2,
    "g": 1024 ** 3,
    "gb": 1024 ** 3,
    "gib": 1024 ** 3,
}

_NUMBER_UNIT_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)\s*$")
_ID_RE = re.compile(r"^\s*(\d{1,5})\s*$")


def parse_rate_bits(value: Any) -> int:
    """Parse a tc-style rate into bits per second."""

    if isinstance(value, bool):
        raise SpecValidationError("rate must be a string or number")
    if isinstance(value, (int, float)):
        return max(0, int(round(float(value))))
    text = str(value).strip().lower().replace("_", "")
    match = _NUMBER_UNIT_RE.match(text)
    if not match:
        raise SpecValidationError(f"invalid rate: {value!r}")
    number_text, unit = match.groups()
    factor = _RATE_FACTORS.get(unit)
    if factor is None:
        raise SpecValidationError(f"unknown rate unit in {value!r}")
    return int(round(float(number_text) * factor))


def format_tc_rate(bits: int) -> str:
    """Format an integer bit rate using tc's decimal units."""

    if bits <= 0:
        raise SpecValidationError("rate must be positive")
    if bits % 1_000_000_000 == 0:
        return f"{bits // 1_000_000_000}gbit"
    if bits % 1_000_000 == 0:
        return f"{bits // 1_000_000}mbit"
    if bits % 1_000 == 0:
        return f"{bits // 1_000}kbit"
    return f"{bits}bit"


def parse_burst_bytes(value: Any, default: int = 1514) -> int:
    """Parse an HTB burst/cburst value into bytes.

    ``tc`` size parsing treats bare ``k``/``m`` as binary byte multipliers and
    ``kbit``/``mbit`` as binary bit multipliers before dividing by eight.
    Numeric values are bytes and the reconciler normally emits numeric bytes.
    """

    if value is None:
        return default
    if isinstance(value, bool):
        raise SpecValidationError("burst must be a number or string")
    if isinstance(value, int):
        return max(1, value)
    if isinstance(value, float):
        return max(1, int(round(value)))
    text = str(value).strip().lower().replace("_", "")
    match = _NUMBER_UNIT_RE.match(text)
    if not match:
        raise SpecValidationError(f"invalid burst size: {value!r}")
    number = float(match.group(1))
    unit = match.group(2)
    if unit.endswith("bit"):
        prefix = unit[:-3]
        bit_factors = {"": 1, "b": 1, "k": 1024, "kib": 1024, "m": 1024 ** 2, "mib": 1024 ** 2,
                       "g": 1024 ** 3, "gib": 1024 ** 3}
        factor = bit_factors.get(prefix)
        if factor is None:
            raise SpecValidationError(f"unknown burst unit in {value!r}")
        return max(1, int(round(number * factor / 8)))
    factor = _BYTE_FACTORS.get(unit)
    if factor is None:
        raise SpecValidationError(f"unknown burst unit in {value!r}")
    return max(1, int(round(number * factor)))


def normalize_pref(value: Any, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, str):
        match = _ID_RE.match(value)
        if not match:
            raise SpecValidationError(f"invalid priority: {value!r}")
        value = int(match.group(1))
    value = int(value)
    if not 0 <= value <= 65535:
        raise SpecValidationError(f"priority out of range: {value}")
    return value


@dataclass(frozen=True)
class MatchClause:
    """One u32/fw match clause."""

    kind: str
    value: Any = None
    mask: Optional[str] = None
    tokens: Tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MatchClause":
        if not isinstance(data, dict):
            raise SpecValidationError("match clause must be an object")
        kind = str(data.get("kind", "")).strip()
        if not kind:
            raise SpecValidationError("match clause missing kind")
        if kind == "raw":
            raw = data.get("tokens") or data.get("raw")
            if isinstance(raw, str):
                tokens = tuple(raw.split())
            elif isinstance(raw, list):
                tokens = tuple(str(item) for item in raw)
            else:
                raise SpecValidationError("raw match requires tokens/raw")
            return cls(kind=kind, tokens=tokens)
        if kind == "fw_mark":
            return cls(
                kind=kind,
                value=data.get("value", data.get("mark")),
                mask=str(data["mask"]) if data.get("mask") is not None else None,
            )
        if kind in {"src", "dst"}:
            value = data.get("value", data.get("prefix"))
            if value is None:
                raise SpecValidationError(f"{kind} match requires value")
            return cls(kind=kind, value=str(value))
        if kind in {"dport", "sport", "ip_proto", "protocol"}:
            if "value" not in data:
                raise SpecValidationError(f"{kind} match requires value")
            mask = data.get("mask")
            return cls(
                kind="ip_proto" if kind == "protocol" else kind,
                value=data["value"],
                mask=str(mask) if mask is not None else None,
            )
        raise SpecValidationError(f"unsupported match kind: {kind}")

    def tc_tokens(self) -> List[str]:
        if self.kind == "raw":
            return list(self.tokens)
        if self.kind == "fw_mark":
            if self.mask:
                return ["handle", str(self.value), "mask", self.mask]
            return ["handle", str(self.value)]
        if self.kind == "src":
            return ["match", "ip", "src", str(self.value)]
        if self.kind == "dst":
            return ["match", "ip", "dst", str(self.value)]
        if self.kind == "ip_proto":
            return ["match", "ip", "protocol", str(self.value), self.mask or "0xff"]
        if self.kind in {"dport", "sport"}:
            return ["match", "ip", self.kind, str(self.value), self.mask or "0xffff"]
        raise SpecValidationError(f"unsupported match kind: {self.kind}")

    def signature(self) -> str:
        return " ".join(self.tc_tokens())


@dataclass
class FilterSpec:
    id: str
    class_id: str
    priority: Optional[int] = None
    protocol: str = "ip"
    kind: str = "u32"
    matches: List[MatchClause] = field(default_factory=list)
    raw_args: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int) -> "FilterSpec":
        if not isinstance(data, dict):
            raise SpecValidationError("filter must be an object")
        filter_id = str(data.get("id") or f"filter-{index + 1}")
        class_id = data.get("class") or data.get("class_id")
        if class_id is None:
            raise SpecValidationError(f"filter {filter_id} requires class")
        matches = [MatchClause.from_dict(item) for item in data.get("matches", [])]
        raw_args = [str(item) for item in data.get("raw_args", [])]
        if data.get("match"):
            raw_args.extend(str(item) for item in str(data["match"]).split())
        if not matches and not raw_args and data.get("kind", "u32") == "u32":
            raise SpecValidationError(f"filter {filter_id} has no match clauses")
        return cls(
            id=filter_id,
            class_id=str(class_id),
            priority=data.get("priority", data.get("pref")),
            protocol=str(data.get("protocol", "ip")),
            kind=str(data.get("kind", "u32")),
            matches=matches,
            raw_args=raw_args,
        )

    def effective_priority(self, index: int) -> int:
        return normalize_pref(self.priority, 100 + index)


@dataclass
class ClassSpec:
    id: str
    rate: str
    minor: Optional[int] = None
    parent: Optional[str] = None
    ceil: Optional[str] = None
    burst: Any = None
    cburst: Any = None
    quantum: Optional[int] = 1514
    priority: Optional[int] = None
    default: bool = False
    mtu: Optional[int] = None
    filters: List[FilterSpec] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int) -> "ClassSpec":
        if not isinstance(data, dict):
            raise SpecValidationError("class must be an object")
        class_id = str(data.get("id") or f"class-{index + 1}")
        if "rate" not in data:
            raise SpecValidationError(f"class {class_id} requires rate")
        minor = data.get("minor", data.get("classid"))
        if minor is not None and not isinstance(minor, int):
            minor = int(str(minor).strip().lstrip("0x") or "0", 0)
        filters = [
            FilterSpec.from_dict(item, filter_index)
            for filter_index, item in enumerate(data.get("filters", []))
        ]
        return cls(
            id=class_id,
            rate=str(data["rate"]),
            minor=minor,
            parent=data.get("parent"),
            ceil=None if data.get("ceil") is None else str(data["ceil"]),
            burst=data.get("burst"),
            cburst=data.get("cburst", data.get("c_burst")),
            quantum=data.get("quantum", 1514),
            priority=data.get("priority", data.get("prio")),
            default=bool(data.get("default", False) or class_id == "default"),
            mtu=data.get("mtu"),
            filters=filters,
        )

    @property
    def rate_bits(self) -> int:
        return parse_rate_bits(self.rate)

    @property
    def ceil_bits(self) -> int:
        return parse_rate_bits(self.ceil or self.rate)

    def burst_bytes(self, default: int = 1514) -> int:
        return parse_burst_bytes(self.burst, default=default)

    def cburst_bytes(self, default: int = 1514) -> int:
        return parse_burst_bytes(self.cburst, default=self.burst_bytes(default))


@dataclass
class PolicySpec:
    version: str
    interface: str
    classes: List[ClassSpec]
    name: str = "htb-policy"
    root_handle: str = "1:"
    fallback_minor: int = 99
    fallback_rate: str = "1mbit"
    fallback_ceil: Optional[str] = None
    fallback_burst: Any = 1514
    mtu: int = 1500
    default_burst_bytes: int = 1514
    selector_pref_start: int = 60000
    retain_generations: int = 1
    transition_drain_seconds: float = 0.05
    rollback_timeout_seconds: float = 2.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.validate()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicySpec":
        if not isinstance(data, dict):
            raise SpecValidationError("policy document must be a JSON/YAML object")
        version = data.get("version") or data.get("revision")
        interface = data.get("interface") or data.get("dev")
        if not version:
            raise SpecValidationError("policy requires a unique version/revision")
        if not interface:
            raise SpecValidationError("policy requires interface/dev")
        raw_classes = data.get("classes")
        if not isinstance(raw_classes, list) or not raw_classes:
            raise SpecValidationError("policy requires at least one class")
        classes = [ClassSpec.from_dict(item, index) for index, item in enumerate(raw_classes)]
        root_handle = str(data.get("root_handle", "1:"))
        if not root_handle.endswith(":"):
            root_handle += ":"
        try:
            root_major = int(root_handle[:-1], 0)
        except ValueError as exc:
            raise SpecValidationError(f"invalid root_handle: {root_handle!r}") from exc
        if not 1 <= root_major <= 65535:
            raise SpecValidationError("root_handle major must be 1..65535")
        return cls(
            version=str(version),
            interface=str(interface),
            classes=classes,
            name=str(data.get("name", "htb-policy")),
            root_handle=root_handle,
            fallback_minor=int(data.get("fallback_minor", 99)),
            fallback_rate=str(data.get("fallback_rate", "1mbit")),
            fallback_ceil=data.get("fallback_ceil"),
            fallback_burst=data.get("fallback_burst", 1514),
            mtu=int(data.get("mtu", 1500)),
            default_burst_bytes=int(data.get("default_burst_bytes", 1514)),
            selector_pref_start=int(data.get("selector_pref_start", 60000)),
            retain_generations=int(data.get("retain_generations", 1)),
            transition_drain_seconds=float(data.get("transition_drain_seconds", 0.05)),
            rollback_timeout_seconds=float(data.get("rollback_timeout_seconds", 2.0)),
            metadata=dict(data.get("metadata", {})),
        )

    def validate(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", self.version):
            raise SpecValidationError(
                "version may contain only letters, digits, _ . : -"
            )
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", self.interface):
            raise SpecValidationError(f"invalid interface name: {self.interface!r}")
        if not 1 <= self.fallback_minor <= 65535:
            raise SpecValidationError("fallback_minor out of range")
        if self.retain_generations < 1:
            raise SpecValidationError("retain_generations must be >= 1")
        if self.rollback_timeout_seconds <= 0:
            raise SpecValidationError("rollback_timeout_seconds must be positive")
        ids = [item.id for item in self.classes]
        if len(set(ids)) != len(ids):
            raise SpecValidationError(f"duplicate class ids: {ids}")
        by_id = {item.id: item for item in self.classes}
        used_minors: Dict[int, str] = {}
        for item in self.classes:
            if item.ceil_bits < item.rate_bits:
                raise SpecValidationError(
                    f"class {item.id}: ceil {item.ceil} is below rate {item.rate}"
                )
            if item.quantum is not None and item.quantum <= 0:
                raise SpecValidationError(f"class {item.id}: quantum must be positive")
            if item.parent is not None and item.parent not in by_id:
                raise SpecValidationError(
                    f"class {item.id}: unknown parent {item.parent!r}"
                )
            for filt in item.filters:
                if filt.class_id != item.id and filt.class_id not in by_id:
                    raise SpecValidationError(
                        f"filter {filt.id} references unknown class {filt.class_id!r}"
                    )
        for index, item in enumerate(self.classes):
            if item.minor is None:
                candidate = 10 + index
                while candidate == self.fallback_minor or candidate in used_minors:
                    candidate += 1
                item.minor = candidate
            minor = int(item.minor)
            if not 1 <= minor <= 65535:
                raise SpecValidationError(f"class {item.id}: minor must be 1..65535")
            if minor == self.fallback_minor and not item.default:
                raise SpecValidationError(
                    f"class {item.id}: minor {minor} is reserved for fallback/default"
                )
            if minor in used_minors:
                raise SpecValidationError(
                    f"duplicate class minor {minor} for {used_minors[minor]} and {item.id}"
                )
            used_minors[minor] = item.id
        defaults = [item for item in self.classes if item.default]
        if len(defaults) > 1:
            raise SpecValidationError("at most one class may be marked default")
        for item in self.classes:
            for filt_index, filt in enumerate(item.filters):
                filt.effective_priority(filt_index)

    @property
    def root_major(self) -> int:
        return int(self.root_handle.rstrip(":"), 0)

    def class_by_id(self, class_id: str) -> ClassSpec:
        for item in self.classes:
            if item.id == class_id:
                return item
        raise SpecValidationError(f"unknown class id {class_id!r}")

    def default_class(self) -> Optional[ClassSpec]:
        for item in self.classes:
            if item.default:
                return item
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "name": self.name,
            "interface": self.interface,
            "root_handle": self.root_handle,
            "fallback_minor": self.fallback_minor,
            "fallback_rate": self.fallback_rate,
            "fallback_ceil": self.fallback_ceil or self.fallback_rate,
            "fallback_burst": self.fallback_burst,
            "mtu": self.mtu,
            "default_burst_bytes": self.default_burst_bytes,
            "selector_pref_start": self.selector_pref_start,
            "retain_generations": self.retain_generations,
            "transition_drain_seconds": self.transition_drain_seconds,
            "rollback_timeout_seconds": self.rollback_timeout_seconds,
            "metadata": self.metadata,
            "classes": [
                {
                    "id": item.id,
                    "minor": item.minor,
                    "parent": item.parent,
                    "rate": item.rate,
                    "ceil": item.ceil or item.rate,
                    "burst": item.burst if item.burst is not None else self.default_burst_bytes,
                    "cburst": item.cburst
                    if item.cburst is not None
                    else (item.burst if item.burst is not None else self.default_burst_bytes),
                    "quantum": item.quantum,
                    "priority": item.priority,
                    "default": item.default,
                    "mtu": item.mtu or self.mtu,
                    "filters": [
                        {
                            "id": filt.id,
                            "class": filt.class_id,
                            "priority": filt.priority,
                            "protocol": filt.protocol,
                            "kind": filt.kind,
                            "matches": [
                                {
                                    "kind": clause.kind,
                                    "value": clause.value,
                                    "mask": clause.mask,
                                    "tokens": list(clause.tokens),
                                }
                                for clause in filt.matches
                            ],
                            "raw_args": filt.raw_args,
                        }
                        for filt in item.filters
                    ],
                }
                for item in self.classes
            ],
        }

    def canonical_dict(self) -> Dict[str, Any]:
        return json.loads(json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True))

    def fingerprint(self) -> str:
        payload = json.dumps(
            self.canonical_dict(), ensure_ascii=False, sort_keys=True
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def load_spec(path: str | Path) -> PolicySpec:
    """Load a JSON or YAML policy file and validate it."""

    file_path = Path(path)
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReconcileError(f"cannot read policy {file_path}: {exc}") from exc
    suffix = file_path.suffix.lower()
    try:
        if suffix in {".yaml", ".yml"}:
            if yaml is None:
                raise ReconcileError("PyYAML is required to load YAML policy files")
            data = yaml.safe_load(raw)
        else:
            data = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ReconcileError(f"invalid policy document {file_path}: {exc}") from exc
    if data is None:
        raise ReconcileError(f"policy document {file_path} is empty")
    return PolicySpec.from_dict(data)


def sanitize_generation_id(version: str, major: int) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", version).strip("._-") or "v"
    return f"{safe}-g{major}"
