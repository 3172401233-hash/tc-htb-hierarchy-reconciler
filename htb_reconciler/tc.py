"""Subprocess boundary and parsing for the Linux ``tc`` utility."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from .model import ReconcileError


class TcCommandError(ReconcileError):
    """A ``tc`` or ``ip`` command failed."""

    def __init__(self, argv: Sequence[str], returncode: int, stdout: str, stderr: str):
        self.argv = list(argv)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        command = " ".join(self.argv)
        detail = (stderr or stdout).strip().splitlines()
        message = f"command failed ({returncode}): {command}"
        if detail:
            message += f" -> {detail[-1][:300]}"
        super().__init__(message)


@dataclass
class CommandResult:
    argv: List[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def json(self) -> Any:
        if not self.stdout.strip():
            return []
        return json.loads(self.stdout)


@dataclass
class FilterBlock:
    parent: str
    protocol: str
    pref: Optional[int]
    kind: str
    raw: str
    flowid: Optional[str] = None
    matches: List[str] = field(default_factory=list)
    rule_hits: Optional[int] = None

    def signature(self) -> str:
        return " | ".join(self.matches)


@dataclass
class TopologySnapshot:
    interface: str
    qdiscs: List[Dict[str, Any]]
    classes: List[Dict[str, Any]]
    filters_json: List[Dict[str, Any]]
    filter_blocks: List[FilterBlock]
    fetched_at: float

    def qdisc(self, handle: str) -> Optional[Dict[str, Any]]:
        for item in self.qdiscs:
            if item.get("handle") == handle:
                return item
        return None

    def get_class(self, classid: str) -> Optional[Dict[str, Any]]:
        for item in self.classes:
            if item.get("handle") == classid or item.get("class") == classid:
                return item
        return None

    def class_ids(self) -> set[str]:
        result = set()
        for item in self.classes:
            classid = item.get("handle") or item.get("class")
            if classid:
                result.add(str(classid))
        return result

    def filters_for_parent(self, parent: str) -> List[FilterBlock]:
        return [block for block in self.filter_blocks if block.parent == parent]


_FILTER_HEADER_RE = re.compile(
    r"^filter(?:\s+(?P<parent>\S+))?\s+protocol\s+(?P<protocol>\S+)\s+"
    r"pref\s+(?P<pref>\d+)\s+(?P<kind>\S+)"
)
_FLOWID_RE = re.compile(r"flowid\s+(\S+)")
_HIT_RE = re.compile(r"rule hit\s+(\d+)")
_CLASS_STAT_RE = re.compile(
    r"^class\s+htb\s+(?P<classid>\S+)\s+.*?(?:\n\s*Sent\s+(?P<bytes>\d+)\s+bytes\s+"
    r"(?P<packets>\d+)\s+pkt(?:\s+\(dropped\s+(?P<dropped>\d+)[^)]*\))?)?",
    re.MULTILINE,
)
_SENT_LINE_RE = re.compile(
    r"Sent\s+(?P<bytes>\d+)\s+bytes\s+(?P<packets>\d+)\s+pkt"
    r"(?:\s+\(dropped\s+(?P<dropped>\d+),\s*overlimits\s+(?P<overlimits>\d+)"
    r"(?:\s+requeues\s+(?P<requeues>\d+))?\))?"
)


def parse_filter_text(text: str, default_parent: Optional[str] = None) -> List[FilterBlock]:
    """Parse ``tc -s filter show`` output into structured blocks."""

    blocks: List[FilterBlock] = []
    current: Optional[FilterBlock] = None
    for line in text.splitlines():
        header = _FILTER_HEADER_RE.match(line.strip())
        if header:
            if current is not None:
                blocks.append(current)
            current = FilterBlock(
                parent=header.group("parent") or default_parent or "",
                protocol=header.group("protocol"),
                pref=int(header.group("pref")),
                kind=header.group("kind"),
                raw=line.strip(),
            )
            flow_match = _FLOWID_RE.search(line)
            if flow_match:
                current.flowid = flow_match.group(1)
            hit_match = _HIT_RE.search(line)
            if hit_match:
                current.rule_hits = int(hit_match.group(1))
            continue
        if current is None:
            continue
        stripped = line.strip()
        flow_match = _FLOWID_RE.search(stripped)
        if flow_match:
            current.flowid = flow_match.group(1)
        hit_match = _HIT_RE.search(stripped)
        if hit_match:
            current.rule_hits = int(hit_match.group(1))
        if stripped.startswith("match "):
            current.matches.append(stripped)
    if current is not None:
        blocks.append(current)
    return blocks


def parse_class_stats(text: str) -> Dict[str, Dict[str, int]]:
    """Parse ``tc -s class show`` counters."""

    stats: Dict[str, Dict[str, int]] = {}
    current_class: Optional[str] = None
    for line in text.splitlines():
        stripped = line.strip()
        class_match = re.match(r"^class\s+htb\s+(\S+)\s+", stripped)
        if class_match:
            current_class = class_match.group(1)
            stats.setdefault(
                current_class,
                {"bytes": 0, "packets": 0, "dropped": 0, "overlimits": 0, "requeues": 0},
            )
            continue
        if current_class and stripped.startswith("Sent "):
            match = _SENT_LINE_RE.search(stripped)
            if match:
                entry = stats[current_class]
                entry["bytes"] = int(match.group("bytes"))
                entry["packets"] = int(match.group("packets"))
                entry["dropped"] = int(match.group("dropped") or 0)
                entry["overlimits"] = int(match.group("overlimits") or 0)
                entry["requeues"] = int(match.group("requeues") or 0)
    return stats


class TcBackend:
    """Run tc/ip commands either directly, under sudo, or in a network namespace."""

    def __init__(
        self,
        interface: Optional[str] = None,
        *,
        tc_binary: str = "tc",
        ip_binary: str = "ip",
        sudo: bool = False,
        netns: Optional[str] = None,
        timeout_seconds: float = 20.0,
    ):
        self.interface = interface
        self.tc_binary = tc_binary
        self.ip_binary = ip_binary
        self.sudo = sudo
        self.netns = netns
        self.timeout_seconds = timeout_seconds

    def _wrap(self, argv: Sequence[str]) -> List[str]:
        wrapped = list(argv)
        if self.netns:
            wrapped = [self.ip_binary, "netns", "exec", self.netns, *wrapped]
        if self.sudo:
            wrapped = [shutil.which("sudo") or "sudo", "-n", *wrapped]
        return wrapped

    def run(self, argv: Sequence[str], *, check: bool = True) -> CommandResult:
        full_argv = self._wrap(argv)
        started = time.monotonic()
        try:
            proc = subprocess.run(
                full_argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = (time.monotonic() - started) * 1000
            result = CommandResult(
                argv=full_argv,
                returncode=124,
                stdout=exc.stdout or "",
                stderr=(exc.stderr or "") + f"command timed out after {self.timeout_seconds}s",
                elapsed_ms=elapsed,
            )
            if check:
                raise TcCommandError(full_argv, 124, result.stdout, result.stderr)
            return result
        result = CommandResult(
            argv=full_argv,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            elapsed_ms=(time.monotonic() - started) * 1000,
        )
        if check and proc.returncode != 0:
            raise TcCommandError(full_argv, proc.returncode, proc.stdout, proc.stderr)
        return result

    def tc(self, args: Sequence[str], *, check: bool = True) -> CommandResult:
        return self.run([self.tc_binary, *args], check=check)

    def ip(self, args: Sequence[str], *, check: bool = True) -> CommandResult:
        return self.run([self.ip_binary, *args], check=check)

    def tc_json(self, args: Sequence[str]) -> Any:
        result = self.tc(["-j", *args])
        if not result.stdout.strip():
            return []
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ReconcileError(f"cannot parse tc JSON for {list(args)}: {exc}") from exc

    def snapshot(self, interface: Optional[str] = None) -> TopologySnapshot:
        dev = interface or self.interface
        if not dev:
            raise ReconcileError("an interface is required for a topology snapshot")
        qdiscs = self.tc_json(["qdisc", "show", "dev", dev])
        classes = self.tc_json(["class", "show", "dev", dev])
        qdisc_list = qdiscs if isinstance(qdiscs, list) else []
        class_list = classes if isinstance(classes, list) else []
        filters_json: List[Dict[str, Any]] = []
        filter_blocks: List[FilterBlock] = []
        parents: List[str] = []
        for qdisc in qdisc_list:
            handle = qdisc.get("handle")
            if handle and handle not in parents:
                parents.append(str(handle))
        # Some tc versions only return root filters for a bare device query.
        # Query every known qdisc handle so child-generation filters are visible.
        for parent in parents or ["1:"]:
            json_result = self.tc(["-j", "filter", "show", "dev", dev, "parent", parent], check=False)
            if json_result.ok and json_result.stdout.strip():
                try:
                    parsed = json.loads(json_result.stdout)
                    if isinstance(parsed, list):
                        filters_json.extend(parsed)
                except json.JSONDecodeError:
                    pass
            text_result = self.tc(["-s", "filter", "show", "dev", dev, "parent", parent], check=False)
            filter_blocks.extend(parse_filter_text(text_result.stdout, default_parent=parent))
        return TopologySnapshot(
            interface=dev,
            qdiscs=qdisc_list,
            classes=class_list,
            filters_json=filters_json,
            filter_blocks=filter_blocks,
            fetched_at=time.time(),
        )

    def class_stats(self, interface: Optional[str] = None) -> Dict[str, Dict[str, int]]:
        dev = interface or self.interface
        result = self.tc(["-s", "class", "show", "dev", dev])
        return parse_class_stats(result.stdout)

    def interface_exists(self, interface: str) -> bool:
        result = self.ip(["link", "show", "dev", interface], check=False)
        return result.ok
