"""End-to-end acceptance test on real veth interfaces and live traffic.

The test creates a veth pair, puts the receiver endpoint in a separate user
network namespace, installs a versioned HTB tree with :class:`Reconciler`,
runs TCP/UDP workloads, repeatedly kills or faults the controller, and checks
the acceptance thresholds from the prompt:

* no dangling filter or stale class counters after migration;
* saturated class rate error below 3%;
* business TCP P99 increase at most 10%;
* rollback to the previous policy in under 2 seconds.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit import find_dangling_filters
from .model import PolicySpec
from .reconciler import FaultPolicy, Reconciler
from .store import StateStore
from .tc import TcBackend

ROOT = Path(__file__).resolve().parent.parent
CONTROLLER_IF = "htbacc0"
RECEIVER_IF = "htbacc1"
CONTROLLER_IP = "10.88.0.1"
RECEIVER_IP = "10.88.0.2"
BUSINESS_PORT = 12003
BULK_PORT = 12001
VIDEO_PORT = 12002
CONTROL_PORT = 12004


def p99(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, int(round(0.99 * (len(ordered) - 1))))
    return ordered[index]


def read_rtt_window(path: Path, start_wall: float, end_wall: float) -> List[float]:
    values: List[float] = []
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        timestamp = float(record.get("ts", 0.0))
        if start_wall <= timestamp <= end_wall:
            values.append(float(record["rtt_ms"]))
    return values


def recv_exactly(sock: socket.socket, size: int) -> bytes:
    buffer = b""
    while len(buffer) < size:
        chunk = sock.recv(size - len(buffer))
        if not chunk:
            raise ConnectionError("connection closed")
        buffer += chunk
    return buffer


class TrafficWorkload:
    """Multi-class background traffic with business RTT sampling."""

    def __init__(self, peer_ip: str):
        self.peer_ip = peer_ip
        self.stop_event = threading.Event()
        self.samples: List[Tuple[float, float]] = []
        self.errors = 0
        self._lock = threading.Lock()
        self.threads: List[threading.Thread] = []
        self._sockets: List[socket.socket] = []

    def start(self) -> None:
        self.stop_event.clear()
        targets = [
            ("video", self._video, 1),
            ("bulk", self._bulk, 4),
            ("control", self._control, 1),
        ]
        for name, target, count in targets:
            for index in range(count):
                thread = threading.Thread(
                    target=target, name=f"{name}-{index}", daemon=True, args=(index,) if count > 1 else ()
                )
                thread.start()
                self.threads.append(thread)

    def stop(self, timeout: float = 3.0) -> None:
        self.stop_event.set()
        for sock in list(self._sockets):
            try:
                sock.close()
            except OSError:
                pass
        for thread in self.threads:
            thread.join(timeout=timeout)

    def window_samples(self, start_wall: float, end_wall: float) -> List[float]:
        with self._lock:
            return [rtt for ts, rtt in self.samples if start_wall <= ts <= end_wall]

    def _record_rtt(self, rtt_ms: float) -> None:
        with self._lock:
            self.samples.append((time.time(), rtt_ms))

    def _business(self, worker: int = 0) -> None:
        payload = b"B" * 128
        sock: Optional[socket.socket] = None
        while not self.stop_event.is_set():
            try:
                if sock is None:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    sock.settimeout(2.0)
                    sock.connect((self.peer_ip, BUSINESS_PORT))
                    self._sockets.append(sock)
                started = time.perf_counter()
                sock.sendall(payload)
                recv_exactly(sock, len(payload))
                self._record_rtt((time.perf_counter() - started) * 1000.0)
                time.sleep(0.02)
            except Exception:
                self.errors += 1
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    if sock in self._sockets:
                        self._sockets.remove(sock)
                sock = None
                self.stop_event.wait(0.05)

    def _udp_sender(self, port: int, packet_size: int, pps: Optional[float], worker: int = 0) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((self.peer_ip, port))
            self._sockets.append(sock)
            payload = bytes((worker + index) % 251 for index in range(packet_size))
            interval = 1.0 / pps if pps else 0.0
            next_send = time.perf_counter()
            packet_index = 0
            while not self.stop_event.is_set():
                try:
                    sock.send(payload)
                    packet_index += 1
                except OSError:
                    self.errors += 1
                    time.sleep(0.01)
                if interval:
                    next_send += interval
                    delay = next_send - time.perf_counter()
                    if delay > 0:
                        if self.stop_event.wait(delay):
                            break
                    else:
                        next_send = time.perf_counter()
                elif packet_index % 64 == 0:
                    # Give the GIL/scheduler a brief chance under full saturation.
                    time.sleep(0.001)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _video(self, worker: int = 0) -> None:
        self._udp_sender(VIDEO_PORT, 1200, 2000.0, worker)

    def _bulk(self, worker: int = 0) -> None:
        self._udp_sender(BULK_PORT, 1400, None, worker)

    def _control(self, worker: int = 0) -> None:
        self._udp_sender(CONTROL_PORT, 100, 100.0, worker)


@dataclass
class Topology:
    workdir: Path
    receiver_process: subprocess.Popen
    receiver_log: Path
    ready_file: Path
    stats_file: Path

    def cleanup(self) -> None:
        if self.receiver_process.poll() is None:
            self.receiver_process.terminate()
            try:
                self.receiver_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.receiver_process.kill()
        subprocess.run(["ip", "link", "del", CONTROLLER_IF], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, **kwargs)


def start_topology(workdir: Path) -> Topology:
    recv_dir = workdir / "receiver"
    recv_dir.mkdir(parents=True, exist_ok=True)
    ready_file = recv_dir / "ready.json"
    stats_file = recv_dir / "stats.json"
    receiver_log = recv_dir / "receiver.log"
    log_handle = receiver_log.open("wb")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    receiver_cmd = [
        "unshare", "-Urn", sys.executable, "-m", "htb_reconciler.traffic_server",
        "--iface", RECEIVER_IF,
        "--address", RECEIVER_IP,
        "--stats-file", str(stats_file),
        "--ready-file", str(ready_file),
    ]
    receiver_process = subprocess.Popen(
        receiver_cmd, stdout=log_handle, stderr=subprocess.STDOUT, env=env, cwd=str(ROOT)
    )

    create = _run(["ip", "link", "add", CONTROLLER_IF, "type", "veth", "peer", "name", RECEIVER_IF])
    if create.returncode != 0 and "File exists" not in create.stderr:
        receiver_process.kill()
        raise RuntimeError(f"create veth failed: {create.stderr}")
    move = _run(["ip", "link", "set", RECEIVER_IF, "netns", str(receiver_process.pid)])
    if move.returncode != 0:
        receiver_process.kill()
        raise RuntimeError(f"move peer to receiver namespace failed: {move.stderr}")
    addr = _run(["ip", "addr", "add", f"{CONTROLLER_IP}/24", "dev", CONTROLLER_IF])
    if addr.returncode != 0 and "File exists" not in addr.stderr:
        raise RuntimeError(f"add controller address failed: {addr.stderr}")
    up = _run(["ip", "link", "set", "dev", CONTROLLER_IF, "up"])
    if up.returncode != 0:
        raise RuntimeError(f"bring controller interface up failed: {up.stderr}")

    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if ready_file.exists():
            return Topology(workdir, receiver_process, receiver_log, ready_file, stats_file)
        if receiver_process.poll() is not None:
            raise RuntimeError(f"receiver exited early: {receiver_log.read_text(errors='replace')[-2000:]}")
        time.sleep(0.05)
    raise RuntimeError("receiver did not become ready")


def make_spec(version: str, *, bulk_rate: str = "100mbit", business_rate: str = "200mbit",
              video_rate: str = "40mbit", control_rate: str = "10mbit") -> PolicySpec:
    return PolicySpec.from_dict({
        "version": version,
        "name": f"accept-{version}",
        "interface": CONTROLLER_IF,
        "selector_pref_start": 60000,
        "transition_drain_seconds": 0.02,
        "classes": [
            {"id": "default", "minor": 99, "default": True, "rate": "2mbit", "ceil": "2mbit", "burst": 1514},
            {
                "id": "business", "minor": 10, "rate": business_rate, "ceil": business_rate,
                "burst": 1514, "quantum": 1514, "priority": 0,
                "filters": [{
                    "id": "business-tcp", "priority": 10, "class": "business",
                    "matches": [{"kind": "dport", "value": BUSINESS_PORT}, {"kind": "ip_proto", "value": 6}],
                }],
            },
            {
                "id": "video", "minor": 11, "rate": video_rate, "ceil": video_rate,
                "burst": 1514, "quantum": 1514, "priority": 1,
                "filters": [{
                    "id": "video-udp", "priority": 11, "class": "video",
                    "matches": [{"kind": "dport", "value": VIDEO_PORT}, {"kind": "ip_proto", "value": 17}],
                }],
            },
            {
                "id": "control", "minor": 12, "rate": control_rate, "ceil": control_rate,
                "burst": 1514, "quantum": 1514, "priority": 2,
                "filters": [{
                    "id": "control-udp", "priority": 12, "class": "control",
                    "matches": [{"kind": "dport", "value": CONTROL_PORT}, {"kind": "ip_proto", "value": 17}],
                }],
            },
            {
                "id": "bulk", "minor": 20, "rate": bulk_rate, "ceil": bulk_rate,
                "burst": 1514, "quantum": 1514, "priority": 3,
                "filters": [{
                    "id": "bulk-udp", "priority": 20, "class": "bulk",
                    "matches": [{"kind": "dport", "value": BULK_PORT}, {"kind": "ip_proto", "value": 17}],
                }],
            },
        ],
    })


def write_spec(path: Path, spec: PolicySpec) -> Path:
    path.write_text(json.dumps(spec.canonical_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def cli_json(state_dir: Path, *args: str, timeout: float = 20.0) -> Tuple[int, Dict[str, Any], str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-m", "htb_reconciler.cli", "--state-dir", str(state_dir), *args],
        cwd=str(ROOT), env=env, text=True, capture_output=True, timeout=timeout,
    )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        payload = {"ok": False, "parse_error": True, "stdout": proc.stdout[-1000:], "stderr": proc.stderr[-2000:]}
    return proc.returncode, payload, proc.stderr


class TopologyMonitor(threading.Thread):
    def __init__(self, backend: TcBackend):
        super().__init__(daemon=True, name="topology-monitor")
        self.backend = backend
        self.stop_event = threading.Event()
        self.dangling: List[Dict[str, str]] = []
        self.root_missing_samples = 0
        self.samples = 0

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                snapshot = self.backend.snapshot(CONTROLLER_IF)
                self.samples += 1
                if not any(q.get("handle") == "1:" and q.get("kind") == "htb" for q in snapshot.qdiscs):
                    self.root_missing_samples += 1
                for item in find_dangling_filters(snapshot):
                    if item not in self.dangling:
                        self.dangling.append(item)
            except Exception:
                pass
            self.stop_event.wait(0.1)

    def stop(self) -> None:
        self.stop_event.set()
        self.join(timeout=2)


def _reexec_in_user_namespace(kwargs: Dict[str, Any]) -> None:
    if os.geteuid() == 0 or os.environ.get("HTB_RECONCILER_ACCEPT_NS") == "1":
        return
    env = dict(os.environ)
    env["HTB_RECONCILER_ACCEPT_NS"] = "1"
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    cmd = [
        "unshare", "-Urn", sys.executable, "-m", "htb_reconciler.acceptance",
        "--duration", str(kwargs.get("duration", 12.0)),
        "--chaos-rounds", str(kwargs.get("chaos_rounds", 6)),
    ]
    if kwargs.get("keep"):
        cmd.append("--keep")
    os.execvpe("unshare", cmd, env)


def run_acceptance(
    duration: float = 12.0,
    chaos_rounds: int = 6,
    keep: bool = False,
    workdir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    _reexec_in_user_namespace({"duration": duration, "chaos_rounds": chaos_rounds, "keep": keep})
    measure_seconds = max(5.0, min(12.0, float(duration)))
    warmup_seconds = 1.5
    work = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="htb-accept-"))
    work.mkdir(parents=True, exist_ok=True)
    state_dir = work / "state"
    report: Dict[str, Any] = {
        "ok": False,
        "workdir": str(work),
        "interface": CONTROLLER_IF,
        "thresholds": {"rate_error": 0.03, "p99_increase": 0.10, "rollback_seconds": 2.0},
        "checks": {},
        "chaos": [],
    }
    topology: Optional[Topology] = None
    workload: Optional[TrafficWorkload] = None
    monitor: Optional[TopologyMonitor] = None
    latency_probe: Optional[subprocess.Popen] = None
    probe_sample = work / "rtt-samples.jsonl"
    try:
        topology = start_topology(work)
        backend = TcBackend()
        store = StateStore(state_dir)
        reconciler = Reconciler(backend, store, FaultPolicy())

        base_spec = make_spec("accept-base", bulk_rate="100mbit")
        base_path = write_spec(work / "accept-base.json", base_spec)
        base_result = reconciler.apply(base_spec)
        if not base_result.ok:
            report["error"] = f"baseline apply failed: {base_result.error}"
            return report
        report["checks"]["baseline_apply"] = True

        workload = TrafficWorkload(RECEIVER_IP)
        workload.start()
        probe_env = dict(os.environ)
        probe_env["PYTHONPATH"] = str(ROOT) + os.pathsep + probe_env.get("PYTHONPATH", "")
        latency_probe = subprocess.Popen(
            [
                sys.executable, "-m", "htb_reconciler.latency_probe",
                "--peer-ip", RECEIVER_IP,
                "--port", str(BUSINESS_PORT),
                "--workers", "4",
                "--interval", "0.02",
                "--sample-file", str(probe_sample),
            ],
            cwd=str(ROOT), env=probe_env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(warmup_seconds)
        baseline_start = time.time()
        time.sleep(measure_seconds)
        baseline_end = time.time()
        baseline_rtt = read_rtt_window(probe_sample, baseline_start, baseline_end)
        baseline_p99 = p99(baseline_rtt)

        rng = random.Random(72807)
        chaos_points = ["after-install", "cutover", "cutover-selector-add", "after-cutover"]
        final_spec: Optional[PolicySpec] = None
        for round_index in range(max(0, int(chaos_rounds))):
            version = f"accept-chaos-{round_index + 1:02d}"
            bulk_rate = ["90mbit", "120mbit", "95mbit", "110mbit"][round_index % 4]
            spec = make_spec(version, bulk_rate=bulk_rate, business_rate="210mbit", video_rate="45mbit")
            spec_path = write_spec(work / f"{version}.json", spec)
            event: Dict[str, Any] = {"round": round_index + 1, "version": version, "mode": None}
            if round_index % 2 == 0:
                event["mode"] = "sigkill"
                proc = subprocess.Popen(
                    [sys.executable, "-m", "htb_reconciler.cli", "--state-dir", str(state_dir),
                     "apply", "--config", str(spec_path)],
                    cwd=str(ROOT), env={**os.environ, "PYTHONPATH": str(ROOT)},
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                delay = rng.uniform(0.02, 0.18)
                time.sleep(delay)
                if proc.poll() is None:
                    proc.kill()
                stdout, stderr = proc.communicate(timeout=5)
                event["kill_delay_ms"] = round(delay * 1000, 1)
                event["apply_rc"] = proc.returncode
                rc, recovered, err = cli_json(state_dir, "recover", "--config", str(spec_path), timeout=15)
                event["recover_rc"] = rc
                event["recover_ok"] = bool(recovered.get("ok"))
                event["recover_mode"] = recovered.get("recovery_mode")
                if rc != 0 or not recovered.get("ok"):
                    event["error"] = err[-1000:] or recovered.get("error")
                    report["chaos"].append(event)
                    report["error"] = f"chaos round {round_index + 1} recovery failed"
                    return report
            else:
                point = rng.choice(chaos_points)
                event["mode"] = "fault-exception"
                event["fault_point"] = point
                rc, failed, err = cli_json(
                    state_dir, "apply", "--config", str(spec_path),
                    "--fault-point", point, "--fault-mode", "exception", timeout=15,
                )
                event["apply_rc"] = rc
                event["rolled_back"] = bool(failed.get("rolled_back"))
                event["rollback_ms"] = failed.get("rollback_elapsed_ms")
                if not failed.get("ok") and failed.get("rolled_back"):
                    if (failed.get("rollback_elapsed_ms") or 9999) >= 2000:
                        report["error"] = f"rollback too slow: {failed.get('rollback_elapsed_ms')}"
                        return report
                clean_rc, clean, clean_err = cli_json(state_dir, "apply", "--config", str(spec_path), timeout=15)
                event["clean_rc"] = clean_rc
                event["clean_ok"] = bool(clean.get("ok"))
                if clean_rc != 0 or not clean.get("ok"):
                    event["error"] = clean_err[-1000:] or clean.get("error")
                    report["chaos"].append(event)
                    report["error"] = f"chaos round {round_index + 1} clean apply failed"
                    return report
            report["chaos"].append(event)
            final_spec = spec

        if final_spec is None:
            final_spec = make_spec("accept-final", bulk_rate="110mbit")
            write_spec(work / "accept-final.json", final_spec)
        else:
            final_spec = make_spec("accept-final", bulk_rate="110mbit", business_rate="210mbit", video_rate="45mbit")
            write_spec(work / "accept-final.json", final_spec)
        final_apply = reconciler.apply(final_spec)
        if not final_apply.ok:
            report["error"] = f"final apply failed: {final_apply.error}"
            return report
        time.sleep(1.0)

        monitor = TopologyMonitor(backend)
        monitor.start()
        stats_before = backend.class_stats(CONTROLLER_IF)
        mono_before = time.monotonic()
        final_start = time.time()
        time.sleep(measure_seconds)
        mono_after = time.monotonic()
        final_end = time.time()
        stats_after = backend.class_stats(CONTROLLER_IF)
        monitor.stop()
        monitor_samples = monitor.samples
        root_missing_samples = monitor.root_missing_samples
        monitor_dangling = list(monitor.dangling)
        monitor = None

        if latency_probe.poll() is None:
            latency_probe.terminate()
            try:
                latency_probe.wait(timeout=3)
            except subprocess.TimeoutExpired:
                latency_probe.kill()
        probe_stderr = latency_probe.stderr.read() if latency_probe.stderr else ""
        final_rtt = read_rtt_window(probe_sample, final_start, final_end)
        final_p99 = p99(final_rtt)
        latency_increase_pct = (
            (final_p99 - baseline_p99) / baseline_p99 * 100.0 if baseline_p99 > 0 else 0.0
        )

        state = store.load()
        active_id = state.get("active_generation_id")
        active_record = state["generations"][active_id]
        major = int(active_record["major"])
        bulk_minor = final_spec.class_by_id("bulk").minor
        bulk_classid = f"{major}:{bulk_minor}"
        before_bytes = int(stats_before.get(bulk_classid, {}).get("bytes", 0))
        after_bytes = int(stats_after.get(bulk_classid, {}).get("bytes", 0))
        measure_duration = max(0.001, mono_after - mono_before)
        measured_bulk_bps = (after_bytes - before_bytes) * 8.0 / measure_duration
        expected_bulk_bps = float(final_spec.class_by_id("bulk").rate_bits)
        rate_error = abs(measured_bulk_bps - expected_bulk_bps) / expected_bulk_bps

        active_class_ids = {f"1:{major}", f"{major}:{final_spec.fallback_minor}"}
        for class_spec in final_spec.classes:
            active_class_ids.add(f"{major}:{int(class_spec.minor)}")
        stale_hits: Dict[str, int] = {}
        for classid, after_entry in stats_after.items():
            if classid in active_class_ids:
                continue
            delta = after_entry.get("bytes", 0) - stats_before.get(classid, {}).get("bytes", 0)
            if delta > 0:
                stale_hits[classid] = delta

        status = reconciler.status(final_spec)
        audit = status.get("audit") or {}
        report["metrics"] = {
            "baseline_business_p99_ms": round(baseline_p99, 4),
            "final_business_p99_ms": round(final_p99, 4),
            "latency_increase_pct": round(latency_increase_pct, 3),
            "baseline_samples": len(baseline_rtt),
            "final_samples": len(final_rtt),
            "workload_errors": workload.errors,
            "latency_probe_stderr": probe_stderr[-500:],
            "bulk_classid": bulk_classid,
            "bulk_measured_mbit_s": round(measured_bulk_bps / 1_000_000, 3),
            "bulk_expected_mbit_s": round(expected_bulk_bps / 1_000_000, 3),
            "bulk_rate_error_pct": round(rate_error * 100.0, 3),
            "measurement_seconds": round(measure_duration, 3),
            "stale_class_byte_hits": stale_hits,
            "monitor_samples": monitor_samples,
            "root_missing_samples": root_missing_samples,
            "dangling_filters": monitor_dangling,
        }
        report["checks"]["baseline_p99_samples"] = len(baseline_rtt) >= 100
        report["checks"]["final_p99_samples"] = len(final_rtt) >= 100
        report["checks"]["p99_increase_within_10pct"] = latency_increase_pct <= 10.0
        report["checks"]["rate_error_within_3pct"] = rate_error < 0.03
        report["checks"]["no_stale_class_hits"] = not stale_hits
        report["checks"]["no_dangling_filters"] = not audit.get("violations") and not status.get("dangling_filters") and not monitor_dangling
        report["checks"]["root_qdisc_always_present"] = root_missing_samples == 0
        report["checks"]["final_audit_ok"] = bool(audit.get("ok"))

        rollback_started = time.monotonic()
        rollback = reconciler.rollback()
        rollback_elapsed = (time.monotonic() - rollback_started) * 1000.0
        report["rollback_probe"] = {
            "ok": rollback.ok,
            "elapsed_ms": round(rollback_elapsed, 2),
            "to_generation": rollback.to_generation_id,
            "audit_ok": bool((rollback.audit or {}).get("ok")),
            "error": rollback.error,
        }
        report["checks"]["rollback_under_2_seconds"] = rollback.ok and rollback_elapsed < 2000.0

        if topology.stats_file.exists():
            try:
                report["receiver_stats"] = json.loads(topology.stats_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        report["ok"] = all(bool(value) for key, value in report["checks"].items() if key.startswith(("baseline", "final", "p99", "rate", "no_", "root", "rollback")))
        return report
    finally:
        if monitor is not None:
            monitor.stop()
        if workload is not None:
            workload.stop()
        if latency_probe is not None and latency_probe.poll() is None:
            latency_probe.terminate()
            try:
                latency_probe.wait(timeout=2)
            except subprocess.TimeoutExpired:
                latency_probe.kill()
        if topology is not None and not keep:
            topology.cleanup()
        elif topology is not None:
            report["topology_left_for_inspection"] = {
                "controller_if": CONTROLLER_IF,
                "receiver_pid": topology.receiver_process.pid,
                "log": str(topology.receiver_log),
            }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run real veth HTB acceptance traffic and chaos.")
    parser.add_argument("--duration", type=float, default=12.0)
    parser.add_argument("--chaos-rounds", type=int, default=6)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--workdir", default=None)
    args = parser.parse_args(argv)
    report = run_acceptance(
        duration=args.duration,
        chaos_rounds=args.chaos_rounds,
        keep=args.keep,
        workdir=args.workdir,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
