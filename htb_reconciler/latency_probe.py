"""Independent TCP request/response latency probe.

Running the probe in its own process keeps P99 measurements away from the
GIL and scheduler noise of the high-throughput UDP sender threads.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time
from pathlib import Path
from typing import List


def recv_exactly(sock: socket.socket, size: int) -> bytes:
    buffer = b""
    while len(buffer) < size:
        chunk = sock.recv(size - len(buffer))
        if not chunk:
            raise ConnectionError("closed")
        buffer += chunk
    return buffer


class Probe:
    def __init__(self, peer_ip: str, port: int, workers: int, interval: float, sample_path: Path):
        self.peer_ip = peer_ip
        self.port = port
        self.workers = workers
        self.interval = interval
        self.sample_path = sample_path
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.errors = 0
        self.count = 0
        self.threads: List[threading.Thread] = []
        self._handle = sample_path.open("a", encoding="utf-8")

    def start(self) -> None:
        for worker in range(self.workers):
            thread = threading.Thread(target=self.worker, args=(worker,), daemon=True, name=f"rtt-{worker}")
            thread.start()
            self.threads.append(thread)

    def stop(self) -> None:
        self.stop_event.set()
        for thread in self.threads:
            thread.join(timeout=2)
        with self.lock:
            self._handle.flush()
            self._handle.close()

    def record(self, rtt_ms: float) -> None:
        record = {"ts": time.time(), "rtt_ms": round(rtt_ms, 6)}
        with self.lock:
            self._handle.write(json.dumps(record, separators=(",", ":")) + "\n")
            self._handle.flush()
            self.count += 1

    def worker(self, worker: int) -> None:
        payload = bytes((worker + index) % 251 for index in range(128))
        sock: socket.socket | None = None
        while not self.stop_event.is_set():
            try:
                if sock is None:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    sock.settimeout(2.0)
                    sock.connect((self.peer_ip, self.port))
                started = time.perf_counter()
                sock.sendall(payload)
                recv_exactly(sock, len(payload))
                self.record((time.perf_counter() - started) * 1000.0)
                self.stop_event.wait(self.interval)
            except Exception:
                self.errors += 1
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                sock = None
                self.stop_event.wait(0.05)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--peer-ip", required=True)
    parser.add_argument("--port", type=int, default=12003)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--interval", type=float, default=0.02)
    parser.add_argument("--sample-file", required=True)
    args = parser.parse_args(argv)
    Path(args.sample_file).parent.mkdir(parents=True, exist_ok=True)
    probe = Probe(args.peer_ip, args.port, args.workers, args.interval, Path(args.sample_file))
    probe.start()
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        probe.stop()
        print(json.dumps({"samples": probe.count, "errors": probe.errors}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
