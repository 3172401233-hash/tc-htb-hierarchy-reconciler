"""Small UDP/TCP traffic receiver used by the real-interface acceptance test."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Dict


UDP_PORTS = {
    12001: "bulk",
    12002: "video",
    12004: "control",
}
TCP_PORT = 12003


class UdpCounterProtocol(asyncio.DatagramProtocol):
    def __init__(self, stats: Dict[int, Dict[str, int]]):
        self.stats = stats
        self.transport = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        port = self.transport.get_extra_info("sockname")[1] if self.transport else 0
        entry = self.stats.setdefault(port, {"packets": 0, "bytes": 0})
        entry["packets"] += 1
        entry["bytes"] += len(data)


async def tcp_echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, stats: Dict[str, int]) -> None:
    try:
        while True:
            data = await reader.readexactly(128)
            stats["requests"] += 1
            stats["bytes"] += len(data)
            writer.write(data)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def interface_ready(interface: str) -> bool:
    result = subprocess.run(
        ["ip", "link", "show", "dev", interface],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return result.returncode == 0


def configure_interface(interface: str, address: str) -> None:
    for args in (
        ["ip", "link", "set", "lo", "up"],
        ["ip", "addr", "add", f"{address}/24", "dev", interface],
        ["ip", "link", "set", "dev", interface, "up"],
    ):
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        if result.returncode != 0 and not (
            "addr add" in args and "File exists" in (result.stderr or "")
        ):
            raise RuntimeError(" ".join(args) + " failed: " + (result.stderr or result.stdout).strip())


async def serve(args: argparse.Namespace) -> None:
    deadline = time.monotonic() + 15.0
    while not interface_ready(args.interface):
        if time.monotonic() > deadline:
            raise RuntimeError(f"interface {args.interface} did not appear")
        await asyncio.sleep(0.05)
    configure_interface(args.interface, args.address)

    stats: Dict[str, Dict[str, int]] = {
        "udp": {port: {"packets": 0, "bytes": 0} for port in UDP_PORTS},
        "tcp": {"requests": 0, "bytes": 0},
    }
    loop = asyncio.get_running_loop()
    endpoints = []
    for port in UDP_PORTS:
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda port=port: UdpCounterProtocol(stats["udp"]),
            local_addr=(args.address, port),
        )
        endpoints.append(transport)

    server = await asyncio.start_server(
        lambda reader, writer: tcp_echo_handler(reader, writer, stats["tcp"]),
        host=args.address,
        port=TCP_PORT,
    )

    ready = Path(args.ready_file)
    ready.parent.mkdir(parents=True, exist_ok=True)
    ready.write_text(json.dumps({"ready": True, "pid": os.getpid(), "address": args.address}), encoding="utf-8")

    stop = asyncio.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(signum, stop.set)
        except NotImplementedError:
            pass

    async def write_stats() -> None:
        stats_path = Path(args.stats_file)
        stats_path.parent.mkdir(parents=True, exist_ok=True)
        while not stop.is_set():
            tmp = stats_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(stats, sort_keys=True), encoding="utf-8")
            os.replace(tmp, stats_path)
            await asyncio.sleep(0.25)

    stats_task = asyncio.create_task(write_stats())
    await stop.wait()
    for transport in endpoints:
        transport.close()
    server.close()
    await server.wait_closed()
    stats_task.cancel()
    try:
        await stats_task
    except asyncio.CancelledError:
        pass
    Path(args.stats_file).write_text(json.dumps(stats, sort_keys=True), encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", dest="interface", required=True)
    parser.add_argument("--address", required=True)
    parser.add_argument("--stats-file", required=True)
    parser.add_argument("--ready-file", required=True)
    args = parser.parse_args(argv)
    asyncio.run(serve(args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
