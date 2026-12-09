"""Command line interface for HTB reconciliation."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from .model import ReconcileError, load_spec
from .reconciler import FaultPolicy, Reconciler
from .store import StateStore
from .tc import TcBackend


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m htb_reconciler.cli",
        description="Atomically reconcile a versioned Linux HTB hierarchy.",
    )
    parser.add_argument("--state-dir", default=".htb-state", help="durable state directory")
    parser.add_argument("--interface", "--dev", dest="interface", help="override the interface in the policy file")
    parser.add_argument("--sudo", action="store_true", help="prefix tc/ip commands with sudo -n")
    parser.add_argument("--netns", help="run tc/ip inside this named network namespace")
    parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    sub = parser.add_subparsers(dest="command", required=True)

    apply_parser = sub.add_parser("apply", help="apply a versioned HTB policy")
    apply_parser.add_argument("--config", required=True, help="JSON or YAML policy file")
    apply_parser.add_argument("--fault-point", help="inject a fault at a named phase")
    apply_parser.add_argument(
        "--fault-mode", choices=["exception", "kill"], default="exception",
        help="raise FaultInjected or SIGKILL the controller at the fault point",
    )
    apply_parser.add_argument("--no-rollback", action="store_true", help="disable automatic rollback")

    recover_parser = sub.add_parser("recover", help="recover an interrupted transaction")
    recover_parser.add_argument("--config", help="optional desired policy to resume/reconcile")
    recover_parser.add_argument(
        "--mode", choices=["auto", "forward", "rollback"], default="auto",
        help="auto completes a verified cutover or rolls back an incomplete transaction",
    )

    rollback_parser = sub.add_parser("rollback", help="switch to the retained previous generation")
    rollback_parser.add_argument("--generation", help="optional generation id")

    status_parser = sub.add_parser("status", help="show expected state, live audit and drift")
    status_parser.add_argument("--config", help="optional policy file for expected comparison")

    acceptance_parser = sub.add_parser("acceptance", help="run the real veth/traffic acceptance")
    acceptance_parser.add_argument("--duration", type=float, default=12.0)
    acceptance_parser.add_argument("--chaos-rounds", type=int, default=6)
    acceptance_parser.add_argument("--keep", action="store_true")
    return parser


def _print_json(payload: Dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False))


def _build_reconciler(args: argparse.Namespace, fault: Optional[FaultPolicy] = None) -> Reconciler:
    store = StateStore(args.state_dir)
    backend = TcBackend(sudo=args.sudo, netns=args.netns)
    return Reconciler(backend, store, fault=fault)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    try:
        if args.command == "apply":
            spec = load_spec(args.config)
            if args.interface:
                spec.interface = args.interface
            fault = FaultPolicy(point=args.fault_point, mode=args.fault_mode)
            reconciler = _build_reconciler(args, fault)
            result = reconciler.apply(spec, rollback_on_failure=not args.no_rollback)
            _print_json(result.to_dict())
            return 0 if result.ok else 1

        if args.command == "recover":
            reconciler = _build_reconciler(args)
            spec = None
            if args.config:
                spec = load_spec(args.config)
                if args.interface:
                    spec.interface = args.interface
            result = reconciler.recover(spec or args.config, mode=args.mode)
            _print_json(result.to_dict())
            return 0 if result.ok else 1

        if args.command == "rollback":
            reconciler = _build_reconciler(args)
            result = reconciler.rollback(generation_id=args.generation)
            _print_json(result.to_dict())
            return 0 if result.ok else 1

        if args.command == "status":
            spec = load_spec(args.config) if args.config else None
            if spec is not None and args.interface:
                spec.interface = args.interface
            reconciler = _build_reconciler(args)
            _print_json(reconciler.status(spec))
            return 0

        if args.command == "acceptance":
            from .acceptance import run_acceptance

            report = run_acceptance(duration=args.duration, chaos_rounds=args.chaos_rounds, keep=args.keep)
            _print_json(report)
            return 0 if report.get("ok") else 1

    except ReconcileError as exc:
        _print_json({"ok": False, "error": str(exc)})
        return 2
    except KeyboardInterrupt:
        _print_json({"ok": False, "error": "interrupted"})
        return 130
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
