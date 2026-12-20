"""Read and mutate the kill-switch state file.

Only root may mutate: the state decides whether traffic is blocked, so a user
process must not be able to disarm the switch by editing a file.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import policy  # noqa: E402


def _require_root() -> None:
    if os.geteuid() != 0:
        raise SystemExit("run with sudo: the state controls the packet filter")


def _write(path: Path, state: policy.State) -> None:
    data = {
        "version": 1,
        "mode": state.mode,
        "armed": state.armed,
        "paused_until": state.paused_until,
        "endpoints": state.endpoints,
        "lan_cidrs": state.lan_cidrs,
        "auto_endpoint": state.auto_endpoint,
    }
    policy.parse(json.dumps(data))  # validate before touching the file
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def parse_tunnel_routes(text: str) -> bool:
    """True when a default or half-default route points at a tunnel interface."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        destination, _gateway, _flags, interface = parts[:4]
        if interface.startswith("utun") and destination in {
            "default", "0/1", "128/1",
            "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1",
        }:
            return True
    return False


def tunnel_up() -> bool:
    """True when the default or half-default route goes through a tunnel."""
    try:
        out = subprocess.run(
            ["/usr/sbin/netstat", "-rn", "-f", "inet"],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return False
    return parse_tunnel_routes(out)


def report(state: policy.State, now: float) -> str:
    current = policy.status(state, now)
    if current == "armed" and not tunnel_up():
        return "armed (no tunnel)"
    return current


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="statecli")
    parser.add_argument("--state", default=policy.STATE_PATH)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status")
    sub.add_parser("refresh-endpoint")
    sub.add_parser("on")
    sub.add_parser("off")
    sub.add_parser("resume")

    pause = sub.add_parser("pause")
    pause.add_argument("minutes", type=int)

    endpoint = sub.add_parser("endpoint")
    endpoint.add_argument("value", nargs="?")
    endpoint.add_argument("--clear", action="store_true")

    args = parser.parse_args(argv)
    path = Path(args.state)

    if args.cmd == "status":
        try:
            state = policy.load(str(path))
        except policy.StateError as exc:
            print(f"state unreadable: {exc}")
            return 2
        print(report(state, time.time()))
        for value in state.endpoints:
            print(value)
        return 0

    _require_root()

    if args.cmd == "refresh-endpoint":
        try:
            current = policy.load(str(path))
        except policy.StateError:
            current = policy.State()
        if not current.auto_endpoint:
            return 0
        try:
            dump = subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-i"],
                capture_output=True, text=True, timeout=10,
            ).stdout
        except Exception:
            dump = ""
        found = policy.detect_endpoints(dump)
        if not found:
            return 0
        if current.endpoints == found:
            return 0
        current.endpoints = found
        _write(path, current)
        print(f"endpoint {found[0]}", file=sys.stderr)
        return 0

    try:
        state = policy.load(str(path))
    except policy.StateError:
        state = policy.State()

    if args.cmd == "on":
        state.armed = True
        state.paused_until = 0.0
    elif args.cmd == "off":
        state.armed = False
        state.paused_until = 0.0
    elif args.cmd == "resume":
        state.armed = True
        state.paused_until = 0.0
    elif args.cmd == "pause":
        if args.minutes < 1:
            raise SystemExit("pause needs at least 1 minute")
        state.armed = True
        state.paused_until = time.time() + args.minutes * 60
    elif args.cmd == "endpoint":
        state.auto_endpoint = False
        if args.clear:
            state.endpoints = []
        elif args.value:
            if args.value not in state.endpoints:
                state.endpoints.append(args.value)
        else:
            raise SystemExit("endpoint needs a value or --clear")
        if not state.endpoints:
            print("warning: no endpoints; the switch will not block anything until one is set", file=sys.stderr)

    _write(path, state)
    print(policy.status(state, time.time()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
