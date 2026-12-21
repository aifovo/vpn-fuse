"""Read and mutate the kill-switch state file.

Only root may mutate: the state decides whether traffic is blocked, so a user
process must not be able to disarm the switch by editing a file.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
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


def parse_extension_processes(text: str) -> list[tuple[str, str]]:
    """(pid, executable) for user-installed Network Extension .appex processes."""
    entries: list[tuple[str, str]] = []
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        pid, executable = parts
        if not pid.isdigit():
            continue
        if ".appex/Contents/MacOS/" not in executable:
            continue
        if executable.startswith(("/System/", "/usr/")):
            continue
        entries.append((pid, executable))
    return entries


def parse_all_processes(text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            entries.append((parts[0], parts[1]))
    return entries


def app_bundle_id(executable: str) -> str:
    match = re.match(r"^(.*\.app)/Contents/", executable)
    if not match:
        return ""
    info = Path(match.group(1)) / "Contents" / "Info.plist"
    try:
        data = plistlib.loads(info.read_bytes())
    except Exception:
        return ""
    value = data.get("CFBundleIdentifier")
    return value if isinstance(value, str) else ""


def parse_extension_pids(text: str) -> list[str]:
    return [pid for pid, _executable in parse_extension_processes(text)]


def parse_vpn_service_ids(text: str) -> list[str]:
    service_ids: list[str] = []
    for match in re.findall(
        r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
        r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b", text,
    ):
        if match not in service_ids:
            service_ids.append(match)
    return service_ids


def parse_provider_bundle_id(text: str) -> str | None:
    match = re.search(r"^\s*NEProviderBundleIdentifier\s*:\s*(\S+)", text, re.M)
    return match.group(1) if match else None


def network_extension_pids() -> tuple[list[str], list[str], bool]:
    """PIDs of running VPN extensions and their parent apps; service flag."""
    try:
        process_list = subprocess.run(
            ["/bin/ps", "-axo", "pid=,comm="],
            capture_output=True, text=True, timeout=5,
        ).stdout
        service_list = subprocess.run(
            ["/usr/sbin/scutil", "--nc", "list"],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return [], [], False
    entries = parse_all_processes(process_list)
    service_ids = parse_vpn_service_ids(service_list)
    if not service_ids:
        return parse_extension_pids(process_list), [], False
    providers: set[str] = set()
    for service_id in service_ids:
        try:
            shown = subprocess.run(
                ["/usr/sbin/scutil", "--nc", "show", service_id],
                capture_output=True, text=True, timeout=5,
            ).stdout
        except Exception:
            continue
        provider = parse_provider_bundle_id(shown)
        if provider:
            providers.add(provider)
    if not providers:
        extensions = parse_extension_pids(process_list)
        return extensions, [], True
    wanted_bundles: set[str] = set()
    for _pid, executable in entries:
        match = re.match(r"^(.*\.app)/Contents/", executable)
        if not match:
            continue
        bundle_path = match.group(1)
        bundle_id = app_bundle_id(executable)
        if bundle_id and any(
            provider == bundle_id or provider.startswith(bundle_id + ".")
            for provider in providers
        ):
            wanted_bundles.add(bundle_path)
    matching = [
        (pid, executable) for pid, executable in entries
        if any(executable.startswith(bundle + "/Contents/") for bundle in wanted_bundles)
    ]
    extensions = [
        pid for pid, executable in matching
        if ".appex/Contents/MacOS/" in executable
    ]
    main = [pid for pid, _executable in matching if pid not in extensions]
    return extensions, main, True


def lsof_endpoints(pids: list[str], all_endpoints: bool = False) -> list[str]:
    if pids:
        args = ["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(pids), "-i"]
    else:
        args = ["/usr/sbin/lsof", "-nP", "-i"]
    try:
        dump = subprocess.run(
            args, capture_output=True, text=True, timeout=10,
        ).stdout
    except Exception:
        return []
    if all_endpoints:
        return policy.detect_all_endpoints(dump)
    return policy.detect_endpoints(dump)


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
        extension_pids, app_pids, has_network_extensions = network_extension_pids()
        if has_network_extensions:
            # A configured VPN app is idle/disconnected: do not overwrite its
            # known endpoint with an arbitrary browser connection.
            server = lsof_endpoints(extension_pids) if extension_pids else []
            control = lsof_endpoints(app_pids, all_endpoints=True) if app_pids else []
            if server:
                found = list(server)
            elif control:
                found = list(current.endpoints)
                for endpoint in control:
                    if endpoint not in found:
                        found.append(endpoint)
            else:
                return 0
        else:
            found = lsof_endpoints([])
        if not found:
            return 0
        if current.endpoints == found:
            return 0
        current.endpoints = found
        _write(path, current)
        print(f"endpoint {' '.join(found)}", file=sys.stderr)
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
