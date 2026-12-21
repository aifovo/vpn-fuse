"""Read and mutate the kill-switch state file.

Only root may mutate: the state decides whether traffic is blocked, so a user
process must not be able to disarm the switch by editing a file.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import policy  # noqa: E402

PROBE_DEADLINE = 15.0
MAX_CANDIDATES = 16
_APPEX_RE = re.compile(
    r"^/Applications/(?:.+/)?[^/]+\.app/Contents/(?:PlugIns/)?[^/]+\.appex/Contents/MacOS/[^/]+$"
)
_SYSEXT_RE = re.compile(
    r"^/Library/SystemExtensions/[^/]+/[^/]+\.systemextension/Contents/MacOS/[^/]+$"
)


@dataclass
class ProbeResult:
    status: str
    data: str = ""
    reason: str = ""


@dataclass
class ProviderProbe:
    status: str
    processes: list = field(default_factory=list)
    reason: str = ""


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
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".state.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(data, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _run_command(args: list[str], timeout: float, deadline: float | None = None,
                 strict: bool = True, empty_codes: tuple = (),
                 merge_err: bool = False, allow_empty_ok: bool = False) -> ProbeResult:
    now = time.monotonic()
    if deadline is None:
        deadline = now + timeout + 1.0
    remaining = deadline - now
    if remaining <= 0:
        return ProbeResult("failed", reason="probe deadline exceeded")
    timeout = min(timeout, remaining)
    env = dict(os.environ)
    env.update({"LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return ProbeResult("failed", reason="timeout")
    except OSError as exc:
        return ProbeResult("failed", reason=str(exc))
    errors = "strict" if strict else "replace"
    try:
        out = proc.stdout.decode("utf-8", errors)
        err = proc.stderr.decode("utf-8", errors)
    except UnicodeDecodeError:
        return ProbeResult("failed", reason="decode error")
    data = out + (err if merge_err else "")
    if proc.returncode in empty_codes and not out.strip():
        return ProbeResult("empty")
    if proc.returncode != 0:
        return ProbeResult("failed", reason=f"exit {proc.returncode}")
    if not data.strip():
        if allow_empty_ok:
            return ProbeResult("ok")
        return ProbeResult("empty")
    return ProbeResult("ok", data=data)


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
    result = _run_command(
        ["/usr/sbin/netstat", "-rn", "-f", "inet"], timeout=5.0
    )
    if result.status != "ok":
        return False
    return parse_tunnel_routes(result.data)


def parse_all_processes(text: str) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and parts[0].isdigit():
            entries.append((parts[0], parts[1], parts[2]))
    return entries


def parse_vpn_service_ids(text: str) -> list[str]:
    """UUIDs of connected Network Extension services in `scutil --nc list`."""
    service_ids: list[str] = []
    hyphenated = re.compile(
        r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
        r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"
    )
    for line in text.splitlines():
        if "(Connected)" not in line:
            continue
        match = hyphenated.search(line)
        if match and match.group(0) not in service_ids:
            service_ids.append(match.group(0))
    return service_ids


def parse_nc_show(text: str) -> tuple[str, str] | None:
    """Extract one provider bundle id and one sane DesignatedRequirement."""
    providers = re.findall(
        r"^\s*NEProviderBundleIdentifier\s*:\s*(\S+)\s*$", text, re.M
    )
    requirements = re.findall(
        r"^\s*DesignatedRequirement\s*:\s*(.+?)\s*$", text, re.M
    )
    if len(providers) != 1:
        return None
    provider = providers[0]
    if not re.match(r"^[A-Za-z0-9._-]+$", provider):
        return None
    if len(requirements) > 1:
        return None
    if not requirements:
        return None
    requirement = requirements[0]
    if len(requirement) > 4096 or any(ord(ch) < 32 for ch in requirement):
        return None
    if "anchor apple generic" not in requirement:
        return None
    if f'identifier "{provider}"' not in requirement:
        return None
    if re.search(r"\b(cdhash|not)\b", requirement, re.I):
        return None
    depth = 0
    quoted = False
    escaped = False
    for ch in requirement:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quoted:
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
            continue
        if quoted:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return None
    if quoted or depth != 0:
        return None
    if re.search(r"(?<!\()\bor\b", requirement):
        # Top-level OR could widen the requirement beyond the provider id.
        top = []
        depth = 0
        quoted = False
        token = []
        for ch in requirement:
            if ch == '"':
                quoted = not quoted
            if not quoted and ch == "(":
                depth += 1
            elif not quoted and ch == ")":
                depth -= 1
            if not quoted and depth == 0 and (ch.isalpha() or ch == "_"):
                token.append(ch)
            else:
                if token:
                    top.append("".join(token))
                    token = []
        if token:
            top.append("".join(token))
        if "or" in top:
            return None
    return provider, requirement


def _allowed_provider_path(executable: str) -> bool:
    if not executable.startswith("/"):
        return False
    canonical = os.path.realpath(executable)
    if canonical != executable:
        return False
    return bool(_APPEX_RE.match(canonical) or _SYSEXT_RE.match(canonical))


def _codesign_info(text: str) -> dict:
    info: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            info.setdefault(key.strip(), value.strip())
    return info


def _verify_process_instance(processes: list, deadline: float) -> bool:
    result = _run_command(
        ["/bin/ps", "-ww", "-axo", "pid=,start=,comm="],
        timeout=3.0, deadline=deadline, strict=False,
    )
    if result.status != "ok":
        return False
    current = {pid: (start, comm) for pid, start, comm in parse_all_processes(result.data)}
    for pid, start, executable, _provider in processes:
        entry = current.get(pid)
        if entry is None:
            return False
        if entry[0] != start or os.path.realpath(entry[1]) != os.path.realpath(executable):
            return False
    return True


def resolve_provider_pids(deadline: float | None = None) -> ProviderProbe:
    """Resolve verified running extension PIDs for connected NE services."""
    if deadline is None:
        deadline = time.monotonic() + PROBE_DEADLINE
    listed = _run_command(
        ["/usr/sbin/scutil", "--nc", "list"], timeout=3.0, deadline=deadline
    )
    if listed.status == "failed":
        return ProviderProbe("failed", reason=f"scutil list: {listed.reason}")
    if listed.status == "empty":
        return ProviderProbe("empty", reason="no connected Network Extension service")
    service_ids = parse_vpn_service_ids(listed.data)
    if not service_ids:
        return ProviderProbe("empty", reason="no connected Network Extension service")
    providers: dict[str, str] = {}
    for service_id in service_ids:
        shown = _run_command(
            ["/usr/sbin/scutil", "--nc", "show", service_id],
            timeout=3.0, deadline=deadline,
        )
        if shown.status == "failed":
            return ProviderProbe("failed", reason=f"scutil show: {shown.reason}")
        if shown.status == "empty":
            return ProviderProbe("failed", reason=f"empty scutil show for {service_id}")
        parsed = parse_nc_show(shown.data)
        if parsed is None:
            if "NEProviderBundleIdentifier" in shown.data or "DesignatedRequirement" in shown.data:
                return ProviderProbe("failed", reason="invalid provider metadata")
            continue
        provider, requirement = parsed
        providers[provider] = requirement
    if not providers:
        return ProviderProbe("empty", reason="no verified Network Extension provider")

    process_list = _run_command(
        ["/bin/ps", "-ww", "-axo", "pid=,start=,comm="],
        timeout=3.0, deadline=deadline, strict=False,
    )
    if process_list.status == "failed":
        return ProviderProbe("failed", reason=f"ps: {process_list.reason}")
    if process_list.status == "empty":
        return ProviderProbe("empty", reason="no running processes")
    candidates = []
    seen = set()
    for pid, start, executable in parse_all_processes(process_list.data):
        if not _allowed_provider_path(executable):
            continue
        key = (pid, start, executable)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(key)
        if len(candidates) >= MAX_CANDIDATES:
            break
    if not candidates:
        return ProviderProbe("empty", reason="no provider extension process")

    verified = []
    for pid, start, executable in candidates:
        if time.monotonic() >= deadline:
            return ProviderProbe("failed", reason="probe deadline exceeded")
        described = _run_command(
            ["/usr/bin/codesign", "-dv", "--verbose=4", pid],
            timeout=4.0, deadline=deadline, merge_err=True,
        )
        if described.status != "ok":
            continue
        info = _codesign_info(described.data)
        identifier = info.get("Identifier", "")
        if identifier not in providers:
            continue
        if info.get("Signature") == "adhoc":
            continue
        team = info.get("TeamIdentifier", "")
        if not team or team == "not set":
            continue
        actual = info.get("Executable", executable)
        if not _allowed_provider_path(actual):
            continue
        requirement = providers[identifier]
        verified_result = _run_command(
            ["/usr/bin/codesign", "--verify", "--strict", "-R",
             f"=({requirement}) and anchor apple generic", pid],
            timeout=5.0, deadline=deadline, allow_empty_ok=True,
        )
        if verified_result.status != "ok":
            continue
        verified.append((pid, start, actual, identifier))

    if not verified:
        return ProviderProbe("empty", reason="no verified provider process")
    if len({item[3] for item in verified}) > 1:
        return ProviderProbe("failed", reason="multiple connected providers are ambiguous")
    return ProviderProbe("ok", processes=verified)


def probe_lsof_endpoints(pids: list[str], deadline: float | None = None) -> ProbeResult:
    if not pids:
        return ProbeResult("empty", reason="no verified provider PID")
    if deadline is None:
        deadline = time.monotonic() + PROBE_DEADLINE
    result = _run_command(
        ["/usr/sbin/lsof", "-nP", "-F", "pPcn0", "-a", "-p", ",".join(pids), "-i"],
        timeout=5.0, deadline=deadline, empty_codes=(1,), strict=False,
    )
    if result.status != "ok":
        return result
    endpoints = policy.detect_endpoints(result.data)
    if not endpoints:
        return ProbeResult("empty", reason="no external server sockets")
    return ProbeResult("ok", data="\n".join(endpoints))


def _state_digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def apply_status_for(path: Path) -> tuple[bool, str, float]:
    """Return whether the current desired state was confirmed applied."""
    record = path.with_name("apply-status.json")
    current = _state_digest(path)
    if not current:
        return False, "unknown", 0.0
    try:
        data = json.loads(record.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False, "unknown", 0.0
    if not isinstance(data, dict) or data.get("version") != 1:
        return False, "unknown", 0.0
    if data.get("state_digest") != current or data.get("outcome") not in ("ok", "error"):
        return False, "unknown", 0.0
    updated = data.get("updated_at", 0)
    if isinstance(updated, bool) or not isinstance(updated, (int, float)):
        updated = 0.0
    outcome = data["outcome"]
    return outcome == "ok", outcome, float(updated)


def report(state: policy.State, now: float) -> str:
    current = policy.status(state, now)
    if current == "armed" and not tunnel_up():
        return "armed (no tunnel)"
    return current


def lock_exec(path: Path, timeout: float, command: list[str]) -> int:
    _require_root()
    os.umask(0o077)
    lock_path = path.with_name("apply.lockfile")
    os.makedirs(str(lock_path.parent), exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    print("apply busy: lock timeout", file=sys.stderr)
                    return 75
                time.sleep(0.1)
        os.set_inheritable(fd, True)
        if not command:
            return 2
        proc = subprocess.Popen(command, pass_fds=(fd,), start_new_session=True)
        try:
            return proc.wait(timeout=45.0)
        except subprocess.TimeoutExpired:
            print("apply timeout: critical section exceeded", file=sys.stderr)
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
            return 76
    finally:
        os.close(fd)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="statecli")
    parser.add_argument("--state", default=policy.STATE_PATH)
    sub = parser.add_subparsers(dest="cmd", required=True)

    status_cmd = sub.add_parser("status")
    status_cmd.add_argument("--json", action="store_true")
    sub.add_parser("mode")
    sub.add_parser("refresh-endpoint")
    sub.add_parser("on")
    sub.add_parser("off")
    sub.add_parser("resume")
    sub.add_parser("reset")

    pause = sub.add_parser("pause")
    pause.add_argument("minutes", type=int)

    endpoint = sub.add_parser("endpoint")
    endpoint.add_argument("value", nargs="?")
    endpoint.add_argument("--clear", action="store_true")
    endpoint.add_argument("--auto", action="store_true")
    endpoint.add_argument("--manual", action="store_true")
    endpoint.add_argument("--replace", action="store_true")

    lock_cmd = sub.add_parser("lock-exec")
    lock_cmd.add_argument("--timeout", type=float, default=60.0)
    lock_cmd.add_argument("command", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    path = Path(args.state)

    if args.cmd == "status":
        try:
            state = policy.load(str(path))
        except policy.StateError as exc:
            message = f"state unreadable: {exc}"
            if args.json:
                print(message, file=sys.stderr)
                return 2
            print(message)
            return 2
        if args.json:
            confirmed, outcome, updated = apply_status_for(path)
            data = {
                "schema": 1,
                "status": report(state, time.time()),
                "endpoints": list(state.endpoints),
                "auto_endpoint": bool(state.auto_endpoint),
                "paused_until": float(state.paused_until),
                "armed": bool(state.armed),
                "apply_confirmed": confirmed,
                "apply_outcome": outcome,
                "apply_updated_at": updated,
            }
            print(json.dumps(data, ensure_ascii=False))
            return 0
        print(report(state, time.time()))
        for value in state.endpoints:
            print(value)
        return 0

    if args.cmd == "mode":
        try:
            state = policy.load(str(path))
        except policy.StateError as exc:
            print(f"state unreadable: {exc}", file=sys.stderr)
            return 2
        print("auto" if state.auto_endpoint else "manual")
        return 0

    _require_root()

    if args.cmd == "lock-exec":
        return lock_exec(path, args.timeout, args.command)

    if args.cmd == "refresh-endpoint":
        try:
            current = policy.load(str(path))
        except policy.StateError as exc:
            print(f"state unreadable: {exc}", file=sys.stderr)
            return 0
        if not current.auto_endpoint:
            return 0
        deadline = time.monotonic() + PROBE_DEADLINE
        probe = resolve_provider_pids(deadline)
        if probe.status == "failed":
            print(f"refresh failed: {probe.reason}", file=sys.stderr)
            return 0
        if probe.status == "empty":
            print(f"refresh: {probe.reason}", file=sys.stderr)
            return 0
        pids = [item[0] for item in probe.processes]
        sockets = probe_lsof_endpoints(pids, deadline)
        if sockets.status == "failed":
            print(f"refresh failed: {sockets.reason}", file=sys.stderr)
            return 0
        if sockets.status == "empty":
            print(f"refresh: {sockets.reason}", file=sys.stderr)
            return 0
        if not _verify_process_instance(probe.processes, deadline):
            print("refresh failed: provider process changed", file=sys.stderr)
            return 0
        found = sockets.data.splitlines()
        if not found or current.endpoints == found:
            return 0
        current.endpoints = found
        _write(path, current)
        print(f"endpoint {' '.join(found)}", file=sys.stderr)
        return 0

    if args.cmd == "reset":
        safe = policy.State(armed=False, endpoints=[], lan_cidrs=[], auto_endpoint=True)
        _write(path, safe)
        print("off")
        return 0

    try:
        state = policy.load(str(path))
    except policy.StateError as exc:
        print(f"state unreadable: {exc}", file=sys.stderr)
        return 2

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
        modes = sum(bool(flag) for flag in (args.auto, args.manual, args.replace, args.clear))
        if modes > 1:
            print("endpoint accepts only one mode flag", file=sys.stderr)
            return 2
        if args.auto:
            if args.value:
                print("endpoint --auto takes no value", file=sys.stderr)
                return 2
            state.auto_endpoint = True
        elif args.manual:
            if args.value:
                print("endpoint --manual takes no value", file=sys.stderr)
                return 2
            state.auto_endpoint = False
        elif args.replace:
            if not args.value:
                print("endpoint --replace needs a value", file=sys.stderr)
                return 2
            state.auto_endpoint = False
            state.endpoints = [args.value]
        elif args.clear:
            state.auto_endpoint = False
            state.endpoints = []
        elif args.value:
            state.auto_endpoint = False
            if args.value not in state.endpoints:
                state.endpoints.append(args.value)
        else:
            print("endpoint needs a value, --auto, --manual, --replace or --clear", file=sys.stderr)
            return 2
        if not state.endpoints:
            print("warning: no endpoints; the switch will not block anything until one is set", file=sys.stderr)

    try:
        _write(path, state)
    except policy.StateError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(policy.status(state, time.time()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
