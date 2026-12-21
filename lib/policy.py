"""Policy for the macOS kill switch: state validation and pf anchor rendering.

Pure functions only. Anything that touches the system lives in bin/ks-apply.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

MODES = ("always", "after_connect")
ANCHOR_NAME = "com.vpnfuse"
ANCHOR_PATH = "/Library/Application Support/VPNFuse/pf.anchor"
STATE_PATH = "/Library/Application Support/VPNFuse/state.json"

_ENDPOINT = re.compile(r"^(?P<host>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})(?:/(?P<proto>tcp|udp))?\Z")
_MAX_ENDPOINTS = 64
_MAX_LAN_CIDRS = 64


class StateError(ValueError):
    """State file is unusable; the caller must fail closed."""


@dataclass
class State:
    mode: str = "always"
    armed: bool = True
    paused_until: float = 0.0
    endpoints: list[str] = field(default_factory=list)
    lan_cidrs: list[str] = field(default_factory=list)
    auto_endpoint: bool = True

    def paused(self, now: float) -> bool:
        return self.paused_until > now

    def enforcing(self, now: float) -> bool:
        """Whether rules must block direct egress right now."""
        if not self.armed:
            return False
        return not self.paused(now)


def _cidr(value: str) -> str:
    if not isinstance(value, str):
        raise StateError("CIDR must be a string")
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise StateError(f"invalid CIDR: {value}") from exc
    if net.version != 4 or net.prefixlen == 0:
        raise StateError(f"invalid CIDR: {value}")
    return str(net)


def _endpoint(value: str):
    match = _ENDPOINT.match(value)
    if not match:
        raise StateError(f"invalid endpoint: {value}")
    try:
        host = ipaddress.ip_address(match.group("host"))
    except ValueError as exc:
        raise StateError(f"invalid endpoint: {value}") from exc
    port = int(match.group("port"))
    if not 0 < port < 65536:
        raise StateError(f"invalid port: {value}")
    proto = match.group("proto") or "tcp"
    return host, port, proto


def parse(raw: str) -> State:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise StateError("state is not valid JSON") from exc
    if not isinstance(data, dict):
        raise StateError("state must be an object")

    unknown = set(data) - {"version", "mode", "armed", "paused_until", "endpoints", "lan_cidrs", "auto_endpoint"}
    if unknown:
        raise StateError(f"unknown keys: {sorted(unknown)}")
    version = data.get("version")
    if type(version) is not int or version != 1:
        raise StateError("unsupported state version")

    mode = data.get("mode", "always")
    if not isinstance(mode, str) or mode not in MODES:
        raise StateError(f"unknown mode: {mode}")

    endpoints = data.get("endpoints", [])
    if not isinstance(endpoints, list) or len(endpoints) > _MAX_ENDPOINTS:
        raise StateError("endpoints must be a bounded list")
    for value in endpoints:
        if not isinstance(value, str):
            raise StateError("endpoint must be a string")
        _endpoint(value)

    lan = data.get("lan_cidrs", [])
    if not isinstance(lan, list) or len(lan) > _MAX_LAN_CIDRS:
        raise StateError("lan_cidrs must be a bounded list")

    armed = data.get("armed", True)
    if not isinstance(armed, bool):
        raise StateError("armed must be a boolean")

    paused = data.get("paused_until", 0.0)
    if isinstance(paused, bool) or not isinstance(paused, (int, float)):
        raise StateError("paused_until must be a finite number")
    try:
        paused_value = float(paused)
    except (OverflowError, TypeError, ValueError) as exc:
        raise StateError("paused_until out of range") from exc
    if not math.isfinite(paused_value):
        raise StateError("paused_until must be a finite number")

    if "auto_endpoint" in data:
        auto_endpoint = data["auto_endpoint"]
        if not isinstance(auto_endpoint, bool):
            raise StateError("auto_endpoint must be a boolean")
    else:
        # 0.1.0 wrote no auto_endpoint field. A populated list was a manual
        # endpoint there, so keep it manual instead of letting refresh replace it.
        auto_endpoint = not endpoints

    return State(
        mode=mode,
        armed=armed,
        paused_until=paused_value,
        endpoints=list(endpoints),
        lan_cidrs=[_cidr(value) for value in lan],
        auto_endpoint=auto_endpoint,
    )


def load(path: str = STATE_PATH) -> State:
    try:
        return parse(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise StateError(f"cannot read state: {exc}") from exc


def _external_remote(remote: str) -> str | None:
    if ":" not in remote:
        return None
    host, _, port = remote.rpartition(":")
    if not host or host.startswith(("127.", "10.", "192.168.", "169.254.")):
        return None
    if host.startswith("172."):
        try:
            second = int(host.split(".")[1])
        except (IndexError, ValueError):
            return None
        if 16 <= second <= 31:
            return None
    if host.startswith("[") or ":" in host:
        return None
    try:
        if not 0 < int(port) < 65536:
            return None
    except ValueError:
        return None
    return f"{host}:{port}"


def parse_lsof_fields(text: str) -> list[tuple[str, str, str, str]]:
    """Parse `lsof -F pPcn0` output into (pid, proto, remote, local) records."""
    records: list[tuple[str, str, str, str]] = []
    pid = ""
    proto = ""
    for field in text.split("\0"):
        field = field.lstrip("\r\n")
        if not field:
            continue
        tag, value = field[0], field[1:]
        if tag == "p":
            pid = value
            proto = ""
        elif tag == "f":
            proto = ""
        elif tag == "P":
            proto = value.lower()
        elif tag == "n":
            if pid and proto in ("tcp", "udp") and "->" in value:
                local, _, remote = value.partition("->")
                clean = _external_remote(remote)
                if clean is not None:
                    records.append((pid, proto, clean, local))
            proto = ""
    return records


def detect_endpoints(text: str) -> list[str]:
    """Choose VPN server endpoint(s) from a scoped `lsof -F pPcn0` dump.

    Only verified provider PIDs call this. UDP port 53 is never a candidate;
    one remote may expose both TCP and UDP endpoints.
    """
    counts: dict[str, int] = {}
    protocols: dict[str, set[str]] = {}
    for _pid, proto, remote, _local in parse_lsof_fields(text):
        if proto == "udp" and remote.endswith(":53"):
            continue
        counts[remote] = counts.get(remote, 0) + 1
        protocols.setdefault(remote, set()).add(proto)
    if not counts:
        return []
    best = max(counts, key=lambda ep: counts[ep])
    result: list[str] = []
    if "tcp" in protocols[best]:
        result.append(best)
    if "udp" in protocols[best]:
        result.append(best + "/udp")
    return result


def parse_ifconfig(text: str) -> list[str]:
    """Return the directly connected IPv4 subnets of one interface dump."""
    subnets: list[str] = []
    for line in text.splitlines():
        parts = line.split()
        if "inet " not in line or "netmask" not in parts:
            continue
        try:
            address = parts[parts.index("inet") + 1]
            mask = parts[parts.index("netmask") + 1]
        except (ValueError, IndexError):
            continue
        try:
            if address.startswith("0."):
                continue
            if mask.startswith("0x"):
                bits = bin(int(mask, 16)).count("1")
                mask = str(bits)
            net = ipaddress.IPv4Network(f"{address}/{mask}", strict=False)
        except ValueError:
            continue
        subnets.append(str(net))
    return subnets


def local_subnets(physical: list[str]) -> list[str]:
    """Subnets the machine is directly attached to; they never reach the internet."""
    found: list[str] = []
    for name in physical:
        try:
            text = subprocess.run(
                ["ifconfig", name], capture_output=True, text=True, timeout=5
            ).stdout
        except Exception:
            continue
        found.extend(parse_ifconfig(text))
    return found


def _route_network(destination: str, flags: str) -> str | None:
    """Normalize a netstat IPv4 route destination; reject default/broad routes."""
    address, slash, prefix = destination.partition("/")
    octets = address.split(".")
    if len(octets) > 4:
        return None
    try:
        numbers = [int(part) for part in octets]
    except ValueError:
        return None
    if any(not 0 <= number <= 255 for number in numbers):
        return None
    if slash:
        try:
            if not 0 <= int(prefix) <= 32:
                return None
        except ValueError:
            return None
        prefix_text = str(int(prefix))
    elif len(octets) <= 3:
        prefix_text = str(8 * len(octets))
    elif "H" in flags:
        prefix_text = "32"
    else:
        return None
    padded = ".".join(str(number) for number in numbers + [0] * (4 - len(numbers)))
    try:
        network = ipaddress.ip_network(f"{padded}/{prefix_text}", strict=False)
    except ValueError:
        return None
    if network.version != 4 or network.prefixlen <= 1:
        return None
    return str(network)


def parse_routes(text: str, physical: list[str]) -> list[str]:
    """Return specific gateway routes on physical interfaces.

    Split-tunneling VPN clients install these routes so selected destinations
    bypass the tunnel. The default route and broad /0, /1 routes stay blocked.
    """
    allowed = set(physical)
    found: list[str] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        destination, _gateway, flags, interface = parts[:4]
        if interface not in allowed or "G" not in flags or destination == "default":
            continue
        network = _route_network(destination, flags)
        if network is not None and network not in found:
            found.append(network)
    return found


def split_routes(physical: list[str]) -> list[str]:
    try:
        text = subprocess.run(
            ["/usr/sbin/netstat", "-rn", "-f", "inet"],
            capture_output=True, timeout=5,
        ).stdout.decode("utf-8", "replace")
    except Exception:
        return []
    return parse_routes(text, physical)


def render(state: State, now: float, physical: list[str], tunnels: list[str],
           extra_lan: list[str] | None = None,
           split_cidrs: list[str] | None = None) -> str:
    """Render the anchor. Every branch that cannot be evaluated fails closed.

    The exception is a state with no known server: a switch that cannot be
    satisfied must never be armed, because blocking without an allowed endpoint
    also blocks DHCP, the VPN handshake and the local network.
    """
    physical = [name for name in physical if name]
    if not physical:
        raise StateError("no physical interface to protect")

    lines = [
        f"# generated by vpn-fuse; mode={state.mode}",
        "set skip on lo0",
    ]

    enforcing = state.enforcing(now) and bool(state.endpoints)
    split = list(dict.fromkeys(split_cidrs or []))
    if split:
        lines.append("table <vpnfuse_split> { \\")
        for index in range(0, len(split), 8):
            chunk = ", ".join(split[index:index + 8])
            if index + 8 < len(split):
                chunk += ","
            lines.append(f"  {chunk} \\")
        lines.append("}")
    else:
        lines.append("table <vpnfuse_split> { }")

    if tunnels:
        lines.append("pass out quick on { %s } all" % " ".join(tunnels))
    lines.append("pass out quick on lo0 all")

    # Keep these exceptions identical whether enforcement is on or off. pf
    # keeps matching states across a reload, so arming must not cut a live
    # tunnel or a user-space VPN client's server connection.
    for value in state.endpoints:
        host, port, proto = _endpoint(value)
        lines.append(f"pass out quick inet proto {proto} to {host} port {port}")
    allowed = list(dict.fromkeys(state.lan_cidrs + (extra_lan or [])))
    for cidr in allowed:
        lines.append(f"pass out quick inet to {cidr}")
    # Some clients route part of the traffic through a root-owned helper;
    # without this the switch blocks every site the client sends directly.
    for name in physical:
        lines.append(f"pass out quick on {name} all user root")
    if split:
        for name in physical:
            lines.append(f"pass out quick on {name} inet to <vpnfuse_split>")
    lines.extend(_dhcp_rules())

    if enforcing:
        for name in physical:
            lines.append(f"block drop out quick on {name} inet all")
            # Reject rather than drop: a silent drop makes apps wait for the
            # IPv6 timeout instead of falling back to IPv4 through the tunnel.
            lines.append(f"block return out quick on {name} inet6 all")
    else:
        lines.append("pass out quick all")

    return "\n".join(lines) + "\n"


def _dhcp_rules() -> list[str]:
    """Without these a blocked machine cannot renew its lease and loses its IP."""
    return [
        "pass out quick inet proto udp from any port 68 to any port 67",
        "pass out quick inet proto udp from any port 67 to any port 68",
        "pass out quick inet6 proto udp from any port 546 to any port 547",
        "pass out quick inet6 proto udp from any port 547 to any port 546",
        "pass out quick inet6 proto icmp6 icmp6-type { 133 134 135 136 }",
    ]



def status(state: State, now: float) -> str:
    """Report only protection that actually exists.

    `armed` without an endpoint renders a pass-all anchor, so claiming "armed"
    there would promise a guarantee the filter does not provide.
    """
    if not state.armed:
        return "off"
    if state.paused(now):
        return "paused"
    if not state.endpoints:
        return "off (no endpoint)"
    return "armed"



def emergency(physical: list[str], tunnels: list[str]) -> str:
    """Rules used when the state cannot be read: deny direct egress, keep DHCP."""
    lines = ["# emergency: state unreadable", "set skip on lo0"]
    if tunnels:
        lines.append("pass out quick on { %s } all" % " ".join(tunnels))
    lines.append("pass out quick on lo0 all")
    lines.extend(_dhcp_rules())
    for name in physical:
        lines.append(f"block drop out quick on {name} inet all")
        lines.append(f"block return out quick on {name} inet6 all")
    return "\n".join(lines) + "\n"


def check(state_path: str, rules_path: str, now: float | None = None,
          fallback: bool = False) -> None:
    """Refuse rules that disagree with the state they were rendered for.

    A state that is paused or has no endpoint legitimately passes everything,
    so blocking rules are only consistent with a state that is enforcing.
    """
    import time as _time

    try:
        state = load(state_path)
    except StateError:
        if fallback:
            return
        raise StateError("state unreadable")
    rules = Path(rules_path).read_text()
    moment = _time.time() if now is None else now
    enforcing = state.armed and bool(state.endpoints) and not state.paused(moment)
    blocking = "block drop" in rules
    if blocking and not enforcing:
        raise StateError("refusing blocking rules for a non-enforcing state")
    if enforcing and not blocking:
        raise StateError("refusing to claim protection without blocking rules")


def _main(argv: list[str]) -> int:
    import argparse
    import time

    parser = argparse.ArgumentParser(prog="policy")
    sub = parser.add_subparsers(dest="cmd", required=True)
    render_cmd = sub.add_parser("render")
    render_cmd.add_argument("--state", required=True)
    render_cmd.add_argument("--physical", default="")
    render_cmd.add_argument("--tunnels", default="")
    render_cmd.add_argument("--lan", default="")
    render_cmd.add_argument("--split-routes", action="store_true")
    render_cmd.add_argument("--now", type=float, default=None)
    render_cmd.add_argument("--emergency", action="store_true")

    local_cmd = sub.add_parser("local-subnets")
    local_cmd.add_argument("--physical", default="")

    check_cmd = sub.add_parser("check")
    check_cmd.add_argument("--state", required=True)
    check_cmd.add_argument("--rules", required=True)
    check_cmd.add_argument("--fallback", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "local-subnets":
        print(" ".join(local_subnets(args.physical.split())))
        return 0

    if args.cmd == "check":
        try:
            check(args.state, args.rules, args.now if hasattr(args, "now") else None,
                  fallback=args.fallback)
        except StateError as exc:
            print(exc, file=sys.stderr)
            return 1
        return 0

    physical = args.physical.split()
    tunnels = args.tunnels.split()
    if args.emergency:
        sys.stdout.write(emergency(physical, tunnels))
        return 0
    try:
        current = load(args.state)
    except StateError as exc:
        print(exc, file=sys.stderr)
        return 2
    now = args.now if args.now is not None else time.time()
    split_cidrs = split_routes(physical) if args.split_routes else []
    sys.stdout.write(render(current, now, physical, tunnels, args.lan.split(), split_cidrs))
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(_main(sys.argv[1:]))
