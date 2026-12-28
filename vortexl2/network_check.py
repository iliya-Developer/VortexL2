"""
VortexL2 Network Diagnostics & Route Conflict Checker

Provides fast local routing conflict detection, free subnet suggestions,
interface traffic stats, and real end-to-end tunnel connectivity probes.
"""

import ipaddress
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


def get_system_routes() -> List[Tuple[ipaddress.IPv4Network, str]]:
    """Return active IPv4 routes as (network, interface) tuples, excluding default 0.0.0.0/0."""
    routes: List[Tuple[ipaddress.IPv4Network, str]] = []
    try:
        res = subprocess.run(
            ["ip", "-4", "route", "show"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            return routes

        for line in res.stdout.splitlines():
            tokens = line.strip().split()
            if not tokens:
                continue
            dest = tokens[0]
            if dest == "default":
                continue
            iface = ""
            if "dev" in tokens:
                idx = tokens.index("dev")
                if idx + 1 < len(tokens):
                    iface = tokens[idx + 1]
            try:
                net = ipaddress.IPv4Network(dest if "/" in dest else f"{dest}/32", strict=False)
                if net.prefixlen == 0:
                    continue
                routes.append((net, iface))
            except ValueError:
                continue
    except Exception:
        pass
    return routes


def check_subnet_conflict(
    ip_or_cidr: str,
    exclude_ifaces: Optional[Set[str]] = None,
) -> Optional[str]:
    """Check if an IP or CIDR overlaps with any existing system route.

    Returns a human-readable conflict description, or None if free.
    """
    if not ip_or_cidr:
        return None
    exclude = exclude_ifaces or set()
    try:
        candidate_str = ip_or_cidr.strip()
        if "/" not in candidate_str:
            candidate_str = f"{candidate_str}/30"
        candidate = ipaddress.IPv4Network(candidate_str, strict=False)
    except ValueError:
        return None

    for net, iface in get_system_routes():
        if iface and iface in exclude:
            continue
        if candidate.overlaps(net):
            iface_label = f" on {iface}" if iface else ""
            return f"Overlaps with existing route {net}{iface_label}"
    return None


def suggest_free_subnets(count: int = 3, prefix: int = 30) -> List[str]:
    """Suggest non-conflicting private/CGNAT subnets based on current routing table."""
    existing = [net for net, _ in get_system_routes()]
    candidates = [
        f"10.200.{i}.0/{prefix}" for i in range(1, 20)
    ] + [
        f"172.28.{i}.0/{prefix}" for i in range(1, 20)
    ] + [
        f"100.64.{i}.0/{prefix}" for i in range(1, 20)
    ] + [
        f"192.168.{i}.0/{prefix}" for i in range(240, 255)
    ]

    free: List[str] = []
    for cidr in candidates:
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError:
            continue
        if not any(net.overlaps(r) for r in existing):
            free.append(cidr)
            if len(free) >= count:
                break
    return free


def format_bytes(num_bytes: int) -> str:
    """Format byte count into human-readable string."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f}{unit}" if unit != "B" else f"{int(val)}B"
        val /= 1024.0
    return f"{int(num_bytes)}B"


def get_interface_traffic(interface_name: str) -> Tuple[int, int]:
    """Return (rx_bytes, tx_bytes) for a network interface."""
    stats_dir = Path(f"/sys/class/net/{interface_name}/statistics")
    if not stats_dir.exists():
        return 0, 0
    try:
        rx = int((stats_dir / "rx_bytes").read_text().strip())
        tx = int((stats_dir / "tx_bytes").read_text().strip())
        return rx, tx
    except Exception:
        return 0, 0


def probe_tunnel_connectivity(
    remote_tunnel_ip: Optional[str],
    interface_name: Optional[str] = None,
    timeout_sec: int = 1,
) -> Dict[str, Any]:
    """Probe real end-to-end reachability over the tunnel via ICMP ping."""
    rx_bytes, tx_bytes = get_interface_traffic(interface_name) if interface_name else (0, 0)
    result: Dict[str, Any] = {
        "reachable": False,
        "latency_ms": None,
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
    }
    if not remote_tunnel_ip:
        return result

    cmd = ["ping", "-c", "1", "-W", str(timeout_sec)]
    if interface_name and Path(f"/sys/class/net/{interface_name}").exists():
        cmd.extend(["-I", interface_name])
    cmd.append(remote_tunnel_ip.strip())

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 2)
        if proc.returncode == 0:
            result["reachable"] = True
            match = re.search(r"time[=<]\s*([\d.]+)\s*ms", proc.stdout)
            if match:
                result["latency_ms"] = float(match.group(1))
    except Exception:
        pass
    return result
