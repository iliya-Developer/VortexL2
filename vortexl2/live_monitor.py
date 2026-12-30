"""
VortexL2 Live Traffic & Ping Monitor

Real-time Rich Live dashboard showing tunnel status, ping latency,
RX/TX throughput (Mbps), total traffic, and active forwarded port connections
across both L2TPv3 and EasyTier tunnels simultaneously.
"""

import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich import box

from .config import ConfigManager
from .forward import get_forward_manager, get_forward_mode
from .network_check import format_bytes, get_interface_traffic, probe_tunnel_connectivity


def count_active_port_connections(ports: List[int]) -> Dict[int, int]:
    """Count established/active socket connections per local forwarded port via ss."""
    counts: Dict[int, int] = {int(p): 0 for p in ports}
    if not ports:
        return counts

    port_set = set(counts.keys())
    try:
        res = subprocess.run(["ss", "-tnH", "state", "established"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                tokens = line.split()
                if len(tokens) >= 3:
                    local_addr = tokens[2]
                    m = re.search(r":(\d+)$", local_addr)
                    if m:
                        p = int(m.group(1))
                        if p in port_set:
                            counts[p] += 1
    except Exception:
        pass
    return counts


def format_rate_mbps(bytes_delta: int, elapsed_sec: float) -> str:
    """Format byte delta over elapsed seconds into Mbps or Kbps."""
    if elapsed_sec <= 0 or bytes_delta <= 0:
        return "0.00 Mbps"
    bps = (bytes_delta * 8.0) / elapsed_sec
    mbps = bps / 1_000_000.0
    if mbps >= 0.1:
        return f"{mbps:.2f} Mbps"
    kbps = bps / 1_000.0
    return f"{kbps:.1f} Kbps"


def _compute_rates(
    name: str,
    rx: int,
    tx: int,
    now: float,
    prev_samples: Dict[str, Tuple[int, int, float]],
) -> Tuple[str, str, float, float]:
    prev = prev_samples.get(name)
    if prev:
        dt = now - prev[2]
        rx_delta = max(0, rx - prev[0])
        tx_delta = max(0, tx - prev[1])
        rx_rate = format_rate_mbps(rx_delta, dt)
        tx_rate = format_rate_mbps(tx_delta, dt)
        rx_mbps = round((rx_delta * 8.0) / (dt * 1_000_000.0), 3) if dt > 0 else 0.0
        tx_mbps = round((tx_delta * 8.0) / (dt * 1_000_000.0), 3) if dt > 0 else 0.0
        return rx_rate, tx_rate, rx_mbps, tx_mbps
    return "0.00 Mbps", "0.00 Mbps", 0.0, 0.0


def collect_live_snapshot(
    prev_samples: Optional[Dict[str, Tuple[int, int, float]]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Tuple[int, int, float]]]:
    """Collect a single telemetry snapshot for all L2TPv3 and EasyTier tunnels and forwards."""
    if prev_samples is None:
        prev_samples = {}

    now = time.monotonic()
    forward_mode = get_forward_mode()
    new_samples: Dict[str, Tuple[int, int, float]] = {}
    tunnel_rows: List[Dict[str, Any]] = []

    # 1. L2TPv3 tunnels
    from .tunnel import TunnelManager
    for cfg in ConfigManager().get_all_tunnels():
        tm = TunnelManager(cfg)
        is_up = tm.check_tunnel_exists() and tm.check_session_exists()
        rx, tx = get_interface_traffic(cfg.interface_name)
        rx_rate, tx_rate, rx_mbps, tx_mbps = _compute_rates(cfg.name, rx, tx, now, prev_samples)
        new_samples[cfg.name] = (rx, tx, now)

        latency_ms: Optional[float] = None
        reachable = False
        if is_up:
            probe = probe_tunnel_connectivity(cfg.remote_forward_ip, cfg.interface_name, timeout_sec=1)
            reachable = probe["reachable"]
            latency_ms = probe["latency_ms"]

        tunnel_rows.append({
            "name": cfg.name,
            "type": "l2tpv3",
            "interface": cfg.interface_name,
            "local_ip": cfg.interface_ip,
            "remote_ip": cfg.remote_forward_ip or cfg.remote_ip or "-",
            "running": is_up,
            "reachable": reachable,
            "status": "Connected" if (is_up and reachable) else ("Up (No Peer Reply)" if is_up else "Stopped"),
            "latency_ms": latency_ms,
            "rx_rate": rx_rate,
            "tx_rate": tx_rate,
            "rx_mbps": rx_mbps,
            "tx_mbps": tx_mbps,
            "rx_bytes": rx,
            "tx_bytes": tx,
        })

    # 2. EasyTier tunnels
    from .easytier_manager import EasyTierConfigManager, EasyTierManager
    for cfg in EasyTierConfigManager().get_all_tunnels():
        mgr = EasyTierManager(cfg)
        is_running, status_text = mgr.get_status()
        rx, tx = get_interface_traffic(cfg.interface_name)
        rx_rate, tx_rate, rx_mbps, tx_mbps = _compute_rates(cfg.name, rx, tx, now, prev_samples)
        new_samples[cfg.name] = (rx, tx, now)

        latency_ms = None
        reachable = False
        if is_running:
            probe = probe_tunnel_connectivity(cfg.remote_forward_ip, cfg.interface_name, timeout_sec=1)
            reachable = probe["reachable"]
            latency_ms = probe["latency_ms"]

        tunnel_rows.append({
            "name": cfg.name,
            "type": "easytier",
            "interface": cfg.interface_name,
            "local_ip": cfg.local_ip,
            "remote_ip": cfg.remote_forward_ip or cfg.peer_ip or "-",
            "running": is_running,
            "reachable": reachable,
            "status": "Connected" if (is_running and reachable) else ("Running (No Ping)" if is_running else status_text),
            "latency_ms": latency_ms,
            "rx_rate": rx_rate,
            "tx_rate": tx_rate,
            "rx_mbps": rx_mbps,
            "tx_mbps": tx_mbps,
            "rx_bytes": rx,
            "tx_bytes": tx,
        })

    # 3. Paqet tunnels (raw-packet TCP/KCP — no dedicated virtual TUN interface)
    from .paqet_manager import PaqetConfigManager, PaqetManager
    for cfg in PaqetConfigManager().get_all_tunnels():
        mgr = PaqetManager(cfg)
        is_running, status_text = mgr.get_status()
        rx, tx = (0, 0)
        rx_rate, tx_rate, rx_mbps, tx_mbps = "0.00 Mbps", "0.00 Mbps", 0.0, 0.0
        new_samples[cfg.name] = (rx, tx, now)

        tunnel_rows.append({
            "name": cfg.name,
            "type": "paqet",
            "interface": cfg.interface_name,
            "local_ip": cfg.local_ip or "-",
            "remote_ip": f":{cfg.port}" if cfg.role == "server" else (cfg.server_addr or "-"),
            "role": cfg.role,
            "running": is_running,
            "reachable": is_running,
            "status": f"Running ({cfg.role.upper()})" if is_running else status_text,
            "latency_ms": None,
            "rx_rate": rx_rate,
            "tx_rate": tx_rate,
            "rx_mbps": rx_mbps,
            "tx_mbps": tx_mbps,
            "rx_bytes": rx,
            "tx_bytes": tx,
        })

    fwd_mgr = get_forward_manager(None)
    forwards = fwd_mgr.list_forwards() if fwd_mgr else []
    conn_counts = count_active_port_connections([int(f["port"]) for f in forwards])
    for fwd in forwards:
        fwd["connections"] = conn_counts.get(int(fwd["port"]), 0)

    snapshot = {
        "engines": ["l2tpv3", "easytier", "paqet"],
        "forward_mode": forward_mode,
        "timestamp": time.strftime("%H:%M:%S"),
        "tunnels": tunnel_rows,
        "forwards": forwards,
    }
    return snapshot, new_samples


def render_live_dashboard(snapshot: Dict[str, Any]) -> Group:
    """Render Rich renderables for the live monitor dashboard."""
    l2tp_count = sum(1 for t in snapshot["tunnels"] if t.get("type") == "l2tpv3")
    et_count = sum(1 for t in snapshot["tunnels"] if t.get("type") == "easytier")
    pq_count = sum(1 for t in snapshot["tunnels"] if t.get("type") == "paqet")
    header = Panel(
        f"[bold cyan]VortexL2 Live Monitor[/]  |  "
        f"Tunnels: [green]L2TPv3:{l2tp_count} + EasyTier:{et_count} + Paqet:{pq_count}[/]  |  "
        f"Forward: [yellow]{snapshot['forward_mode'].upper()}[/]  |  "
        f"Updated: [white]{snapshot['timestamp']}[/]  |  "
        f"[dim]Press Ctrl+C to return[/]",
        border_style="cyan",
        box=box.ROUNDED,
    )

    tun_table = Table(title="Live Tunnel Telemetry", box=box.ROUNDED, expand=True)
    tun_table.add_column("Tunnel", style="magenta")
    tun_table.add_column("Type", style="cyan")
    tun_table.add_column("Iface", style="yellow")
    tun_table.add_column("Target", style="cyan")
    tun_table.add_column("Status", style="white")
    tun_table.add_column("Ping", justify="right")
    tun_table.add_column("RX Rate", style="green", justify="right")
    tun_table.add_column("TX Rate", style="blue", justify="right")
    tun_table.add_column("Total RX / TX", style="white", justify="right")

    if not snapshot["tunnels"]:
        tun_table.add_row("-", "-", "-", "-", "[yellow]No tunnels configured[/]", "-", "-", "-", "-")
    else:
        for t in snapshot["tunnels"]:
            if t["reachable"]:
                st_str = f"[green]{t['status']}[/]"
            elif t["running"]:
                st_str = f"[yellow]{t['status']}[/]"
            else:
                st_str = f"[red]{t['status']}[/]"

            lat = t["latency_ms"]
            if lat is None:
                lat_str = "[dim]-[/]"
            elif lat < 60:
                lat_str = f"[green]{lat:.1f} ms[/]"
            elif lat < 150:
                lat_str = f"[yellow]{lat:.1f} ms[/]"
            else:
                lat_str = f"[red]{lat:.1f} ms[/]"

            ttype = str(t.get("type", "l2tpv3")).upper()
            total_str = f"{format_bytes(t['rx_bytes'])} / {format_bytes(t['tx_bytes'])}"
            tun_table.add_row(
                t["name"],
                ttype,
                t["interface"],
                str(t["remote_ip"]),
                st_str,
                lat_str,
                t["rx_rate"],
                t["tx_rate"],
                total_str,
            )

    fwd_table = Table(title="Live Port Forwards", box=box.ROUNDED, expand=True)
    fwd_table.add_column("Port", style="cyan", justify="right")
    fwd_table.add_column("Proto", style="yellow")
    fwd_table.add_column("Tunnel", style="magenta")
    fwd_table.add_column("Remote Target", style="white")
    fwd_table.add_column("Status", style="white")
    fwd_table.add_column("Active Conns", style="green", justify="right")

    if not snapshot["forwards"]:
        fwd_table.add_row("-", "-", "-", "[dim]No active port forwards[/]", "-", "0")
    else:
        for f in snapshot["forwards"]:
            proto = str(f.get("protocol", "tcp")).upper()
            if proto == "BOTH":
                proto = "TCP+UDP"
            active = f.get("active", False)
            st = f.get("status_str") or ("active" if active else "inactive")
            st_fmt = f"[green]{st}[/]" if active else f"[red]{st}[/]"
            fwd_table.add_row(
                str(f["port"]),
                proto,
                f.get("tunnel", "-"),
                f.get("remote", "-"),
                st_fmt,
                str(f.get("connections", 0)),
            )

    return Group(header, tun_table, fwd_table)


def run_live_monitor(console: Optional[Console] = None, refresh_seconds: float = 2.0) -> None:
    """Run interactive Rich Live monitor until Ctrl+C."""
    con = console or Console()
    prev_samples: Dict[str, Tuple[int, int, float]] = {}

    snapshot, prev_samples = collect_live_snapshot(prev_samples)
    try:
        with Live(render_live_dashboard(snapshot), console=con, refresh_per_second=2, screen=True) as live:
            while True:
                time.sleep(refresh_seconds)
                snapshot, prev_samples = collect_live_snapshot(prev_samples)
                live.update(render_live_dashboard(snapshot))
    except KeyboardInterrupt:
        pass
