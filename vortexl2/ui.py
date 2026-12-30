"""
VortexL2 Terminal User Interface

Rich-based TUI with ASCII banner and menu system.
"""

import ipaddress
import os
import subprocess
import sys
from typing import Optional

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.prompt import Prompt, Confirm
    from rich import box
except ImportError:
    print("Error: 'rich' library is required. Install with: pip install rich")
    sys.exit(1)

from . import __version__
from .config import TunnelConfig, ConfigManager
from .network_check import (
    check_subnet_conflict,
    format_bytes,
    probe_tunnel_connectivity,
    suggest_free_subnets,
)


console = Console()


def get_local_ip() -> Optional[str]:
    """Auto-detect the server's primary IPv4 address."""
    try:
        result = subprocess.run(
            ["ip", "-4", "route", "get", "8.8.8.8"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout:
            tokens = result.stdout.split()
            if "src" in tokens:
                idx = tokens.index("src")
                if idx + 1 < len(tokens) and is_valid_ip(tokens[idx + 1]):
                    return tokens[idx + 1]

        result = subprocess.run(
            ["hostname", "-I"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout.strip():
            for tok in result.stdout.strip().split():
                if is_valid_ip(tok):
                    return tok
    except Exception:
        pass

    return None


def is_valid_ip(ip: str) -> bool:
    """Validate strict IPv4 address format (without CIDR)."""
    if not ip or "/" in ip:
        return False
    try:
        ipaddress.IPv4Address(ip.strip())
        return True
    except ValueError:
        return False


def is_valid_ip_or_cidr(value: str) -> bool:
    """Validate IPv4 address or IPv4/prefix CIDR."""
    if not value:
        return False
    try:
        ipaddress.IPv4Interface(value.strip())
        return True
    except ValueError:
        return False


def prompt_valid_ip(label: str, default: Optional[str] = None, required: bool = True, allow_cidr: bool = False) -> Optional[str]:
    """Prompt for IPv4 address (or CIDR if allow_cidr=True) with validation."""
    validator = is_valid_ip_or_cidr if allow_cidr else is_valid_ip
    while True:
        ip = Prompt.ask(label, default=default if default else None)
        if not ip:
            if required:
                console.print("[red]This field is required[/]")
                continue
            return None
        ip = ip.strip()
        if validator(ip):
            return ip
        console.print(f"[red]Invalid IP address: {ip}[/]")
        console.print("[dim]Format: X.X.X.X" + (" or X.X.X.X/PREFIX" if allow_cidr else "") + "[/]")


def prompt_encap_type(default: str = "ip") -> str:
    """Prompt user to select encapsulation type."""
    console.print("\n[bold cyan]Select Encapsulation Type:[/]")
    console.print("  [1] IP  - Direct IP encapsulation")
    console.print("  [2] UDP - UDP encapsulation")
    console.print("[dim]Default: IP encapsulation[/dim]\n")

    choice = Prompt.ask(
        "[bold cyan]Select encapsulation[/]",
        choices=["1", "2"],
        default="2" if default == "udp" else "1",
    )

    return "ip" if choice == "1" else "udp"


def prompt_udp_port(default: int = 55555) -> int:
    """Prompt user for UDP port."""
    while True:
        port_str = Prompt.ask("[bold cyan]UDP port[/]", default=str(default))
        try:
            port = int(port_str)
            if 1 <= port <= 65535:
                return port
            console.print("[red]Port must be between 1 and 65535[/]")
        except ValueError:
            console.print("[red]Invalid port number[/]")


ASCII_BANNER = r"""
 __      __        _            _     ___  
 \ \    / /       | |          | |   |__ \ 
  \ \  / /__  _ __| |_ _____  _| |      ) |
   \ \/ / _ \| '__| __/ _ \ \/ / |     / / 
    \  / (_) | |  | ||  __/>  <| |____/ /_ 
     \/ \___/|_|   \__\___/_/\_\______|____|
"""


def clear_screen():
    """Clear terminal screen."""
    os.system("clear" if os.name != "nt" else "cls")


def show_banner():
    """Display the ASCII banner with developer info."""
    clear_screen()
    banner_text = Text(ASCII_BANNER, style="bold cyan")
    console.print(banner_text)
    console.print(Panel(
        f"[bold white]Telegram:[/] [cyan]@iliyadevsh[/]  |  [bold white]Version:[/] [red]{__version__}[/]  |  [bold white]GitHub:[/] [cyan]github.com/iliya-Developer[/]",
        title="[bold white]VortexL2 - L2TPv3 & EasyTier Tunnel Manager[/]",
        border_style="cyan",
        box=box.ROUNDED,
    ))
    console.print()


def show_main_menu() -> str:
    """Display unified VortexL2 main menu (L2TPv3 + EasyTier) and get user choice."""
    menu_items = [
        ("1", "Install/Verify Prerequisites & TCP Optimization"),
        ("2", "Create Tunnel (L2TPv3 / EasyTier)"),
        ("3", "Edit Tunnel"),
        ("4", "Delete Tunnel"),
        ("5", "List Tunnels"),
        ("6", "Live Monitor (Real-Time)"),
        ("7", "Restart Tunnel"),
        ("8", "Port Forwards (TCP/UDP)"),
        ("9", "Auto-Restart Schedules (Cron)"),
        ("10", "Health & Watchdog"),
        ("11", "DNS Manager"),
        ("12", "Web Panel (Start / Stop / Password)"),
        ("13", "View Logs"),
        ("14", "Tunnel Tester (Probe & Benchmark)"),
        ("0", "Exit"),
    ]

    table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    table.add_column("Option", style="bold cyan", width=4)
    table.add_column("Description", style="white")

    for opt, desc in menu_items:
        table.add_row(f"[{opt}]", desc)

    console.print(Panel(table, title="[bold white]VortexL2 Main Menu (L2TPv3 + EasyTier + Paqet)[/]", border_style="blue"))
    return Prompt.ask("\n[bold cyan]Select option[/]", default="0")


def prompt_tunnel_type() -> Optional[str]:
    """Prompt user to select tunnel engine type when creating a tunnel."""
    console.print("\n[bold white]Select Tunnel Type:[/]")
    console.print("  [bold cyan][1][/] [cyan]L2TPv3[/]   - Kernel L2TP Ethernet tunnel")
    console.print("  [bold cyan][2][/] [magenta]EasyTier[/] - Encrypted Mesh VPN tunnel")
    console.print("  [bold cyan][3][/] [green]Paqet[/]    - Raw-packet TCP/KCP tunnel (pcap)")
    console.print("  [bold cyan][0][/] Cancel")

    choice = Prompt.ask("\n[bold cyan]Select tunnel type[/]", default="1")
    if choice == "1":
        return "l2tpv3"
    elif choice == "2":
        return "easytier"
    elif choice == "3":
        return "paqet"
    return None


def show_forwards_menu(forward_mode: str = "none") -> str:
    """Display forwards submenu."""
    mode_colors = {"none": "dim", "haproxy": "green", "socat": "yellow", "nftables": "cyan"}
    mode_color = mode_colors.get(forward_mode, "dim")
    mode_label = f"[{mode_color}]{forward_mode.upper()}[/]"

    menu_items = [
        ("1", "Add Port Forwards"),
        ("2", "Remove Port Forwards"),
        ("3", "List Port Forwards"),
        ("4", "Restart All Forwards"),
        ("5", "Validate & Reload"),
        ("6", f"Change Forward Mode (Current: {mode_label})"),
        ("7", "Setup Auto-Restart (Cron)"),
        ("0", "Back to Main Menu"),
    ]

    table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    table.add_column("Option", style="bold cyan", width=4)
    table.add_column("Description", style="white")

    for opt, desc in menu_items:
        table.add_row(f"[{opt}]", desc)

    console.print(Panel(table, title="[bold white]Port Forwards[/]", border_style="green"))
    return Prompt.ask("\n[bold cyan]Select option[/]", default="0")


def show_forward_mode_menu(current_mode: str) -> str:
    """Display forward mode selection menu."""
    modes = [
        ("1", "none", "Disabled - Port forwarding off"),
        ("2", "haproxy", "HAProxy - High performance TCP forwarding"),
        ("3", "socat", "Socat - TCP & UDP per-port forwarding"),
        ("4", "nftables", "nftables - Kernel-speed TCP & UDP NAT forwarding"),
        ("0", "", "Cancel"),
    ]

    table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    table.add_column("Option", style="bold cyan", width=4)
    table.add_column("Mode", style="yellow", width=12)
    table.add_column("Description", style="white")

    for opt, mode, desc in modes:
        current = " [green]✓[/]" if mode == current_mode else ""
        table.add_row(f"[{opt}]", mode + current, desc)

    console.print(Panel(table, title="[bold white]Select Forward Mode[/]", border_style="yellow"))
    return Prompt.ask("\n[bold cyan]Select mode[/]", default="0")


def prompt_port_protocol(forward_mode: str) -> str:
    """Prompt for port forward protocol based on active forward engine."""
    if forward_mode == "haproxy":
        console.print("[dim]HAProxy supports TCP only (switch to nftables or socat for UDP).[/]")
        return "tcp"

    console.print("\n[bold cyan]Select Protocol:[/]")
    console.print("  [1] TCP")
    console.print("  [2] UDP")
    console.print("  [3] TCP + UDP")
    choice = Prompt.ask("[bold cyan]Protocol[/]", choices=["1", "2", "3"], default="1")
    return {"1": "tcp", "2": "udp", "3": "both"}[choice]


def show_tunnel_list(manager: ConfigManager):
    """Display list of all configured L2TPv3 tunnels with real connectivity & traffic."""
    from .tunnel import TunnelManager

    tunnels = manager.get_all_tunnels()
    if not tunnels:
        console.print("[yellow]No tunnels configured.[/]")
        return

    table = Table(title="Configured L2TPv3 Tunnels", box=box.ROUNDED)
    table.add_column("#", style="dim", width=3)
    table.add_column("Name", style="magenta")
    table.add_column("Interface", style="yellow")
    table.add_column("Tunnel IP", style="green")
    table.add_column("Remote IP", style="cyan")
    table.add_column("Encap", style="white")
    table.add_column("Traffic (RX/TX)", style="blue")
    table.add_column("Status", style="white")

    for i, config in enumerate(tunnels, 1):
        tunnel_mgr = TunnelManager(config)
        is_up = tunnel_mgr.check_tunnel_exists() and tunnel_mgr.check_session_exists()
        encap_str = f"UDP:{config.udp_port}" if config.encap_type == "udp" else "IP"

        if is_up:
            probe = probe_tunnel_connectivity(config.remote_forward_ip, config.interface_name)
            rx_tx = f"{format_bytes(probe['rx_bytes'])} / {format_bytes(probe['tx_bytes'])}"
            if probe["reachable"]:
                lat = f" ({probe['latency_ms']:.1f}ms)" if probe["latency_ms"] is not None else ""
                status = f"[green]Connected{lat}[/]"
            else:
                status = "[yellow]Up (No Peer Reply)[/]"
        else:
            rx_tx = "-"
            status = "[red]Stopped[/]"

        table.add_row(
            str(i),
            config.name,
            config.interface_name,
            config.interface_ip or "-",
            config.remote_ip or "-",
            encap_str,
            rx_tx,
            status,
        )

    console.print(table)


def prompt_tunnel_name() -> Optional[str]:
    """Prompt for new tunnel name."""
    console.print("\n[dim]Enter a unique name for the tunnel (alphanumeric and dashes only)[/]")
    name = Prompt.ask("[bold magenta]Tunnel Name[/]", default="tunnel1")
    name = "".join(c if c.isalnum() or c == "-" else "-" for c in name.lower()).strip("-")
    return name if name else None


def prompt_select_tunnel(manager: ConfigManager) -> Optional[str]:
    """Prompt user to select a tunnel from list."""
    tunnels = manager.list_tunnels()
    if not tunnels:
        console.print("[yellow]No tunnels available.[/]")
        return None

    console.print("\n[bold white]Available Tunnels:[/]")
    for i, name in enumerate(tunnels, 1):
        console.print(f"  [bold cyan][{i}][/] {name}")
    console.print("  [bold cyan][0][/] Cancel")

    choice = Prompt.ask("\n[bold cyan]Select tunnel[/]", default="0")
    try:
        idx = int(choice)
        if idx == 0:
            return None
        if 1 <= idx <= len(tunnels):
            return tunnels[idx - 1]
    except ValueError:
        if choice in tunnels:
            return choice

    console.print("[red]Invalid selection[/]")
    return None


def prompt_tunnel_side() -> Optional[str]:
    """Prompt for tunnel side (Iran or Kharej)."""
    console.print("\n[bold white]Select Server Side:[/]")
    console.print("  [bold cyan][1][/] [green]IRAN[/]")
    console.print("  [bold cyan][2][/] [magenta]KHAREJ[/]")
    console.print("  [bold cyan][0][/] Cancel")

    choice = Prompt.ask("\n[bold cyan]Select side[/]", default="1")
    if choice == "1":
        return "IRAN"
    elif choice == "2":
        return "KHAREJ"
    return None


def _prompt_positive_int(label: str, default: int, used_set: set, field_label: str) -> int:
    while True:
        raw = Prompt.ask(label, default=str(default))
        try:
            val = int(raw)
            if val < 1:
                console.print(f"[red]{field_label} must be a positive integer (>= 1)[/]")
                continue
            if used_set and val in used_set:
                console.print(f"[red]Error: {field_label} {val} is already used by another tunnel![/]")
                continue
            return val
        except ValueError:
            console.print("[red]Invalid number, please enter an integer[/]")


def _warn_if_route_conflict(ip_or_cidr: str, exclude_iface: Optional[str] = None) -> None:
    conflict = check_subnet_conflict(ip_or_cidr, exclude_ifaces={exclude_iface} if exclude_iface else None)
    if conflict:
        console.print(f"[yellow]⚠ Route warning: {conflict}[/]")
        suggestions = suggest_free_subnets(count=3, prefix=30)
        if suggestions:
            console.print(f"[dim]Suggested free /30 subnets: {', '.join(suggestions)}[/]")


def prompt_tunnel_config(config: TunnelConfig, side: str, manager: Optional[ConfigManager] = None) -> bool:
    """Prompt user for tunnel configuration based on side with unique defaults and duplicate validation."""
    console.print(f"\n[bold white]Configure Tunnel: {config.name}[/]")
    console.print(f"[bold]Side: [{'green' if side == 'IRAN' else 'magenta'}]{side}[/][/]")
    console.print("[dim]Enter configuration values. Press Enter to use defaults.[/]\n")

    used_values = manager.get_used_values(exclude_tunnel=config.name) if manager else {}

    alloc_iface_ip = (config.interface_ip or "10.30.30.1/30").split("/")[0]
    alloc_remote_fwd = config.remote_forward_ip or "10.30.30.2"
    alloc_tid = config.tunnel_id or 1000
    alloc_ptid = config.peer_tunnel_id or 2000
    alloc_sid = config.session_id or 10
    alloc_psid = config.peer_session_id or 20

    if side == "IRAN":
        default_interface_ip = alloc_iface_ip
        default_remote_forward = alloc_remote_fwd
        default_tunnel_id = alloc_tid
        default_peer_tunnel_id = alloc_ptid
        default_session_id = alloc_sid
        default_peer_session_id = alloc_psid
    else:
        default_interface_ip = alloc_remote_fwd
        default_remote_forward = alloc_iface_ip
        default_tunnel_id = alloc_ptid
        default_peer_tunnel_id = alloc_tid
        default_session_id = alloc_psid
        default_peer_session_id = alloc_sid

    detected_ip = get_local_ip()
    if detected_ip:
        console.print(f"[dim]Detected server IP: [green]{detected_ip}[/][/]")
        default_local = config.local_ip or detected_ip
    else:
        default_local = config.local_ip or ""

    local_ip = prompt_valid_ip(
        "[bold green]Local Server Public IP[/] (this server)",
        default=default_local if default_local else None,
        required=True,
    )
    if not local_ip:
        return False
    config.local_ip = local_ip

    remote_label = "[bold cyan]Kharej Server Public IP[/]" if side == "IRAN" else "[bold cyan]Iran Server Public IP[/]"
    remote_ip = prompt_valid_ip(
        remote_label,
        default=config.remote_ip or None,
        required=True,
    )
    if not remote_ip:
        return False
    config.remote_ip = remote_ip

    console.print("\n[dim]Select L2TP encapsulation mode[/]")
    encap_type = prompt_encap_type(default=config.encap_type)
    config.encap_type = encap_type
    console.print(f"[green]✓ Encapsulation: {encap_type.upper()}[/]")

    if encap_type == "udp":
        console.print("\n[dim]Enter UDP port for L2TP tunnel[/]")
        udp_port = prompt_udp_port(default=config.udp_port)
        config.udp_port = udp_port
        console.print(f"[green]✓ UDP Port: {udp_port}[/]")

    console.print(f"\n[dim]Configure tunnel interface IP (for {config.interface_name})[/]")
    while True:
        interface_ip = prompt_valid_ip(
            "[bold yellow]Interface IP[/]",
            default=default_interface_ip,
            required=True,
            allow_cidr=True,
        )
        if not interface_ip:
            return False

        interface_ip_only = interface_ip.split("/")[0]
        if used_values and interface_ip_only in used_values.get("interface_ips", set()):
            console.print(f"[red]Error: Interface IP {interface_ip_only} is already used by another tunnel![/]")
            console.print("[dim]Please enter a different IP address.[/]")
            continue
        break

    if "/" not in interface_ip:
        interface_ip = f"{interface_ip}/30"
    _warn_if_route_conflict(interface_ip, exclude_iface=config.interface_name)
    config.interface_ip = interface_ip

    if side == "IRAN":
        remote_forward = prompt_valid_ip(
            "[bold yellow]Remote Forward Target IP[/]",
            default=default_remote_forward,
            required=True,
        )
        if not remote_forward:
            return False
        config.remote_forward_ip = remote_forward
    else:
        config.remote_forward_ip = default_remote_forward

    console.print("\n[dim]Configure L2TPv3 tunnel IDs (press Enter to use defaults)[/]")
    config.tunnel_id = _prompt_positive_int(
        "[bold yellow]Tunnel ID[/]", default_tunnel_id, used_values.get("tunnel_ids", set()), "Tunnel ID"
    )
    config.peer_tunnel_id = _prompt_positive_int(
        "[bold yellow]Peer Tunnel ID[/]", default_peer_tunnel_id, used_values.get("peer_tunnel_ids", set()), "Peer Tunnel ID"
    )
    config.session_id = _prompt_positive_int(
        "[bold yellow]Session ID[/]", default_session_id, used_values.get("session_ids", set()), "Session ID"
    )
    config.peer_session_id = _prompt_positive_int(
        "[bold yellow]Peer Session ID[/]", default_peer_session_id, used_values.get("peer_session_ids", set()), "Peer Session ID"
    )

    console.print("\n[green]✓ Configuration saved![/]")
    return True


def prompt_edit_tunnel_config(config: TunnelConfig, manager: Optional[ConfigManager] = None) -> bool:
    """Edit an existing L2TPv3 tunnel configuration keeping current values as defaults."""
    console.print(f"\n[bold white]Edit L2TPv3 Tunnel: {config.name}[/]")
    console.print("[dim]Press Enter to keep current value.[/]\n")

    used_values = manager.get_used_values(exclude_tunnel=config.name) if manager else {}

    local_ip = prompt_valid_ip("[bold green]Local Server Public IP[/]", default=config.local_ip, required=True)
    if not local_ip:
        return False

    remote_ip = prompt_valid_ip("[bold cyan]Remote Server Public IP[/]", default=config.remote_ip, required=True)
    if not remote_ip:
        return False

    encap_type = prompt_encap_type(default=config.encap_type)
    udp_port = prompt_udp_port(default=config.udp_port) if encap_type == "udp" else config.udp_port

    while True:
        interface_ip = prompt_valid_ip(
            "[bold yellow]Interface IP[/]",
            default=config.interface_ip,
            required=True,
            allow_cidr=True,
        )
        if not interface_ip:
            return False
        ip_only = interface_ip.split("/")[0]
        if used_values and ip_only in used_values.get("interface_ips", set()):
            console.print(f"[red]Error: Interface IP {ip_only} is already used by another tunnel![/]")
            continue
        break

    if "/" not in interface_ip:
        interface_ip = f"{interface_ip}/30"
    _warn_if_route_conflict(interface_ip, exclude_iface=config.interface_name)

    remote_forward = prompt_valid_ip(
        "[bold yellow]Remote Forward Target IP[/]",
        default=config.remote_forward_ip,
        required=True,
    )
    if not remote_forward:
        return False

    tid = _prompt_positive_int("[bold yellow]Tunnel ID[/]", config.tunnel_id, used_values.get("tunnel_ids", set()), "Tunnel ID")
    ptid = _prompt_positive_int("[bold yellow]Peer Tunnel ID[/]", config.peer_tunnel_id, used_values.get("peer_tunnel_ids", set()), "Peer Tunnel ID")
    sid = _prompt_positive_int("[bold yellow]Session ID[/]", config.session_id, used_values.get("session_ids", set()), "Session ID")
    psid = _prompt_positive_int("[bold yellow]Peer Session ID[/]", config.peer_session_id, used_values.get("peer_session_ids", set()), "Peer Session ID")

    config.local_ip = local_ip
    config.remote_ip = remote_ip
    config.encap_type = encap_type
    config.udp_port = udp_port
    config.interface_ip = interface_ip
    config.remote_forward_ip = remote_forward
    config.tunnel_id = tid
    config.peer_tunnel_id = ptid
    config.session_id = sid
    config.peer_session_id = psid
    config.save()

    console.print("\n[green]✓ Configuration updated![/]")
    return True


def prompt_ports() -> str:
    """Prompt user for ports to forward."""
    console.print("\n[dim]Enter ports as comma-separated list or range (e.g., 443,80,2053 or 8000-8010)[/]")
    return Prompt.ask("[bold cyan]Ports[/]")


def prompt_select_tunnel_for_forwards(manager: ConfigManager) -> Optional[TunnelConfig]:
    """Prompt to select a tunnel for port forwarding."""
    tunnels = manager.get_all_tunnels()
    if not tunnels:
        console.print("[yellow]No tunnels available. Create one first.[/]")
        return None

    if len(tunnels) == 1:
        return tunnels[0]

    console.print("\n[bold white]Select tunnel for port forwards:[/]")
    for i, tunnel in enumerate(tunnels, 1):
        console.print(f"  [bold cyan][{i}][/] {tunnel.name}")
    console.print("  [bold cyan][0][/] Cancel")

    choice = Prompt.ask("\n[bold cyan]Select tunnel[/]", default="1")
    try:
        idx = int(choice)
        if idx == 0:
            return None
        if 1 <= idx <= len(tunnels):
            return tunnels[idx - 1]
    except ValueError:
        pass

    console.print("[red]Invalid selection[/]")
    return None


def show_success(message: str):
    console.print(f"\n[bold green]✓[/] {message}")


def show_error(message: str):
    console.print(f"\n[bold red]✗[/] {message}")


def show_warning(message: str):
    console.print(f"\n[bold yellow]![/] {message}")


def show_info(message: str):
    console.print(f"\n[bold cyan]ℹ[/] {message}")


def show_forwards_list(forwards: list):
    """Display port forwards in a table."""
    if not forwards:
        console.print("[yellow]No port forwards configured[/]")
        return

    table = Table(title="Port Forwards", box=box.ROUNDED)
    table.add_column("Port", style="cyan", justify="right")
    table.add_column("Proto", style="yellow")
    table.add_column("Tunnel", style="magenta")
    table.add_column("Remote Target", style="white")
    table.add_column("Status", style="white")

    for fwd in forwards:
        proto = str(fwd.get("protocol", "tcp")).upper()
        if proto == "BOTH":
            proto = "TCP+UDP"

        if "active" in fwd:
            is_active = fwd.get("active", False)
            status = fwd.get("status_str") or ("active" if is_active else "inactive")
            status_style = "green" if is_active else "red"
        elif "running" in fwd:
            is_running = fwd.get("running", False)
            status = "active" if is_running else "inactive"
            status_style = "green" if is_running else "red"
        else:
            status = fwd.get("status", "unknown")
            status_style = "green" if status == "active" else "red"

        table.add_row(
            str(fwd["port"]),
            proto,
            fwd.get("tunnel", "-"),
            fwd.get("remote", "-"),
            f"[{status_style}]{status}[/]",
        )

    console.print(table)


def show_output(output: str, title: str = "Output"):
    console.print(Panel(output, title=title, border_style="dim"))


def wait_for_enter():
    console.print()
    Prompt.ask("[dim]Press Enter to continue[/]", default="")


def confirm(message: str, default: bool = False) -> bool:
    return Confirm.ask(message, default=default)
