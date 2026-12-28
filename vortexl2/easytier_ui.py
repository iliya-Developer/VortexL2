"""
VortexL2 EasyTier UI Components

UI functions for EasyTier tunnel management.
"""

import ipaddress
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Confirm, Prompt
from rich import box

from .easytier_manager import (
    EasyTierConfig,
    EasyTierConfigManager,
    EasyTierManager,
    VALID_EASYTIER_PROTOCOLS,
)
from .network_check import (
    check_subnet_conflict,
    format_bytes,
    get_interface_traffic,
    suggest_free_subnets,
)

console = Console()


def _is_valid_ip_any(value: str) -> bool:
    """Validate IPv4 or IPv6 address (without CIDR)."""
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _prompt_ip(label: str, default: Optional[str] = None, required: bool = True) -> Optional[str]:
    while True:
        val = Prompt.ask(label, default=default if default else None)
        if not val:
            if required:
                console.print("[red]This field is required[/]")
                continue
            return None
        val = val.strip()
        if _is_valid_ip_any(val):
            return val
        console.print(f"[red]Invalid IP address: {val}[/]")


def _prompt_easytier_protocol(default: str = "tcp") -> str:
    console.print("\n[bold cyan]Select EasyTier Transport Protocol:[/]")
    console.print("  [1] tcp  - Standard TCP (default)")
    console.print("  [2] udp  - UDP transport")
    console.print("  [3] ws   - WebSocket")
    console.print("  [4] wss  - WebSocket Secure")
    console.print("  [5] wg   - WireGuard transport")
    mapping = {"1": "tcp", "2": "udp", "3": "ws", "4": "wss", "5": "wg"}
    rev = {v: k for k, v in mapping.items()}
    choice = Prompt.ask(
        "[bold cyan]Protocol[/]",
        choices=["1", "2", "3", "4", "5"],
        default=rev.get(default, "1"),
    )
    return mapping[choice]


def show_easytier_main_menu() -> str:
    """Display EasyTier submenu (legacy helper)."""
    menu_items = [
        ("1", "TCP Optimization"),
        ("2", "Create EasyTier Tunnel"),
        ("3", "Edit Tunnel"),
        ("4", "Delete Tunnel"),
        ("5", "List Tunnels"),
        ("6", "Live Monitor (Real-Time)"),
        ("7", "Restart Tunnel"),
        ("8", "Port Forwards (TCP/UDP)"),
        ("9", "Tunnel Auto-Restart (Cron)"),
        ("10", "Health & Watchdog"),
        ("11", "DNS Manager"),
        ("12", "Web Panel (Start / Stop / Password)"),
        ("13", "View Logs"),
        ("0", "Exit"),
    ]

    table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    table.add_column("Option", style="bold cyan", width=4)
    table.add_column("Description", style="white")

    for opt, desc in menu_items:
        table.add_row(f"[{opt}]", desc)

    console.print(Panel(table, title="[bold white]EasyTier Menu[/]", border_style="green"))

    return Prompt.ask("\n[bold cyan]Select option[/]", default="0")


def show_easytier_tunnel_list(manager: EasyTierConfigManager):
    """Display list of EasyTier tunnels with traffic and peer info."""
    tunnels = manager.get_all_tunnels()

    if not tunnels:
        console.print("[yellow]No EasyTier tunnels configured.[/]")
        return

    table = Table(title="EasyTier Tunnels", box=box.ROUNDED)
    table.add_column("#", style="dim", width=3)
    table.add_column("Name", style="magenta")
    table.add_column("Interface", style="yellow")
    table.add_column("Local IP", style="green")
    table.add_column("Peer IP", style="cyan")
    table.add_column("Proto/Port", style="white")
    table.add_column("Enc", style="white")
    table.add_column("Traffic (RX/TX)", style="blue")
    table.add_column("Status", style="white")

    for i, config in enumerate(tunnels, 1):
        mgr = EasyTierManager(config)
        is_running, status = mgr.get_status()
        status_display = f"[green]{status}[/]" if is_running else f"[red]{status}[/]"
        enc_label = "[yellow]OFF[/]" if config.disable_encryption else "[green]ON[/]"
        rx, tx = get_interface_traffic(config.interface_name)
        traffic_str = f"{format_bytes(rx)} / {format_bytes(tx)}" if (rx or tx) else "-"
        peer_display = config.peer_ip or "-"
        extras = []
        if config.backup_peers:
            extras.append(f"+{len(config.backup_peers)}bk")
        if config.external_node:
            extras.append("relay")
        if extras:
            peer_display = f"{peer_display} [dim]({','.join(extras)})[/]"

        table.add_row(
            str(i),
            config.name,
            config.interface_name,
            config.local_ip or "-",
            peer_display,
            f"{config.protocol.upper()}:{config.port}",
            enc_label,
            traffic_str,
            status_display,
        )

    console.print(table)

    for config in tunnels:
        mgr = EasyTierManager(config)
        is_running, _ = mgr.get_status()

        if is_running:
            peers = mgr.get_peer_info()
            if peers:
                console.print(f"\n[bold cyan]Peer Stats for {config.name}:[/]")

                peer_table = Table(box=box.SIMPLE)
                peer_table.add_column("IP", style="green")
                peer_table.add_column("Host", style="magenta")
                peer_table.add_column("Type", style="yellow")
                peer_table.add_column("Latency", style="cyan")
                peer_table.add_column("Loss", style="red")
                peer_table.add_column("RX", style="blue")
                peer_table.add_column("TX", style="blue")
                peer_table.add_column("Tunnel", style="white")

                for peer in peers:
                    lat = peer.get("latency", "-") or "-"
                    if lat != "-":
                        try:
                            lat_val = float(lat.replace("ms", "").strip())
                            if lat_val < 50:
                                lat = f"[green]{lat}[/]"
                            elif lat_val < 100:
                                lat = f"[yellow]{lat}[/]"
                            else:
                                lat = f"[red]{lat}[/]"
                        except ValueError:
                            pass

                    loss = peer.get("loss", "-") or "-"
                    if loss != "-" and loss != "0.0%":
                        loss = f"[red]{loss}[/]"
                    elif loss == "0.0%":
                        loss = f"[green]{loss}[/]"

                    peer_table.add_row(
                        peer.get("ipv4", "-"),
                        peer.get("hostname", "-"),
                        peer.get("cost", "-"),
                        lat,
                        loss,
                        peer.get("rx", "-") or "-",
                        peer.get("tx", "-") or "-",
                        peer.get("tunnel", "-") or "-",
                    )

                console.print(peer_table)


def prompt_easytier_side() -> Optional[str]:
    """Prompt for EasyTier tunnel side."""
    console.print("\n[bold white]Select Server Role:[/]")
    console.print("  [bold cyan][1][/] [green]IRAN[/]")
    console.print("  [bold cyan][2][/] [magenta]KHAREJ[/]")
    console.print("  [bold cyan][0][/] Cancel")

    choice = Prompt.ask("\n[bold cyan]Select role[/]", default="1")

    if choice == "1":
        return "IRAN"
    elif choice == "2":
        return "KHAREJ"
    return None


def _warn_if_route_conflict(ip_str: str, exclude_iface: Optional[str] = None) -> None:
    conflict = check_subnet_conflict(ip_str, exclude_ifaces={exclude_iface} if exclude_iface else None)
    if conflict:
        console.print(f"[yellow]⚠ Route warning: {conflict}[/]")
        suggestions = suggest_free_subnets(count=3, prefix=24)
        if suggestions:
            console.print(f"[dim]Suggested free subnets: {', '.join(suggestions)}[/]")


def prompt_easytier_config(config: EasyTierConfig, side: str) -> bool:
    """Prompt for EasyTier tunnel configuration using unique defaults from config."""
    console.print(f"\n[bold white]Configure EasyTier Tunnel: {config.name}[/]")
    console.print(f"[bold]Role: [{'green' if side == 'IRAN' else 'magenta'}]{side}[/][/]")
    console.print("[dim]Enter configuration values. Press Enter for defaults.[/]\n")

    base_parts = (config.local_ip or "10.155.155.1").split(".")
    subnet_prefix = ".".join(base_parts[:3]) if len(base_parts) == 4 else "10.155.155"

    if side == "IRAN":
        default_ip = f"{subnet_prefix}.1"
        default_remote_fwd = f"{subnet_prefix}.2"
        default_hostname = f"{config.name}-iran"
    else:
        default_ip = f"{subnet_prefix}.2"
        default_remote_fwd = f"{subnet_prefix}.1"
        default_hostname = f"{config.name}-kharej"

    console.print("[dim]This is the IP for the tunnel interface (not your server's public IP)[/]")
    local_ip = _prompt_ip("[bold yellow]Tunnel Interface IP[/]", default=default_ip, required=True)
    if not local_ip:
        return False
    _warn_if_route_conflict(local_ip, exclude_iface=config.interface_name)
    config._config["local_ip"] = local_ip

    if side == "IRAN":
        console.print("\n[dim]Enter the PUBLIC IP of the Kharej server (or leave blank for Listener-Only mode)[/]")
        peer_label = "[bold cyan]Kharej Server Public IP (blank = Listener-Only)[/]"
    else:
        console.print("\n[dim]Enter the PUBLIC IP of the Iran server (or leave blank for Listener-Only mode)[/]")
        peer_label = "[bold cyan]Iran Server Public IP (blank = Listener-Only)[/]"

    peer_ip = _prompt_ip(peer_label, required=False)
    config._config["peer_ip"] = peer_ip or None
    config._config["listener_only"] = not bool(peer_ip)

    proto = _prompt_easytier_protocol(default=config.protocol)
    config._config["protocol"] = proto

    console.print("\n[dim]Port for EasyTier mesh (same on both sides)[/]")
    while True:
        port_str = Prompt.ask("[bold yellow]Port[/]", default=str(config.port))
        try:
            port = int(port_str)
            if 1 <= port <= 65535:
                config._config["port"] = port
                break
            console.print("[red]Port must be between 1 and 65535[/]")
        except ValueError:
            console.print("[red]Invalid port number[/]")

    console.print("\n[dim]Shared secret for the mesh network (must match on all nodes)[/]")
    secret = Prompt.ask("[bold yellow]Network Secret[/]", default=config.network_secret or "vortexl2")
    config._config["network_secret"] = secret

    console.print("\n[dim]Hostname for this node[/]")
    hostname = Prompt.ask("[bold yellow]Hostname[/]", default=default_hostname)
    config._config["hostname"] = hostname

    disable_enc = Confirm.ask(
        "[bold yellow]Disable EasyTier encryption?[/] (faster if inner traffic is already TLS; must match peer)",
        default=config.disable_encryption,
    )
    config._config["disable_encryption"] = disable_enc

    latency_first = Confirm.ask(
        "[bold yellow]Enable latency-first routing?[/]",
        default=config.latency_first,
    )
    config._config["latency_first"] = latency_first

    console.print("\n[dim]Optional backup peers (comma-separated IPs or URLs, e.g. 1.2.3.4, wss://relay.site:2070)[/]")
    bp_raw = Prompt.ask("[bold yellow]Backup Peers (blank for none)[/]", default=", ".join(config.backup_peers))
    config._config["backup_peers"] = [p.strip() for p in bp_raw.split(",") if p.strip()]

    console.print("\n[dim]Optional shared/relay node (-e), e.g. tcp://public.easytier.top:11010 or IP:port[/]")
    ext_raw = Prompt.ask("[bold yellow]Relay / External Node (blank for none)[/]", default=config.external_node or "")
    config._config["external_node"] = ext_raw.strip() or None

    if side == "IRAN":
        console.print("\n[dim]IP to forward ports to (usually the Kharej tunnel IP)[/]")
        remote_forward = _prompt_ip("[bold yellow]Remote Forward IP[/]", default=default_remote_fwd, required=True)
        if not remote_forward:
            return False
        config._config["remote_forward_ip"] = remote_forward
    else:
        config._config["remote_forward_ip"] = default_remote_fwd

    console.print("\n[green]✓ Configuration complete![/]")
    return True


def prompt_edit_easytier_config(config: EasyTierConfig) -> bool:
    """Edit an existing EasyTier tunnel configuration keeping current values as defaults."""
    console.print(f"\n[bold white]Edit EasyTier Tunnel: {config.name}[/]")
    console.print("[dim]Press Enter to keep current value.[/]\n")

    local_ip = _prompt_ip("[bold yellow]Tunnel Interface IP[/]", default=config.local_ip, required=True)
    if not local_ip:
        return False
    _warn_if_route_conflict(local_ip, exclude_iface=config.interface_name)

    peer_ip = _prompt_ip("[bold cyan]Peer Public IP (blank = Listener-Only)[/]", default=config.peer_ip or "", required=False)

    proto = _prompt_easytier_protocol(default=config.protocol)

    while True:
        port_str = Prompt.ask("[bold yellow]Port[/]", default=str(config.port))
        try:
            port = int(port_str)
            if 1 <= port <= 65535:
                break
            console.print("[red]Port must be between 1 and 65535[/]")
        except ValueError:
            console.print("[red]Invalid port number[/]")

    secret = Prompt.ask("[bold yellow]Network Secret[/]", default=config.network_secret)
    hostname = Prompt.ask("[bold yellow]Hostname[/]", default=config.hostname)
    disable_enc = Confirm.ask("[bold yellow]Disable EasyTier encryption?[/]", default=config.disable_encryption)
    latency_first = Confirm.ask("[bold yellow]Enable latency-first routing?[/]", default=config.latency_first)

    mtu_default = str(config.mtu) if config.mtu is not None else ""
    mtu_val: Optional[int] = config.mtu
    while True:
        mtu_raw = Prompt.ask("[bold yellow]Custom MTU (576-9000, blank for auto)[/]", default=mtu_default)
        if not mtu_raw.strip():
            mtu_val = None
            break
        try:
            parsed_mtu = int(mtu_raw.strip())
            if 576 <= parsed_mtu <= 9000:
                mtu_val = parsed_mtu
                break
            console.print("[red]MTU must be between 576 and 9000[/]")
        except ValueError:
            console.print("[red]Invalid MTU[/]")

    remote_fwd = _prompt_ip(
        "[bold yellow]Remote Forward IP[/]",
        default=config.remote_forward_ip or "10.155.155.2",
        required=True,
    )
    if not remote_fwd:
        return False

    bp_raw = Prompt.ask(
        "[bold yellow]Backup Peers (comma-separated IPs/URLs, blank for none)[/]",
        default=", ".join(config.backup_peers),
    )
    ext_raw = Prompt.ask(
        "[bold yellow]Relay / External Node (-e, blank for none)[/]",
        default=config.external_node or "",
    )

    config._config["local_ip"] = local_ip
    config._config["peer_ip"] = peer_ip or None
    config._config["listener_only"] = not bool(peer_ip)
    config._config["protocol"] = proto
    config._config["port"] = port
    config._config["network_secret"] = secret
    config._config["hostname"] = hostname
    config._config["disable_encryption"] = disable_enc
    config._config["latency_first"] = latency_first
    config._config["mtu"] = mtu_val
    config._config["remote_forward_ip"] = remote_fwd
    config._config["backup_peers"] = [p.strip() for p in bp_raw.split(",") if p.strip()]
    config._config["external_node"] = ext_raw.strip() or None
    config.save()

    console.print("\n[green]✓ Configuration updated![/]")
    return True


def prompt_select_easytier_tunnel(manager: EasyTierConfigManager) -> Optional[str]:
    """Prompt to select an EasyTier tunnel."""
    tunnels = manager.list_tunnels()

    if not tunnels:
        console.print("[yellow]No EasyTier tunnels available.[/]")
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


def prompt_tunnel_name() -> Optional[str]:
    """Prompt for tunnel name."""
    console.print("\n[dim]Enter a unique name for the tunnel (alphanumeric and dashes only)[/]")
    name = Prompt.ask("[bold magenta]Tunnel Name[/]", default="tunnel1")

    name = "".join(c if c.isalnum() or c == "-" else "-" for c in name.lower()).strip("-")
    return name if name else None
