"""
VortexL2 Paqet Terminal UI Helpers

Rich-based interactive prompts and status displays for Paqet raw-packet TCP/KCP tunnels.
"""

from typing import Optional

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich import box

from .paqet_manager import (
    PaqetConfig,
    PaqetConfigManager,
    PaqetManager,
    STANDARD_RISKY_PORTS,
    VALID_KCP_BLOCKS,
    VALID_KCP_MODES,
    detect_network_info,
    generate_paqet_secret,
    is_valid_mac,
    normalize_forward_rules,
)
from .ui import is_valid_ip

console = Console()


def show_paqet_tunnels_table() -> None:
    """Display all configured Paqet tunnels in a Rich table."""
    pm = PaqetConfigManager()
    tunnels = pm.get_all_tunnels()

    if not tunnels:
        console.print("[yellow]No Paqet tunnels configured.[/]")
        return

    table = Table(title="Paqet Raw-Packet Tunnels", box=box.ROUNDED, expand=True)
    table.add_column("#", style="dim", width=3)
    table.add_column("Name", style="magenta")
    table.add_column("Role", style="cyan")
    table.add_column("Iface / IP", style="yellow")
    table.add_column("Endpoint", style="green")
    table.add_column("KCP / Cipher", style="blue")
    table.add_column("Mode", style="white")
    table.add_column("Status", style="white")

    for idx, cfg in enumerate(tunnels, 1):
        mgr = PaqetManager(cfg)
        is_running, status = mgr.get_status()
        status_str = f"[green]{status}[/]" if is_running else f"[red]{status}[/]"
        endpoint = f":{cfg.port}" if cfg.role == "server" else (cfg.server_addr or "-")
        extra = []
        if cfg.role == "client":
            if cfg.socks5_enabled:
                extra.append(f"S5:{cfg.socks5_listen}")
            if cfg.forward_rules:
                extra.append(f"{len(cfg.forward_rules)}fwd")
        else:
            extra.append("iptables" if cfg.auto_iptables else "manual-fw")

        table.add_row(
            str(idx),
            cfg.name,
            cfg.role.upper(),
            f"{cfg.interface or '-'} ({cfg.local_ip or '-'})",
            endpoint,
            f"{cfg.kcp_mode} / {cfg.kcp_block}",
            ", ".join(extra),
            status_str,
        )

    console.print(table)


def prompt_paqet_role() -> Optional[str]:
    """Prompt for Paqet role (client = Iran, server = Kharej)."""
    console.print("\n[bold white]Select Paqet Role:[/]")
    console.print("  [bold cyan][1][/] [green]CLIENT[/] (typically Iran — connects to server, runs SOCKS5 & port forwards)")
    console.print("  [bold cyan][2][/] [magenta]SERVER[/] (typically Kharej — listens on raw TCP port with iptables NOTRACK/RST drop)")
    console.print("  [bold cyan][0][/] Cancel")

    choice = Prompt.ask("\n[bold cyan]Select role[/]", default="1")
    if choice == "1":
        return "client"
    if choice == "2":
        return "server"
    return None


def prompt_paqet_config(config: PaqetConfig, role: str) -> bool:
    """Interactively configure a Paqet tunnel with auto-detected network info."""
    config._config["role"] = role
    console.print(f"\n[bold white]Configure Paqet Tunnel: {config.name}[/]")
    console.print(f"[bold]Role: [{'green' if role == 'client' else 'magenta'}]{role.upper()}[/][/]")

    net = detect_network_info(config.interface or None)
    default_iface = config.interface or net.get("interface") or "eth0"
    default_ip = config.local_ip or net.get("local_ip") or ""
    default_mac = config.router_mac or net.get("router_mac") or ""

    if net.get("interface") or net.get("local_ip") or net.get("router_mac"):
        console.print(
            f"[dim]Auto-detected: iface={net.get('interface') or '-'}, "
            f"ip={net.get('local_ip') or '-'}, gw={net.get('gateway_ip') or '-'}, "
            f"router_mac={net.get('router_mac') or '-'}[/]\n"
        )

    config._config["interface"] = Prompt.ask("[bold yellow]Network Interface[/]", default=default_iface).strip()

    while True:
        lip = Prompt.ask("[bold yellow]Local IPv4[/]", default=default_ip).strip()
        if is_valid_ip(lip):
            config._config["local_ip"] = lip
            break
        console.print("[red]Invalid IPv4 address[/]")

    while True:
        mac = Prompt.ask("[bold yellow]Gateway / Router MAC[/]", default=default_mac).strip().lower()
        if is_valid_mac(mac):
            config._config["router_mac"] = mac
            break
        console.print("[red]Invalid MAC format (expected aa:bb:cc:dd:ee:ff)[/]")

    while True:
        p_str = Prompt.ask("[bold yellow]Paqet Port[/]", default=str(config.port)).strip()
        if p_str.isdigit() and 1 <= int(p_str) <= 65535:
            port_val = int(p_str)
            if role == "server" and port_val in STANDARD_RISKY_PORTS:
                console.print("[yellow]⚠ Warning: Avoid standard ports (80/443/8080/22) on Paqet server due to iptables RST DROP rules.[/]")
            config._config["port"] = port_val
            break
        console.print("[red]Port must be between 1 and 65535[/]")

    if role == "client":
        default_srv = config.server_addr or ""
        while True:
            srv = Prompt.ask("[bold cyan]Remote Paqet Server (IP or IP:Port)[/]", default=default_srv).strip()
            if not srv:
                console.print("[red]Server address is required for client role[/]")
                continue
            if ":" not in srv:
                srv = f"{srv}:{config.port}"
            config._config["server_addr"] = srv
            break

    default_key = config.kcp_key or generate_paqet_secret()
    config._config["kcp_key"] = Prompt.ask("[bold yellow]KCP Secret Key (must match both sides)[/]", default=default_key).strip()

    mode_str = Prompt.ask(
        f"[bold yellow]KCP Mode[/] ({'/'.join(VALID_KCP_MODES)})",
        default=config.kcp_mode,
    ).strip().lower()
    config._config["kcp_mode"] = mode_str if mode_str in VALID_KCP_MODES else "fast"

    block_str = Prompt.ask(
        "[bold yellow]Encryption Block[/] (aes, aes-128-gcm, salsa20, sm4, xor, none, null)",
        default=config.kcp_block,
    ).strip().lower()
    config._config["kcp_block"] = block_str if block_str in VALID_KCP_BLOCKS else "aes"

    conn_str = Prompt.ask("[bold yellow]Connections (1-256)[/]", default=str(config.conn)).strip()
    if conn_str.isdigit():
        config._config["conn"] = max(1, min(256, int(conn_str)))

    mtu_str = Prompt.ask("[bold yellow]KCP MTU (50-1500)[/]", default=str(config.mtu)).strip()
    if mtu_str.isdigit():
        config._config["mtu"] = max(50, min(1500, int(mtu_str)))

    if role == "client":
        config._config["socks5_enabled"] = Confirm.ask(
            "[bold yellow]Enable local SOCKS5 proxy?[/]", default=config.socks5_enabled
        )
        if config._config["socks5_enabled"]:
            config._config["socks5_listen"] = Prompt.ask(
                "[bold yellow]SOCKS5 Listen Address[/]", default=config.socks5_listen
            ).strip()

        console.print("[dim]Optional client forwards (e.g. 0.0.0.0:8443->127.0.0.1:8443/tcp, comma-separated; blank = none)[/]")
        current_fwds = ", ".join(
            f"{r['listen']}->{r['target']}/{r['protocol']}" for r in config.forward_rules
        )
        raw_fwds = Prompt.ask("[bold yellow]Forward Rules[/]", default=current_fwds)
        config._config["forward_rules"] = normalize_forward_rules(raw_fwds)
    else:
        config._config["auto_iptables"] = Confirm.ask(
            "[bold yellow]Auto-apply required iptables rules (NOTRACK + RST DROP)?[/]",
            default=config.auto_iptables,
        )

    console.print("\n[green]✓ Paqet configuration ready![/]")
    return True
