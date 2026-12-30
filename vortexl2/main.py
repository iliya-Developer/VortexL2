#!/usr/bin/env python3
"""
VortexL2 - L2TPv3 & EasyTier Tunnel Manager

Main entry point and CLI handler.
"""

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, List, Optional, Tuple

# CRITICAL: Fix sys.path BEFORE any vortexl2 imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vortexl2 import __version__
from vortexl2.config import TunnelConfig, ConfigManager
from vortexl2.tunnel import TunnelManager
from vortexl2.forward import get_forward_manager, get_forward_mode, set_forward_mode
from vortexl2.haproxy_manager import HAProxyManager
from vortexl2 import ui


def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully."""
    print("\n")
    ui.console.print("[yellow]Interrupted. Goodbye![/]")
    sys.exit(0)


def check_root():
    """Check if running as root."""
    if os.geteuid() != 0:
        ui.show_error("VortexL2 must be run as root (use sudo)")
        sys.exit(1)


def restart_forward_daemon():
    """Restart the forward daemon service to pick up config changes."""
    mode = get_forward_mode()
    if mode == "haproxy":
        subprocess.run(["systemctl", "start", "haproxy"], capture_output=True)
    subprocess.run(["systemctl", "restart", "vortexl2-forward-daemon"], capture_output=True)


def _stop_forward_engine(mode: str) -> None:
    if mode == "haproxy":
        subprocess.run(["systemctl", "stop", "haproxy"], capture_output=True)
    elif mode == "socat":
        from vortexl2.socat_manager import stop_all_socat
        stop_all_socat()
    elif mode == "nftables":
        from vortexl2.nft_manager import stop_all_nftables
        stop_all_nftables()


def _switch_forward_mode(current_mode: str, new_mode: str) -> None:
    """Stop previous forwarder cleanly and switch global forward_mode."""
    _stop_forward_engine(current_mode)
    set_forward_mode(new_mode)
    ui.show_success(f"Forward mode changed to: {new_mode.upper()}")

    if new_mode != "none":
        if ui.Confirm.ask("Start port forwarding now?", default=True):
            restart_forward_daemon()
    else:
        _stop_forward_engine("haproxy")
        _stop_forward_engine("socat")
        _stop_forward_engine("nftables")


def _handle_auto_restart_cron_menu():
    """Shared menu for forward daemon auto-restart cron."""
    from vortexl2.cron_manager import (
        get_auto_restart_status,
        add_auto_restart_cron,
        remove_auto_restart_cron,
    )

    _, status = get_auto_restart_status()
    ui.console.print(f"\n[bold]Current status:[/] {status}\n")

    cron_choice = ui.Prompt.ask("[bold cyan]1=Enable, 2=Disable, 0=Cancel[/]", default="0")
    if cron_choice == "1":
        interval = ui.Prompt.ask("[bold cyan]Interval (minutes, 1-1440)[/]", default="60")
        try:
            success, msg = add_auto_restart_cron(int(interval))
            ui.show_success(msg) if success else ui.show_error(msg)
        except ValueError:
            ui.show_error("Invalid interval")
    elif cron_choice == "2":
        success, msg = remove_auto_restart_cron()
        ui.show_success(msg) if success else ui.show_error(msg)


def _run_forwards_loop(config, title_prefix: str = "tunnel"):
    """Shared interactive port-forwards loop for both L2TPv3 and EasyTier."""
    while True:
        ui.show_banner()
        current_mode = get_forward_mode()
        forward = get_forward_manager(config)

        ui.console.print(f"[bold]Managing forwards for {title_prefix}: [magenta]{config.name}[/][/]\n")

        if current_mode == "none":
            ui.console.print("[yellow]⚠ Port forwarding is DISABLED. Select option 6 to enable.[/]\n")
        else:
            ui.console.print(f"[green]Forward mode: {current_mode.upper()}[/]\n")

        if forward:
            forwards = forward.list_forwards()
        else:
            forwards = HAProxyManager(config).list_forwards()
        if forwards:
            ui.show_forwards_list(forwards)

        choice = ui.show_forwards_menu(current_mode)

        if choice == "0":
            break
        elif choice == "1":
            if current_mode == "none" or not forward:
                ui.show_error("Please select a port forward mode first! (Option 6)")
            else:
                proto = ui.prompt_port_protocol(current_mode)
                ports = ui.prompt_ports()
                if ports:
                    success, msg = forward.add_multiple_forwards(ports, protocol=proto)
                    ui.show_output(msg, "Add Forwards")
                    if success:
                        ui.show_success("Forwards updated.")
                    else:
                        ui.show_error("Failed to add forwards.")
            ui.wait_for_enter()
        elif choice == "2":
            ports = ui.prompt_ports()
            if ports:
                mgr = forward if forward else HAProxyManager(config)
                success, msg = mgr.remove_multiple_forwards(ports)
                ui.show_output(msg, "Remove Forwards")
                if current_mode != "none" and success:
                    ui.show_success("Forwards removed.")
            ui.wait_for_enter()
        elif choice == "3":
            ui.wait_for_enter()
        elif choice == "4":
            if current_mode == "none":
                ui.show_error("Port forwarding is disabled. Enable a mode first.")
            else:
                restart_forward_daemon()
                ui.show_success("Forward daemon restarted.")
            ui.wait_for_enter()
        elif choice == "5":
            if current_mode == "none" or not forward:
                ui.show_error("Port forwarding is disabled.")
            else:
                success, msg = forward.validate_and_reload()
                ui.show_output(msg, "Validate & Reload")
            ui.wait_for_enter()
        elif choice == "6":
            mode_choice = ui.show_forward_mode_menu(current_mode)
            new_mode = {"1": "none", "2": "haproxy", "3": "socat", "4": "nftables"}.get(mode_choice)
            if new_mode and new_mode != current_mode:
                _switch_forward_mode(current_mode, new_mode)
            ui.wait_for_enter()
        elif choice == "7":
            _handle_auto_restart_cron_menu()
            ui.wait_for_enter()


# ============================================
# SHARED HELPERS & UNIFIED TUNNEL DISPATCH
# ============================================

def _ensure_easytier_binaries() -> bool:
    """Ensure easytier-core and easytier-cli are installed in /usr/local/bin."""
    core_dst = Path("/usr/local/bin/easytier-core")
    cli_dst = Path("/usr/local/bin/easytier-cli")
    if core_dst.exists() and cli_dst.exists():
        return True

    import platform
    arch_map = {
        "x86_64": "linux-x86_64",
        "amd64": "linux-x86_64",
        "aarch64": "linux-aarch64",
        "arm64": "linux-aarch64",
        "armv7l": "linux-armv7",
        "armhf": "linux-armv7",
    }
    et_arch = arch_map.get(platform.machine().lower())
    if not et_arch:
        return False

    repo_root = Path(__file__).resolve().parent.parent
    src_dir = repo_root / "core" / "easytier" / et_arch
    if not (src_dir / "easytier-core").exists():
        return False

    shutil.copy2(src_dir / "easytier-core", core_dst)
    shutil.copy2(src_dir / "easytier-cli", cli_dst)
    os.chmod(core_dst, 0o755)
    os.chmod(cli_dst, 0o755)
    return True


def _list_all_tunnel_entries() -> List[Tuple[str, Any]]:
    """Return all configured tunnels across L2TPv3, EasyTier, and Paqet as (type, config) tuples."""
    from vortexl2.easytier_manager import EasyTierConfigManager
    from vortexl2.paqet_manager import PaqetConfigManager

    entries: List[Tuple[str, Any]] = []
    for cfg in ConfigManager().get_all_tunnels():
        entries.append(("l2tpv3", cfg))
    for cfg in EasyTierConfigManager().get_all_tunnels():
        entries.append(("easytier", cfg))
    for cfg in PaqetConfigManager().get_all_tunnels():
        entries.append(("paqet", cfg))
    entries.sort(key=lambda item: item[1].name)
    return entries


def _prompt_select_any_tunnel(
    title: str = "Available Tunnels",
    auto_single: bool = False,
) -> Optional[Tuple[str, Any]]:
    """Prompt user to select any configured tunnel (L2TPv3, EasyTier, or Paqet)."""
    entries = _list_all_tunnel_entries()
    if not entries:
        ui.show_warning("No tunnels configured. Create one first.")
        return None

    if auto_single and len(entries) == 1:
        return entries[0]

    ui.console.print(f"\n[bold white]{title}:[/]")
    for i, (ttype, cfg) in enumerate(entries, 1):
        if ttype == "l2tpv3":
            badge = "[cyan]L2TPv3[/]"
        elif ttype == "easytier":
            badge = "[magenta]EASYTIER[/]"
        else:
            badge = "[green]PAQET[/]"
        target = getattr(cfg, "server_addr", None) or getattr(cfg, "remote_forward_ip", None) or getattr(cfg, "remote_ip", None) or getattr(cfg, "peer_ip", None) or "-"
        ui.console.print(f"  [bold cyan][{i}][/] {cfg.name}  {badge}  [dim]({target})[/]")
    ui.console.print("  [bold cyan][0][/] Cancel")

    choice = ui.Prompt.ask("\n[bold cyan]Select tunnel[/]", default="0").strip()
    try:
        idx = int(choice)
        if idx == 0:
            return None
        if 1 <= idx <= len(entries):
            return entries[idx - 1]
    except ValueError:
        for ttype, cfg in entries:
            if cfg.name == choice:
                return (ttype, cfg)

    ui.show_error("Invalid selection")
    return None


def handle_health_watchdog_menu():
    """Manage vortexl2-watchdog.service and view live health/traffic report across all tunnels."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.health_monitor import HealthMonitor
    from vortexl2.network_check import format_bytes, probe_tunnel_connectivity

    while True:
        ui.show_banner()
        res = subprocess.run(["systemctl", "is-active", "vortexl2-watchdog.service"], capture_output=True, text=True)
        wd_active = res.returncode == 0 and res.stdout.strip() == "active"
        wd_label = "[green]Running[/]" if wd_active else "[red]Stopped[/]"

        ui.console.print(f"[bold]Watchdog Service:[/] {wd_label}\n")
        ui.console.print("  [bold cyan][1][/] Live Health & Traffic Report")
        ui.console.print("  [bold cyan][2][/] Enable & Start Watchdog")
        ui.console.print("  [bold cyan][3][/] Disable & Stop Watchdog")
        ui.console.print("  [bold cyan][4][/] View Watchdog Logs")
        ui.console.print("  [bold cyan][0][/] Back")

        choice = ui.Prompt.ask("\n[bold cyan]Select option[/]", default="0")
        if choice == "0":
            break
        elif choice == "1":
            hm = HealthMonitor()
            l2tp_tunnels = ConfigManager().get_all_tunnels()
            et_tunnels = EasyTierConfigManager().get_all_tunnels()
            lines = [
                f"Engines: L2TPv3 ({len(l2tp_tunnels)}) + EasyTier ({len(et_tunnels)}) | "
                f"Forward: {get_forward_mode().upper()}\n"
            ]

            for t in l2tp_tunnels:
                st = hm.get_tunnel_status(t.name, t.tunnel_id, t.interface_name, t.session_id)
                probe = probe_tunnel_connectivity(t.remote_forward_ip, t.interface_name)
                lat = f"{probe['latency_ms']:.1f}ms" if probe["latency_ms"] is not None else "N/A"
                lines.append(
                    f"• [L2TPv3] {t.name} ({t.interface_name}): {st.message} | Ping: {lat} | "
                    f"RX {format_bytes(probe['rx_bytes'])} / TX {format_bytes(probe['tx_bytes'])}"
                )

            for t in et_tunnels:
                _, st = EasyTierManager(t).get_status()
                probe = probe_tunnel_connectivity(t.remote_forward_ip, t.interface_name)
                lat = f"{probe['latency_ms']:.1f}ms" if probe["latency_ms"] is not None else "N/A"
                lines.append(
                    f"• [EASYTIER] {t.name} ({t.interface_name}): {st} | Ping: {lat} | "
                    f"RX {format_bytes(probe['rx_bytes'])} / TX {format_bytes(probe['tx_bytes'])}"
                )

            all_tunnels = l2tp_tunnels + et_tunnels
            if not all_tunnels:
                lines.append("No tunnels configured.")

            if get_forward_mode() != "none":
                lines.append("\nForwarded Ports:")
                for t in all_tunnels:
                    for p in t.forwarded_ports:
                        proto = t.get_port_protocol(p) if hasattr(t, "get_port_protocol") else "tcp"
                        listening = hm.check_port_listening(p) if proto != "udp" else True
                        lines.append(f"  - {t.name}:{p} ({proto.upper()}): {'LISTENING' if listening else 'DOWN'}")

            ui.show_output("\n".join(lines), "Live Health & Traffic Report")
            ui.wait_for_enter()
        elif choice == "2":
            repo_root = Path(__file__).resolve().parent.parent
            wd_src = repo_root / "systemd" / "vortexl2-watchdog.service"
            if wd_src.exists() and not Path("/etc/systemd/system/vortexl2-watchdog.service").exists():
                shutil.copy2(wd_src, "/etc/systemd/system/vortexl2-watchdog.service")
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            subprocess.run(["systemctl", "enable", "--now", "vortexl2-watchdog.service"], capture_output=True)
            ui.show_success("Watchdog enabled and started.")
            ui.wait_for_enter()
        elif choice == "3":
            subprocess.run(["systemctl", "disable", "--now", "vortexl2-watchdog.service"], capture_output=True)
            ui.show_success("Watchdog stopped and disabled.")
            ui.wait_for_enter()
        elif choice == "4":
            logs = subprocess.run(
                ["journalctl", "-u", "vortexl2-watchdog.service", "-n", "30", "--no-pager"],
                capture_output=True,
                text=True,
            )
            ui.show_output(logs.stdout or logs.stderr or "No logs available", "Watchdog Logs")
            ui.wait_for_enter()


# ============================================
# APPLY & PREREQUISITES
# ============================================

def cmd_apply():
    """Apply all L2TPv3, EasyTier, and Paqet tunnel configurations simultaneously (idempotent)."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.paqet_manager import PaqetConfigManager, PaqetManager

    l2tp_tunnels = ConfigManager().get_all_tunnels()
    et_tunnels = EasyTierConfigManager().get_all_tunnels()
    pq_tunnels = PaqetConfigManager().get_all_tunnels()

    if not l2tp_tunnels and not et_tunnels and not pq_tunnels:
        print("VortexL2: No tunnels configured, skipping")
        return 0

    errors = 0

    if l2tp_tunnels:
        TunnelManager(TunnelConfig("temp", auto_save=False)).load_kernel_modules()
        for config in l2tp_tunnels:
            if not config.is_configured():
                print(f"VortexL2: L2TPv3 tunnel '{config.name}' not fully configured, skipping")
                continue
            tunnel = TunnelManager(config)
            success, msg = tunnel.full_setup()
            print(f"L2TPv3 tunnel '{config.name}': {msg}")
            if not success:
                errors += 1

    if et_tunnels:
        _ensure_easytier_binaries()
        for config in et_tunnels:
            if not config.is_configured():
                print(f"VortexL2: EasyTier tunnel '{config.name}' not fully configured, skipping")
                continue
            tunnel_mgr = EasyTierManager(config)
            success, msg = tunnel_mgr.start_tunnel()
            print(f"EasyTier tunnel '{config.name}': {msg}")
            if not success:
                errors += 1

    if pq_tunnels:
        for config in pq_tunnels:
            if not config.is_configured():
                print(f"VortexL2: Paqet tunnel '{config.name}' not fully configured, skipping")
                continue
            pq_mgr = PaqetManager(config)
            success, msg = pq_mgr.start_tunnel()
            print(f"Paqet tunnel '{config.name}': {msg}")
            if not success:
                errors += 1

    print("VortexL2: Tunnel setup complete.")
    return 1 if errors > 0 else 0


def cmd_apply_easytier():
    """Apply all EasyTier tunnel configurations."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager

    manager = EasyTierConfigManager()
    tunnels = manager.get_all_tunnels()

    if not tunnels:
        print("VortexL2: No EasyTier tunnels configured, skipping")
        return 0

    _ensure_easytier_binaries()
    errors = 0
    for config in tunnels:
        if not config.is_configured():
            print(f"VortexL2: EasyTier tunnel '{config.name}' not fully configured, skipping")
            continue

        tunnel_mgr = EasyTierManager(config)
        success, msg = tunnel_mgr.start_tunnel()
        print(f"EasyTier tunnel '{config.name}': {msg}")
        if not success:
            errors += 1

    print("VortexL2: EasyTier tunnel setup complete.")
    return 1 if errors > 0 else 0


def handle_prerequisites():
    """Install/verify TCP optimization, L2TPv3 kernel modules, and EasyTier binaries."""
    ui.show_banner()

    ui.show_info("Applying TCP performance optimization...")
    from vortexl2.tcp_optimizer import setup_tcp_optimization
    success, opt_msg = setup_tcp_optimization()
    ui.show_output(opt_msg, "TCP Optimization")
    if success:
        ui.show_success("TCP optimization applied successfully")
    else:
        ui.show_warning("TCP optimization partially failed")

    ui.show_info("Installing/verifying L2TPv3 prerequisites...")
    tunnel = TunnelManager(TunnelConfig("temp", auto_save=False))
    l2_ok, l2_msg = tunnel.install_prerequisites()
    ui.show_output(l2_msg, "L2TPv3 Prerequisites")
    if l2_ok:
        ui.show_success("L2TPv3 kernel modules ready")
    else:
        ui.show_warning(f"L2TPv3 modules warning: {l2_msg}")

    ui.show_info("Verifying EasyTier binaries...")
    if _ensure_easytier_binaries():
        ui.show_success("EasyTier binaries ready (/usr/local/bin/easytier-core)")
    else:
        ui.show_warning("EasyTier binaries not found for this architecture")

    ui.wait_for_enter()


def handle_create_tunnel(manager: ConfigManager):
    """Handle L2TPv3 tunnel creation with rollback on failure."""
    ui.show_banner()

    side = ui.prompt_tunnel_side()
    if not side:
        return

    name = ui.prompt_tunnel_name()
    if not name:
        return

    if manager.tunnel_exists(name):
        ui.show_error(f"Tunnel '{name}' already exists")
        ui.wait_for_enter()
        return

    config = manager.create_tunnel(name)
    ui.show_info(f"Tunnel '{name}' will use interface {config.interface_name}")

    if not ui.prompt_tunnel_config(config, side, manager):
        ui.show_error("Configuration cancelled.")
        ui.wait_for_enter()
        return

    ui.show_info("Starting L2TPv3 tunnel...")
    tunnel = TunnelManager(config)
    tunnel.load_kernel_modules()
    success, msg = tunnel.full_setup()
    ui.show_output(msg, "Tunnel Setup")

    if success:
        config.save()
        ui.show_success(f"Tunnel '{name}' created and started successfully!")
    else:
        tunnel.full_teardown()
        ui.show_error("Tunnel creation failed. Rolled back partial setup; config not saved.")

    ui.wait_for_enter()


def handle_edit_tunnel(manager: ConfigManager):
    """Edit an existing L2TPv3 tunnel and re-apply it."""
    ui.show_banner()
    ui.show_tunnel_list(manager)

    selected = ui.prompt_select_tunnel(manager)
    if not selected:
        return

    config = manager.get_tunnel(selected)
    if not config:
        return

    if not ui.prompt_edit_tunnel_config(config, manager):
        ui.show_error("Edit cancelled.")
        ui.wait_for_enter()
        return

    ui.show_info(f"Re-applying tunnel '{selected}'...")
    tunnel = TunnelManager(config)
    tunnel.full_teardown()
    success, msg = tunnel.full_setup()
    ui.show_output(msg, "Tunnel Re-apply")

    if success:
        if get_forward_mode() != "none" and config.forwarded_ports:
            restart_forward_daemon()
        ui.show_success(f"Tunnel '{selected}' updated and restarted!")
    else:
        ui.show_error("Failed to restart tunnel with updated settings.")

    ui.wait_for_enter()


def handle_delete_tunnel(manager: ConfigManager):
    """Handle L2TPv3 tunnel deletion."""
    ui.show_banner()
    ui.show_tunnel_list(manager)

    tunnels = manager.list_tunnels()
    if not tunnels:
        ui.show_warning("No tunnels to delete")
        ui.wait_for_enter()
        return

    selected = ui.prompt_select_tunnel(manager)
    if not selected:
        return

    if not ui.confirm(f"Are you sure you want to delete tunnel '{selected}'?", default=False):
        return

    config = manager.get_tunnel(selected)
    if config:
        tunnel = TunnelManager(config)
        forward = get_forward_manager(config)

        if config.forwarded_ports:
            ui.show_info("Clearing port forwards...")
            if forward:
                for port in list(config.forwarded_ports):
                    forward.remove_forward(port)
            else:
                config.forwarded_ports = []

        ui.show_info("Stopping tunnel...")
        _, msg = tunnel.full_teardown()
        ui.show_output(msg, "Tunnel Teardown")

    manager.delete_tunnel(selected)
    ui.show_success(f"Tunnel '{selected}' deleted")
    ui.wait_for_enter()


def handle_list_tunnels(manager: ConfigManager):
    """Handle listing L2TPv3 tunnels."""
    ui.show_banner()
    ui.show_tunnel_list(manager)
    ui.wait_for_enter()


def handle_forwards_menu(manager: ConfigManager):
    """Handle L2TPv3 port forwards submenu."""
    ui.show_banner()
    config = ui.prompt_select_tunnel_for_forwards(manager)
    if not config:
        return
    _run_forwards_loop(config, title_prefix="tunnel")


def handle_logs(manager: Optional[ConfigManager] = None):
    """View logs across L2TPv3, EasyTier, Paqet, Forward Daemon, Watchdog, and Web Panel."""
    ui.show_banner()
    et_units = sorted(p.name for p in Path("/etc/systemd/system").glob("vortexl2-easytier-*.service"))
    pq_units = sorted(p.name for p in Path("/etc/systemd/system").glob("vortexl2-paqet-*.service"))
    services = [
        "vortexl2-tunnel.service",
        *et_units,
        *pq_units,
        "vortexl2-forward-daemon.service",
        "vortexl2-watchdog.service",
        "vortexl2-web.service",
    ]

    for service in services:
        result = subprocess.run(
            ["journalctl", "-u", service, "-n", "20", "--no-pager"],
            capture_output=True,
            text=True,
        )
        output = result.stdout or result.stderr or "No logs available"
        ui.show_output(output, f"Logs: {service}")

    ui.wait_for_enter()


# ============================================
# EASYTIER HANDLERS
# ============================================

def handle_easytier_create_tunnel():
    """Handle EasyTier tunnel creation with rollback on failure."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.easytier_ui import (
        prompt_easytier_side, prompt_easytier_config, prompt_tunnel_name
    )

    ui.show_banner()
    manager = EasyTierConfigManager()

    side = prompt_easytier_side()
    if not side:
        return

    name = prompt_tunnel_name()
    if not name:
        return

    if manager.tunnel_exists(name):
        ui.show_error(f"Tunnel '{name}' already exists")
        ui.wait_for_enter()
        return

    config = manager.create_tunnel(name)
    ui.show_info(f"Tunnel '{name}' will use interface {config.interface_name} (port {config.port}, RPC {config.rpc_port})")

    if not prompt_easytier_config(config, side):
        ui.show_error("Configuration cancelled.")
        ui.wait_for_enter()
        return

    ui.show_info("Starting EasyTier tunnel...")
    tunnel_mgr = EasyTierManager(config)
    success, msg = tunnel_mgr.start_tunnel()
    ui.show_output(msg, "EasyTier Tunnel Setup")

    if success:
        config.save()
        ui.show_success(f"EasyTier tunnel '{name}' created and started!")
    else:
        tunnel_mgr.full_teardown()
        ui.show_error("Tunnel creation failed. Rolled back service; config not saved.")

    ui.wait_for_enter()


def handle_easytier_edit_tunnel():
    """Edit an existing EasyTier tunnel and restart it."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.easytier_ui import (
        show_easytier_tunnel_list,
        prompt_select_easytier_tunnel,
        prompt_edit_easytier_config,
    )

    ui.show_banner()
    manager = EasyTierConfigManager()
    show_easytier_tunnel_list(manager)

    selected = prompt_select_easytier_tunnel(manager)
    if not selected:
        return

    config = manager.get_tunnel(selected)
    if not config:
        return

    if not prompt_edit_easytier_config(config):
        ui.show_error("Edit cancelled.")
        ui.wait_for_enter()
        return

    tunnel_mgr = EasyTierManager(config)
    ui.show_info(f"Restarting EasyTier tunnel '{selected}'...")
    success, msg = tunnel_mgr.restart_tunnel()
    if success:
        if get_forward_mode() != "none" and config.forwarded_ports:
            restart_forward_daemon()
        ui.show_success(msg)
    else:
        ui.show_error(msg)

    ui.wait_for_enter()


def handle_easytier_delete_tunnel():
    """Handle EasyTier tunnel deletion."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.easytier_ui import show_easytier_tunnel_list, prompt_select_easytier_tunnel

    ui.show_banner()
    manager = EasyTierConfigManager()
    show_easytier_tunnel_list(manager)

    tunnels = manager.list_tunnels()
    if not tunnels:
        ui.show_warning("No tunnels to delete")
        ui.wait_for_enter()
        return

    selected = prompt_select_easytier_tunnel(manager)
    if not selected:
        return

    if not ui.confirm(f"Are you sure you want to delete tunnel '{selected}'?", default=False):
        return

    config = manager.get_tunnel(selected)
    if config:
        forward = get_forward_manager(config)
        if config.forwarded_ports and forward:
            ui.show_info("Clearing port forwards...")
            for port in list(config.forwarded_ports):
                forward.remove_forward(port)

        tunnel_mgr = EasyTierManager(config)
        _, msg = tunnel_mgr.full_teardown()
        ui.show_output(msg, "Tunnel Teardown")

    manager.delete_tunnel(selected)
    ui.show_success(f"EasyTier tunnel '{selected}' deleted")
    ui.wait_for_enter()


def handle_easytier_list_tunnels():
    """Handle listing EasyTier tunnels."""
    from vortexl2.easytier_manager import EasyTierConfigManager
    from vortexl2.easytier_ui import show_easytier_tunnel_list

    ui.show_banner()
    manager = EasyTierConfigManager()
    show_easytier_tunnel_list(manager)
    ui.wait_for_enter()


def handle_easytier_restart_tunnel():
    """Handle EasyTier tunnel restart."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.easytier_ui import show_easytier_tunnel_list, prompt_select_easytier_tunnel

    ui.show_banner()
    manager = EasyTierConfigManager()
    show_easytier_tunnel_list(manager)

    selected = prompt_select_easytier_tunnel(manager)
    if not selected:
        return

    config = manager.get_tunnel(selected)
    if config:
        tunnel_mgr = EasyTierManager(config)
        ui.show_info(f"Restarting tunnel '{selected}'...")
        success, msg = tunnel_mgr.restart_tunnel()
        ui.show_success(msg) if success else ui.show_error(msg)

    ui.wait_for_enter()


def handle_easytier_forwards_menu():
    """Handle EasyTier port forwards using the active forward manager."""
    from vortexl2.easytier_manager import EasyTierConfigManager
    from vortexl2.easytier_ui import prompt_select_easytier_tunnel

    ui.show_banner()
    manager = EasyTierConfigManager()
    tunnels = manager.get_all_tunnels()

    if not tunnels:
        ui.show_warning("No EasyTier tunnels. Create one first.")
        ui.wait_for_enter()
        return

    selected = prompt_select_easytier_tunnel(manager)
    if not selected:
        return

    config = manager.get_tunnel(selected)
    if not config:
        return

    _run_forwards_loop(config, title_prefix="EasyTier tunnel")


def handle_easytier_cron_menu():
    """Handle EasyTier tunnel auto-restart cron configuration."""
    from vortexl2 import cron_manager

    while True:
        ui.clear_screen()
        ui.show_banner()

        enabled, schedule = cron_manager.get_easytier_cron_status()
        status_text = f"[green]{schedule}[/]" if enabled else "[red]Disabled[/]"

        ui.console.print("\n[bold white]EasyTier Tunnel Auto-Restart[/]")
        ui.console.print(f"Current Status: {status_text}\n")

        ui.console.print("[bold cyan][1][/] Enable (Every 5 minutes)")
        ui.console.print("[bold cyan][2][/] Enable (Every 15 minutes)")
        ui.console.print("[bold cyan][3][/] Enable (Every 30 minutes)")
        ui.console.print("[bold cyan][4][/] Enable (Every hour)")
        ui.console.print("[bold cyan][5][/] Disable")
        ui.console.print("[bold cyan][0][/] Back")

        choice = ui.Prompt.ask("\n[bold cyan]Select option[/]", default="0")

        if choice == "0":
            break
        elif choice == "1":
            success, msg = cron_manager.add_easytier_cron(5)
        elif choice == "2":
            success, msg = cron_manager.add_easytier_cron(15)
        elif choice == "3":
            success, msg = cron_manager.add_easytier_cron(30)
        elif choice == "4":
            success, msg = cron_manager.add_easytier_cron(60)
        elif choice == "5":
            success, msg = cron_manager.remove_easytier_cron()
        else:
            ui.show_warning("Invalid option")
            ui.wait_for_enter()
            continue

        ui.show_success(msg) if success else ui.show_error(msg)
        ui.wait_for_enter()


def handle_dns_menu():
    """Handle DNS Manager menu."""
    from vortexl2 import dns_manager
    from vortexl2 import dns_ui

    while True:
        ui.clear_screen()
        ui.show_banner()
        dns_ui.show_dns_status()
        choice = dns_ui.show_dns_menu()

        if choice == "0":
            break
        elif choice == "1":
            dns_ui.scan_dns_with_progress()
            ui.wait_for_enter()
        elif choice == "2":
            ui.wait_for_enter()
        elif choice == "3":
            hours = dns_ui.prompt_check_interval()
            if hours:
                success, msg = dns_manager.set_check_interval(hours)
                ui.show_success(msg) if success else ui.show_error(msg)
            ui.wait_for_enter()
        elif choice == "4":
            config = dns_manager.get_dns_config()
            hours = config.get("check_interval_hours", 4)
            success, msg = dns_manager.update_dns_cron(hours)
            ui.show_success(msg) if success else ui.show_error(msg)
            ui.wait_for_enter()
        elif choice == "5":
            success, msg = dns_manager.remove_dns_cron()
            ui.show_success(msg) if success else ui.show_error(msg)
            ui.wait_for_enter()
        else:
            ui.show_warning("Invalid option")
            ui.wait_for_enter()


# ============================================
# UNIFIED INTERACTIVE HANDLERS & MAIN MENU
# ============================================

def handle_paqet_create_tunnel():
    """Handle Paqet raw-packet tunnel creation with optional binary download."""
    from vortexl2.config import validate_tunnel_name
    from vortexl2.paqet_manager import PaqetConfigManager, PaqetManager, download_paqet_binary
    from vortexl2.paqet_ui import prompt_paqet_config, prompt_paqet_role

    ui.show_banner()
    pm = PaqetConfigManager()

    temp_mgr = PaqetManager(pm.create_tunnel("temp-check"))
    if not temp_mgr.check_paqet_installed():
        ui.show_warning("Paqet binary not found at /usr/local/bin/paqet")
        if ui.confirm("Download latest Paqet binary from GitHub now?", default=True):
            ui.show_info("Downloading Paqet...")
            ok_dl, msg_dl = download_paqet_binary()
            if not ok_dl:
                ui.show_error(msg_dl)
                ui.wait_for_enter()
                return
            ui.show_success(msg_dl)
        else:
            ui.wait_for_enter()
            return

    role = prompt_paqet_role()
    if not role:
        return

    existing_count = len(_list_all_tunnel_entries())
    default_name = f"paqet{existing_count + 1}"
    while pm.tunnel_exists(default_name):
        existing_count += 1
        default_name = f"paqet{existing_count + 1}"

    while True:
        name = ui.Prompt.ask("[bold cyan]Tunnel Name[/]", default=default_name).strip()
        try:
            validate_tunnel_name(name)
        except ValueError as exc:
            ui.show_error(str(exc))
            continue
        if pm.tunnel_exists(name):
            ui.show_error(f"Tunnel '{name}' already exists!")
            continue
        break

    cfg = pm.create_tunnel(name, role=role)
    if not prompt_paqet_config(cfg, role):
        ui.show_error("Configuration cancelled.")
        ui.wait_for_enter()
        return

    mgr = PaqetManager(cfg)
    ok, msg = mgr.start_tunnel()
    if ok:
        cfg.save()
        ui.show_success(msg)
        if cfg.role == "server":
            ui.show_output(cfg.get_iptables_rules_text(), "Paqet Server iptables Rules")
            ui.show_info(f"Match this KCP Key on the Client side: {cfg.kcp_key}")
    else:
        mgr.full_teardown()
        ui.show_error(msg)
    ui.wait_for_enter()


def handle_create_tunnel_unified():
    """Prompt user to choose tunnel type (L2TPv3, EasyTier, or Paqet) and create it."""
    ui.show_banner()
    ttype = ui.prompt_tunnel_type()
    if not ttype:
        return
    if ttype == "easytier":
        handle_easytier_create_tunnel()
    elif ttype == "paqet":
        handle_paqet_create_tunnel()
    else:
        handle_create_tunnel(ConfigManager())


def handle_edit_tunnel_unified():
    """Select any L2TPv3, EasyTier, or Paqet tunnel and edit it."""
    from vortexl2.easytier_manager import EasyTierManager
    from vortexl2.easytier_ui import prompt_edit_easytier_config
    from vortexl2.paqet_manager import PaqetManager
    from vortexl2.paqet_ui import prompt_paqet_config

    ui.show_banner()
    picked = _prompt_select_any_tunnel("Select Tunnel to Edit")
    if not picked:
        ui.wait_for_enter()
        return
    ttype, cfg = picked
    if ttype == "easytier":
        if not prompt_edit_easytier_config(cfg):
            ui.show_error("Edit cancelled.")
            ui.wait_for_enter()
            return
        ok, msg = EasyTierManager(cfg).restart_tunnel()
        if ok:
            if get_forward_mode() != "none" and cfg.forwarded_ports:
                restart_forward_daemon()
            ui.show_success(msg)
        else:
            ui.show_error(msg)
        ui.wait_for_enter()
    elif ttype == "paqet":
        if not prompt_paqet_config(cfg, cfg.role):
            ui.show_error("Edit cancelled.")
            ui.wait_for_enter()
            return
        cfg.save()
        ok, msg = PaqetManager(cfg).restart_tunnel()
        ui.show_success(msg) if ok else ui.show_error(msg)
        ui.wait_for_enter()
    else:
        manager = ConfigManager()
        if not ui.prompt_edit_tunnel_config(cfg, manager):
            ui.show_error("Edit cancelled.")
            ui.wait_for_enter()
            return
        tm = TunnelManager(cfg)
        tm.full_teardown()
        tm.load_kernel_modules()
        ok, msg = tm.full_setup()
        ui.show_output(msg, "Tunnel Re-apply")
        if ok:
            if get_forward_mode() != "none" and cfg.forwarded_ports:
                restart_forward_daemon()
            ui.show_success(f"L2TPv3 tunnel '{cfg.name}' updated and restarted!")
        else:
            ui.show_error("Failed to restart tunnel with updated settings.")
        ui.wait_for_enter()


def handle_delete_tunnel_unified():
    """Select any L2TPv3, EasyTier, or Paqet tunnel and delete it."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.paqet_manager import PaqetConfigManager, PaqetManager

    ui.show_banner()
    picked = _prompt_select_any_tunnel("Select Tunnel to Delete")
    if not picked:
        ui.wait_for_enter()
        return
    ttype, cfg = picked
    if not ui.confirm(f"Are you sure you want to delete {ttype.upper()} tunnel '{cfg.name}'?", default=False):
        return

    if ttype != "paqet":
        forward = get_forward_manager(cfg)
        if cfg.forwarded_ports:
            ui.show_info("Clearing port forwards...")
            if forward:
                for port in list(cfg.forwarded_ports):
                    forward.remove_forward(port)
            else:
                cfg.forwarded_ports = []

    if ttype == "easytier":
        _, msg = EasyTierManager(cfg).full_teardown()
        ui.show_output(msg, "Tunnel Teardown")
        EasyTierConfigManager().delete_tunnel(cfg.name)
    elif ttype == "paqet":
        _, msg = PaqetManager(cfg).full_teardown()
        ui.show_output(msg, "Tunnel Teardown")
        PaqetConfigManager().delete_tunnel(cfg.name)
    else:
        _, msg = TunnelManager(cfg).full_teardown()
        ui.show_output(msg, "Tunnel Teardown")
        ConfigManager().delete_tunnel(cfg.name)

    ui.show_success(f"{ttype.upper()} tunnel '{cfg.name}' deleted")
    ui.wait_for_enter()


def handle_list_tunnels_unified():
    """Display L2TPv3, EasyTier, and Paqet tunnels together."""
    from vortexl2.easytier_manager import EasyTierConfigManager
    from vortexl2.easytier_ui import show_easytier_tunnel_list
    from vortexl2.paqet_manager import PaqetConfigManager
    from vortexl2.paqet_ui import show_paqet_tunnels_table

    ui.show_banner()
    cm = ConfigManager()
    em = EasyTierConfigManager()
    pm = PaqetConfigManager()
    l2tp_list = cm.get_all_tunnels()
    et_list = em.get_all_tunnels()
    pq_list = pm.get_all_tunnels()

    if not l2tp_list and not et_list and not pq_list:
        ui.console.print("[yellow]No tunnels configured yet.[/]")
    else:
        if l2tp_list:
            ui.show_tunnel_list(cm)
            ui.console.print()
        if et_list:
            show_easytier_tunnel_list(em)
            ui.console.print()
        if pq_list:
            show_paqet_tunnels_table()

    ui.wait_for_enter()


def handle_restart_tunnel_unified():
    """Restart a specific L2TPv3/EasyTier/Paqet tunnel or all tunnels."""
    from vortexl2.easytier_manager import EasyTierManager
    from vortexl2.paqet_manager import PaqetManager

    ui.show_banner()
    entries = _list_all_tunnel_entries()
    if not entries:
        ui.show_warning("No tunnels configured.")
        ui.wait_for_enter()
        return

    ui.console.print("\n[bold white]Restart Tunnel:[/]")
    for i, (ttype, cfg) in enumerate(entries, 1):
        if ttype == "l2tpv3":
            badge = "[cyan]L2TPv3[/]"
        elif ttype == "easytier":
            badge = "[magenta]EASYTIER[/]"
        else:
            badge = "[green]PAQET[/]"
        ui.console.print(f"  [bold cyan][{i}][/] {cfg.name}  {badge}")
    ui.console.print("  [bold cyan][A][/] Restart ALL Tunnels")
    ui.console.print("  [bold cyan][0][/] Cancel")

    choice = ui.Prompt.ask("\n[bold cyan]Select option[/]", default="0").strip()
    if choice == "0":
        return
    if choice.lower() == "a":
        rc = cmd_restart("all")
        if rc == 0:
            ui.show_success("All tunnels restarted.")
        else:
            ui.show_warning("Some tunnels failed to restart.")
        ui.wait_for_enter()
        return

    selected = None
    try:
        idx = int(choice)
        if 1 <= idx <= len(entries):
            selected = entries[idx - 1]
    except ValueError:
        for item in entries:
            if item[1].name == choice:
                selected = item
                break

    if not selected:
        ui.show_error("Invalid selection")
        ui.wait_for_enter()
        return

    ttype, cfg = selected
    ui.show_info(f"Restarting {ttype.upper()} tunnel '{cfg.name}'...")
    if ttype == "easytier":
        ok, msg = EasyTierManager(cfg).restart_tunnel()
    elif ttype == "paqet":
        ok, msg = PaqetManager(cfg).restart_tunnel()
    else:
        tm = TunnelManager(cfg)
        tm.full_teardown()
        tm.load_kernel_modules()
        ok, msg = tm.full_setup()
    ui.show_success(msg) if ok else ui.show_error(msg)
    ui.wait_for_enter()


def handle_forwards_menu_unified():
    """Select any L2TPv3 or EasyTier tunnel and manage its port forwards."""
    ui.show_banner()
    picked = _prompt_select_any_tunnel("Select Tunnel for Port Forwards", auto_single=True)
    if not picked:
        ui.wait_for_enter()
        return
    ttype, cfg = picked
    if ttype == "paqet":
        ui.show_info(
            "Paqet uses built-in raw-packet SOCKS5 & forward rules inside its config "
            "(not HAProxy/Socat/nftables). Use 'Edit Tunnel' to manage Paqet forward rules."
        )
        ui.wait_for_enter()
        return
    _run_forwards_loop(cfg, title_prefix=f"{ttype.upper()} tunnel")


def handle_cron_menu_unified():
    """Manage auto-restart cron schedules for Forward Daemon and EasyTier tunnels."""
    from vortexl2 import cron_manager

    while True:
        ui.show_banner()
        fwd_on, fwd_sched = cron_manager.get_auto_restart_status()
        et_on, et_sched = cron_manager.get_easytier_cron_status()

        ui.console.print("[bold white]Auto-Restart Schedules (Cron)[/]\n")
        ui.console.print(
            f"  [bold cyan][1][/] Forward Daemon Auto-Restart  "
            f"({'[green]' + fwd_sched + '[/]' if fwd_on else '[dim]Disabled[/]'})"
        )
        ui.console.print(
            f"  [bold cyan][2][/] EasyTier Tunnels Auto-Restart "
            f"({'[green]' + et_sched + '[/]' if et_on else '[dim]Disabled[/]'})"
        )
        ui.console.print("  [bold cyan][0][/] Back")

        choice = ui.Prompt.ask("\n[bold cyan]Select option[/]", default="0")
        if choice == "0":
            break
        elif choice == "1":
            _handle_auto_restart_cron_menu()
            ui.wait_for_enter()
        elif choice == "2":
            handle_easytier_cron_menu()
        else:
            ui.show_warning("Invalid option")
            ui.wait_for_enter()


def main_menu():
    """Unified interactive menu loop managing L2TPv3 and EasyTier simultaneously."""
    check_root()
    signal.signal(signal.SIGINT, signal_handler)
    ui.clear_screen()

    while True:
        ui.show_banner()
        choice = ui.show_main_menu()

        try:
            if choice == "0":
                ui.console.print("\n[bold green]Goodbye![/]\n")
                break
            elif choice == "1":
                handle_prerequisites()
            elif choice == "2":
                handle_create_tunnel_unified()
            elif choice == "3":
                handle_edit_tunnel_unified()
            elif choice == "4":
                handle_delete_tunnel_unified()
            elif choice == "5":
                handle_list_tunnels_unified()
            elif choice == "6":
                handle_live_monitor()
            elif choice == "7":
                handle_restart_tunnel_unified()
            elif choice == "8":
                handle_forwards_menu_unified()
            elif choice == "9":
                handle_cron_menu_unified()
            elif choice == "10":
                handle_health_watchdog_menu()
            elif choice == "11":
                handle_dns_menu()
            elif choice == "12":
                handle_web_panel_menu()
            elif choice == "13":
                handle_logs()
            elif choice == "14":
                handle_tunnel_tester_menu()
            else:
                ui.show_warning("Invalid option")
                ui.wait_for_enter()
        except KeyboardInterrupt:
            continue
        except Exception as e:
            ui.show_error(f"Error: {e}")
            ui.wait_for_enter()


def _render_tunnel_test_report(report: dict) -> None:
    """Render a Rich comparison table and recommendation for tunnel test results."""
    from rich.table import Table
    from rich.panel import Panel
    from rich import box

    mode_label = "[green]TWO-WAY FULL PROBE[/]" if report["mode"] == "two_way" else "[yellow]ONE-WAY FALLBACK[/]"
    icmp = report.get("icmp", {})
    icmp_str = (
        f"[green]{icmp['avg_ms']} ms[/] (loss {icmp['loss_pct']}%)"
        if icmp.get("reachable")
        else "[red]Blocked / Timeout[/]"
    )
    rd = report.get("readiness", {})
    l2_rd = "[green]Ready[/]" if rd.get("l2tpv3_ready") else "[yellow]Missing[/]"
    et_rd = "[green]Ready[/]" if rd.get("easytier_ready") else "[yellow]Missing[/]"
    pq_rd = "[green]Ready[/]" if rd.get("paqet_ready") else "[yellow]Missing[/]"

    ui.console.print(
        f"\n[bold]Target:[/] [cyan]{report['target_ip']}[/]  |  "
        f"[bold]Mode:[/] {mode_label}  |  "
        f"[bold]ICMP:[/] {icmp_str}  |  "
        f"[bold]Local:[/] L2TPv3 {l2_rd}, EasyTier {et_rd}, Paqet {pq_rd}\n"
    )

    table = Table(title="Tunnel & Transport Compatibility", box=box.ROUNDED)
    table.add_column("Tunnel / Transport", style="white")
    table.add_column("Status", style="white")
    table.add_column("Loss", justify="right")
    table.add_column("Avg Ping", justify="right")
    table.add_column("Jitter", justify="right")
    table.add_column("Speed (↓ / ↑)", justify="right")
    table.add_column("Notes", style="dim")

    for row in report.get("results", []):
        st = row.get("status", "untested")
        if st == "pass":
            st_str = "[bold green]PASS[/]"
        elif st == "blocked":
            st_str = "[bold red]BLOCKED[/]"
        elif st == "skipped":
            st_str = "[yellow]SKIPPED[/]"
        else:
            st_str = "[dim]UNTESTED[/]"

        loss_str = f"{row['loss_pct']}%" if row.get("loss_pct") is not None else "-"
        avg_str = f"{row['avg_ms']} ms" if row.get("avg_ms") is not None else "-"
        jit_str = f"{row['jitter_ms']} ms" if row.get("jitter_ms") is not None else "-"
        rx_v = row.get("rx_mbps")
        tx_v = row.get("tx_mbps")
        if rx_v is not None or tx_v is not None:
            rx_s = f"{rx_v}" if rx_v is not None else "-"
            tx_s = f"{tx_v}" if tx_v is not None else "-"
            spd_str = f"[cyan]↓ {rx_s} / ↑ {tx_s} Mbps[/]"
        elif row.get("throughput_mbps") is not None:
            spd_str = f"[cyan]~{row['throughput_mbps']} Mbps[/]"
        else:
            spd_str = "-"
        table.add_row(row["label"], st_str, loss_str, avg_str, jit_str, spd_str, row.get("note", ""))

    ui.console.print(table)

    if report.get("tcp_ports"):
        ports_summary = ", ".join(
            f":{p['port']} {'[green]open[/]' if p['open'] else '[red]closed[/]'}"
            + (f" ({p['latency_ms']}ms)" if p.get("latency_ms") is not None else "")
            for p in report["tcp_ports"]
        )
        ui.console.print(f"\n[bold]TCP Port Checks:[/] {ports_summary}")

    rec = report.get("recommended", {})
    ui.console.print(
        Panel(
            f"[bold green]{rec.get('label', '-')}[/]\n[white]{rec.get('reason', '')}[/]",
            title="[bold cyan]Recommended Tunnel[/]",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )


def cmd_test(
    target: str,
    port: int = 20999,
    token: str = "vortex-probe",
    count: int = 5,
    as_json: bool = False,
    speed_test: bool = True,
) -> int:
    """Non-interactive CLI: test remote server IP across L2TPv3 & EasyTier transports."""
    import json
    from vortexl2.tunnel_tester import run_tunnel_test

    if not target or target == "all":
        print("Usage: sudo vortexl2 test <REMOTE_IP> [--port 20999] [--token <TOKEN>] [--count 5] [--no-speed] [--json]")
        return 1

    try:
        report = run_tunnel_test(target=target, port=port, token=token, count=count, speed_test=speed_test)
    except ValueError as exc:
        if as_json:
            print(json.dumps({"error": str(exc)}))
        else:
            ui.show_error(str(exc))
        return 1

    if as_json:
        print(json.dumps(report, indent=2))
        return 0

    _render_tunnel_test_report(report)
    return 0


def cmd_probe_listen(port: int = 20999, token: str = "vortex-probe") -> int:
    """Non-interactive CLI: run two-way probe listener in foreground."""
    from vortexl2.tunnel_tester import ProbeServer

    srv = ProbeServer(port=port, token=token)
    ok, msg = srv.start()
    if not ok:
        ui.show_error(msg)
        return 1

    ui.show_success(msg)
    ui.console.print(f"[dim]Token: {token} | Press Ctrl+C to stop[/]")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
        ui.console.print("\n[yellow]Probe listener stopped.[/]")
    return 0


def handle_tunnel_tester_menu():
    """Interactive TUI menu for testing remote server compatibility & running probe listener."""
    from vortexl2.tunnel_tester import DEFAULT_PROBE_PORT, DEFAULT_PROBE_TOKEN, run_tunnel_test

    while True:
        ui.show_banner()
        ui.console.print("[bold white]Tunnel Tester (Probe & Benchmark)[/]\n")
        ui.console.print("  [bold cyan][1][/] Test Remote Server IP (Find Best Tunnel)")
        ui.console.print("  [bold cyan][2][/] Start Probe Listener on This Server (Foreground)")
        ui.console.print("  [bold cyan][0][/] Back")

        choice = ui.Prompt.ask("\n[bold cyan]Select option[/]", default="0")
        if choice == "0":
            break
        elif choice == "1":
            target = ui.Prompt.ask("[bold cyan]Remote Server IP or Hostname[/]")
            if not target.strip():
                continue
            port_str = ui.Prompt.ask("[bold cyan]Probe Port[/]", default=str(DEFAULT_PROBE_PORT))
            token = ui.Prompt.ask("[bold cyan]Probe Token[/]", default=DEFAULT_PROBE_TOKEN)
            count_str = ui.Prompt.ask("[bold cyan]Packets per transport (2-1000)[/]", default="5")
            run_speed = ui.Confirm.ask("[bold cyan]Run bandwidth speed test on passing transports?[/]", default=True)
            try:
                port = int(port_str)
                count = max(2, min(1000, int(count_str)))
            except ValueError:
                ui.show_error("Invalid port or packet count")
                ui.wait_for_enter()
                continue
            ui.show_info(f"Probing {target.strip()} ({count} packets/transport) across L2TPv3 & EasyTier...")
            try:
                report = run_tunnel_test(
                    target=target.strip(),
                    port=port,
                    token=token.strip(),
                    count=count,
                    speed_test=run_speed,
                )
                _render_tunnel_test_report(report)
            except Exception as exc:
                ui.show_error(str(exc))
            ui.wait_for_enter()
        elif choice == "2":
            port_str = ui.Prompt.ask("[bold cyan]Listen Port[/]", default=str(DEFAULT_PROBE_PORT))
            token = ui.Prompt.ask("[bold cyan]Probe Token[/]", default=DEFAULT_PROBE_TOKEN)
            try:
                port = int(port_str)
            except ValueError:
                ui.show_error("Invalid port number")
                ui.wait_for_enter()
                continue
            cmd_probe_listen(port=port, token=token.strip())
            ui.wait_for_enter()
        else:
            ui.show_warning("Invalid option")
            ui.wait_for_enter()


def handle_live_monitor():
    """Launch real-time Rich Live traffic & ping monitor."""
    from vortexl2.live_monitor import run_live_monitor
    run_live_monitor(ui.console)


def handle_web_panel_menu():
    """Manage VortexL2 Web Panel service, port, and password."""
    from vortexl2.web_server import (
        _allow_ufw_tcp_port,
        _sync_web_systemd_unit,
        ensure_web_config,
        get_web_port,
        set_web_port,
    )
    from vortexl2.ui import get_local_ip

    while True:
        ui.show_banner()
        res = subprocess.run(["systemctl", "is-active", "vortexl2-web.service"], capture_output=True, text=True)
        active = res.returncode == 0 and res.stdout.strip() == "active"
        status_label = "[green]Running[/]" if active else "[red]Stopped[/]"
        cfg = ensure_web_config()
        port = get_web_port(cfg)
        ip = get_local_ip() or "YOUR_SERVER_IP"

        ui.console.print(f"[bold]Web Panel Service:[/] {status_label}")
        ui.console.print(f"[bold]URL:[/] [cyan]http://{ip}:{port}[/]")
        ui.console.print(f"[bold]Port:[/] [white]{port}[/]")
        ui.console.print(f"[bold]Username:[/] [white]{cfg.get('username', 'admin')}[/]")
        if cfg.get("initial_password_hint"):
            ui.console.print(f"[bold]Initial Password:[/] [yellow]{cfg['initial_password_hint']}[/]")
        ui.console.print()
        ui.console.print("  [bold cyan][1][/] Enable & Start Web Panel")
        ui.console.print("  [bold cyan][2][/] Stop & Disable Web Panel")
        ui.console.print("  [bold cyan][3][/] Change Web Panel Port")
        ui.console.print("  [bold cyan][4][/] Set / Reset Admin Password")
        ui.console.print("  [bold cyan][5][/] View Web Panel Logs")
        ui.console.print("  [bold cyan][0][/] Back")

        choice = ui.Prompt.ask("\n[bold cyan]Select option[/]", default="0")
        if choice == "0":
            break
        elif choice == "1":
            _sync_web_systemd_unit()
            _allow_ufw_tcp_port(port)
            subprocess.run(["systemctl", "enable", "--now", "vortexl2-web.service"], capture_output=True)
            ui.show_success(f"Web Panel started at http://{ip}:{port}")
            ui.wait_for_enter()
        elif choice == "2":
            subprocess.run(["systemctl", "disable", "--now", "vortexl2-web.service"], capture_output=True)
            ui.show_success("Web Panel stopped and disabled.")
            ui.wait_for_enter()
        elif choice == "3":
            port_str = ui.Prompt.ask("[bold cyan]Enter new Web Panel port (1-65535)[/]", default=str(port))
            try:
                new_port = int(port_str.strip())
            except ValueError:
                ui.show_error("Invalid port number.")
                ui.wait_for_enter()
                continue
            ok, msg, _ = set_web_port(new_port, restart_mode="sync")
            if ok:
                ui.show_success(f"{msg}\nURL: http://{ip}:{new_port}")
            else:
                ui.show_error(msg)
            ui.wait_for_enter()
        elif choice == "4":
            new_pw = ui.Prompt.ask("[bold cyan]Enter new admin password (min 4 chars)[/]", password=True)
            if len(new_pw) < 4:
                ui.show_error("Password must be at least 4 characters.")
            else:
                ensure_web_config(initial_password=new_pw)
                ui.show_success("Admin password updated.")
            ui.wait_for_enter()
        elif choice == "5":
            logs = subprocess.run(
                ["journalctl", "-u", "vortexl2-web.service", "-n", "30", "--no-pager"],
                capture_output=True,
                text=True,
            )
            ui.show_output(logs.stdout or logs.stderr or "No logs available", "Web Panel Logs")
            ui.wait_for_enter()


def cmd_web_port(port_arg: Optional[str] = None, as_json: bool = False) -> int:
    """Non-interactive CLI: get or set the persistent Web Panel port."""
    import json
    from vortexl2.web_server import ensure_web_config, get_web_host, get_web_port, set_web_port

    if port_arg is None:
        cfg = ensure_web_config()
        port = get_web_port(cfg)
        host = get_web_host(cfg)
        if as_json:
            print(json.dumps({"port": port, "host": host}, indent=2))
        else:
            print(f"Web Panel Port: {port} (host: {host})")
        return 0

    try:
        new_port = int(str(port_arg).strip())
    except ValueError:
        err = f"Invalid port number: {port_arg}"
        if as_json:
            print(json.dumps({"ok": False, "error": err}))
        else:
            ui.show_error(err)
        return 1

    ok, msg, info = set_web_port(new_port, restart_mode="sync")
    if as_json:
        print(json.dumps({"ok": ok, "message": msg, **info}, indent=2))
    elif ok:
        ui.show_success(msg)
    else:
        ui.show_error(msg)
    return 0 if ok else 1


def cmd_list(as_json: bool = False) -> int:
    """Non-interactive CLI: list all configured L2TPv3, EasyTier, and Paqet tunnels."""
    import json
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.easytier_ui import show_easytier_tunnel_list
    from vortexl2.paqet_manager import PaqetConfigManager, PaqetManager
    from vortexl2.paqet_ui import show_paqet_tunnels_table

    items = []
    l2tp_tunnels = ConfigManager().get_all_tunnels()
    et_tunnels = EasyTierConfigManager().get_all_tunnels()
    pq_tunnels = PaqetConfigManager().get_all_tunnels()

    for cfg in l2tp_tunnels:
        tm = TunnelManager(cfg)
        running = tm.check_tunnel_exists() and tm.check_session_exists()
        items.append({
            "name": cfg.name,
            "type": "l2tpv3",
            "interface": cfg.interface_name,
            "interface_ip": cfg.interface_ip,
            "local_ip": cfg.local_ip,
            "remote_ip": cfg.remote_ip,
            "remote_forward_ip": cfg.remote_forward_ip,
            "encap_type": cfg.encap_type,
            "udp_port": cfg.udp_port if cfg.encap_type == "udp" else None,
            "forwarded_ports": cfg.forwarded_ports,
            "running": running,
            "status": "Running" if running else "Stopped",
        })

    for cfg in et_tunnels:
        running, status = EasyTierManager(cfg).get_status()
        items.append({
            "name": cfg.name,
            "type": "easytier",
            "interface": cfg.interface_name,
            "local_ip": cfg.local_ip,
            "peer_ip": cfg.peer_ip,
            "backup_peers": cfg.backup_peers,
            "external_node": cfg.external_node,
            "protocol": cfg.protocol,
            "port": cfg.port,
            "forwarded_ports": cfg.forwarded_ports,
            "running": running,
            "status": status,
        })

    for cfg in pq_tunnels:
        running, status = PaqetManager(cfg).get_status()
        items.append({
            "name": cfg.name,
            "type": "paqet",
            "role": cfg.role,
            "interface": cfg.interface_name,
            "local_ip": cfg.local_ip,
            "server_addr": cfg.server_addr,
            "port": cfg.port,
            "kcp_mode": cfg.kcp_mode,
            "kcp_block": cfg.kcp_block,
            "socks5_enabled": cfg.socks5_enabled,
            "socks5_listen": cfg.socks5_listen,
            "forward_rules": cfg.forward_rules,
            "forwarded_ports": cfg.forwarded_ports,
            "running": running,
            "status": status,
        })

    if as_json:
        print(json.dumps({
            "engines": ["l2tpv3", "easytier", "paqet"],
            "counts": {"l2tpv3": len(l2tp_tunnels), "easytier": len(et_tunnels), "paqet": len(pq_tunnels)},
            "tunnels": items,
        }, indent=2))
        return 0

    if not l2tp_tunnels and not et_tunnels and not pq_tunnels:
        ui.console.print("[yellow]No tunnels configured.[/]")
        return 0

    if l2tp_tunnels:
        ui.show_tunnel_list(ConfigManager())
        ui.console.print()
    if et_tunnels:
        show_easytier_tunnel_list(EasyTierConfigManager())
        ui.console.print()
    if pq_tunnels:
        show_paqet_tunnels_table()
    return 0


def cmd_status(as_json: bool = False) -> int:
    """Non-interactive CLI: show full tunnel, forward, and service status across all engines."""
    import json
    from vortexl2.live_monitor import collect_live_snapshot

    snapshot, _ = collect_live_snapshot()
    wd_res = subprocess.run(["systemctl", "is-active", "vortexl2-watchdog.service"], capture_output=True, text=True)
    fd_res = subprocess.run(["systemctl", "is-active", "vortexl2-forward-daemon.service"], capture_output=True, text=True)
    web_res = subprocess.run(["systemctl", "is-active", "vortexl2-web.service"], capture_output=True, text=True)
    snapshot["services"] = {
        "forward_daemon": fd_res.stdout.strip() or "unknown",
        "watchdog": wd_res.stdout.strip() or "unknown",
        "web": web_res.stdout.strip() or "unknown",
    }

    if as_json:
        print(json.dumps(snapshot, indent=2))
        return 0

    l2tp_count = sum(1 for t in snapshot["tunnels"] if t.get("type") == "l2tpv3")
    et_count = sum(1 for t in snapshot["tunnels"] if t.get("type") == "easytier")
    pq_count = sum(1 for t in snapshot["tunnels"] if t.get("type") == "paqet")
    ui.console.print(
        f"[bold cyan]VortexL2 {__version__}[/] | Tunnels: [green]L2TPv3:{l2tp_count} + EasyTier:{et_count} + Paqet:{pq_count}[/] | "
        f"Forward: [yellow]{snapshot['forward_mode'].upper()}[/] | "
        f"Daemon: {snapshot['services']['forward_daemon']} | Watchdog: {snapshot['services']['watchdog']}\n"
    )
    for t in snapshot["tunnels"]:
        lat = f"{t['latency_ms']:.1f}ms" if t["latency_ms"] is not None else "-"
        ttype = str(t.get("type", "l2tpv3")).upper()
        ui.console.print(
            f"  • [{ttype}] [magenta]{t['name']}[/] ({t['interface']}): {t['status']} | Ping: {lat} | "
            f"RX {t['rx_bytes']}B / TX {t['tx_bytes']}B"
        )
    if snapshot["forwards"]:
        ui.console.print()
        ui.show_forwards_list(snapshot["forwards"])
    return 0


def cmd_restart(target: str = "all") -> int:
    """Non-interactive CLI: restart a tunnel (L2TPv3, EasyTier, or Paqet), all tunnels, or forwards."""
    from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
    from vortexl2.paqet_manager import PaqetConfigManager, PaqetManager

    if target == "forwards":
        if get_forward_mode() == "none":
            print("VortexL2: Forward mode is disabled (none)")
            return 1
        restart_forward_daemon()
        print("VortexL2: Forward daemon restarted")
        return 0

    cm = ConfigManager()
    em = EasyTierConfigManager()
    pm = PaqetConfigManager()
    errors = 0

    if target == "all":
        l2tp_tunnels = cm.get_all_tunnels()
        et_tunnels = em.get_all_tunnels()
        pq_tunnels = pm.get_all_tunnels()
        if not l2tp_tunnels and not et_tunnels and not pq_tunnels:
            print("VortexL2: No tunnels configured")
            return 0

        if l2tp_tunnels:
            TunnelManager(TunnelConfig("temp", auto_save=False)).load_kernel_modules()
            for cfg in l2tp_tunnels:
                tm = TunnelManager(cfg)
                tm.full_teardown()
                ok, msg = tm.full_setup()
                print(f"L2TPv3 tunnel '{cfg.name}': {msg}")
                if not ok:
                    errors += 1

        if et_tunnels:
            _ensure_easytier_binaries()
            for cfg in et_tunnels:
                ok, msg = EasyTierManager(cfg).restart_tunnel()
                print(msg)
                if not ok:
                    errors += 1

        if pq_tunnels:
            for cfg in pq_tunnels:
                ok, msg = PaqetManager(cfg).restart_tunnel()
                print(msg)
                if not ok:
                    errors += 1

        return 1 if errors > 0 else 0

    l2_cfg = cm.get_tunnel(target)
    if l2_cfg:
        tm = TunnelManager(l2_cfg)
        tm.full_teardown()
        tm.load_kernel_modules()
        ok, msg = tm.full_setup()
        print(f"L2TPv3 tunnel '{l2_cfg.name}': {msg}")
        return 0 if ok else 1

    et_cfg = em.get_tunnel(target)
    if et_cfg:
        _ensure_easytier_binaries()
        ok, msg = EasyTierManager(et_cfg).restart_tunnel()
        print(msg)
        return 0 if ok else 1

    pq_cfg = pm.get_tunnel(target)
    if pq_cfg:
        ok, msg = PaqetManager(pq_cfg).restart_tunnel()
        print(msg)
        return 0 if ok else 1

    print(f"VortexL2: Tunnel '{target}' not found")
    return 1


def main():
    """CLI entry point."""
    signal.signal(signal.SIGINT, signal_handler)

    parser = argparse.ArgumentParser(
        description="VortexL2 - L2TPv3, EasyTier & Paqet Tunnel Manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  (none)              Open interactive management panel
  apply               Apply all tunnel configurations (used by systemd)
  list [--json]       List configured tunnels
  status [--json]     Show full tunnel, forward, and service status
  restart [target]    Restart a tunnel by name, 'all', or 'forwards'
  monitor             Open real-time traffic & ping monitor
  test <ip>           Test remote server across L2TPv3, EasyTier & Paqet transports
  probe-listen        Run two-way probe listener on this server
  web                 Start the Liquid Glass Web Control Panel
  web-port [port]     Show or change the persistent Web Panel port

Examples:
  sudo vortexl2
  sudo vortexl2 web --port 8080
  sudo vortexl2 web-port 9090
  sudo vortexl2 test 1.2.3.4
  sudo vortexl2 probe-listen --port 20999
  sudo vortexl2 status --json
  sudo vortexl2 list --json
  sudo vortexl2 restart tunnel1
  sudo vortexl2 restart forwards
  sudo vortexl2 monitor
        """,
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["apply", "list", "status", "restart", "monitor", "web", "web-port", "test", "probe-listen"],
        help="Command to run",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Target tunnel name / 'all' / 'forwards' (restart), remote IP (test), or port (web-port)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON (for list, status, test, and web-port commands)",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host for web panel (default: configured host or 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port (default: configured web port / 8080 for web, 20999 for test/probe-listen)",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Persist --port/--host to web_config.yaml when running 'web'",
    )
    parser.add_argument(
        "--token",
        default="vortex-probe",
        help="Shared probe token for test/probe-listen (default: vortex-probe)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=5,
        help="Probe packet count per transport (default: 5, range: 2-1000)",
    )
    parser.add_argument(
        "--no-speed",
        action="store_true",
        help="Skip bandwidth speed test on passing transports",
    )
    parser.add_argument(
        "--password",
        default=None,
        help="Set initial/reset admin password for web panel",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"VortexL2 {__version__}",
    )

    args = parser.parse_args()

    if args.command == "apply":
        check_root()
        sys.exit(cmd_apply())
    elif args.command == "list":
        sys.exit(cmd_list(as_json=args.json))
    elif args.command == "status":
        sys.exit(cmd_status(as_json=args.json))
    elif args.command == "restart":
        check_root()
        sys.exit(cmd_restart(target=args.target or "all"))
    elif args.command == "monitor":
        check_root()
        handle_live_monitor()
    elif args.command == "test":
        check_root()
        sys.exit(cmd_test(
            target=args.target or "",
            port=args.port or 20999,
            token=args.token,
            count=args.count,
            as_json=args.json,
            speed_test=not args.no_speed,
        ))
    elif args.command == "probe-listen":
        check_root()
        sys.exit(cmd_probe_listen(port=args.port or 20999, token=args.token))
    elif args.command == "web-port":
        port_val = str(args.port) if args.port is not None else args.target
        if port_val is not None:
            check_root()
        sys.exit(cmd_web_port(port_val, as_json=args.json))
    elif args.command == "web":
        check_root()
        from vortexl2.web_server import get_web_port, run_web_server, set_web_port
        if args.save and (args.port is not None or args.host is not None):
            ok, msg, _ = set_web_port(
                args.port if args.port is not None else get_web_port(),
                host=args.host,
                restart_mode="none",
            )
            if not ok:
                ui.show_error(msg)
                sys.exit(1)
        run_web_server(host=args.host, port=args.port, password=args.password)
    else:
        main_menu()


if __name__ == "__main__":
    main()
