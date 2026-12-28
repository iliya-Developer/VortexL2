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
from pathlib import Path

# CRITICAL: Fix sys.path BEFORE any vortexl2 imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vortexl2 import __version__
from vortexl2.config import TunnelConfig, ConfigManager, GlobalConfig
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


def get_tunnel_mode() -> str:
    """Get current tunnel mode from global config."""
    return GlobalConfig().tunnel_mode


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
# SHARED HEALTH, WATCHDOG & MODE SWITCH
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


def handle_switch_tunnel_mode() -> bool:
    """Switch between L2TPv3 and EasyTier modes cleanly. Returns True if switched."""
    ui.show_banner()
    current = get_tunnel_mode()
    target = "easytier" if current == "l2tpv3" else "l2tpv3"

    ui.console.print(f"[bold]Current Tunnel Mode:[/] [cyan]{current.upper()}[/]")
    ui.console.print(f"[bold]Target Tunnel Mode:[/]  [green]{target.upper()}[/]\n")
    ui.console.print("[dim]Active tunnels of the current mode will be stopped before switching.[/]\n")

    if not ui.confirm(f"Switch tunnel mode from {current.upper()} to {target.upper()}?", default=False):
        return False

    if target == "easytier":
        if not _ensure_easytier_binaries():
            ui.show_error("EasyTier binaries not found for this architecture.")
            ui.wait_for_enter()
            return False
        for cfg in ConfigManager().get_all_tunnels():
            TunnelManager(cfg).full_teardown()
        subprocess.run(["systemctl", "stop", "vortexl2-tunnel.service"], capture_output=True)
        subprocess.run(["systemctl", "disable", "vortexl2-tunnel.service"], capture_output=True)
    else:
        from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
        for cfg in EasyTierConfigManager().get_all_tunnels():
            EasyTierManager(cfg).stop_tunnel()
        repo_root = Path(__file__).resolve().parent.parent
        svc_src = repo_root / "systemd" / "vortexl2-tunnel.service"
        if svc_src.exists():
            shutil.copy2(svc_src, "/etc/systemd/system/vortexl2-tunnel.service")
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            subprocess.run(["systemctl", "enable", "vortexl2-tunnel.service"], capture_output=True)
        TunnelManager(TunnelConfig("temp", auto_save=False)).load_kernel_modules()

    GlobalConfig().tunnel_mode = target
    restart_forward_daemon()
    ui.show_success(f"Switched tunnel mode to {target.upper()}!")
    ui.wait_for_enter()
    return True


def handle_health_watchdog_menu():
    """Manage vortexl2-watchdog.service and view live health/traffic report."""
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
            mode = get_tunnel_mode()
            hm = HealthMonitor()
            lines = [f"Mode: {mode.upper()} | Forward: {get_forward_mode().upper()}\n"]

            if mode == "easytier":
                from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
                tunnels = EasyTierConfigManager().get_all_tunnels()
                for t in tunnels:
                    _, st = EasyTierManager(t).get_status()
                    probe = probe_tunnel_connectivity(t.remote_forward_ip, t.interface_name)
                    lat = f"{probe['latency_ms']:.1f}ms" if probe["latency_ms"] is not None else "N/A"
                    lines.append(
                        f"• {t.name} ({t.interface_name}): {st} | Ping: {lat} | "
                        f"RX {format_bytes(probe['rx_bytes'])} / TX {format_bytes(probe['tx_bytes'])}"
                    )
            else:
                tunnels = ConfigManager().get_all_tunnels()
                for t in tunnels:
                    st = hm.get_tunnel_status(t.name, t.tunnel_id, t.interface_name, t.session_id)
                    probe = probe_tunnel_connectivity(t.remote_forward_ip, t.interface_name)
                    lat = f"{probe['latency_ms']:.1f}ms" if probe["latency_ms"] is not None else "N/A"
                    lines.append(
                        f"• {t.name} ({t.interface_name}): {st.message} | Ping: {lat} | "
                        f"RX {format_bytes(probe['rx_bytes'])} / TX {format_bytes(probe['tx_bytes'])}"
                    )

            if not tunnels:
                lines.append("No tunnels configured.")

            if get_forward_mode() != "none":
                lines.append("\nForwarded Ports:")
                for t in tunnels:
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
# L2TPv3 HANDLERS
# ============================================

def cmd_apply():
    """Apply all tunnel configurations (idempotent)."""
    tunnel_mode = get_tunnel_mode()
    if tunnel_mode == "easytier":
        return cmd_apply_easytier()

    manager = ConfigManager()
    tunnels = manager.get_all_tunnels()

    if not tunnels:
        print("VortexL2: No tunnels configured, skipping")
        return 0

    errors = 0
    for config in tunnels:
        if not config.is_configured():
            print(f"VortexL2: Tunnel '{config.name}' not fully configured, skipping")
            continue

        tunnel = TunnelManager(config)
        success, msg = tunnel.full_setup()
        print(f"Tunnel '{config.name}': {msg}")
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
    """Handle prerequisites installation."""
    ui.show_banner()
    tunnel_mode = get_tunnel_mode()

    ui.show_info("Applying TCP performance optimization...")
    from vortexl2.tcp_optimizer import setup_tcp_optimization
    success, opt_msg = setup_tcp_optimization()
    ui.show_output(opt_msg, "TCP Optimization")

    if success:
        ui.show_success("TCP optimization applied successfully")
    else:
        ui.show_warning("TCP optimization partially failed")

    if tunnel_mode == "l2tpv3":
        ui.show_info("Installing L2TP prerequisites...")
        tunnel = TunnelManager(TunnelConfig("temp", auto_save=False))
        success, msg = tunnel.install_prerequisites()
        ui.show_output(msg, "Prerequisites Installation")
        if success:
            ui.show_success("Prerequisites installed successfully")
        else:
            ui.show_error(msg)
    else:
        ui.show_info("EasyTier mode - L2TP modules not needed")
        ui.show_success("TCP optimization complete")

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

    ui.show_info("Starting tunnel...")
    tunnel = TunnelManager(config)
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


def handle_logs(manager: ConfigManager):
    """Handle log viewing."""
    ui.show_banner()
    tunnel_mode = get_tunnel_mode()

    if tunnel_mode == "easytier":
        et_units = sorted(p.name for p in Path("/etc/systemd/system").glob("vortexl2-easytier-*.service"))
        services = et_units + ["vortexl2-forward-daemon.service"]
    else:
        services = ["vortexl2-tunnel.service", "vortexl2-forward-daemon.service"]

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
# MAIN MENU
# ============================================

def main_menu():
    """Main interactive menu loop (supports live mode switching)."""
    check_root()
    signal.signal(signal.SIGINT, signal_handler)
    ui.clear_screen()

    while True:
        if get_tunnel_mode() == "easytier":
            switched = main_menu_easytier()
        else:
            switched = main_menu_l2tpv3()
        if not switched:
            break


def handle_live_monitor():
    """Launch real-time Rich Live traffic & ping monitor."""
    from vortexl2.live_monitor import run_live_monitor
    run_live_monitor(ui.console)


def handle_web_panel_menu():
    """Manage VortexL2 Web Panel service and password."""
    from vortexl2.web_server import ensure_web_config
    from vortexl2.ui import get_local_ip

    while True:
        ui.show_banner()
        res = subprocess.run(["systemctl", "is-active", "vortexl2-web.service"], capture_output=True, text=True)
        active = res.returncode == 0 and res.stdout.strip() == "active"
        status_label = "[green]Running[/]" if active else "[red]Stopped[/]"
        cfg = ensure_web_config()
        ip = get_local_ip() or "YOUR_SERVER_IP"

        ui.console.print(f"[bold]Web Panel Service:[/] {status_label}")
        ui.console.print(f"[bold]URL:[/] [cyan]http://{ip}:8080[/]")
        ui.console.print(f"[bold]Username:[/] [white]{cfg.get('username', 'admin')}[/]")
        if cfg.get("initial_password_hint"):
            ui.console.print(f"[bold]Initial Password:[/] [yellow]{cfg['initial_password_hint']}[/]")
        ui.console.print()
        ui.console.print("  [bold cyan][1][/] Enable & Start Web Panel")
        ui.console.print("  [bold cyan][2][/] Stop & Disable Web Panel")
        ui.console.print("  [bold cyan][3][/] Set / Reset Admin Password")
        ui.console.print("  [bold cyan][4][/] View Web Panel Logs")
        ui.console.print("  [bold cyan][0][/] Back")

        choice = ui.Prompt.ask("\n[bold cyan]Select option[/]", default="0")
        if choice == "0":
            break
        elif choice == "1":
            repo_root = Path(__file__).resolve().parent.parent
            svc_src = repo_root / "systemd" / "vortexl2-web.service"
            if svc_src.exists() and not Path("/etc/systemd/system/vortexl2-web.service").exists():
                shutil.copy2(svc_src, "/etc/systemd/system/vortexl2-web.service")
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            subprocess.run(["systemctl", "enable", "--now", "vortexl2-web.service"], capture_output=True)
            ui.show_success(f"Web Panel started at http://{ip}:8080")
            ui.wait_for_enter()
        elif choice == "2":
            subprocess.run(["systemctl", "disable", "--now", "vortexl2-web.service"], capture_output=True)
            ui.show_success("Web Panel stopped and disabled.")
            ui.wait_for_enter()
        elif choice == "3":
            new_pw = ui.Prompt.ask("[bold cyan]Enter new admin password (min 4 chars)[/]", password=True)
            if len(new_pw) < 4:
                ui.show_error("Password must be at least 4 characters.")
            else:
                ensure_web_config(initial_password=new_pw)
                ui.show_success("Admin password updated.")
            ui.wait_for_enter()
        elif choice == "4":
            logs = subprocess.run(
                ["journalctl", "-u", "vortexl2-web.service", "-n", "30", "--no-pager"],
                capture_output=True,
                text=True,
            )
            ui.show_output(logs.stdout or logs.stderr or "No logs available", "Web Panel Logs")
            ui.wait_for_enter()


def cmd_list(as_json: bool = False) -> int:
    """Non-interactive CLI: list configured tunnels in active mode."""
    import json
    mode = get_tunnel_mode()
    items = []

    if mode == "easytier":
        from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
        for cfg in EasyTierConfigManager().get_all_tunnels():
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
    else:
        for cfg in ConfigManager().get_all_tunnels():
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

    if as_json:
        print(json.dumps({"tunnel_mode": mode, "tunnels": items}, indent=2))
        return 0

    if mode == "easytier":
        from vortexl2.easytier_manager import EasyTierConfigManager
        from vortexl2.easytier_ui import show_easytier_tunnel_list
        show_easytier_tunnel_list(EasyTierConfigManager())
    else:
        ui.show_tunnel_list(ConfigManager())
    return 0


def cmd_status(as_json: bool = False) -> int:
    """Non-interactive CLI: show full tunnel, forward, and service status."""
    import json
    from vortexl2.live_monitor import collect_live_snapshot

    snapshot, _ = collect_live_snapshot()
    wd_res = subprocess.run(["systemctl", "is-active", "vortexl2-watchdog.service"], capture_output=True, text=True)
    fd_res = subprocess.run(["systemctl", "is-active", "vortexl2-forward-daemon.service"], capture_output=True, text=True)
    snapshot["services"] = {
        "forward_daemon": fd_res.stdout.strip() or "unknown",
        "watchdog": wd_res.stdout.strip() or "unknown",
    }

    if as_json:
        print(json.dumps(snapshot, indent=2))
        return 0

    ui.console.print(
        f"[bold cyan]VortexL2 {__version__}[/] | Mode: [green]{snapshot['tunnel_mode'].upper()}[/] | "
        f"Forward: [yellow]{snapshot['forward_mode'].upper()}[/] | "
        f"Daemon: {snapshot['services']['forward_daemon']} | Watchdog: {snapshot['services']['watchdog']}\n"
    )
    for t in snapshot["tunnels"]:
        lat = f"{t['latency_ms']:.1f}ms" if t["latency_ms"] is not None else "-"
        ui.console.print(
            f"  • [magenta]{t['name']}[/] ({t['interface']}): {t['status']} | Ping: {lat} | "
            f"RX {t['rx_bytes']}B / TX {t['tx_bytes']}B"
        )
    if snapshot["forwards"]:
        ui.console.print()
        ui.show_forwards_list(snapshot["forwards"])
    return 0


def cmd_restart(target: str = "all") -> int:
    """Non-interactive CLI: restart a tunnel, all tunnels, or forwards."""
    if target == "forwards":
        if get_forward_mode() == "none":
            print("VortexL2: Forward mode is disabled (none)")
            return 1
        restart_forward_daemon()
        print("VortexL2: Forward daemon restarted")
        return 0

    mode = get_tunnel_mode()
    errors = 0

    if mode == "easytier":
        from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
        mgr = EasyTierConfigManager()
        if target == "all":
            tunnels = mgr.get_all_tunnels()
        else:
            cfg = mgr.get_tunnel(target)
            if not cfg:
                print(f"VortexL2: EasyTier tunnel '{target}' not found")
                return 1
            tunnels = [cfg]

        if not tunnels:
            print("VortexL2: No EasyTier tunnels configured")
            return 0

        for cfg in tunnels:
            ok, msg = EasyTierManager(cfg).restart_tunnel()
            print(msg)
            if not ok:
                errors += 1
    else:
        mgr = ConfigManager()
        if target == "all":
            tunnels = mgr.get_all_tunnels()
        else:
            cfg = mgr.get_tunnel(target)
            if not cfg:
                print(f"VortexL2: L2TPv3 tunnel '{target}' not found")
                return 1
            tunnels = [cfg]

        if not tunnels:
            print("VortexL2: No L2TPv3 tunnels configured")
            return 0

        for cfg in tunnels:
            tm = TunnelManager(cfg)
            tm.full_teardown()
            ok, msg = tm.full_setup()
            print(f"Tunnel '{cfg.name}': {msg}")
            if not ok:
                errors += 1

    return 1 if errors > 0 else 0


def main_menu_l2tpv3() -> bool:
    """L2TPv3 main menu loop. Returns True if user switched tunnel mode."""
    manager = ConfigManager()

    while True:
        ui.show_banner()
        choice = ui.show_main_menu()

        try:
            if choice == "0":
                ui.console.print("\n[bold green]Goodbye![/]\n")
                return False
            elif choice == "1":
                handle_prerequisites()
            elif choice == "2":
                handle_create_tunnel(manager)
            elif choice == "3":
                handle_edit_tunnel(manager)
            elif choice == "4":
                handle_delete_tunnel(manager)
            elif choice == "5":
                handle_list_tunnels(manager)
            elif choice == "6":
                handle_live_monitor()
            elif choice == "7":
                handle_forwards_menu(manager)
            elif choice == "8":
                handle_health_watchdog_menu()
            elif choice == "9":
                handle_dns_menu()
            elif choice == "10":
                if handle_switch_tunnel_mode():
                    return True
            elif choice == "11":
                handle_web_panel_menu()
            elif choice == "12":
                handle_logs(manager)
            else:
                ui.show_warning("Invalid option")
                ui.wait_for_enter()
        except KeyboardInterrupt:
            continue
        except Exception as e:
            ui.show_error(f"Error: {e}")
            ui.wait_for_enter()


def main_menu_easytier() -> bool:
    """EasyTier main menu loop. Returns True if user switched tunnel mode."""
    from vortexl2.easytier_ui import show_easytier_main_menu

    while True:
        ui.show_banner()
        choice = show_easytier_main_menu()

        try:
            if choice == "0":
                ui.console.print("\n[bold green]Goodbye![/]\n")
                return False
            elif choice == "1":
                handle_prerequisites()
            elif choice == "2":
                handle_easytier_create_tunnel()
            elif choice == "3":
                handle_easytier_edit_tunnel()
            elif choice == "4":
                handle_easytier_delete_tunnel()
            elif choice == "5":
                handle_easytier_list_tunnels()
            elif choice == "6":
                handle_live_monitor()
            elif choice == "7":
                handle_easytier_restart_tunnel()
            elif choice == "8":
                handle_easytier_forwards_menu()
            elif choice == "9":
                handle_easytier_cron_menu()
            elif choice == "10":
                handle_health_watchdog_menu()
            elif choice == "11":
                handle_dns_menu()
            elif choice == "12":
                if handle_switch_tunnel_mode():
                    return True
            elif choice == "13":
                handle_web_panel_menu()
            elif choice == "14":
                handle_logs(ConfigManager())
            else:
                ui.show_warning("Invalid option")
                ui.wait_for_enter()
        except KeyboardInterrupt:
            continue
        except Exception as e:
            ui.show_error(f"Error: {e}")
            ui.wait_for_enter()


def main():
    """CLI entry point."""
    signal.signal(signal.SIGINT, signal_handler)

    parser = argparse.ArgumentParser(
        description="VortexL2 - L2TPv3 & EasyTier Tunnel Manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  (none)              Open interactive management panel
  apply               Apply all tunnel configurations (used by systemd)
  list [--json]       List configured tunnels
  status [--json]     Show full tunnel, forward, and service status
  restart [target]    Restart a tunnel by name, 'all', or 'forwards'
  monitor             Open real-time traffic & ping monitor
  web                 Start the Liquid Glass Web Control Panel

Examples:
  sudo vortexl2
  sudo vortexl2 web --port 8080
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
        choices=["apply", "list", "status", "restart", "monitor", "web"],
        help="Command to run",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="all",
        help="Target tunnel name, 'all', or 'forwards' (for restart)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON (for list and status commands)",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Bind host for web panel (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Bind port for web panel (default: 8080)",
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
        sys.exit(cmd_restart(target=args.target))
    elif args.command == "monitor":
        check_root()
        handle_live_monitor()
    elif args.command == "web":
        check_root()
        from vortexl2.web_server import run_web_server
        run_web_server(host=args.host, port=args.port, password=args.password)
    else:
        main_menu()


if __name__ == "__main__":
    main()
