#!/usr/bin/env python3
"""
VortexL2 - L2TPv3 & EasyTier Tunnel Manager

Main entry point and CLI handler.
"""

import argparse
import os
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


def _switch_forward_mode(current_mode: str, new_mode: str) -> None:
    """Stop previous forwarder cleanly and switch global forward_mode."""
    if current_mode == "haproxy":
        subprocess.run(["systemctl", "stop", "haproxy"], capture_output=True)
    elif current_mode == "socat":
        from vortexl2.socat_manager import stop_all_socat
        stop_all_socat()

    set_forward_mode(new_mode)
    ui.show_success(f"Forward mode changed to: {new_mode.upper()}")

    if new_mode != "none":
        if ui.Confirm.ask("Start port forwarding now?", default=True):
            restart_forward_daemon()
    else:
        subprocess.run(["systemctl", "stop", "haproxy"], capture_output=True)
        from vortexl2.socat_manager import stop_all_socat
        stop_all_socat()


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
                ports = ui.prompt_ports()
                if ports:
                    success, msg = forward.add_multiple_forwards(ports)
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
            new_mode = {"1": "none", "2": "haproxy", "3": "socat"}.get(mode_choice)
            if new_mode and new_mode != current_mode:
                _switch_forward_mode(current_mode, new_mode)
            ui.wait_for_enter()
        elif choice == "7":
            _handle_auto_restart_cron_menu()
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
    """Main interactive menu loop."""
    check_root()
    signal.signal(signal.SIGINT, signal_handler)
    ui.clear_screen()

    if get_tunnel_mode() == "easytier":
        main_menu_easytier()
    else:
        main_menu_l2tpv3()


def main_menu_l2tpv3():
    """L2TPv3 main menu loop."""
    manager = ConfigManager()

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
                handle_create_tunnel(manager)
            elif choice == "3":
                handle_delete_tunnel(manager)
            elif choice == "4":
                handle_list_tunnels(manager)
            elif choice == "5":
                handle_forwards_menu(manager)
            elif choice == "6":
                handle_logs(manager)
            else:
                ui.show_warning("Invalid option")
                ui.wait_for_enter()
        except KeyboardInterrupt:
            continue
        except Exception as e:
            ui.show_error(f"Error: {e}")
            ui.wait_for_enter()


def main_menu_easytier():
    """EasyTier main menu loop."""
    from vortexl2.easytier_ui import show_easytier_main_menu

    while True:
        ui.show_banner()
        choice = show_easytier_main_menu()

        try:
            if choice == "0":
                ui.console.print("\n[bold green]Goodbye![/]\n")
                break
            elif choice == "1":
                handle_prerequisites()
            elif choice == "2":
                handle_easytier_create_tunnel()
            elif choice == "3":
                handle_easytier_delete_tunnel()
            elif choice == "4":
                handle_easytier_list_tunnels()
            elif choice == "5":
                handle_easytier_restart_tunnel()
            elif choice == "6":
                handle_easytier_forwards_menu()
            elif choice == "7":
                handle_easytier_cron_menu()
            elif choice == "8":
                handle_logs(ConfigManager())
            elif choice == "9":
                handle_dns_menu()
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
  (none)     Open interactive management panel
  apply      Apply all tunnel configurations (used by systemd)

Examples:
  sudo vortexl2           # Open management panel
  sudo vortexl2 apply     # Apply all tunnels (for systemd)
        """,
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["apply"],
        help="Command to run",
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
    else:
        main_menu()


if __name__ == "__main__":
    main()
