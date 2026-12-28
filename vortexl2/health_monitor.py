#!/usr/bin/env python3
"""
VortexL2 Health Monitor

Monitors tunnel health and port forward status.
"""

import logging
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class HealthStatus:
    """Health status of a component."""
    healthy: bool
    message: str
    last_check: datetime
    failure_count: int = 0


class HealthMonitor:
    """Monitors tunnel and port forward health."""

    def __init__(self, check_interval_seconds: int = 30, failure_threshold: int = 3):
        self.check_interval = check_interval_seconds
        self.failure_threshold = failure_threshold
        self.tunnel_health: Dict[str, HealthStatus] = {}
        self.port_health: Dict[int, HealthStatus] = {}
        self.last_comprehensive_check = None

    def run_command(self, cmd) -> Tuple[bool, str, str]:
        """Execute a command safely."""
        try:
            use_shell = isinstance(cmd, str)
            result = subprocess.run(
                cmd,
                shell=use_shell,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return False, "", "Command timed out"
        except Exception as e:
            return False, "", str(e)

    def check_tunnel_interface_up(self, interface_name: str) -> bool:
        """Check if tunnel interface is up and has an IPv4 address."""
        success, stdout, _ = self.run_command(["ip", "link", "show", interface_name])
        if not success or "UP" not in stdout:
            return False

        success, stdout, _ = self.run_command(["ip", "addr", "show", interface_name])
        return success and "inet " in stdout

    def check_tunnel_connectivity(self, tunnel_id: int, session_id: Optional[int] = None) -> bool:
        """Check if L2TP tunnel and session exist in kernel."""
        success, stdout, _ = self.run_command(["ip", "l2tp", "show", "tunnel"])
        if not success or not re.search(rf"\bTunnel\s+{int(tunnel_id)}\b", stdout):
            return False

        success, sess_out, _ = self.run_command(["ip", "l2tp", "show", "session"])
        if not success:
            return False
        if session_id is not None:
            return bool(re.search(rf"\bSession\s+{int(session_id)}\s+in\s+tunnel\s+{int(tunnel_id)}\b", sess_out))
        return bool(re.search(rf"\bin\s+tunnel\s+{int(tunnel_id)}\b", sess_out))

    def check_port_listening(self, port: int) -> bool:
        """Check if a TCP port is actively listening."""
        port_re = re.compile(rf"(?:^|\s)(?:\*|0\.0\.0\.0|\[::\]|[\d.]+|\[[^\]]+\]):{int(port)}(?:\s|$)")
        try:
            ok, stdout, _ = self.run_command(["ss", "-tlnH"])
            if ok:
                return any(port_re.search(line) for line in stdout.splitlines())
            ok, stdout, _ = self.run_command(["netstat", "-tln"])
            if ok:
                return any(port_re.search(line) for line in stdout.splitlines())
            return False
        except Exception:
            return False

    def check_process_running(self, process_name: str) -> bool:
        """Check if a process is running."""
        success, stdout, _ = self.run_command(["pgrep", "-f", process_name])
        return success and bool(stdout.strip())

    def get_tunnel_status(
        self,
        tunnel_name: str,
        tunnel_id: int,
        interface_name: str,
        session_id: Optional[int] = None,
    ) -> HealthStatus:
        """Get comprehensive tunnel health status."""
        checks = {
            "interface_up": self.check_tunnel_interface_up(interface_name),
            "tunnel_active": self.check_tunnel_connectivity(tunnel_id, session_id),
        }

        healthy = all(checks.values())
        message = f"Interface: {'UP' if checks['interface_up'] else 'DOWN'}, Tunnel: {'Active' if checks['tunnel_active'] else 'Inactive'}"

        return HealthStatus(
            healthy=healthy,
            message=message,
            last_check=datetime.now(),
        )

    def get_port_forward_status(self, port: int) -> HealthStatus:
        """Get port forward health status."""
        listening = self.check_port_listening(port)
        message = f"Port {port}: {'LISTENING' if listening else 'NOT LISTENING'}"
        return HealthStatus(
            healthy=listening,
            message=message,
            last_check=datetime.now(),
        )

    def check_all_tunnel_health(self, tunnels: List) -> Dict[str, HealthStatus]:
        """Check health of all tunnels."""
        results = {}
        for tunnel_config in tunnels:
            tunnel_name = tunnel_config.name
            status = self.get_tunnel_status(
                tunnel_name,
                tunnel_config.tunnel_id,
                tunnel_config.interface_name,
                getattr(tunnel_config, "session_id", None),
            )

            if tunnel_name in self.tunnel_health:
                old_status = self.tunnel_health[tunnel_name]
                if not status.healthy and not old_status.healthy:
                    status.failure_count = old_status.failure_count + 1
                elif status.healthy:
                    status.failure_count = 0
                else:
                    status.failure_count = 1
            else:
                status.failure_count = 0 if status.healthy else 1

            self.tunnel_health[tunnel_name] = status
            results[tunnel_name] = status

            level = logging.INFO if status.healthy else logging.WARNING
            logger.log(level, f"Tunnel '{tunnel_name}': {status.message} (failures: {status.failure_count})")

        return results

    def check_all_port_health(self, ports: List[int]) -> Dict[int, HealthStatus]:
        """Check health of all port forwards."""
        results = {}
        for port in ports:
            status = self.get_port_forward_status(port)

            if port in self.port_health:
                old_status = self.port_health[port]
                if not status.healthy and not old_status.healthy:
                    status.failure_count = old_status.failure_count + 1
                elif status.healthy:
                    status.failure_count = 0
                else:
                    status.failure_count = 1
            else:
                status.failure_count = 0 if status.healthy else 1

            self.port_health[port] = status
            results[port] = status

            level = logging.INFO if status.healthy else logging.WARNING
            logger.log(level, f"Port {port}: {status.message} (failures: {status.failure_count})")

        return results

    def should_attempt_recovery(self, status: HealthStatus) -> bool:
        if status.healthy:
            return False
        return status.failure_count >= self.failure_threshold

    def get_unhealthy_components(self) -> Tuple[List[str], List[int]]:
        unhealthy_tunnels = [name for name, status in self.tunnel_health.items() if not status.healthy]
        unhealthy_ports = [port for port, status in self.port_health.items() if not status.healthy]
        return unhealthy_tunnels, unhealthy_ports

    def get_recovery_needed(self) -> Tuple[List[str], List[int]]:
        recovery_tunnels = [
            name for name, status in self.tunnel_health.items()
            if self.should_attempt_recovery(status)
        ]
        recovery_ports = [
            port for port, status in self.port_health.items()
            if self.should_attempt_recovery(status)
        ]
        return recovery_tunnels, recovery_ports

    def clear_port_health(self, port: int) -> None:
        if port in self.port_health:
            del self.port_health[port]

    def print_health_report(self) -> str:
        lines = ["=== VortexL2 Health Report ===\n"]
        if self.tunnel_health:
            lines.append("TUNNELS:")
            for name, status in self.tunnel_health.items():
                status_icon = "✓" if status.healthy else "✗"
                lines.append(f"  {status_icon} {name}: {status.message}")
        if self.port_health:
            lines.append("\nPORTS:")
            for port, status in self.port_health.items():
                status_icon = "✓" if status.healthy else "✗"
                lines.append(f"  {status_icon} Port {port}: {status.message}")
        return "\n".join(lines)
