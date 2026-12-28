"""
VortexL2 Socat Port Forwarding Manager

Manages TCP and UDP port forwarding using socat.
Each port/protocol gets its own systemd service:
- TCP: vortexl2-socat-<port>.service
- UDP: vortexl2-socat-udp-<port>.service
"""

import asyncio
import glob
import os
import re
import shutil
import subprocess
import time
from typing import Dict, List, Optional, Tuple

from vortexl2.config import ConfigManager, get_all_configured_tunnels
from vortexl2.haproxy_manager import parse_ports_spec


def run_command(cmd) -> Tuple[bool, str, str]:
    """Execute a command safely and return success, stdout, stderr."""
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


class SocatManager:
    """Manages socat-based TCP and UDP port forwarding."""

    def __init__(self, config=None):
        self.config = config

    def _socat_bin(self) -> Optional[str]:
        return shutil.which("socat")

    def check_socat_installed(self) -> bool:
        return self._socat_bin() is not None

    def _is_port_listening(self, port: int, proto: str = "tcp") -> bool:
        """Check if a TCP or UDP port is listening using ss (with netstat fallback)."""
        port_re = re.compile(rf"(?:^|\s)(?:\*|0\.0\.0\.0|\[::\]|[\d.]+|\[[^\]]+\]):{int(port)}(?:\s|$)")
        ss_flag = "-ulnH" if proto == "udp" else "-tlnH"
        ns_flag = "-uln" if proto == "udp" else "-tln"

        ok, stdout, _ = run_command(["ss", ss_flag])
        if ok:
            return any(port_re.search(line) for line in stdout.splitlines())
        ok, stdout, _ = run_command(["netstat", ns_flag])
        if ok:
            return any(port_re.search(line) for line in stdout.splitlines())
        return False

    def _get_port_process(self, port: int) -> Optional[str]:
        ok, stdout, _ = run_command(["lsof", "-i", f":{int(port)}", "-t"])
        if ok and stdout.strip():
            pid = stdout.strip().splitlines()[0]
            _, ps_out, _ = run_command(["ps", "-p", pid, "-o", "comm="])
            proc_name = ps_out.strip()
            return f"{proc_name} (PID: {pid})" if proc_name else f"PID: {pid}"
        return None

    def _get_service_name(self, port: int, proto: str = "tcp") -> str:
        if proto == "udp":
            return f"vortexl2-socat-udp-{int(port)}"
        return f"vortexl2-socat-{int(port)}"

    def _get_service_path(self, port: int, proto: str = "tcp") -> str:
        return f"/etc/systemd/system/{self._get_service_name(port, proto)}.service"

    def _create_service_file(self, local_port: int, remote_ip: str, remote_port: int, proto: str = "tcp") -> Tuple[bool, str]:
        socat_bin = self._socat_bin() or "/usr/bin/socat"
        service_name = self._get_service_name(local_port, proto)
        wants_line = "Wants=vortexl2-tunnel.service\n" if ConfigManager().list_tunnels() else ""

        if proto == "udp":
            socat_cmd = (
                f"{socat_bin} "
                f"UDP-LISTEN:{local_port},fork,reuseaddr "
                f"UDP:{remote_ip}:{remote_port}"
            )
        else:
            socat_cmd = (
                f"{socat_bin} "
                f"TCP-LISTEN:{local_port},fork,reuseaddr,keepalive,tcp-keepidle=60,tcp-keepintvl=10,tcp-keepcnt=3 "
                f"TCP:{remote_ip}:{remote_port},keepalive,tcp-keepidle=60,tcp-keepintvl=10,tcp-keepcnt=3"
            )

        service_content = f"""[Unit]
Description=VortexL2 Socat {proto.upper()} Port Forward {local_port}
After=network.target
{wants_line}
[Service]
Type=simple
ExecStart={socat_cmd}
Restart=on-failure
RestartSec=5
StartLimitIntervalSec=60
StartLimitBurst=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""
        try:
            with open(self._get_service_path(local_port, proto), "w") as f:
                f.write(service_content)
            return True, f"Service file created: {service_name}"
        except Exception as e:
            return False, f"Failed to create service file: {e}"

    def _remove_service_file(self, port: int, proto: str = "tcp") -> None:
        service_path = self._get_service_path(port, proto)
        if os.path.exists(service_path):
            os.remove(service_path)

    def _start_single_proto(self, local_port: int, remote_ip: str, remote_port: int, proto: str) -> Tuple[bool, str]:
        if self._is_port_listening(local_port, proto):
            proc = self._get_port_process(local_port)
            return False, f"{proto.upper()} port {local_port} is already in use by: {proc or 'unknown process'}"

        service_name = self._get_service_name(local_port, proto)
        success, msg = self._create_service_file(local_port, remote_ip, remote_port, proto)
        if not success:
            return False, msg

        run_command(["systemctl", "daemon-reload"])
        run_command(["systemctl", "enable", service_name])
        success, _, stderr = run_command(["systemctl", "start", service_name])

        if not success:
            self._remove_service_file(local_port, proto)
            run_command(["systemctl", "daemon-reload"])
            return False, f"Failed to start {proto.upper()} service: {stderr}"

        for _ in range(6):
            time.sleep(0.4)
            if self._is_port_listening(local_port, proto):
                return True, f"Socat {proto.upper()} forward started: {local_port} → {remote_ip}:{remote_port}"

        _, status_out, _ = run_command(["systemctl", "is-active", service_name])
        if status_out.strip() == "active":
            return True, f"Socat {proto.upper()} forward started: {local_port} → {remote_ip}:{remote_port}"

        run_command(["systemctl", "stop", service_name])
        run_command(["systemctl", "disable", service_name])
        self._remove_service_file(local_port, proto)
        run_command(["systemctl", "daemon-reload"])
        return False, f"Socat {proto.upper()} service started but port not listening. Status: {status_out.strip()[:200] or 'unknown'}"

    def start_forward(self, local_port: int, remote_ip: str, remote_port: int, protocol: str = "tcp") -> Tuple[bool, str]:
        if not self.check_socat_installed():
            return False, "socat is not installed. Install with: apt-get install socat"
        if protocol not in ("tcp", "udp", "both"):
            return False, f"Invalid protocol: {protocol}"

        protos = ["tcp", "udp"] if protocol == "both" else [protocol]
        started = []
        for p in protos:
            ok, msg = self._start_single_proto(local_port, remote_ip, remote_port, p)
            if not ok:
                for sp in started:
                    self._stop_single_proto(local_port, sp)
                return False, msg
            started.append(p)
        return True, f"Socat {protocol.upper()} forward started: {local_port} → {remote_ip}:{remote_port}"

    def _stop_single_proto(self, local_port: int, proto: str) -> Tuple[bool, str]:
        service_name = self._get_service_name(local_port, proto)
        run_command(["systemctl", "stop", service_name])
        run_command(["systemctl", "disable", service_name])
        self._remove_service_file(local_port, proto)
        run_command(["systemctl", "daemon-reload"])

        time.sleep(0.2)
        if not self._is_port_listening(local_port, proto):
            return True, f"Stopped socat {proto.upper()} forward on port {local_port}"

        listen_tok = "UDP-LISTEN" if proto == "udp" else "TCP-LISTEN"
        run_command(["pkill", "-f", f"socat.*{listen_tok}:{int(local_port)}(,|$)"])
        time.sleep(0.2)
        if not self._is_port_listening(local_port, proto):
            return True, f"Stopped socat {proto.upper()} forward on port {local_port} (forced)"
        return False, f"Failed to stop socat {proto.upper()} on port {local_port}"

    def stop_forward(self, local_port: int) -> Tuple[bool, str]:
        ok_tcp, msg_tcp = self._stop_single_proto(local_port, "tcp")
        ok_udp, msg_udp = self._stop_single_proto(local_port, "udp")
        if ok_tcp and ok_udp:
            return True, f"Stopped socat forward on port {local_port}"
        return False, f"{msg_tcp}; {msg_udp}"

    def _port_used_by_other_tunnel(self, port: int) -> Optional[str]:
        for tunnel in get_all_configured_tunnels():
            if self.config and tunnel.name == self.config.name:
                continue
            if port in (getattr(tunnel, "forwarded_ports", None) or []):
                return tunnel.name
        return None

    def create_forward(self, port: int, protocol: str = "tcp") -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel configuration provided"
        if not (1 <= int(port) <= 65535):
            return False, f"Invalid port: {port}"
        if protocol not in ("tcp", "udp", "both"):
            return False, f"Invalid protocol: {protocol}"
        if port in self.config.forwarded_ports:
            return False, f"Port {port} already in forwarded list"

        other = self._port_used_by_other_tunnel(port)
        if other:
            return False, f"Port {port} is already forwarded by tunnel '{other}'"

        remote_ip = self.config.remote_forward_ip
        if not remote_ip:
            return False, "Remote forward IP not configured for this tunnel"

        success, msg = self.start_forward(port, remote_ip, port, protocol=protocol)
        if not success:
            return False, msg

        self.config.add_port(port, protocol=protocol)
        return True, f"Port forward for {port} ({protocol.upper()}) started (socat)"

    def remove_forward(self, port: int) -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel configuration provided"
        if port not in self.config.forwarded_ports:
            return False, f"Port {port} is not in forwarded list"

        success, msg = self.stop_forward(port)
        if not success:
            return False, msg

        self.config.remove_port(port)
        return True, f"Port forward {port} removed"

    def add_multiple_forwards(self, ports_str: str, protocol: str = "tcp") -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel configuration provided"
        try:
            ports = parse_ports_spec(ports_str)
        except ValueError as e:
            return False, str(e)

        results = []
        ok_count = 0
        for port in ports:
            success, msg = self.create_forward(port, protocol=protocol)
            if success:
                ok_count += 1
                results.append(f"✓ {msg}")
            else:
                results.append(f"✗ Port {port}: {msg}")

        return ok_count > 0, "\n".join(results)

    def remove_multiple_forwards(self, ports_str: str) -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel configuration provided"
        try:
            ports = parse_ports_spec(ports_str)
        except ValueError as e:
            return False, str(e)

        results = []
        ok_count = 0
        for port in ports:
            if port in self.config.forwarded_ports:
                success, msg = self.remove_forward(port)
                if success:
                    ok_count += 1
                results.append(msg)
            else:
                results.append(f"Port {port}: not in forwarded list")

        return ok_count > 0, "\n".join(results)

    def list_forwards(self) -> List[Dict]:
        forwards = []
        for tunnel in get_all_configured_tunnels():
            remote_ip = getattr(tunnel, "remote_forward_ip", None)
            if not remote_ip:
                continue
            for port in tunnel.forwarded_ports:
                proto = tunnel.get_port_protocol(port) if hasattr(tunnel, "get_port_protocol") else "tcp"
                protos = ["tcp", "udp"] if proto == "both" else [proto]
                active = all(self._is_port_listening(port, p) for p in protos)
                status_str = f"Active ({proto.upper()})" if active else "Stopped"
                forwards.append({
                    "port": port,
                    "protocol": proto,
                    "tunnel": tunnel.name,
                    "remote": f"{remote_ip}:{port}",
                    "active": active,
                    "status_str": status_str,
                    "active_sessions": 0,
                    "stats": {},
                })
        return forwards

    def validate_and_reload(self) -> Tuple[bool, str]:
        if not self.check_socat_installed():
            return False, "socat is not installed"
        return True, "Socat config valid (managed per service)"

    async def start_all_forwards(self) -> Tuple[bool, str]:
        tunnels = get_all_configured_tunnels()
        count = 0
        errors = []
        seen_ports = set()

        for tunnel in tunnels:
            remote_ip = getattr(tunnel, "remote_forward_ip", None)
            if not remote_ip:
                continue
            for port in tunnel.forwarded_ports:
                if port in seen_ports:
                    errors.append(f"{port}: duplicate port across tunnels")
                    continue
                seen_ports.add(port)
                proto = tunnel.get_port_protocol(port) if hasattr(tunnel, "get_port_protocol") else "tcp"
                success, msg = self.start_forward(port, remote_ip, port, protocol=proto)
                if success:
                    count += 1
                else:
                    errors.append(f"{port}: {msg}")

        if errors:
            return False, f"Started {count} forwards, but errors occurred:\n" + "\n".join(errors)
        return True, f"Started {count} socat forwards"

    async def stop_all_forwards(self) -> Tuple[bool, str]:
        stopped_count = 0
        service_files = glob.glob("/etc/systemd/system/vortexl2-socat-*.service")

        for service_file in service_files:
            service_name = os.path.basename(service_file).replace(".service", "")
            run_command(["systemctl", "stop", service_name])
            run_command(["systemctl", "disable", service_name])
            try:
                os.remove(service_file)
                stopped_count += 1
            except Exception:
                pass

        if service_files:
            run_command(["systemctl", "daemon-reload"])

        if stopped_count > 0:
            return True, f"Stopped {stopped_count} socat services"
        return True, "All VortexL2 socat forwards stopped"

    async def restart_all_forwards(self) -> Tuple[bool, str]:
        await self.stop_all_forwards()
        return await self.start_all_forwards()


def stop_all_socat() -> Tuple[bool, str]:
    try:
        loop = asyncio.get_running_loop()
        if loop.is_running():
            return False, "Cannot stop socat from within running event loop (use await stop_all_forwards)"
    except RuntimeError:
        pass

    loop = asyncio.new_event_loop()
    try:
        manager = SocatManager()
        return loop.run_until_complete(manager.stop_all_forwards())
    finally:
        loop.close()
