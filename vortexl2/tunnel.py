"""
VortexL2 L2TPv3 Tunnel Management

Handles L2TPv3 tunnel and session creation/deletion using iproute2.
"""

import logging
import re
import shlex
import subprocess
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class CommandResult:
    """Result of a shell command execution."""
    success: bool
    stdout: str
    stderr: str
    returncode: int


def run_command(cmd, check: bool = False) -> CommandResult:
    """Execute a command (list preferred, or string) and return result."""
    try:
        use_shell = isinstance(cmd, str)
        result = subprocess.run(
            cmd,
            shell=use_shell,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return CommandResult(
            success=(result.returncode == 0),
            stdout=result.stdout.strip(),
            stderr=result.stderr.strip(),
            returncode=result.returncode,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            success=False,
            stdout="",
            stderr="Command timed out",
            returncode=-1,
        )
    except Exception as e:
        return CommandResult(
            success=False,
            stdout="",
            stderr=str(e),
            returncode=-1,
        )


class TunnelManager:
    """Manages L2TPv3 tunnel and session operations for a specific tunnel config."""

    def __init__(self, config):
        self.config = config

    @property
    def interface_name(self) -> str:
        """Get the interface name for this tunnel."""
        return self.config.interface_name

    def load_kernel_modules(self) -> Tuple[bool, str]:
        """Load required L2TP kernel modules."""
        for module in ("l2tp_core", "l2tp_netlink", "l2tp_eth"):
            result = run_command(["modprobe", module])
            if not result.success:
                return False, f"Failed to load module {module}: {result.stderr}"
        run_command(["modprobe", "l2tp_ip"])
        return True, "L2TP kernel modules loaded"

    def install_prerequisites(self) -> Tuple[bool, str]:
        """Install required packages and load kernel modules."""
        steps = []

        result = run_command(["uname", "-r"])
        if not result.success:
            return False, "Failed to get kernel version"
        kernel_version = result.stdout.strip()

        steps.append(f"Installing linux-modules-extra-{kernel_version}...")
        result = run_command(["apt-get", "install", "-y", f"linux-modules-extra-{kernel_version}"])
        if not result.success:
            steps.append(f"Warning: Could not install modules package: {result.stderr}")
        else:
            steps.append("Package installed successfully")

        result = run_command(["apt-get", "install", "-y", "iproute2"])
        if not result.success:
            steps.append(f"Warning: Could not install iproute2: {result.stderr}")

        modules = ["l2tp_core", "l2tp_netlink", "l2tp_eth"]
        for module in modules:
            steps.append(f"Loading module {module}...")
            result = run_command(["modprobe", module])
            if not result.success:
                return False, f"Failed to load module {module}: {result.stderr}"
            steps.append(f"Module {module} loaded")

        result = run_command(["lsmod"])
        if "l2tp" not in result.stdout:
            return False, "L2TP modules not found in lsmod"

        steps.append("All prerequisites installed successfully!")
        return True, "\n".join(steps)

    def check_tunnel_exists(self, tunnel_id: int = None) -> bool:
        """Check if L2TP tunnel exists."""
        if tunnel_id is None:
            tunnel_id = self.config.tunnel_id

        result = run_command(["ip", "l2tp", "show", "tunnel"])
        if not result.success:
            return False

        pattern = rf"\bTunnel\s+{int(tunnel_id)}\b"
        return bool(re.search(pattern, result.stdout))

    def check_session_exists(self, tunnel_id: int = None, session_id: int = None) -> bool:
        """Check if L2TP session exists."""
        if tunnel_id is None:
            tunnel_id = self.config.tunnel_id
        if session_id is None:
            session_id = self.config.session_id

        result = run_command(["ip", "l2tp", "show", "session"])
        if not result.success:
            return False

        pattern = rf"\bSession\s+{int(session_id)}\s+in\s+tunnel\s+{int(tunnel_id)}\b"
        return bool(re.search(pattern, result.stdout))

    def create_tunnel(self) -> Tuple[bool, str]:
        """Create L2TP tunnel based on configuration."""
        if not self.config.local_ip or not self.config.remote_ip:
            return False, "IPs not configured. Please configure tunnel first."

        ids = self.config.get_tunnel_ids()

        if self.check_tunnel_exists():
            return False, f"Tunnel {ids['tunnel_id']} already exists. Delete it first or use recreate."

        cmd = [
            "ip", "l2tp", "add", "tunnel",
            "tunnel_id", str(ids["tunnel_id"]),
            "peer_tunnel_id", str(ids["peer_tunnel_id"]),
        ]

        if self.config.encap_type == "udp":
            cmd.extend([
                "encap", "udp",
                "local", str(self.config.local_ip),
                "remote", str(self.config.remote_ip),
                "udp_sport", str(self.config.udp_port),
                "udp_dport", str(self.config.udp_port),
            ])
        else:
            cmd.extend([
                "encap", "ip",
                "local", str(self.config.local_ip),
                "remote", str(self.config.remote_ip),
            ])

        result = run_command(cmd)
        if not result.success:
            return False, f"Failed to create tunnel: {result.stderr}"

        return True, f"Tunnel {ids['tunnel_id']} created successfully ({self.config.encap_type.upper()} mode)"

    def create_session(self) -> Tuple[bool, str]:
        """Create L2TP session in existing tunnel."""
        ids = self.config.get_tunnel_ids()

        if not self.check_tunnel_exists():
            return False, "Tunnel does not exist. Create tunnel first."

        if self.check_session_exists():
            return False, f"Session {ids['session_id']} already exists"

        cmd = [
            "ip", "l2tp", "add", "session",
            "tunnel_id", str(ids["tunnel_id"]),
            "session_id", str(ids["session_id"]),
            "peer_session_id", str(ids["peer_session_id"]),
        ]

        result = run_command(cmd)
        if not result.success:
            return False, f"Failed to create session: {result.stderr}"

        return True, f"Session {ids['session_id']} created successfully"

    def bring_up_interface(self) -> Tuple[bool, str]:
        """Bring up the tunnel interface."""
        time.sleep(0.5)

        result = run_command(["ip", "link", "set", self.interface_name, "up"])
        if not result.success:
            return False, f"Failed to bring up interface: {result.stderr}"

        return True, f"Interface {self.interface_name} is up"

    def assign_ip(self) -> Tuple[bool, str]:
        """Assign IP address to tunnel interface with optimized MTU."""
        ip_cidr = self.config.interface_ip
        ip_only = ip_cidr.split("/")[0]

        result = run_command(["ip", "addr", "show", self.interface_name])
        has_ip = bool(re.search(rf"\binet\s+{re.escape(ip_only)}/", result.stdout))
        if not has_ip:
            result = run_command(["ip", "addr", "add", ip_cidr, "dev", self.interface_name])
            if not result.success and "RTNETLINK answers: File exists" not in result.stderr:
                return False, f"Failed to assign IP: {result.stderr}"

        mtu = 1280 if self.config.encap_type == "udp" else 1420
        result = run_command(["ip", "link", "set", "dev", self.interface_name, "mtu", str(mtu)])
        if not result.success:
            return False, f"Failed to set MTU: {result.stderr}"

        result = run_command(["sysctl", "-w", "net.ipv4.tcp_window_scaling=1"])
        if not result.success:
            logger.warning(f"Could not enable TCP window scaling: {result.stderr}")

        return True, f"IP {ip_cidr} assigned to {self.interface_name} (MTU: {mtu})"

    def configure_routing(self) -> Tuple[bool, str]:
        """Configure routing and rp_filter for the tunnel interface."""
        steps = []

        # In Linux, effective rp_filter is max(all.rp_filter, iface.rp_filter)
        for key in (
            "net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.default.rp_filter=0",
            f"net.ipv4.conf.{self.interface_name}.rp_filter=0",
        ):
            result = run_command(["sysctl", "-w", key])
            if result.success:
                steps.append(f"Set {key}")
            else:
                steps.append(f"Warning: Could not set {key}: {result.stderr}")

        result = run_command(["ip", "link", "set", self.interface_name, "arp", "on"])
        if result.success:
            steps.append(f"Enabled ARP on {self.interface_name}")

        result = run_command(["ip", "link", "set", self.interface_name, "up"])
        if result.success:
            steps.append(f"Interface {self.interface_name} is UP")

        result = run_command(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        if result.success:
            steps.append("IP forwarding enabled")

        return True, "\n".join(steps)

    def _firewall_rules(self) -> List[List[str]]:
        iface = self.interface_name
        rules: List[List[str]] = [
            ["INPUT", "-i", iface, "-j", "ACCEPT"],
            ["FORWARD", "-i", iface, "-j", "ACCEPT"],
            ["FORWARD", "-o", iface, "-j", "ACCEPT"],
        ]
        if self.config.encap_type == "udp":
            port = str(self.config.udp_port)
            rules.extend([
                ["INPUT", "-p", "udp", "--dport", port, "-j", "ACCEPT"],
                ["OUTPUT", "-p", "udp", "--sport", port, "-j", "ACCEPT"],
            ])
        else:
            rules.extend([
                ["INPUT", "-p", "115", "-j", "ACCEPT"],
                ["OUTPUT", "-p", "115", "-j", "ACCEPT"],
            ])
        return rules

    def _manage_ufw_rules(self, allow: bool) -> None:
        if not run_command(["which", "ufw"]).success:
            return
        st = run_command(["ufw", "status"])
        if not st.success or "Status: active" not in st.stdout:
            return
        iface = self.interface_name
        cmds = [
            ["allow", "in", "on", iface],
            ["route", "allow", "in", "on", iface],
            ["route", "allow", "out", "on", iface],
        ]
        if self.config.encap_type == "udp":
            cmds.append(["allow", f"{int(self.config.udp_port)}/udp"])
        for args in cmds:
            if allow:
                run_command(["ufw", *args])
            else:
                run_command(["ufw", "delete", *args])

    def configure_firewall(self) -> Tuple[bool, str]:
        """Configure idempotent firewall rules for L2TPv3 (IP/UDP) and tunnel interface."""
        self._manage_ufw_rules(allow=True)

        if not run_command(["which", "iptables"]).success:
            return True, "iptables not installed; skipping firewall rules"

        for rule in self._firewall_rules():
            check_res = run_command(["iptables", "-C", *rule])
            if check_res.success:
                continue
            add_res = run_command(["iptables", "-I", *rule])
            if not add_res.success:
                return False, f"Failed to add firewall rule: {add_res.stderr}"

        if self.config.encap_type == "udp":
            return True, f"Firewall configured for UDP port {self.config.udp_port} & {self.interface_name}"
        return True, f"Firewall configured for IP proto 115 & {self.interface_name}"

    def cleanup_firewall(self) -> None:
        """Remove L2TPv3 firewall rules if present."""
        self._manage_ufw_rules(allow=False)
        if not run_command(["which", "iptables"]).success:
            return
        for rule in self._firewall_rules():
            while run_command(["iptables", "-C", *rule]).success:
                if not run_command(["iptables", "-D", *rule]).success:
                    break

    def delete_session(self) -> Tuple[bool, str]:
        """Delete L2TP session."""
        ids = self.config.get_tunnel_ids()

        if not self.check_session_exists():
            return True, "Session does not exist (already deleted)"

        cmd = [
            "ip", "l2tp", "del", "session",
            "tunnel_id", str(ids["tunnel_id"]),
            "session_id", str(ids["session_id"]),
        ]
        result = run_command(cmd)
        if not result.success:
            return False, f"Failed to delete session: {result.stderr}"

        return True, f"Session {ids['session_id']} deleted"

    def delete_tunnel(self) -> Tuple[bool, str]:
        """Delete L2TP tunnel (must delete session first)."""
        ids = self.config.get_tunnel_ids()

        if self.check_session_exists():
            success, msg = self.delete_session()
            if not success:
                return False, f"Failed to delete session first: {msg}"

        if not self.check_tunnel_exists():
            return True, "Tunnel does not exist (already deleted)"

        cmd = ["ip", "l2tp", "del", "tunnel", "tunnel_id", str(ids["tunnel_id"])]
        result = run_command(cmd)
        if not result.success:
            return False, f"Failed to delete tunnel: {result.stderr}"

        return True, f"Tunnel {ids['tunnel_id']} deleted"

    def full_setup(self) -> Tuple[bool, str]:
        """Perform full tunnel setup: create tunnel, session, bring up interface, assign IP."""
        steps = []
        tunnel_name = self.config.name

        steps.append(f"=== Setting up tunnel: {tunnel_name} ===")

        if self.check_tunnel_exists():
            steps.append(f"Create tunnel: Tunnel {self.config.tunnel_id} already exists (reusing)")
        else:
            success, msg = self.create_tunnel()
            steps.append(f"Create tunnel: {msg}")
            if not success:
                return False, "\n".join(steps)

        if self.check_session_exists():
            steps.append(f"Create session: Session {self.config.session_id} already exists (reusing)")
        else:
            success, msg = self.create_session()
            steps.append(f"Create session: {msg}")
            if not success:
                return False, "\n".join(steps)

        success, msg = self.bring_up_interface()
        steps.append(f"Bring up interface: {msg}")
        if not success:
            return False, "\n".join(steps)

        success, msg = self.assign_ip()
        steps.append(f"Assign IP: {msg}")
        if not success:
            return False, "\n".join(steps)

        success, msg = self.configure_routing()
        steps.append(f"Configure routing: {msg}")
        if not success:
            steps.append("Warning: Routing configuration had issues")

        success, msg = self.configure_firewall()
        steps.append(f"Configure firewall: {msg}")
        if not success:
            return False, "\n".join(steps)

        steps.append(f"\n✓ Tunnel '{tunnel_name}' setup complete!")
        return True, "\n".join(steps)

    def full_teardown(self) -> Tuple[bool, str]:
        """Perform full tunnel teardown: delete session, tunnel, and firewall rules."""
        steps = []
        tunnel_name = self.config.name

        steps.append(f"=== Tearing down tunnel: {tunnel_name} ===")

        success, msg = self.delete_session()
        steps.append(f"Delete session: {msg}")

        success, msg = self.delete_tunnel()
        steps.append(f"Delete tunnel: {msg}")

        self.cleanup_firewall()

        steps.append(f"\n✓ Tunnel '{tunnel_name}' teardown complete!")
        return True, "\n".join(steps)

    def get_status(self) -> Dict[str, any]:
        """Get comprehensive tunnel status."""
        status = {
            "tunnel_name": self.config.name,
            "configured": self.config.is_configured(),
            "local_ip": self.config.local_ip,
            "remote_ip": self.config.remote_ip,
            "interface_name": self.interface_name,
            "tunnel_exists": False,
            "session_exists": False,
            "interface_up": False,
            "interface_ip": None,
            "tunnel_info": "",
            "session_info": "",
            "interface_info": "",
        }

        result = run_command(["ip", "l2tp", "show", "tunnel"])
        status["tunnel_info"] = result.stdout if result.success else result.stderr
        status["tunnel_exists"] = self.check_tunnel_exists()

        result = run_command(["ip", "l2tp", "show", "session"])
        status["session_info"] = result.stdout if result.success else result.stderr
        status["session_exists"] = self.check_session_exists()

        result = run_command(["ip", "addr", "show", self.interface_name])
        if result.success and result.stdout:
            status["interface_info"] = result.stdout
            status["interface_up"] = "UP" in result.stdout
            ip_match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", result.stdout)
            if ip_match:
                status["interface_ip"] = ip_match.group(1)

        return status
