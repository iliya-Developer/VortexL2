"""
VortexL2 nftables Port Forward Manager

Kernel-level TCP and UDP port forwarding using dedicated nftables tables
(ip vortexl2_nat and inet vortexl2_filter) without touching user firewall tables.
"""

import logging
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import get_all_configured_tunnels
from .haproxy_manager import parse_ports_spec

logger = logging.getLogger(__name__)

NFT_NAT_TABLE = "vortexl2_nat"
NFT_FILTER_TABLE = "vortexl2_filter"
NFT_RULES_FILE = Path("/etc/vortexl2/vortexl2-forward.nft")


def _run_cmd(cmd: List[str], timeout: int = 15) -> Tuple[bool, str, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode == 0, res.stdout, res.stderr
    except subprocess.TimeoutExpired:
        return False, "", "Command timed out"
    except Exception as e:
        return False, "", str(e)


class NftablesManager:
    """Manages kernel-level TCP/UDP port forwarding via nftables."""

    def __init__(self, config=None):
        self.config = config

    @staticmethod
    def is_available() -> bool:
        return shutil.which("nft") is not None

    @staticmethod
    def _enable_ip_forward() -> None:
        _run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])

    def _get_all_tunnels(self) -> List[Any]:
        return get_all_configured_tunnels()

    def _find_port_owner(self, port: int) -> Optional[str]:
        for t in self._get_all_tunnels():
            if port in t.forwarded_ports:
                return t.name
        return None

    def _build_ruleset(self) -> str:
        """Build atomic nftables ruleset for all active-mode tunnels."""
        tunnels = self._get_all_tunnels()
        prerouting_rules: List[str] = []
        postrouting_rules: List[str] = []
        forward_rules: List[str] = [
            "        ct state established,related accept",
            "        ct status dnat accept",
        ]

        seen_ifaces = set()
        for tunnel in tunnels:
            if not tunnel.forwarded_ports or not tunnel.remote_forward_ip:
                continue
            iface = tunnel.interface_name
            target_ip = tunnel.remote_forward_ip

            for port in sorted(tunnel.forwarded_ports):
                proto = tunnel.get_port_protocol(port) if hasattr(tunnel, "get_port_protocol") else "tcp"
                protos = ["tcp", "udp"] if proto == "both" else [proto]
                for p in protos:
                    prerouting_rules.append(
                        f'        iifname != "{iface}" {p} dport {port} dnat to {target_ip}:{port}'
                    )

            if (iface, target_ip) not in seen_ifaces:
                seen_ifaces.add((iface, target_ip))
                postrouting_rules.append(
                    f'        oifname "{iface}" ip daddr {target_ip} masquerade'
                )
                forward_rules.append(f'        oifname "{iface}" accept')
                forward_rules.append(f'        iifname "{iface}" accept')

        lines = [
            f"table ip {NFT_NAT_TABLE}",
            f"delete table ip {NFT_NAT_TABLE}",
            f"table inet {NFT_FILTER_TABLE}",
            f"delete table inet {NFT_FILTER_TABLE}",
            "",
            f"table ip {NFT_NAT_TABLE} {{",
            "    chain prerouting {",
            "        type nat hook prerouting priority dstnat; policy accept;",
            *prerouting_rules,
            "    }",
            "    chain postrouting {",
            "        type nat hook postrouting priority srcnat; policy accept;",
            *postrouting_rules,
            "    }",
            "}",
            "",
            f"table inet {NFT_FILTER_TABLE} {{",
            "    chain forward {",
            "        type filter hook forward priority filter; policy accept;",
            *forward_rules,
            "    }",
            "}",
            "",
        ]
        return "\n".join(lines)

    def _apply_ruleset(self, ruleset: str) -> Tuple[bool, str]:
        if not self.is_available():
            return False, "nftables (nft) is not installed. Install with: apt install -y nftables"

        self._enable_ip_forward()

        # Ensure tables exist before delete-table in atomic script
        _run_cmd(["nft", "add", "table", "ip", NFT_NAT_TABLE])
        _run_cmd(["nft", "add", "table", "inet", NFT_FILTER_TABLE])

        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as tmp:
            tmp.write(ruleset)
            tmp_path = tmp.name

        try:
            ok, _, stderr = _run_cmd(["nft", "-c", "-f", tmp_path])
            if not ok:
                return False, f"nftables validation failed: {stderr.strip()}"

            ok, _, stderr = _run_cmd(["nft", "-f", tmp_path])
            if not ok:
                return False, f"nftables apply failed: {stderr.strip()}"

            NFT_RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
            NFT_RULES_FILE.write_text(ruleset)
            return True, "nftables rules applied"
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def _sync_rules(self) -> Tuple[bool, str]:
        tunnels = self._get_all_tunnels()
        has_ports = any(t.forwarded_ports and t.remote_forward_ip for t in tunnels)
        if not has_ports:
            return self.stop_all_forwards_sync()
        return self._apply_ruleset(self._build_ruleset())

    def stop_all_forwards_sync(self) -> Tuple[bool, str]:
        if self.is_available():
            _run_cmd(["nft", "delete", "table", "ip", NFT_NAT_TABLE])
            _run_cmd(["nft", "delete", "table", "inet", NFT_FILTER_TABLE])
        if NFT_RULES_FILE.exists():
            NFT_RULES_FILE.unlink()
        return True, "Stopped all nftables forwards"

    def create_forward(self, port: int, protocol: str = "tcp") -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel config provided"
        if not self.config.remote_forward_ip:
            return False, "Remote forward IP not configured"
        if protocol not in ("tcp", "udp", "both"):
            return False, f"Invalid protocol: {protocol}"

        owner = self._find_port_owner(port)
        if owner and owner != self.config.name:
            return False, f"Port {port} is already forwarded by tunnel '{owner}'"

        prev_ports = list(self.config.forwarded_ports)
        prev_protos = dict(getattr(self.config, "port_protocols", {}))

        self.config.add_port(port, protocol=protocol)
        ok, msg = self._sync_rules()
        if not ok:
            self.config.forwarded_ports = prev_ports
            if hasattr(self.config, "port_protocols"):
                self.config.port_protocols = prev_protos
            return False, msg
        return True, f"nftables forward active for port {port} ({protocol.upper()})"

    def remove_forward(self, port: int) -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel config provided"
        self.config.remove_port(port)
        ok, msg = self._sync_rules()
        if not ok:
            return False, msg
        return True, f"Removed nftables forward for port {port}"

    def add_multiple_forwards(self, ports_str: str, protocol: str = "tcp") -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel config provided"
        if not self.config.remote_forward_ip:
            return False, "Remote forward IP not configured"
        if protocol not in ("tcp", "udp", "both"):
            return False, f"Invalid protocol: {protocol}"

        try:
            ports = parse_ports_spec(ports_str)
        except ValueError as e:
            return False, str(e)

        if not ports:
            return False, "No valid ports specified"

        prev_ports = list(self.config.forwarded_ports)
        prev_protos = dict(getattr(self.config, "port_protocols", {}))

        added = []
        skipped = []
        for port in ports:
            owner = self._find_port_owner(port)
            if owner and owner != self.config.name:
                skipped.append(f"{port} (used by {owner})")
                continue
            self.config.add_port(port, protocol=protocol)
            added.append(port)

        if not added:
            return False, f"No ports added. Skipped: {', '.join(skipped)}"

        ok, msg = self._sync_rules()
        if not ok:
            self.config.forwarded_ports = prev_ports
            if hasattr(self.config, "port_protocols"):
                self.config.port_protocols = prev_protos
            return False, f"Failed to apply nftables rules (rolled back): {msg}"

        summary = f"Added {len(added)} {protocol.upper()} port(s) via nftables"
        if skipped:
            summary += f" | Skipped: {', '.join(skipped)}"
        return True, summary

    def remove_multiple_forwards(self, ports_str: str) -> Tuple[bool, str]:
        if not self.config:
            return False, "No tunnel config provided"
        try:
            ports = parse_ports_spec(ports_str)
        except ValueError as e:
            return False, str(e)

        for port in ports:
            self.config.remove_port(port)

        ok, msg = self._sync_rules()
        if not ok:
            return False, msg
        return True, f"Removed {len(ports)} port(s)"

    def list_forwards(self) -> List[Dict[str, Any]]:
        ok, stdout, _ = _run_cmd(["nft", "list", "table", "ip", NFT_NAT_TABLE])
        active_rules = stdout if ok else ""

        forwards = []
        for tunnel in self._get_all_tunnels():
            for port in tunnel.forwarded_ports:
                proto = tunnel.get_port_protocol(port) if hasattr(tunnel, "get_port_protocol") else "tcp"
                protos = ["tcp", "udp"] if proto == "both" else [proto]
                is_active = all(f"{p} dport {port} dnat to" in active_rules for p in protos)
                forwards.append({
                    "port": port,
                    "protocol": proto,
                    "tunnel": tunnel.name,
                    "remote": f"{tunnel.remote_forward_ip}:{port}",
                    "active": is_active,
                    "status_str": "active" if is_active else "inactive",
                })
        return forwards

    async def start_all_forwards(self) -> Tuple[bool, str]:
        return self._sync_rules()

    async def stop_all_forwards(self) -> Tuple[bool, str]:
        return self.stop_all_forwards_sync()

    def validate_and_reload(self) -> Tuple[bool, str]:
        return self._sync_rules()


def stop_all_nftables() -> Tuple[bool, str]:
    return NftablesManager().stop_all_forwards_sync()
