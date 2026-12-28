"""
VortexL2 EasyTier Tunnel Manager

Manages EasyTier mesh tunnel configuration and operations.
"""

import copy
import ipaddress
import logging
import os
import shlex
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import yaml

from .config import CONFIG_DIR, TUNNELS_DIR, validate_tunnel_name

logger = logging.getLogger(__name__)

EASYTIER_BIN = Path("/usr/local/bin/easytier-core")
EASYTIER_CLI = Path("/usr/local/bin/easytier-cli")
VALID_EASYTIER_PROTOCOLS = ("tcp", "udp", "ws", "wss", "wg")


def _format_peer_url(peer_ip: str, port: int, protocol: str = "tcp") -> str:
    """Format EasyTier peer URL safely for both IPv4 and IPv6."""
    proto = protocol if protocol in VALID_EASYTIER_PROTOCOLS else "tcp"
    ip_str = peer_ip.strip()
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 6:
            return f"{proto}://[{addr.compressed}]:{port}"
        return f"{proto}://{addr.compressed}:{port}"
    except ValueError:
        return f"{proto}://{ip_str}:{port}"


def _normalize_peer_entry(entry: str, default_port: int, default_proto: str = "tcp") -> str:
    """Normalize a peer/relay entry (full URL, host:port, or bare IP) into an EasyTier URL."""
    val = entry.strip()
    if not val:
        return ""
    if "://" in val:
        return val
    proto = default_proto if default_proto in VALID_EASYTIER_PROTOCOLS else "tcp"
    # Check if bare IP (IPv4 or IPv6 without port)
    try:
        ipaddress.ip_address(val)
        return _format_peer_url(val, default_port, proto)
    except ValueError:
        pass
    # Already has :port (e.g. 1.2.3.4:2070 or [::1]:2070 or host:2070)
    if ":" in val:
        return f"{proto}://{val}"
    return f"{proto}://{val}:{default_port}"


class EasyTierConfig:
    """Configuration for an EasyTier tunnel."""

    DEFAULTS = {
        "name": "tunnel1",
        "tunnel_type": "easytier",
        "local_ip": "10.155.155.1",
        "peer_ip": None,
        "listener_only": False,
        "backup_peers": [],
        "external_node": None,
        "port": 2070,
        "rpc_port": 15888,
        "protocol": "tcp",
        "disable_encryption": False,
        "latency_first": False,
        "mtu": None,
        "network_secret": "vortexl2",
        "interface_name": "tun1",
        "hostname": "node1",
        "forwarded_ports": [],
        "port_protocols": {},
        "remote_forward_ip": None,
    }

    def __init__(self, name: str, config_data: Optional[Dict[str, Any]] = None, auto_save: bool = True):
        validate_tunnel_name(name)
        self._name = name
        self._config: Dict[str, Any] = {}
        self._file_path = TUNNELS_DIR / f"{name}.yaml"
        self._auto_save = auto_save

        if config_data:
            self._config = copy.deepcopy(config_data)
        else:
            self._load()

        for key, default in self.DEFAULTS.items():
            if key not in self._config:
                self._config[key] = copy.deepcopy(default)

        self._config["name"] = name
        self._config["tunnel_type"] = "easytier"

    def _load(self) -> None:
        if self._file_path.exists():
            try:
                with open(self._file_path, "r") as f:
                    self._config = yaml.safe_load(f) or {}
            except Exception:
                self._config = {}

    def _save(self) -> None:
        if not self._auto_save:
            return
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)
        with open(self._file_path, "w") as f:
            yaml.dump(self._config, f, default_flow_style=False)
        os.chmod(self._file_path, 0o600)

    def save(self) -> None:
        """Force save configuration."""
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)
        with open(self._file_path, "w") as f:
            yaml.dump(self._config, f, default_flow_style=False)
        os.chmod(self._file_path, 0o600)
        self._auto_save = True

    def delete(self) -> bool:
        if self._file_path.exists():
            self._file_path.unlink()
            return True
        return False

    @property
    def name(self) -> str:
        return self._config.get("name", self._name)

    @property
    def local_ip(self) -> str:
        return self._config.get("local_ip", "10.155.155.1")

    @local_ip.setter
    def local_ip(self, value: str) -> None:
        self._config["local_ip"] = value
        self._save()

    @property
    def peer_ip(self) -> Optional[str]:
        return self._config.get("peer_ip")

    @peer_ip.setter
    def peer_ip(self, value: str) -> None:
        self._config["peer_ip"] = value
        self._save()

    @property
    def backup_peers(self) -> List[str]:
        return [str(p).strip() for p in (self._config.get("backup_peers") or []) if str(p).strip()]

    @backup_peers.setter
    def backup_peers(self, value: List[str]) -> None:
        self._config["backup_peers"] = [str(p).strip() for p in value if str(p).strip()]
        self._save()

    @property
    def external_node(self) -> Optional[str]:
        val = self._config.get("external_node")
        return str(val).strip() if val else None

    @external_node.setter
    def external_node(self, value: Optional[str]) -> None:
        self._config["external_node"] = str(value).strip() if value and str(value).strip() else None
        self._save()

    @property
    def port(self) -> int:
        return int(self._config.get("port", 2070))

    @port.setter
    def port(self, value: int) -> None:
        if not (1 <= int(value) <= 65535):
            raise ValueError("Port must be between 1 and 65535")
        self._config["port"] = int(value)
        self._save()

    @property
    def rpc_port(self) -> int:
        return int(self._config.get("rpc_port", 15888))

    @rpc_port.setter
    def rpc_port(self, value: int) -> None:
        if not (1 <= int(value) <= 65535):
            raise ValueError("RPC port must be between 1 and 65535")
        self._config["rpc_port"] = int(value)
        self._save()

    @property
    def protocol(self) -> str:
        proto = str(self._config.get("protocol", "tcp")).lower()
        return proto if proto in VALID_EASYTIER_PROTOCOLS else "tcp"

    @protocol.setter
    def protocol(self, value: str) -> None:
        val = str(value).lower()
        if val not in VALID_EASYTIER_PROTOCOLS:
            raise ValueError(f"Protocol must be one of {VALID_EASYTIER_PROTOCOLS}")
        self._config["protocol"] = val
        self._save()

    @property
    def disable_encryption(self) -> bool:
        return bool(self._config.get("disable_encryption", False))

    @disable_encryption.setter
    def disable_encryption(self, value: bool) -> None:
        self._config["disable_encryption"] = bool(value)
        self._save()

    @property
    def latency_first(self) -> bool:
        return bool(self._config.get("latency_first", False))

    @latency_first.setter
    def latency_first(self, value: bool) -> None:
        self._config["latency_first"] = bool(value)
        self._save()

    @property
    def mtu(self) -> Optional[int]:
        val = self._config.get("mtu")
        return int(val) if val is not None else None

    @mtu.setter
    def mtu(self, value: Optional[int]) -> None:
        if value is not None and not (576 <= int(value) <= 9000):
            raise ValueError("MTU must be between 576 and 9000")
        self._config["mtu"] = int(value) if value is not None else None
        self._save()

    @property
    def network_secret(self) -> str:
        return self._config.get("network_secret", "vortexl2")

    @network_secret.setter
    def network_secret(self, value: str) -> None:
        self._config["network_secret"] = value
        self._save()

    @property
    def interface_name(self) -> str:
        return self._config.get("interface_name", "tun1")

    @interface_name.setter
    def interface_name(self, value: str) -> None:
        self._config["interface_name"] = value
        self._save()

    @property
    def hostname(self) -> str:
        return self._config.get("hostname", "node1")

    @hostname.setter
    def hostname(self, value: str) -> None:
        self._config["hostname"] = value
        self._save()

    @property
    def forwarded_ports(self) -> List[int]:
        return list(self._config.get("forwarded_ports") or [])

    @forwarded_ports.setter
    def forwarded_ports(self, value: List[int]) -> None:
        self._config["forwarded_ports"] = list(value)
        self._save()

    @property
    def port_protocols(self) -> Dict[int, str]:
        raw = self._config.get("port_protocols") or {}
        return {int(k): str(v) for k, v in raw.items()}

    @port_protocols.setter
    def port_protocols(self, value: Dict[int, str]) -> None:
        self._config["port_protocols"] = {int(k): str(v) for k, v in value.items()}
        self._save()

    def get_port_protocol(self, port: int) -> str:
        proto = self.port_protocols.get(int(port), "tcp")
        return proto if proto in ("tcp", "udp", "both") else "tcp"

    def set_port_protocol(self, port: int, protocol: str) -> None:
        if protocol not in ("tcp", "udp", "both"):
            raise ValueError(f"Invalid protocol: {protocol}")
        protos = self.port_protocols
        protos[int(port)] = protocol
        self.port_protocols = protos

    @property
    def remote_forward_ip(self) -> Optional[str]:
        return self._config.get("remote_forward_ip")

    @remote_forward_ip.setter
    def remote_forward_ip(self, value: str) -> None:
        self._config["remote_forward_ip"] = value
        self._save()

    def add_port(self, port: int, protocol: str = "tcp") -> None:
        if not (1 <= int(port) <= 65535):
            raise ValueError(f"Invalid port: {port}")
        if protocol not in ("tcp", "udp", "both"):
            raise ValueError(f"Invalid protocol: {protocol}")
        ports = self.forwarded_ports
        if port not in ports:
            ports.append(port)
            self.forwarded_ports = ports
        self.set_port_protocol(port, protocol)

    def remove_port(self, port: int) -> None:
        ports = self.forwarded_ports
        if port in ports:
            ports.remove(port)
            self.forwarded_ports = ports
        protos = self.port_protocols
        if int(port) in protos:
            del protos[int(port)]
            self.port_protocols = protos

    def is_configured(self) -> bool:
        return bool(
            self.peer_ip
            or self.backup_peers
            or self.external_node
            or self._config.get("listener_only")
        )

    def to_dict(self) -> Dict[str, Any]:
        return copy.deepcopy(self._config)

    def get_command_args(self) -> List[str]:
        """Generate command line arguments for easytier-core."""
        proto = self.protocol
        listener = f"{proto}://0.0.0.0:{self.port}"
        if self.peer_ip:
            try:
                if ipaddress.ip_address(self.peer_ip.strip()).version == 6:
                    listener = f"{proto}://[::]:{self.port}"
            except ValueError:
                pass

        args = [
            str(EASYTIER_BIN),
            "-i", self.local_ip,
            "-m", self.name,
            "--hostname", self.hostname,
            "--network-secret", self.network_secret,
            "--default-protocol", proto,
            "--listeners", listener,
            "--multi-thread",
            "--dev-name", self.interface_name,
            "--rpc-portal", f"127.0.0.1:{self.rpc_port}",
        ]

        if self.disable_encryption:
            args.append("-u")
        if self.latency_first:
            args.append("--latency-first")
        if self.mtu is not None:
            args.extend(["--mtu", str(self.mtu)])
        if self.external_node:
            ext_url = _normalize_peer_entry(self.external_node, self.port, proto)
            if ext_url:
                args.extend(["-e", ext_url])

        peer_urls: List[str] = []
        if self.peer_ip:
            peer_urls.append(_format_peer_url(self.peer_ip, self.port, proto))
        for bp in self.backup_peers:
            bp_url = _normalize_peer_entry(bp, self.port, proto)
            if bp_url and bp_url not in peer_urls:
                peer_urls.append(bp_url)

        if peer_urls:
            args.append("--peers")
            args.extend(peer_urls)

        return args

    def get_command_string(self) -> str:
        """Get full command safely quoted for systemd ExecStart."""
        return " ".join(shlex.quote(arg) for arg in self.get_command_args())


class EasyTierManager:
    """Manages EasyTier tunnel operations."""

    def __init__(self, config: EasyTierConfig):
        self.config = config
        self._service_name = f"vortexl2-easytier-{config.name}"

    def _run_command(self, cmd: List[str]) -> Tuple[bool, str, str]:
        """Execute command safely without shell interpolation."""
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=30
            )
            return result.returncode == 0, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return False, "", "Command timed out"
        except Exception as e:
            return False, "", str(e)

    def check_easytier_installed(self) -> bool:
        return EASYTIER_BIN.exists() and os.access(EASYTIER_BIN, os.X_OK)

    def check_tunnel_exists(self) -> bool:
        success, _, _ = self._run_command(["ip", "link", "show", self.config.interface_name])
        return success

    def _create_service_file(self) -> Tuple[bool, str]:
        cmd = self.config.get_command_string()

        service_content = f"""[Unit]
Description=VortexL2 EasyTier Tunnel - {self.config.name}
After=network.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={cmd}
Restart=on-failure
RestartSec=5
StartLimitIntervalSec=60
StartLimitBurst=5

[Install]
WantedBy=multi-user.target
"""
        try:
            service_path = Path(f"/etc/systemd/system/{self._service_name}.service")
            with open(service_path, "w") as f:
                f.write(service_content)

            self._run_command(["systemctl", "daemon-reload"])
            return True, f"Service file created: {self._service_name}"
        except Exception as e:
            return False, f"Failed to create service: {e}"

    def _manage_firewall(self, allow: bool) -> None:
        """Best-effort UFW/iptables rule management for EasyTier mesh port."""
        port = int(self.config.port)
        proto = "udp" if self.config.protocol in ("udp", "wg") else "tcp"
        try:
            ok_ufw, out_ufw, _ = self._run_command(["ufw", "status"])
            if ok_ufw and "Status: active" in out_ufw:
                cmd = ["ufw", "allow", f"{port}/{proto}"] if allow else ["ufw", "delete", "allow", f"{port}/{proto}"]
                self._run_command(cmd)
        except Exception:
            pass
        try:
            ok_ipt, _, _ = self._run_command(["which", "iptables"])
            if ok_ipt:
                rule = ["INPUT", "-p", proto, "--dport", str(port), "-j", "ACCEPT"]
                if allow:
                    chk, _, _ = self._run_command(["iptables", "-C", *rule])
                    if not chk:
                        self._run_command(["iptables", "-I", *rule])
                else:
                    for _ in range(5):
                        chk, _, _ = self._run_command(["iptables", "-C", *rule])
                        if not chk:
                            break
                        ok_del, _, _ = self._run_command(["iptables", "-D", *rule])
                        if not ok_del:
                            break
        except Exception:
            pass

    def start_tunnel(self) -> Tuple[bool, str]:
        if not self.check_easytier_installed():
            return False, "EasyTier binary not found at /usr/local/bin/easytier-core"

        if not self.config.is_configured():
            return False, "Tunnel not fully configured (missing peer IP)"

        self._manage_firewall(allow=True)
        success, msg = self._create_service_file()
        if not success:
            return False, msg

        self._run_command(["systemctl", "enable", self._service_name])
        success, _, stderr = self._run_command(["systemctl", "start", self._service_name])

        if not success:
            return False, f"Failed to start tunnel: {stderr}"

        return True, f"EasyTier tunnel '{self.config.name}' started"

    def stop_tunnel(self) -> Tuple[bool, str]:
        self._run_command(["systemctl", "stop", self._service_name])
        self._run_command(["systemctl", "disable", self._service_name])
        return True, f"EasyTier tunnel '{self.config.name}' stopped"

    def restart_tunnel(self) -> Tuple[bool, str]:
        self._manage_firewall(allow=True)
        self._create_service_file()
        success, _, stderr = self._run_command(["systemctl", "restart", self._service_name])

        if not success:
            return False, f"Failed to restart tunnel: {stderr}"

        return True, f"EasyTier tunnel '{self.config.name}' restarted"

    def get_status(self) -> Tuple[bool, str]:
        success, stdout, _ = self._run_command(["systemctl", "is-active", self._service_name])
        is_active = success and stdout.strip() == "active"

        if is_active:
            return True, "Running"
        return False, "Stopped"

    def get_peer_info(self) -> List[Dict[str, Any]]:
        if not EASYTIER_CLI.exists():
            return []

        success, stdout, _ = self._run_command(
            [str(EASYTIER_CLI), "-p", f"127.0.0.1:{self.config.rpc_port}", "peer"]
        )
        if not success or not stdout:
            return []

        peers = []
        for line in stdout.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            if any(c in line for c in "┌├└─┬┴┼"):
                continue
            if not line.startswith("│"):
                continue

            parts = [p.strip() for p in line.strip("│").split("│")]
            if parts and parts[0].lower() == "ipv4":
                continue

            if len(parts) >= 7:
                try:
                    peer = {
                        "ipv4": parts[0] or "-",
                        "hostname": parts[1] or "-",
                        "cost": parts[2] or "-",
                        "latency": parts[3] if parts[3] and parts[3] != "-" else None,
                        "loss": parts[4] if parts[4] and parts[4] != "-" else None,
                        "rx": parts[5] if parts[5] and parts[5] != "-" else None,
                        "tx": parts[6] if parts[6] and parts[6] != "-" else None,
                        "tunnel": parts[7] if len(parts) > 7 and parts[7] and parts[7] != "-" else None,
                        "nat": parts[8] if len(parts) > 8 and parts[8] else None,
                    }
                    peers.append(peer)
                except (IndexError, ValueError):
                    continue

        return peers

    def full_setup(self) -> Tuple[bool, str]:
        return self.start_tunnel()

    def full_teardown(self) -> Tuple[bool, str]:
        self.stop_tunnel()
        self._manage_firewall(allow=False)

        service_path = Path(f"/etc/systemd/system/{self._service_name}.service")
        if service_path.exists():
            service_path.unlink()
            self._run_command(["systemctl", "daemon-reload"])

        return True, f"EasyTier tunnel '{self.config.name}' removed"


class EasyTierConfigManager:
    """Manages multiple EasyTier tunnel configurations."""

    def __init__(self):
        self._ensure_dirs()

    def _ensure_dirs(self) -> None:
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)

    def list_tunnels(self) -> List[str]:
        if not TUNNELS_DIR.exists():
            return []

        tunnels = []
        for f in TUNNELS_DIR.glob("*.yaml"):
            try:
                with open(f, "r") as file:
                    data = yaml.safe_load(file) or {}
                    if data.get("tunnel_type") == "easytier":
                        tunnels.append(f.stem)
            except Exception:
                pass
        return sorted(tunnels)

    def get_tunnel(self, name: str) -> Optional[EasyTierConfig]:
        validate_tunnel_name(name)
        file_path = TUNNELS_DIR / f"{name}.yaml"
        if file_path.exists():
            try:
                with open(file_path, "r") as f:
                    data = yaml.safe_load(f) or {}
                if data.get("tunnel_type") == "easytier":
                    return EasyTierConfig(name)
            except Exception:
                return None
        return None

    def get_all_tunnels(self) -> List[EasyTierConfig]:
        return [EasyTierConfig(name) for name in self.list_tunnels()]

    def create_tunnel(self, name: str) -> EasyTierConfig:
        validate_tunnel_name(name)
        existing = self.get_all_tunnels()
        used_ifaces = {t.interface_name for t in existing}
        used_ports = {t.port for t in existing}
        used_rpc_ports = {t.rpc_port for t in existing}
        used_local_ips = {t.local_ip for t in existing}

        iface_name = name[:15]
        suffix = 1
        while iface_name in used_ifaces:
            tag = str(suffix)
            iface_name = f"{name[:15 - len(tag)]}{tag}"
            suffix += 1

        idx = len(existing)
        port = 2070 + idx
        while port in used_ports:
            port += 1

        rpc_port = 15888 + idx
        while rpc_port in used_rpc_ports:
            rpc_port += 1

        octet = 155 + idx
        while f"10.155.{octet}.1" in used_local_ips:
            octet += 1

        tunnel = EasyTierConfig(name, auto_save=False)
        tunnel._config["interface_name"] = iface_name
        tunnel._config["hostname"] = name
        tunnel._config["port"] = port
        tunnel._config["rpc_port"] = rpc_port
        tunnel._config["local_ip"] = f"10.155.{octet}.1"
        tunnel._config["remote_forward_ip"] = f"10.155.{octet}.2"
        return tunnel

    def delete_tunnel(self, name: str) -> bool:
        tunnel = self.get_tunnel(name)
        if tunnel:
            manager = EasyTierManager(tunnel)
            manager.full_teardown()
            return tunnel.delete()
        return False

    def tunnel_exists(self, name: str) -> bool:
        validate_tunnel_name(name)
        return (TUNNELS_DIR / f"{name}.yaml").exists()
