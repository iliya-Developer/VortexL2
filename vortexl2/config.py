"""
VortexL2 Configuration Management

Handles loading/saving multiple tunnel configurations from /etc/vortexl2/tunnels/
Each tunnel has its own YAML config file.
"""

import copy
import os
import re
import yaml
from pathlib import Path
from typing import Optional, List, Dict, Any


CONFIG_DIR = Path("/etc/vortexl2")
TUNNELS_DIR = CONFIG_DIR / "tunnels"
GLOBAL_CONFIG_FILE = CONFIG_DIR / "config.yaml"

_TUNNEL_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")


def validate_tunnel_name(name: str) -> str:
    """Validate tunnel name to prevent path traversal and invalid filenames."""
    if not isinstance(name, str) or not _TUNNEL_NAME_RE.match(name):
        raise ValueError(
            f"Invalid tunnel name {name!r}: must start with alphanumeric and contain only letters, digits, '-' or '_'"
        )
    return name


class GlobalConfig:
    """Global configuration for VortexL2 (forward mode, tunnel mode, etc.)."""

    VALID_FORWARD_MODES = ["none", "haproxy", "socat", "nftables"]
    VALID_TUNNEL_MODES = ["l2tpv3", "easytier", "paqet"]

    def __init__(self):
        self._config: Dict[str, Any] = {}
        self._load()

    def _load(self) -> None:
        """Load global configuration from file."""
        if GLOBAL_CONFIG_FILE.exists():
            try:
                with open(GLOBAL_CONFIG_FILE, "r") as f:
                    self._config = yaml.safe_load(f) or {}
            except Exception:
                self._config = {}

    def _save(self) -> None:
        """Save global configuration to file."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(GLOBAL_CONFIG_FILE, "w") as f:
            yaml.dump(self._config, f, default_flow_style=False)
        os.chmod(GLOBAL_CONFIG_FILE, 0o600)

    @property
    def forward_mode(self) -> str:
        """Get forwarding mode: 'none', 'haproxy', or 'socat'."""
        mode = self._config.get("forward_mode", "none")
        if mode not in self.VALID_FORWARD_MODES:
            return "none"
        return mode

    @forward_mode.setter
    def forward_mode(self, value: str) -> None:
        """Set forwarding mode."""
        if value not in self.VALID_FORWARD_MODES:
            raise ValueError(f"Invalid forward mode: {value}. Must be one of {self.VALID_FORWARD_MODES}")
        self._config["forward_mode"] = value
        self._save()

    @property
    def tunnel_mode(self) -> str:
        """Get tunnel mode: 'l2tpv3' or 'easytier'."""
        mode = self._config.get("tunnel_mode", "l2tpv3")
        if mode not in self.VALID_TUNNEL_MODES:
            return "l2tpv3"
        return mode

    @tunnel_mode.setter
    def tunnel_mode(self, value: str) -> None:
        """Set tunnel mode."""
        if value not in self.VALID_TUNNEL_MODES:
            raise ValueError(f"Invalid tunnel mode: {value}. Must be one of {self.VALID_TUNNEL_MODES}")
        self._config["tunnel_mode"] = value
        self._save()

    def to_dict(self) -> Dict[str, Any]:
        """Return configuration as dictionary."""
        return self._config.copy()


class TunnelConfig:
    """Configuration for a single L2TPv3 tunnel."""

    DEFAULTS = {
        "name": "tunnel1",
        "tunnel_type": "l2tpv3",
        "local_ip": None,
        "remote_ip": None,
        "interface_ip": "10.30.30.1/30",
        "remote_forward_ip": "10.30.30.2",
        "tunnel_id": 1000,
        "peer_tunnel_id": 2000,
        "session_id": 10,
        "peer_session_id": 20,
        "interface_index": 0,
        "forwarded_ports": [],
        "port_protocols": {},
        "encap_type": "ip",      # "ip" or "udp"
        "udp_port": 55555,       # Only used when encap_type == "udp"
    }

    def __init__(self, name: str, config_data: Dict[str, Any] = None, auto_save: bool = True):
        validate_tunnel_name(name)
        self._name = name
        self._config: Dict[str, Any] = {}
        self._file_path = TUNNELS_DIR / f"{name}.yaml"
        self._auto_save = auto_save

        if config_data:
            self._config = copy.deepcopy(config_data)
        else:
            self._load()

        # Apply defaults for missing keys (deep copy to avoid shared mutable lists)
        for key, default in self.DEFAULTS.items():
            if key not in self._config:
                self._config[key] = copy.deepcopy(default)

        self._config["name"] = name
        self._config.setdefault("tunnel_type", "l2tpv3")

    def _load(self) -> None:
        """Load configuration from file."""
        if self._file_path.exists():
            try:
                with open(self._file_path, "r") as f:
                    self._config = yaml.safe_load(f) or {}
            except Exception:
                self._config = {}

    def _save(self) -> None:
        """Save configuration to file if auto_save is enabled."""
        if not self._auto_save:
            return
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)
        with open(self._file_path, "w") as f:
            yaml.dump(self._config, f, default_flow_style=False)
        os.chmod(self._file_path, 0o600)

    def save(self) -> None:
        """Public method to force save configuration (ignores auto_save)."""
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)
        with open(self._file_path, "w") as f:
            yaml.dump(self._config, f, default_flow_style=False)
        os.chmod(self._file_path, 0o600)
        self._auto_save = True

    def delete(self) -> bool:
        """Delete this tunnel's config file."""
        if self._file_path.exists():
            self._file_path.unlink()
            return True
        return False

    @property
    def name(self) -> str:
        return self._config.get("name", self._name)

    @name.setter
    def name(self, value: str) -> None:
        validate_tunnel_name(value)
        self._config["name"] = value
        self._save()

    @property
    def local_ip(self) -> Optional[str]:
        return self._config.get("local_ip")

    @local_ip.setter
    def local_ip(self, value: str) -> None:
        self._config["local_ip"] = value
        self._save()

    @property
    def remote_ip(self) -> Optional[str]:
        return self._config.get("remote_ip")

    @remote_ip.setter
    def remote_ip(self, value: str) -> None:
        self._config["remote_ip"] = value
        self._save()

    @property
    def interface_ip(self) -> str:
        return self._config.get("interface_ip", "10.30.30.1/30")

    @interface_ip.setter
    def interface_ip(self, value: str) -> None:
        self._config["interface_ip"] = value
        self._save()

    @property
    def remote_forward_ip(self) -> str:
        return self._config.get("remote_forward_ip", "10.30.30.2")

    @remote_forward_ip.setter
    def remote_forward_ip(self, value: str) -> None:
        self._config["remote_forward_ip"] = value
        self._save()

    @property
    def tunnel_id(self) -> int:
        return self._config.get("tunnel_id", 1000)

    @tunnel_id.setter
    def tunnel_id(self, value: int) -> None:
        self._config["tunnel_id"] = value
        self._save()

    @property
    def peer_tunnel_id(self) -> int:
        return self._config.get("peer_tunnel_id", 2000)

    @peer_tunnel_id.setter
    def peer_tunnel_id(self, value: int) -> None:
        self._config["peer_tunnel_id"] = value
        self._save()

    @property
    def session_id(self) -> int:
        return self._config.get("session_id", 10)

    @session_id.setter
    def session_id(self, value: int) -> None:
        self._config["session_id"] = value
        self._save()

    @property
    def peer_session_id(self) -> int:
        return self._config.get("peer_session_id", 20)

    @peer_session_id.setter
    def peer_session_id(self, value: int) -> None:
        self._config["peer_session_id"] = value
        self._save()

    @property
    def interface_index(self) -> int:
        return self._config.get("interface_index", 0)

    @interface_index.setter
    def interface_index(self, value: int) -> None:
        self._config["interface_index"] = value
        self._save()

    @property
    def interface_name(self) -> str:
        """Get the interface name for this tunnel (l2tpeth0, l2tpeth1, etc.)."""
        return f"l2tpeth{self.interface_index}"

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
    def encap_type(self) -> str:
        """Get encapsulation type: 'ip' or 'udp'."""
        return self._config.get("encap_type", "ip")

    @encap_type.setter
    def encap_type(self, value: str) -> None:
        """Set encapsulation type."""
        if value not in ["ip", "udp"]:
            raise ValueError("encap_type must be 'ip' or 'udp'")
        self._config["encap_type"] = value
        self._save()

    @property
    def udp_port(self) -> int:
        """Get UDP port (only used for encap udp mode)."""
        return self._config.get("udp_port", 55555)

    @udp_port.setter
    def udp_port(self, value: int) -> None:
        """Set UDP port."""
        if not (1 <= value <= 65535):
            raise ValueError("UDP port must be between 1 and 65535")
        self._config["udp_port"] = value
        self._save()

    def get_tunnel_ids(self) -> Dict[str, int]:
        """Get all tunnel IDs as a dictionary."""
        return {
            "tunnel_id": self.tunnel_id,
            "peer_tunnel_id": self.peer_tunnel_id,
            "session_id": self.session_id,
            "peer_session_id": self.peer_session_id,
        }

    def add_port(self, port: int, protocol: str = "tcp") -> None:
        """Add a port to forwarded ports list with protocol ('tcp', 'udp', or 'both')."""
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
        """Remove a port from forwarded ports list."""
        ports = self.forwarded_ports
        if port in ports:
            ports.remove(port)
            self.forwarded_ports = ports
        protos = self.port_protocols
        if int(port) in protos:
            del protos[int(port)]
            self.port_protocols = protos

    def is_configured(self) -> bool:
        """Check if basic configuration is complete."""
        return bool(self.local_ip and self.remote_ip)

    def to_dict(self) -> Dict[str, Any]:
        """Return configuration as dictionary."""
        return copy.deepcopy(self._config)


class ConfigManager:
    """Manages multiple L2TPv3 tunnel configurations."""

    def __init__(self):
        self._ensure_dirs()

    def _ensure_dirs(self) -> None:
        """Ensure config directories exist."""
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _is_l2tpv3_file(file_path: Path) -> bool:
        try:
            with open(file_path, "r") as f:
                data = yaml.safe_load(f) or {}
            return data.get("tunnel_type", "l2tpv3") == "l2tpv3"
        except Exception:
            return False

    def list_tunnels(self) -> List[str]:
        """List all configured L2TPv3 tunnel names (excludes EasyTier and Paqet configs)."""
        if not TUNNELS_DIR.exists():
            return []

        tunnels = []
        for f in TUNNELS_DIR.glob("*.yaml"):
            if self._is_l2tpv3_file(f):
                tunnels.append(f.stem)
        return sorted(tunnels)

    def get_tunnel(self, name: str) -> Optional[TunnelConfig]:
        """Get an L2TPv3 tunnel config by name."""
        validate_tunnel_name(name)
        file_path = TUNNELS_DIR / f"{name}.yaml"
        if file_path.exists() and self._is_l2tpv3_file(file_path):
            return TunnelConfig(name)
        return None

    def get_all_tunnels(self) -> List[TunnelConfig]:
        """Get all L2TPv3 tunnel configurations."""
        return [TunnelConfig(name) for name in self.list_tunnels()]

    def create_tunnel(self, name: str) -> TunnelConfig:
        """Create a new L2TPv3 tunnel config in memory (not saved until explicitly called)."""
        validate_tunnel_name(name)
        existing = self.get_all_tunnels()
        used_indices = {t.interface_index for t in existing}
        used_values = self.get_used_values()

        new_index = 0
        while new_index in used_indices:
            new_index += 1

        tunnel = TunnelConfig(name, auto_save=False)
        tunnel._config["interface_index"] = new_index
        tunnel._config["name"] = name
        tunnel._config["tunnel_type"] = "l2tpv3"

        # Allocate unique non-conflicting IDs and /30 subnet
        base_tunnel_id = 1000 + (new_index * 100)
        while base_tunnel_id in used_values["tunnel_ids"]:
            base_tunnel_id += 100
        peer_tunnel_id = base_tunnel_id + 1000
        while peer_tunnel_id in used_values["peer_tunnel_ids"]:
            peer_tunnel_id += 100

        session_id = 10 + new_index
        while session_id in used_values["session_ids"]:
            session_id += 1
        peer_session_id = 20 + new_index
        while peer_session_id in used_values["peer_session_ids"]:
            peer_session_id += 1

        subnet_octet = 30 + new_index
        while f"10.30.{subnet_octet}.1" in used_values["interface_ips"] or f"10.30.{subnet_octet}.2" in used_values["interface_ips"]:
            subnet_octet += 1

        tunnel._config["tunnel_id"] = base_tunnel_id
        tunnel._config["peer_tunnel_id"] = peer_tunnel_id
        tunnel._config["session_id"] = session_id
        tunnel._config["peer_session_id"] = peer_session_id
        tunnel._config["interface_ip"] = f"10.30.{subnet_octet}.1/30"
        tunnel._config["remote_forward_ip"] = f"10.30.{subnet_octet}.2"

        return tunnel

    def delete_tunnel(self, name: str) -> bool:
        """Delete a tunnel configuration."""
        tunnel = self.get_tunnel(name)
        if tunnel:
            return tunnel.delete()
        return False

    def tunnel_exists(self, name: str) -> bool:
        """Check if any tunnel YAML with this name exists (prevents cross-mode overwrite)."""
        validate_tunnel_name(name)
        return (TUNNELS_DIR / f"{name}.yaml").exists()

    def get_used_values(self, exclude_tunnel: str = None) -> Dict[str, set]:
        """Get all values currently in use by existing L2TPv3 tunnels."""
        used = {
            "tunnel_ids": set(),
            "peer_tunnel_ids": set(),
            "session_ids": set(),
            "peer_session_ids": set(),
            "interface_ips": set(),
            "local_ips": set(),
            "remote_ips": set(),
        }

        for tunnel in self.get_all_tunnels():
            if exclude_tunnel and tunnel.name == exclude_tunnel:
                continue

            used["tunnel_ids"].add(tunnel.tunnel_id)
            used["peer_tunnel_ids"].add(tunnel.peer_tunnel_id)
            used["session_ids"].add(tunnel.session_id)
            used["peer_session_ids"].add(tunnel.peer_session_id)

            if tunnel.interface_ip:
                ip_only = tunnel.interface_ip.split("/")[0]
                used["interface_ips"].add(ip_only)

            if tunnel.local_ip:
                used["local_ips"].add(tunnel.local_ip)
            if tunnel.remote_ip:
                used["remote_ips"].add(tunnel.remote_ip)

        return used

    def is_value_duplicate(self, field: str, value, exclude_tunnel: str = None) -> bool:
        """Check if a value is already in use by another tunnel."""
        used = self.get_used_values(exclude_tunnel)

        field_map = {
            "tunnel_id": "tunnel_ids",
            "peer_tunnel_id": "peer_tunnel_ids",
            "session_id": "session_ids",
            "peer_session_id": "peer_session_ids",
            "interface_ip": "interface_ips",
            "local_ip": "local_ips",
            "remote_ip": "remote_ips",
        }

        if field not in field_map:
            return False

        if field == "interface_ip" and isinstance(value, str):
            value = value.split("/")[0]

        return value in used[field_map[field]]


def get_all_configured_tunnels() -> List[Any]:
    """Return all configured tunnels across L2TPv3, EasyTier, and Paqet simultaneously."""
    from .easytier_manager import EasyTierConfigManager
    from .paqet_manager import PaqetConfigManager
    return (
        ConfigManager().get_all_tunnels()
        + EasyTierConfigManager().get_all_tunnels()
        + PaqetConfigManager().get_all_tunnels()
    )


def get_active_mode_tunnels() -> List[Any]:
    """Backward-compatible alias returning all configured L2TPv3, EasyTier, and Paqet tunnels."""
    return get_all_configured_tunnels()
