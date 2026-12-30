"""
VortexL2 Paqet Tunnel Manager

Manages raw-packet TCP/KCP/smux proxy tunnels (hanselime/paqet).
Generates official paqet YAML configs, manages per-tunnel systemd units,
auto-detects network interface/IP/gateway MAC, and manages server iptables
raw NOTRACK + mangle RST DROP rules cleanly with comment tags.
"""

import copy
import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import yaml

from .config import CONFIG_DIR, TUNNELS_DIR, validate_tunnel_name

logger = logging.getLogger(__name__)

PAQET_BIN = Path("/usr/local/bin/paqet")
PAQET_CONF_DIR = CONFIG_DIR / "paqet"
PAQET_DEFAULT_VERSION = "v1.0.0-alpha.22"
PAQET_GITHUB_REPO = "hanselime/paqet"

VALID_PAQET_ROLES = ("client", "server")
VALID_KCP_MODES = ("normal", "fast", "fast2", "fast3", "manual")
VALID_KCP_BLOCKS = (
    "aes",
    "aes-128",
    "aes-128-gcm",
    "aes-192",
    "salsa20",
    "blowfish",
    "twofish",
    "cast5",
    "3des",
    "tea",
    "xtea",
    "xor",
    "sm4",
    "none",
    "null",
)
VALID_TCP_FLAGS = ("PA", "S", "A", "P", "SA", "FA", "F", "R", "RA")
VALID_LOG_LEVELS = ("none", "debug", "info", "warn", "error", "fatal")
STANDARD_RISKY_PORTS = {22, 53, 80, 443, 8080}

_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def generate_paqet_secret() -> str:
    """Generate a cryptographically secure 64-character hex secret key for KCP."""
    return secrets.token_hex(32)


def is_valid_mac(mac: str) -> bool:
    return bool(mac and _MAC_RE.match(mac.strip()))


def _normalize_flags(value: Any, default: Optional[List[str]] = None) -> List[str]:
    if default is None:
        default = ["PA"]
    if isinstance(value, str):
        items = [s.strip().upper() for s in value.split(",") if s.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(s).strip().upper() for s in value if str(s).strip()]
    else:
        items = []
    valid = [f for f in items if f in VALID_TCP_FLAGS]
    return valid if valid else list(default)


def _split_host_port(addr: str, default_port: int = 9999) -> Tuple[str, int]:
    s = (addr or "").strip()
    if not s:
        return "", default_port
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", s)
        if m:
            host = m.group(1)
            port = int(m.group(2)) if m.group(2) else default_port
            return host, port
    if s.count(":") == 1:
        host, port_s = s.rsplit(":", 1)
        if port_s.isdigit():
            return host.strip(), int(port_s)
    return s, default_port


def _format_host_port(host: str, port: int) -> str:
    h = host.strip()
    try:
        ip_obj = ipaddress.ip_address(h)
        if ip_obj.version == 6:
            return f"[{ip_obj.compressed}]:{int(port)}"
        return f"{ip_obj.compressed}:{int(port)}"
    except ValueError:
        return f"{h}:{int(port)}"


def normalize_forward_rules(raw_rules: Any) -> List[Dict[str, str]]:
    """Normalize client port-forward rules into [{'listen', 'target', 'protocol'}, ...]."""
    result: List[Dict[str, str]] = []
    if not raw_rules:
        return result
    if isinstance(raw_rules, str):
        lines = [ln.strip() for ln in re.split(r"[\n,;]+", raw_rules) if ln.strip()]
        parsed_items: List[Any] = []
        for line in lines:
            proto = "tcp"
            if "/" in line:
                line_part, proto_part = line.rsplit("/", 1)
                p_low = proto_part.strip().lower()
                if p_low in ("tcp", "udp"):
                    proto = p_low
                    line = line_part.strip()
            if "->" in line:
                listen_s, target_s = [x.strip() for x in line.split("->", 1)]
            elif "=" in line:
                listen_s, target_s = [x.strip() for x in line.split("=", 1)]
            elif line.isdigit():
                p = int(line)
                listen_s = f"0.0.0.0:{p}"
                target_s = f"127.0.0.1:{p}"
            else:
                continue
            if ":" not in listen_s and listen_s.isdigit():
                listen_s = f"0.0.0.0:{listen_s}"
            if ":" not in target_s and target_s.isdigit():
                target_s = f"127.0.0.1:{target_s}"
            parsed_items.append({"listen": listen_s, "target": target_s, "protocol": proto})
        raw_rules = parsed_items

    if not isinstance(raw_rules, list):
        return result

    for item in raw_rules:
        if not isinstance(item, dict):
            continue
        listen = str(item.get("listen") or "").strip()
        target = str(item.get("target") or "").strip()
        proto = str(item.get("protocol") or "tcp").strip().lower()
        if proto not in ("tcp", "udp"):
            proto = "tcp"
        if not listen or not target:
            continue
        if listen.isdigit():
            listen = f"0.0.0.0:{listen}"
        if target.isdigit():
            target = f"127.0.0.1:{target}"
        _, lport = _split_host_port(listen, 0)
        _, tport = _split_host_port(target, 0)
        if not (1 <= lport <= 65535 and 1 <= tport <= 65535):
            continue
        result.append({"listen": listen, "target": target, "protocol": proto})
    return result


def build_server_iptables_commands(port: int, comment: str) -> List[List[str]]:
    """Build exact iptables commands required by paqet server mode."""
    p = str(int(port))
    return [
        ["raw", "PREROUTING", "-p", "tcp", "--dport", p, "-m", "comment", "--comment", comment, "-j", "NOTRACK"],
        ["raw", "OUTPUT", "-p", "tcp", "--sport", p, "-m", "comment", "--comment", comment, "-j", "NOTRACK"],
        ["mangle", "OUTPUT", "-p", "tcp", "--sport", p, "--tcp-flags", "RST", "RST", "-m", "comment", "--comment", comment, "-j", "DROP"],
    ]


def parse_default_route_output(output: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract (gateway_ip, interface) from `ip -4 route show default` output."""
    for line in (output or "").splitlines():
        line = line.strip()
        if not line.startswith("default"):
            continue
        gw_match = re.search(r"\bvia\s+([0-9.]+)", line)
        dev_match = re.search(r"\bdev\s+(\S+)", line)
        if dev_match:
            return (gw_match.group(1) if gw_match else None, dev_match.group(1))
    return None, None


def parse_ip_addr_ipv4(output: str) -> Optional[str]:
    """Extract first global/primary IPv4 address from `ip -4 addr show dev <iface>`."""
    fallback = None
    for line in (output or "").splitlines():
        m = re.search(r"\binet\s+([0-9.]+)/\d+", line)
        if not m:
            continue
        ip_str = m.group(1)
        if "scope global" in line:
            return ip_str
        if not fallback and not ip_str.startswith("127."):
            fallback = ip_str
    return fallback


def parse_neigh_mac(output: str, target_ip: Optional[str] = None) -> Optional[str]:
    """Extract MAC address from `ip neigh show` or `arp -n` output."""
    for line in (output or "").splitlines():
        if target_ip and target_ip not in line:
            continue
        m = re.search(r"\blladdr\s+([0-9a-fA-F:]{17})\b", line)
        if m:
            return m.group(1).lower()
        m_arp = re.search(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b", line)
        if m_arp and "incomplete" not in line.lower():
            return m_arp.group(1).lower()
    return None


def _run_quick(cmd: List[str], timeout: int = 5) -> Tuple[bool, str, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode == 0, res.stdout, res.stderr
    except Exception as exc:
        return False, "", str(exc)


def detect_network_info(preferred_iface: Optional[str] = None) -> Dict[str, Any]:
    """Auto-detect primary interface, local IPv4, gateway IP, and gateway MAC."""
    info: Dict[str, Any] = {
        "interface": "",
        "local_ip": "",
        "gateway_ip": "",
        "router_mac": "",
        "interfaces": [],
    }

    ok_links, out_links, _ = _run_quick(["ip", "-o", "link", "show", "up"])
    if ok_links:
        ifaces = []
        for line in out_links.splitlines():
            m = re.match(r"^\d+:\s+([^:@]+)", line)
            if m:
                name = m.group(1).strip()
                if name != "lo" and not name.startswith("veth") and not name.startswith("docker"):
                    ifaces.append(name)
        info["interfaces"] = ifaces

    ok_rt, out_rt, _ = _run_quick(["ip", "-4", "route", "show", "default"])
    gw_ip, dev_name = parse_default_route_output(out_rt if ok_rt else "")

    iface = (preferred_iface or "").strip() or dev_name or (info["interfaces"][0] if info["interfaces"] else "")
    info["interface"] = iface
    if gw_ip:
        info["gateway_ip"] = gw_ip

    if iface:
        ok_addr, out_addr, _ = _run_quick(["ip", "-4", "addr", "show", "dev", iface])
        if ok_addr:
            ip_val = parse_ip_addr_ipv4(out_addr)
            if ip_val:
                info["local_ip"] = ip_val

    if gw_ip:
        query_cmd = ["ip", "neigh", "show", gw_ip]
        if iface:
            query_cmd.extend(["dev", iface])
        ok_n, out_n, _ = _run_quick(query_cmd)
        mac = parse_neigh_mac(out_n if ok_n else "", gw_ip)
        if not mac:
            # Trigger ARP resolution once
            _run_quick(["ping", "-c", "1", "-W", "1", gw_ip], timeout=3)
            ok_n, out_n, _ = _run_quick(query_cmd)
            mac = parse_neigh_mac(out_n if ok_n else "", gw_ip)
        if not mac:
            ok_arp, out_arp, _ = _run_quick(["arp", "-n", gw_ip])
            mac = parse_neigh_mac(out_arp if ok_arp else "", gw_ip)
        if mac:
            info["router_mac"] = mac

    return info


def get_paqet_arch() -> Optional[str]:
    """Map current CPU architecture to hanselime/paqet release artifact name."""
    machine = platform.machine().lower()
    mapping = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
        "armv7l": "arm32",
        "armhf": "arm32",
        "armv6l": "arm32",
    }
    return mapping.get(machine)


def download_paqet_binary(version: Optional[str] = None) -> Tuple[bool, str]:
    """Download and install hanselime/paqet binary to /usr/local/bin/paqet."""
    arch = get_paqet_arch()
    if not arch:
        return False, f"Unsupported architecture for Paqet: {platform.machine()}"

    tag = (version or "").strip()
    if not tag:
        try:
            req = urllib.request.Request(
                f"https://api.github.com/repos/{PAQET_GITHUB_REPO}/releases/latest",
                headers={"User-Agent": "VortexL2"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                tag = str(data.get("tag_name") or "").strip()
        except Exception:
            tag = ""
    if not tag:
        tag = PAQET_DEFAULT_VERSION

    asset_name = f"paqet-linux-{arch}-{tag}.tar.gz"
    url = f"https://github.com/{PAQET_GITHUB_REPO}/releases/download/{tag}/{asset_name}"

    try:
        with tempfile.TemporaryDirectory(prefix="vortexl2-paqet-") as tmpdir:
            tar_path = Path(tmpdir) / asset_name
            req = urllib.request.Request(url, headers={"User-Agent": "VortexL2"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                with open(tar_path, "wb") as out_f:
                    shutil.copyfileobj(resp, out_f)

            extracted_bin: Optional[Path] = None
            with tarfile.open(tar_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    base = Path(member.name).name
                    if base.startswith("paqet_linux_") or base == "paqet":
                        target_f = Path(tmpdir) / "paqet"
                        src_f = tf.extractfile(member)
                        if src_f is None:
                            continue
                        with open(target_f, "wb") as dst:
                            shutil.copyfileobj(src_f, dst)
                        os.chmod(target_f, 0o755)
                        extracted_bin = target_f
                        break

            if not extracted_bin or not extracted_bin.exists():
                return False, f"Binary not found inside {asset_name}"

            PAQET_BIN.parent.mkdir(parents=True, exist_ok=True)
            tmp_dest = PAQET_BIN.with_suffix(".tmp")
            shutil.copy2(extracted_bin, tmp_dest)
            os.chmod(tmp_dest, 0o755)
            os.replace(tmp_dest, PAQET_BIN)
            return True, f"Paqet {tag} ({arch}) installed at {PAQET_BIN}"
    except Exception as exc:
        return False, f"Failed to download Paqet ({url}): {exc}"


class PaqetConfig:
    """Configuration for a single Paqet raw-packet TCP/KCP tunnel."""

    DEFAULTS = {
        "name": "paqet1",
        "tunnel_type": "paqet",
        "role": "client",
        "interface": "",
        "local_ip": "",
        "router_mac": "",
        "server_addr": "",
        "port": 9999,
        "kcp_key": "",
        "kcp_mode": "fast",
        "kcp_block": "aes",
        "conn": 1,
        "mtu": 1350,
        "rcvwnd": None,
        "sndwnd": None,
        "nodelay": 1,
        "interval": 10,
        "resend": 2,
        "nocongestion": 1,
        "wdelay": False,
        "acknodelay": True,
        "local_flag": ["PA"],
        "remote_flag": ["PA"],
        "log_level": "info",
        "socks5_enabled": True,
        "socks5_listen": "127.0.0.1:1080",
        "socks5_username": "",
        "socks5_password": "",
        "forward_rules": [],
        "auto_iptables": True,
        "forwarded_ports": [],
        "port_protocols": {},
        "remote_forward_ip": "127.0.0.1",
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
        self._config["tunnel_type"] = "paqet"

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
        self._sync_forward_metadata()
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)
        with open(self._file_path, "w") as f:
            yaml.dump(self._config, f, default_flow_style=False)
        os.chmod(self._file_path, 0o600)

    def _sync_forward_metadata(self) -> None:
        """Keep forwarded_ports / port_protocols synced with client forward_rules."""
        rules = normalize_forward_rules(self._config.get("forward_rules"))
        self._config["forward_rules"] = rules
        ports: List[int] = []
        protos: Dict[int, str] = {}
        for r in rules:
            _, lport = _split_host_port(r["listen"], 0)
            if 1 <= lport <= 65535:
                if lport not in ports:
                    ports.append(lport)
                    protos[lport] = r["protocol"]
                elif protos.get(lport) != r["protocol"]:
                    protos[lport] = "both"
        self._config["forwarded_ports"] = ports
        self._config["port_protocols"] = protos

    def save(self) -> None:
        self._sync_forward_metadata()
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
        return str(self._config.get("name", self._name))

    @property
    def tunnel_type(self) -> str:
        return "paqet"

    @property
    def role(self) -> str:
        val = str(self._config.get("role", "client")).lower()
        return val if val in VALID_PAQET_ROLES else "client"

    @role.setter
    def role(self, value: str) -> None:
        val = str(value).lower()
        if val not in VALID_PAQET_ROLES:
            raise ValueError(f"role must be one of {VALID_PAQET_ROLES}")
        self._config["role"] = val
        self._save()

    @property
    def interface(self) -> str:
        return str(self._config.get("interface") or "").strip()

    @interface.setter
    def interface(self, value: str) -> None:
        self._config["interface"] = str(value).strip()
        self._save()

    @property
    def interface_name(self) -> str:
        """Unified interface display field used across monitoring/UI."""
        return self.interface or "raw-pcap"

    @property
    def local_ip(self) -> str:
        return str(self._config.get("local_ip") or "").strip()

    @local_ip.setter
    def local_ip(self, value: str) -> None:
        self._config["local_ip"] = str(value).strip()
        self._save()

    @property
    def router_mac(self) -> str:
        return str(self._config.get("router_mac") or "").strip().lower()

    @router_mac.setter
    def router_mac(self, value: str) -> None:
        self._config["router_mac"] = str(value).strip().lower()
        self._save()

    @property
    def server_addr(self) -> str:
        return str(self._config.get("server_addr") or "").strip()

    @server_addr.setter
    def server_addr(self, value: str) -> None:
        self._config["server_addr"] = str(value).strip()
        self._save()

    @property
    def remote_ip(self) -> str:
        host, _ = _split_host_port(self.server_addr, self.port)
        return host

    @property
    def remote_forward_ip(self) -> str:
        return str(self._config.get("remote_forward_ip") or "127.0.0.1")

    @property
    def port(self) -> int:
        return int(self._config.get("port", 9999))

    @port.setter
    def port(self, value: int) -> None:
        p = int(value)
        if not (1 <= p <= 65535):
            raise ValueError("Port must be between 1 and 65535")
        self._config["port"] = p
        self._save()

    @property
    def kcp_key(self) -> str:
        return str(self._config.get("kcp_key") or "")

    @kcp_key.setter
    def kcp_key(self, value: str) -> None:
        self._config["kcp_key"] = str(value).strip()
        self._save()

    @property
    def kcp_mode(self) -> str:
        val = str(self._config.get("kcp_mode", "fast")).lower()
        return val if val in VALID_KCP_MODES else "fast"

    @kcp_mode.setter
    def kcp_mode(self, value: str) -> None:
        val = str(value).lower()
        if val not in VALID_KCP_MODES:
            raise ValueError(f"kcp_mode must be one of {VALID_KCP_MODES}")
        self._config["kcp_mode"] = val
        self._save()

    @property
    def kcp_block(self) -> str:
        val = str(self._config.get("kcp_block", "aes")).lower()
        return val if val in VALID_KCP_BLOCKS else "aes"

    @kcp_block.setter
    def kcp_block(self, value: str) -> None:
        val = str(value).lower()
        if val not in VALID_KCP_BLOCKS:
            raise ValueError(f"kcp_block must be one of {VALID_KCP_BLOCKS}")
        self._config["kcp_block"] = val
        self._save()

    @property
    def conn(self) -> int:
        return max(1, min(256, int(self._config.get("conn", 1))))

    @conn.setter
    def conn(self, value: int) -> None:
        c = int(value)
        if not (1 <= c <= 256):
            raise ValueError("conn must be between 1 and 256")
        self._config["conn"] = c
        self._save()

    @property
    def mtu(self) -> int:
        return max(50, min(1500, int(self._config.get("mtu", 1350))))

    @mtu.setter
    def mtu(self, value: int) -> None:
        m = int(value)
        if not (50 <= m <= 1500):
            raise ValueError("mtu must be between 50 and 1500")
        self._config["mtu"] = m
        self._save()

    @property
    def local_flag(self) -> List[str]:
        return _normalize_flags(self._config.get("local_flag"), ["PA"])

    @property
    def remote_flag(self) -> List[str]:
        return _normalize_flags(self._config.get("remote_flag"), ["PA"])

    @property
    def log_level(self) -> str:
        val = str(self._config.get("log_level", "info")).lower()
        return val if val in VALID_LOG_LEVELS else "info"

    @property
    def socks5_enabled(self) -> bool:
        return bool(self._config.get("socks5_enabled", True))

    @property
    def socks5_listen(self) -> str:
        return str(self._config.get("socks5_listen") or "127.0.0.1:1080").strip()

    @property
    def socks5_username(self) -> str:
        return str(self._config.get("socks5_username") or "")

    @property
    def socks5_password(self) -> str:
        return str(self._config.get("socks5_password") or "")

    @property
    def forward_rules(self) -> List[Dict[str, str]]:
        return normalize_forward_rules(self._config.get("forward_rules"))

    @forward_rules.setter
    def forward_rules(self, value: List[Dict[str, str]]) -> None:
        self._config["forward_rules"] = normalize_forward_rules(value)
        self._save()

    @property
    def forwarded_ports(self) -> List[int]:
        return list(self._config.get("forwarded_ports") or [])

    @property
    def port_protocols(self) -> Dict[int, str]:
        raw = self._config.get("port_protocols") or {}
        return {int(k): str(v) for k, v in raw.items()}

    @property
    def auto_iptables(self) -> bool:
        return bool(self._config.get("auto_iptables", True))

    @property
    def runtime_config_path(self) -> Path:
        return PAQET_CONF_DIR / f"{self.name}.yaml"

    def get_iptables_comment(self) -> str:
        return f"vortexl2-paqet-{self.name}"

    def get_iptables_rules_text(self) -> str:
        cmds = build_server_iptables_commands(self.port, self.get_iptables_comment())
        return "\n".join(
            f"sudo iptables -t {c[0]} -A " + " ".join(c[1:])
            for c in cmds
        )

    def is_configured(self) -> bool:
        if not (self.interface and self.local_ip and self.router_mac and self.kcp_key):
            return False
        if self.role == "client":
            return bool(self.server_addr)
        return 1 <= self.port <= 65535

    def build_paqet_yaml(self) -> Dict[str, Any]:
        """Build official hanselime/paqet YAML config dict."""
        kcp_cfg: Dict[str, Any] = {
            "mode": self.kcp_mode,
            "block": self.kcp_block,
            "key": self.kcp_key,
            "mtu": self.mtu,
        }
        if self._config.get("rcvwnd"):
            kcp_cfg["rcvwnd"] = int(self._config["rcvwnd"])
        if self._config.get("sndwnd"):
            kcp_cfg["sndwnd"] = int(self._config["sndwnd"])
        if self.kcp_mode == "manual":
            kcp_cfg.update({
                "nodelay": int(self._config.get("nodelay", 1)),
                "interval": int(self._config.get("interval", 10)),
                "resend": int(self._config.get("resend", 2)),
                "nocongestion": int(self._config.get("nocongestion", 1)),
                "wdelay": bool(self._config.get("wdelay", False)),
                "acknodelay": bool(self._config.get("acknodelay", True)),
            })

        transport: Dict[str, Any] = {
            "protocol": "kcp",
            "conn": self.conn,
            "kcp": kcp_cfg,
        }

        if self.role == "server":
            listen_addr = f":{self.port}"
            local_addr = _format_host_port(self.local_ip, self.port)
            return {
                "role": "server",
                "log": {"level": self.log_level},
                "listen": {"addr": listen_addr},
                "network": {
                    "interface": self.interface,
                    "ipv4": {
                        "addr": local_addr,
                        "router_mac": self.router_mac,
                    },
                    "tcp": {
                        "local_flag": self.local_flag,
                    },
                },
                "transport": transport,
            }

        # Client role
        server_host, server_port = _split_host_port(self.server_addr, self.port)
        server_endpoint = _format_host_port(server_host, server_port) if server_host else f":{self.port}"
        doc: Dict[str, Any] = {
            "role": "client",
            "log": {"level": self.log_level},
        }
        if self.socks5_enabled and self.socks5_listen:
            s5_entry: Dict[str, Any] = {"listen": self.socks5_listen}
            if self.socks5_username:
                s5_entry["username"] = self.socks5_username
            if self.socks5_password:
                s5_entry["password"] = self.socks5_password
            doc["socks5"] = [s5_entry]

        fwd_rules = self.forward_rules
        if fwd_rules:
            doc["forward"] = fwd_rules

        doc["network"] = {
            "interface": self.interface,
            "ipv4": {
                "addr": _format_host_port(self.local_ip, 0),
                "router_mac": self.router_mac,
            },
            "tcp": {
                "local_flag": self.local_flag,
                "remote_flag": self.remote_flag,
            },
        }
        doc["server"] = {"addr": server_endpoint}
        doc["transport"] = transport
        return doc

    def render_paqet_yaml(self) -> str:
        return yaml.safe_dump(self.build_paqet_yaml(), sort_keys=False)

    def get_command_args(self) -> List[str]:
        return [str(PAQET_BIN), "run", "-c", str(self.runtime_config_path)]

    def get_command_string(self) -> str:
        return " ".join(shlex.quote(arg) for arg in self.get_command_args())

    def to_dict(self) -> Dict[str, Any]:
        data = copy.deepcopy(self._config)
        data["interface_name"] = self.interface_name
        data["config_path"] = str(self.runtime_config_path)
        data["iptables_rules"] = self.get_iptables_rules_text() if self.role == "server" else ""
        data["remote_ip"] = self.remote_ip
        return data


class PaqetManager:
    """Manages Paqet tunnel lifecycle, config rendering, iptables rules, and systemd."""

    def __init__(self, config: PaqetConfig):
        self.config = config
        self._service_name = f"vortexl2-paqet-{config.name}"

    def _run_command(self, cmd: List[str], timeout: int = 30) -> Tuple[bool, str, str]:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return result.returncode == 0, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return False, "", "Command timed out"
        except Exception as exc:
            return False, "", str(exc)

    def check_paqet_installed(self) -> bool:
        return PAQET_BIN.exists() and os.access(PAQET_BIN, os.X_OK)

    def get_paqet_version(self) -> Optional[str]:
        if not self.check_paqet_installed():
            return None
        ok, out, err = self._run_command([str(PAQET_BIN), "version"], timeout=5)
        text = (out or err or "").strip()
        return text.splitlines()[0].strip() if ok and text else None

    def write_paqet_config(self) -> Tuple[bool, str]:
        try:
            PAQET_CONF_DIR.mkdir(parents=True, exist_ok=True)
            cfg_path = self.config.runtime_config_path
            cfg_path.write_text(self.config.render_paqet_yaml(), encoding="utf-8")
            os.chmod(cfg_path, 0o600)
            return True, f"Paqet config written: {cfg_path}"
        except Exception as exc:
            return False, f"Failed to write Paqet config: {exc}"

    def _create_service_file(self) -> Tuple[bool, str]:
        cmd = self.config.get_command_string()
        service_content = f"""[Unit]
Description=VortexL2 Paqet Tunnel - {self.config.name} ({self.config.role})
After=network.target network-online.target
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
            service_path.write_text(service_content, encoding="utf-8")
            self._run_command(["systemctl", "daemon-reload"])
            return True, f"Service file created: {self._service_name}"
        except Exception as exc:
            return False, f"Failed to create service: {exc}"

    def _manage_firewall(self, allow: bool) -> None:
        """Apply/remove server iptables raw NOTRACK + mangle RST DROP rules and UFW port."""
        if self.config.role != "server":
            return
        port = int(self.config.port)
        comment = self.config.get_iptables_comment()

        if self.config.auto_iptables and shutil.which("iptables"):
            for spec in build_server_iptables_commands(port, comment):
                table, chain, *rule_args = spec
                check_cmd = ["iptables", "-t", table, "-C", chain, *rule_args]
                if allow:
                    ok_chk, _, _ = self._run_command(check_cmd, timeout=5)
                    if not ok_chk:
                        self._run_command(["iptables", "-t", table, "-I", chain, "1", *rule_args], timeout=5)
                else:
                    for _ in range(5):
                        ok_chk, _, _ = self._run_command(check_cmd, timeout=5)
                        if not ok_chk:
                            break
                        ok_del, _, _ = self._run_command(["iptables", "-t", table, "-D", chain, *rule_args], timeout=5)
                        if not ok_del:
                            break

        if shutil.which("ufw"):
            ok_ufw, out_ufw, _ = self._run_command(["ufw", "status"], timeout=5)
            if ok_ufw and "Status: active" in out_ufw:
                cmd = ["ufw", "allow", f"{port}/tcp"] if allow else ["ufw", "delete", "allow", f"{port}/tcp"]
                self._run_command(cmd, timeout=5)

    def start_tunnel(self) -> Tuple[bool, str]:
        if not self.check_paqet_installed():
            return False, "Paqet binary not found at /usr/local/bin/paqet (install it from System or run installer)"

        if not self.config.is_configured():
            return False, "Paqet tunnel not fully configured (missing interface, local IP, router MAC, KCP key, or server address)"

        ok, msg = self.write_paqet_config()
        if not ok:
            return False, msg

        self._manage_firewall(allow=True)

        ok, msg = self._create_service_file()
        if not ok:
            return False, msg

        self._run_command(["systemctl", "enable", self._service_name])
        ok, _, stderr = self._run_command(["systemctl", "start", self._service_name])
        if not ok:
            return False, f"Failed to start Paqet tunnel: {stderr}"

        return True, f"Paqet tunnel '{self.config.name}' ({self.config.role}) started"

    def stop_tunnel(self) -> Tuple[bool, str]:
        self._run_command(["systemctl", "stop", self._service_name])
        self._run_command(["systemctl", "disable", self._service_name])
        return True, f"Paqet tunnel '{self.config.name}' stopped"

    def restart_tunnel(self) -> Tuple[bool, str]:
        ok, msg = self.write_paqet_config()
        if not ok:
            return False, msg
        self._manage_firewall(allow=True)
        self._create_service_file()
        ok, _, stderr = self._run_command(["systemctl", "restart", self._service_name])
        if not ok:
            return False, f"Failed to restart Paqet tunnel: {stderr}"
        return True, f"Paqet tunnel '{self.config.name}' restarted"

    def get_status(self) -> Tuple[bool, str]:
        ok, stdout, _ = self._run_command(["systemctl", "is-active", self._service_name], timeout=5)
        if ok and stdout.strip() == "active":
            return True, "Running"
        return False, "Stopped"

    def ping_test(self) -> Tuple[bool, str]:
        """Run `paqet ping -c <config>` for client tunnels to verify raw-packet connectivity."""
        if not self.check_paqet_installed():
            return False, "Paqet binary is not installed"
        if self.config.role != "client":
            return False, "Paqet ping is only supported for client role tunnels"
        if not self.config.runtime_config_path.exists():
            ok, msg = self.write_paqet_config()
            if not ok:
                return False, msg
        ok, out, err = self._run_command([str(PAQET_BIN), "ping", "-c", str(self.config.runtime_config_path)], timeout=12)
        text = (out or err or "").strip()
        return ok, text or ("Pong received" if ok else "Ping failed")

    def full_setup(self) -> Tuple[bool, str]:
        return self.start_tunnel()

    def full_teardown(self) -> Tuple[bool, str]:
        self.stop_tunnel()
        self._manage_firewall(allow=False)

        service_path = Path(f"/etc/systemd/system/{self._service_name}.service")
        if service_path.exists():
            service_path.unlink()
            self._run_command(["systemctl", "daemon-reload"])

        cfg_path = self.config.runtime_config_path
        if cfg_path.exists():
            cfg_path.unlink()

        return True, f"Paqet tunnel '{self.config.name}' removed"


class PaqetConfigManager:
    """Manages multiple Paqet tunnel configurations."""

    def __init__(self):
        TUNNELS_DIR.mkdir(parents=True, exist_ok=True)

    def list_tunnels(self) -> List[str]:
        if not TUNNELS_DIR.exists():
            return []
        tunnels = []
        for f in TUNNELS_DIR.glob("*.yaml"):
            try:
                with open(f, "r") as fh:
                    data = yaml.safe_load(fh) or {}
                if data.get("tunnel_type") == "paqet":
                    tunnels.append(f.stem)
            except Exception:
                pass
        return sorted(tunnels)

    def get_tunnel(self, name: str) -> Optional[PaqetConfig]:
        validate_tunnel_name(name)
        file_path = TUNNELS_DIR / f"{name}.yaml"
        if not file_path.exists():
            return None
        try:
            with open(file_path, "r") as f:
                data = yaml.safe_load(f) or {}
            if data.get("tunnel_type") == "paqet":
                return PaqetConfig(name)
        except Exception:
            return None
        return None

    def get_all_tunnels(self) -> List[PaqetConfig]:
        return [PaqetConfig(name) for name in self.list_tunnels()]

    def create_tunnel(self, name: str, role: str = "client") -> PaqetConfig:
        validate_tunnel_name(name)
        role_clean = role.lower() if role.lower() in VALID_PAQET_ROLES else "client"
        existing = self.get_all_tunnels()
        used_ports = {t.port for t in existing}
        used_s5_ports = set()
        for t in existing:
            _, sp = _split_host_port(t.socks5_listen, 0)
            if sp:
                used_s5_ports.add(sp)

        port = 9999
        while port in used_ports:
            port += 1

        s5_port = 1080
        while s5_port in used_s5_ports:
            s5_port += 1

        cfg = PaqetConfig(name, auto_save=False)
        cfg._config["role"] = role_clean
        cfg._config["port"] = port
        cfg._config["kcp_key"] = generate_paqet_secret()
        cfg._config["socks5_listen"] = f"127.0.0.1:{s5_port}"
        return cfg

    def delete_tunnel(self, name: str) -> bool:
        cfg = self.get_tunnel(name)
        if cfg:
            PaqetManager(cfg).full_teardown()
            return cfg.delete()
        return False

    def tunnel_exists(self, name: str) -> bool:
        validate_tunnel_name(name)
        return (TUNNELS_DIR / f"{name}.yaml").exists()
