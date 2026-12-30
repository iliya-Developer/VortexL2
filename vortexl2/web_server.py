#!/usr/bin/env python3
"""
VortexL2 Web Panel Backend (FastAPI)

Provides authenticated REST API and serves the static Liquid Glass Web UI
for managing L2TPv3 & EasyTier tunnels, TCP/UDP port forwards, DNS, cron,
watchdog, TCP optimization, and live telemetry.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from vortexl2 import __version__
from vortexl2.config import (
    CONFIG_DIR,
    ConfigManager,
    GlobalConfig,
    TunnelConfig,
    validate_tunnel_name,
)
from vortexl2.cron_manager import (
    add_auto_restart_cron,
    add_easytier_cron,
    get_auto_restart_status,
    get_easytier_cron_status,
    remove_auto_restart_cron,
    remove_easytier_cron,
)
from vortexl2.dns_manager import (
    RAW_DNS_LIST,
    apply_dns,
    get_current_system_dns,
    get_dns_config,
    get_dns_cron_status,
    normalize_dns_list,
    remove_dns_cron,
    save_dns_config,
    score_dns,
    set_check_interval,
)
from vortexl2.easytier_manager import (
    EasyTierConfig,
    EasyTierConfigManager,
    EasyTierManager,
    VALID_EASYTIER_PROTOCOLS,
)
from vortexl2.paqet_manager import (
    PaqetConfig,
    PaqetConfigManager,
    PaqetManager,
    VALID_KCP_BLOCKS,
    VALID_KCP_MODES,
    VALID_PAQET_ROLES,
    detect_network_info,
    download_paqet_binary,
    generate_paqet_secret,
    get_paqet_arch,
    is_valid_mac,
    normalize_forward_rules,
)
from vortexl2.forward import get_forward_manager, get_forward_mode, set_forward_mode
from vortexl2.live_monitor import collect_live_snapshot
from vortexl2.network_check import check_subnet_conflict, suggest_free_subnets
from vortexl2.tcp_optimizer import setup_tcp_optimization
from vortexl2.tunnel import TunnelManager
from vortexl2.tunnel_tester import (
    DEFAULT_PROBE_PORT,
    DEFAULT_PROBE_TOKEN,
    get_probe_server_status,
    run_hole_punch_probe,
    run_tunnel_benchmark,
    run_tunnel_test,
    start_probe_server,
    stop_probe_server,
)
from vortexl2.ui import get_local_ip, is_valid_ip, is_valid_ip_or_cidr

WEB_CONFIG_FILE = CONFIG_DIR / "web_config.yaml"
STATIC_DIR = Path(__file__).resolve().parent / "web_static"
SYSTEMD_WEB_UNIT = Path("/etc/systemd/system/vortexl2-web.service")
DEFAULT_WEB_HOST = "0.0.0.0"
DEFAULT_WEB_PORT = 8080
SESSION_COOKIE = "vortexl2_session"
SESSION_TTL_SEC = 86400 * 7  # 7 days


# ============================================
# AUTH & CONFIG HELPERS
# ============================================

def _hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}:{dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(":", 1)
        candidate = _hash_password(password, salt_hex)
        return hmac.compare_digest(candidate, f"{salt_hex}:{dk_hex}")
    except Exception:
        return False


def ensure_web_config(initial_password: Optional[str] = None) -> Dict[str, Any]:
    """Load or initialize /etc/vortexl2/web_config.yaml securely."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if WEB_CONFIG_FILE.exists():
        try:
            data = yaml.safe_load(WEB_CONFIG_FILE.read_text()) or {}
            if data.get("password_hash") and data.get("secret_key"):
                if initial_password:
                    data["password_hash"] = _hash_password(initial_password)
                    WEB_CONFIG_FILE.write_text(yaml.safe_dump(data, default_flow_style=False))
                    os.chmod(WEB_CONFIG_FILE, 0o600)
                return data
        except Exception:
            pass

    generated_pw = initial_password or os.environ.get("VORTEXL2_WEB_PASSWORD") or secrets.token_urlsafe(10)
    data = {
        "username": "admin",
        "password_hash": _hash_password(generated_pw),
        "secret_key": secrets.token_hex(32),
        "initial_password_hint": generated_pw if not initial_password else None,
    }
    WEB_CONFIG_FILE.write_text(yaml.safe_dump(data, default_flow_style=False))
    os.chmod(WEB_CONFIG_FILE, 0o600)
    if not initial_password:
        print(f"[VortexL2 Web] Generated initial admin password: {generated_pw}")
    return data


def save_web_config(cfg: Dict[str, Any]) -> None:
    """Persist web_config.yaml securely."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    WEB_CONFIG_FILE.write_text(yaml.safe_dump(cfg, default_flow_style=False))
    os.chmod(WEB_CONFIG_FILE, 0o600)


def get_web_port(cfg: Optional[Dict[str, Any]] = None) -> int:
    """Return configured web panel port (default 8080)."""
    data = cfg if cfg is not None else ensure_web_config()
    try:
        port = int(data.get("web_port", DEFAULT_WEB_PORT))
        if 1 <= port <= 65535:
            return port
    except (TypeError, ValueError):
        pass
    return DEFAULT_WEB_PORT


def get_web_host(cfg: Optional[Dict[str, Any]] = None) -> str:
    """Return configured web panel bind host (default 0.0.0.0)."""
    data = cfg if cfg is not None else ensure_web_config()
    host = str(data.get("web_host") or DEFAULT_WEB_HOST).strip()
    return host or DEFAULT_WEB_HOST


def _sync_web_systemd_unit() -> bool:
    """Ensure /etc/systemd/system/vortexl2-web.service reads port from web_config.yaml."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False
    if not SYSTEMD_WEB_UNIT.parent.exists():
        return False
    repo_root = Path(__file__).resolve().parent.parent
    svc_src = repo_root / "systemd" / "vortexl2-web.service"
    if not svc_src.exists():
        return False
    needs_update = not SYSTEMD_WEB_UNIT.exists()
    if not needs_update:
        try:
            current_txt = SYSTEMD_WEB_UNIT.read_text()
            if "--port " in current_txt:
                needs_update = True
        except Exception:
            needs_update = True
    if needs_update:
        shutil.copy2(svc_src, SYSTEMD_WEB_UNIT)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        return True
    return False


def _allow_ufw_tcp_port(port: int) -> Optional[str]:
    """If UFW is active and running as root, allow TCP port for the web panel."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return None
    ufw_bin = shutil.which("ufw")
    if not ufw_bin:
        return None
    try:
        st = subprocess.run([ufw_bin, "status"], capture_output=True, text=True, timeout=4)
        if st.returncode != 0 or "Status: active" not in (st.stdout or ""):
            return None
        subprocess.run([ufw_bin, "allow", f"{port}/tcp"], capture_output=True, timeout=4)
        return f"UFW rule added for TCP {port}"
    except Exception:
        return None


def _check_tcp_port_available(host: str, port: int) -> tuple[bool, Optional[str]]:
    """Verify a TCP port can be bound on the target host."""
    bind_host = host if host and host != "0.0.0.0" else "0.0.0.0"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind_host, int(port)))
        return True, None
    except OSError as exc:
        return False, str(exc)
    finally:
        sock.close()


def set_web_port(
    new_port: int,
    host: Optional[str] = None,
    restart_mode: str = "none",
) -> tuple[bool, str, Dict[str, Any]]:
    """Validate, persist, and optionally apply a new web panel port."""
    try:
        port_int = int(new_port)
    except (TypeError, ValueError):
        return False, "Port must be an integer between 1 and 65535", {}
    if not (1 <= port_int <= 65535):
        return False, "Port must be between 1 and 65535", {}

    cfg = ensure_web_config()
    current_port = get_web_port(cfg)
    bind_host = (host.strip() if host else get_web_host(cfg)) or DEFAULT_WEB_HOST

    probe_st = get_probe_server_status()
    if probe_st.get("running") and int(probe_st.get("port", 0)) == port_int:
        return False, f"Port {port_int} is currently in use by the Probe Listener", {}

    if port_int != current_port:
        avail, err = _check_tcp_port_available(bind_host, port_int)
        if not avail:
            return False, f"Port {port_int} is unavailable: {err}", {}

    cfg["web_port"] = port_int
    cfg["web_host"] = bind_host
    save_web_config(cfg)

    _sync_web_systemd_unit()
    ufw_note = _allow_ufw_tcp_port(port_int)

    service_active = _service_state("vortexl2-web.service") == "active"
    restarting = False

    if port_int == current_port and host is None:
        msg = f"Web panel is already configured on port {port_int}"
    elif service_active and restart_mode == "async":
        subprocess.Popen(
            ["sh", "-c", "sleep 0.6 && systemctl --no-block restart vortexl2-web.service"],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        restarting = True
        msg = f"Web panel port changed to {port_int}. Restarting service..."
    elif service_active and restart_mode == "sync":
        res = subprocess.run(
            ["systemctl", "restart", "vortexl2-web.service"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode != 0:
            err_txt = (res.stderr or res.stdout or "systemctl restart failed").strip()
            return False, f"Port saved as {port_int}, but service restart failed: {err_txt}", {
                "port": port_int,
                "host": bind_host,
                "service_active": service_active,
                "restarting": False,
            }
        msg = f"Web panel port changed to {port_int} and service restarted."
    else:
        msg = f"Web panel port saved as {port_int}."
        if not service_active:
            msg += " Restart 'sudo vortexl2 web' (or start vortexl2-web.service) to apply."

    if ufw_note:
        msg = f"{msg} ({ufw_note})"

    return True, msg, {
        "port": port_int,
        "host": bind_host,
        "service_active": service_active,
        "restarting": restarting,
        "ufw_note": ufw_note,
    }


def _sign_token(username: str, secret_key: str) -> str:
    payload = json.dumps({"u": username, "exp": int(time.time()) + SESSION_TTL_SEC}).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(secret_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_token(token: str, secret_key: str) -> Optional[str]:
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(secret_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return str(data.get("u", "admin"))
    except Exception:
        return None


def _extract_token(request: Request) -> Optional[str]:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return request.cookies.get(SESSION_COOKIE)


def require_auth(request: Request) -> str:
    cfg = ensure_web_config()
    token = _extract_token(request)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    user = _verify_token(token, cfg["secret_key"])
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")
    return user


# ============================================
# PYDANTIC SCHEMAS
# ============================================

class LoginRequest(BaseModel):
    username: str = "admin"
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=4, max_length=128)


class SwitchForwardModeRequest(BaseModel):
    forward_mode: str


class L2TPCreateRequest(BaseModel):
    name: str
    side: str = "IRAN"
    local_ip: str
    remote_ip: str
    interface_ip: str
    remote_forward_ip: str
    encap_type: str = "ip"
    udp_port: int = 55555
    tunnel_id: int = 1000
    peer_tunnel_id: int = 2000
    session_id: int = 10
    peer_session_id: int = 20


class L2TPUpdateRequest(BaseModel):
    local_ip: str
    remote_ip: str
    interface_ip: str
    remote_forward_ip: str
    encap_type: str = "ip"
    udp_port: int = 55555
    tunnel_id: int
    peer_tunnel_id: int
    session_id: int
    peer_session_id: int


class EasyTierCreateRequest(BaseModel):
    name: str
    side: str = "IRAN"
    local_ip: str
    peer_ip: str = ""
    port: int = 2070
    protocol: str = "tcp"
    network_secret: str = "vortexl2"
    hostname: Optional[str] = None
    remote_forward_ip: str
    disable_encryption: bool = False
    latency_first: bool = False
    mtu: Optional[int] = None
    backup_peers: List[str] = Field(default_factory=list)
    external_node: Optional[str] = None


class EasyTierUpdateRequest(BaseModel):
    local_ip: str
    peer_ip: str = ""
    port: int = 2070
    protocol: str = "tcp"
    network_secret: str = "vortexl2"
    hostname: str
    remote_forward_ip: str
    disable_encryption: bool = False
    latency_first: bool = False
    mtu: Optional[int] = None
    backup_peers: List[str] = Field(default_factory=list)
    external_node: Optional[str] = None


class PaqetForwardRule(BaseModel):
    listen: str
    target: str
    protocol: str = "tcp"


class PaqetCreateRequest(BaseModel):
    name: str
    role: str = "client"  # "client" | "server"
    interface: str
    local_ip: str
    router_mac: str
    port: int = Field(default=9999, ge=1, le=65535)
    server_addr: str = ""
    kcp_key: str = ""
    kcp_mode: str = "fast"
    kcp_block: str = "aes"
    conn: int = Field(default=1, ge=1, le=256)
    mtu: int = Field(default=1350, ge=50, le=1500)
    rcvwnd: Optional[int] = None
    sndwnd: Optional[int] = None
    nodelay: int = 1
    interval: int = 10
    resend: int = 2
    nocongestion: int = 1
    wdelay: bool = False
    acknodelay: bool = True
    local_flag: List[str] = Field(default_factory=lambda: ["PA"])
    remote_flag: List[str] = Field(default_factory=lambda: ["PA"])
    log_level: str = "info"
    socks5_enabled: bool = True
    socks5_listen: str = "127.0.0.1:1080"
    socks5_username: str = ""
    socks5_password: str = ""
    forward_rules: List[PaqetForwardRule] = Field(default_factory=list)
    auto_iptables: bool = True


class PaqetUpdateRequest(BaseModel):
    role: str = "client"
    interface: str
    local_ip: str
    router_mac: str
    port: int = Field(default=9999, ge=1, le=65535)
    server_addr: str = ""
    kcp_key: str = ""
    kcp_mode: str = "fast"
    kcp_block: str = "aes"
    conn: int = Field(default=1, ge=1, le=256)
    mtu: int = Field(default=1350, ge=50, le=1500)
    rcvwnd: Optional[int] = None
    sndwnd: Optional[int] = None
    nodelay: int = 1
    interval: int = 10
    resend: int = 2
    nocongestion: int = 1
    wdelay: bool = False
    acknodelay: bool = True
    local_flag: List[str] = Field(default_factory=lambda: ["PA"])
    remote_flag: List[str] = Field(default_factory=lambda: ["PA"])
    log_level: str = "info"
    socks5_enabled: bool = True
    socks5_listen: str = "127.0.0.1:1080"
    socks5_username: str = ""
    socks5_password: str = ""
    forward_rules: List[PaqetForwardRule] = Field(default_factory=list)
    auto_iptables: bool = True


class AddForwardsRequest(BaseModel):
    tunnel_name: str
    ports: str
    protocol: str = "tcp"


class RemoveForwardsRequest(BaseModel):
    tunnel_name: str
    ports: str


class CronRequest(BaseModel):
    target: str  # "forward" | "easytier" | "dns"
    enabled: bool
    interval: int = 60  # minutes for forward/easytier, hours for dns


class WatchdogActionRequest(BaseModel):
    action: str  # "start" | "stop" | "restart"


class ProbeListenerRequest(BaseModel):
    action: str  # "start" | "stop"
    port: int = Field(default=DEFAULT_PROBE_PORT, ge=1, le=65535)
    token: str = DEFAULT_PROBE_TOKEN


class TunnelTestRequest(BaseModel):
    target_ip: str
    port: int = Field(default=DEFAULT_PROBE_PORT, ge=1, le=65535)
    token: str = DEFAULT_PROBE_TOKEN
    count: int = Field(default=5, ge=2, le=1000)
    speed_test: bool = True


class HolePunchRequest(BaseModel):
    target_ip: str
    port: int = Field(default=DEFAULT_PROBE_PORT, ge=1, le=65535)
    token: str = DEFAULT_PROBE_TOKEN
    duration_sec: float = Field(default=3.0, ge=0.4, le=10.0)


class TunnelBenchmarkRequest(BaseModel):
    tunnel_type: str
    tunnel_name: str
    port: int = Field(default=DEFAULT_PROBE_PORT, ge=1, le=65535)
    token: str = DEFAULT_PROBE_TOKEN
    count: int = Field(default=10, ge=2, le=1000)
    speed_test: bool = True
    target_override: Optional[str] = None


class WebPortRequest(BaseModel):
    port: int = Field(ge=1, le=65535)


# ============================================
# FASTAPI APP & TELEMETRY STATE
# ============================================

app = FastAPI(title="VortexL2 Web Panel", version=__version__)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_prev_samples: Dict[str, Any] = {}
_prev_cpu_times: Optional[tuple[int, int]] = None


def _collect_host_metrics() -> Dict[str, Any]:
    """Collect lightweight Linux host CPU, memory, disk, uptime, and load metrics."""
    global _prev_cpu_times

    cpu_cores = os.cpu_count() or 1
    cpu_percent = 0.0
    try:
        stat_line = Path("/proc/stat").read_text().splitlines()[0]
        parts = [int(x) for x in stat_line.split()[1:9]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        total = sum(parts)
        if _prev_cpu_times is not None:
            prev_idle, prev_total = _prev_cpu_times
            dt_total = total - prev_total
            dt_idle = idle - prev_idle
            if dt_total > 0:
                cpu_percent = round(max(0.0, min(100.0, (1.0 - dt_idle / dt_total) * 100.0)), 1)
        else:
            load1 = os.getloadavg()[0]
            cpu_percent = round(max(0.0, min(100.0, (load1 / cpu_cores) * 100.0)), 1)
        _prev_cpu_times = (idle, total)
    except Exception:
        cpu_percent = 0.0

    mem_total = 0
    mem_used = 0
    mem_percent = 0.0
    try:
        meminfo: Dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                num = v.strip().split()[0]
                if num.isdigit():
                    meminfo[k] = int(num) * 1024
        mem_total = meminfo.get("MemTotal", 0)
        mem_avail = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        mem_used = max(0, mem_total - mem_avail)
        if mem_total > 0:
            mem_percent = round((mem_used / mem_total) * 100.0, 1)
    except Exception:
        pass

    disk_total = 0
    disk_used = 0
    disk_percent = 0.0
    try:
        st = os.statvfs("/")
        disk_total = st.f_blocks * st.f_frsize
        disk_free = st.f_bavail * st.f_frsize
        disk_used = max(0, disk_total - disk_free)
        if disk_total > 0:
            disk_percent = round((disk_used / disk_total) * 100.0, 1)
    except Exception:
        pass

    uptime_seconds = 0
    try:
        uptime_seconds = int(float(Path("/proc/uptime").read_text().split()[0]))
    except Exception:
        pass

    load_avg = "0.00 · 0.00 · 0.00"
    try:
        l1, l5, l15 = os.getloadavg()
        load_avg = f"{l1:.2f} · {l5:.2f} · {l15:.2f}"
    except Exception:
        pass

    return {
        "hostname": socket.gethostname(),
        "cpu_percent": cpu_percent,
        "cpu_cores": cpu_cores,
        "mem_percent": mem_percent,
        "mem_used_bytes": mem_used,
        "mem_total_bytes": mem_total,
        "disk_percent": disk_percent,
        "disk_used_bytes": disk_used,
        "disk_total_bytes": disk_total,
        "uptime_seconds": uptime_seconds,
        "load_avg": load_avg,
    }


def _service_state(unit: str) -> str:
    try:
        res = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=3)
        return res.stdout.strip() or "inactive"
    except Exception:
        return "unknown"


def _restart_forward_daemon_sync() -> None:
    if get_forward_mode() == "haproxy":
        subprocess.run(["systemctl", "start", "haproxy"], capture_output=True, timeout=10)
    subprocess.run(["systemctl", "restart", "vortexl2-forward-daemon"], capture_output=True, timeout=15)


def _stop_forward_engine_sync(mode: str) -> None:
    if mode == "haproxy":
        subprocess.run(["systemctl", "stop", "haproxy"], capture_output=True, timeout=10)
    elif mode == "socat":
        from vortexl2.socat_manager import stop_all_socat
        stop_all_socat()
    elif mode == "nftables":
        from vortexl2.nft_manager import stop_all_nftables
        stop_all_nftables()


# ============================================
# AUTH ROUTES
# ============================================

@app.get("/api/health")
def api_health():
    return {"ok": True, "version": __version__}


@app.get("/api/auth/me")
def api_auth_me(request: Request):
    cfg = ensure_web_config()
    token = _extract_token(request)
    user = _verify_token(token, cfg["secret_key"]) if token else None
    return {"authenticated": bool(user), "username": user}


@app.post("/api/auth/login")
def api_auth_login(body: LoginRequest, response: Response):
    cfg = ensure_web_config()
    if body.username != cfg.get("username", "admin") or not _verify_password(body.password, cfg["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    token = _sign_token(body.username, cfg["secret_key"])
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_TTL_SEC,
        path="/",
    )
    return {"ok": True, "username": body.username, "token": token}


@app.post("/api/auth/logout")
def api_auth_logout(response: Response):
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.post("/api/auth/password")
def api_change_password(body: ChangePasswordRequest, user: str = Depends(require_auth)):
    cfg = ensure_web_config()
    if not _verify_password(body.current_password, cfg["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    cfg["password_hash"] = _hash_password(body.new_password)
    cfg.pop("initial_password_hint", None)
    WEB_CONFIG_FILE.write_text(yaml.safe_dump(cfg, default_flow_style=False))
    os.chmod(WEB_CONFIG_FILE, 0o600)
    return {"ok": True, "message": "Password updated"}


# ============================================
# OVERVIEW & LIVE TELEMETRY
# ============================================

@app.get("/api/overview")
async def api_overview(user: str = Depends(require_auth)):
    global _prev_samples

    def _collect():
        global _prev_samples
        snap, new_samples = collect_live_snapshot(_prev_samples)
        _prev_samples = new_samples
        snap["version"] = __version__
        snap["web_port"] = get_web_port()
        snap["local_public_ip"] = get_local_ip()
        snap["host"] = _collect_host_metrics()
        et_tunnels = EasyTierConfigManager().get_all_tunnels()
        et_active = any(EasyTierManager(cfg).get_status()[0] for cfg in et_tunnels) if et_tunnels else False
        pq_tunnels = PaqetConfigManager().get_all_tunnels()
        pq_active = any(PaqetManager(cfg).get_status()[0] for cfg in pq_tunnels) if pq_tunnels else False
        snap["tunnel_counts"] = {
            "l2tpv3": len(ConfigManager().list_tunnels()),
            "easytier": len(et_tunnels),
            "paqet": len(pq_tunnels),
        }
        snap["services"] = {
            "tunnel": _service_state("vortexl2-tunnel.service"),
            "easytier": "active" if et_active else "inactive",
            "paqet": "active" if pq_active else "inactive",
            "forward_daemon": _service_state("vortexl2-forward-daemon.service"),
            "watchdog": _service_state("vortexl2-watchdog.service"),
            "haproxy": _service_state("haproxy.service"),
        }
        fwd_cron_on, fwd_cron_desc = get_auto_restart_status()
        et_cron_on, et_cron_desc = get_easytier_cron_status()
        dns_cron_on, dns_cron_desc = get_dns_cron_status()
        snap["cron"] = {
            "forward": {"enabled": fwd_cron_on, "schedule": fwd_cron_desc},
            "easytier": {"enabled": et_cron_on, "schedule": et_cron_desc},
            "dns": {"enabled": dns_cron_on, "schedule": dns_cron_desc},
        }
        return snap

    return await asyncio.to_thread(_collect)


@app.get("/api/network/defaults")
async def api_network_defaults(side: str = "IRAN", mode: Optional[str] = None, user: str = Depends(require_auth)):
    def _build():
        target_mode = (mode or "l2tpv3").lower().strip()
        detected_ip = get_local_ip() or ""
        free_subnets = suggest_free_subnets(count=4, prefix=30)
        cm = ConfigManager()
        em = EasyTierConfigManager()
        pm = PaqetConfigManager()
        idx = len(cm.list_tunnels()) + len(em.list_tunnels()) + len(pm.list_tunnels()) + 1
        name = f"tunnel{idx}"
        while cm.tunnel_exists(name):
            idx += 1
            name = f"tunnel{idx}"

        if target_mode == "paqet":
            role = "client" if side == "IRAN" else "server"
            cfg = pm.create_tunnel(f"paqet{idx}", role=role)
            net_info = detect_network_info()
            temp_mgr = PaqetManager(cfg)
            return {
                "mode": "paqet",
                "suggested_name": cfg.name,
                "role": role,
                "interface": net_info.get("interface", ""),
                "interfaces": net_info.get("interfaces", []),
                "local_ip": net_info.get("local_ip") or detected_ip,
                "gateway_ip": net_info.get("gateway_ip", ""),
                "router_mac": net_info.get("router_mac", ""),
                "port": cfg.port,
                "kcp_key": cfg.kcp_key,
                "kcp_mode": cfg.kcp_mode,
                "kcp_block": cfg.kcp_block,
                "conn": cfg.conn,
                "mtu": cfg.mtu,
                "socks5_listen": cfg.socks5_listen,
                "paqet_installed": temp_mgr.check_paqet_installed(),
                "detected_public_ip": detected_ip,
                "free_subnets": free_subnets,
            }
        elif target_mode == "easytier":
            cfg = em.create_tunnel(name)
            parts = cfg.local_ip.split(".")
            prefix = ".".join(parts[:3])
            local_ip = f"{prefix}.1" if side == "IRAN" else f"{prefix}.2"
            remote_fwd = f"{prefix}.2" if side == "IRAN" else f"{prefix}.1"
            return {
                "mode": "easytier",
                "suggested_name": name,
                "detected_public_ip": detected_ip,
                "local_ip": local_ip,
                "remote_forward_ip": remote_fwd,
                "port": cfg.port,
                "rpc_port": cfg.rpc_port,
                "protocol": cfg.protocol,
                "network_secret": cfg.network_secret,
                "hostname": f"{name}-{'iran' if side == 'IRAN' else 'kharej'}",
                "free_subnets": free_subnets,
            }
        else:
            cfg = cm.create_tunnel(name)
            iface_ip = cfg.interface_ip.split("/")[0]
            remote_fwd = cfg.remote_forward_ip
            if side == "KHAREJ":
                iface_ip, remote_fwd = remote_fwd, iface_ip
                tid, ptid = cfg.peer_tunnel_id, cfg.tunnel_id
                sid, psid = cfg.peer_session_id, cfg.session_id
            else:
                tid, ptid = cfg.tunnel_id, cfg.peer_tunnel_id
                sid, psid = cfg.session_id, cfg.peer_session_id
            return {
                "mode": "l2tpv3",
                "suggested_name": name,
                "detected_public_ip": detected_ip,
                "local_ip": detected_ip,
                "interface_ip": f"{iface_ip}/30",
                "remote_forward_ip": remote_fwd,
                "tunnel_id": tid,
                "peer_tunnel_id": ptid,
                "session_id": sid,
                "peer_session_id": psid,
                "encap_type": "ip",
                "udp_port": 55555,
                "free_subnets": free_subnets,
            }

    return await asyncio.to_thread(_build)


@app.get("/api/network/check-subnet")
async def api_check_subnet(cidr: str, exclude_iface: Optional[str] = None, user: str = Depends(require_auth)):
    def _check():
        conflict = check_subnet_conflict(cidr, exclude_ifaces={exclude_iface} if exclude_iface else None)
        return {
            "conflict": conflict,
            "free_subnets": suggest_free_subnets(count=3, prefix=30) if conflict else [],
        }

    return await asyncio.to_thread(_check)


# ============================================
# FORWARD MODE SWITCHING
# ============================================

@app.post("/api/mode/forward")
async def api_switch_forward_mode(body: SwitchForwardModeRequest, user: str = Depends(require_auth)):
    new_mode = body.forward_mode.lower().strip()
    if new_mode not in ("none", "haproxy", "socat", "nftables"):
        raise HTTPException(status_code=400, detail="Invalid forward mode")

    def _switch():
        current = get_forward_mode()
        _stop_forward_engine_sync(current)
        set_forward_mode(new_mode)
        if new_mode != "none":
            _restart_forward_daemon_sync()
        else:
            _stop_forward_engine_sync("haproxy")
            _stop_forward_engine_sync("socat")
            _stop_forward_engine_sync("nftables")
        return {"ok": True, "forward_mode": new_mode, "message": f"Forward mode set to {new_mode.upper()}"}

    return await asyncio.to_thread(_switch)


# ============================================
# L2TPv3 TUNNELS API
# ============================================

@app.get("/api/tunnels/l2tpv3")
async def api_list_l2tpv3(user: str = Depends(require_auth)):
    def _list():
        cm = ConfigManager()
        out = []
        for cfg in cm.get_all_tunnels():
            tm = TunnelManager(cfg)
            running = tm.check_tunnel_exists() and tm.check_session_exists()
            out.append({
                **cfg.to_dict(),
                "interface_name": cfg.interface_name,
                "running": running,
            })
        return {"tunnels": out}

    return await asyncio.to_thread(_list)


@app.post("/api/tunnels/l2tpv3")
async def api_create_l2tpv3(body: L2TPCreateRequest, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(body.name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    if not is_valid_ip(body.local_ip) or not is_valid_ip(body.remote_ip) or not is_valid_ip(body.remote_forward_ip):
        raise HTTPException(status_code=400, detail="Invalid IPv4 address")
    if not is_valid_ip_or_cidr(body.interface_ip):
        raise HTTPException(status_code=400, detail="Invalid interface IP/CIDR")
    if body.encap_type not in ("ip", "udp"):
        raise HTTPException(status_code=400, detail="encap_type must be 'ip' or 'udp'")

    def _create():
        cm = ConfigManager()
        if cm.tunnel_exists(name):
            raise HTTPException(status_code=409, detail=f"Tunnel '{name}' already exists")

        cfg = cm.create_tunnel(name)
        cfg.local_ip = body.local_ip.strip()
        cfg.remote_ip = body.remote_ip.strip()
        cfg.interface_ip = body.interface_ip.strip() if "/" in body.interface_ip else f"{body.interface_ip.strip()}/30"
        cfg.remote_forward_ip = body.remote_forward_ip.strip()
        cfg.encap_type = body.encap_type
        cfg.udp_port = body.udp_port
        cfg.tunnel_id = body.tunnel_id
        cfg.peer_tunnel_id = body.peer_tunnel_id
        cfg.session_id = body.session_id
        cfg.peer_session_id = body.peer_session_id

        tm = TunnelManager(cfg)
        tm.load_kernel_modules()
        ok, msg = tm.full_setup()
        if not ok:
            tm.full_teardown()
            raise HTTPException(status_code=500, detail=msg)
        cfg.save()
        return {"ok": True, "message": msg, "tunnel": cfg.to_dict()}

    return await asyncio.to_thread(_create)


@app.put("/api/tunnels/l2tpv3/{name}")
async def api_update_l2tpv3(name: str, body: L2TPUpdateRequest, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _update():
        cm = ConfigManager()
        cfg = cm.get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")

        cfg.local_ip = body.local_ip.strip()
        cfg.remote_ip = body.remote_ip.strip()
        cfg.interface_ip = body.interface_ip.strip() if "/" in body.interface_ip else f"{body.interface_ip.strip()}/30"
        cfg.remote_forward_ip = body.remote_forward_ip.strip()
        cfg.encap_type = body.encap_type
        cfg.udp_port = body.udp_port
        cfg.tunnel_id = body.tunnel_id
        cfg.peer_tunnel_id = body.peer_tunnel_id
        cfg.session_id = body.session_id
        cfg.peer_session_id = body.peer_session_id
        cfg.save()

        tm = TunnelManager(cfg)
        tm.full_teardown()
        ok, msg = tm.full_setup()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        if get_forward_mode() != "none" and cfg.forwarded_ports:
            _restart_forward_daemon_sync()
        return {"ok": True, "message": msg, "tunnel": cfg.to_dict()}

    return await asyncio.to_thread(_update)


@app.delete("/api/tunnels/l2tpv3/{name}")
async def api_delete_l2tpv3(name: str, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _delete():
        cm = ConfigManager()
        cfg = cm.get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")
        fwd = get_forward_manager(cfg)
        if cfg.forwarded_ports and fwd:
            for p in list(cfg.forwarded_ports):
                fwd.remove_forward(p)
        TunnelManager(cfg).full_teardown()
        cm.delete_tunnel(name)
        return {"ok": True, "message": f"Tunnel '{name}' deleted"}

    return await asyncio.to_thread(_delete)


@app.post("/api/tunnels/l2tpv3/{name}/restart")
async def api_restart_l2tpv3(name: str, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _restart():
        cfg = ConfigManager().get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")
        tm = TunnelManager(cfg)
        tm.full_teardown()
        ok, msg = tm.full_setup()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_restart)


# ============================================
# EASYTIER TUNNELS API
# ============================================

@app.get("/api/tunnels/easytier")
async def api_list_easytier(user: str = Depends(require_auth)):
    def _list():
        em = EasyTierConfigManager()
        out = []
        for cfg in em.get_all_tunnels():
            mgr = EasyTierManager(cfg)
            running, status_str = mgr.get_status()
            peers = mgr.get_peer_info() if running else []
            out.append({
                **cfg.to_dict(),
                "running": running,
                "status": status_str,
                "peers": peers,
            })
        return {"tunnels": out}

    return await asyncio.to_thread(_list)


@app.post("/api/tunnels/easytier")
async def api_create_easytier(body: EasyTierCreateRequest, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(body.name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    if body.protocol.lower() not in VALID_EASYTIER_PROTOCOLS:
        raise HTTPException(status_code=400, detail=f"Protocol must be one of {VALID_EASYTIER_PROTOCOLS}")

    def _create():
        em = EasyTierConfigManager()
        if em.tunnel_exists(name):
            raise HTTPException(status_code=409, detail=f"Tunnel '{name}' already exists")

        cfg = em.create_tunnel(name)
        peer_clean = body.peer_ip.strip()
        cfg._config["local_ip"] = body.local_ip.strip()
        cfg._config["peer_ip"] = peer_clean or None
        cfg._config["listener_only"] = not bool(peer_clean)
        cfg._config["port"] = body.port
        cfg._config["protocol"] = body.protocol.lower()
        cfg._config["network_secret"] = body.network_secret
        cfg._config["hostname"] = body.hostname or f"{name}-{'iran' if body.side == 'IRAN' else 'kharej'}"
        cfg._config["remote_forward_ip"] = body.remote_forward_ip.strip()
        cfg._config["disable_encryption"] = body.disable_encryption
        cfg._config["latency_first"] = body.latency_first
        cfg._config["mtu"] = body.mtu
        cfg._config["backup_peers"] = [p.strip() for p in body.backup_peers if p.strip()]
        cfg._config["external_node"] = body.external_node.strip() if body.external_node and body.external_node.strip() else None

        from vortexl2.main import _ensure_easytier_binaries
        if not _ensure_easytier_binaries():
            raise HTTPException(status_code=500, detail="EasyTier binaries not found for this architecture")

        mgr = EasyTierManager(cfg)
        ok, msg = mgr.start_tunnel()
        if not ok:
            mgr.full_teardown()
            raise HTTPException(status_code=500, detail=msg)
        cfg.save()
        return {"ok": True, "message": msg, "tunnel": cfg.to_dict()}

    return await asyncio.to_thread(_create)


@app.put("/api/tunnels/easytier/{name}")
async def api_update_easytier(name: str, body: EasyTierUpdateRequest, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _update():
        em = EasyTierConfigManager()
        cfg = em.get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")

        peer_clean = body.peer_ip.strip()
        cfg._config["local_ip"] = body.local_ip.strip()
        cfg._config["peer_ip"] = peer_clean or None
        cfg._config["listener_only"] = not bool(peer_clean)
        cfg._config["port"] = body.port
        cfg._config["protocol"] = body.protocol.lower()
        cfg._config["network_secret"] = body.network_secret
        cfg._config["hostname"] = body.hostname
        cfg._config["remote_forward_ip"] = body.remote_forward_ip.strip()
        cfg._config["disable_encryption"] = body.disable_encryption
        cfg._config["latency_first"] = body.latency_first
        cfg._config["mtu"] = body.mtu
        cfg._config["backup_peers"] = [p.strip() for p in body.backup_peers if p.strip()]
        cfg._config["external_node"] = body.external_node.strip() if body.external_node and body.external_node.strip() else None
        cfg.save()

        ok, msg = EasyTierManager(cfg).restart_tunnel()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        if get_forward_mode() != "none" and cfg.forwarded_ports:
            _restart_forward_daemon_sync()
        return {"ok": True, "message": msg, "tunnel": cfg.to_dict()}

    return await asyncio.to_thread(_update)


@app.delete("/api/tunnels/easytier/{name}")
async def api_delete_easytier(name: str, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _delete():
        em = EasyTierConfigManager()
        cfg = em.get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")
        fwd = get_forward_manager(cfg)
        if cfg.forwarded_ports and fwd:
            for p in list(cfg.forwarded_ports):
                fwd.remove_forward(p)
        EasyTierManager(cfg).full_teardown()
        em.delete_tunnel(name)
        return {"ok": True, "message": f"EasyTier tunnel '{name}' deleted"}

    return await asyncio.to_thread(_delete)


@app.post("/api/tunnels/easytier/{name}/restart")
async def api_restart_easytier(name: str, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _restart():
        cfg = EasyTierConfigManager().get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")
        ok, msg = EasyTierManager(cfg).restart_tunnel()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_restart)


# ============================================
# PAQET TUNNELS API
# ============================================

def _apply_paqet_fields(cfg: PaqetConfig, body: Any) -> None:
    role = body.role.lower().strip()
    if role not in VALID_PAQET_ROLES:
        raise HTTPException(status_code=400, detail=f"role must be one of {VALID_PAQET_ROLES}")
    kcp_mode = body.kcp_mode.lower().strip()
    if kcp_mode not in VALID_KCP_MODES:
        raise HTTPException(status_code=400, detail=f"kcp_mode must be one of {VALID_KCP_MODES}")
    kcp_block = body.kcp_block.lower().strip()
    if kcp_block not in VALID_KCP_BLOCKS:
        raise HTTPException(status_code=400, detail=f"kcp_block must be one of {VALID_KCP_BLOCKS}")
    if not body.interface.strip():
        raise HTTPException(status_code=400, detail="Network interface is required")
    if not is_valid_ip(body.local_ip.strip()):
        raise HTTPException(status_code=400, detail="Invalid local IPv4 address")
    if not is_valid_mac(body.router_mac.strip()):
        raise HTTPException(status_code=400, detail="Invalid router MAC address (expected aa:bb:cc:dd:ee:ff)")
    server_addr = body.server_addr.strip()
    if role == "client":
        if not server_addr:
            raise HTTPException(status_code=400, detail="server_addr is required for client role")
        if ":" not in server_addr:
            server_addr = f"{server_addr}:{body.port}"
    kcp_key = body.kcp_key.strip() or generate_paqet_secret()

    cfg._config["role"] = role
    cfg._config["interface"] = body.interface.strip()
    cfg._config["local_ip"] = body.local_ip.strip()
    cfg._config["router_mac"] = body.router_mac.strip().lower()
    cfg._config["port"] = int(body.port)
    cfg._config["server_addr"] = server_addr
    cfg._config["kcp_key"] = kcp_key
    cfg._config["kcp_mode"] = kcp_mode
    cfg._config["kcp_block"] = kcp_block
    cfg._config["conn"] = int(body.conn)
    cfg._config["mtu"] = int(body.mtu)
    cfg._config["rcvwnd"] = int(body.rcvwnd) if body.rcvwnd else None
    cfg._config["sndwnd"] = int(body.sndwnd) if body.sndwnd else None
    cfg._config["nodelay"] = int(body.nodelay)
    cfg._config["interval"] = int(body.interval)
    cfg._config["resend"] = int(body.resend)
    cfg._config["nocongestion"] = int(body.nocongestion)
    cfg._config["wdelay"] = bool(body.wdelay)
    cfg._config["acknodelay"] = bool(body.acknodelay)
    cfg._config["local_flag"] = [f.strip().upper() for f in (body.local_flag or ["PA"]) if f.strip()]
    cfg._config["remote_flag"] = [f.strip().upper() for f in (body.remote_flag or ["PA"]) if f.strip()]
    cfg._config["log_level"] = body.log_level.lower().strip() or "info"
    cfg._config["socks5_enabled"] = bool(body.socks5_enabled)
    cfg._config["socks5_listen"] = body.socks5_listen.strip() or "127.0.0.1:1080"
    cfg._config["socks5_username"] = body.socks5_username
    cfg._config["socks5_password"] = body.socks5_password
    cfg._config["forward_rules"] = normalize_forward_rules(
        [r.model_dump() if hasattr(r, "model_dump") else r.dict() for r in (body.forward_rules or [])]
    )
    cfg._config["auto_iptables"] = bool(body.auto_iptables)


@app.get("/api/paqet/status")
async def api_paqet_status(user: str = Depends(require_auth)):
    def _info():
        dummy = PaqetManager(PaqetConfig("status-check", auto_save=False))
        installed = dummy.check_paqet_installed()
        return {
            "installed": installed,
            "version": dummy.get_paqet_version() if installed else None,
            "arch": get_paqet_arch(),
        }

    return await asyncio.to_thread(_info)


@app.post("/api/paqet/install")
async def api_paqet_install(user: str = Depends(require_auth)):
    def _install():
        ok, msg = download_paqet_binary()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_install)


@app.get("/api/paqet/network-info")
async def api_paqet_network_info(iface: Optional[str] = None, user: str = Depends(require_auth)):
    return await asyncio.to_thread(detect_network_info, iface)


@app.get("/api/paqet/generate-secret")
async def api_paqet_generate_secret(user: str = Depends(require_auth)):
    return {"kcp_key": generate_paqet_secret()}


@app.get("/api/tunnels/paqet")
async def api_list_paqet(user: str = Depends(require_auth)):
    def _list():
        pm = PaqetConfigManager()
        out = []
        for cfg in pm.get_all_tunnels():
            mgr = PaqetManager(cfg)
            running, status_str = mgr.get_status()
            out.append({
                **cfg.to_dict(),
                "running": running,
                "status": status_str,
                "paqet_yaml": cfg.render_paqet_yaml(),
            })
        return {"tunnels": out}

    return await asyncio.to_thread(_list)


@app.post("/api/tunnels/paqet")
async def api_create_paqet(body: PaqetCreateRequest, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(body.name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _create():
        pm = PaqetConfigManager()
        if pm.tunnel_exists(name):
            raise HTTPException(status_code=409, detail=f"Tunnel '{name}' already exists")

        cfg = pm.create_tunnel(name, role=body.role)
        _apply_paqet_fields(cfg, body)

        mgr = PaqetManager(cfg)
        if not mgr.check_paqet_installed():
            ok_dl, msg_dl = download_paqet_binary()
            if not ok_dl:
                raise HTTPException(status_code=500, detail=f"Paqet binary missing and auto-download failed: {msg_dl}")

        ok, msg = mgr.start_tunnel()
        if not ok:
            mgr.full_teardown()
            raise HTTPException(status_code=500, detail=msg)
        cfg.save()
        return {"ok": True, "message": msg, "tunnel": cfg.to_dict()}

    return await asyncio.to_thread(_create)


@app.put("/api/tunnels/paqet/{name}")
async def api_update_paqet(name: str, body: PaqetUpdateRequest, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _update():
        pm = PaqetConfigManager()
        cfg = pm.get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")

        _apply_paqet_fields(cfg, body)
        cfg.save()

        ok, msg = PaqetManager(cfg).restart_tunnel()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        return {"ok": True, "message": msg, "tunnel": cfg.to_dict()}

    return await asyncio.to_thread(_update)


@app.delete("/api/tunnels/paqet/{name}")
async def api_delete_paqet(name: str, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _delete():
        pm = PaqetConfigManager()
        cfg = pm.get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")
        PaqetManager(cfg).full_teardown()
        pm.delete_tunnel(name)
        return {"ok": True, "message": f"Paqet tunnel '{name}' deleted"}

    return await asyncio.to_thread(_delete)


@app.post("/api/tunnels/paqet/{name}/restart")
async def api_restart_paqet(name: str, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _restart():
        cfg = PaqetConfigManager().get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")
        ok, msg = PaqetManager(cfg).restart_tunnel()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_restart)


@app.post("/api/tunnels/paqet/{name}/ping")
async def api_ping_paqet(name: str, user: str = Depends(require_auth)):
    try:
        name = validate_tunnel_name(name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    def _ping():
        cfg = PaqetConfigManager().get_tunnel(name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{name}' not found")
        ok, msg = PaqetManager(cfg).ping_test()
        return {"ok": ok, "message": msg}

    return await asyncio.to_thread(_ping)


# ============================================
# PORT FORWARDS API
# ============================================

def _get_tunnel_by_name(name: str):
    return (
        ConfigManager().get_tunnel(name)
        or EasyTierConfigManager().get_tunnel(name)
        or PaqetConfigManager().get_tunnel(name)
    )


@app.get("/api/forwards")
async def api_list_forwards(user: str = Depends(require_auth)):
    def _list():
        mode = get_forward_mode()
        mgr = get_forward_manager(None)
        if mgr:
            forwards = mgr.list_forwards()
        else:
            from vortexl2.haproxy_manager import HAProxyManager
            forwards = HAProxyManager(None).list_forwards()
        return {"forward_mode": mode, "forwards": forwards}

    return await asyncio.to_thread(_list)


@app.post("/api/forwards/add")
async def api_add_forwards(body: AddForwardsRequest, user: str = Depends(require_auth)):
    def _add():
        mode = get_forward_mode()
        if mode == "none":
            raise HTTPException(status_code=400, detail="Port forwarding is disabled. Select a forward mode first.")
        cfg = _get_tunnel_by_name(body.tunnel_name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{body.tunnel_name}' not found")
        if getattr(cfg, "tunnel_type", "") == "paqet":
            raise HTTPException(
                status_code=400,
                detail="Paqet uses built-in forward rules inside its tunnel config. Edit the Paqet tunnel to add/remove forwards.",
            )
        mgr = get_forward_manager(cfg)
        if not mgr:
            raise HTTPException(status_code=400, detail="Port forwarding is disabled. Select a forward mode first.")
        ok, msg = mgr.add_multiple_forwards(body.ports, protocol=body.protocol)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_add)


@app.post("/api/forwards/remove")
async def api_remove_forwards(body: RemoveForwardsRequest, user: str = Depends(require_auth)):
    def _remove():
        cfg = _get_tunnel_by_name(body.tunnel_name)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Tunnel '{body.tunnel_name}' not found")
        mgr = get_forward_manager(cfg)
        if not mgr:
            from vortexl2.haproxy_manager import HAProxyManager
            mgr = HAProxyManager(cfg)
        ok, msg = mgr.remove_multiple_forwards(body.ports)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_remove)


@app.post("/api/forwards/reload")
async def api_reload_forwards(user: str = Depends(require_auth)):
    def _reload():
        mode = get_forward_mode()
        if mode == "none":
            raise HTTPException(status_code=400, detail="Port forwarding is disabled")
        mgr = get_forward_manager(None)
        if not mgr:
            raise HTTPException(status_code=400, detail="Port forwarding is disabled")
        ok, msg = mgr.validate_and_reload()
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_reload)


@app.post("/api/forwards/restart-daemon")
async def api_restart_forward_daemon(user: str = Depends(require_auth)):
    def _restart():
        if get_forward_mode() == "none":
            raise HTTPException(status_code=400, detail="Port forwarding is disabled")
        _restart_forward_daemon_sync()
        return {"ok": True, "message": "Forward daemon restarted"}

    return await asyncio.to_thread(_restart)


# ============================================
# DNS MANAGER API
# ============================================

@app.get("/api/dns")
async def api_dns_status(user: str = Depends(require_auth)):
    def _status():
        cfg = get_dns_config()
        cron_on, cron_desc = get_dns_cron_status()
        return {
            "system_dns": get_current_system_dns(),
            "saved_dns": cfg.get("current_dns"),
            "saved_dns_name": cfg.get("current_dns_name"),
            "last_check": cfg.get("last_check"),
            "check_interval_hours": cfg.get("check_interval_hours", 4),
            "cron_enabled": cron_on,
            "cron_schedule": cron_desc,
        }

    return await asyncio.to_thread(_status)


@app.post("/api/dns/scan")
async def api_dns_scan(apply_best: bool = True, user: str = Depends(require_auth)):
    def _scan():
        from concurrent.futures import ThreadPoolExecutor, as_completed
        dns_list = normalize_dns_list(RAW_DNS_LIST)
        results = []
        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = {pool.submit(score_dns, ip): (name, ip) for name, ip in dns_list}
            for fut in as_completed(futs):
                name, ip = futs[fut]
                s = fut.result()
                if s is not None:
                    score, lat1, lat2 = s
                    results.append({
                        "name": name,
                        "ip": ip,
                        "score_ms": score,
                        "latency1_ms": lat1,
                        "latency2_ms": lat2,
                    })
        results.sort(key=lambda x: x["score_ms"])
        applied_msg = None
        best = results[0] if results else None
        if best and apply_best:
            ok, msg = apply_dns(best["ip"])
            if ok:
                save_dns_config(best["ip"], best["name"])
            applied_msg = msg
        return {"ok": bool(results), "best": best, "applied_message": applied_msg, "results": results[:20]}

    return await asyncio.to_thread(_scan)


@app.post("/api/dns/apply")
async def api_dns_apply(ip: str, name: str = "Custom", user: str = Depends(require_auth)):
    if not is_valid_ip(ip):
        raise HTTPException(status_code=400, detail="Invalid DNS IPv4 address")

    def _apply():
        ok, msg = apply_dns(ip.strip())
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        save_dns_config(ip.strip(), name)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_apply)


# ============================================
# CRON, WATCHDOG, TCP OPTIMIZER & LOGS
# ============================================

@app.post("/api/cron")
async def api_cron_update(body: CronRequest, user: str = Depends(require_auth)):
    def _update():
        if body.target == "forward":
            ok, msg = add_auto_restart_cron(body.interval) if body.enabled else remove_auto_restart_cron()
        elif body.target == "easytier":
            ok, msg = add_easytier_cron(body.interval) if body.enabled else remove_easytier_cron()
        elif body.target == "dns":
            ok, msg = set_check_interval(body.interval) if body.enabled else remove_dns_cron()
        else:
            raise HTTPException(status_code=400, detail="Invalid cron target")
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"ok": True, "message": msg}

    return await asyncio.to_thread(_update)


@app.post("/api/watchdog")
async def api_watchdog_action(body: WatchdogActionRequest, user: str = Depends(require_auth)):
    if body.action not in ("start", "stop", "restart"):
        raise HTTPException(status_code=400, detail="Invalid action")

    def _act():
        if body.action == "start":
            repo_root = Path(__file__).resolve().parent.parent
            wd_src = repo_root / "systemd" / "vortexl2-watchdog.service"
            if wd_src.exists() and not Path("/etc/systemd/system/vortexl2-watchdog.service").exists():
                shutil.copy2(wd_src, "/etc/systemd/system/vortexl2-watchdog.service")
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            subprocess.run(["systemctl", "enable", "--now", "vortexl2-watchdog.service"], capture_output=True)
        elif body.action == "stop":
            subprocess.run(["systemctl", "disable", "--now", "vortexl2-watchdog.service"], capture_output=True)
        else:
            subprocess.run(["systemctl", "restart", "vortexl2-watchdog.service"], capture_output=True)
        return {"ok": True, "status": _service_state("vortexl2-watchdog.service")}

    return await asyncio.to_thread(_act)


@app.post("/api/system/tcp-optimize")
async def api_tcp_optimize(user: str = Depends(require_auth)):
    def _opt():
        ok, msg = setup_tcp_optimization()
        return {"ok": ok, "output": msg}

    return await asyncio.to_thread(_opt)


@app.get("/api/system/web-port")
async def api_get_web_port(user: str = Depends(require_auth)):
    def _get():
        cfg = ensure_web_config()
        return {
            "port": get_web_port(cfg),
            "host": get_web_host(cfg),
            "service_state": _service_state("vortexl2-web.service"),
        }

    return await asyncio.to_thread(_get)


@app.post("/api/system/web-port")
async def api_set_web_port(body: WebPortRequest, user: str = Depends(require_auth)):
    def _set():
        ok, msg, info = set_web_port(body.port, restart_mode="async")
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"ok": True, "message": msg, **info}

    return await asyncio.to_thread(_set)


@app.get("/api/tester/listener")
async def api_tester_listener_status(user: str = Depends(require_auth)):
    cfg = ensure_web_config()
    st = get_probe_server_status()
    if not st["running"]:
        st["port"] = int(cfg.get("probe_port", DEFAULT_PROBE_PORT))
        st["token"] = str(cfg.get("probe_token", DEFAULT_PROBE_TOKEN))
    return st


@app.post("/api/tester/listener")
async def api_tester_listener_action(body: ProbeListenerRequest, user: str = Depends(require_auth)):
    if body.action not in ("start", "stop"):
        raise HTTPException(status_code=400, detail="Invalid action")

    def _act():
        cfg = ensure_web_config()
        if body.action == "start":
            token = (body.token or DEFAULT_PROBE_TOKEN).strip() or DEFAULT_PROBE_TOKEN
            ok, msg, st = start_probe_server(port=body.port, token=token)
            if not ok:
                raise HTTPException(status_code=400, detail=msg)
            cfg["probe_listener_enabled"] = True
            cfg["probe_port"] = int(st["port"])
            cfg["probe_token"] = token
            WEB_CONFIG_FILE.write_text(yaml.safe_dump(cfg, default_flow_style=False))
            os.chmod(WEB_CONFIG_FILE, 0o600)
            return {"ok": True, "message": msg, **st}
        st = stop_probe_server()
        cfg["probe_listener_enabled"] = False
        WEB_CONFIG_FILE.write_text(yaml.safe_dump(cfg, default_flow_style=False))
        os.chmod(WEB_CONFIG_FILE, 0o600)
        return {"ok": True, "message": "Probe listener stopped", **st}

    return await asyncio.to_thread(_act)


@app.post("/api/tester/run")
async def api_tester_run(body: TunnelTestRequest, user: str = Depends(require_auth)):
    def _run():
        try:
            return run_tunnel_test(
                target=body.target_ip,
                port=body.port,
                token=body.token,
                count=body.count,
                speed_test=body.speed_test,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    return await asyncio.to_thread(_run)


@app.post("/api/tester/hole-punch")
async def api_tester_hole_punch(body: HolePunchRequest, user: str = Depends(require_auth)):
    def _hp():
        try:
            return run_hole_punch_probe(
                target=body.target_ip,
                port=body.port,
                token=body.token,
                duration_sec=body.duration_sec,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    return await asyncio.to_thread(_hp)


@app.post("/api/tester/tunnel-benchmark")
async def api_tester_tunnel_benchmark(body: TunnelBenchmarkRequest, user: str = Depends(require_auth)):
    def _bm():
        try:
            return run_tunnel_benchmark(
                tunnel_type=body.tunnel_type,
                tunnel_name=body.tunnel_name,
                probe_port=body.port,
                token=body.token,
                count=body.count,
                speed_test=body.speed_test,
                target_override=body.target_override,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    return await asyncio.to_thread(_bm)


@app.get("/api/logs")
async def api_logs(service: str = "vortexl2-forward-daemon.service", lines: int = 60, user: str = Depends(require_auth)):
    allowed_prefixes = ("vortexl2-", "haproxy")
    if not any(service.startswith(p) for p in allowed_prefixes):
        raise HTTPException(status_code=400, detail="Invalid service name")
    lines = max(10, min(300, lines))

    def _read():
        et_units = sorted(p.name for p in Path("/etc/systemd/system").glob("vortexl2-easytier-*.service"))
        pq_units = sorted(p.name for p in Path("/etc/systemd/system").glob("vortexl2-paqet-*.service"))
        available = [
            "vortexl2-forward-daemon.service",
            "vortexl2-tunnel.service",
            "vortexl2-watchdog.service",
            "vortexl2-web.service",
            "haproxy.service",
            *et_units,
            *pq_units,
        ]
        res = subprocess.run(
            ["journalctl", "-u", service, "-n", str(lines), "--no-pager"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return {
            "service": service,
            "available_services": available,
            "output": res.stdout or res.stderr or "No logs available",
        }

    return await asyncio.to_thread(_read)


# ============================================
# STATIC SPA SERVING
# ============================================

if STATIC_DIR.exists() and (STATIC_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")


@app.api_route("/api/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def api_not_found(full_path: str):
    return JSONResponse({"detail": "Not found"}, status_code=404)


@app.get("/{full_path:path}")
async def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        return JSONResponse({"detail": "Not found"}, status_code=404)
    if STATIC_DIR.exists():
        candidate = (STATIC_DIR / full_path).resolve()
        if full_path and candidate.is_file() and str(candidate).startswith(str(STATIC_DIR.resolve())):
            return FileResponse(candidate)
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
    return JSONResponse(
        {"detail": "VortexL2 Web UI static bundle not built yet. Run npm run build in web/."},
        status_code=503,
    )


def run_web_server(host: Optional[str] = None, port: Optional[int] = None, password: Optional[str] = None) -> None:
    """Start the VortexL2 Web Panel server."""
    import uvicorn
    cfg = ensure_web_config(initial_password=password)
    bind_host = (host.strip() if host else get_web_host(cfg)) or DEFAULT_WEB_HOST
    bind_port = int(port) if port is not None else get_web_port(cfg)
    if cfg.get("probe_listener_enabled"):
        p_port = int(cfg.get("probe_port", DEFAULT_PROBE_PORT))
        p_tok = str(cfg.get("probe_token", DEFAULT_PROBE_TOKEN))
        ok, msg, _ = start_probe_server(port=p_port, token=p_tok)
        print(f"[VortexL2 Probe] {msg}" if ok else f"[VortexL2 Probe] Warning: {msg}")
    print(f"Starting VortexL2 Web Panel v{__version__} on http://{bind_host}:{bind_port}")
    uvicorn.run(app, host=bind_host, port=bind_port, log_level="info")
