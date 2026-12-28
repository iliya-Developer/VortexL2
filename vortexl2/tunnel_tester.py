"""
VortexL2 Tunnel Tester & Two-Way Protocol Probe

Tests real end-to-end reachability, latency, jitter, packet loss, and
throughput across L2TPv3 (IP proto 115 & UDP) and EasyTier transports
(TCP, UDP, WS, WSS, WG) against a remote server.

Supports:
  1. Two-way mode: remote server runs VortexL2 Probe Listener
     (via Web Panel toggle or `sudo vortexl2 probe-listen`).
  2. One-way fallback mode: IP-only ICMP + TCP port reachability +
     local kernel/binary readiness checks when no listener is active.
"""

import base64
import hashlib
import ipaddress
import os
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_PROBE_PORT = 20999
DEFAULT_PROBE_TOKEN = "vortex-probe"
MIN_PROBE_COUNT = 2
MAX_PROBE_COUNT = 1000
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
RAW_L2TP_PREFIX = b"\x00\x00\x00\x00VXL2IP1:"


def _ensure_probe_tls_cert(cert_dir: Optional[Path] = None) -> Tuple[Optional[Path], Optional[Path], Optional[str]]:
    """Generate or reuse a self-signed TLS certificate for WSS probe testing."""
    target_dir = cert_dir or Path("/var/lib/vortexl2")
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except Exception:
        target_dir = Path(tempfile.gettempdir()) / "vortexl2_probe"
        target_dir.mkdir(parents=True, exist_ok=True)

    cert_file = target_dir / "probe_cert.pem"
    key_file = target_dir / "probe_key.pem"
    if cert_file.exists() and key_file.exists() and cert_file.stat().st_size > 0 and key_file.stat().st_size > 0:
        return cert_file, key_file, None

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return None, None, "openssl binary not found"

    try:
        res = subprocess.run(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "3650",
                "-subj",
                "/CN=vortexl2-probe",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode == 0 and cert_file.exists() and key_file.exists():
            try:
                os.chmod(key_file, 0o600)
            except Exception:
                pass
            return cert_file, key_file, None
        return None, None, (res.stderr or res.stdout or "openssl failed").strip()
    except Exception as exc:
        return None, None, str(exc)


def _ws_accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _ws_encode_frame(payload: bytes, mask: bool = False, opcode: int = 0x1) -> bytes:
    """Encode a small RFC 6455 WebSocket frame (payload < 65536 bytes)."""
    length = len(payload)
    first = 0x80 | (opcode & 0x0F)
    mask_bit = 0x80 if mask else 0x00
    if length < 126:
        header = bytes([first, mask_bit | length])
    else:
        header = bytes([first, mask_bit | 126]) + length.to_bytes(2, "big")
    if not mask:
        return header + payload
    mask_key = os.urandom(4)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return header + mask_key + masked


def _ws_read_frame(sock: socket.socket) -> Optional[Tuple[int, bytes]]:
    """Read one RFC 6455 WebSocket frame from a connected socket."""
    def _recv_exact(n: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    hdr = _recv_exact(2)
    if not hdr:
        return None
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        ext = _recv_exact(2)
        if not ext:
            return None
        length = int.from_bytes(ext, "big")
    elif length == 127:
        ext = _recv_exact(8)
        if not ext:
            return None
        length = int.from_bytes(ext, "big")
    if length > 65536:
        return None
    mask_key = _recv_exact(4) if masked else b""
    if masked and not mask_key:
        return None
    payload = _recv_exact(length) if length > 0 else b""
    if payload is None:
        return None
    if masked:
        if mask_key is None:
            return None
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


class ProbeServer:
    """Multi-protocol echo listener for two-way VortexL2 tunnel testing."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PROBE_PORT,
        token: str = DEFAULT_PROBE_TOKEN,
        cert_dir: Optional[Path] = None,
    ):
        self.host = host
        self.port = int(port)
        self.token = token or DEFAULT_PROBE_TOKEN
        self.cert_dir = cert_dir
        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []
        self._tcp_sock: Optional[socket.socket] = None
        self._udp_sock: Optional[socket.socket] = None
        self._raw_sock: Optional[socket.socket] = None
        self._ssl_ctx: Optional[ssl.SSLContext] = None
        self.running = False
        self.raw_ip_supported = False
        self.tls_supported = False
        self.last_error: Optional[str] = None
        self.firewall_note: Optional[str] = None
        self._ufw_opened_port: Optional[int] = None
        self.bound_port: int = self.port

    def _manage_ufw(self, port: int, allow: bool) -> Optional[str]:
        """If UFW is active and running as root, open/close TCP+UDP probe port."""
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return None
        ufw_bin = shutil.which("ufw")
        if not ufw_bin:
            return None
        try:
            st = subprocess.run([ufw_bin, "status"], capture_output=True, text=True, timeout=4)
            if st.returncode != 0 or "Status: active" not in (st.stdout or ""):
                return None
            if allow:
                subprocess.run([ufw_bin, "allow", f"{port}/tcp"], capture_output=True, timeout=4)
                subprocess.run([ufw_bin, "allow", f"{port}/udp"], capture_output=True, timeout=4)
                self._ufw_opened_port = port
                return f"UFW active: opened TCP/UDP {port} (also allow in Cloud Security Group if applicable)"
            else:
                subprocess.run([ufw_bin, "delete", "allow", f"{port}/tcp"], capture_output=True, timeout=4)
                subprocess.run([ufw_bin, "delete", "allow", f"{port}/udp"], capture_output=True, timeout=4)
                self._ufw_opened_port = None
                return None
        except Exception:
            return None

    def start(self) -> Tuple[bool, str]:
        if self.running:
            return True, f"Probe listener already running on port {self.bound_port}"

        self._stop_event.clear()
        self.last_error = None

        cert_file, key_file, tls_err = _ensure_probe_tls_cert(self.cert_dir)
        if cert_file and key_file:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
                self._ssl_ctx = ctx
                self.tls_supported = True
            except Exception as exc:
                self._ssl_ctx = None
                self.tls_supported = False
                self.last_error = f"TLS init warning: {exc}"
        else:
            self._ssl_ctx = None
            self.tls_supported = False
            if tls_err:
                self.last_error = f"TLS disabled: {tls_err}"

        try:
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_sock.bind((self.host, self.port))
            tcp_sock.listen(64)
            tcp_sock.settimeout(0.5)
            self._tcp_sock = tcp_sock
            self.bound_port = tcp_sock.getsockname()[1]

            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                try:
                    udp_sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
                except OSError:
                    pass
            udp_sock.bind((self.host, self.bound_port))
            udp_sock.settimeout(0.5)
            self._udp_sock = udp_sock
        except Exception as exc:
            self.stop()
            self.last_error = str(exc)
            return False, f"Failed to bind probe port {self.port}: {exc}"

        # Raw IP protocol 115 (L2TPv3 IP encapsulation) requires root/CAP_NET_RAW
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, 115)
            for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                try:
                    raw_sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
                except OSError:
                    pass
            raw_sock.settimeout(0.5)
            self._raw_sock = raw_sock
            self.raw_ip_supported = True
        except Exception:
            self._raw_sock = None
            self.raw_ip_supported = False

        self.running = True
        self._threads = [
            threading.Thread(target=self._tcp_accept_loop, name="vortex-probe-tcp", daemon=True),
            threading.Thread(target=self._udp_loop, name="vortex-probe-udp", daemon=True),
        ]
        if self._raw_sock is not None:
            self._threads.append(
                threading.Thread(target=self._raw_ip_loop, name="vortex-probe-raw115", daemon=True)
            )
        for th in self._threads:
            th.start()

        self.firewall_note = self._manage_ufw(self.bound_port, allow=True) or (
            f"Ensure TCP/UDP {self.bound_port} (and IP Proto 115) are open in your firewall / Cloud Security Group"
        )

        caps = ["TCP", "UDP", "WS"]
        if self.tls_supported:
            caps.append("WSS")
        if self.raw_ip_supported:
            caps.append("L2TPv3-IP(115)")
        return True, f"Probe listener active on :{self.bound_port} ({', '.join(caps)})"

    def stop(self) -> None:
        self._stop_event.set()
        self.running = False
        if self._ufw_opened_port is not None:
            self._manage_ufw(self._ufw_opened_port, allow=False)
        self.firewall_note = None
        for sock in (self._tcp_sock, self._udp_sock, self._raw_sock):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        self._tcp_sock = None
        self._udp_sock = None
        self._raw_sock = None
        for th in self._threads:
            th.join(timeout=1.2)
        self._threads = []

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "port": self.bound_port if self.running else self.port,
            "token": self.token,
            "raw_ip_supported": self.raw_ip_supported,
            "tls_supported": self.tls_supported,
            "firewall_note": self.firewall_note,
            "error": self.last_error,
        }

    def _tcp_accept_loop(self) -> None:
        while not self._stop_event.is_set() and self._tcp_sock is not None:
            try:
                conn, _ = self._tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp_client, args=(conn,), daemon=True).start()

    def _handle_tcp_client(self, conn: socket.socket) -> None:
        sock: socket.socket = conn
        try:
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            sock.settimeout(5.0)
            first = sock.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first[0] == 0x16:
                if self._ssl_ctx is None:
                    return
                sock = self._ssl_ctx.wrap_socket(sock, server_side=True)
                sock.settimeout(3.0)

            initial = sock.recv(4096)
            if not initial:
                return
            if initial.startswith(b"GET "):
                self._handle_ws_session(sock, initial)
            else:
                self._handle_raw_tcp_session(sock, initial)
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _handle_ws_session(self, sock: socket.socket, initial: bytes = b"") -> None:
        buf = bytearray(initial)
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(2048)
            if not chunk:
                return
            buf.extend(chunk)
        header_text = buf.decode("latin-1", errors="ignore")
        key_match = re.search(r"(?im)^Sec-WebSocket-Key:\s*([^\r\n]+)", header_text)
        if not key_match:
            return
        accept = _ws_accept_key(key_match.group(1))
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        sock.sendall(resp)

        while not self._stop_event.is_set():
            frame = _ws_read_frame(sock)
            if frame is None:
                break
            opcode, payload = frame
            if opcode == 0x8:  # close
                break
            if opcode == 0x9:  # ping -> pong
                sock.sendall(_ws_encode_frame(payload, mask=False, opcode=0xA))
                continue
            text = payload.decode("utf-8", errors="ignore")
            parts = text.split(":", 3)
            if len(parts) >= 3 and parts[0] == "VXWS1" and parts[1] == self.token:
                reply = f"VXWS1:OK:{parts[2]}".encode("utf-8")
                sock.sendall(_ws_encode_frame(reply, mask=False, opcode=0x1))

    def _handle_raw_tcp_session(self, sock: socket.socket, initial: bytes = b"") -> None:
        buf = initial
        while not self._stop_event.is_set():
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode("utf-8", errors="ignore").strip()
                if not text:
                    continue
                parts = text.split(":", 4)
                if len(parts) >= 3 and parts[0] == "VXTCP1":
                    if parts[1] != self.token:
                        sock.sendall(b"VXTCP1:AUTH_ERR\n")
                        continue
                    cmd = parts[2]
                    if cmd == "HELLO":
                        caps = f"raw115={int(self.raw_ip_supported)},tls={int(self.tls_supported)}"
                        sock.sendall(f"VXTCP1:HELLO_OK:{caps}\n".encode("utf-8"))
                    elif cmd == "PING" and len(parts) >= 4:
                        sock.sendall(f"VXTCP1:OK:{parts[3]}\n".encode("utf-8"))
                    elif cmd == "BURST" and len(parts) >= 4:
                        sock.sendall(f"VXTCP1:BURST_OK:{len(line)}\n".encode("utf-8"))
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 524288:
                break

    def _udp_loop(self) -> None:
        while not self._stop_event.is_set() and self._udp_sock is not None:
            try:
                data, addr = self._udp_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) > 4096:
                continue
            try:
                head = data[:128].decode("utf-8", errors="ignore")
                parts = head.split(":", 4)
                if len(parts) >= 3 and parts[0] in ("VXUDP1", "VXL2U1", "VXWG01"):
                    if parts[1] != self.token:
                        if parts[2] == "HELLO":
                            self._udp_sock.sendto(b"VXUDP1:AUTH_ERR", addr)
                        continue
                    if parts[0] == "VXUDP1" and parts[2] == "HELLO":
                        caps = f"raw115={int(self.raw_ip_supported)},tls={int(self.tls_supported)}"
                        self._udp_sock.sendto(f"VXUDP1:HELLO_OK:{caps}".encode("utf-8"), addr)
                    else:
                        seq = parts[2]
                        reply = f"{parts[0]}:OK:{seq}".encode("utf-8")
                        self._udp_sock.sendto(reply, addr)
            except Exception:
                continue

    def _raw_ip_loop(self) -> None:
        while not self._stop_event.is_set() and self._raw_sock is not None:
            try:
                data, addr = self._raw_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 24:
                continue
            ihl = (data[0] & 0x0F) * 4
            if ihl < 20 or len(data) <= ihl:
                continue
            payload = data[ihl:]
            if not payload.startswith(RAW_L2TP_PREFIX):
                continue
            try:
                body = payload[len(RAW_L2TP_PREFIX):].decode("utf-8", errors="ignore")
                parts = body.split(":", 3)
                if len(parts) >= 2 and parts[0] == self.token:
                    if parts[1] == "HELLO":
                        reply = RAW_L2TP_PREFIX + b"HELLO_OK"
                    else:
                        reply = RAW_L2TP_PREFIX + f"OK:{parts[1]}".encode("utf-8")
                    self._raw_sock.sendto(reply, (addr[0], 0))
            except Exception:
                continue


_GLOBAL_PROBE_LOCK = threading.Lock()
_GLOBAL_PROBE_SERVER: Optional[ProbeServer] = None


def get_probe_server_status() -> Dict[str, Any]:
    with _GLOBAL_PROBE_LOCK:
        if _GLOBAL_PROBE_SERVER is None:
            return {
                "running": False,
                "port": DEFAULT_PROBE_PORT,
                "token": DEFAULT_PROBE_TOKEN,
                "raw_ip_supported": os.geteuid() == 0 if hasattr(os, "geteuid") else False,
                "tls_supported": shutil.which("openssl") is not None,
                "error": None,
            }
        return _GLOBAL_PROBE_SERVER.status()


def start_probe_server(
    port: int = DEFAULT_PROBE_PORT,
    token: str = DEFAULT_PROBE_TOKEN,
    host: str = "0.0.0.0",
    cert_dir: Optional[Path] = None,
) -> Tuple[bool, str, Dict[str, Any]]:
    global _GLOBAL_PROBE_SERVER
    with _GLOBAL_PROBE_LOCK:
        if _GLOBAL_PROBE_SERVER is not None:
            _GLOBAL_PROBE_SERVER.stop()
        srv = ProbeServer(host=host, port=port, token=token, cert_dir=cert_dir)
        ok, msg = srv.start()
        if ok:
            _GLOBAL_PROBE_SERVER = srv
        else:
            _GLOBAL_PROBE_SERVER = None
        return ok, msg, srv.status()


def stop_probe_server() -> Dict[str, Any]:
    global _GLOBAL_PROBE_SERVER
    with _GLOBAL_PROBE_LOCK:
        if _GLOBAL_PROBE_SERVER is not None:
            _GLOBAL_PROBE_SERVER.stop()
            _GLOBAL_PROBE_SERVER = None
    return get_probe_server_status()


def check_local_readiness() -> Dict[str, bool]:
    """Check whether local server has L2TPv3 kernel modules and EasyTier binary."""
    l2tp_ready = Path("/sys/module/l2tp_eth").exists() and Path("/sys/module/l2tp_core").exists()
    if not l2tp_ready:
        try:
            res = subprocess.run(["modprobe", "-n", "l2tp_eth"], capture_output=True, timeout=3)
            l2tp_ready = res.returncode == 0
        except Exception:
            l2tp_ready = False

    et_ready = Path("/usr/local/bin/easytier-core").exists() or shutil.which("easytier-core") is not None
    return {
        "l2tpv3_ready": l2tp_ready,
        "easytier_ready": et_ready,
        "raw_ip_capable": os.geteuid() == 0 if hasattr(os, "geteuid") else False,
    }


def _resolve_target_ip(target: str) -> Tuple[Optional[str], Optional[str]]:
    raw = (target or "").strip()
    if not raw:
        return None, "Target IP or hostname is required"
    try:
        ipaddress.IPv4Address(raw)
        return raw, None
    except ValueError:
        try:
            resolved = socket.gethostbyname(raw)
            ipaddress.IPv4Address(resolved)
            return resolved, None
        except Exception as exc:
            return None, f"Invalid IPv4 address or unresolvable host '{raw}': {exc}"


def _summarize_rtts(rtts: List[float], sent: int) -> Dict[str, Any]:
    received = len(rtts)
    loss_pct = round(((sent - received) / max(1, sent)) * 100.0, 1)
    if not rtts:
        return {
            "reachable": False,
            "sent": sent,
            "received": 0,
            "loss_pct": 100.0,
            "avg_ms": None,
            "min_ms": None,
            "max_ms": None,
            "jitter_ms": None,
        }
    avg_ms = round(statistics.mean(rtts), 2)
    jitter_ms = round(statistics.pstdev(rtts), 2) if len(rtts) > 1 else 0.0
    return {
        "reachable": True,
        "sent": sent,
        "received": received,
        "loss_pct": loss_pct,
        "avg_ms": avg_ms,
        "min_ms": round(min(rtts), 2),
        "max_ms": round(max(rtts), 2),
        "jitter_ms": jitter_ms,
    }


def _probe_icmp(target_ip: str, count: int = 4, timeout_sec: float = 1.5) -> Dict[str, Any]:
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root:
        icmp_count = count
        interval = "0.005" if count > 50 else ("0.02" if count > 15 else "0.2")
    else:
        # Non-root Linux ping enforces minimum -i 0.2s
        icmp_count = min(count, 25)
        interval = "0.2"
    wait_sec = max(1, int(round(min(timeout_sec, 1.5))))
    proc_timeout = max(5, int(icmp_count * float(interval) + wait_sec + 4))
    try:
        proc = subprocess.run(
            ["ping", "-c", str(icmp_count), "-W", str(wait_sec), "-i", interval, target_ip],
            capture_output=True,
            text=True,
            timeout=proc_timeout,
        )
        out = proc.stdout or ""
        rtts = [float(m) for m in re.findall(r"time[=<]\s*([\d.]+)\s*ms", out)]
        loss_match = re.search(r"([\d.]+)%\s*packet loss", out)
        summary = _summarize_rtts(rtts, icmp_count)
        if loss_match and not rtts:
            summary["loss_pct"] = float(loss_match.group(1))
        return summary
    except Exception as exc:
        res = _summarize_rtts([], icmp_count)
        res["note"] = str(exc)
        return res


def _probe_tcp_hello(target_ip: str, port: int, token: str, timeout_sec: float = 2.5) -> Tuple[bool, Dict[str, bool], Optional[str]]:
    caps = {"raw115": False, "tls": False}
    try:
        with socket.create_connection((target_ip, port), timeout=timeout_sec) as sock:
            sock.settimeout(timeout_sec)
            sock.sendall(f"VXTCP1:{token}:HELLO\n".encode("utf-8"))
            data = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            if data.startswith("VXTCP1:HELLO_OK:"):
                meta = data.split(":", 2)[2]
                caps["raw115"] = "raw115=1" in meta
                caps["tls"] = "tls=1" in meta
                return True, caps, None
            if data == "VXTCP1:AUTH_ERR":
                return False, caps, "Probe token mismatch between local and remote server"
            return False, caps, "Port open, but not a VortexL2 probe listener"
    except Exception as exc:
        return False, caps, str(exc)


def _probe_udp_hello(target_ip: str, port: int, token: str, timeout_sec: float = 2.5) -> Tuple[bool, Dict[str, bool], Optional[str]]:
    caps = {"raw115": False, "tls": False}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_sec)
    try:
        sock.sendto(f"VXUDP1:{token}:HELLO".encode("utf-8"), (target_ip, port))
        data, _ = sock.recvfrom(1024)
        text = data.decode("utf-8", errors="ignore").strip()
        if text.startswith("VXUDP1:HELLO_OK:"):
            meta = text.split(":", 2)[2]
            caps["raw115"] = "raw115=1" in meta
            caps["tls"] = "tls=1" in meta
            return True, caps, None
        if text == "VXUDP1:AUTH_ERR":
            return False, caps, "Probe token mismatch between local and remote server"
        return False, caps, "Unexpected UDP response"
    except Exception as exc:
        return False, caps, str(exc)
    finally:
        sock.close()


def _probe_raw_hello(target_ip: str, token: str, timeout_sec: float = 2.0) -> bool:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, 115)
    except Exception:
        return False
    sock.settimeout(timeout_sec)
    try:
        sock.sendto(RAW_L2TP_PREFIX + f"{token}:HELLO".encode("utf-8"), (target_ip, 0))
        expected = RAW_L2TP_PREFIX + b"HELLO_OK"
        deadline = time.perf_counter() + timeout_sec
        while time.perf_counter() < deadline:
            sock.settimeout(max(0.05, deadline - time.perf_counter()))
            data, addr = sock.recvfrom(4096)
            if addr[0] != target_ip or len(data) < 24:
                continue
            ihl = (data[0] & 0x0F) * 4
            if data[ihl:] == expected:
                return True
    except Exception:
        return False
    finally:
        sock.close()
    return False


def _probe_tcp_echo(target_ip: str, port: int, token: str, count: int, timeout_sec: float) -> Dict[str, Any]:
    rtts: List[float] = []
    throughput_mbps: Optional[float] = None
    note = ""
    pre_count = count if count <= 20 else min(3, count)
    try:
        with socket.create_connection((target_ip, port), timeout=timeout_sec) as sock:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            sock.settimeout(timeout_sec)
            for seq in range(pre_count):
                t0 = time.perf_counter()
                sock.sendall(f"VXTCP1:{token}:PING:{seq}\n".encode("utf-8"))
                resp = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                if resp == f"VXTCP1:OK:{seq}":
                    rtts.append((time.perf_counter() - t0) * 1000.0)
            if rtts:
                # Lightweight 128KB burst to estimate TCP throughput
                burst_payload = f"VXTCP1:{token}:BURST:".encode("utf-8") + (b"X" * 131072) + b"\n"
                t_b0 = time.perf_counter()
                sock.sendall(burst_payload)
                resp_b = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                dt = max(0.0005, time.perf_counter() - t_b0)
                if resp_b.startswith("VXTCP1:BURST_OK:"):
                    throughput_mbps = round((len(burst_payload) * 8.0) / (dt * 1_000_000.0), 1)
    except Exception as exc:
        note = str(exc)

    if count > pre_count and rtts:
        remaining = list(range(pre_count, count))
        workers = min(16, max(4, count // 40))
        chunks = [remaining[i::workers] for i in range(workers) if remaining[i::workers]]
        lock = threading.Lock()

        def _worker(seqs: List[int]) -> None:
            local_rtts: List[float] = []
            try:
                with socket.create_connection((target_ip, port), timeout=timeout_sec) as wsock:
                    try:
                        wsock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                    wsock.settimeout(timeout_sec)
                    for seq in seqs:
                        t0 = time.perf_counter()
                        wsock.sendall(f"VXTCP1:{token}:PING:{seq}\n".encode("utf-8"))
                        resp = wsock.recv(1024).decode("utf-8", errors="ignore").strip()
                        if resp == f"VXTCP1:OK:{seq}":
                            local_rtts.append((time.perf_counter() - t0) * 1000.0)
            except Exception:
                pass
            if local_rtts:
                with lock:
                    rtts.extend(local_rtts)

        with ThreadPoolExecutor(max_workers=len(chunks)) as pool:
            list(pool.map(_worker, chunks))

    res = _summarize_rtts(rtts, count)
    res["throughput_mbps"] = throughput_mbps
    if note and not res["reachable"]:
        res["note"] = note
    return res


def _probe_udp_echo(
    target_ip: str,
    port: int,
    token: str,
    magic: str,
    count: int,
    timeout_sec: float,
    pad_bytes: int = 32,
) -> Dict[str, Any]:
    rtts: List[float] = []
    note = ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
        except OSError:
            pass
    pkt_timeout = min(timeout_sec, 1.0) if count > 20 else timeout_sec
    sock.settimeout(pkt_timeout)
    pre_count = min(5, count)
    try:
        for seq in range(pre_count):
            prefix = f"{magic}:{token}:{seq}:".encode("utf-8")
            pad_len = max(0, pad_bytes - len(prefix))
            pkt = prefix + (b"P" * pad_len)
            t0 = time.perf_counter()
            try:
                sock.sendto(pkt, (target_ip, port))
                data, _ = sock.recvfrom(2048)
                if data.decode("utf-8", errors="ignore").strip() == f"{magic}:OK:{seq}":
                    rtts.append((time.perf_counter() - t0) * 1000.0)
            except socket.timeout:
                continue
            except Exception as exc:
                note = str(exc)

        if count > pre_count and rtts:
            if count <= 20:
                for seq in range(pre_count, count):
                    prefix = f"{magic}:{token}:{seq}:".encode("utf-8")
                    pad_len = max(0, pad_bytes - len(prefix))
                    pkt = prefix + (b"P" * pad_len)
                    t0 = time.perf_counter()
                    try:
                        sock.sendto(pkt, (target_ip, port))
                        data, _ = sock.recvfrom(2048)
                        if data.decode("utf-8", errors="ignore").strip() == f"{magic}:OK:{seq}":
                            rtts.append((time.perf_counter() - t0) * 1000.0)
                    except socket.timeout:
                        continue
                    except Exception as exc:
                        note = str(exc)
            else:
                send_times: Dict[int, float] = {}
                seen: set[int] = set()
                done_sending = threading.Event()
                sock.settimeout(0.2)
                expected_prefix = f"{magic}:OK:"

                def _recv_loop() -> None:
                    drain_deadline: Optional[float] = None
                    while len(seen) < (count - pre_count):
                        if done_sending.is_set():
                            if drain_deadline is None:
                                drain_deadline = time.perf_counter() + min(timeout_sec, 1.5)
                            elif time.perf_counter() >= drain_deadline:
                                break
                        try:
                            data, _ = sock.recvfrom(2048)
                            recv_ts = time.perf_counter()
                            text = data.decode("utf-8", errors="ignore").strip()
                            if text.startswith(expected_prefix):
                                seq_str = text[len(expected_prefix):]
                                if seq_str.isdigit():
                                    seq_num = int(seq_str)
                                    if seq_num in send_times and seq_num not in seen:
                                        seen.add(seq_num)
                                        rtts.append((recv_ts - send_times[seq_num]) * 1000.0)
                        except socket.timeout:
                            continue
                        except Exception:
                            break

                rx_thread = threading.Thread(target=_recv_loop, daemon=True)
                rx_thread.start()
                for seq in range(pre_count, count):
                    prefix = f"{magic}:{token}:{seq}:".encode("utf-8")
                    pad_len = max(0, pad_bytes - len(prefix))
                    pkt = prefix + (b"P" * pad_len)
                    send_times[seq] = time.perf_counter()
                    try:
                        sock.sendto(pkt, (target_ip, port))
                    except Exception as exc:
                        note = str(exc)
                    time.sleep(0.002)
                done_sending.set()
                rx_thread.join(timeout=min(timeout_sec, 1.5) + 1.0)
    finally:
        sock.close()
    res = _summarize_rtts(rtts, count)
    if note and not res["reachable"]:
        res["note"] = note
    return res


def _ws_single_session_echo(
    target_ip: str,
    port: int,
    token: str,
    seqs: List[int],
    timeout_sec: float,
    use_tls: bool = False,
) -> Tuple[List[float], str]:
    rtts: List[float] = []
    note = ""
    raw_sock: Optional[socket.socket] = None
    sock: Optional[socket.socket] = None
    try:
        raw_sock = socket.create_connection((target_ip, port), timeout=timeout_sec)
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        raw_sock.settimeout(timeout_sec)
        if use_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=target_ip)
            sock.settimeout(timeout_sec)
        else:
            sock = raw_sock

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET /vortex-probe HTTP/1.1\r\n"
            f"Host: {target_ip}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)

        resp_buf = bytearray()
        while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 4096:
            chunk = sock.recv(1024)
            if not chunk:
                break
            resp_buf.extend(chunk)
        if b"101 Switching Protocols" not in resp_buf:
            raise RuntimeError("WebSocket upgrade rejected")

        for seq in seqs:
            t0 = time.perf_counter()
            msg = f"VXWS1:{token}:{seq}".encode("utf-8")
            sock.sendall(_ws_encode_frame(msg, mask=True, opcode=0x1))
            frame = _ws_read_frame(sock)
            if frame and frame[1].decode("utf-8", errors="ignore") == f"VXWS1:OK:{seq}":
                rtts.append((time.perf_counter() - t0) * 1000.0)
    except Exception as exc:
        note = str(exc)
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    return rtts, note


def _probe_ws_echo(
    target_ip: str,
    port: int,
    token: str,
    count: int,
    timeout_sec: float,
    use_tls: bool = False,
) -> Dict[str, Any]:
    pre_count = count if count <= 20 else min(3, count)
    rtts, note = _ws_single_session_echo(
        target_ip, port, token, list(range(pre_count)), timeout_sec, use_tls=use_tls
    )
    if count > pre_count and rtts:
        remaining = list(range(pre_count, count))
        workers = min(16, max(4, count // 40))
        chunks = [remaining[i::workers] for i in range(workers) if remaining[i::workers]]
        lock = threading.Lock()

        def _worker(seqs: List[int]) -> None:
            local_rtts, _ = _ws_single_session_echo(
                target_ip, port, token, seqs, timeout_sec, use_tls=use_tls
            )
            if local_rtts:
                with lock:
                    rtts.extend(local_rtts)

        with ThreadPoolExecutor(max_workers=len(chunks)) as pool:
            list(pool.map(_worker, chunks))

    res = _summarize_rtts(rtts, count)
    if note and not res["reachable"]:
        res["note"] = note
    return res


def _probe_raw_l2tp_ip(target_ip: str, token: str, count: int, timeout_sec: float) -> Dict[str, Any]:
    rtts: List[float] = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, 115)
    except PermissionError:
        res = _summarize_rtts([], count)
        res["status"] = "skipped"
        res["note"] = "Requires root privileges for raw IP protocol 115"
        return res
    except Exception as exc:
        res = _summarize_rtts([], count)
        res["note"] = str(exc)
        return res

    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
        except OSError:
            pass

    pkt_timeout = min(timeout_sec, 1.0) if count > 20 else timeout_sec
    sock.settimeout(pkt_timeout)
    pre_count = min(5, count)
    try:
        for seq in range(pre_count):
            pkt = RAW_L2TP_PREFIX + f"{token}:{seq}".encode("utf-8")
            expected = RAW_L2TP_PREFIX + f"OK:{seq}".encode("utf-8")
            t0 = time.perf_counter()
            try:
                sock.sendto(pkt, (target_ip, 0))
                deadline = time.perf_counter() + pkt_timeout
                while time.perf_counter() < deadline:
                    rem = max(0.05, deadline - time.perf_counter())
                    sock.settimeout(rem)
                    data, addr = sock.recvfrom(4096)
                    if addr[0] != target_ip or len(data) < 24:
                        continue
                    ihl = (data[0] & 0x0F) * 4
                    if data[ihl:] == expected:
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                        break
            except socket.timeout:
                continue

        if count > pre_count and rtts:
            if count <= 20:
                for seq in range(pre_count, count):
                    pkt = RAW_L2TP_PREFIX + f"{token}:{seq}".encode("utf-8")
                    expected = RAW_L2TP_PREFIX + f"OK:{seq}".encode("utf-8")
                    t0 = time.perf_counter()
                    try:
                        sock.sendto(pkt, (target_ip, 0))
                        deadline = time.perf_counter() + pkt_timeout
                        while time.perf_counter() < deadline:
                            rem = max(0.05, deadline - time.perf_counter())
                            sock.settimeout(rem)
                            data, addr = sock.recvfrom(4096)
                            if addr[0] != target_ip or len(data) < 24:
                                continue
                            ihl = (data[0] & 0x0F) * 4
                            if data[ihl:] == expected:
                                rtts.append((time.perf_counter() - t0) * 1000.0)
                                break
                    except socket.timeout:
                        continue
            else:
                send_times: Dict[int, float] = {}
                seen: set[int] = set()
                done_sending = threading.Event()
                sock.settimeout(0.2)
                ok_prefix = RAW_L2TP_PREFIX + b"OK:"

                def _raw_recv_loop() -> None:
                    drain_deadline: Optional[float] = None
                    while len(seen) < (count - pre_count):
                        if done_sending.is_set():
                            if drain_deadline is None:
                                drain_deadline = time.perf_counter() + min(timeout_sec, 1.5)
                            elif time.perf_counter() >= drain_deadline:
                                break
                        try:
                            data, addr = sock.recvfrom(4096)
                            recv_ts = time.perf_counter()
                            if addr[0] != target_ip or len(data) < 24:
                                continue
                            ihl = (data[0] & 0x0F) * 4
                            payload = data[ihl:]
                            if payload.startswith(ok_prefix):
                                seq_str = payload[len(ok_prefix):].decode("utf-8", errors="ignore").strip()
                                if seq_str.isdigit():
                                    seq_num = int(seq_str)
                                    if seq_num in send_times and seq_num not in seen:
                                        seen.add(seq_num)
                                        rtts.append((recv_ts - send_times[seq_num]) * 1000.0)
                        except socket.timeout:
                            continue
                        except Exception:
                            break

                rx_thread = threading.Thread(target=_raw_recv_loop, daemon=True)
                rx_thread.start()
                for seq in range(pre_count, count):
                    pkt = RAW_L2TP_PREFIX + f"{token}:{seq}".encode("utf-8")
                    send_times[seq] = time.perf_counter()
                    try:
                        sock.sendto(pkt, (target_ip, 0))
                    except Exception:
                        pass
                    time.sleep(0.002)
                done_sending.set()
                rx_thread.join(timeout=min(timeout_sec, 1.5) + 1.0)
    finally:
        sock.close()
    return _summarize_rtts(rtts, count)


def _probe_tcp_port_only(target_ip: str, port: int, timeout_sec: float = 1.2) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((target_ip, port), timeout=timeout_sec):
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {"port": port, "open": True, "latency_ms": ms}
    except Exception:
        return {"port": port, "open": False, "latency_ms": None}


def _score_candidate(row: Dict[str, Any]) -> float:
    avg = float(row.get("avg_ms") or 9999.0)
    jitter = float(row.get("jitter_ms") or 0.0)
    loss = float(row.get("loss_pct") or 0.0)
    # Slight preference for encrypted/resilient transports when latency is nearly identical
    bonus = {
        "easytier_wss": -1.5,
        "easytier_tcp": -0.8,
        "easytier_ws": -0.5,
        "l2tpv3_ip": -0.4,
        "l2tpv3_udp": -0.2,
        "easytier_udp": 0.0,
        "easytier_wg": 0.0,
    }.get(row["id"], 0.0)
    return avg + (jitter * 2.0) + (loss * 15.0) + bonus


def run_tunnel_test(
    target: str,
    port: int = DEFAULT_PROBE_PORT,
    token: str = DEFAULT_PROBE_TOKEN,
    count: int = 5,
    timeout_sec: float = 2.5,
) -> Dict[str, Any]:
    """Run a full two-way (or one-way fallback) tunnel compatibility & quality test."""
    target_ip, err = _resolve_target_ip(target)
    if not target_ip:
        raise ValueError(err or "Invalid target")

    count = max(MIN_PROBE_COUNT, min(MAX_PROBE_COUNT, int(count)))
    port = max(1, min(65535, int(port)))
    token = (token or DEFAULT_PROBE_TOKEN).strip() or DEFAULT_PROBE_TOKEN
    readiness = check_local_readiness()

    icmp_pool = ThreadPoolExecutor(max_workers=1)
    icmp_future = icmp_pool.submit(_probe_icmp, target_ip, count, timeout_sec)
    icmp: Optional[Dict[str, Any]] = None
    try:
        tcp_hello_ok, remote_caps, hello_err = _probe_tcp_hello(target_ip, port, token, timeout_sec=timeout_sec)
        udp_hello_ok = False
        raw_hello_ok = False
        if not tcp_hello_ok:
            udp_hello_ok, udp_caps, udp_err = _probe_udp_hello(target_ip, port, token, timeout_sec=timeout_sec)
            if udp_hello_ok:
                remote_caps = udp_caps
            else:
                raw_hello_ok = _probe_raw_hello(target_ip, token, timeout_sec=min(2.0, timeout_sec))
                if raw_hello_ok:
                    remote_caps = {"raw115": True, "tls": False}
                elif udp_err and "mismatch" in udp_err.lower():
                    hello_err = udp_err

        listener_ok = tcp_hello_ok or udp_hello_ok or raw_hello_ok
        diag_summary: Optional[str] = None

        results: List[Dict[str, Any]] = []
        tcp_ports_checked: List[Dict[str, Any]] = []

        if listener_ok:
            mode = "two_way"
            # 1. L2TPv3 IP (Proto 115)
            if remote_caps.get("raw115"):
                l2_ip = _probe_raw_l2tp_ip(target_ip, token, count, timeout_sec)
            else:
                l2_ip = _summarize_rtts([], count)
                l2_ip["status"] = "skipped"
                l2_ip["note"] = "Remote listener lacks root privileges for raw IP proto 115"
            results.append({
                "id": "l2tpv3_ip",
                "engine": "l2tpv3",
                "protocol": "ip",
                "label": "L2TPv3 (IP Direct · Proto 115)",
                "status": l2_ip.get("status") or ("pass" if l2_ip["reachable"] else "blocked"),
                "note": l2_ip.get("note") or ("Direct IP proto 115 passed" if l2_ip["reachable"] else "IP proto 115 dropped by firewall/NAT"),
                **{k: l2_ip[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 2. L2TPv3 UDP (1380B MTU payload)
            l2_udp = _probe_udp_echo(target_ip, port, token, "VXL2U1", count, timeout_sec, pad_bytes=1380)
            results.append({
                "id": "l2tpv3_udp",
                "engine": "l2tpv3",
                "protocol": "udp",
                "label": "L2TPv3 (UDP Encap · 1380B MTU)",
                "status": "pass" if l2_udp["reachable"] else "blocked",
                "note": l2_udp.get("note") or ("UDP 1380B MTU passed" if l2_udp["reachable"] else "UDP blocked or MTU dropped"),
                **{k: l2_udp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 3. EasyTier TCP
            et_tcp = _probe_tcp_echo(target_ip, port, token, count, timeout_sec)
            tp_note = f" · ~{et_tcp['throughput_mbps']} Mbps burst" if et_tcp.get("throughput_mbps") else ""
            results.append({
                "id": "easytier_tcp",
                "engine": "easytier",
                "protocol": "tcp",
                "label": "EasyTier (TCP)",
                "status": "pass" if et_tcp["reachable"] else "blocked",
                "note": et_tcp.get("note") or (f"TCP handshake & echo passed{tp_note}" if et_tcp["reachable"] else "TCP blocked"),
                "throughput_mbps": et_tcp.get("throughput_mbps"),
                **{k: et_tcp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 4. EasyTier UDP
            et_udp = _probe_udp_echo(target_ip, port, token, "VXUDP1", count, timeout_sec, pad_bytes=64)
            results.append({
                "id": "easytier_udp",
                "engine": "easytier",
                "protocol": "udp",
                "label": "EasyTier (UDP)",
                "status": "pass" if et_udp["reachable"] else "blocked",
                "note": et_udp.get("note") or ("UDP echo passed" if et_udp["reachable"] else "UDP blocked"),
                **{k: et_udp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 5. EasyTier WS
            et_ws = _probe_ws_echo(target_ip, port, token, count, timeout_sec, use_tls=False)
            results.append({
                "id": "easytier_ws",
                "engine": "easytier",
                "protocol": "ws",
                "label": "EasyTier (WS · WebSocket)",
                "status": "pass" if et_ws["reachable"] else "blocked",
                "note": et_ws.get("note") or ("WebSocket upgrade & echo passed" if et_ws["reachable"] else "WebSocket blocked"),
                **{k: et_ws[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 6. EasyTier WSS
            if remote_caps.get("tls"):
                et_wss = _probe_ws_echo(target_ip, port, token, count, timeout_sec, use_tls=True)
                wss_status = "pass" if et_wss["reachable"] else "blocked"
                wss_note = et_wss.get("note") or ("TLS + WebSocket passed" if et_wss["reachable"] else "TLS/WSS blocked")
            else:
                et_wss = _summarize_rtts([], count)
                wss_status = "skipped"
                wss_note = "Remote listener TLS disabled (openssl missing)"
            results.append({
                "id": "easytier_wss",
                "engine": "easytier",
                "protocol": "wss",
                "label": "EasyTier (WSS · TLS WebSocket)",
                "status": wss_status,
                "note": wss_note,
                **{k: et_wss[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 7. EasyTier WG
            et_wg = _probe_udp_echo(target_ip, port, token, "VXWG01", count, timeout_sec, pad_bytes=148)
            results.append({
                "id": "easytier_wg",
                "engine": "easytier",
                "protocol": "wg",
                "label": "EasyTier (WG · WireGuard UDP)",
                "status": "pass" if et_wg["reachable"] else "blocked",
                "note": et_wg.get("note") or ("WireGuard-sized UDP passed" if et_wg["reachable"] else "WireGuard UDP blocked"),
                **{k: et_wg[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            passing = [r for r in results if r["status"] == "pass" and r["reachable"]]
            passing.sort(key=_score_candidate)
            if passing:
                best = passing[0]
                blocked_labels = [r["label"] for r in results if r["status"] == "blocked"]
                blocked_hint = f" Blocked: {', '.join(blocked_labels[:2])}." if blocked_labels else ""
                recommended = {
                    "engine": best["engine"],
                    "protocol": best["protocol"],
                    "label": best["label"],
                    "avg_ms": best["avg_ms"],
                    "jitter_ms": best["jitter_ms"],
                    "loss_pct": best["loss_pct"],
                    "reason": (
                        f"Lowest combined latency/jitter/loss ({best['avg_ms']} ms avg, "
                        f"{best['jitter_ms']} ms jitter, {best['loss_pct']}% loss).{blocked_hint}"
                    ),
                    "prefill": {
                        "mode": best["engine"],
                        "remote_ip": target_ip,
                        "encap_type": best["protocol"] if best["engine"] == "l2tpv3" else "ip",
                        "et_protocol": best["protocol"] if best["engine"] == "easytier" else "wss",
                    },
                }
            else:
                recommended = {
                    "engine": "easytier",
                    "protocol": "wss",
                    "label": "No passing transport detected",
                    "avg_ms": None,
                    "jitter_ms": None,
                    "loss_pct": 100.0,
                    "reason": "All probed protocols failed or timed out. Check firewall rules on both servers.",
                    "prefill": None,
                }
        else:
            mode = "one_way"
            for p in sorted({22, 80, 443, 8080, port}):
                tcp_ports_checked.append(_probe_tcp_port_only(target_ip, p, timeout_sec=1.2))

            open_ports = [x for x in tcp_ports_checked if x["open"]]
            err_low = (hello_err or "").lower()
            if "mismatch" in err_low:
                diag_summary = f"Probe token mismatch on :{port}. Make sure Shared Token matches on both servers."
            elif "refused" in err_low:
                diag_summary = (
                    f"Port :{port} refused connection — Probe Listener is not running on {target_ip}:{port} "
                    f"(or listening on a different port)."
                )
            elif "timed out" in err_low or "timeout" in err_low:
                open_hint = (
                    f" (Open TCP ports detected: {', '.join(':' + str(x['port']) for x in open_ports)})"
                    if open_ports
                    else ""
                )
                diag_summary = (
                    f"Probe port :{port} timed out — blocked by firewall / Cloud Security Group on {target_ip}.{open_hint} "
                    f"Allow TCP/UDP {port} (and IP Proto 115) on the remote server, or set Listen Port & Probe Port to an open port."
                )
            else:
                diag_summary = f"Remote probe listener unreachable on :{port} ({hello_err or 'no response'})."

            for row_id, eng, proto, label in [
                ("l2tpv3_ip", "l2tpv3", "ip", "L2TPv3 (IP Direct · Proto 115)"),
                ("l2tpv3_udp", "l2tpv3", "udp", "L2TPv3 (UDP Encap)"),
                ("easytier_wss", "easytier", "wss", "EasyTier (WSS · TLS WebSocket)"),
                ("easytier_tcp", "easytier", "tcp", "EasyTier (TCP)"),
                ("easytier_udp", "easytier", "udp", "EasyTier (UDP)"),
                ("easytier_ws", "easytier", "ws", "EasyTier (WS · WebSocket)"),
                ("easytier_wg", "easytier", "wg", "EasyTier (WG · WireGuard UDP)"),
            ]:
                results.append({
                    "id": row_id,
                    "engine": eng,
                    "protocol": proto,
                    "label": label,
                    "status": "untested",
                    "note": diag_summary,
                    "reachable": False,
                    "sent": 0,
                    "received": 0,
                    "loss_pct": None,
                    "avg_ms": None,
                    "min_ms": None,
                    "max_ms": None,
                    "jitter_ms": None,
                })

            icmp = icmp_future.result()
            if icmp["reachable"] or open_ports:
                best_tcp = min(open_ports, key=lambda x: x["latency_ms"] or 9999.0) if open_ports else None
                if icmp["reachable"]:
                    lat_hint = f"ICMP {icmp['avg_ms']} ms ({icmp['loss_pct']}% loss)"
                elif best_tcp is not None:
                    lat_hint = f"TCP :{best_tcp['port']} open ({best_tcp['latency_ms']} ms)"
                else:
                    lat_hint = "Reachable"
                recommended = {
                    "engine": "easytier",
                    "protocol": "wss",
                    "label": "EasyTier (WSS) — Preliminary",
                    "avg_ms": icmp["avg_ms"] if icmp["reachable"] else (best_tcp["latency_ms"] if best_tcp else None),
                    "jitter_ms": icmp["jitter_ms"],
                    "loss_pct": icmp["loss_pct"] if icmp["reachable"] else 0.0,
                    "reason": f"One-way check passed ({lat_hint}). {diag_summary}",
                    "prefill": {
                        "mode": "easytier",
                        "remote_ip": target_ip,
                        "encap_type": "udp",
                        "et_protocol": "wss",
                    },
                }
            else:
                recommended = {
                    "engine": "easytier",
                    "protocol": "wss",
                    "label": "Remote Unreachable",
                    "avg_ms": None,
                    "jitter_ms": None,
                    "loss_pct": 100.0,
                    "reason": (
                        f"Neither ICMP nor TCP ports (22/80/443/8080/{port}) responded from {target_ip}. "
                        f"{diag_summary}"
                    ),
                    "prefill": None,
                }

        if icmp is None:
            icmp = icmp_future.result()
    finally:
        icmp_pool.shutdown(wait=True)

    return {
        "target": target,
        "target_ip": target_ip,
        "probe_port": port,
        "mode": mode,
        "diag_summary": diag_summary,
        "readiness": readiness,
        "icmp": icmp,
        "tcp_ports": tcp_ports_checked,
        "results": results,
        "recommended": recommended,
    }
