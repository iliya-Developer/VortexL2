"""
VortexL2 Tunnel Tester & Two-Way Protocol Probe

Tests real end-to-end reachability, latency, jitter, packet loss, and
throughput across L2TPv3 (IP proto 115 & UDP), EasyTier transports
(TCP, UDP, WS, WSS, WG), and Paqet (raw TCP PSH+ACK) against a remote server.

Supports:
  1. Two-way mode: remote server runs VortexL2 Probe Listener
     (via Web Panel toggle or `sudo vortexl2 probe-listen`).
  2. One-way fallback mode: IP-only ICMP + TCP port reachability +
     local kernel/binary readiness checks when no listener is active.
"""

import array
import base64
import hashlib
import ipaddress
import math
import os
import re
import secrets
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import sys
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
RAW_PAQET_PREFIX = b"VXPQT1:"


def _get_local_ipv4_for_target(target_ip: str) -> str:
    """Determine source IPv4 address used to reach target_ip (for TCP pseudo-header)."""
    if target_ip.startswith("127."):
        return "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target_ip, 9))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def _internet_checksum(data: bytes | bytearray | memoryview) -> int:
    """Compute RFC 1071 16-bit one's complement checksum using C-level 16-bit array sum."""
    if len(data) & 1:
        data = bytes(data) + b"\x00"
    arr = array.array("H")
    arr.frombytes(data)
    total = sum(arr)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    if sys.byteorder == "little":
        total = ((total & 0xFF) << 8) | ((total >> 8) & 0xFF)
    return (~total) & 0xFFFF


def _build_tcp_pa_segment(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes | bytearray | memoryview,
    seq: int = 1,
    ack: int = 1,
    flags: int = 0x18,
) -> bytearray:
    """Build a raw TCP segment (default flags 0x18 = PSH+ACK, matching Paqet)."""
    seg_len = 20 + len(payload)
    buf = bytearray(12 + seg_len)
    buf[0:4] = socket.inet_aton(src_ip)
    buf[4:8] = socket.inet_aton(dst_ip)
    struct.pack_into("!BBH", buf, 8, 0, socket.IPPROTO_TCP, seg_len)
    struct.pack_into(
        "!HHLLBBHHH",
        buf,
        12,
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,  # data offset = 5 (20 bytes)
        flags & 0xFF,
        65535,
        0,
        0,
    )
    buf[32:] = payload
    csum = _internet_checksum(buf)
    struct.pack_into("!H", buf, 12 + 16, csum)
    return buf[12:]


def _parse_ipv4_tcp_packet(data: bytes) -> Optional[Tuple[int, int, int, bytes]]:
    """Parse an incoming IPv4+TCP raw packet into (src_port, dst_port, flags, payload)."""
    if len(data) < 40 or (data[0] >> 4) != 4 or data[9] != 6:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 20:
        return None
    tcp = data[ihl:]
    data_off = (tcp[12] >> 4) * 4
    if data_off < 20 or len(tcp) < data_off:
        return None
    src_port, dst_port = struct.unpack("!HH", tcp[0:4])
    flags = tcp[13]
    return src_port, dst_port, flags, tcp[data_off:]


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


def _ws_xor_mask(payload: bytes, mask_key: bytes) -> bytes:
    """Fast C-speed XOR masking/unmasking for RFC 6455 WebSocket frames."""
    if not payload or mask_key == b"\x00\x00\x00\x00":
        return payload
    n = len(payload)
    full_mask = (mask_key * ((n + 3) // 4))[:n]
    return (int.from_bytes(payload, "little") ^ int.from_bytes(full_mask, "little")).to_bytes(n, "little")


def _ws_encode_frame(payload: bytes, mask: bool = False, opcode: int = 0x1) -> bytes:
    """Encode an RFC 6455 WebSocket frame (payload < 65536 bytes)."""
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
    masked = _ws_xor_mask(payload, mask_key)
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
    if length > 131072:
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
        payload = _ws_xor_mask(payload, mask_key)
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
        self._raw_tcp_sock: Optional[socket.socket] = None
        self._ssl_ctx: Optional[ssl.SSLContext] = None
        self.running = False
        self.raw_ip_supported = False
        self.raw_tcp_supported = False
        self.tls_supported = False
        self.last_error: Optional[str] = None
        self.firewall_note: Optional[str] = None
        self._ufw_opened_port: Optional[int] = None
        self.bound_port: int = self.port
        self._udp_up_runs: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._raw_up_runs: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._paqet_up_runs: Dict[Tuple[str, int, str], Dict[str, Any]] = {}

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

        # Raw TCP (Paqet PSH+ACK probe) requires root/CAP_NET_RAW
        try:
            raw_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                try:
                    raw_tcp_sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
                except OSError:
                    pass
            raw_tcp_sock.settimeout(0.5)
            self._raw_tcp_sock = raw_tcp_sock
            self.raw_tcp_supported = True
        except Exception:
            self._raw_tcp_sock = None
            self.raw_tcp_supported = False

        self.running = True
        self._threads = [
            threading.Thread(target=self._tcp_accept_loop, name="vortex-probe-tcp", daemon=True),
            threading.Thread(target=self._udp_loop, name="vortex-probe-udp", daemon=True),
        ]
        if self._raw_sock is not None:
            self._threads.append(
                threading.Thread(target=self._raw_ip_loop, name="vortex-probe-raw115", daemon=True)
            )
        if self._raw_tcp_sock is not None:
            self._threads.append(
                threading.Thread(target=self._raw_paqet_loop, name="vortex-probe-paqet", daemon=True)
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
        if self.raw_tcp_supported:
            caps.append("Paqet-TCP(PA)")
        return True, f"Probe listener active on :{self.bound_port} ({', '.join(caps)})"

    def stop(self) -> None:
        self._stop_event.set()
        self.running = False
        if self._ufw_opened_port is not None:
            self._manage_ufw(self._ufw_opened_port, allow=False)
        self.firewall_note = None
        for sock in (self._tcp_sock, self._udp_sock, self._raw_sock, self._raw_tcp_sock):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        self._tcp_sock = None
        self._udp_sock = None
        self._raw_sock = None
        self._raw_tcp_sock = None
        for th in self._threads:
            th.join(timeout=1.2)
        self._threads = []

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "port": self.bound_port if self.running else self.port,
            "token": self.token,
            "raw_ip_supported": self.raw_ip_supported,
            "raw_tcp_supported": self.raw_tcp_supported,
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
            parts = text.split(":", 5)
            if len(parts) >= 3 and parts[0] == "VXWS1" and parts[1] == self.token:
                cmd = parts[2]
                if cmd == "SPEED_UP":
                    total_bytes = 0
                    while not self._stop_event.is_set():
                        sub = _ws_read_frame(sock)
                        if sub is None:
                            return
                        sub_op, sub_pay = sub
                        if sub_op == 0x8:
                            return
                        if sub_op == 0x2:
                            total_bytes += len(sub_pay)
                        elif sub_op == 0x1:
                            sub_txt = sub_pay.decode("utf-8", errors="ignore")
                            if sub_txt == f"VXWS1:{self.token}:SPEED_END":
                                break
                    reply = f"VXWS1:SPEED_UP_OK:{total_bytes}".encode("utf-8")
                    sock.sendall(_ws_encode_frame(reply, mask=False, opcode=0x1))
                elif cmd == "SPEED_DOWN" and len(parts) >= 5:
                    try:
                        dur_sec = max(0.2, min(3.0, int(parts[3]) / 1000.0))
                        max_bytes = max(32768, min(64 * 1024 * 1024, int(parts[4])))
                    except ValueError:
                        return
                    chunk_frame = _ws_encode_frame(b"W" * 32768, mask=False, opcode=0x2)
                    sent = 0
                    deadline = time.perf_counter() + dur_sec
                    while not self._stop_event.is_set() and sent < max_bytes and time.perf_counter() < deadline:
                        sock.sendall(chunk_frame)
                        sent += 32768
                    end_reply = f"VXWS1:SPEED_DOWN_END:{sent}".encode("utf-8")
                    sock.sendall(_ws_encode_frame(end_reply, mask=False, opcode=0x1))
                else:
                    reply = f"VXWS1:OK:{cmd}".encode("utf-8")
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
                        caps = f"raw115={int(self.raw_ip_supported)},tls={int(self.tls_supported)},paqet={int(self.raw_tcp_supported)},speed=1"
                        sock.sendall(f"VXTCP1:HELLO_OK:{caps}\n".encode("utf-8"))
                    elif cmd == "PING" and len(parts) >= 4:
                        sock.sendall(f"VXTCP1:OK:{parts[3]}\n".encode("utf-8"))
                    elif cmd == "BURST" and len(parts) >= 4:
                        sock.sendall(f"VXTCP1:BURST_OK:{len(line)}\n".encode("utf-8"))
                    elif cmd == "SPEED_UP":
                        total_bytes = len(buf)
                        buf = b""
                        t_first = time.perf_counter() if total_bytes > 0 else None
                        while not self._stop_event.is_set():
                            chunk = sock.recv(65536)
                            if not chunk:
                                break
                            if t_first is None:
                                t_first = time.perf_counter()
                            total_bytes += len(chunk)
                        dt_ms = max(1.0, (time.perf_counter() - (t_first or time.perf_counter())) * 1000.0)
                        sock.sendall(f"VXTCP1:SPEED_UP_OK:{total_bytes}:{dt_ms:.2f}\n".encode("utf-8"))
                        return
                    elif cmd == "SPEED_DOWN" and len(parts) >= 5:
                        try:
                            dur_sec = max(0.2, min(3.0, int(parts[3]) / 1000.0))
                            max_bytes = max(65536, min(64 * 1024 * 1024, int(parts[4])))
                        except ValueError:
                            return
                        payload = b"X" * 65536
                        sent = 0
                        deadline = time.perf_counter() + dur_sec
                        while not self._stop_event.is_set() and sent < max_bytes and time.perf_counter() < deadline:
                            sock.sendall(payload)
                            sent += len(payload)
                        return
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 524288:
                break

    def _udp_send_burst(
        self,
        addr: Tuple[str, int],
        magic: str,
        run_id: str,
        pad_bytes: int,
        duration_ms: int,
        max_pkts: int,
    ) -> None:
        sock = self._udp_sock
        if sock is None:
            return
        dur_sec = max(0.2, min(3.0, duration_ms / 1000.0))
        limit_pkts = max(10, min(30000, max_pkts))
        pkt_size = max(64, min(1400, pad_bytes))
        pkt = bytearray(b"D" * pkt_size)
        t_start = time.perf_counter()
        deadline = t_start + dur_sec
        sent = 0
        try:
            while not self._stop_event.is_set() and sent < limit_pkts and time.perf_counter() < deadline:
                hdr = f"{magic}:D:{run_id}:{sent}:".encode("utf-8")
                pkt[:len(hdr)] = hdr
                sock.sendto(pkt, addr)
                sent += 1
                if sent % 64 == 0:
                    time.sleep(0)
            span_ms = max(1.0, (time.perf_counter() - t_start) * 1000.0)
            end_pkt = f"{magic}:DOWN_END:{run_id}:{sent}:{span_ms:.2f}".encode("utf-8")
            for _ in range(3):
                if self._stop_event.is_set():
                    break
                sock.sendto(end_pkt, addr)
                time.sleep(0.005)
        except OSError:
            pass

    def _raw_send_burst(
        self,
        target_ip: str,
        run_id: str,
        pad_bytes: int,
        duration_ms: int,
        max_pkts: int,
    ) -> None:
        sock = self._raw_sock
        if sock is None:
            return
        dur_sec = max(0.2, min(3.0, duration_ms / 1000.0))
        limit_pkts = max(10, min(30000, max_pkts))
        pkt_size = max(64, min(1380, pad_bytes))
        pkt = bytearray(b"R" * pkt_size)
        t_start = time.perf_counter()
        deadline = t_start + dur_sec
        sent = 0
        try:
            while not self._stop_event.is_set() and sent < limit_pkts and time.perf_counter() < deadline:
                hdr = RAW_L2TP_PREFIX + f"D:{run_id}:{sent}:".encode("utf-8")
                pkt[:len(hdr)] = hdr
                sock.sendto(pkt, (target_ip, 0))
                sent += 1
                if sent % 64 == 0:
                    time.sleep(0)
            span_ms = max(1.0, (time.perf_counter() - t_start) * 1000.0)
            end_pkt = RAW_L2TP_PREFIX + f"DOWN_END:{run_id}:{sent}:{span_ms:.2f}".encode("utf-8")
            for _ in range(3):
                if self._stop_event.is_set():
                    break
                sock.sendto(end_pkt, (target_ip, 0))
                time.sleep(0.005)
        except OSError:
            pass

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
                parts = head.split(":", 6)
                if len(parts) >= 3 and parts[0] in ("VXUDP1", "VXL2U1", "VXWG01"):
                    magic = parts[0]
                    if parts[1] != self.token:
                        if parts[2] == "HELLO":
                            self._udp_sock.sendto(b"VXUDP1:AUTH_ERR", addr)
                        continue
                    cmd = parts[2]
                    if magic == "VXUDP1" and cmd == "HELLO":
                        caps = f"raw115={int(self.raw_ip_supported)},tls={int(self.tls_supported)},paqet={int(self.raw_tcp_supported)},speed=1"
                        self._udp_sock.sendto(f"VXUDP1:HELLO_OK:{caps}".encode("utf-8"), addr)
                    elif cmd == "UP_START" and len(parts) >= 4:
                        run_id = parts[3]
                        now = time.perf_counter()
                        stale = [k for k, v in self._udp_up_runs.items() if now - v["created"] > 30.0]
                        for k in stale:
                            self._udp_up_runs.pop(k, None)
                        self._udp_up_runs[(addr[0], run_id)] = {
                            "bytes": 0,
                            "pkts": 0,
                            "first_ts": None,
                            "last_ts": None,
                            "created": now,
                        }
                        self._udp_sock.sendto(f"{magic}:UP_READY:{run_id}".encode("utf-8"), addr)
                    elif cmd == "D" and len(parts) >= 4:
                        run_id = parts[3]
                        key = (addr[0], run_id)
                        now = time.perf_counter()
                        st = self._udp_up_runs.get(key)
                        if st is None:
                            st = {"bytes": 0, "pkts": 0, "first_ts": now, "last_ts": now, "created": now}
                            self._udp_up_runs[key] = st
                        if st["first_ts"] is None:
                            st["first_ts"] = now
                        st["last_ts"] = now
                        st["bytes"] += len(data)
                        st["pkts"] += 1
                    elif cmd == "UP_END" and len(parts) >= 4:
                        run_id = parts[3]
                        st = self._udp_up_runs.get((addr[0], run_id))
                        rx_bytes = st["bytes"] if st else 0
                        rx_pkts = st["pkts"] if st else 0
                        if st and st["first_ts"] and st["last_ts"] and st["last_ts"] > st["first_ts"]:
                            span_ms = max(1.0, (st["last_ts"] - st["first_ts"]) * 1000.0)
                        else:
                            span_ms = 1.0
                        self._udp_sock.sendto(
                            f"{magic}:UP_OK:{run_id}:{rx_bytes}:{rx_pkts}:{span_ms:.2f}".encode("utf-8"),
                            addr,
                        )
                    elif cmd == "DOWN_START" and len(parts) >= 7:
                        run_id = parts[3]
                        pad_bytes = int(parts[4])
                        duration_ms = int(parts[5])
                        max_pkts = int(parts[6])
                        threading.Thread(
                            target=self._udp_send_burst,
                            args=(addr, magic, run_id, pad_bytes, duration_ms, max_pkts),
                            daemon=True,
                        ).start()
                    else:
                        reply = f"{magic}:OK:{cmd}".encode("utf-8")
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
                body = payload[len(RAW_L2TP_PREFIX):len(RAW_L2TP_PREFIX) + 128].decode("utf-8", errors="ignore")
                parts = body.split(":", 6)
                if len(parts) >= 2 and parts[0] == self.token:
                    cmd = parts[1]
                    if cmd == "HELLO":
                        caps = f"raw115={int(self.raw_ip_supported)},tls={int(self.tls_supported)},paqet={int(self.raw_tcp_supported)},speed=1"
                        reply = RAW_L2TP_PREFIX + f"HELLO_OK:{caps}".encode("utf-8")
                        self._raw_sock.sendto(reply, (addr[0], 0))
                    elif cmd == "UP_START" and len(parts) >= 3:
                        run_id = parts[2]
                        now = time.perf_counter()
                        stale = [k for k, v in self._raw_up_runs.items() if now - v["created"] > 30.0]
                        for k in stale:
                            self._raw_up_runs.pop(k, None)
                        self._raw_up_runs[(addr[0], run_id)] = {
                            "bytes": 0,
                            "pkts": 0,
                            "first_ts": None,
                            "last_ts": None,
                            "created": now,
                        }
                        self._raw_sock.sendto(RAW_L2TP_PREFIX + f"UP_READY:{run_id}".encode("utf-8"), (addr[0], 0))
                    elif cmd == "D" and len(parts) >= 3:
                        run_id = parts[2]
                        key = (addr[0], run_id)
                        now = time.perf_counter()
                        st = self._raw_up_runs.get(key)
                        if st is None:
                            st = {"bytes": 0, "pkts": 0, "first_ts": now, "last_ts": now, "created": now}
                            self._raw_up_runs[key] = st
                        if st["first_ts"] is None:
                            st["first_ts"] = now
                        st["last_ts"] = now
                        st["bytes"] += len(payload)
                        st["pkts"] += 1
                    elif cmd == "UP_END" and len(parts) >= 3:
                        run_id = parts[2]
                        st = self._raw_up_runs.get((addr[0], run_id))
                        rx_bytes = st["bytes"] if st else 0
                        rx_pkts = st["pkts"] if st else 0
                        if st and st["first_ts"] and st["last_ts"] and st["last_ts"] > st["first_ts"]:
                            span_ms = max(1.0, (st["last_ts"] - st["first_ts"]) * 1000.0)
                        else:
                            span_ms = 1.0
                        self._raw_sock.sendto(
                            RAW_L2TP_PREFIX + f"UP_OK:{run_id}:{rx_bytes}:{rx_pkts}:{span_ms:.2f}".encode("utf-8"),
                            (addr[0], 0),
                        )
                    elif cmd == "DOWN_START" and len(parts) >= 6:
                        run_id = parts[2]
                        pad_bytes = int(parts[3])
                        duration_ms = int(parts[4])
                        max_pkts = int(parts[5])
                        threading.Thread(
                            target=self._raw_send_burst,
                            args=(addr[0], run_id, pad_bytes, duration_ms, max_pkts),
                            daemon=True,
                        ).start()
                    else:
                        reply = RAW_L2TP_PREFIX + f"OK:{cmd}".encode("utf-8")
                        self._raw_sock.sendto(reply, (addr[0], 0))
            except Exception:
                continue


    def _raw_paqet_send_burst(
        self,
        target_ip: str,
        dst_port: int,
        run_id: str,
        pad_bytes: int,
        duration_ms: int,
        max_pkts: int,
    ) -> None:
        sock = self._raw_tcp_sock
        if sock is None:
            return
        dur_sec = max(0.2, min(3.0, duration_ms / 1000.0))
        limit_pkts = max(10, min(30000, max_pkts))
        pkt_size = max(64, min(1340, pad_bytes))
        src_ip = _get_local_ipv4_for_target(target_ip)
        payload = bytearray(b"P" * pkt_size)
        t_start = time.perf_counter()
        deadline = t_start + dur_sec
        sent = 0
        try:
            while not self._stop_event.is_set() and sent < limit_pkts and time.perf_counter() < deadline:
                hdr = RAW_PAQET_PREFIX + f"D:{run_id}:{sent}:".encode("utf-8")
                payload[:len(hdr)] = hdr
                seg = _build_tcp_pa_segment(src_ip, target_ip, self.bound_port, dst_port, payload, seq=sent + 1)
                sock.sendto(seg, (target_ip, 0))
                sent += 1
                if sent % 64 == 0:
                    time.sleep(0)
            span_ms = max(1.0, (time.perf_counter() - t_start) * 1000.0)
            end_payload = RAW_PAQET_PREFIX + f"DOWN_END:{run_id}:{sent}:{span_ms:.2f}".encode("utf-8")
            end_seg = _build_tcp_pa_segment(src_ip, target_ip, self.bound_port, dst_port, end_payload, seq=sent + 1)
            for _ in range(3):
                if self._stop_event.is_set():
                    break
                sock.sendto(end_seg, (target_ip, 0))
                time.sleep(0.005)
        except OSError:
            pass

    def _raw_paqet_loop(self) -> None:
        local_ip_cache: Dict[str, str] = {}
        while not self._stop_event.is_set() and self._raw_tcp_sock is not None:
            try:
                data, addr = self._raw_tcp_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = _parse_ipv4_tcp_packet(data)
            if parsed is None:
                continue
            src_port, dst_port, _flags, payload = parsed
            if dst_port != self.bound_port or not payload.startswith(RAW_PAQET_PREFIX):
                continue
            try:
                body = payload[len(RAW_PAQET_PREFIX):len(RAW_PAQET_PREFIX) + 128].decode("utf-8", errors="ignore")
                parts = body.split(":", 6)
                if len(parts) < 2:
                    continue
                cmd = parts[1]
                src_ip_opt = local_ip_cache.get(addr[0])
                if not src_ip_opt:
                    src_ip_opt = _get_local_ipv4_for_target(addr[0])
                    local_ip_cache[addr[0]] = src_ip_opt
                reply_src_ip: str = src_ip_opt

                def _send_reply(reply_payload: bytes) -> None:
                    if self._raw_tcp_sock is None:
                        return
                    seg = _build_tcp_pa_segment(reply_src_ip, addr[0], self.bound_port, src_port, reply_payload)
                    self._raw_tcp_sock.sendto(seg, (addr[0], 0))

                if parts[0] != self.token:
                    if cmd == "HELLO":
                        _send_reply(RAW_PAQET_PREFIX + b"AUTH_ERR")
                    continue

                if cmd == "HELLO":
                    caps = f"raw115={int(self.raw_ip_supported)},tls={int(self.tls_supported)},paqet={int(self.raw_tcp_supported)},speed=1"
                    _send_reply(RAW_PAQET_PREFIX + f"HELLO_OK:{caps}".encode("utf-8"))
                elif cmd == "UP_START" and len(parts) >= 3:
                    run_id = parts[2]
                    now = time.perf_counter()
                    stale = [k for k, v in self._paqet_up_runs.items() if now - v["created"] > 30.0]
                    for k in stale:
                        self._paqet_up_runs.pop(k, None)
                    self._paqet_up_runs[(addr[0], src_port, run_id)] = {
                        "bytes": 0,
                        "pkts": 0,
                        "first_ts": None,
                        "last_ts": None,
                        "created": now,
                    }
                    _send_reply(RAW_PAQET_PREFIX + f"UP_READY:{run_id}".encode("utf-8"))
                elif cmd == "D" and len(parts) >= 3:
                    run_id = parts[2]
                    key = (addr[0], src_port, run_id)
                    now = time.perf_counter()
                    st = self._paqet_up_runs.get(key)
                    if st is None:
                        st = {"bytes": 0, "pkts": 0, "first_ts": now, "last_ts": now, "created": now}
                        self._paqet_up_runs[key] = st
                    if st["first_ts"] is None:
                        st["first_ts"] = now
                    st["last_ts"] = now
                    st["bytes"] += len(payload)
                    st["pkts"] += 1
                elif cmd == "UP_END" and len(parts) >= 3:
                    run_id = parts[2]
                    st = self._paqet_up_runs.get((addr[0], src_port, run_id))
                    rx_bytes = st["bytes"] if st else 0
                    rx_pkts = st["pkts"] if st else 0
                    if st and st["first_ts"] and st["last_ts"] and st["last_ts"] > st["first_ts"]:
                        span_ms = max(1.0, (st["last_ts"] - st["first_ts"]) * 1000.0)
                    else:
                        span_ms = 1.0
                    _send_reply(RAW_PAQET_PREFIX + f"UP_OK:{run_id}:{rx_bytes}:{rx_pkts}:{span_ms:.2f}".encode("utf-8"))
                elif cmd == "DOWN_START" and len(parts) >= 6:
                    run_id = parts[2]
                    pad_bytes = int(parts[3])
                    duration_ms = int(parts[4])
                    max_pkts = int(parts[5])
                    threading.Thread(
                        target=self._raw_paqet_send_burst,
                        args=(addr[0], src_port, run_id, pad_bytes, duration_ms, max_pkts),
                        daemon=True,
                    ).start()
                elif cmd == "PING" and len(parts) >= 3:
                    _send_reply(RAW_PAQET_PREFIX + f"OK:{parts[2]}".encode("utf-8"))
                else:
                    _send_reply(RAW_PAQET_PREFIX + f"OK:{cmd}".encode("utf-8"))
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
                "raw_tcp_supported": os.geteuid() == 0 if hasattr(os, "geteuid") else False,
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
    pq_ready = Path("/usr/local/bin/paqet").exists() or shutil.which("paqet") is not None
    return {
        "l2tpv3_ready": l2tp_ready,
        "easytier_ready": et_ready,
        "paqet_ready": pq_ready,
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
    caps = {"raw115": False, "tls": False, "paqet": False, "speed": False}
    try:
        with socket.create_connection((target_ip, port), timeout=timeout_sec) as sock:
            sock.settimeout(timeout_sec)
            sock.sendall(f"VXTCP1:{token}:HELLO\n".encode("utf-8"))
            data = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            if data.startswith("VXTCP1:HELLO_OK:"):
                meta = data.split(":", 2)[2]
                caps["raw115"] = "raw115=1" in meta
                caps["tls"] = "tls=1" in meta
                caps["paqet"] = "paqet=1" in meta
                caps["speed"] = "speed=1" in meta
                return True, caps, None
            if data == "VXTCP1:AUTH_ERR":
                return False, caps, "Probe token mismatch between local and remote server"
            return False, caps, "Port open, but not a VortexL2 probe listener"
    except Exception as exc:
        return False, caps, str(exc)


def _probe_udp_hello(target_ip: str, port: int, token: str, timeout_sec: float = 2.5) -> Tuple[bool, Dict[str, bool], Optional[str]]:
    caps = {"raw115": False, "tls": False, "paqet": False, "speed": False}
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
            caps["paqet"] = "paqet=1" in meta
            caps["speed"] = "speed=1" in meta
            return True, caps, None
        if text == "VXUDP1:AUTH_ERR":
            return False, caps, "Probe token mismatch between local and remote server"
        return False, caps, "Unexpected UDP response"
    except Exception as exc:
        return False, caps, str(exc)
    finally:
        sock.close()


def _parse_hello_caps(meta: str, default_raw115: bool = False, default_paqet: bool = False) -> Dict[str, bool]:
    return {
        "raw115": True if default_raw115 else ("raw115=1" in meta),
        "tls": "tls=1" in meta,
        "paqet": True if default_paqet else ("paqet=1" in meta),
        "speed": "speed=1" in meta,
    }


def _probe_raw_hello(target_ip: str, token: str, timeout_sec: float = 2.0) -> Tuple[bool, Dict[str, bool]]:
    caps = {"raw115": False, "tls": False, "paqet": False, "speed": False}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, 115)
    except Exception:
        return False, caps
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
            payload = data[ihl:]
            if payload.startswith(expected):
                meta = payload[len(RAW_L2TP_PREFIX):].decode("utf-8", errors="ignore")
                return True, _parse_hello_caps(meta, default_raw115=True)
    except Exception:
        return False, caps
    finally:
        sock.close()
    return False, caps


def _probe_raw_paqet_hello(
    target_ip: str,
    port: int,
    token: str,
    timeout_sec: float = 2.0,
) -> Tuple[bool, Dict[str, bool], Optional[str]]:
    """Fallback HELLO over unsolicited raw TCP PSH+ACK (Paqet wire pattern)."""
    caps = {"raw115": False, "tls": False, "paqet": False, "speed": False}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except Exception as exc:
        return False, caps, str(exc)

    src_ip = _get_local_ipv4_for_target(target_ip)
    client_port = secrets.randbelow(20000) + 40000
    if client_port == port:
        client_port += 1

    expected_ok = RAW_PAQET_PREFIX + b"HELLO_OK"
    expected_err = RAW_PAQET_PREFIX + b"AUTH_ERR"
    hello_seg = _build_tcp_pa_segment(
        src_ip,
        target_ip,
        client_port,
        port,
        RAW_PAQET_PREFIX + f"{token}:HELLO".encode("utf-8"),
        seq=1,
    )
    try:
        for _ in range(2):
            sock.sendto(hello_seg, (target_ip, 0))
            deadline = time.perf_counter() + max(0.3, min(1.0, timeout_sec))
            while time.perf_counter() < deadline:
                sock.settimeout(max(0.05, deadline - time.perf_counter()))
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    break
                if addr[0] != target_ip:
                    continue
                parsed = _parse_ipv4_tcp_packet(data)
                if parsed is None:
                    continue
                sp, dp, _fl, pay = parsed
                if sp != port or dp != client_port:
                    continue
                if pay.startswith(expected_ok):
                    meta = pay[len(RAW_PAQET_PREFIX):].decode("utf-8", errors="ignore")
                    return True, _parse_hello_caps(meta, default_paqet=True), None
                if pay.startswith(expected_err):
                    return False, caps, "Probe token mismatch between local and remote server"
    except Exception as exc:
        return False, caps, str(exc)
    finally:
        sock.close()
    return False, caps, None


def _recv_exact_sock(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF during SOCKS5 handshake")
        buf.extend(chunk)
    return bytes(buf)


def _socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dst_host: str,
    dst_port: int,
    username: str = "",
    password: str = "",
    timeout_sec: float = 5.0,
) -> socket.socket:
    """Open a TCP connection through an RFC 1928/1929 SOCKS5 proxy."""
    sock = socket.create_connection((proxy_host, int(proxy_port)), timeout=timeout_sec)
    try:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        sock.settimeout(timeout_sec)
        methods = b"\x00\x02" if username else b"\x00"
        sock.sendall(bytes([0x05, len(methods)]) + methods)
        ver, chosen = _recv_exact_sock(sock, 2)
        if ver != 0x05:
            raise RuntimeError(f"Invalid SOCKS version from proxy: {ver}")
        if chosen == 0x02:
            if not username:
                raise PermissionError("SOCKS5 proxy requires username/password authentication")
            u_b = username.encode("utf-8")[:255]
            p_b = (password or "").encode("utf-8")[:255]
            sock.sendall(bytes([0x01, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
            aver, astatus = _recv_exact_sock(sock, 2)
            if aver != 0x01 or astatus != 0x00:
                raise PermissionError("SOCKS5 username/password authentication rejected")
        elif chosen != 0x00:
            raise PermissionError(f"SOCKS5 proxy rejected auth methods (chosen={chosen})")

        try:
            ip_obj = ipaddress.ip_address(dst_host.strip("[]"))
            if ip_obj.version == 4:
                addr_part = b"\x01" + socket.inet_aton(ip_obj.compressed)
            else:
                addr_part = b"\x04" + socket.inet_pton(socket.AF_INET6, ip_obj.compressed)
        except ValueError:
            h_b = dst_host.encode("utf-8")[:255]
            addr_part = bytes([0x03, len(h_b)]) + h_b

        sock.sendall(b"\x05\x01\x00" + addr_part + struct.pack("!H", int(dst_port)))
        rver, rep, _rsv, atyp = _recv_exact_sock(sock, 4)
        if rver != 0x05:
            raise RuntimeError(f"Invalid SOCKS5 reply version: {rver}")
        if atyp == 0x01:
            _recv_exact_sock(sock, 6)
        elif atyp == 0x04:
            _recv_exact_sock(sock, 18)
        elif atyp == 0x03:
            dlen = _recv_exact_sock(sock, 1)[0]
            _recv_exact_sock(sock, dlen + 2)
        if rep != 0x00:
            reasons = {
                1: "general SOCKS server failure",
                2: "connection not allowed by ruleset",
                3: "network unreachable",
                4: "host unreachable",
                5: "connection refused (remote probe listener not running?)",
                6: "TTL expired",
            }
            raise OSError(f"SOCKS5 CONNECT failed ({reasons.get(rep, f'code {rep}')})")
        return sock
    except Exception:
        sock.close()
        raise


def _open_tcp_conn(
    target_ip: str,
    port: int,
    timeout_sec: float,
    socks5_proxy: Optional[Tuple[str, int, str, str]] = None,
) -> socket.socket:
    if socks5_proxy is not None:
        ph, pp, pu, pw = socks5_proxy
        return _socks5_connect(ph, pp, target_ip, port, pu, pw, timeout_sec=max(timeout_sec, 4.0))
    return socket.create_connection((target_ip, port), timeout=timeout_sec)


def _probe_tcp_echo(
    target_ip: str,
    port: int,
    token: str,
    count: int,
    timeout_sec: float,
    socks5_proxy: Optional[Tuple[str, int, str, str]] = None,
) -> Dict[str, Any]:
    rtts: List[float] = []
    throughput_mbps: Optional[float] = None
    note = ""
    pre_count = count if count <= 20 else min(3, count)
    try:
        with _open_tcp_conn(target_ip, port, timeout_sec, socks5_proxy=socks5_proxy) as sock:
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
                with _open_tcp_conn(target_ip, port, timeout_sec, socks5_proxy=socks5_proxy) as wsock:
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


def _combine_speed(tx_mbps: Optional[float], rx_mbps: Optional[float]) -> Optional[float]:
    vals = [v for v in (tx_mbps, rx_mbps) if v is not None and v > 0]
    if not vals:
        return None
    return round(sum(vals) / len(vals), 1)


def _speed_test_tcp(
    target_ip: str,
    port: int,
    token: str,
    duration_sec: float = 0.8,
    timeout_sec: float = 2.5,
    streams: int = 4,
    socks5_proxy: Optional[Tuple[str, int, str, str]] = None,
) -> Tuple[Optional[float], Optional[float]]:
    dur = max(0.2, min(3.0, duration_sec))
    max_bytes = 16 * 1024 * 1024
    chunk = b"X" * 65536
    io_timeout = max(timeout_sec, dur + 2.5)

    def _up_worker() -> Tuple[int, float, float, float]:
        try:
            with _open_tcp_conn(target_ip, port, timeout_sec, socks5_proxy=socks5_proxy) as sock:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                sock.settimeout(io_timeout)
                t_start = time.perf_counter()
                sock.sendall(f"VXTCP1:{token}:SPEED_UP\n".encode("utf-8"))
                sent = 0
                deadline = t_start + dur
                while sent < max_bytes and time.perf_counter() < deadline:
                    sock.sendall(chunk)
                    sent += len(chunk)
                sock.shutdown(socket.SHUT_WR)
                buf = b""
                while b"\n" not in buf and len(buf) < 1024:
                    part = sock.recv(1024)
                    if not part:
                        break
                    buf += part
                t_end = time.perf_counter()
                line = buf.split(b"\n", 1)[0].decode("utf-8", errors="ignore").strip()
                if line.startswith("VXTCP1:SPEED_UP_OK:"):
                    parts = line.split(":")
                    if len(parts) >= 3 and parts[2].isdigit():
                        srv_dt = 0.0
                        if len(parts) >= 4:
                            try:
                                srv_dt = float(parts[3]) / 1000.0
                            except ValueError:
                                srv_dt = 0.0
                        return int(parts[2]), t_start, t_end, srv_dt
        except Exception:
            pass
        return 0, 0.0, 0.0, 0.0

    def _down_worker() -> Tuple[int, float, float, float]:
        rx = 0
        t_start = 0.0
        t_first = 0.0
        t_end = 0.0
        try:
            with _open_tcp_conn(target_ip, port, timeout_sec, socks5_proxy=socks5_proxy) as sock:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                sock.settimeout(io_timeout)
                t_start = time.perf_counter()
                sock.sendall(f"VXTCP1:{token}:SPEED_DOWN:{int(dur * 1000)}:{max_bytes}\n".encode("utf-8"))
                while True:
                    part = sock.recv(65536)
                    if not part:
                        break
                    if t_first == 0.0:
                        t_first = time.perf_counter()
                    rx += len(part)
                t_end = time.perf_counter()
        except Exception:
            pass
        return rx, t_start, t_first, t_end

    with ThreadPoolExecutor(max_workers=streams) as pool:
        up_res = [r for r in pool.map(lambda _: _up_worker(), range(streams)) if r[0] > 0]
    up_bytes = sum(r[0] for r in up_res)
    if up_bytes > 0:
        wall_dt = max(r[2] for r in up_res) - min(r[1] for r in up_res)
        srv_dts = [r[3] for r in up_res if r[3] > 0]
        # Prefer server receive span when >50% of wall time (eliminates final shutdown RTT wait)
        up_dt = max(0.005, max(srv_dts) if (srv_dts and max(srv_dts) >= wall_dt * 0.5) else wall_dt)
        tx_mbps = round((up_bytes * 8.0) / (up_dt * 1_000_000.0), 1)
    else:
        tx_mbps = None

    with ThreadPoolExecutor(max_workers=streams) as pool:
        dn_res = [r for r in pool.map(lambda _: _down_worker(), range(streams)) if r[0] > 0]
    dn_bytes = sum(r[0] for r in dn_res)
    if dn_bytes > 0:
        span_first = max(r[3] for r in dn_res) - min(r[2] for r in dn_res)
        span_req = max(r[3] for r in dn_res) - min(r[1] for r in dn_res)
        dn_dt = max(0.005, span_first if span_first >= max(0.15, dur * 0.4) else span_req)
        rx_mbps = round((dn_bytes * 8.0) / (dn_dt * 1_000_000.0), 1)
    else:
        rx_mbps = None

    return tx_mbps, rx_mbps


def _speed_test_ws(
    target_ip: str,
    port: int,
    token: str,
    use_tls: bool = False,
    duration_sec: float = 0.8,
    timeout_sec: float = 2.5,
    streams: int = 4,
) -> Tuple[Optional[float], Optional[float]]:
    dur = max(0.2, min(3.0, duration_sec))
    max_bytes = 16 * 1024 * 1024
    io_timeout = max(timeout_sec, dur + 2.5)
    bulk_frame = _ws_encode_frame(b"W" * 32768, mask=True, opcode=0x2)

    def _open_ws() -> Tuple[socket.socket, socket.socket]:
        raw_sock = socket.create_connection((target_ip, port), timeout=timeout_sec)
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        raw_sock.settimeout(io_timeout)
        if use_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=target_ip)
            sock.settimeout(io_timeout)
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
            part = sock.recv(1024)
            if not part:
                break
            resp_buf.extend(part)
        if b"101 Switching Protocols" not in resp_buf:
            raise RuntimeError("WebSocket upgrade rejected")
        return sock, raw_sock

    def _up_worker() -> Tuple[int, float, float]:
        sock = raw_sock = None
        try:
            sock, raw_sock = _open_ws()
            t_start = time.perf_counter()
            sock.sendall(_ws_encode_frame(f"VXWS1:{token}:SPEED_UP".encode("utf-8"), mask=True, opcode=0x1))
            sent = 0
            deadline = t_start + dur
            while sent < max_bytes and time.perf_counter() < deadline:
                sock.sendall(bulk_frame)
                sent += 32768
            sock.sendall(_ws_encode_frame(f"VXWS1:{token}:SPEED_END".encode("utf-8"), mask=True, opcode=0x1))
            while True:
                frame = _ws_read_frame(sock)
                if frame is None:
                    break
                op, pay = frame
                if op == 0x1:
                    txt = pay.decode("utf-8", errors="ignore")
                    if txt.startswith("VXWS1:SPEED_UP_OK:"):
                        t_end = time.perf_counter()
                        val = txt.split(":", 3)[2]
                        return (int(val) if val.isdigit() else 0), t_start, t_end
        except Exception:
            pass
        finally:
            for s in (sock, raw_sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
        return 0, 0.0, 0.0

    def _down_worker() -> Tuple[int, float, float, float]:
        sock = raw_sock = None
        rx = 0
        t_start = 0.0
        t_first = 0.0
        t_end = 0.0
        try:
            sock, raw_sock = _open_ws()
            t_start = time.perf_counter()
            sock.sendall(
                _ws_encode_frame(
                    f"VXWS1:{token}:SPEED_DOWN:{int(dur * 1000)}:{max_bytes}".encode("utf-8"),
                    mask=True,
                    opcode=0x1,
                )
            )
            while True:
                frame = _ws_read_frame(sock)
                if frame is None:
                    break
                op, pay = frame
                if op == 0x2:
                    if t_first == 0.0:
                        t_first = time.perf_counter()
                    rx += len(pay)
                    t_end = time.perf_counter()
                elif op == 0x1:
                    txt = pay.decode("utf-8", errors="ignore")
                    if txt.startswith("VXWS1:SPEED_DOWN_END:"):
                        t_end = time.perf_counter()
                        break
        except Exception:
            pass
        finally:
            for s in (sock, raw_sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
        return rx, t_start, t_first, t_end

    with ThreadPoolExecutor(max_workers=streams) as pool:
        up_res = [r for r in pool.map(lambda _: _up_worker(), range(streams)) if r[0] > 0]
    up_bytes = sum(r[0] for r in up_res)
    if up_bytes > 0:
        up_dt = max(0.005, max(r[2] for r in up_res) - min(r[1] for r in up_res))
        tx_mbps = round((up_bytes * 8.0) / (up_dt * 1_000_000.0), 1)
    else:
        tx_mbps = None

    with ThreadPoolExecutor(max_workers=streams) as pool:
        dn_res = [r for r in pool.map(lambda _: _down_worker(), range(streams)) if r[0] > 0]
    dn_bytes = sum(r[0] for r in dn_res)
    if dn_bytes > 0:
        span_first = max(r[3] for r in dn_res) - min(r[2] for r in dn_res)
        span_req = max(r[3] for r in dn_res) - min(r[1] for r in dn_res)
        dn_dt = max(0.005, span_first if span_first >= max(0.15, dur * 0.4) else span_req)
        rx_mbps = round((dn_bytes * 8.0) / (dn_dt * 1_000_000.0), 1)
    else:
        rx_mbps = None

    return tx_mbps, rx_mbps


def _speed_test_udp(
    target_ip: str,
    port: int,
    token: str,
    magic: str,
    pad_bytes: int,
    duration_sec: float = 0.7,
    timeout_sec: float = 2.0,
) -> Tuple[Optional[float], Optional[float]]:
    dur = max(0.2, min(3.0, duration_sec))
    max_pkts = 30000
    pkt_size = max(64, min(1400, pad_bytes))
    tx_mbps: Optional[float] = None
    rx_mbps: Optional[float] = None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
        except OSError:
            pass
    try:
        # Upload (TX)
        run_up = secrets.token_hex(4)
        ready = False
        sock.settimeout(min(0.5, timeout_sec))
        for _ in range(3):
            try:
                sock.sendto(f"{magic}:{token}:UP_START:{run_up}".encode("utf-8"), (target_ip, port))
                data, _ = sock.recvfrom(1024)
                if data.decode("utf-8", errors="ignore").strip() == f"{magic}:UP_READY:{run_up}":
                    ready = True
                    break
            except socket.timeout:
                continue
        if ready:
            pkt = bytearray(b"U" * pkt_size)
            t_send0 = time.perf_counter()
            deadline = t_send0 + dur
            seq = 0
            while seq < max_pkts and time.perf_counter() < deadline:
                hdr = f"{magic}:{token}:D:{run_up}:{seq}:".encode("utf-8")
                pkt[:len(hdr)] = hdr
                sock.sendto(pkt, (target_ip, port))
                seq += 1
                if seq % 64 == 0:
                    time.sleep(0)
            send_dt = max(0.005, time.perf_counter() - t_send0)
            sock.settimeout(min(0.5, timeout_sec))
            for _ in range(3):
                try:
                    sock.sendto(f"{magic}:{token}:UP_END:{run_up}".encode("utf-8"), (target_ip, port))
                    data, _ = sock.recvfrom(1024)
                    txt = data.decode("utf-8", errors="ignore").strip()
                    if txt.startswith(f"{magic}:UP_OK:{run_up}:"):
                        parts = txt.split(":")
                        if len(parts) >= 6:
                            rx_bytes = int(parts[3])
                            span_sec = float(parts[5]) / 1000.0
                            if rx_bytes > 0:
                                tx_mbps = round((rx_bytes * 8.0) / (max(send_dt, span_sec) * 1_000_000.0), 1)
                        break
                except socket.timeout:
                    continue

        # Download (RX) — retry DOWN_START up to 3 times if first packet drops
        dn_bytes = 0
        first_rx: Optional[float] = None
        last_rx: Optional[float] = None
        srv_span_sec: Optional[float] = None
        for _attempt in range(3):
            dn_bytes = 0
            first_rx = None
            last_rx = None
            srv_span_sec = None
            run_dn = secrets.token_hex(4)
            sock.sendto(
                f"{magic}:{token}:DOWN_START:{run_dn}:{pkt_size}:{int(dur * 1000)}:{max_pkts}".encode("utf-8"),
                (target_ip, port),
            )
            sock.settimeout(0.35)
            dn_deadline = time.perf_counter() + dur + 1.2
            data_prefix = f"{magic}:D:{run_dn}:".encode("utf-8")
            end_prefix = f"{magic}:DOWN_END:{run_dn}:".encode("utf-8")
            while time.perf_counter() < dn_deadline:
                try:
                    data, _ = sock.recvfrom(4096)
                    now = time.perf_counter()
                    if data.startswith(data_prefix):
                        if first_rx is None:
                            first_rx = now
                        last_rx = now
                        dn_bytes += len(data)
                    elif data.startswith(end_prefix):
                        ep = data.decode("utf-8", errors="ignore").split(":")
                        if len(ep) >= 5:
                            try:
                                srv_span_sec = float(ep[4]) / 1000.0
                            except ValueError:
                                pass
                        break
                except socket.timeout:
                    break
            if dn_bytes > 0:
                break
        if dn_bytes > 0 and first_rx is not None and last_rx is not None:
            min_dt = (srv_span_sec * 0.9) if srv_span_sec else (dur * 0.85)
            dn_dt = max(0.005, last_rx - first_rx, min_dt)
            rx_mbps = round((dn_bytes * 8.0) / (dn_dt * 1_000_000.0), 1)
    except Exception:
        pass
    finally:
        sock.close()
    return tx_mbps, rx_mbps


def _speed_test_raw_ip(
    target_ip: str,
    token: str,
    pad_bytes: int = 1360,
    duration_sec: float = 0.7,
    timeout_sec: float = 2.0,
) -> Tuple[Optional[float], Optional[float]]:
    dur = max(0.2, min(3.0, duration_sec))
    max_pkts = 30000
    pkt_size = max(64, min(1380, pad_bytes))
    tx_mbps: Optional[float] = None
    rx_mbps: Optional[float] = None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, 115)
    except Exception:
        return None, None
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
        except OSError:
            pass
    try:
        # Upload (TX)
        run_up = secrets.token_hex(4)
        ready = False
        ready_expected = RAW_L2TP_PREFIX + f"UP_READY:{run_up}".encode("utf-8")
        for _ in range(3):
            sock.sendto(RAW_L2TP_PREFIX + f"{token}:UP_START:{run_up}".encode("utf-8"), (target_ip, 0))
            deadline = time.perf_counter() + min(0.5, timeout_sec)
            while time.perf_counter() < deadline:
                sock.settimeout(max(0.05, deadline - time.perf_counter()))
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    break
                if addr[0] != target_ip or len(data) < 24:
                    continue
                ihl = (data[0] & 0x0F) * 4
                if data[ihl:] == ready_expected:
                    ready = True
                    break
            if ready:
                break

        if ready:
            pkt = bytearray(b"R" * pkt_size)
            t_send0 = time.perf_counter()
            deadline = t_send0 + dur
            seq = 0
            while seq < max_pkts and time.perf_counter() < deadline:
                hdr = RAW_L2TP_PREFIX + f"{token}:D:{run_up}:{seq}:".encode("utf-8")
                pkt[:len(hdr)] = hdr
                sock.sendto(pkt, (target_ip, 0))
                seq += 1
                if seq % 64 == 0:
                    time.sleep(0)
            send_dt = max(0.005, time.perf_counter() - t_send0)
            ok_prefix = RAW_L2TP_PREFIX + f"UP_OK:{run_up}:".encode("utf-8")
            got_ok = False
            for _ in range(3):
                sock.sendto(RAW_L2TP_PREFIX + f"{token}:UP_END:{run_up}".encode("utf-8"), (target_ip, 0))
                deadline = time.perf_counter() + min(0.5, timeout_sec)
                while time.perf_counter() < deadline:
                    sock.settimeout(max(0.05, deadline - time.perf_counter()))
                    try:
                        data, addr = sock.recvfrom(4096)
                    except socket.timeout:
                        break
                    if addr[0] != target_ip or len(data) < 24:
                        continue
                    ihl = (data[0] & 0x0F) * 4
                    payload = data[ihl:]
                    if payload.startswith(ok_prefix):
                        parts = payload[len(RAW_L2TP_PREFIX):].decode("utf-8", errors="ignore").split(":")
                        if len(parts) >= 5:
                            rx_bytes = int(parts[2])
                            span_sec = float(parts[4]) / 1000.0
                            if rx_bytes > 0:
                                tx_mbps = round((rx_bytes * 8.0) / (max(send_dt, span_sec) * 1_000_000.0), 1)
                        got_ok = True
                        break
                if got_ok:
                    break

        # Download (RX) — retry DOWN_START up to 3 times if first packet drops
        dn_bytes = 0
        first_rx: Optional[float] = None
        last_rx: Optional[float] = None
        srv_span_sec: Optional[float] = None
        for _attempt in range(3):
            dn_bytes = 0
            first_rx = None
            last_rx = None
            srv_span_sec = None
            run_dn = secrets.token_hex(4)
            sock.sendto(
                RAW_L2TP_PREFIX + f"{token}:DOWN_START:{run_dn}:{pkt_size}:{int(dur * 1000)}:{max_pkts}".encode("utf-8"),
                (target_ip, 0),
            )
            sock.settimeout(0.35)
            dn_deadline = time.perf_counter() + dur + 1.2
            data_prefix = RAW_L2TP_PREFIX + f"D:{run_dn}:".encode("utf-8")
            end_prefix = RAW_L2TP_PREFIX + f"DOWN_END:{run_dn}:".encode("utf-8")
            while time.perf_counter() < dn_deadline:
                try:
                    data, addr = sock.recvfrom(4096)
                    if addr[0] != target_ip or len(data) < 24:
                        continue
                    ihl = (data[0] & 0x0F) * 4
                    payload = data[ihl:]
                    now = time.perf_counter()
                    if payload.startswith(data_prefix):
                        if first_rx is None:
                            first_rx = now
                        last_rx = now
                        dn_bytes += len(payload)
                    elif payload.startswith(end_prefix):
                        ep = payload[len(RAW_L2TP_PREFIX):].decode("utf-8", errors="ignore").split(":")
                        if len(ep) >= 4:
                            try:
                                srv_span_sec = float(ep[3]) / 1000.0
                            except ValueError:
                                pass
                        break
                except socket.timeout:
                    break
            if dn_bytes > 0:
                break
        if dn_bytes > 0 and first_rx is not None and last_rx is not None:
            min_dt = (srv_span_sec * 0.9) if srv_span_sec else (dur * 0.85)
            dn_dt = max(0.005, last_rx - first_rx, min_dt)
            rx_mbps = round((dn_bytes * 8.0) / (dn_dt * 1_000_000.0), 1)
    except Exception:
        pass
    finally:
        sock.close()
    return tx_mbps, rx_mbps


def _probe_raw_paqet_tcp(
    target_ip: str,
    port: int,
    token: str,
    count: int,
    timeout_sec: float,
) -> Dict[str, Any]:
    """Send unsolicited raw TCP PSH+ACK packets (Paqet wire pattern) and measure RTT/loss."""
    rtts: List[float] = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except PermissionError:
        res = _summarize_rtts([], count)
        res["status"] = "skipped"
        res["note"] = "Requires root privileges for raw TCP PSH+ACK probe"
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

    src_ip = _get_local_ipv4_for_target(target_ip)
    client_port = secrets.randbelow(20000) + 40000
    if client_port == port:
        client_port += 1

    pkt_timeout = min(timeout_sec, 1.0) if count > 20 else timeout_sec
    sock.settimeout(pkt_timeout)
    pre_count = min(5, count)

    def _send_ping(seq: int) -> None:
        payload = RAW_PAQET_PREFIX + f"{token}:PING:{seq}".encode("utf-8")
        seg = _build_tcp_pa_segment(src_ip, target_ip, client_port, port, payload, seq=seq + 1)
        sock.sendto(seg, (target_ip, 0))

    try:
        for seq in range(pre_count):
            expected = RAW_PAQET_PREFIX + f"OK:{seq}".encode("utf-8")
            t0 = time.perf_counter()
            try:
                _send_ping(seq)
                deadline = time.perf_counter() + pkt_timeout
                while time.perf_counter() < deadline:
                    sock.settimeout(max(0.05, deadline - time.perf_counter()))
                    data, addr = sock.recvfrom(4096)
                    if addr[0] != target_ip:
                        continue
                    parsed = _parse_ipv4_tcp_packet(data)
                    if parsed is None:
                        continue
                    sp, dp, _fl, pay = parsed
                    if sp == port and dp == client_port and pay == expected:
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                        break
            except socket.timeout:
                continue

        if count > pre_count and rtts:
            if count <= 20:
                for seq in range(pre_count, count):
                    expected = RAW_PAQET_PREFIX + f"OK:{seq}".encode("utf-8")
                    t0 = time.perf_counter()
                    try:
                        _send_ping(seq)
                        deadline = time.perf_counter() + pkt_timeout
                        while time.perf_counter() < deadline:
                            sock.settimeout(max(0.05, deadline - time.perf_counter()))
                            data, addr = sock.recvfrom(4096)
                            if addr[0] != target_ip:
                                continue
                            parsed = _parse_ipv4_tcp_packet(data)
                            if parsed is None:
                                continue
                            sp, dp, _fl, pay = parsed
                            if sp == port and dp == client_port and pay == expected:
                                rtts.append((time.perf_counter() - t0) * 1000.0)
                                break
                    except socket.timeout:
                        continue
            else:
                send_times: Dict[int, float] = {}
                seen: set[int] = set()
                done_sending = threading.Event()
                prefix_ok = RAW_PAQET_PREFIX + b"OK:"

                def _recv_loop() -> None:
                    sock.settimeout(0.2)
                    drain_until: Optional[float] = None
                    while True:
                        if done_sending.is_set():
                            if drain_until is None:
                                drain_until = time.perf_counter() + min(1.5, pkt_timeout)
                            if time.perf_counter() >= drain_until or len(seen) >= (count - pre_count):
                                break
                        try:
                            data, addr = sock.recvfrom(4096)
                            if addr[0] != target_ip:
                                continue
                            parsed = _parse_ipv4_tcp_packet(data)
                            if parsed is None:
                                continue
                            sp, dp, _fl, pay = parsed
                            if sp != port or dp != client_port or not pay.startswith(prefix_ok):
                                continue
                            seq_i = int(pay[len(prefix_ok):].decode("utf-8", errors="ignore"))
                            if seq_i in send_times and seq_i not in seen:
                                seen.add(seq_i)
                                rtts.append((time.perf_counter() - send_times[seq_i]) * 1000.0)
                        except socket.timeout:
                            continue
                        except (OSError, ValueError):
                            break

                rx_th = threading.Thread(target=_recv_loop, daemon=True)
                rx_th.start()
                pacing = 0.0002 if count <= 200 else 0.0001
                for seq in range(pre_count, count):
                    send_times[seq] = time.perf_counter()
                    try:
                        _send_ping(seq)
                    except OSError:
                        pass
                    time.sleep(pacing)
                done_sending.set()
                rx_th.join(timeout=min(2.5, pkt_timeout + 1.0))
    finally:
        sock.close()

    return _summarize_rtts(rtts, count)


def _speed_test_raw_paqet_tcp(
    target_ip: str,
    port: int,
    token: str,
    pad_bytes: int = 1340,
    duration_sec: float = 0.7,
    timeout_sec: float = 2.0,
) -> Tuple[Optional[float], Optional[float]]:
    """Bidirectional bulk speed test using raw TCP PSH+ACK packets (Paqet wire pattern)."""
    dur = max(0.2, min(3.0, duration_sec))
    max_pkts = 30000
    pkt_size = max(64, min(1340, pad_bytes))
    tx_mbps: Optional[float] = None
    rx_mbps: Optional[float] = None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except Exception:
        return None, None
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 2 * 1024 * 1024)
        except OSError:
            pass

    src_ip = _get_local_ipv4_for_target(target_ip)
    client_port = secrets.randbelow(20000) + 40000
    if client_port == port:
        client_port += 1

    def _send_seg(payload: bytes | bytearray | memoryview, seq: int = 1) -> None:
        seg = _build_tcp_pa_segment(src_ip, target_ip, client_port, port, payload, seq=seq)
        sock.sendto(seg, (target_ip, 0))

    try:
        # Upload (TX)
        run_up = secrets.token_hex(4)
        ready = False
        ready_expected = RAW_PAQET_PREFIX + f"UP_READY:{run_up}".encode("utf-8")
        for _ in range(3):
            _send_seg(RAW_PAQET_PREFIX + f"{token}:UP_START:{run_up}".encode("utf-8"))
            deadline = time.perf_counter() + min(0.5, timeout_sec)
            while time.perf_counter() < deadline:
                sock.settimeout(max(0.05, deadline - time.perf_counter()))
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    break
                if addr[0] != target_ip:
                    continue
                parsed = _parse_ipv4_tcp_packet(data)
                if parsed is None:
                    continue
                sp, dp, _fl, pay = parsed
                if sp == port and dp == client_port and pay == ready_expected:
                    ready = True
                    break
            if ready:
                break

        if ready:
            pay = bytearray(b"P" * pkt_size)
            t_send0 = time.perf_counter()
            deadline = t_send0 + dur
            seq = 0
            while seq < max_pkts and time.perf_counter() < deadline:
                hdr = RAW_PAQET_PREFIX + f"{token}:D:{run_up}:{seq}:".encode("utf-8")
                pay[:len(hdr)] = hdr
                _send_seg(pay, seq=seq + 1)
                seq += 1
                if seq % 64 == 0:
                    time.sleep(0)
            send_dt = max(0.005, time.perf_counter() - t_send0)
            ok_prefix = RAW_PAQET_PREFIX + f"UP_OK:{run_up}:".encode("utf-8")
            got_ok = False
            for _ in range(3):
                _send_seg(RAW_PAQET_PREFIX + f"{token}:UP_END:{run_up}".encode("utf-8"))
                deadline = time.perf_counter() + min(0.5, timeout_sec)
                while time.perf_counter() < deadline:
                    sock.settimeout(max(0.05, deadline - time.perf_counter()))
                    try:
                        data, addr = sock.recvfrom(4096)
                    except socket.timeout:
                        break
                    if addr[0] != target_ip:
                        continue
                    parsed = _parse_ipv4_tcp_packet(data)
                    if parsed is None:
                        continue
                    sp, dp, _fl, pay = parsed
                    if sp == port and dp == client_port and pay.startswith(ok_prefix):
                        parts = pay[len(RAW_PAQET_PREFIX):].decode("utf-8", errors="ignore").split(":")
                        if len(parts) >= 5:
                            rx_bytes = int(parts[2])
                            span_sec = float(parts[4]) / 1000.0
                            if rx_bytes > 0:
                                tx_mbps = round((rx_bytes * 8.0) / (max(send_dt, span_sec) * 1_000_000.0), 1)
                        got_ok = True
                        break
                if got_ok:
                    break

        # Download (RX)
        dn_bytes = 0
        first_rx: Optional[float] = None
        last_rx: Optional[float] = None
        srv_span_sec: Optional[float] = None
        for _attempt in range(3):
            dn_bytes = 0
            first_rx = None
            last_rx = None
            srv_span_sec = None
            run_dn = secrets.token_hex(4)
            _send_seg(
                RAW_PAQET_PREFIX + f"{token}:DOWN_START:{run_dn}:{pkt_size}:{int(dur * 1000)}:{max_pkts}".encode("utf-8")
            )
            sock.settimeout(0.35)
            dn_deadline = time.perf_counter() + dur + 1.2
            data_prefix = RAW_PAQET_PREFIX + f"D:{run_dn}:".encode("utf-8")
            end_prefix = RAW_PAQET_PREFIX + f"DOWN_END:{run_dn}:".encode("utf-8")
            while time.perf_counter() < dn_deadline:
                try:
                    data, addr = sock.recvfrom(4096)
                    if addr[0] != target_ip:
                        continue
                    parsed = _parse_ipv4_tcp_packet(data)
                    if parsed is None:
                        continue
                    sp, dp, _fl, pay = parsed
                    if sp != port or dp != client_port:
                        continue
                    now = time.perf_counter()
                    if pay.startswith(data_prefix):
                        if first_rx is None:
                            first_rx = now
                        last_rx = now
                        dn_bytes += len(pay)
                    elif pay.startswith(end_prefix):
                        ep = pay[len(RAW_PAQET_PREFIX):].decode("utf-8", errors="ignore").split(":")
                        if len(ep) >= 4:
                            try:
                                srv_span_sec = float(ep[3]) / 1000.0
                            except ValueError:
                                pass
                        break
                except socket.timeout:
                    break
            if dn_bytes > 0:
                break
        if dn_bytes > 0 and first_rx is not None and last_rx is not None:
            min_dt = (srv_span_sec * 0.9) if srv_span_sec else (dur * 0.85)
            dn_dt = max(0.005, last_rx - first_rx, min_dt)
            rx_mbps = round((dn_bytes * 8.0) / (dn_dt * 1_000_000.0), 1)
    except Exception:
        pass
    finally:
        sock.close()
    return tx_mbps, rx_mbps


def _score_candidate(row: Dict[str, Any]) -> float:
    avg = float(row.get("avg_ms") or 9999.0)
    jitter = float(row.get("jitter_ms") or 0.0)
    loss = float(row.get("loss_pct") or 0.0)
    tp = row.get("throughput_mbps")
    speed_adj = 0.0
    if tp is not None:
        if tp < 1.0:
            speed_adj = 25.0
        else:
            speed_adj = -min(12.0, math.log1p(float(tp)) * 1.8)
    # Slight preference for encrypted/resilient transports when latency is nearly identical
    bonus = {
        "easytier_wss": -1.5,
        "easytier_tcp": -0.8,
        "paqet_raw": -0.6,
        "easytier_ws": -0.5,
        "l2tpv3_ip": -0.4,
        "l2tpv3_udp": -0.2,
        "easytier_udp": 0.0,
        "easytier_wg": 0.0,
    }.get(row["id"], 0.0)
    return avg + (jitter * 2.0) + (loss * 15.0) + speed_adj + bonus


def run_tunnel_test(
    target: str,
    port: int = DEFAULT_PROBE_PORT,
    token: str = DEFAULT_PROBE_TOKEN,
    count: int = 5,
    timeout_sec: float = 2.5,
    speed_test: bool = True,
    speed_duration_sec: float = 0.7,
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
        paqet_hello_ok = False
        if not tcp_hello_ok:
            udp_hello_ok, udp_caps, udp_err = _probe_udp_hello(target_ip, port, token, timeout_sec=timeout_sec)
            if udp_hello_ok:
                remote_caps = udp_caps
            else:
                raw_hello_ok, raw_caps = _probe_raw_hello(target_ip, token, timeout_sec=min(1.5, timeout_sec))
                if raw_hello_ok:
                    remote_caps = raw_caps
                else:
                    paqet_hello_ok, paqet_caps, pq_err = _probe_raw_paqet_hello(
                        target_ip,
                        port,
                        token,
                        timeout_sec=min(1.5, timeout_sec),
                    )
                    if paqet_hello_ok:
                        remote_caps = paqet_caps
                    elif udp_err and "mismatch" in udp_err.lower():
                        hello_err = udp_err
                    elif pq_err and "mismatch" in pq_err.lower():
                        hello_err = pq_err

        listener_ok = tcp_hello_ok or udp_hello_ok or raw_hello_ok or paqet_hello_ok
        diag_summary: Optional[str] = None
        if paqet_hello_ok and not (tcp_hello_ok or udp_hello_ok or raw_hello_ok):
            diag_summary = (
                "Reached remote listener via Raw TCP PSH+ACK (Paqet bypass) while normal "
                "TCP/UDP/IP-115 HELLO failed — stateful firewall/DPI is likely blocking handshakes."
            )
        elif raw_hello_ok and not (tcp_hello_ok or udp_hello_ok):
            diag_summary = (
                "Reached remote listener via Raw IP Proto 115 while TCP/UDP HELLO failed — "
                "check firewall rules for TCP/UDP."
            )

        results: List[Dict[str, Any]] = []
        tcp_ports_checked: List[Dict[str, Any]] = []

        if listener_ok:
            mode = "two_way"
            run_speed = bool(speed_test and remote_caps.get("speed"))
            spd_dur = max(0.2, min(3.0, float(speed_duration_sec)))

            # 1. L2TPv3 IP (Proto 115)
            if remote_caps.get("raw115"):
                l2_ip = _probe_raw_l2tp_ip(target_ip, token, count, timeout_sec)
            else:
                l2_ip = _summarize_rtts([], count)
                l2_ip["status"] = "skipped"
                l2_ip["note"] = "Remote listener lacks root privileges for raw IP proto 115"
            l2_ip_tx = l2_ip_rx = l2_ip_tp = None
            if l2_ip.get("reachable") and run_speed:
                l2_ip_tx, l2_ip_rx = _speed_test_raw_ip(target_ip, token, 1360, spd_dur, timeout_sec)
                l2_ip_tp = _combine_speed(l2_ip_tx, l2_ip_rx)
                time.sleep(0.12)
            l2_ip_note = l2_ip.get("note") or (
                "Direct IP proto 115 passed" if l2_ip["reachable"] else "IP proto 115 dropped by firewall/NAT"
            )
            if l2_ip.get("reachable") and run_speed and l2_ip_tx is None and l2_ip_rx is None:
                l2_ip_note = "Ping passed, but bulk IP-115 speed test failed (possible ISP/NAT proto-115 filtering)"
            results.append({
                "id": "l2tpv3_ip",
                "engine": "l2tpv3",
                "protocol": "ip",
                "label": "L2TPv3 (IP Direct · Proto 115)",
                "status": l2_ip.get("status") or ("pass" if l2_ip["reachable"] else "blocked"),
                "note": l2_ip_note,
                "tx_mbps": l2_ip_tx,
                "rx_mbps": l2_ip_rx,
                "throughput_mbps": l2_ip_tp,
                **{k: l2_ip[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 2. L2TPv3 UDP (1380B MTU payload)
            l2_udp = _probe_udp_echo(target_ip, port, token, "VXL2U1", count, timeout_sec, pad_bytes=1380)
            l2_udp_tx = l2_udp_rx = l2_udp_tp = None
            if l2_udp.get("reachable") and run_speed:
                l2_udp_tx, l2_udp_rx = _speed_test_udp(target_ip, port, token, "VXL2U1", 1380, spd_dur, timeout_sec)
                l2_udp_tp = _combine_speed(l2_udp_tx, l2_udp_rx)
                time.sleep(0.12)
            results.append({
                "id": "l2tpv3_udp",
                "engine": "l2tpv3",
                "protocol": "udp",
                "label": "L2TPv3 (UDP Encap · 1380B MTU)",
                "status": "pass" if l2_udp["reachable"] else "blocked",
                "note": l2_udp.get("note") or ("UDP 1380B MTU passed" if l2_udp["reachable"] else "UDP blocked or MTU dropped"),
                "tx_mbps": l2_udp_tx,
                "rx_mbps": l2_udp_rx,
                "throughput_mbps": l2_udp_tp,
                **{k: l2_udp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 3. EasyTier TCP
            et_tcp = _probe_tcp_echo(target_ip, port, token, count, timeout_sec)
            et_tcp_tx = et_tcp_rx = None
            et_tcp_tp = et_tcp.get("throughput_mbps")
            if et_tcp.get("reachable") and run_speed:
                et_tcp_tx, et_tcp_rx = _speed_test_tcp(target_ip, port, token, spd_dur, timeout_sec)
                et_tcp_tp = _combine_speed(et_tcp_tx, et_tcp_rx) or et_tcp_tp
                time.sleep(0.12)
            results.append({
                "id": "easytier_tcp",
                "engine": "easytier",
                "protocol": "tcp",
                "label": "EasyTier (TCP)",
                "status": "pass" if et_tcp["reachable"] else "blocked",
                "note": et_tcp.get("note") or ("TCP handshake & echo passed" if et_tcp["reachable"] else "TCP blocked"),
                "tx_mbps": et_tcp_tx,
                "rx_mbps": et_tcp_rx,
                "throughput_mbps": et_tcp_tp,
                **{k: et_tcp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 4. EasyTier UDP
            et_udp = _probe_udp_echo(target_ip, port, token, "VXUDP1", count, timeout_sec, pad_bytes=64)
            et_udp_tx = et_udp_rx = et_udp_tp = None
            if et_udp.get("reachable") and run_speed:
                et_udp_tx, et_udp_rx = _speed_test_udp(target_ip, port, token, "VXUDP1", 1200, spd_dur, timeout_sec)
                et_udp_tp = _combine_speed(et_udp_tx, et_udp_rx)
                time.sleep(0.12)
            results.append({
                "id": "easytier_udp",
                "engine": "easytier",
                "protocol": "udp",
                "label": "EasyTier (UDP)",
                "status": "pass" if et_udp["reachable"] else "blocked",
                "note": et_udp.get("note") or ("UDP echo passed" if et_udp["reachable"] else "UDP blocked"),
                "tx_mbps": et_udp_tx,
                "rx_mbps": et_udp_rx,
                "throughput_mbps": et_udp_tp,
                **{k: et_udp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 5. EasyTier WS
            et_ws = _probe_ws_echo(target_ip, port, token, count, timeout_sec, use_tls=False)
            et_ws_tx = et_ws_rx = et_ws_tp = None
            if et_ws.get("reachable") and run_speed:
                et_ws_tx, et_ws_rx = _speed_test_ws(target_ip, port, token, False, spd_dur, timeout_sec)
                et_ws_tp = _combine_speed(et_ws_tx, et_ws_rx)
                time.sleep(0.12)
            results.append({
                "id": "easytier_ws",
                "engine": "easytier",
                "protocol": "ws",
                "label": "EasyTier (WS · WebSocket)",
                "status": "pass" if et_ws["reachable"] else "blocked",
                "note": et_ws.get("note") or ("WebSocket upgrade & echo passed" if et_ws["reachable"] else "WebSocket blocked"),
                "tx_mbps": et_ws_tx,
                "rx_mbps": et_ws_rx,
                "throughput_mbps": et_ws_tp,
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
            et_wss_tx = et_wss_rx = et_wss_tp = None
            if wss_status == "pass" and et_wss.get("reachable") and run_speed:
                et_wss_tx, et_wss_rx = _speed_test_ws(target_ip, port, token, True, spd_dur, timeout_sec)
                et_wss_tp = _combine_speed(et_wss_tx, et_wss_rx)
                time.sleep(0.12)
            results.append({
                "id": "easytier_wss",
                "engine": "easytier",
                "protocol": "wss",
                "label": "EasyTier (WSS · TLS WebSocket)",
                "status": wss_status,
                "note": wss_note,
                "tx_mbps": et_wss_tx,
                "rx_mbps": et_wss_rx,
                "throughput_mbps": et_wss_tp,
                **{k: et_wss[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 7. EasyTier WG
            et_wg = _probe_udp_echo(target_ip, port, token, "VXWG01", count, timeout_sec, pad_bytes=148)
            et_wg_tx = et_wg_rx = et_wg_tp = None
            if et_wg.get("reachable") and run_speed:
                et_wg_tx, et_wg_rx = _speed_test_udp(target_ip, port, token, "VXWG01", 1280, spd_dur, timeout_sec)
                et_wg_tp = _combine_speed(et_wg_tx, et_wg_rx)
                time.sleep(0.12)
            results.append({
                "id": "easytier_wg",
                "engine": "easytier",
                "protocol": "wg",
                "label": "EasyTier (WG · WireGuard UDP)",
                "status": "pass" if et_wg["reachable"] else "blocked",
                "note": et_wg.get("note") or ("WireGuard-sized UDP passed" if et_wg["reachable"] else "WireGuard UDP blocked"),
                "tx_mbps": et_wg_tx,
                "rx_mbps": et_wg_rx,
                "throughput_mbps": et_wg_tp,
                **{k: et_wg[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            # 8. Paqet Raw TCP (PSH+ACK)
            if remote_caps.get("paqet"):
                pq_raw = _probe_raw_paqet_tcp(target_ip, port, token, count, timeout_sec)
            else:
                pq_raw = _summarize_rtts([], count)
                pq_raw["status"] = "skipped"
                pq_raw["note"] = "Remote listener lacks root / raw TCP PSH+ACK support"
            pq_tx = pq_rx = pq_tp = None
            if pq_raw.get("reachable") and run_speed:
                pq_tx, pq_rx = _speed_test_raw_paqet_tcp(target_ip, port, token, 1340, spd_dur, timeout_sec)
                pq_tp = _combine_speed(pq_tx, pq_rx)
            pq_note = pq_raw.get("note") or (
                "Raw TCP PSH+ACK passed (stateful TCP bypass works)"
                if pq_raw["reachable"]
                else "Unsolicited TCP PSH+ACK dropped by stateful firewall/NAT"
            )
            if pq_raw.get("reachable") and run_speed and pq_tx is None and pq_rx is None:
                pq_note = "Ping passed, but bulk raw TCP PSH+ACK speed test failed"
            results.append({
                "id": "paqet_raw",
                "engine": "paqet",
                "protocol": "raw-tcp",
                "label": "Paqet (Raw TCP · PSH+ACK)",
                "status": pq_raw.get("status") or ("pass" if pq_raw["reachable"] else "blocked"),
                "note": pq_note,
                "tx_mbps": pq_tx,
                "rx_mbps": pq_rx,
                "throughput_mbps": pq_tp,
                **{k: pq_raw[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
            })

            passing = [r for r in results if r["status"] == "pass" and r["reachable"]]
            passing.sort(key=_score_candidate)
            if passing:
                if run_speed and any(r.get("rx_mbps") is not None for r in passing) and all(r.get("tx_mbps") is None for r in passing):
                    diag_summary = (
                        "Outbound upload stalled from this server while inbound download succeeded — "
                        "ISP/firewall is likely throttling outbound connections. Try EasyTier in Reverse-Connect mode "
                        "(leave Peer IP empty on Iran, connect from Kharej to Iran)."
                    )
                best = passing[0]
                blocked_labels = [r["label"] for r in results if r["status"] == "blocked"]
                blocked_hint = f" Blocked: {', '.join(blocked_labels[:2])}." if blocked_labels else ""
                spd_hint = ""
                if best.get("rx_mbps") is not None or best.get("tx_mbps") is not None:
                    rx_s = f"↓ {best['rx_mbps']}" if best.get("rx_mbps") is not None else "↓ -"
                    tx_s = f"↑ {best['tx_mbps']}" if best.get("tx_mbps") is not None else "↑ -"
                    spd_hint = f" · {rx_s} / {tx_s} Mbps"
                recommended = {
                    "engine": best["engine"],
                    "protocol": best["protocol"],
                    "label": best["label"],
                    "avg_ms": best["avg_ms"],
                    "jitter_ms": best["jitter_ms"],
                    "loss_pct": best["loss_pct"],
                    "tx_mbps": best.get("tx_mbps"),
                    "rx_mbps": best.get("rx_mbps"),
                    "throughput_mbps": best.get("throughput_mbps"),
                    "reason": (
                        f"Best combined latency/jitter/loss & speed ({best['avg_ms']} ms avg, "
                        f"{best['jitter_ms']} ms jitter, {best['loss_pct']}% loss{spd_hint}).{blocked_hint}"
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
                    f"Probe port :{port} timed out on TCP, UDP, IP-115, and Raw TCP PSH+ACK (Paqet) — "
                    f"blocked by firewall / Cloud Security Group on {target_ip}.{open_hint} "
                    f"Allow TCP/UDP {port} (and IP Proto 115), switch Listen/Probe Port to an open port, "
                    f"or try Reverse-Connect / EasyTier Relay (-e)."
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
                ("paqet_raw", "paqet", "raw-tcp", "Paqet (Raw TCP · PSH+ACK)"),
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
                    "tx_mbps": None,
                    "rx_mbps": None,
                    "throughput_mbps": None,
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


def _hp_udp_worker(
    target_ip: str,
    port: int,
    token: str,
    duration_sec: float,
    local_port: Optional[int] = None,
) -> Dict[str, Any]:
    lport = int(local_port) if local_port else port
    """Simultaneous bidirectional UDP hole-punch worker bound to `port`."""
    prefix = f"VXHP1:{token}:".encode("utf-8")
    ping_prefix = prefix + b"PING:"
    ok_prefix = prefix + b"OK:"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    try:
        sock.bind(("0.0.0.0", lport))
    except OSError as exc:
        sock.close()
        res = _summarize_rtts([], 0)
        res["status"] = "skipped"
        res["note"] = f"UDP port {lport} busy: {exc}"
        return {
            "id": "udp_hp",
            "engine": "easytier",
            "protocol": "udp",
            "label": "UDP Hole-Punch (P2P)",
            **res,
        }

    sock.settimeout(0.1)
    send_times: Dict[int, float] = {}
    seen: set[int] = set()
    rtts: List[float] = []
    inbound_pings = 0
    seq = 0
    start_ts = time.perf_counter()
    deadline = start_ts + duration_sec
    next_send = start_ts

    try:
        while time.perf_counter() < deadline:
            now = time.perf_counter()
            if now >= next_send:
                send_times[seq] = now
                try:
                    sock.sendto(ping_prefix + str(seq).encode("ascii"), (target_ip, port))
                except OSError:
                    pass
                seq += 1
                next_send = now + 0.1
            try:
                data, addr = sock.recvfrom(2048)
                if addr[0] != target_ip:
                    continue
                if data.startswith(ping_prefix):
                    inbound_pings += 1
                    rseq = data[len(ping_prefix):]
                    sock.sendto(ok_prefix + rseq, addr)
                elif data.startswith(ok_prefix):
                    try:
                        rseq_i = int(data[len(ok_prefix):].decode("ascii", errors="ignore"))
                    except ValueError:
                        continue
                    if rseq_i in send_times and rseq_i not in seen:
                        seen.add(rseq_i)
                        rtts.append((time.perf_counter() - send_times[rseq_i]) * 1000.0)
            except socket.timeout:
                continue
            except OSError:
                break
        # Brief drain window
        drain_end = time.perf_counter() + 0.35
        while time.perf_counter() < drain_end:
            sock.settimeout(max(0.05, drain_end - time.perf_counter()))
            try:
                data, addr = sock.recvfrom(2048)
                if addr[0] != target_ip:
                    continue
                if data.startswith(ping_prefix):
                    inbound_pings += 1
                    sock.sendto(ok_prefix + data[len(ping_prefix):], addr)
                elif data.startswith(ok_prefix):
                    rseq_i = int(data[len(ok_prefix):].decode("ascii", errors="ignore"))
                    if rseq_i in send_times and rseq_i not in seen:
                        seen.add(rseq_i)
                        rtts.append((time.perf_counter() - send_times[rseq_i]) * 1000.0)
            except (socket.timeout, ValueError, OSError):
                break
    finally:
        sock.close()

    res = _summarize_rtts(rtts, max(1, seq))
    if res["reachable"]:
        res["status"] = "pass"
        res["note"] = f"UDP hole-punch succeeded ({len(rtts)}/{seq} replies, {inbound_pings} peer pings)"
    elif inbound_pings > 0:
        res["status"] = "blocked"
        res["note"] = f"Received {inbound_pings} peer pings, but return replies timed out"
    else:
        res["status"] = "blocked"
        res["note"] = "No UDP hole-punch replies received"
    return {
        "id": "udp_hp",
        "engine": "easytier",
        "protocol": "udp",
        "label": "UDP Hole-Punch (P2P)",
        **res,
    }


def _hp_paqet_raw_worker(
    target_ip: str,
    port: int,
    token: str,
    duration_sec: float,
    local_port: Optional[int] = None,
) -> Dict[str, Any]:
    lport = int(local_port) if local_port else port
    """Simultaneous bidirectional raw TCP PSH+ACK hole-punch worker (Paqet wire pattern)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except PermissionError:
        res = _summarize_rtts([], 0)
        res["status"] = "skipped"
        res["note"] = "Requires root / CAP_NET_RAW for raw TCP PSH+ACK hole-punch"
        return {
            "id": "paqet_hp",
            "engine": "paqet",
            "protocol": "raw-tcp",
            "label": "Paqet Raw TCP Hole-Punch (PSH+ACK)",
            **res,
        }
    except Exception as exc:
        res = _summarize_rtts([], 0)
        res["status"] = "skipped"
        res["note"] = str(exc)
        return {
            "id": "paqet_hp",
            "engine": "paqet",
            "protocol": "raw-tcp",
            "label": "Paqet Raw TCP Hole-Punch (PSH+ACK)",
            **res,
        }

    src_ip = _get_local_ipv4_for_target(target_ip)
    ping_prefix = RAW_PAQET_PREFIX + f"{token}:HP:".encode("utf-8")
    ok_prefix = RAW_PAQET_PREFIX + f"{token}:HP_OK:".encode("utf-8")
    send_times: Dict[int, float] = {}
    seen: set[int] = set()
    rtts: List[float] = []
    inbound_pings = 0
    seq = 0
    start_ts = time.perf_counter()
    deadline = start_ts + duration_sec
    next_send = start_ts

    def _send(payload: bytes, seq_num: int) -> None:
        seg = _build_tcp_pa_segment(src_ip, target_ip, lport, port, payload, seq=seq_num + 1)
        sock.sendto(seg, (target_ip, 0))

    try:
        sock.settimeout(0.1)
        while time.perf_counter() < deadline:
            now = time.perf_counter()
            if now >= next_send:
                send_times[seq] = now
                try:
                    _send(ping_prefix + str(seq).encode("ascii"), seq)
                except OSError:
                    pass
                seq += 1
                next_send = now + 0.1
            try:
                data, addr = sock.recvfrom(4096)
                if addr[0] != target_ip:
                    continue
                parsed = _parse_ipv4_tcp_packet(data)
                if parsed is None:
                    continue
                sp, dp, _fl, pay = parsed
                if sp != port or dp != lport:
                    continue
                if pay.startswith(ping_prefix):
                    inbound_pings += 1
                    rseq = pay[len(ping_prefix):]
                    _send(ok_prefix + rseq, inbound_pings)
                elif pay.startswith(ok_prefix):
                    try:
                        rseq_i = int(pay[len(ok_prefix):].decode("ascii", errors="ignore"))
                    except ValueError:
                        continue
                    if rseq_i in send_times and rseq_i not in seen:
                        seen.add(rseq_i)
                        rtts.append((time.perf_counter() - send_times[rseq_i]) * 1000.0)
            except socket.timeout:
                continue
            except OSError:
                break
        drain_end = time.perf_counter() + 0.35
        while time.perf_counter() < drain_end:
            sock.settimeout(max(0.05, drain_end - time.perf_counter()))
            try:
                data, addr = sock.recvfrom(4096)
                if addr[0] != target_ip:
                    continue
                parsed = _parse_ipv4_tcp_packet(data)
                if parsed is None:
                    continue
                sp, dp, _fl, pay = parsed
                if sp != port or dp != lport:
                    continue
                if pay.startswith(ping_prefix):
                    inbound_pings += 1
                    _send(ok_prefix + pay[len(ping_prefix):], inbound_pings)
                elif pay.startswith(ok_prefix):
                    rseq_i = int(pay[len(ok_prefix):].decode("ascii", errors="ignore"))
                    if rseq_i in send_times and rseq_i not in seen:
                        seen.add(rseq_i)
                        rtts.append((time.perf_counter() - send_times[rseq_i]) * 1000.0)
            except (socket.timeout, ValueError, OSError):
                break
    finally:
        sock.close()

    res = _summarize_rtts(rtts, max(1, seq))
    if res["reachable"]:
        res["status"] = "pass"
        res["note"] = f"Raw TCP PSH+ACK hole-punch succeeded ({len(rtts)}/{seq} replies, {inbound_pings} peer pings)"
    elif inbound_pings > 0:
        res["status"] = "blocked"
        res["note"] = f"Received {inbound_pings} peer pings, but return replies timed out"
    else:
        res["status"] = "blocked"
        res["note"] = "No raw TCP PSH+ACK hole-punch replies received"
    return {
        "id": "paqet_hp",
        "engine": "paqet",
        "protocol": "raw-tcp",
        "label": "Paqet Raw TCP Hole-Punch (PSH+ACK)",
        **res,
    }


def _hp_tcp_worker(
    target_ip: str,
    port: int,
    token: str,
    duration_sec: float,
    local_port: Optional[int] = None,
) -> Dict[str, Any]:
    lport = int(local_port) if local_port else port
    """Bidirectional TCP listener + outbound connect probe run simultaneously by both peers."""
    msg = f"VXTCPHP1:{token}:PING\n".encode("utf-8")
    ok_msg = f"VXTCPHP1:{token}:OK\n".encode("utf-8")
    stop = threading.Event()
    rtts: List[float] = []
    sent = 0
    inbound_ok = 0
    lock = threading.Lock()

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_bound = False
    try:
        srv_sock.bind(("0.0.0.0", lport))
        srv_sock.listen(16)
        srv_sock.settimeout(0.2)
        srv_bound = True
    except OSError:
        srv_sock.close()

    def _accept_loop() -> None:
        nonlocal inbound_ok
        while not stop.is_set() and srv_bound:
            try:
                conn, addr = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(0.8)
                data = conn.recv(128)
                if addr[0] == target_ip and data.startswith(f"VXTCPHP1:{token}:PING".encode("utf-8")):
                    conn.sendall(ok_msg)
                    with lock:
                        inbound_ok += 1
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    th = threading.Thread(target=_accept_loop, daemon=True)
    if srv_bound:
        th.start()

    deadline = time.perf_counter() + duration_sec
    try:
        while time.perf_counter() < deadline:
            sent += 1
            t0 = time.perf_counter()
            try:
                with socket.create_connection((target_ip, port), timeout=min(0.6, max(0.15, deadline - time.perf_counter()))) as cs:
                    cs.settimeout(0.6)
                    cs.sendall(msg)
                    resp = cs.recv(128)
                    if resp.startswith(f"VXTCPHP1:{token}:OK".encode("utf-8")):
                        with lock:
                            rtts.append((time.perf_counter() - t0) * 1000.0)
            except OSError:
                pass
            if len(rtts) >= 5:
                break
            time.sleep(0.12)
    finally:
        stop.set()
        if srv_bound:
            try:
                srv_sock.close()
            except OSError:
                pass
            th.join(timeout=0.8)

    res = _summarize_rtts(rtts, max(1, sent))
    if res["reachable"]:
        res["status"] = "pass"
        res["note"] = f"TCP bidirectional connect succeeded ({len(rtts)}/{sent} ok, {inbound_ok} inbound)"
    elif inbound_ok > 0:
        res["status"] = "pass"
        res["reachable"] = True
        res["note"] = f"Peer connected inbound ({inbound_ok} ok) — use Reverse / Listener-Only TCP"
    else:
        res["status"] = "blocked"
        res["note"] = "No TCP connection succeeded in either direction during hole-punch window"
    return {
        "id": "tcp_hp",
        "engine": "easytier",
        "protocol": "tcp",
        "label": "TCP Simultaneous / Reverse",
        **res,
    }


def run_hole_punch_probe(
    target: str,
    port: int = DEFAULT_PROBE_PORT,
    token: str = DEFAULT_PROBE_TOKEN,
    duration_sec: float = 3.0,
    local_port: Optional[int] = None,
) -> Dict[str, Any]:
    """Run simultaneous UDP, Paqet Raw TCP (PSH+ACK), and TCP hole-punch probes."""
    target_ip, err = _resolve_target_ip(target)
    if not target_ip:
        raise ValueError(err or "Invalid target")

    port = max(1, min(65535, int(port)))
    lport = max(1, min(65535, int(local_port))) if local_port else port
    token = (token or DEFAULT_PROBE_TOKEN).strip() or DEFAULT_PROBE_TOKEN
    dur = max(0.4, min(10.0, float(duration_sec)))

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_udp = pool.submit(_hp_udp_worker, target_ip, port, token, dur, lport)
        f_pq = pool.submit(_hp_paqet_raw_worker, target_ip, port, token, dur, lport)
        f_tcp = pool.submit(_hp_tcp_worker, target_ip, port, token, dur, lport)
        results = [f_udp.result(), f_pq.result(), f_tcp.result()]

    passed = [r for r in results if r["status"] == "pass"]
    return {
        "target": target,
        "target_ip": target_ip,
        "port": port,
        "duration_sec": dur,
        "passed_count": len(passed),
        "results": results,
    }


def _parse_proxy_host_port(listen_addr: str, default_port: int = 1080) -> Tuple[str, int]:
    s = (listen_addr or "").strip()
    if not s:
        return "127.0.0.1", default_port
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        host = host.strip("[] ")
        if host in ("", "0.0.0.0", "::", "*"):
            host = "127.0.0.1"
        if port_s.isdigit():
            return host, int(port_s)
    return "127.0.0.1", default_port


def run_tunnel_benchmark(
    tunnel_type: str,
    tunnel_name: str,
    probe_port: int = DEFAULT_PROBE_PORT,
    token: str = DEFAULT_PROBE_TOKEN,
    count: int = 10,
    timeout_sec: float = 4.0,
    speed_test: bool = True,
    speed_duration_sec: float = 1.0,
    target_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Benchmark an actual configured/running tunnel end-to-end (real tunnel traffic).

    - paqet (client): tunnels VXTCP1 Ping + SPEED_UP + SPEED_DOWN strictly inside
      the running Paqet client SOCKS5 proxy to 127.0.0.1:<probe_port> on the server.
    - easytier / l2tpv3: benchmarks ICMP, TCP, and UDP strictly over the virtual
      tunnel interface/IP (plus live P2P/RELAY path inspection for EasyTier).
    """
    ttype = (tunnel_type or "").strip().lower()
    if ttype not in ("paqet", "easytier", "l2tpv3"):
        raise ValueError(f"Unsupported tunnel_type: {tunnel_type}")
    name = (tunnel_name or "").strip()
    if not name:
        raise ValueError("tunnel_name is required")

    count = max(MIN_PROBE_COUNT, min(MAX_PROBE_COUNT, int(count)))
    probe_port = max(1, min(65535, int(probe_port)))
    token = (token or DEFAULT_PROBE_TOKEN).strip() or DEFAULT_PROBE_TOKEN
    spd_dur = max(0.2, min(3.0, float(speed_duration_sec)))
    readiness = check_local_readiness()
    results: List[Dict[str, Any]] = []
    diag_summary: Optional[str] = None
    icmp_zero: Dict[str, Any] = {
        "reachable": False,
        "sent": 0,
        "received": 0,
        "loss_pct": 0.0,
        "avg_ms": None,
        "min_ms": None,
        "max_ms": None,
        "jitter_ms": None,
    }

    if ttype == "paqet":
        from .paqet_manager import PaqetConfigManager
        cfg = PaqetConfigManager().get_tunnel(name)
        if cfg is None:
            raise ValueError(f"Paqet tunnel '{name}' not found")
        if cfg.role != "client":
            raise ValueError(f"Paqet tunnel '{name}' is server role; run tunnel benchmark from the client (Iran) side")
        if not cfg.socks5_enabled or not cfg.socks5_listen:
            raise ValueError(f"Paqet tunnel '{name}' has SOCKS5 disabled")

        proxy_host, proxy_port = _parse_proxy_host_port(cfg.socks5_listen, 1080)
        socks_proxy = (proxy_host, proxy_port, cfg.socks5_username, cfg.socks5_password)
        # Dial 127.0.0.1:<probe_port> on the remote server THROUGH Paqet so public firewall doesn't matter
        dst_host = (target_override or "").strip() or "127.0.0.1"
        t_tcp = _probe_tcp_echo(dst_host, probe_port, token, count, timeout_sec, socks5_proxy=socks_proxy)
        tx_mbps = rx_mbps = None
        tp_mbps = t_tcp.get("throughput_mbps")
        if t_tcp.get("reachable") and speed_test:
            tx_mbps, rx_mbps = _speed_test_tcp(
                dst_host,
                probe_port,
                token,
                duration_sec=spd_dur,
                timeout_sec=timeout_sec,
                streams=4,
                socks5_proxy=socks_proxy,
            )
            tp_mbps = _combine_speed(tx_mbps, rx_mbps) or tp_mbps

        ok = bool(t_tcp.get("reachable"))
        note = t_tcp.get("note") or (
            f"End-to-end inside Paqet ({cfg.kcp_mode}, conn={cfg.conn}, mtu={cfg.mtu})"
            if ok
            else "SOCKS5 tunnel benchmark failed"
        )
        if not ok:
            diag_summary = (
                f"Paqet benchmark ({proxy_host}:{proxy_port} -> {dst_host}:{probe_port}) failed: {note}. "
                "Make sure Probe Listener is running on the remote server (or run via Browser-Bridge)."
            )
        results.append({
            "id": f"tunnel_paqet_{name}",
            "engine": "paqet",
            "protocol": "socks5",
            "label": f"Active Tunnel: {name} (Paqet SOCKS5)",
            "status": "pass" if ok else "blocked",
            "note": note,
            "tx_mbps": tx_mbps,
            "rx_mbps": rx_mbps,
            "throughput_mbps": tp_mbps,
            **{k: t_tcp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
        })
        best = results[0]
        return {
            "target": f"{name} ({cfg.server_addr or proxy_host})",
            "target_ip": dst_host,
            "probe_port": probe_port,
            "mode": "two_way" if ok else "one_way",
            "diag_summary": diag_summary,
            "readiness": readiness,
            "icmp": icmp_zero,
            "tcp_ports": [],
            "results": results,
            "recommended": {
                "engine": "paqet",
                "protocol": "socks5",
                "label": best["label"],
                "avg_ms": best["avg_ms"],
                "jitter_ms": best["jitter_ms"],
                "loss_pct": best["loss_pct"],
                "tx_mbps": best["tx_mbps"],
                "rx_mbps": best["rx_mbps"],
                "throughput_mbps": best["throughput_mbps"],
                "reason": (
                    f"Real Paqet KCP benchmark ({best['avg_ms']} ms avg, {best['jitter_ms']} ms jitter, "
                    f"{best['loss_pct']}% loss"
                    + f" · ↓ {rx_mbps if rx_mbps is not None else '-'} / ↑ {tx_mbps if tx_mbps is not None else '-'} Mbps)"
                    if ok
                    else (diag_summary or note)
                ),
                "prefill": None,
            },
        }

    # EasyTier or L2TPv3 virtual IP benchmark
    peer_info_hint = ""
    if ttype == "easytier":
        from .easytier_manager import EasyTierConfigManager, EasyTierManager
        ecfg = EasyTierConfigManager().get_tunnel(name)
        if ecfg is None:
            raise ValueError(f"EasyTier tunnel '{name}' not found")
        v_ip = (target_override or "").strip() or ecfg.remote_forward_ip
        try:
            peers = EasyTierManager(ecfg).get_peer_info()
            remote_peers = [pr for pr in peers if str(pr.get("cost", "")).lower() != "local"]
            if remote_peers:
                p0 = remote_peers[0]
                peer_info_hint = f" · path={p0.get('cost', '-')}" + (f" ({p0['tunnel']})" if p0.get("tunnel") else "")
        except Exception:
            pass
        engine_label = f"Active Tunnel: {name} (EasyTier)"
        proto_str = str(ecfg.protocol)
    else:
        from .config import ConfigManager
        lcfg = ConfigManager().get_tunnel(name)
        if lcfg is None:
            raise ValueError(f"L2TPv3 tunnel '{name}' not found")
        v_ip = (target_override or "").strip() or lcfg.remote_forward_ip
        engine_label = f"Active Tunnel: {name} (L2TPv3 {lcfg.encap_type.upper()})"
        proto_str = str(lcfg.encap_type)

    target_ip, err = _resolve_target_ip(v_ip)
    if not target_ip:
        raise ValueError(err or f"Invalid tunnel target IP: {v_ip}")

    icmp = _probe_icmp(target_ip, count, min(timeout_sec, 2.5))
    t_tcp = _probe_tcp_echo(target_ip, probe_port, token, count, timeout_sec)
    tcp_tx = tcp_rx = None
    tcp_tp = t_tcp.get("throughput_mbps")
    if t_tcp.get("reachable") and speed_test:
        tcp_tx, tcp_rx = _speed_test_tcp(target_ip, probe_port, token, spd_dur, timeout_sec)
        tcp_tp = _combine_speed(tcp_tx, tcp_rx) or tcp_tp
        time.sleep(0.1)

    t_udp = _probe_udp_echo(target_ip, probe_port, token, "VXUDP1", count, min(timeout_sec, 2.5), pad_bytes=1200)
    udp_tx = udp_rx = udp_tp = None
    if t_udp.get("reachable") and speed_test:
        udp_tx, udp_rx = _speed_test_udp(target_ip, probe_port, token, "VXUDP1", 1200, spd_dur, timeout_sec)
        udp_tp = _combine_speed(udp_tx, udp_rx)

    results.append({
        "id": f"tunnel_{ttype}_{name}_tcp",
        "engine": ttype,
        "protocol": proto_str,
        "label": f"{engine_label} · TCP",
        "status": "pass" if t_tcp.get("reachable") else "blocked",
        "note": (t_tcp.get("note") or f"Measured inside virtual IP {target_ip}") + peer_info_hint,
        "tx_mbps": tcp_tx,
        "rx_mbps": tcp_rx,
        "throughput_mbps": tcp_tp,
        **{k: t_tcp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
    })
    results.append({
        "id": f"tunnel_{ttype}_{name}_udp",
        "engine": ttype,
        "protocol": proto_str,
        "label": f"{engine_label} · UDP",
        "status": "pass" if t_udp.get("reachable") else "blocked",
        "note": (t_udp.get("note") or f"Measured inside virtual IP {target_ip}") + peer_info_hint,
        "tx_mbps": udp_tx,
        "rx_mbps": udp_rx,
        "throughput_mbps": udp_tp,
        **{k: t_udp[k] for k in ("reachable", "sent", "received", "loss_pct", "avg_ms", "min_ms", "max_ms", "jitter_ms")},
    })

    passing = [r for r in results if r["status"] == "pass" and r["reachable"]]
    if not passing and icmp.get("reachable"):
        diag_summary = (
            f"Tunnel ICMP to {target_ip} passed ({icmp['avg_ms']} ms{peer_info_hint}), "
            f"but Probe Listener on :{probe_port} is not active on the remote server."
        )
    elif not passing:
        diag_summary = (
            f"Tunnel virtual IP {target_ip} unreachable and Probe Listener :{probe_port} failed{peer_info_hint}."
        )

    best = sorted(passing, key=_score_candidate)[0] if passing else results[0]
    ok_any = bool(passing or icmp.get("reachable"))
    return {
        "target": f"{name} ({target_ip})",
        "target_ip": target_ip,
        "probe_port": probe_port,
        "mode": "two_way" if passing else "one_way",
        "diag_summary": diag_summary,
        "readiness": readiness,
        "icmp": icmp,
        "tcp_ports": [],
        "results": results,
        "recommended": {
            "engine": ttype,
            "protocol": proto_str,
            "label": best["label"] if passing else f"{engine_label} ({'ICMP only' if ok_any else 'Unreachable'})",
            "avg_ms": best["avg_ms"] if passing else icmp.get("avg_ms"),
            "jitter_ms": best["jitter_ms"] if passing else icmp.get("jitter_ms"),
            "loss_pct": best["loss_pct"] if passing else icmp.get("loss_pct"),
            "tx_mbps": best.get("tx_mbps"),
            "rx_mbps": best.get("rx_mbps"),
            "throughput_mbps": best.get("throughput_mbps"),
            "reason": (
                f"Real tunnel benchmark over {target_ip}{peer_info_hint}: "
                f"{best['avg_ms']} ms avg, {best['jitter_ms']} ms jitter, {best['loss_pct']}% loss"
                + (
                    f" · ↓ {best.get('rx_mbps') if best.get('rx_mbps') is not None else '-'} / "
                    f"↑ {best.get('tx_mbps') if best.get('tx_mbps') is not None else '-'} Mbps"
                )
                if passing
                else (diag_summary or best["note"])
            ),
            "prefill": None,
        },
    }
