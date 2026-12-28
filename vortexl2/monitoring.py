#!/usr/bin/env python3
"""
VortexL2 Monitoring & Alerting System

Real-time monitoring of tunnel health, performance metrics,
and automated alerting for anomalies and failures.
"""

import json
import logging
import re
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class PerformanceMetrics:
    """Performance metrics snapshot."""
    timestamp: str
    tunnel_name: str
    throughput_mbps: float
    latency_ms: float
    packet_loss: float
    connection_status: str
    active_ports: int
    errors: int


@dataclass
class AlertEvent:
    """Alert event."""
    timestamp: str
    severity: str  # CRITICAL, WARNING, INFO
    source: str
    message: str
    metrics: Optional[Dict] = None


class MetricsCollector:
    """Collects performance metrics from tunnels."""

    @staticmethod
    def run_command(cmd) -> Tuple[bool, str]:
        """Execute command safely."""
        try:
            use_shell = isinstance(cmd, str)
            result = subprocess.run(
                cmd,
                shell=use_shell,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0, result.stdout if result.returncode == 0 else result.stderr
        except Exception as e:
            return False, str(e)

    @staticmethod
    def get_interface_stats(interface_name: str) -> Dict:
        """Get interface statistics from `/sys/class/net/`."""
        try:
            stats_path = Path(f"/sys/class/net/{interface_name}/statistics")
            if not stats_path.exists():
                return {}

            return {
                "rx_bytes": int((stats_path / "rx_bytes").read_text().strip()),
                "tx_bytes": int((stats_path / "tx_bytes").read_text().strip()),
                "rx_packets": int((stats_path / "rx_packets").read_text().strip()),
                "tx_packets": int((stats_path / "tx_packets").read_text().strip()),
                "rx_errors": int((stats_path / "rx_errors").read_text().strip()),
                "tx_errors": int((stats_path / "tx_errors").read_text().strip()),
                "rx_dropped": int((stats_path / "rx_dropped").read_text().strip()),
                "tx_dropped": int((stats_path / "tx_dropped").read_text().strip()),
            }
        except Exception as e:
            logger.warning(f"Could not read interface stats for {interface_name}: {e}")
            return {}

    @staticmethod
    def calculate_throughput(current: Dict, previous: Dict, time_delta_sec: float) -> float:
        """Calculate throughput in Mbps."""
        if not current or not previous or time_delta_sec <= 0:
            return 0.0

        tx_delta = max(0, current.get("tx_bytes", 0) - previous.get("tx_bytes", 0))
        rx_delta = max(0, current.get("rx_bytes", 0) - previous.get("rx_bytes", 0))
        total_bytes = tx_delta + rx_delta
        megabits = (total_bytes * 8) / 1_000_000
        return megabits / time_delta_sec

    @staticmethod
    def measure_latency(remote_ip: str) -> float:
        """Measure ping latency to remote endpoint (locale-independent)."""
        try:
            ok, output = MetricsCollector.run_command(["ping", "-c", "1", "-W", "2", remote_ip])
            if ok and output:
                match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output)
                if match:
                    return float(match.group(1))
        except Exception:
            pass
        return -1.0

    @staticmethod
    def calculate_packet_loss(interface_stats: Dict) -> float:
        """Calculate packet loss percentage."""
        total_rx = interface_stats.get("rx_packets", 0) + interface_stats.get("rx_errors", 0)
        errors = interface_stats.get("rx_errors", 0)
        if total_rx <= 0:
            return 0.0
        return (errors / total_rx) * 100


class AlertThresholds:
    """Alert thresholds configuration."""
    MIN_THROUGHPUT_MBPS = 1.0
    MAX_LATENCY_MS = 200.0
    MAX_PACKET_LOSS_PCT = 5.0
    MAX_CONSECUTIVE_FAILURES = 3
    MAX_UNAVAILABILITY_SEC = 300
    MIN_STABLE_PORTS = 0.8


class AlertManager:
    """Manages alerts and notifications."""

    def __init__(self, log_dir: Path = Path("/var/log/vortexl2")):
        self.log_dir = log_dir
        self.alert_log = log_dir / "alerts.log"
        self.alerts: List[AlertEvent] = []
        self.setup_logging()

    def setup_logging(self):
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(self.alert_log)
            formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        except Exception as e:
            logger.warning(f"Could not setup alert logging: {e}")

    def create_alert(self, severity: str, source: str, message: str, metrics: Dict = None) -> AlertEvent:
        alert = AlertEvent(
            timestamp=datetime.now().isoformat(),
            severity=severity,
            source=source,
            message=message,
            metrics=metrics,
        )
        self.alerts.append(alert)
        self._log_alert(alert)
        self._send_notification(alert)
        return alert

    def _log_alert(self, alert: AlertEvent) -> None:
        try:
            level = {
                "CRITICAL": logging.CRITICAL,
                "WARNING": logging.WARNING,
                "INFO": logging.INFO,
            }.get(alert.severity, logging.INFO)
            logger.log(level, f"[{alert.source}] {alert.message}")
        except Exception as e:
            logger.error(f"Failed to log alert: {e}")

    def _send_notification(self, alert: AlertEvent) -> None:
        if alert.severity == "CRITICAL":
            try:
                subprocess.run(
                    ["notify-send", "-u", "critical", "VortexL2 Alert", alert.message],
                    timeout=5,
                    capture_output=True,
                )
            except Exception:
                pass

    def get_recent_alerts(self, hours: int = 1, severity: str = None) -> List[AlertEvent]:
        cutoff = datetime.now() - timedelta(hours=hours)
        recent = [a for a in self.alerts if datetime.fromisoformat(a.timestamp) > cutoff]
        if severity:
            recent = [a for a in recent if a.severity == severity]
        return recent

    def export_alerts_json(self, filepath: Path) -> bool:
        try:
            data = [asdict(a) for a in self.alerts]
            with open(filepath, "w") as f:
                json.dump(data, f, indent=2)
            return True
        except Exception as e:
            logger.error(f"Failed to export alerts: {e}")
            return False


class TunnelMonitor:
    """Monitors tunnel health and performance."""

    def __init__(self, alert_manager: AlertManager = None):
        self.alert_manager = alert_manager or AlertManager()
        self.metrics_history: Dict[str, List[PerformanceMetrics]] = {}
        self.previous_stats: Dict[str, Dict] = {}
        self.previous_times: Dict[str, float] = {}
        self.failure_counts: Dict[str, int] = {}

    def collect_metrics(self, tunnel_name: str, interface_name: str, remote_ip: str) -> PerformanceMetrics:
        """Collect all metrics for a tunnel using real elapsed time."""
        now = time.monotonic()
        current_stats = MetricsCollector.get_interface_stats(interface_name)

        previous = self.previous_stats.get(tunnel_name)
        prev_time = self.previous_times.get(tunnel_name)
        time_delta = (now - prev_time) if prev_time is not None else 0.0
        throughput = MetricsCollector.calculate_throughput(current_stats, previous or {}, time_delta)

        latency = MetricsCollector.measure_latency(remote_ip)
        packet_loss = MetricsCollector.calculate_packet_loss(current_stats)
        status = self._get_connection_status(bool(current_stats), throughput, latency, packet_loss)

        self.previous_stats[tunnel_name] = current_stats
        self.previous_times[tunnel_name] = now

        metrics = PerformanceMetrics(
            timestamp=datetime.now().isoformat(),
            tunnel_name=tunnel_name,
            throughput_mbps=throughput,
            latency_ms=latency,
            packet_loss=packet_loss,
            connection_status=status,
            active_ports=0,
            errors=current_stats.get("rx_errors", 0) + current_stats.get("tx_errors", 0),
        )

        self.metrics_history.setdefault(tunnel_name, []).append(metrics)
        if len(self.metrics_history[tunnel_name]) > 1000:
            self.metrics_history[tunnel_name] = self.metrics_history[tunnel_name][-1000:]

        return metrics

    def _get_connection_status(self, iface_present: bool, throughput: float, latency: float, packet_loss: float) -> str:
        """Determine connection status without flagging idle healthy tunnels as disconnected."""
        if not iface_present or latency < 0:
            return "DISCONNECTED"
        if packet_loss > AlertThresholds.MAX_PACKET_LOSS_PCT:
            return "DEGRADED"
        if latency > AlertThresholds.MAX_LATENCY_MS:
            return "HIGH_LATENCY"
        if throughput == 0:
            return "IDLE"
        if throughput < AlertThresholds.MIN_THROUGHPUT_MBPS:
            return "LOW_THROUGHPUT"
        return "HEALTHY"

    def check_alert_conditions(self, metrics: PerformanceMetrics) -> None:
        tunnel_name = metrics.tunnel_name

        if metrics.connection_status == "DISCONNECTED":
            self._increment_failure_count(tunnel_name)
            if self.failure_counts[tunnel_name] >= AlertThresholds.MAX_CONSECUTIVE_FAILURES:
                self.alert_manager.create_alert(
                    "CRITICAL",
                    tunnel_name,
                    f"Tunnel disconnected for {self.failure_counts[tunnel_name]} checks",
                    asdict(metrics),
                )
        else:
            self._reset_failure_count(tunnel_name)

        if metrics.latency_ms > AlertThresholds.MAX_LATENCY_MS:
            self.alert_manager.create_alert(
                "WARNING",
                tunnel_name,
                f"High latency detected: {metrics.latency_ms:.1f}ms",
                asdict(metrics),
            )

        if metrics.packet_loss > AlertThresholds.MAX_PACKET_LOSS_PCT:
            self.alert_manager.create_alert(
                "WARNING",
                tunnel_name,
                f"Packet loss detected: {metrics.packet_loss:.2f}%",
                asdict(metrics),
            )

        if 0 < metrics.throughput_mbps < AlertThresholds.MIN_THROUGHPUT_MBPS:
            self.alert_manager.create_alert(
                "INFO",
                tunnel_name,
                f"Low throughput: {metrics.throughput_mbps:.2f} Mbps",
                asdict(metrics),
            )

    def _increment_failure_count(self, tunnel_name: str) -> None:
        self.failure_counts[tunnel_name] = self.failure_counts.get(tunnel_name, 0) + 1

    def _reset_failure_count(self, tunnel_name: str) -> None:
        self.failure_counts[tunnel_name] = 0

    def get_tunnel_report(self, tunnel_name: str) -> str:
        history = self.metrics_history.get(tunnel_name, [])
        if not history:
            return f"No metrics available for tunnel: {tunnel_name}"

        latest = history[-1]
        recent = history[-60:]
        avg_throughput = sum(m.throughput_mbps for m in recent) / max(1, len(recent))
        valid_lat = [m.latency_ms for m in recent if m.latency_ms >= 0]
        avg_latency = sum(valid_lat) / max(1, len(valid_lat))

        return f"""
=== Tunnel Report: {tunnel_name} ===

CURRENT STATUS:
  Connection: {latest.connection_status}
  Throughput: {latest.throughput_mbps:.2f} Mbps
  Latency: {latest.latency_ms:.1f}ms
  Packet Loss: {latest.packet_loss:.2f}%
  Errors: {latest.errors}

STATISTICS (Last 60 readings):
  Average Throughput: {avg_throughput:.2f} Mbps
  Average Latency: {avg_latency:.1f}ms
  Min Throughput: {min(m.throughput_mbps for m in recent):.2f} Mbps
  Max Latency: {max(valid_lat) if valid_lat else 0:.1f}ms
"""


def create_monitoring_system() -> Tuple[AlertManager, TunnelMonitor]:
    alert_mgr = AlertManager()
    monitor = TunnelMonitor(alert_mgr)
    return alert_mgr, monitor
