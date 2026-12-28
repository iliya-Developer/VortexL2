#!/usr/bin/env python3
"""
VortexL2 DPI Evasion & Traffic Obfuscation (Opt-in)

Provides optional traffic shaping helpers without degrading default tunnel latency.
"""

import logging
import random
import subprocess
from dataclasses import dataclass
from typing import List, Tuple

logger = logging.getLogger(__name__)


@dataclass
class ObfuscationConfig:
    """Configuration for traffic obfuscation."""
    enable_padding: bool = True
    enable_noise: bool = True
    enable_timing_jitter: bool = True
    min_padding: int = 1
    max_padding: int = 256
    noise_probability: float = 0.3
    noise_burst_size: int = 1024
    min_jitter: int = 0
    max_jitter: int = 100


class PacketObfuscator:
    """Handles packet-level obfuscation helpers."""

    def __init__(self, config: ObfuscationConfig = None):
        self.config = config or ObfuscationConfig()

    @staticmethod
    def generate_random_padding(min_bytes: int = 1, max_bytes: int = 256) -> bytes:
        size = random.randint(min_bytes, max_bytes)
        return bytes([random.randint(0, 255) for _ in range(size)])

    @staticmethod
    def generate_random_noise(size: int = 1024) -> bytes:
        return bytes([random.randint(0, 255) for _ in range(size)])

    def get_padding_size(self) -> int:
        if not self.config.enable_padding:
            return 0
        return random.randint(self.config.min_padding, self.config.max_padding)

    def should_inject_noise(self) -> bool:
        if not self.config.enable_noise:
            return False
        return random.random() < self.config.noise_probability

    def get_timing_jitter_ms(self) -> int:
        if not self.config.enable_timing_jitter:
            return 0
        return random.randint(self.config.min_jitter, self.config.max_jitter)


class L2TPObfuscation:
    """L2TP-specific optional obfuscation techniques."""

    @staticmethod
    def run_command(cmd: List[str]) -> Tuple[bool, str]:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return result.returncode == 0, result.stderr if result.returncode != 0 else result.stdout
        except Exception as e:
            return False, str(e)

    @staticmethod
    def apply_traffic_obfuscation_rules(tunnel_name: str, enable: bool = True) -> Tuple[bool, str]:
        if enable:
            cmd = ["tc", "qdisc", "replace", "dev", tunnel_name, "root", "netem", "delay", "10ms", "5ms", "distribution", "normal"]
            success, msg = L2TPObfuscation.run_command(cmd)
            if not success:
                logger.warning(f"Could not add traffic delay: {msg}")
                return False, msg
            return True, "Obfuscation rules applied"
        else:
            L2TPObfuscation.run_command(["tc", "qdisc", "del", "dev", tunnel_name, "root"])
            return True, "Obfuscation rules removed"

    @staticmethod
    def apply_mtu_randomization(tunnel_name: str, base_mtu: int = 1280) -> Tuple[bool, str]:
        # Clamp TCP MSS cleanly on the tunnel interface
        rule = ["-t", "mangle", "-A", "POSTROUTING", "-o", tunnel_name, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]
        check_cmd = ["iptables", "-t", "mangle", "-C", *rule[2:]]
        if L2TPObfuscation.run_command(check_cmd)[0]:
            return True, "MSS clamping already active"
        success, msg = L2TPObfuscation.run_command(["iptables", *rule])
        return (True, "MSS clamping applied") if success else (False, msg)


class DPIEvasion:
    """Main DPI evasion coordinator."""

    def __init__(self):
        self.obfuscator = PacketObfuscator()
        self.enabled = False

    def enable_evasion(self, tunnel_name: str, encap_type: str = "ip") -> Tuple[bool, str]:
        results = []
        success, msg = L2TPObfuscation.apply_traffic_obfuscation_rules(tunnel_name, enable=True)
        results.append(f"Traffic obfuscation: {msg}")
        if encap_type == "udp":
            _, mss_msg = L2TPObfuscation.apply_mtu_randomization(tunnel_name)
            results.append(f"MSS clamping: {mss_msg}")
        self.enabled = success
        return success, "\n".join(results)

    def disable_evasion(self, tunnel_name: str) -> Tuple[bool, str]:
        L2TPObfuscation.apply_traffic_obfuscation_rules(tunnel_name, enable=False)
        rule = ["POSTROUTING", "-o", tunnel_name, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]
        while L2TPObfuscation.run_command(["iptables", "-t", "mangle", "-C", *rule])[0]:
            if not L2TPObfuscation.run_command(["iptables", "-t", "mangle", "-D", *rule])[0]:
                break
        self.enabled = False
        return True, "DPI evasion disabled"


def setup_dpi_evasion(tunnel_name: str, encap_type: str = "ip") -> Tuple[bool, str]:
    return DPIEvasion().enable_evasion(tunnel_name, encap_type)


def disable_dpi_evasion(tunnel_name: str) -> Tuple[bool, str]:
    return DPIEvasion().disable_evasion(tunnel_name)
