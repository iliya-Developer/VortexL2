#!/usr/bin/env python3
"""
VortexL2 Tunnel Watchdog

Monitors both L2TPv3 and EasyTier tunnel health simultaneously and automatically
recovers from failures without deleting user port-forward configurations.
"""

import asyncio
import logging
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

LOG_DIR = Path("/var/log/vortexl2")
LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler(LOG_DIR / "watchdog.log"),
        logging.StreamHandler(),
    ],
    force=True,
)
logger = logging.getLogger(__name__)

from vortexl2.config import ConfigManager, TunnelConfig
from vortexl2.easytier_manager import EasyTierConfigManager, EasyTierManager
from vortexl2.paqet_manager import PaqetConfigManager, PaqetManager
from vortexl2.forward import get_forward_mode
from vortexl2.health_monitor import HealthMonitor
from vortexl2.tunnel import TunnelManager


class TunnelWatchdog:
    """Monitors and recovers L2TPv3, EasyTier, Paqet, and port-forward health."""

    def __init__(self, check_interval: int = 30, recovery_delay: int = 5):
        self.check_interval = check_interval
        self.recovery_delay = recovery_delay
        self.config_manager = ConfigManager()
        self.easytier_manager = EasyTierConfigManager()
        self.paqet_manager = PaqetConfigManager()
        self.health_monitor = HealthMonitor(check_interval, failure_threshold=2)
        self.running = False
        self.tunnel_managers = {}
        self.easytier_failures = {}
        self.paqet_failures = {}

    async def initialize(self):
        """Initialize tunnel managers for all configured L2TPv3, EasyTier, and Paqet tunnels."""
        for tunnel_config in self.config_manager.get_all_tunnels():
            if tunnel_config.is_configured():
                self.tunnel_managers[tunnel_config.name] = TunnelManager(tunnel_config)
                logger.info(f"Initialized watchdog for L2TPv3 tunnel: {tunnel_config.name}")
        for et_config in self.easytier_manager.get_all_tunnels():
            if et_config.is_configured():
                logger.info(f"Initialized watchdog for EasyTier tunnel: {et_config.name}")
        for pq_config in self.paqet_manager.get_all_tunnels():
            if pq_config.is_configured():
                logger.info(f"Initialized watchdog for Paqet tunnel: {pq_config.name}")

    async def check_health(self):
        """Check health of all L2TPv3, EasyTier, Paqet tunnels, and forwarded ports."""
        l2tp_tunnels = [t for t in self.config_manager.get_all_tunnels() if t.is_configured()]
        et_tunnels = [t for t in self.easytier_manager.get_all_tunnels() if t.is_configured()]
        pq_tunnels = [t for t in self.paqet_manager.get_all_tunnels() if t.is_configured()]

        tunnel_statuses = self.health_monitor.check_all_tunnel_health(l2tp_tunnels)

        for et_cfg in et_tunnels:
            mgr = EasyTierManager(et_cfg)
            svc_ok, _ = mgr.get_status()
            iface_ok = self.health_monitor.check_tunnel_interface_up(et_cfg.interface_name)
            if svc_ok and iface_ok:
                self.easytier_failures[et_cfg.name] = 0
            else:
                self.easytier_failures[et_cfg.name] = self.easytier_failures.get(et_cfg.name, 0) + 1
                logger.warning(
                    f"EasyTier tunnel '{et_cfg.name}' unhealthy (svc={svc_ok}, iface={iface_ok}, "
                    f"failures={self.easytier_failures[et_cfg.name]})"
                )

        for pq_cfg in pq_tunnels:
            svc_ok, _ = PaqetManager(pq_cfg).get_status()
            if svc_ok:
                self.paqet_failures[pq_cfg.name] = 0
            else:
                self.paqet_failures[pq_cfg.name] = self.paqet_failures.get(pq_cfg.name, 0) + 1
                logger.warning(
                    f"Paqet tunnel '{pq_cfg.name}' unhealthy (svc={svc_ok}, "
                    f"failures={self.paqet_failures[pq_cfg.name]})"
                )

        all_ports = []
        if get_forward_mode() != "none":
            for tunnel in l2tp_tunnels + et_tunnels:
                all_ports.extend(tunnel.forwarded_ports)

        port_statuses = self.health_monitor.check_all_port_health(all_ports)
        return tunnel_statuses, port_statuses

    async def recover_unhealthy_tunnel(self, tunnel_config: TunnelConfig):
        """Attempt to recover an unhealthy L2TPv3 tunnel."""
        tunnel_name = tunnel_config.name
        logger.warning(f"Attempting to recover L2TPv3 tunnel: {tunnel_name}")

        tunnel_mgr = self.tunnel_managers.setdefault(tunnel_name, TunnelManager(tunnel_config))
        try:
            success, msg = tunnel_mgr.delete_tunnel()
            if not success and "does not exist" not in msg:
                logger.warning(f"Failed to delete tunnel: {msg}")

            await asyncio.sleep(self.recovery_delay)

            success, msg = tunnel_mgr.full_setup()
            if success:
                logger.info(f"Successfully recovered L2TPv3 tunnel: {tunnel_name}")
                return True
            logger.error(f"Failed to recover L2TPv3 tunnel {tunnel_name}: {msg}")
            return False
        except Exception as e:
            logger.error(f"Exception during L2TPv3 tunnel recovery: {e}")
            return False

    async def recover_unhealthy_easytier(self, et_config):
        """Attempt to recover an unhealthy EasyTier tunnel."""
        logger.warning(f"Attempting to recover EasyTier tunnel: {et_config.name}")
        try:
            ok, msg = EasyTierManager(et_config).restart_tunnel()
            if ok:
                self.easytier_failures[et_config.name] = 0
                logger.info(f"Successfully recovered EasyTier tunnel: {et_config.name}")
                return True
            logger.error(f"Failed to recover EasyTier tunnel {et_config.name}: {msg}")
            return False
        except Exception as e:
            logger.error(f"Exception during EasyTier recovery: {e}")
            return False

    async def recover_unhealthy_paqet(self, pq_config):
        """Attempt to recover an unhealthy Paqet tunnel."""
        logger.warning(f"Attempting to recover Paqet tunnel: {pq_config.name}")
        try:
            ok, msg = PaqetManager(pq_config).restart_tunnel()
            if ok:
                self.paqet_failures[pq_config.name] = 0
                logger.info(f"Successfully recovered Paqet tunnel: {pq_config.name}")
                return True
            logger.error(f"Failed to recover Paqet tunnel {pq_config.name}: {msg}")
            return False
        except Exception as e:
            logger.error(f"Exception during Paqet recovery: {e}")
            return False

    async def recover_unhealthy_ports(self, ports_to_recover):
        """Recover unhealthy ports by restarting the forward daemon/service without deleting YAML config."""
        if not ports_to_recover or get_forward_mode() == "none":
            return True

        logger.warning(f"Attempting to recover unhealthy ports {ports_to_recover} via forward daemon restart")
        try:
            result = subprocess.run(
                ["systemctl", "restart", "vortexl2-forward-daemon"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if result.returncode == 0:
                for port in ports_to_recover:
                    self.health_monitor.clear_port_health(port)
                logger.info("Forward daemon restarted for port recovery")
                return True
            logger.error(f"Failed to restart forward daemon: {result.stderr}")
            return False
        except Exception as e:
            logger.error(f"Exception during port recovery: {e}")
            return False

    async def recovery_cycle(self):
        """Perform recovery for components exceeding failure_threshold."""
        l2tp_tunnels = self.config_manager.get_all_tunnels()
        unhealthy_tunnels, unhealthy_ports = self.health_monitor.get_recovery_needed()

        for tunnel_name in unhealthy_tunnels:
            tunnel_config = next((t for t in l2tp_tunnels if t.name == tunnel_name), None)
            if tunnel_config:
                await self.recover_unhealthy_tunnel(tunnel_config)
                await asyncio.sleep(2)

        et_tunnels = self.easytier_manager.get_all_tunnels()
        for et_cfg in et_tunnels:
            if self.easytier_failures.get(et_cfg.name, 0) >= self.health_monitor.failure_threshold:
                await self.recover_unhealthy_easytier(et_cfg)
                await asyncio.sleep(2)

        pq_tunnels = self.paqet_manager.get_all_tunnels()
        for pq_cfg in pq_tunnels:
            if self.paqet_failures.get(pq_cfg.name, 0) >= self.health_monitor.failure_threshold:
                await self.recover_unhealthy_paqet(pq_cfg)
                await asyncio.sleep(2)

        if unhealthy_ports:
            await self.recover_unhealthy_ports(unhealthy_ports)

    async def run(self):
        """Main watchdog loop."""
        logger.info("Starting VortexL2 Tunnel Watchdog")
        await self.initialize()
        self.running = True

        while self.running:
            try:
                tunnel_statuses, port_statuses = await self.check_health()
                if tunnel_statuses or port_statuses:
                    logger.debug(self.health_monitor.print_health_report())

                tunnels_to_recover, ports_to_recover = self.health_monitor.get_recovery_needed()
                et_to_recover = [
                    name for name, cnt in self.easytier_failures.items()
                    if cnt >= self.health_monitor.failure_threshold
                ]
                pq_to_recover = [
                    name for name, cnt in self.paqet_failures.items()
                    if cnt >= self.health_monitor.failure_threshold
                ]
                if tunnels_to_recover or et_to_recover or pq_to_recover or ports_to_recover:
                    logger.warning(
                        f"Recovery needed - L2TPv3: {tunnels_to_recover}, "
                        f"EasyTier: {et_to_recover}, Paqet: {pq_to_recover}, Ports: {ports_to_recover}"
                    )
                    await asyncio.sleep(2)
                    await self.recovery_cycle()

                await asyncio.sleep(self.check_interval)
            except Exception as e:
                logger.error(f"Error in watchdog loop: {e}")
                await asyncio.sleep(5)

    async def stop(self):
        logger.info("Stopping VortexL2 Tunnel Watchdog")
        self.running = False


async def main():
    watchdog = TunnelWatchdog(check_interval=30, recovery_delay=5)
    loop = asyncio.get_running_loop()

    def _stop_handler():
        asyncio.create_task(watchdog.stop())

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _stop_handler)
        except NotImplementedError:
            pass

    try:
        await watchdog.run()
    except KeyboardInterrupt:
        await watchdog.stop()
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
