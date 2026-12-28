#!/usr/bin/env python3
"""
VortexL2 Forward Daemon

Manages HAProxy/Socat port forwarding based on global config.
"""

from __future__ import annotations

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
        logging.FileHandler(LOG_DIR / "forward-daemon.log"),
        logging.StreamHandler(),
    ],
    force=True,
)
logger = logging.getLogger(__name__)

from vortexl2.forward import get_forward_manager, get_forward_mode
from vortexl2.nft_manager import NftablesManager
from vortexl2.socat_manager import SocatManager


class ForwardDaemon:
    """Manages HAProxy/Socat/nftables port forwarding."""

    def __init__(self):
        self.forward_manager = None
        self.running = False
        self._reload_requested = False

    async def _apply_mode(self):
        mode = get_forward_mode()
        logger.info(f"Forward mode: {mode}")

        if mode == "none":
            logger.info("Port forwarding is DISABLED. Use 'sudo vortexl2' to enable.")
            subprocess.run(["systemctl", "stop", "haproxy"], capture_output=True)
            await SocatManager().stop_all_forwards()
            await NftablesManager().stop_all_forwards()
            self.forward_manager = None
            return

        if mode == "haproxy":
            logger.info("Starting HAProxy-based port forwarding")
            await SocatManager().stop_all_forwards()
            await NftablesManager().stop_all_forwards()
            result = subprocess.run(["systemctl", "start", "haproxy"], capture_output=True, text=True)
            if result.returncode != 0:
                logger.warning(f"Could not start HAProxy: {result.stderr}")
        elif mode == "socat":
            logger.info("Starting Socat-based port forwarding")
            subprocess.run(["systemctl", "stop", "haproxy"], capture_output=True)
            await NftablesManager().stop_all_forwards()
            await SocatManager().stop_all_forwards()
        elif mode == "nftables":
            logger.info("Starting nftables-based port forwarding")
            subprocess.run(["systemctl", "stop", "haproxy"], capture_output=True)
            await SocatManager().stop_all_forwards()

        self.forward_manager = get_forward_manager(None)
        if not self.forward_manager:
            logger.error("Failed to get forward manager")
            return

        logger.info(f"Starting {mode} forwards for all configured tunnels")
        success, msg = await self.forward_manager.start_all_forwards()
        if not success:
            logger.error(f"Failed to start port forwards: {msg}")
        else:
            logger.info(msg)

    async def start(self):
        """Start the forward daemon."""
        logger.info("Starting VortexL2 Forward Daemon")
        self.running = True
        await self._apply_mode()
        logger.info("Forward Daemon started successfully")

        while self.running:
            if self._reload_requested:
                self._reload_requested = False
                logger.info("Reloading forward configuration (SIGHUP)")
                await self._apply_mode()
            await asyncio.sleep(1)

    def request_reload(self):
        self._reload_requested = True

    async def stop(self):
        """Stop the forward daemon."""
        if not self.running:
            return
        logger.info("Stopping VortexL2 Forward Daemon")
        self.running = False

        if self.forward_manager:
            logger.info("Stopping active forwards")
            await self.forward_manager.stop_all_forwards()

        logger.info("Forward Daemon stopped")


async def main():
    """Main entry point."""
    daemon = ForwardDaemon()
    loop = asyncio.get_running_loop()

    def _stop_handler():
        asyncio.create_task(daemon.stop())

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _stop_handler)
        except NotImplementedError:
            pass

    if hasattr(signal, "SIGHUP"):
        try:
            loop.add_signal_handler(signal.SIGHUP, daemon.request_reload)
        except NotImplementedError:
            pass

    try:
        await daemon.start()
    except KeyboardInterrupt:
        await daemon.stop()
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
