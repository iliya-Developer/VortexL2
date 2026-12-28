"""
VortexL2 Port Forward Management

Supports:
- none: Disabled
- haproxy: HAProxy (TCP)
- socat: Socat (TCP / UDP)
- nftables: Kernel-level NAT (TCP / UDP)
"""

from __future__ import annotations

from .config import GlobalConfig
from .haproxy_manager import HAProxyManager


def get_forward_mode() -> str:
    """Get current forward mode."""
    return GlobalConfig().forward_mode


def set_forward_mode(mode: str) -> None:
    """Set forward mode."""
    GlobalConfig().forward_mode = mode


def get_forward_manager(config=None):
    """Get forward manager based on current mode."""
    mode = get_forward_mode()

    if mode == "haproxy":
        return HAProxyManager(config)
    elif mode == "socat":
        from .socat_manager import SocatManager
        return SocatManager(config)
    elif mode == "nftables":
        from .nft_manager import NftablesManager
        return NftablesManager(config)
    return None


ForwardManager = HAProxyManager
