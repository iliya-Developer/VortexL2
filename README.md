# VortexL2

**L2TPv3, EasyTier & Paqet Tunnel Manager for Ubuntu/Debian**

A modular CLI/TUI & Web Panel tool for managing multi-tunnel **L2TPv3**, **EasyTier**, and **Paqet** (raw-packet TCP/KCP) tunnels with **HAProxy**, **Socat**, and kernel-speed **nftables** TCP/UDP port forwarding.

```
 __      __        _            _     ___  
 \ \    / /       | |          | |   |__ \ 
  \ \  / /__  _ __| |_ _____  _| |      ) |
   \ \/ / _ \| '__| __/ _ \ \/ / |     / / 
    \  / (_) | |  | ||  __/>  <| |____/ /_ 
     \/ \___/|_|   \__\___/_/\_\______|____|
                                    v4.10.0
```

## ✨ Features

- 🪟 **Liquid Glass Web Control Panel (`vortexl2 web`)**: Cross-OS responsive web UI with fluid sliding drawers/tabs, real-time throughput chart, live topology map, simultaneous L2TPv3 + EasyTier + Paqet management, Tunnel Compatibility Tester, TCP/UDP port forwards, DNS scanner, Watchdog/Cron controls, and live logs
- 🧪 **Two-Way Tunnel Compatibility & Speed Tester (`vortexl2 test` / `probe-listen`)**: Probe a remote server IP across **L2TPv3 (IP Proto 115 & UDP)**, **EasyTier (`tcp`/`udp`/`ws`/`wss`/`wg`)**, and **Paqet (Raw TCP PSH+ACK)** with up to 1000 packets, latency, jitter, packet loss, **bidirectional bandwidth speed test (↓ RX / ↑ TX Mbps)** on all passing transports, automatic best-tunnel recommendation, 1-click **Browser-Bridge Auto Tester** (**Direct + Reverse + Simultaneous Hole-Punch** for UDP/TCP/Paqet when Iran → Kharej is filtered), In-Tunnel quick-benchmark chips, **EasyTier `P2P`/`RELAY` badges**, and 1-click prefilled tunnel creation (plus one-way ICMP/TCP fallback when no listener is active)
- 🔧 **Unified Rich TUI**: Manage **L2TPv3**, **EasyTier**, and **Paqet** tunnels simultaneously from one menu — choose tunnel type when creating a tunnel, with **Edit Tunnel** support
- 📊 **Live Monitor (`rich.live`)**: Real-time RX/TX Mbps throughput, ping latency, total traffic, and active port connections across all tunnels
- 🤖 **Non-Interactive CLI**: `vortexl2 status --json`, `vortexl2 list --json`, `vortexl2 test <ip> --json`, `vortexl2 probe-listen`, `vortexl2 restart [name|all|forwards]`, `vortexl2 monitor`
- 🌐 **Simultaneous Triple Tunnel Engines:**
  - **L2TPv3** (IP or UDP encapsulation, automatic unique `/30` subnets & tunnel/session IDs)
  - **EasyTier** (multi-tunnel with isolated RPC portals, selectable transport `tcp`/`udp`/`ws`/`wss`/`wg`, backup peers & relay node `-e`, optional encryption toggle, `--latency-first`, custom MTU)
  - **Paqet** (`hanselime/paqet` raw-packet TCP/KCP/smux proxy tunnel with auto-detected interface/IP/gateway MAC, comment-tagged `raw NOTRACK` + `mangle RST DROP` iptables rules on server, built-in client SOCKS5 proxy and TCP/UDP port forwards, 1-click binary installer)
- 🚀 **Three Port Forwarding Engines:**
  - **nftables** — Kernel-speed **TCP & UDP** NAT forwarding
  - **Socat** — Per-port **TCP & UDP** systemd services
  - **HAProxy** — High-performance **TCP** forwarding with `haproxy -c` validation
- 🩺 **Diagnostics & Watchdog:**
  - Real end-to-end ping latency & RX/TX traffic counters in tunnel lists
  - Automatic `ip route` subnet conflict detection & free subnet suggestions
  - Built-in `vortexl2-watchdog.service` management & live health report for both L2TPv3 and EasyTier
- 🌍 **DNS Manager:** Concurrent DNS latency scanner with real answer validation & auto-check cron

## 📦 Installation

```bash
bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/install.sh)
```

The installer automatically sets up **all prerequisites** in one step (no prompts):
- **L2TPv3** kernel modules (`l2tp_core`, `l2tp_netlink`, `l2tp_eth`)
- **EasyTier** binaries (`easytier-core`, `easytier-cli`)
- **Paqet** binary (`/usr/local/bin/paqet`, downloaded automatically from GitHub Releases or 1-click from Web Panel)
- **Port Forwarding** engines (`nftables`, `socat`, `haproxy`)
- **Web Control Panel** (`fastapi`, `uvicorn`, `vortexl2-web.service`)

**L2TPv3**, **EasyTier**, and **Paqet** run simultaneously — simply choose the tunnel type when creating a tunnel in the Web Panel or TUI.

### Install Specific Version

```bash
bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/install.sh) v4.10.0
```

## 🚀 Quick Start

```bash
sudo vortexl2                 # Unified interactive TUI panel
sudo vortexl2 web             # Start Liquid Glass Web Panel (uses configured port)
sudo vortexl2 web-port 9090   # Change persistent Web Panel port (default: 8080)
sudo vortexl2 test 1.2.3.4    # Probe remote server & find best tunnel
sudo vortexl2 probe-listen    # Enable two-way probe listener on remote server
sudo vortexl2 status --json   # Machine-readable status (L2TPv3 + EasyTier)
sudo vortexl2 list --json     # List all tunnels as JSON
sudo vortexl2 restart all     # Restart all active tunnels
sudo vortexl2 monitor         # Real-time traffic & ping dashboard
```

### Creating & Managing Tunnels
1. **Create Tunnel** → Choose **L2TPv3**, **EasyTier**, or **Paqet**, select `IRAN` or `KHAREJ`, and configure endpoints (unique subnets, ports & IDs are auto-allocated; Paqet auto-detects interface, IP, and gateway MAC)
2. **Port Forwards** → Choose `nftables` (TCP/UDP), `socat` (TCP/UDP), or `haproxy` (TCP) and forward ports to any L2TPv3 or EasyTier tunnel simultaneously (Paqet uses its own built-in SOCKS5 proxy and TCP/UDP forward rules in its tunnel config)
3. **Edit / Restart / Watchdog / DNS** directly from the Web Panel or unified TUI menu

## 📋 Multi-Tunnel Configuration Example (L2TPv3)

| Parameter | Tunnel 1 (IRAN / KHAREJ) | Tunnel 2 (IRAN / KHAREJ) |
|-----------|--------------------------|--------------------------|
| Interface IP | `10.30.30.1/30` / `10.30.30.2/30` | `10.30.31.1/30` / `10.30.31.2/30` |
| Tunnel ID | `1000` / `2000` | `1100` / `2100` |
| Peer Tunnel ID | `2000` / `1000` | `2100` / `1100` |
| Session ID | `10` / `20` | `11` / `21` |

## 🔧 Services

```bash
sudo systemctl status vortexl2-tunnel          # L2TPv3
sudo systemctl status vortexl2-easytier-*      # EasyTier
sudo systemctl status vortexl2-paqet-*         # Paqet
sudo systemctl status vortexl2-forward-daemon  # Port forwarding daemon
sudo systemctl status vortexl2-watchdog        # Health watchdog

journalctl -u vortexl2-forward-daemon -f
```

## 🔄 Uninstall

```bash
bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/uninstall.sh)
```

## ⚠️ Security

- **L2TPv3**: No built-in encryption. Use IPsec/WireGuard or encrypted inner protocols (TLS/SSH).
- **EasyTier**: Encrypted by default (change the default `Network Secret` to a strong key).
- **Paqet**: Encrypted via KCP cipher block (default `aes`) with a random shared `KCP Secret Key`. Avoid standard server ports (`22`, `53`, `80`, `443`, `8080`) because the server's `mangle OUTPUT RST DROP` rule affects outgoing packets on that source port.

## 📄 License

MIT License

## 👤 Author

Telegram: @iliyadevsh
