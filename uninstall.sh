#!/bin/bash
#
# VortexL2 Uninstaller
# L2TPv3, EasyTier & Paqet Tunnel Manager for Ubuntu/Debian
#
# Usage: bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/uninstall.sh)
#

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

INSTALL_DIR="/opt/vortexl2"
BIN_PATH="/usr/local/bin/vortexl2"
SYSTEMD_DIR="/etc/systemd/system"
CONFIG_DIR="/etc/vortexl2"
LOG_DIR="/var/log/vortexl2"
DATA_DIR="/var/lib/vortexl2"

echo -e "${CYAN}"
cat << 'EOF'
 __      __        _            _     ___  
 \ \    / /       | |          | |   |__ \ 
  \ \  / /__  _ __| |_ _____  _| |      ) |
   \ \/ / _ \| '__| __/ _ \ \/ / |     / / 
    \  / (_) | |  | ||  __/>  <| |____/ /_ 
     \/ \___/|_|   \__\\___/_/\_\______|____|
EOF
echo -e "${NC}"
echo -e "${RED}VortexL2 Uninstaller${NC}"
echo ""

if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: Please run as root (use sudo)${NC}"
    exit 1
fi

echo -e "${YELLOW}This will completely remove VortexL2 from your system.${NC}"
echo -e "${YELLOW}Your tunnel configurations will be deleted!${NC}"
echo ""
if [ -t 0 ]; then
    read -r -p "Are you sure you want to continue? (yes/no): " confirm
elif [ -r /dev/tty ]; then
    read -r -p "Are you sure you want to continue? (yes/no): " confirm < /dev/tty
else
    confirm="no"
fi

if [[ "$confirm" != "yes" && "$confirm" != "YES" && "$confirm" != "y" ]]; then
    echo -e "${GREEN}Uninstall cancelled.${NC}"
    exit 0
fi

echo ""

# 1. Tear down active L2TPv3 tunnels/sessions cleanly
echo -e "${YELLOW}[1/7] Tearing down active tunnels and services...${NC}"
UNINSTALL_PY="python3"
if [ -x "$INSTALL_DIR/.venv/bin/python" ]; then
    UNINSTALL_PY="$INSTALL_DIR/.venv/bin/python"
fi
if [ -d "$INSTALL_DIR/vortexl2" ] && command -v "$UNINSTALL_PY" &> /dev/null; then
    PYTHONPATH="$INSTALL_DIR" "$UNINSTALL_PY" - << 'PY' 2>/dev/null || true
from vortexl2.config import ConfigManager
from vortexl2.tunnel import TunnelManager
for cfg in ConfigManager().get_all_tunnels():
    TunnelManager(cfg).full_teardown()
PY
fi

systemctl stop vortexl2-tunnel.service 2>/dev/null || true
systemctl stop vortexl2-forward-daemon.service 2>/dev/null || true
systemctl stop vortexl2-watchdog.service 2>/dev/null || true
systemctl stop vortexl2-web.service 2>/dev/null || true
systemctl stop haproxy.service 2>/dev/null || true

for svc in "$SYSTEMD_DIR"/vortexl2-socat-*.service; do
    if [ -f "$svc" ]; then
        svc_name=$(basename "$svc")
        systemctl stop "$svc_name" 2>/dev/null || true
        systemctl disable "$svc_name" 2>/dev/null || true
    fi
done
echo -e "${GREEN}  ✓ Services stopped${NC}"

# 2. Stop and remove EasyTier
echo -e "${YELLOW}[2/7] Stopping and removing EasyTier...${NC}"
for svc in "$SYSTEMD_DIR"/vortexl2-easytier-*.service; do
    if [ -f "$svc" ]; then
        svc_name=$(basename "$svc")
        systemctl stop "$svc_name" 2>/dev/null || true
        systemctl disable "$svc_name" 2>/dev/null || true
    fi
done
pkill -9 -x easytier-core 2>/dev/null || true
pkill -9 -x easytier-cli 2>/dev/null || true
rm -f /usr/local/bin/easytier-core /usr/local/bin/easytier-cli
rm -f "$SYSTEMD_DIR"/vortexl2-easytier-*.service
echo -e "${GREEN}  ✓ EasyTier removed${NC}"

# 2b. Stop and remove Paqet & comment-tagged iptables rules
echo -e "${YELLOW}Stopping and removing Paqet...${NC}"
for svc in "$SYSTEMD_DIR"/vortexl2-paqet-*.service; do
    if [ -f "$svc" ]; then
        svc_name=$(basename "$svc")
        systemctl stop "$svc_name" 2>/dev/null || true
        systemctl disable "$svc_name" 2>/dev/null || true
    fi
done
pkill -9 -x paqet 2>/dev/null || true
rm -f /usr/local/bin/paqet
rm -f "$SYSTEMD_DIR"/vortexl2-paqet-*.service
if command -v iptables &> /dev/null; then
    for tbl in raw mangle; do
        iptables -t "$tbl" -S 2>/dev/null | grep 'vortexl2-paqet-' | sed 's/^-A /-D /' | while read -r rule; do
            iptables -t "$tbl" $rule 2>/dev/null || true
        done
    done
fi
echo -e "${GREEN}  ✓ Paqet removed${NC}" 

# 3. Remove DNS Manager & Cron jobs
echo -e "${YELLOW}[3/7] Removing DNS Manager and cron jobs...${NC}"
rm -f /usr/local/bin/vortexl2-dns-check
rm -f /etc/cron.d/vortexl2-dns
if command -v crontab &> /dev/null; then
    (crontab -l 2>/dev/null | grep -v 'vortexl2-forward-daemon' | grep -v 'vortexl2-easytier' | crontab -) 2>/dev/null || true
fi
echo -e "${GREEN}  ✓ DNS Manager and cron jobs removed${NC}"

# 4. Disable services & restore HAProxy backup if present
echo -e "${YELLOW}[4/7] Disabling VortexL2 services...${NC}"
systemctl disable vortexl2-tunnel.service 2>/dev/null || true
systemctl disable vortexl2-forward-daemon.service 2>/dev/null || true
systemctl disable vortexl2-watchdog.service 2>/dev/null || true
systemctl disable vortexl2-web.service 2>/dev/null || true
if [ -f /etc/haproxy/haproxy.cfg.bak ]; then
    mv /etc/haproxy/haproxy.cfg.bak /etc/haproxy/haproxy.cfg
fi
echo -e "${GREEN}  ✓ Services disabled${NC}"

# 5. Remove systemd service files & sysctl/modules config
echo -e "${YELLOW}[5/7] Removing systemd service files...${NC}"
rm -f "$SYSTEMD_DIR/vortexl2-tunnel.service"
rm -f "$SYSTEMD_DIR/vortexl2-forward-daemon.service"
rm -f "$SYSTEMD_DIR/vortexl2-watchdog.service"
rm -f "$SYSTEMD_DIR/vortexl2-web.service"
rm -f "$SYSTEMD_DIR/vortexl2-forward@.service"
rm -f "$SYSTEMD_DIR"/vortexl2-socat-*.service
rm -f /etc/modules-load.d/vortexl2.conf
rm -f /etc/sysctl.d/99-vortexl2.conf
if command -v nft &> /dev/null; then
    nft delete table ip vortexl2_nat 2>/dev/null || true
    nft delete table inet vortexl2_filter 2>/dev/null || true
fi
systemctl daemon-reload
echo -e "${GREEN}  ✓ Service files removed${NC}"

# 6. Remove VortexL2 files
echo -e "${YELLOW}[6/7] Removing VortexL2 files...${NC}"
rm -rf "$INSTALL_DIR"
rm -f "$BIN_PATH"
echo -e "${GREEN}  ✓ Installation files removed${NC}"

# 7. Remove configuration and data
echo -e "${YELLOW}[7/7] Removing configuration and data...${NC}"
rm -rf "$CONFIG_DIR" "$LOG_DIR" "$DATA_DIR"
echo -e "${GREEN}  ✓ Configuration removed${NC}"

echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  VortexL2 Uninstallation Complete!${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "${YELLOW}Note: HAProxy was NOT removed (you may be using it for other purposes).${NC}"
echo -e "${YELLOW}To remove HAProxy: sudo apt remove haproxy${NC}"
echo ""
