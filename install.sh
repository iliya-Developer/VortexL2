#!/bin/bash
#
# VortexL2 Installer
# L2TPv3 & EasyTier Tunnel Manager for Ubuntu/Debian
#
# Usage:
#   bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/install.sh)
#   bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/install.sh) v4.0.0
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
GITHUB_REPO="iliya-Developer/VortexL2"
REPO_BRANCH="main"

VERSION="${1:-}"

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
echo -e "${GREEN}VortexL2 Installer${NC}"
echo -e "${CYAN}L2TPv3 & EasyTier Tunnel Manager${NC}"
echo ""

if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: Please run as root (use sudo)${NC}"
    exit 1
fi

if ! command -v apt-get &> /dev/null; then
    echo -e "${RED}Error: This installer requires apt-get (Debian/Ubuntu)${NC}"
    exit 1
fi

# ============================================
# TUNNEL TYPE SELECTION
# ============================================
echo -e "${YELLOW}Select Tunnel Type:${NC}"
echo -e "  ${CYAN}[1]${NC} L2TPv3  - Traditional L2TP Ethernet tunnel"
echo -e "  ${CYAN}[2]${NC} EasyTier - Mesh VPN tunnel"
echo ""
if [ -t 0 ]; then
    read -r -p "Enter choice [1/2] (default: 1): " TUNNEL_CHOICE
elif [ -r /dev/tty ]; then
    read -r -p "Enter choice [1/2] (default: 1): " TUNNEL_CHOICE < /dev/tty
else
    TUNNEL_CHOICE="1"
fi

case "$TUNNEL_CHOICE" in
    2)
        TUNNEL_MODE="easytier"
        echo -e "${GREEN}✓ Selected: EasyTier${NC}"
        ;;
    *)
        TUNNEL_MODE="l2tpv3"
        echo -e "${GREEN}✓ Selected: L2TPv3${NC}"
        ;;
esac
echo ""

# ============================================
# VERSION CHECK
# ============================================
check_version_exists() {
    local version="$1"
    local url="https://github.com/${GITHUB_REPO}/archive/refs/tags/${version}.tar.gz"
    curl --output /dev/null --silent --head --fail "$url"
}

get_latest_version() {
    local latest
    latest=$(curl -fsSL "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" 2>/dev/null | grep -m1 '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')
    echo "${latest:-}"
}

version_supports_easytier() {
    local version="$1"
    if [ "$version" = "main" ]; then
        return 0
    fi
    local ver_num="${version#v}"
    local major="${ver_num%%.*}"
    if [[ "$major" =~ ^[0-9]+$ ]] && [ "$major" -ge 4 ]; then
        return 0
    fi
    return 1
}

if [ -n "$VERSION" ]; then
    echo -e "${YELLOW}Checking version: ${VERSION}${NC}"
    if [[ ! "$VERSION" =~ ^v ]]; then
        VERSION="v${VERSION}"
    fi
    if check_version_exists "$VERSION"; then
        if [ "$TUNNEL_MODE" = "easytier" ] && ! version_supports_easytier "$VERSION"; then
            echo -e "${RED}✗ Error: Version ${VERSION} does not support EasyTier!${NC}"
            echo -e "${YELLOW}EasyTier requires v4.0.0 or higher. Installing from ${REPO_BRANCH} branch instead...${NC}"
            DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/heads/${REPO_BRANCH}.tar.gz"
            INSTALL_VERSION="${REPO_BRANCH} (EasyTier)"
        else
            echo -e "${GREEN}✓ Version ${VERSION} found!${NC}"
            DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/tags/${VERSION}.tar.gz"
            INSTALL_VERSION="$VERSION"
        fi
    else
        echo -e "${RED}✗ Error: Version ${VERSION} not found on GitHub!${NC}"
        echo -e "${YELLOW}Available versions: https://github.com/${GITHUB_REPO}/releases${NC}"
        exit 1
    fi
else
    echo -e "${YELLOW}No version specified. Checking for latest release...${NC}"
    LATEST_VERSION=$(get_latest_version)

    if [ "$TUNNEL_MODE" = "easytier" ]; then
        if [ -n "$LATEST_VERSION" ] && version_supports_easytier "$LATEST_VERSION"; then
            echo -e "${GREEN}✓ Latest release: ${LATEST_VERSION}${NC}"
            DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/tags/${LATEST_VERSION}.tar.gz"
            INSTALL_VERSION="$LATEST_VERSION"
        else
            echo -e "${YELLOW}Latest release (${LATEST_VERSION:-none}) does not support EasyTier.${NC}"
            echo -e "${YELLOW}Installing from ${REPO_BRANCH} branch (v4.0.0+)...${NC}"
            DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/heads/${REPO_BRANCH}.tar.gz"
            INSTALL_VERSION="${REPO_BRANCH} (EasyTier)"
        fi
    else
        if [ -n "$LATEST_VERSION" ]; then
            echo -e "${GREEN}✓ Latest release: ${LATEST_VERSION}${NC}"
            DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/tags/${LATEST_VERSION}.tar.gz"
            INSTALL_VERSION="$LATEST_VERSION"
        else
            echo -e "${YELLOW}No releases found. Installing from ${REPO_BRANCH} branch...${NC}"
            DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/heads/${REPO_BRANCH}.tar.gz"
            INSTALL_VERSION="${REPO_BRANCH}"
        fi
    fi
fi

echo -e "${CYAN}Installing version: ${INSTALL_VERSION}${NC}"
echo ""

# ============================================
# INSTALL DEPENDENCIES
# ============================================
echo -e "${YELLOW}[1/6] Installing system dependencies...${NC}"
apt-get update -qq
apt-get install -y -qq python3 python3-pip python3-venv curl haproxy socat nftables iproute2 lsof cron dnsutils

if [ "$TUNNEL_MODE" = "l2tpv3" ]; then
    KERNEL_VERSION=$(uname -r)
    echo -e "${YELLOW}[2/6] Installing kernel modules for ${KERNEL_VERSION}...${NC}"
    apt-get install -y -qq "linux-modules-extra-${KERNEL_VERSION}" 2>/dev/null || \
        echo -e "${YELLOW}Warning: Could not install linux-modules-extra (may already be available)${NC}"

    echo -e "${YELLOW}[3/6] Loading L2TP kernel modules...${NC}"
    modprobe l2tp_core 2>/dev/null || true
    modprobe l2tp_netlink 2>/dev/null || true
    modprobe l2tp_eth 2>/dev/null || true

    cat > /etc/modules-load.d/vortexl2.conf << 'EOF'
l2tp_core
l2tp_netlink
l2tp_eth
EOF
else
    echo -e "${YELLOW}[2/6] Skipping kernel modules (not needed for EasyTier)...${NC}"
    echo -e "${YELLOW}[3/6] Skipping L2TP setup (EasyTier mode)...${NC}"
fi

# ============================================
# DOWNLOAD AND INSTALL
# ============================================
echo -e "${YELLOW}[4/6] Installing VortexL2 (${INSTALL_VERSION})...${NC}"

if [ -d "$INSTALL_DIR" ]; then
    echo -e "${YELLOW}Removing existing installation...${NC}"
    rm -rf "$INSTALL_DIR"
fi

mkdir -p "$INSTALL_DIR"
echo -e "${YELLOW}Downloading from: ${DOWNLOAD_URL}${NC}"

if ! curl -fsSL "$DOWNLOAD_URL" | tar -xz -C "$INSTALL_DIR" --strip-components=1; then
    echo -e "${RED}Error: Failed to download VortexL2${NC}"
    exit 1
fi

echo -e "${GREEN}✓ VortexL2 ${INSTALL_VERSION} downloaded successfully${NC}"

# ============================================
# EASYTIER BINARY SETUP
# ============================================
if [ "$TUNNEL_MODE" = "easytier" ]; then
    echo -e "${YELLOW}Setting up EasyTier binaries...${NC}"

    echo -e "${YELLOW}Stopping running EasyTier processes...${NC}"
    systemctl stop 'vortexl2-easytier-*' 2>/dev/null || true
    pkill -9 -x easytier-core 2>/dev/null || true
    pkill -9 -x easytier-cli 2>/dev/null || true
    sleep 1

    rm -f /usr/local/bin/easytier-core 2>/dev/null || true
    rm -f /usr/local/bin/easytier-cli 2>/dev/null || true

    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64|amd64)
            EASYTIER_ARCH="linux-x86_64"
            ;;
        armv7l|armhf)
            EASYTIER_ARCH="linux-armv7"
            ;;
        aarch64|arm64)
            EASYTIER_ARCH="linux-aarch64"
            ;;
        *)
            echo -e "${RED}Error: Unsupported architecture: ${ARCH}${NC}"
            echo -e "${YELLOW}Supported: x86_64, aarch64/arm64, armv7${NC}"
            exit 1
            ;;
    esac

    EASYTIER_SRC="$INSTALL_DIR/core/easytier/$EASYTIER_ARCH"
    if [ -d "$EASYTIER_SRC" ]; then
        cp "$EASYTIER_SRC/easytier-core" /usr/local/bin/
        cp "$EASYTIER_SRC/easytier-cli" /usr/local/bin/
        chmod +x /usr/local/bin/easytier-core /usr/local/bin/easytier-cli
        echo -e "${GREEN}✓ EasyTier binaries installed (${EASYTIER_ARCH})${NC}"
    else
        echo -e "${RED}Error: EasyTier binaries not found for ${EASYTIER_ARCH}${NC}"
        exit 1
    fi
fi

# ============================================
# PYTHON DEPENDENCIES
# ============================================
echo -e "${YELLOW}[5/6] Installing Python dependencies...${NC}"
apt-get install -y -qq python3-rich python3-yaml 2>/dev/null || true
pip3 install --quiet --break-system-packages -r "$INSTALL_DIR/requirements.txt" 2>/dev/null || \
pip3 install --quiet -r "$INSTALL_DIR/requirements.txt" 2>/dev/null || {
    echo -e "${YELLOW}Warning: Some pip packages could not be installed automatically; checking core imports...${NC}"
    python3 -c "import rich, yaml" 2>/dev/null || {
        echo -e "${RED}Failed to install core Python dependencies (rich, pyyaml)${NC}"
        exit 1
    }
}

# ============================================
# CREATE LAUNCHER AND CONFIG
# ============================================
cat > "$BIN_PATH" << 'EOF'
#!/bin/bash
# VortexL2 Launcher
exec python3 /opt/vortexl2/vortexl2/main.py "$@"
EOF
chmod +x "$BIN_PATH"

cp "$INSTALL_DIR/scripts/vortexl2-dns-check" /usr/local/bin/
chmod +x /usr/local/bin/vortexl2-dns-check

echo "$INSTALL_VERSION" > "$INSTALL_DIR/.version"

mkdir -p "$CONFIG_DIR" "$CONFIG_DIR/tunnels" /var/lib/vortexl2 /var/log/vortexl2 /etc/vortexl2/haproxy
chmod 700 "$CONFIG_DIR"
chmod 755 /var/lib/vortexl2 /var/log/vortexl2

# Preserve existing forward_mode on upgrade/reinstall
EXISTING_FORWARD_MODE="none"
if [ -f "$CONFIG_DIR/config.yaml" ]; then
    EXISTING_FORWARD_MODE=$(grep -E '^forward_mode:' "$CONFIG_DIR/config.yaml" | awk '{print $2}' | tr -d '"' | tr -d "'" || true)
    case "$EXISTING_FORWARD_MODE" in
        haproxy|socat|nftables|none) ;;
        *) EXISTING_FORWARD_MODE="none" ;;
    esac
fi

cat > "$CONFIG_DIR/config.yaml" << EOF
tunnel_mode: $TUNNEL_MODE
forward_mode: $EXISTING_FORWARD_MODE
EOF
chmod 600 "$CONFIG_DIR/config.yaml"

# ============================================
# SYSTEMD SERVICES
# ============================================
echo -e "${YELLOW}[6/6] Installing systemd services...${NC}"

if [ "$TUNNEL_MODE" = "l2tpv3" ]; then
    # Disable EasyTier services if switching from EasyTier
    for svc in "$SYSTEMD_DIR"/vortexl2-easytier-*.service; do
        if [ -f "$svc" ]; then
            svc_name=$(basename "$svc")
            systemctl stop "$svc_name" 2>/dev/null || true
            systemctl disable "$svc_name" 2>/dev/null || true
        fi
    done
    cp "$INSTALL_DIR/systemd/vortexl2-tunnel.service" "$SYSTEMD_DIR/"
else
    # Disable L2TPv3 service if switching from L2TPv3
    systemctl stop vortexl2-tunnel.service 2>/dev/null || true
    systemctl disable vortexl2-tunnel.service 2>/dev/null || true
    rm -f "$SYSTEMD_DIR/vortexl2-tunnel.service"
fi

cp "$INSTALL_DIR/systemd/vortexl2-forward-daemon.service" "$SYSTEMD_DIR/"
cp "$INSTALL_DIR/systemd/vortexl2-watchdog.service" "$SYSTEMD_DIR/"
cp "$INSTALL_DIR/systemd/vortexl2-web.service" "$SYSTEMD_DIR/"

systemctl daemon-reload

# Cleanup legacy v1/v2 units
systemctl stop 'vortexl2-forward@*.service' 2>/dev/null || true
systemctl disable 'vortexl2-forward@*.service' 2>/dev/null || true
rm -f "$SYSTEMD_DIR/vortexl2-forward@.service" 2>/dev/null || true

if command -v nft &> /dev/null; then
    nft delete table inet vortexl2_filter 2>/dev/null || true
    nft delete table ip vortexl2_nat 2>/dev/null || true
fi
rm -f /etc/nftables.d/vortexl2-forward.nft 2>/dev/null || true
rm -f /etc/sysctl.d/99-vortexl2-forward.conf 2>/dev/null || true

if [ "$TUNNEL_MODE" = "l2tpv3" ]; then
    systemctl enable vortexl2-tunnel.service 2>/dev/null || true
fi
systemctl enable vortexl2-forward-daemon.service 2>/dev/null || true

echo -e "${YELLOW}Starting VortexL2 services...${NC}"

if [ "$TUNNEL_MODE" = "l2tpv3" ]; then
    systemctl restart vortexl2-tunnel.service 2>/dev/null || systemctl start vortexl2-tunnel.service 2>/dev/null || true
    echo -e "${GREEN}  ✓ vortexl2-tunnel service started${NC}"
elif [ "$TUNNEL_MODE" = "easytier" ]; then
    for service in /etc/systemd/system/vortexl2-easytier-*.service; do
        if [ -f "$service" ]; then
            svc_name=$(basename "$service")
            systemctl restart "$svc_name" 2>/dev/null || true
            echo -e "${GREEN}  ✓ ${svc_name} restarted${NC}"
        fi
    done
fi

systemctl restart vortexl2-forward-daemon.service 2>/dev/null || systemctl start vortexl2-forward-daemon.service 2>/dev/null || true
echo -e "${GREEN}  ✓ vortexl2-forward-daemon service started (mode: ${EXISTING_FORWARD_MODE})${NC}"

if [ "$EXISTING_FORWARD_MODE" = "none" ]; then
    echo -e "${YELLOW}  ℹ Port forwarding is DISABLED by default${NC}"
    echo -e "${YELLOW}  ℹ Use 'sudo vortexl2' → Port Forwards → Change Mode to enable${NC}"
fi

echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  VortexL2 ${INSTALL_VERSION} Installation Complete!${NC}"
echo -e "${GREEN}  Tunnel Mode: ${TUNNEL_MODE^^}${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "${CYAN}Next steps:${NC}"
echo -e "  1. Run: ${GREEN}sudo vortexl2${NC}"
if [ "$TUNNEL_MODE" = "l2tpv3" ]; then
    echo -e "  2. Create Tunnel (select IRAN or KHAREJ)"
    echo -e "  3. Configure IPs"
else
    echo -e "  2. Create EasyTier Tunnel (configure mesh)"
    echo -e "  3. Set peer IP and secret"
fi
echo -e "  4. Add port forwards"
echo ""
echo -e "${RED}Security Note:${NC}"
if [ "$TUNNEL_MODE" = "l2tpv3" ]; then
    echo -e "  L2TPv3 has NO encryption. For sensitive traffic,"
    echo -e "  consider adding IPsec or WireGuard on top."
else
    echo -e "  EasyTier uses encryption by default."
fi
echo ""
