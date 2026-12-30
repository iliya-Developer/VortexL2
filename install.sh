#!/bin/bash
#
# VortexL2 Installer
# L2TPv3, EasyTier & Paqet Tunnel Manager for Ubuntu/Debian
#
# Usage:
#   bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/install.sh)
#   bash <(curl -Ls https://raw.githubusercontent.com/iliya-Developer/VortexL2/main/install.sh) v4.10.0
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
     \/ \___/|_|   \__\___/_/\_\______|____|
EOF
echo -e "${NC}"
echo -e "${GREEN}VortexL2 All-in-One Installer${NC}"
echo -e "${CYAN}L2TPv3 + EasyTier + Paqet + Web Panel + Port Forwarding${NC}"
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

version_supports_all_engines() {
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
        if ! version_supports_all_engines "$VERSION"; then
            echo -e "${YELLOW}Warning: ${VERSION} predates EasyTier/Web Panel support. Installing from ${REPO_BRANCH} branch instead...${NC}"
            DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/heads/${REPO_BRANCH}.tar.gz"
            INSTALL_VERSION="${REPO_BRANCH}"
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

    if [ -n "$LATEST_VERSION" ] && version_supports_all_engines "$LATEST_VERSION"; then
        echo -e "${GREEN}✓ Latest release: ${LATEST_VERSION}${NC}"
        DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/tags/${LATEST_VERSION}.tar.gz"
        INSTALL_VERSION="$LATEST_VERSION"
    else
        echo -e "${YELLOW}Installing from ${REPO_BRANCH} branch...${NC}"
        DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/archive/refs/heads/${REPO_BRANCH}.tar.gz"
        INSTALL_VERSION="${REPO_BRANCH}"
    fi
fi

echo -e "${CYAN}Installing version: ${INSTALL_VERSION}${NC}"
echo ""

# ============================================
# INSTALL ALL SYSTEM & KERNEL DEPENDENCIES
# ============================================
echo -e "${YELLOW}[1/6] Installing system dependencies (HAProxy, Socat, nftables, Python)...${NC}"
apt-get update -qq
apt-get install -y -qq python3 python3-pip python3-venv curl haproxy socat nftables iproute2 lsof cron dnsutils

KERNEL_VERSION=$(uname -r)
echo -e "${YELLOW}[2/6] Installing L2TPv3 kernel modules for ${KERNEL_VERSION}...${NC}"
apt-get install -y -qq "linux-modules-extra-${KERNEL_VERSION}" 2>/dev/null || \
    echo -e "${YELLOW}Warning: Could not install linux-modules-extra (may already be built-in)${NC}"

echo -e "${YELLOW}[3/6] Loading L2TPv3 kernel modules...${NC}"
modprobe l2tp_core 2>/dev/null || true
modprobe l2tp_netlink 2>/dev/null || true
modprobe l2tp_eth 2>/dev/null || true

cat > /etc/modules-load.d/vortexl2.conf << 'EOF'
l2tp_core
l2tp_netlink
l2tp_eth
EOF

# ============================================
# DOWNLOAD AND INSTALL VORTEXL2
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
# EASYTIER BINARY SETUP (ALWAYS INSTALLED)
# ============================================
echo -e "${YELLOW}Setting up EasyTier binaries...${NC}"

systemctl stop 'vortexl2-easytier-*' 2>/dev/null || true
pkill -9 -x easytier-core 2>/dev/null || true
pkill -9 -x easytier-cli 2>/dev/null || true
sleep 1

rm -f /usr/local/bin/easytier-core /usr/local/bin/easytier-cli 2>/dev/null || true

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

# ============================================
# PAQET BINARY SETUP (NON-FATAL DOWNLOAD)
# ============================================
echo -e "${YELLOW}Setting up Paqet binary...${NC}"
case "$ARCH" in
    x86_64|amd64)
        PAQET_ARCH="amd64"
        ;;
    armv7l|armhf)
        PAQET_ARCH="arm32"
        ;;
    aarch64|arm64)
        PAQET_ARCH="arm64"
        ;;
    *)
        PAQET_ARCH=""
        ;;
esac

if [ -n "$PAQET_ARCH" ]; then
    PAQET_VER=$(curl -fsSL "https://api.github.com/repos/hanselime/paqet/releases/latest" 2>/dev/null | grep -m1 '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/' || true)
    if [ -z "$PAQET_VER" ]; then
        PAQET_VER="v1.0.0-alpha.22"
    fi
    PAQET_URL="https://github.com/hanselime/paqet/releases/download/${PAQET_VER}/paqet-linux-${PAQET_ARCH}-${PAQET_VER}.tar.gz"
    PAQET_TMP=$(mktemp -d)
    if curl -fsSL "$PAQET_URL" | tar -xz -C "$PAQET_TMP" 2>/dev/null; then
        PAQET_FOUND=$(find "$PAQET_TMP" -type f -name 'paqet_linux_*' | head -n1 || true)
        if [ -n "$PAQET_FOUND" ]; then
            systemctl stop 'vortexl2-paqet-*.service' 2>/dev/null || true
            pkill -9 -x paqet 2>/dev/null || true
            cp "$PAQET_FOUND" /usr/local/bin/paqet
            chmod +x /usr/local/bin/paqet
            echo -e "${GREEN}✓ Paqet binary installed (${PAQET_ARCH} ${PAQET_VER})${NC}"
        else
            echo -e "${YELLOW}⚠ Warning: Paqet archive did not contain expected binary; you can install it later from the Web Panel.${NC}"
        fi
    else
        echo -e "${YELLOW}⚠ Warning: Could not download Paqet (${PAQET_VER}); install later via Web Panel or CLI.${NC}"
    fi
    rm -rf "$PAQET_TMP"
else
    echo -e "${YELLOW}⚠ Warning: Paqet not available for architecture ${ARCH}${NC}"
fi

# ============================================
# PYTHON & WEB PANEL DEPENDENCIES
# ============================================
echo -e "${YELLOW}[5/6] Installing Python & Web Panel dependencies...${NC}"
apt-get install -y -qq python3-rich python3-yaml 2>/dev/null || true

VENV_DIR="$INSTALL_DIR/.venv"
VENV_PY="$VENV_DIR/bin/python"

if ! python3 -m venv "$VENV_DIR"; then
    echo -e "${RED}Failed to create Python virtual environment at ${VENV_DIR}${NC}"
    exit 1
fi

if ! "$VENV_PY" -m pip install --no-cache-dir -r "$INSTALL_DIR/requirements.txt"; then
    echo -e "${YELLOW}pip install failed; trying apt fallback for Python packages...${NC}"
    apt-get install -y -qq python3-rich python3-yaml python3-fastapi python3-uvicorn python3-pydantic 2>/dev/null || true
    rm -rf "$VENV_DIR"
    python3 -m venv --system-site-packages "$VENV_DIR"
    "$VENV_PY" -m pip install --no-cache-dir -r "$INSTALL_DIR/requirements.txt" 2>/dev/null || true
fi

if ! "$VENV_PY" -c "import rich, yaml, fastapi, uvicorn, pydantic"; then
    echo -e "${RED}Failed to install required Python dependencies (rich, pyyaml, fastapi, uvicorn, pydantic)${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Python & Web Panel dependencies installed${NC}"

# ============================================
# CREATE LAUNCHER AND CONFIG
# ============================================
cat > "$BIN_PATH" << 'EOF'
#!/bin/bash
# VortexL2 Launcher
if [ -x /opt/vortexl2/.venv/bin/python ]; then
    exec /opt/vortexl2/.venv/bin/python /opt/vortexl2/vortexl2/main.py "$@"
fi
exec python3 /opt/vortexl2/vortexl2/main.py "$@"
EOF
chmod +x "$BIN_PATH"

cp "$INSTALL_DIR/scripts/vortexl2-dns-check" /usr/local/bin/
chmod +x /usr/local/bin/vortexl2-dns-check

echo "$INSTALL_VERSION" > "$INSTALL_DIR/.version"

mkdir -p "$CONFIG_DIR" "$CONFIG_DIR/tunnels" "$CONFIG_DIR/paqet" /var/lib/vortexl2 /var/log/vortexl2 /etc/vortexl2/haproxy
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
forward_mode: $EXISTING_FORWARD_MODE
EOF
chmod 600 "$CONFIG_DIR/config.yaml"

# ============================================
# SYSTEMD SERVICES (ALL UNITS INSTALLED)
# ============================================
echo -e "${YELLOW}[6/6] Installing systemd services...${NC}"

cp "$INSTALL_DIR/systemd/vortexl2-tunnel.service" "$SYSTEMD_DIR/"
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

systemctl enable vortexl2-tunnel.service 2>/dev/null || true
systemctl enable vortexl2-forward-daemon.service 2>/dev/null || true

echo -e "${YELLOW}Starting VortexL2 services...${NC}"

systemctl restart vortexl2-tunnel.service 2>/dev/null || systemctl start vortexl2-tunnel.service 2>/dev/null || true
echo -e "${GREEN}  ✓ vortexl2-tunnel service started${NC}"

for service in /etc/systemd/system/vortexl2-easytier-*.service /etc/systemd/system/vortexl2-paqet-*.service; do
    if [ -f "$service" ]; then
        svc_name=$(basename "$service")
        systemctl restart "$svc_name" 2>/dev/null || true
        echo -e "${GREEN}  ✓ ${svc_name} restarted${NC}"
    fi
done

systemctl restart vortexl2-forward-daemon.service 2>/dev/null || systemctl start vortexl2-forward-daemon.service 2>/dev/null || true
echo -e "${GREEN}  ✓ vortexl2-forward-daemon service started (mode: ${EXISTING_FORWARD_MODE})${NC}"

if systemctl is-active --quiet vortexl2-web.service 2>/dev/null; then
    systemctl restart vortexl2-web.service 2>/dev/null || true
    echo -e "${GREEN}  ✓ vortexl2-web service restarted${NC}"
fi

if [ "$EXISTING_FORWARD_MODE" = "none" ]; then
    echo -e "${YELLOW}  ℹ Port forwarding is DISABLED by default${NC}"
    echo -e "${YELLOW}  ℹ Enable it anytime from the Web Panel or 'sudo vortexl2' → Port Forwards${NC}"
fi

echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  VortexL2 ${INSTALL_VERSION} Installation Complete!${NC}"
echo -e "${GREEN}  Engines: L2TPv3 + EasyTier + Paqet (Simultaneous)${NC}"
echo -e "${GREEN}  Web Panel + Port Forwarding Ready${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "${CYAN}Next steps:${NC}"
echo -e "  1. Interactive TUI:  ${GREEN}sudo vortexl2${NC}"
echo -e "  2. Web Panel (CLI):  ${GREEN}sudo vortexl2 web${NC}  (change port: ${GREEN}sudo vortexl2 web-port 9090${NC})"
echo -e "  3. Web Panel (24/7): ${GREEN}sudo systemctl enable --now vortexl2-web.service${NC}"
echo -e "  4. Create L2TPv3, EasyTier & Paqet tunnels simultaneously from Web Panel or TUI"
echo ""
echo -e "${RED}Security Note:${NC}"
echo -e "  • L2TPv3 has NO built-in encryption (use IPsec/WireGuard or TLS inside)."
echo -e "  • EasyTier uses encryption by default (change the default Network Secret)."
echo ""
