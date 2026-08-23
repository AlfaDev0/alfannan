#!/usr/bin/env bash
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

BINARY_NAME="AhmedAymanfkry"
SYMLINK_NAME="alfannan"
TERMUX_PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
INSTALL_DIR="$TERMUX_PREFIX/bin"
CONFIG_DIR="$HOME/.alfannan"

echo -e "${CYAN}"
echo "  ╔═══════════════════════════════════════════════╗"
echo "  ║    Alfannan - Termux Installer               ║"
echo "  ║    Al-Wahsh-Lab | Palestine                  ║"
echo "  ╚═══════════════════════════════════════════════╝"
echo -e "${NC}"

# Check Go
if ! command -v go &>/dev/null; then
    echo -e "${RED}[!] Go is not installed.${NC}"
    echo -e "${YELLOW}    Install it: pkg install golang${NC}"
    exit 1
fi
echo -e "${GREEN}[✓] Go $(go version | awk '{print $3}')${NC}"

# Check Termux environment
if [ -z "$PREFIX" ]; then
    echo -e "${YELLOW}[!] Not running in Termux? PREFIX is unset.${NC}"
    echo -e "${YELLOW}    Proceeding with default Termux path...${NC}"
fi

# Go dependencies
echo ""
echo -e "${CYAN}[*] Downloading Go dependencies...${NC}"
go mod download
echo -e "${GREEN}[✓] Go dependencies downloaded${NC}"

go mod tidy
echo -e "${GREEN}[✓] Go modules tidied${NC}"

# Build Go binary (no CGO for Android)
echo ""
echo -e "${CYAN}[*] Building Alfannan binary (CGO disabled for Android)...${NC}"
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -ldflags="-s -w" -o "$BINARY_NAME" .
echo -e "${GREEN}[✓] Build complete: $BINARY_NAME${NC}"

# Install to Termux PATH
echo ""
echo -e "${CYAN}[*] Installing to $INSTALL_DIR...${NC}"
mv "$BINARY_NAME" "$INSTALL_DIR/$BINARY_NAME"
chmod +x "$INSTALL_DIR/$BINARY_NAME"
echo -e "${GREEN}[✓] Installed: $INSTALL_DIR/$BINARY_NAME${NC}"

# Create symlink
echo ""
echo -e "${CYAN}[*] Creating symlink $SYMLINK_NAME -> $BINARY_NAME...${NC}"
ln -sf "$INSTALL_DIR/$BINARY_NAME" "$INSTALL_DIR/$SYMLINK_NAME"
echo -e "${GREEN}[✓] Symlink created: $INSTALL_DIR/$SYMLINK_NAME${NC}"

# Create config directory
echo ""
echo -e "${CYAN}[*] Creating config directory...${NC}"
mkdir -p "$CONFIG_DIR"
echo -e "${GREEN}[✓] Config directory: $CONFIG_DIR${NC}"

# Success
echo ""
echo -e "${CYAN}  ╔═══════════════════════════════════════════════╗"
echo -e "  ║          INSTALLATION COMPLETE               ║"
echo -e "  ╚═══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${GREEN}Author:${NC} Ahmed Ayman Fikry"
echo -e "  ${GREEN}Phone:${NC}  +20 10 36795229"
echo -e "  ${GREEN}Team:${NC}   Al-Wahsh-Lab"
echo ""
echo -e "  ${GREEN}Usage:${NC}"
echo -e "    ${CYAN}alfannan${NC} ${YELLOW}--target${NC} ${GREEN}https://example.com${NC}"
echo -e "    ${CYAN}AhmedAymanfkry${NC} ${YELLOW}--target${NC} ${GREEN}https://example.com${NC} ${YELLOW}--deep --all${NC}"
echo ""
echo -e "  ${YELLOW}Run from anywhere in Termux!${NC}"
echo ""
