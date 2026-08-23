#!/usr/bin/env bash
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

BINARY_NAME="AhmedAymanfkry"
SYMLINK_NAME="alfannan"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="$HOME/.alfannan"

echo -e "${CYAN}"
echo "  ╔═══════════════════════════════════════════════╗"
echo "  ║       Alfannan - Framework Installer         ║"
echo "  ║    Al-Wahsh-Lab | Palestine                  ║"
echo "  ╚═══════════════════════════════════════════════╝"
echo -e "${NC}"

# Check Go
if ! command -v go &>/dev/null; then
    echo -e "${RED}[!] Go is not installed. Please install Go 1.26+ first.${NC}"
    echo "    https://go.dev/dl/"
    exit 1
fi
echo -e "${GREEN}[✓] Go $(go version | awk '{print $3}')${NC}"

# Check GCC
if ! command -v gcc &>/dev/null; then
    echo -e "${YELLOW}[!] GCC not found. C modules (SYN scanner) will be disabled.${NC}"
    BUILD_C="false"
else
    echo -e "${GREEN}[✓] GCC found${NC}"
    BUILD_C="true"
fi

# Check root/sudo for install dir
if [ ! -w "$INSTALL_DIR" ]; then
    echo -e "${YELLOW}[!] No write permission for $INSTALL_DIR. Trying sudo...${NC}"
    USE_SUDO="sudo"
else
    USE_SUDO=""
fi

# Go dependencies
echo ""
echo -e "${CYAN}[*] Downloading Go dependencies...${NC}"
go mod download
echo -e "${GREEN}[✓] Go dependencies downloaded${NC}"

go mod tidy
echo -e "${GREEN}[✓] Go modules tidied${NC}"

# Build C modules
if [ "$BUILD_C" = "true" ]; then
    echo ""
    echo -e "${CYAN}[*] Building C modules (SYN scanner)...${NC}"
    cd cmodules
    gcc -c -o synscan.o synscan.c -Wall -Wno-unused-function -Wno-unused-variable -O2
    ar rcs libsynscan.a synscan.o
    cd ..
    echo -e "${GREEN}[✓] C modules built${NC}"
fi

# Build Go binary
echo ""
echo -e "${CYAN}[*] Building Alfannan binary...${NC}"
CGO_ENABLED=1 go build -ldflags="-s -w" -o "$BINARY_NAME" .
echo -e "${GREEN}[✓] Build complete: $BINARY_NAME${NC}"

# Install to system
echo ""
echo -e "${CYAN}[*] Installing to $INSTALL_DIR...${NC}"
$USE_SUDO mv "$BINARY_NAME" "$INSTALL_DIR/$BINARY_NAME"
$USE_SUDO chmod +x "$INSTALL_DIR/$BINARY_NAME"
echo -e "${GREEN}[✓] Installed: $INSTALL_DIR/$BINARY_NAME${NC}"

# Create symlink
echo ""
echo -e "${CYAN}[*] Creating symlink $SYMLINK_NAME -> $BINARY_NAME...${NC}"
$USE_SUDO ln -sf "$INSTALL_DIR/$BINARY_NAME" "$INSTALL_DIR/$SYMLINK_NAME"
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
echo -e "  ${YELLOW}Run from anywhere in your terminal!${NC}"
echo ""
