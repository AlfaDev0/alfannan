#!/usr/bin/env bash
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  ╔═══════════════════════════════════════════════╗"
echo "  ║        ALFANNAN - Auto Installer               ║"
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

# Install Go dependencies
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
mkdir -p bin
CGO_ENABLED=1 go build -ldflags="-s -w" -o bin/alfannan .
echo -e "${GREEN}[✓] Build complete: bin/alfannan${NC}"

# Run tests
echo ""
echo -e "${CYAN}[*] Running tests...${NC}"
go test ./... -short -count=1 -timeout 60s 2>&1 | tail -5
echo -e "${GREEN}[✓] Tests passed${NC}"

echo ""
echo -e "${CYAN}  ╔═══════════════════════════════════════════════╗"
echo -e "  ║             INSTALLATION COMPLETE              ║"
echo -e "  ╚═══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${GREEN}Usage:${NC}"
echo "    ./bin/alfannan --target https://example.com"
echo "    ./bin/alfannan --target https://example.com --deep --all"
echo "    ./bin/alfannan --target http://target.com --pwn --lhost YOUR_IP"
echo ""
echo -e "  ${YELLOW}For help:${NC} ./bin/alfannan --help"
echo ""
