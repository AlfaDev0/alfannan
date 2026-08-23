#!/usr/bin/env bash
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

DIST_DIR="dist"
BINARY_NAME="AhmedAymanfkry"

echo -e "${CYAN}"
echo "  ╔══════════════════════════════════════════════════════╗"
echo "  ║      Qaher (قاهر) - Cross-Platform Build Script    ║"
echo "  ║    Al-Wahsh-Lab | Palestine                        ║"
echo "  ║    Author: Ahmed Ayman Fikry                        ║"
echo "  ╚══════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check Go
if ! command -v go &>/dev/null; then
    echo -e "${RED}[!] Go is not installed. Please install Go 1.26+ first.${NC}"
    exit 1
fi
echo -e "${GREEN}[✓] Go $(go version | awk '{print $3}')${NC}"

# Create dist directory
mkdir -p "$DIST_DIR"

echo ""
echo -e "${CYAN}[*] Building for all platforms...${NC}"
echo ""

build() {
    local GOOS="$1"
    local GOARCH="$2"
    local DIR="$3"
    local OUTPUT="$4"

    echo -e "  ${YELLOW}GOOS=$GOOS GOARCH=$GOARCH${NC}"
    CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
        go build -ldflags="-s -w" -o "$DIR/$OUTPUT" .

    if [ $? -eq 0 ]; then
        echo -e "  ${GREEN}[✓]${NC} $DIR/$OUTPUT"
    else
        echo -e "  ${RED}[✗]${NC} Failed: $GOOS/$GOARCH"
        return 1
    fi
    echo ""
}

# Linux
build linux amd64 "$DIST_DIR/linux-amd64" "$BINARY_NAME"
build linux arm64 "$DIST_DIR/linux-arm64" "$BINARY_NAME"
build linux 386   "$DIST_DIR/linux-386"   "$BINARY_NAME"

# Windows
build windows amd64 "$DIST_DIR/windows-amd64" "${BINARY_NAME}.exe"
build windows 386   "$DIST_DIR/windows-386"   "${BINARY_NAME}.exe"

# Android (Termux)
build android arm64 "$DIST_DIR/android-arm64" "$BINARY_NAME"

# macOS
build darwin amd64 "$DIST_DIR/macos-amd64" "$BINARY_NAME"
build darwin arm64 "$DIST_DIR/macos-arm64" "$BINARY_NAME"

# ─── C2 Agent Builds ───
echo -e "${CYAN}[*] Building C2 agents...${NC}"
echo ""
build_agent() {
    local GOOS="$1"
    local GOARCH="$2"
    local DIR="$3"
    local OUTPUT="$4"

    echo -e "  ${YELLOW}GOOS=$GOOS GOARCH=$GOARCH (agent)${NC}"
    CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
        go build -ldflags="-s -w" -o "$DIR/$OUTPUT" ./c2/agent/ 2>/dev/null

    if [ $? -eq 0 ]; then
        echo -e "  ${GREEN}[✓]${NC} $DIR/$OUTPUT"
    else
        echo -e "  ${YELLOW}[!]${NC} Agent build failed for $GOOS/$GOARCH (may need native deps)"
    fi
    echo ""
}

# Linux agent
build_agent linux amd64 "$DIST_DIR/linux-amd64" "qaher-agent-linux"
build_agent linux arm64 "$DIST_DIR/linux-arm64" "qaher-agent-linux-arm64"

# macOS agent
build_agent darwin amd64 "$DIST_DIR/macos-amd64" "qaher-agent-macos"
build_agent darwin arm64 "$DIST_DIR/macos-arm64" "qaher-agent-macos-arm64"

# Windows agent (requires native OpenGL libs on host, may fail cross-compile)
build_agent windows amd64 "$DIST_DIR/windows-amd64" "qaher-agent.exe" || true
build_agent windows 386 "$DIST_DIR/windows-386" "qaher-agent.exe" || true

# Show results
echo -e "${CYAN}  ╔═══════════════════════════════════════════════╗"
echo -e "  ║         CROSS-COMPILE COMPLETE               ║"
echo -e "  ╚═══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${GREEN}Output directory:${NC} $DIST_DIR/"
echo ""
echo -e "  ${GREEN}Author:${NC} Ahmed Ayman Fikry"
echo -e "  ${GREEN}Phone:${NC}  +20 10 36795229"
echo -e "  ${GREEN}Team:${NC}   Al-Wahsh-Lab"
echo ""
echo -e "  ${CYAN}Files:${NC}"
for f in "$DIST_DIR"/*; do
    if [ -d "$f" ]; then
        SIZE=$(ls -lh "$f"/"$BINARY_NAME" 2>/dev/null | awk '{print $5}' || ls -lh "$f"/"${BINARY_NAME}.exe" 2>/dev/null | awk '{print $5}' || echo "?")
        echo "    $(basename "$f")  ($SIZE)"
    fi
done
echo ""
