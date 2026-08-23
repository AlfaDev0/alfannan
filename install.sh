#!/bin/bash
# ─── Alfannan Interactive Installer ────────────────────────────
# مثبت ألفنان التفاعلي - يدعم العربية والإنجليزية
# Usage: bash install.sh

set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; WHITE='\033[1;37m'; GRAY='\033[90m'; NC='\033[0m'
BOLD='\033[1m'; GOLD='\033[38;5;214m'

LANG="ar"
PROXY=""
INSTALL_DOCKER=false
INSTALL_GO=false
INSTALL_OLLAMA=false
OUTPUT_DIR="$HOME/Alfannan_Reports"
THREADS=50

logo() {
    echo -e "${GOLD}"
    echo '  ╔══════════════════════════════════════════╗'
    echo '  ║     ★★★★  Al-Fannan  ★★★★              ║'
    echo '  ║     ★★★★  ألفنان  ★★★★                ║'
    echo '  ╚══════════════════════════════════════════╝'
    echo -e "${NC}"
}

l() { [ "$LANG" = "ar" ] && echo -e "$1" || echo -e "$2"; }

sep() { echo -e "  ${GRAY}────────────────────────────────────────${NC}"; }

read_input() {
    echo -ne "  ${GOLD}╰─►${NC} ${GRAY}$1: ${NC}"
    read -r ans
    echo "$ans"
}

choose() {
    echo -e "  ${GOLD}[$1]${NC} $2"
}

step_language() {
    logo
    echo -e "  ${BOLD}${WHITE}$(l "مرحباً بك في مثبت ألفنان" "Welcome to Alfannan Installer")${NC}"
    echo
    choose "1" "العربية (Arabic)"
    choose "2" "English"
    choice=$(read_input "$(l "اختر لغة" "Choose language")")
    [ "$choice" = "2" ] && LANG="en"
}

step_welcome() {
    clear
    logo
    echo
    echo -e "  ${BOLD}$(l "هذا المثبت سيساعدك في:" "This installer will help you:")${NC}"
    echo -e "  ${GRAY}•$(l "تثبيت ألفنان على جهازك" "Install Alfannan on your machine")"
    echo -e "  ${GRAY}•$(l "تثبيت المتطلبات (Go, Docker, Ollama)" "Install prerequisites (Go, Docker, Ollama)")"
    echo -e "  ${GRAY}•$(l "إعداد بيئة العمل" "Set up the working environment")"
    echo
    read_input "$(l "اضغط Enter للمتابعة" "Press Enter to continue")"
}

step_prerequisites() {
    clear; logo; sep
    echo -e "  ${BOLD}$(l "المتطلبات الأساسية" "Prerequisites")${NC}"; sep

    # Check Go
    if command -v go &>/dev/null; then
        echo -e "  ${GREEN}✓${NC} Go: $(go version | awk '{print $3}')"
    else
        echo -e "  ${RED}✗${NC} Go: $(l "غير مثبت" "not installed")"
        choose "1" "$(l "تثبيت Go" "Install Go")"
        choose "2" "$(l "تخطي (سأثبته لاحقاً)" "Skip (install later)")"
        choice=$(read_input "$(l "اختر [1-2]" "Choose [1-2]")")
        [ "$choice" = "1" ] && INSTALL_GO=true
    fi

    # Check Docker
    if command -v docker &>/dev/null; then
        echo -e "  ${GREEN}✓${NC} Docker: $(docker --version | awk '{print $3}' | tr -d ',')"
    else
        echo -e "  ${RED}✗${NC} Docker: $(l "غير مثبت" "not installed")"
        choose "1" "$(l "تثبيت Docker" "Install Docker")"
        choose "2" "$(l "تخطي" "Skip")"
        choice=$(read_input "$(l "اختر [1-2]" "Choose [1-2]")")
        [ "$choice" = "1" ] && INSTALL_DOCKER=true
    fi

    # Check Ollama (optional)
    if command -v ollama &>/dev/null; then
        echo -e "  ${GREEN}✓${NC} Ollama: $(ollama --version 2>/dev/null || echo "مثبت/installed")"
    else
        echo -e "  ${YELLOW}○${NC} Ollama: $(l "غير مثبت (اختياري - للذكاء الاصطناعي)" "not installed (optional - for ML)")"
        choose "1" "$(l "تثبيت Ollama" "Install Ollama")"
        choose "2" "$(l "تخطي" "Skip")"
        choice=$(read_input "$(l "اختر [1-2]" "Choose [1-2]")")
        [ "$choice" = "1" ] && INSTALL_OLLAMA=true
    fi

    echo; read_input "$(l "اضغط Enter للمتابعة" "Press Enter to continue")"
}

step_config() {
    clear; logo; sep
    echo -e "  ${BOLD}$(l "إعدادات ألفنان" "Alfannan Configuration")${NC}"; sep
    echo

    read -r -p "  $(l "مجلد التقارير" "Reports directory") [$OUTPUT_DIR]: " dir
    [ -n "$dir" ] && OUTPUT_DIR="$dir"

    read -r -p "  $(l "عدد الخيوط" "Threads") [$THREADS]: " thr
    [ -n "$thr" ] && THREADS="$thr"

    read -r -p "  $(l "Proxy (اترك فارغاً إن لم تحتج)" "Proxy (leave empty if not needed)"): " proxy
    [ -n "$proxy" ] && PROXY="$proxy"

    mkdir -p "$OUTPUT_DIR"
}

step_install() {
    clear; logo; sep
    echo -e "  ${BOLD}$(l "جاري التثبيت..." "Installing...")${NC}"; sep
    echo

    # Install Go
    if [ "$INSTALL_GO" = true ]; then
        echo -e "  ${CYAN}→${NC} $(l "جاري تثبيت Go..." "Installing Go...")"
        wget -q https://go.dev/dl/go1.23.0.linux-amd64.tar.gz -O /tmp/go.tar.gz
        sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tar.gz
        export PATH=$PATH:/usr/local/go/bin
        echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
        echo -e "  ${GREEN}✓${NC} Go $(l "مثبت" "installed")"
    fi

    # Install Docker
    if [ "$INSTALL_DOCKER" = true ]; then
        echo -e "  ${CYAN}→${NC} $(l "جاري تثبيت Docker..." "Installing Docker...")"
        curl -fsSL https://get.docker.com | sudo bash
        sudo usermod -aG docker "$USER"
        echo -e "  ${GREEN}✓${NC} Docker $(l "مثبت" "installed")"
    fi

    # Install Ollama
    if [ "$INSTALL_OLLAMA" = true ]; then
        echo -e "  ${CYAN}→${NC} $(l "جاري تثبيت Ollama..." "Installing Ollama...")"
        curl -fsSL https://ollama.com/install.sh | sh
        echo -e "  ${GREEN}✓${NC} Ollama $(l "مثبت" "installed")"
    fi

    # Build Alfannan
    echo
    echo -e "  ${CYAN}→${NC} $(l "جاري بناء ألفنان..." "Building Alfannan...")"

    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    cd "$SCRIPT_DIR"

    if [ -f go.mod ]; then
        go mod download 2>/dev/null || true
        go build -o alfannan . 2>&1 | while read -r line; do
            echo -e "  ${GRAY}$line${NC}"
        done
        if [ -f ./alfannan ]; then
            chmod +x ./alfannan
            echo -e "  ${GREEN}✓${NC} $(l "بنيان ألفannan جاهز" "Alfannan built successfully")"
        else
            echo -e "  ${RED}✗${NC} $(l "فشل البناء" "Build failed")"
        fi
    else
        echo -e "  ${YELLOW}○${NC} $(l "ملف go.mod غير موجود - تأكد من وجود الكود المصدري" "go.mod not found - verify source code exists")"
    fi

    # Create config
    cat > ~/.alfannan_config 2>/dev/null << EOF
OUTPUT_DIR="$OUTPUT_DIR"
THREADS=$THREADS
PROXY="$PROXY"
LANG=$LANG
EOF

    echo
    sep
    echo -e "  ${GREEN}✓ $(l "اكتمل التثبيت!" "Installation complete!")${NC}"
    echo
    echo -e "  ${BOLD}$(l "يمكنك الآن تشغيل ألفنان:" "You can now run Alfannan:")${NC}"
    echo -e "  ${GOLD}./alfannan${NC} $(l "- فتح واجهة الفحص" "Open scan interface")"
    echo -e "  ${GOLD}./alfannan --wizard${NC} $(l "- فتح الدليل التفاعلي (عربي)" "Open interactive wizard (Arabic)")"
    echo -e "  ${GOLD}./alfannan --web${NC} $(l "- فتح واجهة الويب" "Open web interface")"
    echo -e "  ${GOLD}docker compose up -d${NC} $(l "- تشغيل الإصدار الكامل (Docker)" "Run full Docker deployment")"
    echo
    echo -e "  ${GRAY}$(l "التقارير تُحفظ في:" "Reports saved to:") $OUTPUT_DIR${NC}"
    echo
    echo -e "  ${GOLD}$(l "شكراً لاستخدامك ألفنان!" "Thank you for using Alfannan!")${NC}"
    echo
}

# ─── Main ──────────────────────────────────────────────────────
step_language
step_welcome
step_prerequisites
step_config
step_install
