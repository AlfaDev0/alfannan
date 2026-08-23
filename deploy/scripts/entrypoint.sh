#!/bin/sh
set -e

# Alfannan Enterprise Entrypoint
# Handles config generation, DB migration, and startup

echo "  ╔═══════════════════════════════════════════════╗"
echo "  ║      Alfannan Enterprise Security Platform    ║"
echo "  ║      Al-Wahsh-Lab | Palestine                ║"
echo "  ╚═══════════════════════════════════════════════╝"

# Generate config from env if not exists
if [ ! -f /etc/alfannan/alfannan.yaml ]; then
  echo "  [*] Generating config from environment..."
  envsubst < /etc/alfannan/alfannan.yaml.template > /etc/alfannan/alfannan.yaml
fi

# Run database migrations
echo "  [*] Running database migrations..."
/usr/local/bin/alfannan --migrate-db || echo "  [!] Migration warning (non-fatal)"

# Generate TLS certs if not provided
if [ ! -f /etc/alfannan/certs/tls.crt ]; then
  echo "  [*] Generating self-signed TLS certificate..."
  mkdir -p /etc/alfannan/certs
  openssl req -x509 -nodes -days 365 -newkey rsa:4096 \
    -keyout /etc/alfannan/certs/tls.key \
    -out /etc/alfannan/certs/tls.crt \
    -subj "/C=PS/ST=Palestine/L=Gaza/O=Al-Wahsh-Lab/CN=alfannan.local" 2>/dev/null
fi

# Determine run mode
MODE="${ALFANNAN_MODE:-enterprise}"

case "$MODE" in
  beginner)
    echo "  [*] Starting in Beginner mode (Arabic TUI guide)"
    exec /usr/local/bin/alfannan --guide
    ;;
  enterprise)
    echo "  [*] Starting in Enterprise mode (dashboard + API + console)"
    exec /usr/local/bin/alfannan --enterprise --web
    ;;
  console)
    echo "  [*] Starting in Console mode (interactive CLI)"
    exec /usr/local/bin/alfannan
    ;;
  wizard)
    echo "  [*] Starting in Wizard mode (beginner guided setup)"
    exec /usr/local/bin/alfannan --wizard
    ;;
  scanner)
    echo "  [*] Starting as Distributed Scanner node"
    exec /usr/local/bin/alfannan --distributed --node-role "$NODE_ROLE"
    ;;
  *)
    echo "  [*] Starting with default flags"
    exec /usr/local/bin/alfannan "$@"
    ;;
esac
