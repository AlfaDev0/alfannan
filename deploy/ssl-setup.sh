#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-alfannan.example.com}"
EMAIL="${2:-admin@${DOMAIN}}"

echo "==> Alfannan SSL Setup"
echo "    Domain: $DOMAIN"
echo "    Email:  $EMAIL"

if ! command -v certbot &>/dev/null; then
    echo "Installing certbot..."
    if command -v apt-get &>/dev/null; then
        sudo apt-get update -qq
        sudo apt-get install -y -qq certbot python3-certbot-nginx
    elif command -v yum &>/dev/null; then
        sudo yum install -y certbot python3-certbot-nginx
    else
        echo "ERROR: certbot not found. Install manually: https://certbot.eff.org/"
        exit 1
    fi
fi

echo "==> Obtaining SSL certificate..."
sudo certbot --nginx \
    --domain "$DOMAIN" \
    --email "$EMAIL" \
    --agree-tos \
    --non-interactive \
    --redirect

echo "==> Setting up auto-renewal..."
if command -v systemctl &>/dev/null; then
    sudo systemctl enable certbot.timer
    sudo systemctl start certbot.timer
fi

echo "==> Testing renewal..."
sudo certbot renew --dry-run

echo "==> SSL setup complete for $DOMAIN"
echo "    Certificates: /etc/letsencrypt/live/$DOMAIN/"
echo "    Auto-renewal: active (twice daily)"
