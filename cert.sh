#!/bin/bash

# DROPNET SSH WEBSOCKET SSL
# Certificado Let's Encrypt
# Sem Xray - Sem alterar handshake

set -e

if [ "$EUID" -ne 0 ]; then
    echo "Execute como root."
    exit 1
fi

GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

echo "=================================="
echo "     DROPNET SSH WEBSOCKET SSL"
echo "=================================="

read -rp "Digite seu domínio: " DOMAIN
read -rp "Digite seu e-mail: " EMAIL

if [ -z "$DOMAIN" ] || [ -z "$EMAIL" ]; then
    echo "Preencha domínio e e-mail."
    exit 1
fi

echo "[1/4] Instalando Certbot..."

apt-get update
apt-get install -y certbot

echo "[2/4] Emitindo certificado SSL..."

certbot certonly --standalone \
    --preferred-challenges http \
    -d "$DOMAIN" \
    --email "$EMAIL" \
    --agree-tos \
    --non-interactive

CERT="/etc/letsencrypt/live/$DOMAIN"

if [ ! -f "$CERT/fullchain.pem" ] || [ ! -f "$CERT/privkey.pem" ]; then
    echo -e "${RED}Falha ao localizar certificado.${NC}"
    exit 1
fi

echo "[3/4] Instalando arquivos SSL..."

mkdir -p /etc/dropnet/ssl

install -m 644 "$CERT/fullchain.pem" \
    /etc/dropnet/ssl/fullchain.pem

install -m 600 "$CERT/privkey.pem" \
    /etc/dropnet/ssl/privkey.pem

echo "[4/4] Configurando renovação automática..."

mkdir -p /etc/letsencrypt/renewal-hooks/deploy

cat > /etc/letsencrypt/renewal-hooks/deploy/dropnet-ssl.sh <<EOF
#!/bin/bash

DOMAIN="$DOMAIN"

install -m 644 \
"/etc/letsencrypt/live/\$DOMAIN/fullchain.pem" \
/etc/dropnet/ssl/fullchain.pem

install -m 600 \
"/etc/letsencrypt/live/\$DOMAIN/privkey.pem" \
/etc/dropnet/ssl/privkey.pem
EOF

chmod +x /etc/letsencrypt/renewal-hooks/deploy/dropnet-ssl.sh

systemctl enable certbot.timer
systemctl start certbot.timer

echo -e "${GREEN}"
echo "=================================="
echo " CERTIFICADO GERADO COM SUCESSO!"
echo "=================================="
echo "DOMÍNIO: $DOMAIN"
echo "CERT: /etc/dropnet/ssl/fullchain.pem"
echo "KEY: /etc/dropnet/ssl/privkey.pem"
echo "=================================="
echo -e "${NC}"

echo "Configure seu serviço WSS para usar esses arquivos."
