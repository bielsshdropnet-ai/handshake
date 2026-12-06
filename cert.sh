#!/bin/bash
# =====================================================
#  DROPNET - SSH WebSocket (WS / WSS) + SSL/TLS
#  Certificado Let's Encrypt | Sem Xray | Sem alterar handshake
#  Painel de controle: digite  dp  no terminal da VPS
#  Requer: Ubuntu 20.04+ ou Debian 10+ (systemd), root
#
#  Uso:  bash dropnet-ssl.sh
#   ou:  bash dropnet-ssl.sh meudominio.com meuemail@gmail.com
# =====================================================

set -e

DIR="/etc/dropnet"
CONF="$DIR/dropnet.conf"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}$*${NC}"; }
err()  { echo -e "${RED}$*${NC}"; }
warn() { echo -e "${YELLOW}$*${NC}"; }

# mostra onde deu erro, em vez de parar em silêncio
trap 'err "ERRO na linha $LINENO: $BASH_COMMAND"' ERR

# ---------- funções de porta ----------
port_busy() { ss -ltnH "sport = :$1" 2>/dev/null | grep -q .; }

# imprime "unidade|programa" de quem está usando a porta
port_owner() {
    local line pid prog unit
    line=$(ss -ltnpH "sport = :$1" 2>/dev/null | head -1)
    prog=$(echo "$line" | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2)
    pid=$(echo "$line" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
    unit=""
    if [ -n "$pid" ]; then unit=$(ps -o unit= -p "$pid" 2>/dev/null | tr -d ' ' || true); fi
    echo "${unit}|${prog}"
}

next_free_port() {
    local p=$1
    while port_busy "$p"; do p=$((p+1)); done
    echo "$p"
}

save_conf() {
    cat > "$CONF" <<EOF
DOMAIN=$DOMAIN
EMAIL=$EMAIL
SSH_PORT=$SSH_PORT
WS_PORT=$WS_PORT
WSS_PORT=$WSS_PORT
SSL_PORT=$SSL_PORT
EOF
}

# resolve_port NOME_DA_VARIAVEL PORTA_ALTERNATIVA ROTULO
resolve_port() {
    local var=$1 alt=$2 label=$3 port info unit prog r newp
    port=${!var}
    port_busy "$port" || return 0
    info=$(port_owner "$port"); unit=${info%%|*}; prog=${info##*|}
    warn "A porta $port ($label) já está em uso por: ${prog:-programa desconhecido}${unit:+ ($unit)}"
    newp=$(next_free_port "$alt")
    echo "  1) Parar e desativar ${unit:-esse programa} e usar a porta $port aqui"
    echo "  2) Manter o programa e usar a porta $newp para $label"
    echo "  3) Cancelar a instalação"
    read -rp "Escolha [1/2/3]: " r
    case "$r" in
        1)
            if [[ "$unit" == *.service ]]; then
                systemctl stop "$unit" || true
                systemctl disable "$unit" >/dev/null 2>&1 || true
                sleep 1
            fi
            if port_busy "$port"; then
                err "Não consegui liberar a porta $port. Pare o programa manualmente e rode de novo."
                exit 1
            fi
            ;;
        2) printf -v "$var" '%s' "$newp"; ok "$label vai usar a porta $newp." ;;
        *) err "Instalação cancelada."; exit 1 ;;
    esac
}
# --- fim funcoes de porta ---

if [ "$EUID" -ne 0 ]; then err "Execute como root."; exit 1; fi
command -v apt-get >/dev/null 2>&1 || { err "Precisa de Ubuntu/Debian (apt)."; exit 1; }
command -v systemctl >/dev/null 2>&1 || { err "Precisa de systemd."; exit 1; }

echo "=================================="
echo "   DROPNET SSH WEBSOCKET + SSL"
echo "=================================="

# ---------- dados ----------
[ -f "$CONF" ] && . "$CONF" || true
[ -n "${1:-}" ] && DOMAIN="$1"
[ -n "${2:-}" ] && EMAIL="$2"

if [ -z "${DOMAIN:-}" ]; then read -rp "Digite seu domínio: " DOMAIN; fi
if [ -z "${EMAIL:-}" ];  then read -rp "Digite seu e-mail: " EMAIL; fi

DOMAIN=$(echo "$DOMAIN" | tr -d ' ' | tr 'A-Z' 'a-z')
EMAIL=$(echo "$EMAIL" | tr -d ' ')

echo "$DOMAIN" | grep -Eq '^([a-z0-9-]+\.)+[a-z]{2,}$' || { err "Domínio inválido."; exit 1; }
echo "$EMAIL" | grep -Eq '^[^@ ]+@[^@ ]+\.[^@ ]+$' || { err "E-mail inválido."; exit 1; }

SSH_DETECT=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/{print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)
SSH_PORT="${SSH_PORT:-${SSH_DETECT:-22}}"
WS_PORT="${WS_PORT:-80}"
WSS_PORT="${WSS_PORT:-443}"
SSL_PORT="${SSL_PORT:-444}"

# ---------- 1. pacotes ----------
echo "[1/7] Instalando pacotes..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq || warn "apt update falhou (repositório com problema?). Tentando instalar mesmo assim..."
if ! apt-get install -y -qq certbot stunnel4 python3 openssl curl iproute2 >/dev/null; then
    err "Falha ao instalar pacotes. Rode manualmente: apt-get install -y certbot stunnel4 python3 openssl curl iproute2"
    exit 1
fi
# o serviço padrão do stunnel4 não é usado (usamos o nosso próprio)
systemctl disable --now stunnel4 >/dev/null 2>&1 || true

STUNNEL_BIN=$(command -v stunnel4 || command -v stunnel || true)
[ -n "$STUNNEL_BIN" ] || { err "stunnel não encontrado após a instalação."; exit 1; }

# ---------- 2. arquivos base ----------
echo "[2/7] Criando configuração e proxy WebSocket..."
mkdir -p "$DIR/ssl"

save_conf

cat > "$DIR/ws-proxy.py" <<'PYEOF'
#!/usr/bin/env python3
"""DROPNET - SSH sobre WebSocket (WS/WSS). Nao altera o handshake do SSH."""
import argparse
import asyncio
import logging
import socket
import ssl
import sys

RESPONSE = (b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n\r\n")
HDR_END = b"\r\n\r\n"
BUF = 65536


def tune(writer):
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(BUF)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(creader, cwriter, target):
    swriter = None
    try:
        tune(cwriter)
        buf = b""
        # le o "payload" HTTP do cliente ate o fim do cabecalho
        # (ou conexao SSH direta, que ja comeca com "SSH-")
        while HDR_END not in buf and not buf.startswith(b"SSH-") and len(buf) < 16384:
            chunk = await asyncio.wait_for(creader.read(BUF), timeout=15)
            if not chunk:
                return
            buf += chunk

        if buf.startswith(b"SSH-"):
            first = buf
        else:
            cwriter.write(RESPONSE)
            await cwriter.drain()
            first = buf.split(HDR_END, 1)[1] if HDR_END in buf else b""

        sreader, swriter = await asyncio.open_connection(target[0], target[1])
        tune(swriter)
        if first:
            swriter.write(first)
            await swriter.drain()

        await asyncio.gather(pipe(creader, swriter), pipe(sreader, cwriter))
    except Exception:
        pass
    finally:
        for w in (cwriter, swriter):
            try:
                if w is not None:
                    w.close()
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--target", default="127.0.0.1:22")
    ap.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"))
    args = ap.parse_args()

    host, port = args.target.rsplit(":", 1)
    target = (host, int(port))

    ctx = None
    if args.tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except AttributeError:  # Python 3.6
            ctx.options |= (ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3 |
                            ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1)
        ctx.load_cert_chain(args.tls[0], args.tls[1])

    logging.getLogger("asyncio").setLevel(logging.CRITICAL)

    kw = {"backlog": 512}
    if ctx is not None:
        kw["ssl"] = ctx
        if sys.version_info >= (3, 7):
            kw["ssl_handshake_timeout"] = 10

    async def start():
        return await asyncio.start_server(
            lambda r, w: handle(r, w, target), "0.0.0.0", args.port, **kw)

    if sys.version_info >= (3, 7):
        async def run():
            server = await start()
            async with server:
                await server.serve_forever()
        asyncio.run(run())
    else:  # Python 3.6 (Ubuntu 18.04)
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(start())
        loop.run_forever()


if __name__ == "__main__":
    main()
PYEOF
chmod 755 "$DIR/ws-proxy.py"

# ---------- painel dp ----------
cat > /usr/local/bin/dp <<'DPEOF'
#!/bin/bash
# DROPNET - painel de controle (comando: dp)

CONF="/etc/dropnet/dropnet.conf"
SSLDIR="/etc/dropnet/ssl"
UNITS="dropnet-ws dropnet-wss dropnet-ssl"

if [ "$EUID" -ne 0 ]; then echo "Execute como root (sudo dp)."; exit 1; fi
if [ ! -f "$CONF" ]; then echo "Configuração não encontrada: $CONF"; exit 1; fi

G='\033[0;32m'; R='\033[0;31m'; Y='\033[1;33m'; C='\033[0;36m'; B='\033[1m'; N='\033[0m'

load() { . "$CONF"; }

setconf() {
    if grep -q "^$1=" "$CONF"; then
        sed -i "s|^$1=.*|$1=$2|" "$CONF"
    else
        echo "$1=$2" >> "$CONF"
    fi
}

pause()       { echo; read -rp "Enter para continuar... " _; }
port_busy()   { ss -ltnH "sport = :$1" 2>/dev/null | grep -q .; }
is_on()       { systemctl is-active --quiet "$1"; }
is_enabled()  { systemctl is-enabled --quiet "$1" 2>/dev/null; }

name_of() {
    case "$1" in
        dropnet-ws)  echo "WebSocket (WS)" ;;
        dropnet-wss) echo "WebSocket SSL (WSS)" ;;
        dropnet-ssl) echo "SSL/TLS direto" ;;
    esac
}
var_of() {
    case "$1" in
        dropnet-ws)  echo "WS_PORT" ;;
        dropnet-wss) echo "WSS_PORT" ;;
        dropnet-ssl) echo "SSL_PORT" ;;
    esac
}
port_of() { local v; load; v=$(var_of "$1"); echo "${!v}"; }

ufw_allow() {
    if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
        ufw allow "$1/tcp" >/dev/null 2>&1
    fi
}

gen_stunnel() {
    load
    cat > /etc/dropnet/stunnel.conf <<STEOF
foreground = yes
pid =
debug = 3

[dropnet-ssl]
accept = $SSL_PORT
connect = 127.0.0.1:$SSH_PORT
cert = $SSLDIR/fullchain.pem
key = $SSLDIR/privkey.pem
STEOF
}

state() { if is_on "$1"; then echo -e "${G}ATIVO${N}"; else echo -e "${R}PARADO${N}"; fi; }

cert_days() {
    [ -f "$SSLDIR/fullchain.pem" ] || return 0
    local end
    end=$(openssl x509 -enddate -noout -in "$SSLDIR/fullchain.pem" | cut -d= -f2)
    echo $(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
}

show_status() {
    load
    local u days
    echo -e "${B}Domínio:${N} $DOMAIN    ${B}SSH destino:${N} 127.0.0.1:$SSH_PORT"
    echo
    for u in $UNITS; do
        printf "  %-22s porta %-6s " "$(name_of $u)" "$(port_of $u)"
        state "$u"
    done
    echo
    days=$(cert_days)
    if [ -n "$days" ]; then
        if [ "$days" -lt 15 ]; then
            echo -e "  Certificado: ${R}vence em $days dias${N}"
        else
            echo -e "  Certificado: ${G}válido por mais $days dias${N}"
        fi
    else
        echo -e "  Certificado: ${R}não encontrado${N}"
    fi
}

start_all() {
    local u any=0
    for u in $UNITS; do
        if is_enabled "$u"; then any=1; systemctl restart "$u" 2>/dev/null; fi
    done
    [ "$any" = "1" ] || { echo -e "${Y}Nenhum protocolo está ativado. Use: Protocolos.${N}"; sleep 2; }
}

stop_all() { systemctl stop $UNITS 2>/dev/null; }

toggle() {
    local u=$1 p
    if is_enabled "$u"; then
        systemctl disable --now "$u" >/dev/null 2>&1
        echo -e "${Y}$(name_of $u) desativado.${N}"; sleep 1
        return
    fi
    p=$(port_of "$u")
    if port_busy "$p"; then
        echo -e "${R}Porta $p ocupada por outro programa. Troque a porta no menu Portas.${N}"
        ss -ltnp "sport = :$p"
        pause; return
    fi
    systemctl enable --now "$u" >/dev/null 2>&1
    sleep 1
    if is_on "$u"; then
        echo -e "${G}$(name_of $u) ativado.${N}"; sleep 1
    else
        echo -e "${R}Falha ao iniciar $(name_of $u):${N}"
        journalctl -u "$u" -n 10 --no-pager
        pause
    fi
}

change_port() {
    local var=$1 label=$2 old np v u
    load; old=${!var}
    read -rp "Nova porta para $label (atual $old, Enter cancela): " np
    [ -z "$np" ] && return
    if ! [[ "$np" =~ ^[0-9]+$ ]] || [ "$np" -lt 1 ] || [ "$np" -gt 65535 ]; then
        echo "Porta inválida."; pause; return
    fi
    for v in WS_PORT WSS_PORT SSL_PORT SSH_PORT; do
        if [ "$v" != "$var" ] && [ "${!v}" = "$np" ]; then
            echo "Essa porta já é usada por outro item do painel."; pause; return
        fi
    done
    if [ "$var" != "SSH_PORT" ] && [ "$np" != "$old" ] && port_busy "$np"; then
        echo "Porta $np ocupada por outro programa."; pause; return
    fi
    setconf "$var" "$np"
    gen_stunnel
    ufw_allow "$np"
    for u in $UNITS; do is_on "$u" && systemctl restart "$u"; done
    echo -e "${G}$label agora é $np.${N} (libere essa porta também no firewall do painel da VPS, se houver)"
    sleep 2
}

menu_protocolos() {
    local o
    while true; do
        clear; echo -e "${C}${B}PROTOCOLOS${N}"; echo; show_status; echo
        echo "  1) Ativar/desativar WebSocket (WS)"
        echo "  2) Ativar/desativar WebSocket SSL (WSS)"
        echo "  3) Ativar/desativar SSL/TLS direto"
        echo "  0) Voltar"
        echo
        read -rp "Opção: " o
        case "$o" in
            1) toggle dropnet-ws ;;
            2) toggle dropnet-wss ;;
            3) toggle dropnet-ssl ;;
            0) return ;;
        esac
    done
}

menu_portas() {
    local o
    while true; do
        clear; echo -e "${C}${B}PORTAS${N}"; echo; load
        echo "  1) WS            (atual $WS_PORT)"
        echo "  2) WSS           (atual $WSS_PORT)"
        echo "  3) SSL/TLS       (atual $SSL_PORT)"
        echo "  4) SSH destino   (atual $SSH_PORT)"
        echo "  0) Voltar"
        echo
        read -rp "Opção: " o
        case "$o" in
            1) change_port WS_PORT "WS" ;;
            2) change_port WSS_PORT "WSS" ;;
            3) change_port SSL_PORT "SSL/TLS" ;;
            4) change_port SSH_PORT "SSH destino" ;;
            0) return ;;
        esac
    done
}

menu_cert() {
    local o r
    while true; do
        clear; echo -e "${C}${B}CERTIFICADO SSL${N}"; echo; show_status; echo
        echo "  1) Testar renovação (simulação, sem risco)"
        echo "  2) Forçar renovação agora"
        echo "  0) Voltar"
        echo
        read -rp "Opção: " o
        case "$o" in
            1) certbot renew --dry-run; pause ;;
            2) read -rp "Forçar renovação? Há limite de emissões por semana. [s/N] " r
               if [[ "$r" =~ ^[sS]$ ]]; then certbot renew --force-renewal; pause; fi ;;
            0) return ;;
        esac
    done
}

run_tests() {
    local u p r
    load
    echo -e "${B}Portas em escuta:${N}"
    for u in $UNITS; do
        p=$(port_of "$u")
        if port_busy "$p"; then echo -e "  ${G}OK${N}   $(name_of $u) (porta $p)"
        else echo -e "  ${R}FALHA${N} $(name_of $u) (porta $p) não está escutando"; fi
    done
    echo
    echo -e "${B}Teste de handshake:${N}"
    if is_on dropnet-ws; then
        r=$(timeout 6 curl -s -i -m 3 -H "Upgrade: websocket" -H "Connection: Upgrade" "http://127.0.0.1:$WS_PORT/" 2>/dev/null | head -1)
        if echo "$r" | grep -q 101; then echo -e "  ${G}OK${N}   WS respondeu 101"; else echo -e "  ${R}FALHA${N} WS não respondeu 101"; fi
    fi
    if is_on dropnet-wss; then
        r=$(timeout 6 curl -sk -i -m 3 -H "Upgrade: websocket" -H "Connection: Upgrade" "https://127.0.0.1:$WSS_PORT/" 2>/dev/null | head -1)
        if echo "$r" | grep -q 101; then echo -e "  ${G}OK${N}   WSS respondeu 101"; else echo -e "  ${R}FALHA${N} WSS não respondeu 101"; fi
    fi
    if is_on dropnet-ssl; then
        r=$(echo | timeout 6 openssl s_client -connect "127.0.0.1:$SSL_PORT" 2>/dev/null | grep -a -m1 'SSH-2.0')
        if [ -n "$r" ]; then echo -e "  ${G}OK${N}   SSL/TLS chegou no SSH"; else echo -e "  ${R}FALHA${N} SSL/TLS não chegou no SSH"; fi
    fi
    if ! { is_on dropnet-ws || is_on dropnet-wss || is_on dropnet-ssl; }; then
        echo "  Nenhum protocolo ativo para testar."
    fi
}

# ---------- modo comando: dp start | stop | restart | status ----------
case "${1:-}" in
    start|restart) start_all; show_status; exit 0 ;;
    stop)          stop_all; show_status; exit 0 ;;
    status)        show_status; exit 0 ;;
    regen)         gen_stunnel; exit 0 ;;
esac

# ---------- menu principal ----------
while true; do
    clear
    echo -e "${C}${B}=====================================${N}"
    echo -e "${C}${B}         DROPNET  -  PAINEL DP${N}"
    echo -e "${C}${B}=====================================${N}"
    echo
    show_status
    echo
    echo "  1) Ligar tudo"
    echo "  2) Desligar tudo"
    echo "  3) Reiniciar tudo"
    echo "  4) Protocolos (multiprotocolo)"
    echo "  5) Portas"
    echo "  6) Certificado SSL"
    echo "  7) Ver logs"
    echo "  8) Testar"
    echo "  0) Sair"
    echo
    read -rp "Opção: " op
    case "$op" in
        1|3) start_all ;;
        2)   stop_all ;;
        4)   menu_protocolos ;;
        5)   menu_portas ;;
        6)   menu_cert ;;
        7)   journalctl -u dropnet-ws -u dropnet-wss -u dropnet-ssl -n 40 --no-pager; pause ;;
        8)   run_tests; pause ;;
        0)   exit 0 ;;
    esac
done
DPEOF
chmod 755 /usr/local/bin/dp
ln -sf /usr/local/bin/dp /usr/local/bin/DP   # funciona digitando dp ou DP

# ---------- 3. firewall e certificado ----------
echo "[3/7] Preparando firewall e emitindo certificado SSL..."

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    for p in 80 "$WS_PORT" "$WSS_PORT" "$SSL_PORT" "$SSH_PORT"; do
        ufw allow "$p/tcp" >/dev/null 2>&1 || true
    done
    ok "ufw: portas liberadas."
fi

# libera as portas caso seja uma reinstalação
systemctl stop dropnet-ws dropnet-wss dropnet-ssl >/dev/null 2>&1 || true

CERT="/etc/letsencrypt/live/$DOMAIN"
CERT_STOPPED=""

if [ ! -f "$CERT/fullchain.pem" ]; then
    MYIP=$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)
    DNSIP=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1; exit}')
    if [ -z "$DNSIP" ]; then
        err "O domínio $DOMAIN ainda não resolve. Aponte o registro A para o IP desta VPS e espere propagar."
        exit 1
    fi
    if [ -n "$MYIP" ] && [ "$MYIP" != "$DNSIP" ]; then
        warn "O domínio aponta para $DNSIP, mas esta VPS é $MYIP."
        warn "Se usa Cloudflare, deixe a nuvem CINZA (só DNS) enquanto emite o certificado."
        read -rp "Continuar mesmo assim? [s/N] " r
        [[ "$r" =~ ^[sS]$ ]] || exit 1
    fi
    if port_busy 80; then
        info=$(port_owner 80); unit=${info%%|*}; prog=${info##*|}
        warn "A porta 80 está em uso por ${prog:-programa desconhecido}. O certbot só precisa dela durante a emissão."
        if [[ "$unit" == *.service ]]; then
            read -rp "Parar $unit temporariamente e religar depois? [S/n] " r
            if [[ "$r" =~ ^[nN]$ ]]; then exit 1; fi
            systemctl stop "$unit"
            CERT_STOPPED="$unit"
            sleep 1
        else
            err "Libere a porta 80 e rode o script de novo."
            ss -ltnp "sport = :80"
            exit 1
        fi
    fi
fi

if ! certbot certonly --standalone \
        --preferred-challenges http \
        -d "$DOMAIN" \
        --email "$EMAIL" \
        --agree-tos --no-eff-email \
        --non-interactive \
        --keep-until-expiring; then
    if [ -n "$CERT_STOPPED" ]; then systemctl start "$CERT_STOPPED" || true; fi
    err "Falha ao emitir o certificado. Confira o DNS, a porta 80 e o firewall da VPS."
    exit 1
fi
if [ -n "$CERT_STOPPED" ]; then systemctl start "$CERT_STOPPED" || true; fi

if [ ! -f "$CERT/fullchain.pem" ] || [ ! -f "$CERT/privkey.pem" ]; then
    err "Falha ao localizar certificado."
    exit 1
fi

# ---------- 4. instalar certificados ----------
echo "[4/7] Instalando arquivos SSL..."
install -m 644 "$CERT/fullchain.pem" "$DIR/ssl/fullchain.pem"
install -m 600 "$CERT/privkey.pem"   "$DIR/ssl/privkey.pem"

# ---------- 5. renovação automática ----------
echo "[5/7] Configurando renovação automática..."
mkdir -p /etc/letsencrypt/renewal-hooks/{pre,post,deploy}
rm -f /etc/letsencrypt/renewal-hooks/deploy/dropnet-ssl.sh

cat > /etc/letsencrypt/renewal-hooks/pre/dropnet.sh <<'EOF'
#!/bin/bash
# libera a porta 80 durante a renovação
[ -f /etc/dropnet/dropnet.conf ] && . /etc/dropnet/dropnet.conf
if [ "${WS_PORT:-80}" = "80" ]; then systemctl stop dropnet-ws 2>/dev/null; fi
exit 0
EOF

cat > /etc/letsencrypt/renewal-hooks/post/dropnet.sh <<'EOF'
#!/bin/bash
# religa o WS se estiver ativado
if systemctl is-enabled --quiet dropnet-ws 2>/dev/null; then systemctl start dropnet-ws; fi
exit 0
EOF

cat > /etc/letsencrypt/renewal-hooks/deploy/dropnet.sh <<'EOF'
#!/bin/bash
# copia o certificado novo e reinicia os serviços TLS
. /etc/dropnet/dropnet.conf || exit 0
[ "$(basename "$RENEWED_LINEAGE")" = "$DOMAIN" ] || exit 0
install -m 644 "$RENEWED_LINEAGE/fullchain.pem" /etc/dropnet/ssl/fullchain.pem
install -m 600 "$RENEWED_LINEAGE/privkey.pem"   /etc/dropnet/ssl/privkey.pem
for s in dropnet-wss dropnet-ssl; do
    if systemctl is-active --quiet "$s"; then systemctl restart "$s"; fi
done
exit 0
EOF
chmod +x /etc/letsencrypt/renewal-hooks/{pre,post,deploy}/dropnet.sh

systemctl enable --now certbot.timer >/dev/null 2>&1 || warn "certbot.timer não encontrado; confira a renovação com: certbot renew --dry-run"

# ---------- 6. serviços ----------
echo "[6/7] Verificando portas e criando serviços..."

resolve_port WS_PORT  8080 "WS"
resolve_port WSS_PORT 8443 "WSS"
resolve_port SSL_PORT 4443 "SSL/TLS"
if [ "$WS_PORT" = "$WSS_PORT" ] || [ "$WS_PORT" = "$SSL_PORT" ] || [ "$WSS_PORT" = "$SSL_PORT" ]; then
    err "Duas portas ficaram iguais ($WS_PORT / $WSS_PORT / $SSL_PORT). Rode de novo e escolha portas diferentes."
    exit 1
fi
save_conf
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    for p in "$WS_PORT" "$WSS_PORT" "$SSL_PORT"; do ufw allow "$p/tcp" >/dev/null 2>&1 || true; done
fi

cat > /etc/systemd/system/dropnet-ws.service <<'EOF'
[Unit]
Description=DROPNET SSH WebSocket (WS)
After=network.target

[Service]
Type=simple
EnvironmentFile=/etc/dropnet/dropnet.conf
ExecStart=/usr/bin/python3 /etc/dropnet/ws-proxy.py --port ${WS_PORT} --target 127.0.0.1:${SSH_PORT}
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/dropnet-wss.service <<'EOF'
[Unit]
Description=DROPNET SSH WebSocket SSL (WSS)
After=network.target
ConditionPathExists=/etc/dropnet/ssl/fullchain.pem

[Service]
Type=simple
EnvironmentFile=/etc/dropnet/dropnet.conf
ExecStart=/usr/bin/python3 /etc/dropnet/ws-proxy.py --port ${WSS_PORT} --target 127.0.0.1:${SSH_PORT} --tls /etc/dropnet/ssl/fullchain.pem /etc/dropnet/ssl/privkey.pem
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/dropnet-ssl.service <<EOF
[Unit]
Description=DROPNET SSL/TLS direto (stunnel)
After=network.target
ConditionPathExists=/etc/dropnet/ssl/fullchain.pem

[Service]
Type=simple
ExecStart=$STUNNEL_BIN /etc/dropnet/stunnel.conf
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

/usr/local/bin/dp regen
systemctl daemon-reload

for item in "dropnet-ws:$WS_PORT" "dropnet-wss:$WSS_PORT" "dropnet-ssl:$SSL_PORT"; do
    unit="${item%%:*}"; port="${item##*:}"
    systemctl enable "$unit" >/dev/null 2>&1
    if ss -ltnH "sport = :$port" | grep -q .; then
        warn "Porta $port ocupada por outro programa: $unit não iniciado (troque a porta no painel: dp)."
    else
        systemctl start "$unit" || warn "Falha ao iniciar $unit (veja: journalctl -u $unit)"
    fi
done

# ---------- 7. verificação ----------
echo "[7/7] Verificando..."
sleep 2

FALHOU=0
for unit in dropnet-ws dropnet-wss dropnet-ssl; do
    if systemctl is-enabled --quiet "$unit" 2>/dev/null && ! systemctl is-active --quiet "$unit"; then
        FALHOU=1
        err "== $unit NÃO iniciou. Últimas linhas do log: =="
        journalctl -u "$unit" -n 12 --no-pager || true
    fi
done
if [ "$FALHOU" = "0" ]; then ok "Todos os serviços iniciaram."; else warn "Algum serviço falhou. Copie as mensagens acima e me mande."; fi

if command -v sshd >/dev/null 2>&1; then
    FWD=$(sshd -T 2>/dev/null | awk '/^allowtcpforwarding/{print $2}')
    case "$FWD" in
        no|local) warn "AVISO: o SSH está com AllowTcpForwarding=$FWD. Mude para yes em /etc/ssh/sshd_config e rode: systemctl restart ssh" ;;
    esac
fi

echo
/usr/local/bin/dp status
echo
ok "=================================="
ok "   INSTALAÇÃO CONCLUÍDA!"
ok "=================================="
echo "DOMÍNIO: $DOMAIN"
echo "WS  : porta $WS_PORT"
echo "WSS : porta $WSS_PORT"
echo "SSL : porta $SSL_PORT"
echo
ok "Digite  dp  para abrir o painel."
