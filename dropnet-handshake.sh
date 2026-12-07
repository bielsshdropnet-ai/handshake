#!/usr/bin/env bash
# DROPNET_HANDSHAKE_MARKER (não remova: usado pela verificação do 'handshake update')
# DROPNET_HANDSHAKE_U2004_MARKER (edição Ubuntu 20.04: o 'update' só aceita releases com esta marca)
# =============================================================================
#  DROPNET HANDSHAKE — túnel WebSocket → TCP (SSH local) para Ubuntu 20.04 LTS (Python 3.8)
#
#  Arquitetura (WS e WSS são independentes e podem estar ativos ao mesmo tempo):
#
#     cliente ─ WS  :80  ─▶ Nginx (vhost -ws)  ─┐
#     cliente ─ WSS :443 ─▶ Nginx (vhost -wss) ─┴▶ backend Python (127.0.0.1) ─▶ destino TCP (SSH)
#
#  - Nginx: proxy reverso (HTTP Upgrade), TLS somente no vhost WSS, vhosts PRÓPRIOS.
#  - Backend: asyncio (python3 do sistema, stdlib) — responde 101 e encaminha TCP.
#      * sem Sec-WebSocket-Key  → modo "raw": após o 101 os bytes passam direto
#        (é o que clientes de túnel SSH com a payload GET/Upgrade esperam);
#      * com Sec-WebSocket-Key  → WebSocket RFC 6455 com quadros binários.
#  - systemd com usuário sem privilégios e sandbox.
#  - Comandos: 'handshake <cmd>' e painel interativo 'dp'.
#
#  Uso somente em domínios/servidores sob sua administração ou com autorização.
# =============================================================================
set -uo pipefail
umask 022

HS_VERSION="1.1.1"
HS_NAME="DROPNET HANDSHAKE"
SELF="$(readlink -f "${BASH_SOURCE[0]:-$0}" 2>/dev/null || echo "$0")"

# ----------------------------- caminhos do projeto ---------------------------
BIN_PATH=/usr/local/sbin/handshake
DP_PATH=/usr/local/sbin/dp
APP_DIR=/opt/dropnet-handshake
CONF_DIR=/etc/dropnet-handshake
CONF_FILE=$CONF_DIR/handshake.conf
ENV_FILE=$CONF_DIR/backend.env
UNIT_NAME=dropnet-handshake.service
UNIT_FILE=/etc/systemd/system/$UNIT_NAME
NGX_WS_AV=/etc/nginx/sites-available/dropnet-handshake-ws
NGX_WS_EN=/etc/nginx/sites-enabled/dropnet-handshake-ws
NGX_WSS_AV=/etc/nginx/sites-available/dropnet-handshake-wss
NGX_WSS_EN=/etc/nginx/sites-enabled/dropnet-handshake-wss
NGX_ACME_AV=/etc/nginx/sites-available/dropnet-handshake-acme
NGX_ACME_EN=/etc/nginx/sites-enabled/dropnet-handshake-acme
LEG_AV=/etc/nginx/sites-available/dropnet-handshake      # nome da v1.0.0 (limpeza)
LEG_EN=/etc/nginx/sites-enabled/dropnet-handshake
LOG_DIR=/var/log/dropnet-handshake
STATE_DIR=/var/lib/dropnet-handshake
ACME_ROOT=$STATE_DIR/acme
BACKUP_DIR=/var/backups/dropnet-handshake
HOOK_FILE=/etc/letsencrypt/renewal-hooks/deploy/dropnet-handshake-reload.sh
LOGROTATE_FILE=/etc/logrotate.d/dropnet-handshake
SVC_USER=dropnet-hs
LOCK_FILE=/run/dropnet-handshake.lock

# ----------------------------- interface (cores discretas) -------------------
if [[ -t 1 ]]; then
  C_RST=$'\e[0m'; C_DIM=$'\e[2m'; C_BLD=$'\e[1m'
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_CYN=$'\e[36m'
else
  C_RST=""; C_DIM=""; C_BLD=""; C_RED=""; C_GRN=""; C_YEL=""; C_CYN=""
fi
ok()   { printf '%s✔%s %s\n' "$C_GRN" "$C_RST" "$*"; }
info() { printf '%s•%s %s\n' "$C_CYN" "$C_RST" "$*"; }
warn() { printf '%s!%s %s\n' "$C_YEL" "$C_RST" "$*" >&2; }
err()  { printf '%s✘%s %s\n' "$C_RED" "$C_RST" "$*" >&2; }
die()  { err "$*"; exit 1; }
row()  { printf '  %s%-18s%s %s\n' "$C_DIM" "$1" "$C_RST" "$2"; }

banner() {
  printf '\n%s%s DROPNET HANDSHAKE %s%s v%s%s\n' "$C_BLD" "$C_CYN" "$C_RST" "$C_DIM" "$HS_VERSION" "$C_RST"
  printf '%s WebSocket → TCP (SSH) · Nginx + backend Python%s\n\n' "$C_DIM" "$C_RST"
}

usage() {
  banner
  cat <<EOT
Uso: handshake <comando> [opções]        (painel interativo: dp)

  install [opções]      instala (WS, WSS ou ambos); reconfigura se já instalado
  config [opções]       altera domínio, portas e destino (ou adiciona um modo)
  enable ws|wss         ativa um modo (vhost no Nginx + backend)
  disable ws|wss        desativa um modo
  on | off              ativa / desativa todos os modos configurados
  restart               reinicia backend e recarrega o Nginx
  status                estado completo
  logs [-f] [-n N] [backend|nginx|erros]
  test [--full]         testes reais (porta, 101, WS/WSS, encaminhamento ao SSH)
  update [--force]      atualiza pelo GitHub (checksum, backup, rollback)
  check-update          verifica se há versão nova
  version               mostra a versão instalada
  set-repo OWNER/REPO   define o repositório GitHub de atualizações
  uninstall [--yes] [--purge-config] [--purge-backups] [--remove-cert]
  panel                 painel interativo (o mesmo que: dp)

Opções do install/config:
  --mode ws|wss|ambos     --domain NOME          --ws-port N    --wss-port N
  --port N (atalho quando só um modo)            --target HOST:PORTA
  --backend-port N        --email EMAIL          --repo OWNER/REPO
  --cert ARQ --key ARQ    (certificado próprio no WSS)
  --max-conn N (por IP, padrão 50)
  --open-firewall         (abre SOMENTE as portas necessárias no UFW, se ativo)
  --allow-remote-target   (permite destino fora do loopback)
  --yes / -y              não perguntar (usa padrões seguros)
EOT
}

# ----------------------------- utilitários -----------------------------------
need_root() { [[ $EUID -eq 0 ]] || die "Execute como root (sudo handshake ...)."; }
lock() { exec 9>"$LOCK_FILE" || die "Não foi possível criar o lock."; flock -n 9 || die "Outra operação do handshake está em andamento."; }

ASSUME_YES=0; OPEN_FW=0; ALLOW_REMOTE=0; FORCE=0; FORCE_OS=0
ask() { # ask VAR "pergunta" "padrão"
  local __v=$1 prompt=$2 def=${3:-} ans=""
  if [[ -t 0 ]] && ((!ASSUME_YES)); then read -r -p "  ${prompt}${def:+ [$def]}: " ans; fi
  ans=${ans:-$def}; printf -v "$__v" '%s' "$ans"
}
confirm() { # confirm "pergunta" y|n   (sem TTY/--yes: usa o padrão)
  local def=${2:-n} ans
  if ((ASSUME_YES)) || [[ ! -t 0 ]]; then [[ $def == y ]]; return; fi
  read -r -p "  $1 [$([[ $def == y ]] && echo S/n || echo s/N)]: " ans
  ans=${ans:-$def}; [[ $ans =~ ^([sSyY]|sim|yes)$ ]]
}

valid_port()  { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_fqdn()  { [[ $1 =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]; }
valid_ipv4()  { [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
valid_host()  { [[ $1 =~ ^[A-Za-z0-9._-]{1,253}$ ]]; }
valid_repo()  { [[ $1 =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; }
valid_email() { [[ $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }

port_info()   { ss -H -ltnp "sport = :$1" 2>/dev/null; }
port_in_use() { [[ -n "$(port_info "$1")" ]]; }
port_owner()  { port_info "$1" | grep -o 'users:(("[^"]*"' | head -n1 | sed 's/users:(("//; s/"$//'; }
tcp_check()   { timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" 2>/dev/null; }
pkg_installed() { dpkg -s "$1" >/dev/null 2>&1; }
ipv6_ok() { [[ -s /proc/net/if_inet6 ]] && [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" == 0 ]]; }
detect_ssh_port() {
  local p; p=$(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}')
  [[ $p =~ ^[0-9]+$ ]] || p=22; echo "$p"
}
# Outros arquivos do Nginx (que não são nossos) usam esta porta?
others_use_port() {
  grep -RhsE --exclude='dropnet-handshake*' "^[[:space:]]*listen[[:space:]]+.*\b$1\b" \
    /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/nginx.conf 2>/dev/null | grep -q .
}

# ----------------------------- configuração persistente ----------------------
# WS_PORT / WSS_PORT vazios = modo não configurado.
CONF_KEYS=(DOMAIN BACKEND_PORT TARGET_HOST TARGET_PORT EMAIL UPDATE_REPO MAX_CONN_PER_IP INSTALLED_AT
           WS_PORT WSS_PORT CERT_MODE CERT_FILE KEY_FILE CERT_BY_US ACME_METHOD
           NGINX_BY_US CERTBOT_BY_US DEFAULT_SITE_DISABLED FW_RULES)
init_defaults() {
  DOMAIN=""; BACKEND_PORT=""; TARGET_HOST="127.0.0.1"; TARGET_PORT=""; EMAIL=""
  UPDATE_REPO=""; MAX_CONN_PER_IP=50; INSTALLED_AT=""
  WS_PORT=""; WSS_PORT=""; CERT_MODE="none"; CERT_FILE=""; KEY_FILE=""; CERT_BY_US=0; ACME_METHOD="none"
  NGINX_BY_US=0; CERTBOT_BY_US=0; DEFAULT_SITE_DISABLED=0; FW_RULES=""
}
load_conf() { init_defaults; [[ -f $CONF_FILE ]] || return 1; # shellcheck disable=SC1090
  source "$CONF_FILE"; return 0; }
save_conf() {
  install -d -m 0750 "$CONF_DIR"
  local tmp k; tmp=$(mktemp "$CONF_DIR/.conf.XXXXXX") || return 1
  { echo "# DROPNET HANDSHAKE — gerado automaticamente"
    for k in "${CONF_KEYS[@]}"; do printf '%s=%q\n' "$k" "${!k}"; done; } >"$tmp"
  chmod 0600 "$tmp"; mv -f "$tmp" "$CONF_FILE"
}
# put_file DEST MODE  (conteúdo no stdin) → retorna 0 se o arquivo mudou
put_file() {
  local dest=$1 mode=$2 tmp; tmp=$(mktemp) || return 2
  cat >"$tmp"
  if [[ -f $dest ]] && cmp -s "$tmp" "$dest"; then rm -f "$tmp"; return 1; fi
  install -m "$mode" -o root -g root "$tmp" "$dest"; local rc=$?; rm -f "$tmp"; return $rc
}
is_installed() { [[ -f $CONF_FILE ]]; }
any_enabled() { [[ -L $NGX_WS_EN || -L $NGX_WSS_EN ]]; }

# ----------------------------- backup ----------------------------------------
SNAP_OWN=""; SNAP_NGX=""
snapshot() { # snapshot RÓTULO → SNAP_OWN (arquivos do projeto) e SNAP_NGX (/etc/nginx inteiro)
  local label=$1 ts f; ts=$(date +%Y%m%d-%H%M%S)
  local list=()
  install -d -m 0700 "$BACKUP_DIR"
  for f in "$BIN_PATH" "$DP_PATH" "$APP_DIR" "$CONF_DIR" "$UNIT_FILE" \
           "$NGX_WS_AV" "$NGX_WS_EN" "$NGX_WSS_AV" "$NGX_WSS_EN" "$NGX_ACME_AV" "$NGX_ACME_EN" \
           "$HOOK_FILE" "$LOGROTATE_FILE"; do
    if [[ -e $f || -L $f ]]; then list+=("${f#/}"); fi
  done
  SNAP_OWN=""; SNAP_NGX=""
  if ((${#list[@]})); then
    SNAP_OWN="$BACKUP_DIR/${label}-${ts}-own.tar.gz"
    tar -czpf "$SNAP_OWN" -C / "${list[@]}" 2>/dev/null || { err "Falha ao criar backup em $SNAP_OWN"; return 1; }
    chmod 0600 "$SNAP_OWN"
  fi
  if [[ -d /etc/nginx ]]; then
    SNAP_NGX="$BACKUP_DIR/${label}-${ts}-nginx.tar.gz"
    tar -czpf "$SNAP_NGX" -C / etc/nginx 2>/dev/null || { err "Falha ao criar backup do Nginx"; return 1; }
    chmod 0600 "$SNAP_NGX"
  fi
  ok "Backup criado em $BACKUP_DIR"
  return 0
}

# ----------------------------- pacotes ---------------------------------------
APT_UPDATED=0
apt_install() {
  local need=() p
  for p in "$@"; do pkg_installed "$p" || need+=("$p"); done
  ((${#need[@]})) || return 0
  info "Instalando pacotes: ${need[*]}"
  if ((!APT_UPDATED)); then DEBIAN_FRONTEND=noninteractive apt-get update -qq || die "apt-get update falhou"; APT_UPDATED=1; fi
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${need[@]}" \
    || die "Falha ao instalar: ${need[*]}"
}

# ----------------------------- Nginx -----------------------------------------
ngx_reload() { # valida; recarrega (ou inicia se estiver parado)
  local out
  if ! out=$(nginx -t 2>&1); then printf '%s\n' "$out" >&2; return 1; fi
  if systemctl is-active --quiet nginx; then systemctl reload nginx || return 1
  else systemctl enable --now nginx || return 1; fi
}

render_vhost() { # render_vhost ws|wss  (stdout)
  local mode=$1 port ssl="" dflt="" zone names=${DOMAIN:-_}
  if [[ $mode == ws ]]; then port=$WS_PORT; else port=$WSS_PORT; ssl=" ssl"; fi
  zone=dropnet_hs_conn_$mode
  others_use_port "$port" || dflt=" default_server"
  echo "# DROPNET HANDSHAKE v$HS_VERSION — modo ${mode^^} — gerenciado automaticamente (alterações manuais serão sobrescritas)"
  echo "# Porta: $port | Destino TCP: $TARGET_HOST:$TARGET_PORT"
  echo "limit_conn_zone \$binary_remote_addr zone=${zone}:10m;"
  echo
  echo "server {"
  echo "    listen ${port}${ssl}${dflt};"
  ipv6_ok && echo "    listen [::]:${port}${ssl}${dflt};"
  echo "    server_name ${names};"
  echo "    server_tokens off;"
  echo "    access_log $LOG_DIR/access.log;"
  echo "    error_log  $LOG_DIR/error.log warn;"
  if [[ $mode == wss ]]; then
    cat <<EOT

    ssl_certificate     ${CERT_FILE};
    ssl_certificate_key ${KEY_FILE};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:dropnet_hs_ssl:2m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
EOT
  fi
  # WS na porta 80 + WSS com Let's Encrypt: o desafio ACME vive neste mesmo vhost (evita server_name duplicado)
  if [[ $mode == ws && $port == 80 && -n $WSS_PORT && $ACME_METHOD == webroot && -n $DOMAIN ]]; then
    echo
    echo "    location ^~ /.well-known/acme-challenge/ { root ${ACME_ROOT}; default_type text/plain; }"
  fi
  cat <<EOT

    location / {
        # Somente requisições com Upgrade: websocket chegam ao backend
        if (\$http_upgrade !~* "^websocket\$") { return 404; }
        limit_conn ${zone} ${MAX_CONN_PER_IP};
        proxy_pass http://127.0.0.1:${BACKEND_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
        proxy_buffering off;
        proxy_request_buffering off;
    }
}
EOT
}

render_acme() { # vhost HTTP só para o desafio ACME (usado quando o WS não está na porta 80)
  echo "# DROPNET HANDSHAKE — desafio ACME (renovação do certificado de $DOMAIN)"
  echo "server {"
  echo "    listen 80;"
  ipv6_ok && echo "    listen [::]:80;"
  echo "    server_name ${DOMAIN};"
  echo "    server_tokens off;"
  echo "    location ^~ /.well-known/acme-challenge/ { root ${ACME_ROOT}; default_type text/plain; }"
  echo "    location / { return 404; }"
  echo "}"
}

SITE_CHANGED=0
site_link() { # site_link AVAIL ENABLED on|off
  local av=$1 en=$2 want=$3
  if [[ $want == on ]]; then
    [[ -L $en ]] || { ln -s "$av" "$en"; SITE_CHANGED=1; }
  else
    if [[ -L $en || -e $en ]]; then rm -f "$en"; SITE_CHANGED=1; fi
  fi
  return 0
}
# apply_sites WS WSS  (on|off|keep) — grava vhosts, ajusta links e recarrega o Nginx se algo mudou
apply_sites() {
  local ws=$1 wss=$2 acme=off
  SITE_CHANGED=0
  if [[ $ws  == keep ]]; then if [[ -L $NGX_WS_EN  ]]; then ws=on;  else ws=off;  fi; fi
  if [[ $wss == keep ]]; then if [[ -L $NGX_WSS_EN ]]; then wss=on; else wss=off; fi; fi
  if [[ -n $WS_PORT ]]; then
    render_vhost ws | put_file "$NGX_WS_AV" 0644 && SITE_CHANGED=1
    site_link "$NGX_WS_AV" "$NGX_WS_EN" "$ws"
  fi
  if [[ -n $WSS_PORT && -r $CERT_FILE ]]; then
    render_vhost wss | put_file "$NGX_WSS_AV" 0644 && SITE_CHANGED=1
    site_link "$NGX_WSS_AV" "$NGX_WSS_EN" "$wss"
  else
    site_link "$NGX_WSS_AV" "$NGX_WSS_EN" off
  fi
  if [[ -n $WSS_PORT && $ACME_METHOD == webroot ]] && ! [[ $ws == on && $WS_PORT == 80 ]]; then acme=on; fi
  if [[ $acme == on ]]; then render_acme | put_file "$NGX_ACME_AV" 0644 && SITE_CHANGED=1
  else rm -f "$NGX_ACME_AV"; fi
  site_link "$NGX_ACME_AV" "$NGX_ACME_EN" "$acme"
  if ((SITE_CHANGED)) && command -v nginx >/dev/null 2>&1; then ngx_reload || return 1; fi
  return 0
}
save_sites() { # save_sites DIR — guarda vhosts e estado dos links (para reverter em caso de erro)
  local d=$1 f
  for f in "$NGX_WS_AV" "$NGX_WSS_AV" "$NGX_ACME_AV"; do [[ -f $f ]] && cp -a "$f" "$d/$(basename "$f")"; done
  for f in "$NGX_WS_EN" "$NGX_WSS_EN" "$NGX_ACME_EN"; do [[ -L $f ]] && : >"$d/$(basename "$f").link"; done
  return 0
}
restore_sites() {
  local d=$1 pair av en
  for pair in "$NGX_WS_AV:$NGX_WS_EN" "$NGX_WSS_AV:$NGX_WSS_EN" "$NGX_ACME_AV:$NGX_ACME_EN"; do
    av=${pair%%:*}; en=${pair##*:}
    if [[ -f $d/$(basename "$av") ]]; then cp -a "$d/$(basename "$av")" "$av"; else rm -f "$av"; fi
    if [[ -e $d/$(basename "$en").link ]]; then ln -sf "$av" "$en"; else rm -f "$en"; fi
  done
}

emit_backend() { cat <<'PYEOF'
#!/usr/bin/env python3
# DROPNET HANDSHAKE — backend WebSocket → TCP (asyncio, somente biblioteca padrão)
#
# Requisição com "Upgrade: websocket":
#   * sem Sec-WebSocket-Key → responde 101 e repassa bytes crus (túnel transparente);
#   * com Sec-WebSocket-Key → WebSocket RFC 6455 (quadros binários).
# O 101 só é enviado depois que a conexão com o destino TCP foi estabelecida.
import asyncio, base64, hashlib, os, signal, socket, struct, sys, time

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
LISTEN_HOST = os.environ.get("HS_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("HS_LISTEN_PORT", "10015"))
TARGET_HOST = os.environ.get("HS_TARGET_HOST", "127.0.0.1")
TARGET_PORT = int(os.environ.get("HS_TARGET_PORT", "22"))
MAX_CONN = int(os.environ.get("HS_MAX_CONN", "500"))
HANDSHAKE_TIMEOUT = float(os.environ.get("HS_HANDSHAKE_TIMEOUT", "10"))
CONNECT_TIMEOUT = 5.0
MAX_FRAME = 1 << 20
CHUNK = 16384
INFO, WARN, ERR = 6, 4, 3          # prefixos syslog (journalctl -p warning funciona)
active = 0


def log(level, msg):
    sys.stdout.write("<%d>%s\n" % (level, msg))
    sys.stdout.flush()


def safe(s, n=100):
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(s))[:n]


def parse_request(raw):
    lines = raw.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        return None
    headers = {}
    for ln in lines[1:]:
        if not ln:
            continue
        if ":" not in ln:
            return None
        k, v = ln.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return parts[0], parts[1], headers


async def reply(w, code, text, body=b""):
    head = ("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
            "Connection: close\r\n\r\n" % (code, text, len(body)))
    try:
        w.write(head.encode() + body)
        await w.drain()
    except Exception:
        pass


async def close(w):
    try:
        w.close()
        await w.wait_closed()
    except Exception:
        pass


def tune(w):
    s = w.get_extra_info("socket")
    if s is not None:
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass


# ---- WebSocket (RFC 6455) ----------------------------------------------------
def unmask(data, mask):
    n = len(data)
    if n == 0:
        return data
    m = (mask * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(m, "big")).to_bytes(n, "big")


def make_frame(opcode, payload):
    n = len(payload)
    if n < 126:
        hdr = bytes([0x80 | opcode, n])
    elif n < 65536:
        hdr = bytes([0x80 | opcode, 126]) + struct.pack("!H", n)
    else:
        hdr = bytes([0x80 | opcode, 127]) + struct.pack("!Q", n)
    return hdr + payload


async def read_frame(r):
    b1, b2 = await r.readexactly(2)
    opcode = b1 & 0x0F
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await r.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await r.readexactly(8))[0]
    if length > MAX_FRAME:
        raise ValueError("quadro grande demais")
    mask = await r.readexactly(4) if (b2 & 0x80) else None
    payload = await r.readexactly(length) if length else b""
    if mask:
        payload = unmask(payload, mask)
    return opcode, payload


async def pump_raw(r, w, cnt, idx):
    while True:
        data = await r.read(CHUNK)
        if not data:
            return
        w.write(data)
        await w.drain()
        cnt[idx] += len(data)


async def ws_to_tcp(r, cw, tw, cnt):
    while True:
        op, payload = await read_frame(r)
        if op in (0x0, 0x1, 0x2):
            if payload:
                tw.write(payload)
                await tw.drain()
                cnt[0] += len(payload)
        elif op == 0x8:
            cw.write(make_frame(0x8, payload[:2]))
            await cw.drain()
            return
        elif op == 0x9:
            cw.write(make_frame(0xA, payload))
            await cw.drain()


async def tcp_to_ws(tr, cw, cnt):
    while True:
        data = await tr.read(CHUNK)
        if not data:
            cw.write(make_frame(0x8, struct.pack("!H", 1000)))
            await cw.drain()
            return
        cw.write(make_frame(0x2, data))
        await cw.drain()
        cnt[1] += len(data)


async def run_pair(a, b):
    tasks = [asyncio.ensure_future(a), asyncio.ensure_future(b)]
    _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for p in pending:
        p.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


# ---- conexão ----------------------------------------------------------------
async def handle(reader, writer):
    global active
    peer = writer.get_extra_info("peername")
    peer_ip = safe(peer[0]) if peer else "-"
    if active >= MAX_CONN:
        log(WARN, "conn rejected client=%s motivo=limite_de_conexoes" % peer_ip)
        await reply(writer, 503, "Service Unavailable")
        await close(writer)
        return
    active += 1
    tw = None
    client = peer_ip
    t0 = time.monotonic()
    try:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HANDSHAKE_TIMEOUT)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, ConnectionError):
            log(WARN, "conn handshake incompleto client=%s" % peer_ip)
            return
        req = parse_request(raw)
        if req is None:
            await reply(writer, 400, "Bad Request")
            return
        method, path, h = req
        client = safe(h.get("x-real-ip") or peer_ip)
        is_ws = "websocket" in h.get("upgrade", "").lower() and "upgrade" in h.get("connection", "").lower()
        if not is_ws:
            if method == "GET" and path == "/healthz":
                await reply(writer, 200, "OK", b"ok\n")
            else:
                await reply(writer, 426, "Upgrade Required")
            return
        if method != "GET":
            await reply(writer, 400, "Bad Request")
            return
        try:
            tr, tw = await asyncio.wait_for(asyncio.open_connection(TARGET_HOST, TARGET_PORT), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError) as e:
            log(ERR, "conn client=%s destino %s:%d inacessível: %s" % (client, TARGET_HOST, TARGET_PORT, safe(e)))
            await reply(writer, 502, "Bad Gateway")
            return
        key = h.get("sec-websocket-key")
        if key:
            acc = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
            writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
            mode = "framed"
        else:
            writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            mode = "raw"
        await writer.drain()
        tune(writer); tune(tw)
        log(INFO, "conn open client=%s mode=%s host=%s" % (client, mode, safe(h.get("host", "-"))))
        cnt = [0, 0]  # bytes cliente→destino, destino→cliente
        if mode == "raw":
            await run_pair(pump_raw(reader, tw, cnt, 0), pump_raw(tr, writer, cnt, 1))
        else:
            await run_pair(ws_to_tcp(reader, writer, tw, cnt), tcp_to_ws(tr, writer, cnt))
        log(INFO, "conn close client=%s mode=%s up=%d down=%d dur=%.1fs"
            % (client, mode, cnt[0], cnt[1], time.monotonic() - t0))
    except Exception as e:  # nunca derrubar o servidor por uma conexão
        log(ERR, "conn erro client=%s: %s" % (client, safe(repr(e), 200)))
    finally:
        active -= 1
        await close(writer)
        if tw is not None:
            await close(tw)


async def main():
    server = await asyncio.start_server(handle, LISTEN_HOST, LISTEN_PORT,
                                        limit=65536, backlog=256, reuse_address=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    log(INFO, "backend ouvindo em %s:%d → %s:%d" % (LISTEN_HOST, LISTEN_PORT, TARGET_HOST, TARGET_PORT))
    await stop.wait()
    server.close()
    log(INFO, "backend encerrado")


if __name__ == "__main__":
    asyncio.run(main())
PYEOF
}

emit_probe() { cat <<'PYEOF'
#!/usr/bin/env python3
# DROPNET HANDSHAKE — sonda de teste: negocia WebSocket e (opcional) lê o banner SSH.
# Saída: "OK <detalhe>" (exit 0) ou "FAIL <motivo>" (exit 1).
import argparse, base64, hashlib, os, socket, ssl, struct, sys

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def fail(msg):
    print("FAIL " + msg)
    sys.exit(1)


class Conn:
    def __init__(self, sock):
        self.s, self.buf = sock, b""

    def _more(self):
        chunk = self.s.recv(4096)
        if not chunk:
            raise EOFError("conexão encerrada pelo servidor")
        self.buf += chunk

    def take(self, n):
        while len(self.buf) < n:
            self._more()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def until(self, marker, limit=65536):
        while marker not in self.buf:
            if len(self.buf) > limit:
                raise ValueError("cabeçalho grande demais")
            self._more()
        head, _, self.buf = self.buf.partition(marker)
        return head


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--host-header", default="localhost")
    ap.add_argument("--mode", choices=["raw", "framed"], default="raw")
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--sni", default=None)
    ap.add_argument("--banner", action="store_true")
    ap.add_argument("--timeout", type=float, default=8.0)
    a = ap.parse_args()
    try:
        sock = socket.create_connection((a.host, a.port), timeout=a.timeout)
        if a.tls:  # valida cadeia e nome do certificado
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=a.sni or a.host_header)
        c = Conn(sock)
        key = base64.b64encode(os.urandom(16))
        lines = ["GET / HTTP/1.1", "Host: %s" % a.host_header,
                 "Connection: Upgrade", "Upgrade: websocket"]
        if a.mode == "framed":
            lines += ["Sec-WebSocket-Key: " + key.decode(), "Sec-WebSocket-Version: 13"]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        head = c.until(b"\r\n\r\n").decode("latin-1")
        status = head.split("\r\n")[0]
        if not status.startswith("HTTP/1.1 101"):
            fail("esperado HTTP 101, recebido: " + status[:80])
        detail = "101 Switching Protocols"
        if a.mode == "framed":
            exp = base64.b64encode(hashlib.sha1(key + GUID).digest()).decode()
            got = [l.split(":", 1)[1].strip() for l in head.split("\r\n")[1:]
                   if l.lower().startswith("sec-websocket-accept:")]
            if not got or got[0] != exp:
                fail("Sec-WebSocket-Accept inválido")
        if a.banner:
            if a.mode == "raw":
                line = c.until(b"\n")
            else:
                b1, b2 = c.take(2)
                ln = b2 & 0x7F
                if ln == 126:
                    ln = struct.unpack("!H", c.take(2))[0]
                elif ln == 127:
                    ln = struct.unpack("!Q", c.take(8))[0]
                if (b1 & 0x0F) not in (1, 2):
                    fail("opcode inesperado: %d" % (b1 & 0x0F))
                line = c.take(ln).split(b"\n")[0]
            if not line.startswith(b"SSH-"):
                fail("banner inesperado: %r" % line[:40])
            detail += " + " + line.decode("latin-1").strip()[:40]
        print("OK " + detail)
    except (OSError, EOFError, ValueError) as e:  # inclui ssl.SSLError
        fail("%s: %s" % (type(e).__name__, e))


main()
PYEOF
}

emit_unit() {
  local ipacl=""
  case $TARGET_HOST in
    127.0.0.1|localhost) ipacl=$'IPAddressDeny=any\nIPAddressAllow=localhost' ;;
  esac
  cat <<EOF
[Unit]
Description=DROPNET HANDSHAKE — backend WebSocket → TCP
Documentation=file:///opt/dropnet-handshake
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_USER}
EnvironmentFile=${ENV_FILE}
Environment=PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 ${APP_DIR}/ws_backend.py
Restart=on-failure
RestartSec=2
LimitNOFILE=65535
# --- sandbox / permissões mínimas ---
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0077
${ipacl}

[Install]
WantedBy=multi-user.target
EOF
}

emit_env() {
  cat <<EOF
HS_LISTEN_HOST=127.0.0.1
HS_LISTEN_PORT=${BACKEND_PORT}
HS_TARGET_HOST=${TARGET_HOST}
HS_TARGET_PORT=${TARGET_PORT}
HS_MAX_CONN=500
EOF
}

emit_logrotate() { cat <<'EOF'
/var/log/dropnet-handshake/*.log {
    weekly
    rotate 8
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        [ -s /run/nginx.pid ] && kill -USR1 "$(cat /run/nginx.pid)" 2>/dev/null || true
    endscript
}
EOF
}

emit_hook() { cat <<EOF
#!/bin/sh
# DROPNET HANDSHAKE — recarrega o Nginx após renovar o certificado de ${DOMAIN}
case "\${RENEWED_LINEAGE:-}" in
  */live/${DOMAIN}) ;;
  *) exit 0 ;;
esac
systemctl is-active --quiet nginx && systemctl reload nginx
exit 0
EOF
}

# deploy_files → instala/atualiza arquivos do projeto; RESTART=1 se o backend precisa reiniciar
emit_dp() { cat <<EOT
#!/bin/sh
# DROPNET HANDSHAKE — atalho do painel interativo
exec ${BIN_PATH} panel "\$@"
EOT
}
install_cli() { # instala SOMENTE os comandos 'handshake' e 'dp'
  [[ -f $SELF ]] || die "Execute o script a partir de um arquivo (não via pipe)."
  if [[ $SELF != "$BIN_PATH" ]] && ! cmp -s "$SELF" "$BIN_PATH" 2>/dev/null; then
    install -m 0755 -o root -g root "$SELF" "$BIN_PATH.new" && mv -f "$BIN_PATH.new" "$BIN_PATH" \
      || die "Falha ao instalar o gerenciador em $BIN_PATH"
  fi
  emit_dp | put_file "$DP_PATH" 0755
  return 0
}
RESTART=0
deploy_files() {
  install -d -m 0755 -o root -g root "$APP_DIR" "$STATE_DIR" "$ACME_ROOT"
  install -d -m 0750 -o root -g root "$CONF_DIR"
  install -d -m 0750 -o root -g adm  "$LOG_DIR"
  emit_backend | put_file "$APP_DIR/ws_backend.py" 0644 && RESTART=1
  emit_probe   | put_file "$APP_DIR/ws_probe.py"   0644
  emit_env     | put_file "$ENV_FILE"              0644 && RESTART=1
  emit_unit    | put_file "$UNIT_FILE"             0644 && { RESTART=1; systemctl daemon-reload; }
  emit_logrotate | put_file "$LOGROTATE_FILE"      0644
  if [[ -n $WSS_PORT && $CERT_MODE == letsencrypt && -n $DOMAIN ]]; then
    install -d -m 0755 "$(dirname "$HOOK_FILE")"
    emit_hook | put_file "$HOOK_FILE" 0755
  fi
  printf '%s\n' "$HS_VERSION" | put_file "$APP_DIR/VERSION" 0644
  install_cli
  return 0
}

# ----------------------------- firewall (UFW) --------------------------------
ufw_active() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; }
fw_open() { # fw_open PORTA RÓTULO — só abre a porta pedida, e só se o UFW já estiver ativo
  local port=$1 label=$2
  ufw_active || { info "UFW inativo: nenhuma regra alterada (libere ${port}/tcp no firewall que você usa, se houver)."; return 0; }
  if ufw status | grep -Eq "^${port}(/tcp)?[[:space:]]+ALLOW"; then
    ok "UFW: ${port}/tcp já estava liberado (regra preexistente — não será removida pelo uninstall)"; return 0
  fi
  if ((OPEN_FW)) || confirm "UFW está ativo. Liberar ${port}/tcp (${label})?" n; then
    ufw allow "${port}/tcp" comment "dropnet-handshake: ${label}" >/dev/null || { err "Falha ao criar regra UFW ${port}/tcp"; return 1; }
    case " $FW_RULES " in *" ${port}/tcp "*) ;; *) FW_RULES="${FW_RULES:+$FW_RULES }${port}/tcp" ;; esac
    ok "UFW: regra criada para ${port}/tcp"
  else
    warn "Regra ${port}/tcp NÃO criada — clientes externos podem não conectar."
  fi
}
fw_close_ours() {
  local r
  [[ -n $FW_RULES ]] || { info "Nenhuma regra de firewall criada pelo projeto."; return 0; }
  if ! ufw_active; then warn "UFW inativo; regras registradas ($FW_RULES) não foram alteradas."; return 0; fi
  for r in $FW_RULES; do
    if ufw --force delete allow "$r" >/dev/null 2>&1; then ok "UFW: regra $r removida"; else warn "UFW: não foi possível remover $r"; fi
  done
}

# ----------------------------- certificados ----------------------------------
validate_custom_cert() {
  [[ -r $CERT_FILE && -r $KEY_FILE ]] || die "Certificado/chave ilegíveis."
  openssl x509 -in "$CERT_FILE" -noout >/dev/null 2>&1 || die "Certificado inválido."
  openssl x509 -in "$CERT_FILE" -noout -checkend 0 >/dev/null || die "Certificado expirado."
  openssl x509 -in "$CERT_FILE" -noout -checkhost "$DOMAIN" 2>/dev/null | grep -q 'does match' \
    || die "O certificado não cobre o domínio $DOMAIN."
  local a b
  a=$(openssl x509 -in "$CERT_FILE" -noout -pubkey 2>/dev/null | sha256sum)
  b=$(openssl pkey -in "$KEY_FILE" -pubout 2>/dev/null | sha256sum)
  [[ $a == "$b" ]] || die "A chave privada não corresponde ao certificado."
}

obtain_cert() { # Let's Encrypt via webroot (WSS configurado: DOMAIN e WSS_PORT definidos)
  CERT_FILE=/etc/letsencrypt/live/$DOMAIN/fullchain.pem
  KEY_FILE=/etc/letsencrypt/live/$DOMAIN/privkey.pem
  CERT_MODE=letsencrypt; ACME_METHOD=webroot
  if [[ -f $CERT_FILE ]]; then
    info "Certificado existente para $DOMAIN será reutilizado."
  else
    pkg_installed certbot || CERTBOT_BY_US=1
    apt_install certbot
    local owner; owner=$(port_owner 80)
    if port_in_use 80 && [[ $owner != nginx ]]; then
      die "Porta 80 ocupada por '${owner:-desconhecido}': necessária para o desafio ACME. Nada foi interrompido. Use --cert/--key com certificado próprio."
    fi
    getent ahosts "$DOMAIN" >/dev/null 2>&1 || warn "O domínio $DOMAIN não resolve no DNS — a emissão provavelmente falhará."
    fw_open 80 "desafio ACME/renovação" || true
    install -d -m 0755 "$ACME_ROOT"
    apply_sites keep keep || die "Nginx rejeitou o vhost do desafio ACME."
    local args=(certonly --webroot -w "$ACME_ROOT" -d "$DOMAIN" --cert-name "$DOMAIN"
                --non-interactive --agree-tos --no-eff-email)
    if [[ -n $EMAIL ]]; then args+=(-m "$EMAIL"); else args+=(--register-unsafely-without-email); fi
    info "Solicitando certificado Let's Encrypt para $DOMAIN..."
    certbot "${args[@]}" || die "Falha ao emitir o certificado (confira DNS apontando para esta VPS e porta 80 acessível)."
    [[ -f $CERT_FILE ]] || die "Certificado não encontrado após a emissão."
    CERT_BY_US=1
    ok "Certificado emitido"
  fi
  install -d -m 0755 "$(dirname "$HOOK_FILE")"
  emit_hook | put_file "$HOOK_FILE" 0755
  if systemctl list-unit-files certbot.timer >/dev/null 2>&1; then
    systemctl is-enabled --quiet certbot.timer 2>/dev/null || systemctl enable --now certbot.timer >/dev/null 2>&1
    systemctl is-active --quiet certbot.timer && ok "Renovação automática ativa (certbot.timer)" \
      || warn "certbot.timer não está ativo — renove manualmente ou habilite o timer."
  fi
}

# ----------------------------- testes reais ----------------------------------
T_FAIL=0
t_ok()   { ok "$*"; }
t_fail() { err "$*"; T_FAIL=$((T_FAIL + 1)); }
probe_check() { # probe_check "descrição" args...
  local desc=$1 out; shift
  out=$(python3 "$APP_DIR/ws_probe.py" "$@" 2>&1)
  if [[ $out == OK* ]]; then t_ok "$desc — ${out#OK }"; else t_fail "$desc — ${out#FAIL }"; fi
}
test_mode() { # test_mode ws|wss
  local m=$1 port label hosth code tls=()
  if [[ $m == ws ]]; then port=$WS_PORT; label=WS; hosth=${DOMAIN:-localhost}
  else port=$WSS_PORT; label=WSS; hosth=$DOMAIN; tls=(--tls --sni "$DOMAIN"); fi
  if port_in_use "$port" && [[ $(port_owner "$port") == nginx ]]; then t_ok "$label: porta $port em escuta (nginx)"
  else t_fail "$label: porta $port não está em escuta pelo nginx (dono: $(port_owner "$port"))"; fi
  probe_check "$label (:$port): payload → 101 → dados do SSH" --port "$port" "${tls[@]}" --host-header "$hosth" --mode raw --banner
  probe_check "$label (:$port): WebSocket com quadros → SSH" --port "$port" "${tls[@]}" --host-header "$hosth" --mode framed --banner
  if [[ $m == ws ]]; then
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -H "Host: $hosth" "http://127.0.0.1:$port/" 2>/dev/null)
  else
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 --resolve "$DOMAIN:$port:127.0.0.1" "https://$DOMAIN:$port/" 2>/dev/null)
    if [[ -r $CERT_FILE ]] && openssl x509 -in "$CERT_FILE" -noout -checkend 604800 >/dev/null 2>&1; then
      t_ok "WSS: certificado TLS válido por mais de 7 dias"
    else t_fail "WSS: certificado TLS ausente, expirado ou expira em menos de 7 dias"; fi
  fi
  [[ $code == 404 ]] && t_ok "$label: requisição sem Upgrade é rejeitada (HTTP 404)" || t_fail "$label: requisição sem Upgrade retornou '${code:-sem resposta}' (esperado 404)"
}
run_tests() { # run_tests [full] — testa apenas os modos ATIVOS
  local full=${1:-0} out code ws_on=0 wss_on=0
  T_FAIL=0
  load_conf || { err "DROPNET HANDSHAKE não está instalado."; return 1; }
  [[ -n $WS_PORT  && -L $NGX_WS_EN  ]] && ws_on=1
  [[ -n $WSS_PORT && -L $NGX_WSS_EN ]] && wss_on=1
  printf '%sTestes%s\n' "$C_BLD" "$C_RST"
  if ((!ws_on && !wss_on)); then
    t_fail "Nenhum modo ativo (use: handshake enable ws | wss)"
    echo; err "${T_FAIL} teste(s) falharam."; return 1
  fi
  systemctl is-active --quiet "$UNIT_NAME" && t_ok "Serviço $UNIT_NAME ativo" || t_fail "Serviço $UNIT_NAME inativo"
  if out=$(nginx -t 2>&1); then t_ok "Nginx: configuração válida"; else t_fail "Nginx: configuração inválida — $(printf '%s' "$out" | tail -n1)"; fi
  systemctl is-active --quiet nginx && t_ok "Nginx ativo" || t_fail "Nginx inativo"
  if port_in_use "$BACKEND_PORT"; then t_ok "Backend escutando em 127.0.0.1:$BACKEND_PORT"; else t_fail "Backend não escuta na porta $BACKEND_PORT"; fi
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$BACKEND_PORT/healthz" 2>/dev/null)
  [[ $code == 200 ]] && t_ok "Backend responde /healthz (HTTP 200)" || t_fail "Backend /healthz retornou '${code:-sem resposta}'"
  tcp_check "$TARGET_HOST" "$TARGET_PORT" && t_ok "Destino TCP $TARGET_HOST:$TARGET_PORT acessível" || t_fail "Destino TCP $TARGET_HOST:$TARGET_PORT inacessível"
  probe_check "Backend: payload GET/Upgrade → 101 → banner SSH" --port "$BACKEND_PORT" --host-header "${DOMAIN:-localhost}" --mode raw --banner
  probe_check "Backend: WebSocket RFC 6455 → 101 → quadro com banner SSH" --port "$BACKEND_PORT" --host-header "${DOMAIN:-localhost}" --mode framed --banner
  if ((ws_on)); then test_mode ws; elif [[ -n $WS_PORT ]]; then info "WS desativado — não testado"; fi
  if ((wss_on)); then test_mode wss; elif [[ -n $WSS_PORT ]]; then info "WSS desativado — não testado"; fi
  if ((full && wss_on)) && [[ $CERT_MODE == letsencrypt ]]; then
    if certbot renew --dry-run --cert-name "$DOMAIN" >/dev/null 2>&1; then t_ok "Renovação automática: simulação (dry-run) OK"
    else t_fail "Renovação automática: simulação falhou (rode: certbot renew --dry-run --cert-name $DOMAIN)"; fi
  fi
  echo
  if ((T_FAIL == 0)); then ok "${C_BLD}Todos os testes passaram.${C_RST}"; return 0; fi
  err "${T_FAIL} teste(s) falharam."; return 1
}

# ----------------------------- instalação / configuração ---------------------
check_os() {
  # shellcheck disable=SC1091
  . /etc/os-release 2>/dev/null || true
  if [[ ${ID:-} != ubuntu || ${VERSION_ID:-} != 20.04 ]]; then
    warn "Esta edição é para Ubuntu 20.04 (detectado: ${PRETTY_NAME:-desconhecido})."
    ((FORCE_OS)) || confirm "Continuar mesmo assim?" n || exit 1
  fi
  local mods='import asyncio, ssl, hashlib, base64, struct, signal, argparse'
  command -v python3 >/dev/null 2>&1 || apt_install python3
  # 'python3-minimal' não traz asyncio/ssl: o pacote 'python3' completa a biblioteca padrão
  python3 -c "$mods" >/dev/null 2>&1 || apt_install python3
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
    || die "Python 3.8+ necessário (o Ubuntu 20.04 traz 3.8; não instalamos versões extras)."
  python3 -c "$mods" >/dev/null 2>&1 \
    || die "A biblioteca padrão do Python está incompleta (faltam módulos). Instale: apt install python3"
}

A_MODE=""; A_DOMAIN=""; A_PORT=""; A_WSPORT=""; A_WSSPORT=""; A_TARGET=""; A_BPORT=""; A_EMAIL=""; A_CERT=""; A_KEY=""; A_REPO=""; A_MAXCONN=""
need_val() { [[ $# -ge 2 && -n $2 ]] || die "A opção $1 requer um valor."; }
parse_install_args() {
  while (($#)); do
    case $1 in
      --mode) need_val "$@"; A_MODE=${2,,}; shift 2 ;;
      --domain) need_val "$@"; A_DOMAIN=${2,,}; shift 2 ;;
      --port) need_val "$@"; A_PORT=$2; shift 2 ;;
      --ws-port) need_val "$@"; A_WSPORT=$2; shift 2 ;;
      --wss-port) need_val "$@"; A_WSSPORT=$2; shift 2 ;;
      --target) need_val "$@"; A_TARGET=$2; shift 2 ;;
      --backend-port) need_val "$@"; A_BPORT=$2; shift 2 ;;
      --email) need_val "$@"; A_EMAIL=$2; shift 2 ;;
      --cert) need_val "$@"; A_CERT=$2; shift 2 ;;
      --key) need_val "$@"; A_KEY=$2; shift 2 ;;
      --repo) need_val "$@"; A_REPO=$2; shift 2 ;;
      --max-conn) need_val "$@"; A_MAXCONN=$2; shift 2 ;;
      --open-firewall) OPEN_FW=1; shift ;;
      --allow-remote-target) ALLOW_REMOTE=1; shift ;;
      --force-os) FORCE_OS=1; shift ;;
      --yes|-y) ASSUME_YES=1; shift ;;
      *) die "Opção desconhecida: $1 (veja: handshake help)" ;;
    esac
  done
}
set_target() {
  local t=$1
  [[ $t == *:* ]] || die "Destino inválido '$t' (use host:porta)."
  TARGET_HOST=${t%:*}; TARGET_PORT=${t##*:}
  valid_host "$TARGET_HOST" || die "Host de destino inválido."
  valid_port "$TARGET_PORT" || die "Porta de destino inválida."
}
preflight_port() { # preflight_port RÓTULO PORTA PORTA_ANTERIOR LINK_HABILITADO
  local label=$1 port=$2 prev=$3 link=$4 owner
  port_in_use "$port" || return 0
  owner=$(port_owner "$port")
  if [[ $owner == nginx ]]; then
    [[ $port == "$prev" && -L $link ]] && return 0       # é o nosso próprio vhost
    [[ -n $DOMAIN ]] || die "$label: a porta $port já é usada pelo Nginx. Para compartilhá-la informe um domínio (roteamento por server_name)."
    if grep -RqsE --exclude='dropnet-handshake*' "server_name[[:space:]]+.*\b${DOMAIN//./\\.}\b" /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null; then
      die "$label: o domínio $DOMAIN já existe em outro site do Nginx. Nada foi alterado."
    fi
    info "$label: porta $port já usada pelo Nginx — será compartilhada por server_name ($DOMAIN)."
  else
    die "$label: porta $port ocupada por '${owner:-desconhecido}'. Nenhum serviço foi interrompido — escolha outra porta."
  fi
}

configure_flow() { # configure_flow install|config [opções]
  local kind=$1; shift
  need_root; lock
  parse_install_args "$@"
  banner
  local reinstall=0 prev_ws="" prev_wss="" prev_domain="" ssh_port
  if load_conf; then
    reinstall=1; prev_ws=$WS_PORT; prev_wss=$WSS_PORT; prev_domain=$DOMAIN
    if [[ $kind == install ]]; then
      warn "Instalação existente detectada — será reconfigurada (com backup)."
      confirm "Continuar?" y || { info "Cancelado."; return 0; }
    fi
  else
    [[ $kind == config ]] && die "DROPNET HANDSHAKE não está instalado (use: handshake install)."
    init_defaults
  fi
  check_os
  ssh_port=$(detect_ssh_port)

  # ---- modos ----
  local want_ws=0 want_wss=0 sel=$A_MODE
  [[ -n $WS_PORT ]] && want_ws=1
  [[ -n $WSS_PORT ]] && want_wss=1
  if [[ -z $sel && $reinstall == 0 ]]; then ask sel "Modos (ws | wss | ambos)" "ws"; fi
  case ${sel,,} in
    "") ;;
    ws) want_ws=1 ;;
    wss) want_wss=1 ;;
    ambos|both) want_ws=1; want_wss=1 ;;
    *) die "Modo inválido: use ws, wss ou ambos." ;;
  esac
  ((want_ws || want_wss)) || die "Nenhum modo selecionado."
  if [[ -n $A_PORT ]]; then
    ((want_ws && want_wss)) && die "--port é ambíguo com dois modos: use --ws-port e --wss-port."
    if ((want_ws)); then A_WSPORT=$A_PORT; else A_WSSPORT=$A_PORT; fi
  fi

  # ---- domínio ----
  if [[ -n $A_DOMAIN ]]; then DOMAIN=$A_DOMAIN
  elif ((want_wss)); then ask DOMAIN "Domínio (FQDN apontando para esta VPS)" "$DOMAIN"
  else ask DOMAIN "Domínio ou IP (opcional)" "$DOMAIN"; fi
  DOMAIN=${DOMAIN,,}
  if ((want_wss)); then valid_fqdn "$DOMAIN" || die "O modo WSS exige um domínio válido (FQDN)."
  elif [[ -n $DOMAIN ]]; then valid_fqdn "$DOMAIN" || valid_ipv4 "$DOMAIN" || die "Domínio/IP inválido."; fi

  # ---- portas ----
  if ((want_ws)); then
    if [[ -n $A_WSPORT ]]; then WS_PORT=$A_WSPORT; else ask WS_PORT "Porta WS (sem TLS)" "${WS_PORT:-80}"; fi
    valid_port "$WS_PORT" || die "Porta WS inválida."; WS_PORT=$((10#$WS_PORT))
    [[ $WS_PORT -ne $ssh_port ]] || die "A porta $WS_PORT é a do SSH (ela não é alterada). Escolha outra."
  fi
  if ((want_wss)); then
    if [[ -n $A_WSSPORT ]]; then WSS_PORT=$A_WSSPORT; else ask WSS_PORT "Porta WSS (TLS)" "${WSS_PORT:-443}"; fi
    valid_port "$WSS_PORT" || die "Porta WSS inválida."; WSS_PORT=$((10#$WSS_PORT))
    [[ $WSS_PORT -ne $ssh_port ]] || die "A porta $WSS_PORT é a do SSH (ela não é alterada). Escolha outra."
    [[ $WSS_PORT -ne 80 ]] || die "No WSS a porta 80 é reservada ao desafio ACME. Use outra (ex.: 443)."
  fi
  if ((want_ws && want_wss)) && [[ $WS_PORT == "$WSS_PORT" ]]; then die "WS e WSS não podem usar a mesma porta."; fi

  # ---- destino ----
  if [[ -n $A_TARGET ]]; then set_target "$A_TARGET"
  else
    [[ -n $TARGET_PORT ]] || TARGET_PORT=$ssh_port
    local t; ask t "Destino TCP (host:porta)" "$TARGET_HOST:$TARGET_PORT"; set_target "$t"
  fi
  case $TARGET_HOST in
    127.0.0.1|localhost) ;;
    *) ((ALLOW_REMOTE)) || die "Destino fora do loopback exige --allow-remote-target (evita virar proxy aberto)." ;;
  esac

  # ---- certificado (WSS) ----
  local need_cert=0
  if ((want_wss)); then
    if [[ -n $A_CERT || -n $A_KEY ]]; then
      [[ -n $A_CERT && -n $A_KEY ]] || die "Informe --cert e --key juntos."
      CERT_MODE=custom; CERT_FILE=$A_CERT; KEY_FILE=$A_KEY; ACME_METHOD=none; validate_custom_cert
    elif [[ $CERT_MODE == custom && $DOMAIN == "$prev_domain" ]]; then
      validate_custom_cert
    else
      [[ -n $A_EMAIL ]] && EMAIL=$A_EMAIL
      [[ -n $EMAIL ]] || ask EMAIL "E-mail para avisos do Let's Encrypt (opcional)" ""
      [[ -z $EMAIL ]] || valid_email "$EMAIL" || die "E-mail inválido."
      if [[ $CERT_MODE != letsencrypt || $DOMAIN != "$prev_domain" || -z $prev_wss ]]; then need_cert=1; fi
      [[ $DOMAIN == "$prev_domain" ]] || CERT_BY_US=0
      CERT_MODE=letsencrypt; ACME_METHOD=webroot
    fi
  fi
  if [[ -n $A_REPO ]]; then valid_repo "$A_REPO" || die "Repositório inválido (OWNER/REPO)."; UPDATE_REPO=$A_REPO; fi
  if [[ -n $A_MAXCONN ]]; then [[ $A_MAXCONN =~ ^[0-9]+$ ]] || die "--max-conn inválido."; MAX_CONN_PER_IP=$A_MAXCONN; fi

  # ---- verificações prévias (nada é interrompido) ----
  ((want_ws))  && preflight_port WS  "$WS_PORT"  "$prev_ws"  "$NGX_WS_EN"
  ((want_wss)) && preflight_port WSS "$WSS_PORT" "$prev_wss" "$NGX_WSS_EN"
  if [[ -n $A_BPORT ]]; then BACKEND_PORT=$A_BPORT; fi
  if [[ -z $BACKEND_PORT ]]; then
    BACKEND_PORT=10015
    while port_in_use "$BACKEND_PORT"; do BACKEND_PORT=$((BACKEND_PORT + 1)); ((BACKEND_PORT > 10200)) && die "Sem porta livre para o backend."; done
  elif port_in_use "$BACKEND_PORT" && ! systemctl is-active --quiet "$UNIT_NAME"; then
    die "Porta do backend $BACKEND_PORT ocupada."
  fi
  valid_port "$BACKEND_PORT" || die "Porta do backend inválida."
  tcp_check "$TARGET_HOST" "$TARGET_PORT" || die "Destino $TARGET_HOST:$TARGET_PORT não responde. Verifique o SSH antes de continuar."

  echo
  info "Resumo"
  row "Domínio" "${DOMAIN:-—}"
  row "WS"  "$([[ -n $WS_PORT ]] && echo "porta $WS_PORT" || echo "não configurado")"
  row "WSS" "$([[ -n $WSS_PORT ]] && echo "porta $WSS_PORT ($([[ $CERT_MODE == custom ]] && echo "certificado próprio" || echo "Let's Encrypt"))" || echo "não configurado")"
  row "Destino TCP" "$TARGET_HOST:$TARGET_PORT"; row "Backend" "127.0.0.1:$BACKEND_PORT"
  row "Porta SSH" "$ssh_port (não será alterada)"
  echo
  confirm "Prosseguir?" y || { info "Cancelado."; return 0; }

  # ---- execução ----
  snapshot "pre-$kind" || die "Sem backup, nada será alterado."
  local nginx_new=0
  if ! pkg_installed nginx; then NGINX_BY_US=1; nginx_new=1; fi
  apt_install nginx curl ca-certificates openssl iproute2 util-linux
  [[ -n $INSTALLED_AT ]] || INSTALLED_AT=$(date -u +%FT%TZ)
  save_conf
  if ((nginx_new)) && [[ -L /etc/nginx/sites-enabled/default ]]; then
    rm -f /etc/nginx/sites-enabled/default; DEFAULT_SITE_DISABLED=1; save_conf
    info "Site padrão do Nginx (instalado agora por este projeto) desabilitado; arquivo preservado em sites-available."
  fi
  getent passwd "$SVC_USER" >/dev/null || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$SVC_USER" \
    || die "Falha ao criar o usuário $SVC_USER"
  ok "Usuário de serviço '$SVC_USER' pronto (sem login, sem home)"
  RESTART=0; deploy_files; ok "Arquivos do projeto instalados"
  rm -f "$LEG_EN" "$LEG_AV"

  if ((want_wss && need_cert)); then obtain_cert; save_conf; fi
  ((want_ws))  && fw_open "$WS_PORT"  "WS"  || true
  ((want_wss)) && fw_open "$WSS_PORT" "WSS" || true
  save_conf

  local ws_state=keep wss_state=keep
  ((want_ws))  && [[ -z $prev_ws  ]] && ws_state=on
  ((want_wss)) && [[ -z $prev_wss ]] && wss_state=on
  local sv; sv=$(mktemp -d); save_sites "$sv"
  if ! apply_sites "$ws_state" "$wss_state"; then
    err "Nginx rejeitou a configuração. Revertendo vhosts do HANDSHAKE..."
    restore_sites "$sv"; ngx_reload >/dev/null 2>&1; rm -rf "$sv"
    die "Operação interrompida. Backup em $BACKUP_DIR."
  fi
  rm -rf "$sv"
  ok "Nginx configurado e recarregado"

  if any_enabled; then
    systemctl enable "$UNIT_NAME" >/dev/null 2>&1
    if ((RESTART)) || ! systemctl is-active --quiet "$UNIT_NAME"; then
      systemctl restart "$UNIT_NAME" || die "Falha ao iniciar o backend (journalctl -u dropnet-handshake)."
      sleep 1; ok "Backend iniciado"
    fi
  fi
  save_conf
  echo
  if ! any_enabled; then
    ok "Configuração salva. Nenhum modo está ativo no momento (use: handshake enable ws|wss)."; return 0
  fi
  if run_tests 0; then
    echo; ok "${C_BLD}DROPNET HANDSHAKE pronto e verificado.${C_RST}"
    [[ -L $NGX_WS_EN  ]] && info "Teste manual WS:  printf 'GET / HTTP/1.1\\r\\nHost: ${DOMAIN:-HOST}\\r\\nConnection: Upgrade\\r\\nUpgrade: websocket\\r\\n\\r\\n' | nc IP $WS_PORT"
    [[ -L $NGX_WSS_EN ]] && info "Teste manual WSS: openssl s_client -quiet -connect $DOMAIN:$WSS_PORT -servername $DOMAIN  (e cole a payload)"
    info "Painel: dp   |   Comandos: handshake status | logs | test | update | uninstall"
    return 0
  fi
  echo; err "Aplicado, mas os testes falharam — o serviço NÃO está pronto. Veja 'handshake logs erros'."
  return 1
}
cmd_install() { configure_flow install "$@"; }
cmd_config()  { configure_flow config "$@"; }

# ----------------------------- ativar / desativar ----------------------------
M_PORT=""; M_AV=""; M_EN=""; M_LABEL=""
mode_vars() {
  case ${1:-} in
    ws)  M_PORT=$WS_PORT;  M_AV=$NGX_WS_AV;  M_EN=$NGX_WS_EN;  M_LABEL=WS ;;
    wss) M_PORT=$WSS_PORT; M_AV=$NGX_WSS_AV; M_EN=$NGX_WSS_EN; M_LABEL=WSS ;;
    *) die "Informe o modo: ws ou wss." ;;
  esac
}
sync_backend() { # backend roda se (e somente se) algum modo estiver ativo
  if any_enabled; then
    systemctl enable "$UNIT_NAME" >/dev/null 2>&1
    systemctl is-active --quiet "$UNIT_NAME" || systemctl start "$UNIT_NAME" || return 1
  else
    systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1
  fi
  return 0
}
do_enable() { # do_enable ws|wss
  mode_vars "$1"
  [[ -n $M_PORT ]] || { err "$M_LABEL não está configurado (use: handshake config --mode $1)."; return 1; }
  if [[ $1 == wss && ! -r $CERT_FILE ]]; then err "Certificado TLS ausente ($CERT_FILE) — rode: handshake config --mode wss"; return 1; fi
  if port_in_use "$M_PORT" && [[ $(port_owner "$M_PORT") != nginx ]]; then
    err "Porta $M_PORT ocupada por '$(port_owner "$M_PORT")'. Nada foi alterado."; return 1
  fi
  local ws=keep wss=keep; if [[ $1 == ws ]]; then ws=on; else wss=on; fi
  if ! apply_sites "$ws" "$wss"; then
    rm -f "$M_EN"; ngx_reload >/dev/null 2>&1; err "Nginx rejeitou a configuração; $M_LABEL não foi ativado."; return 1
  fi
  ok "$M_LABEL habilitado no Nginx (porta $M_PORT)"
}
do_disable() {
  mode_vars "$1"
  [[ -n $M_PORT ]] || { err "$M_LABEL não está configurado."; return 1; }
  [[ -L $M_EN ]] || info "$M_LABEL já estava desativado."
  local ws=keep wss=keep; if [[ $1 == ws ]]; then ws=off; else wss=off; fi
  apply_sites "$ws" "$wss" || { err "Falha ao recarregar o Nginx."; return 1; }
  ok "$M_LABEL desativado (porta $M_PORT liberada; outros sites não foram afetados)"
}
cmd_enable() {
  need_root; lock; load_conf || die "Não instalado (use: handshake install)."
  do_enable "${1:-}" || exit 1
  sync_backend || die "Falha ao iniciar o backend."
  sleep 1
  run_tests 0 && ok "$M_LABEL ativo e verificado." || { err "$M_LABEL ativado, mas os testes falharam."; return 1; }
}
cmd_disable() {
  need_root; lock; load_conf || die "Não instalado."
  do_disable "${1:-}" || exit 1
  sync_backend
  if any_enabled; then ok "Backend continua ativo para o outro modo."; else ok "Nenhum modo ativo: backend parado e desabilitado."; fi
}
cmd_on() {
  need_root; lock; load_conf || die "Não instalado (use: handshake install)."
  [[ -n $WS_PORT || -n $WSS_PORT ]] || die "Nenhum modo configurado."
  local rc=0
  [[ -n $WS_PORT ]]  && { do_enable ws  || rc=1; }
  [[ -n $WSS_PORT ]] && { do_enable wss || rc=1; }
  sync_backend || die "Falha ao iniciar o backend."
  sleep 1
  run_tests 0 && ((rc == 0)) && ok "Serviço ativado e verificado." || { err "Ativação concluída com falhas."; return 1; }
}
cmd_off() {
  need_root; lock; load_conf || die "Não instalado."
  [[ -n $WS_PORT ]]  && do_disable ws
  [[ -n $WSS_PORT ]] && do_disable wss
  sync_backend
  ok "Serviço desativado. Reative com: handshake on"
}
cmd_restart() {
  need_root; lock; load_conf || die "Não instalado."
  any_enabled || die "Nenhum modo ativo (use: handshake enable ws|wss)."
  systemctl restart "$UNIT_NAME" || die "Falha ao reiniciar o backend."
  ngx_reload || die "Falha ao recarregar o Nginx."
  sleep 1
  run_tests 0 && ok "Reiniciado e verificado." || { err "Reiniciado, mas os testes falharam."; return 1; }
}

# ----------------------------- status / logs / versão -----------------------
mode_state() { # ws|wss (requer load_conf)
  local port link
  if [[ $1 == ws ]]; then port=$WS_PORT; link=$NGX_WS_EN; else port=$WSS_PORT; link=$NGX_WSS_EN; fi
  if [[ -z $port ]]; then echo "${C_DIM}não configurado${C_RST}"; return; fi
  if [[ -L $link ]]; then
    if systemctl is-active --quiet "$UNIT_NAME"; then echo "${C_GRN}ativo${C_RST} (porta $port)"
    else echo "${C_YEL}habilitado, backend parado${C_RST} (porta $port)"; fi
  else echo "desativado (porta $port)"; fi
}
cert_summary() {
  [[ -r $CERT_FILE ]] || { echo "${C_RED}ausente${C_RST} (${CERT_FILE:-não definido})"; return; }
  local end days issuer renew
  end=$(openssl x509 -in "$CERT_FILE" -noout -enddate 2>/dev/null | cut -d= -f2)
  days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
  issuer=$(openssl x509 -in "$CERT_FILE" -noout -issuer 2>/dev/null | grep -o 'O *= *[^,]*' | head -n1 | sed 's/O *= *//')
  if [[ $CERT_MODE == letsencrypt ]]; then
    if systemctl is-active --quiet certbot.timer; then renew="renovação automática ativa"; else renew="${C_YEL}timer de renovação inativo${C_RST}"; fi
  else renew="renovação manual (certificado próprio)"; fi
  local color=$C_GRN; ((days < 15)) && color=$C_YEL; ((days < 3)) && color=$C_RED
  echo "${color}válido por ${days} dia(s)${C_RST} (expira: ${end}; emissor: ${issuer:-?}; ${renew})"
}
cmd_status() {
  load_conf || die "DROPNET HANDSHAKE não está instalado (use: handshake install)."
  banner
  local st en ngx conns
  st=$(systemctl is-active "$UNIT_NAME" 2>/dev/null); en=$(systemctl is-enabled "$UNIT_NAME" 2>/dev/null)
  if [[ $st == active ]]; then st="${C_GRN}ativo${C_RST}"; else st="${C_RED}${st}${C_RST}"; fi
  row "Serviço (backend)" "$st (${en:-?})"
  row "WS" "$(mode_state ws)"
  row "WSS" "$(mode_state wss)"
  row "Domínio" "${DOMAIN:-—}"
  row "Destino TCP" "$TARGET_HOST:$TARGET_PORT $(tcp_check "$TARGET_HOST" "$TARGET_PORT" && echo "${C_GRN}(acessível)${C_RST}" || echo "${C_RED}(inacessível)${C_RST}")"
  conns=$(ss -H -tn state established "( sport = :$BACKEND_PORT )" 2>/dev/null | wc -l)
  row "Backend" "127.0.0.1:$BACKEND_PORT · conexões ativas: $conns"
  if systemctl is-active --quiet nginx; then ngx="${C_GRN}ativo${C_RST}"; else ngx="${C_RED}inativo${C_RST}"; fi
  if nginx -t >/dev/null 2>&1; then ngx+=" · config válida"; else ngx+=" · ${C_RED}config inválida${C_RST}"; fi
  row "Nginx" "$ngx"
  if [[ -n $WSS_PORT ]]; then row "Certificado TLS" "$(cert_summary)"; else row "Certificado TLS" "não aplicável (WSS não configurado)"; fi
  row "Repo de update" "${UPDATE_REPO:-não configurado}"
  echo
  printf '  %sÚltimas conexões%s\n' "$C_BLD" "$C_RST"
  journalctl -u "$UNIT_NAME" -n 300 --no-pager -o short-iso 2>/dev/null | grep -E 'conn (open|close)' | tail -n 5 | sed 's/^/    /'
  echo
  printf '  %sÚltimos erros%s\n' "$C_BLD" "$C_RST"
  local e
  e=$( { journalctl -u "$UNIT_NAME" -p warning -n 5 --no-pager -o short-iso 2>/dev/null | grep -v '^-- '
         tail -n 3 "$LOG_DIR/error.log" 2>/dev/null; } )
  if [[ -n $e ]]; then printf '%s\n' "$e" | sed 's/^/    /'; else echo "    (nenhum)"; fi
  echo
}
cmd_logs() {
  load_conf || die "Não instalado."
  local follow=0 n=50 what=backend
  while (($#)); do
    case $1 in
      -f) follow=1; shift ;;
      -n) need_val "$@"; [[ $2 =~ ^[0-9]+$ ]] || die "-n requer número."; n=$2; shift 2 ;;
      backend|nginx|erros) what=$1; shift ;;
      *) die "Uso: handshake logs [-f] [-n N] [backend|nginx|erros]" ;;
    esac
  done
  case $what in
    backend) if ((follow)); then journalctl -u "$UNIT_NAME" -f -n "$n" -o short-iso; else journalctl -u "$UNIT_NAME" -n "$n" --no-pager -o short-iso; fi ;;
    nginx)   if ((follow)); then tail -n "$n" -F "$LOG_DIR/access.log" "$LOG_DIR/error.log"; else tail -n "$n" "$LOG_DIR/access.log" "$LOG_DIR/error.log"; fi ;;
    erros)   journalctl -u "$UNIT_NAME" -p warning -n "$n" --no-pager -o short-iso; echo "--- nginx error.log ---"; tail -n "$n" "$LOG_DIR/error.log" 2>/dev/null ;;
  esac
}
cmd_test() {
  need_root
  local full=0; [[ ${1:-} == --full ]] && full=1
  banner; run_tests "$full"
}
cmd_version() {
  echo "$HS_NAME v$HS_VERSION"
  if load_conf; then
    [[ -f $APP_DIR/VERSION ]] && echo "componentes instalados: v$(cat "$APP_DIR/VERSION")"
    echo "repositório de update: ${UPDATE_REPO:-não configurado}"
  else echo "Handshake ainda não instalado (somente o gerenciador está presente)."; fi
}
cmd_set_repo() {
  need_root; lock; load_conf || die "Não instalado."
  [[ $# -eq 1 ]] && valid_repo "$1" || die "Uso: handshake set-repo OWNER/REPO"
  UPDATE_REPO=$1; save_conf; ok "Repositório de atualização: $UPDATE_REPO"
}

# ----------------------------- atualização ------------------------------------
gh_latest() { # imprime a tag da última release do repositório configurado
  [[ -n $UPDATE_REPO ]] || { err "Repositório não configurado. Use: handshake set-repo OWNER/REPO"; return 1; }
  local json tag
  json=$(curl -fsSL --proto '=https' --tlsv1.2 --max-time 20 -H 'Accept: application/vnd.github+json' \
         "https://api.github.com/repos/$UPDATE_REPO/releases/latest") || { err "Falha ao consultar o GitHub ($UPDATE_REPO)."; return 1; }
  tag=$(printf '%s' "$json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name",""))' 2>/dev/null)
  [[ $tag =~ ^v?[0-9]+(\.[0-9]+){1,3}$ ]] || { err "Tag de release inválida ou ausente: '${tag}'"; return 1; }
  printf '%s' "$tag"
}
version_gt() { [[ $1 != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" == "$1" ]]; }
cmd_check_update() {
  load_conf || die "Não instalado."
  local latest; latest=$(gh_latest) || exit 1
  if version_gt "${latest#v}" "$HS_VERSION"; then
    warn "Atualização disponível: v$HS_VERSION → v${latest#v}  (execute: sudo handshake update)"
  else ok "Você está na versão mais recente (v$HS_VERSION)."; fi
}
rollback_from() { # rollback_from SNAP_OWN
  local snap=$1
  warn "Restaurando versão anterior a partir de $snap ..."
  tar -xzpf "$snap" -C / || { err "Falha ao restaurar o backup! Restaure manualmente: tar -xzpf $snap -C /"; return 1; }
  systemctl daemon-reload
  ngx_reload || warn "Nginx não recarregou após a restauração — verifique 'nginx -t'."
  if any_enabled; then systemctl restart "$UNIT_NAME" || warn "Backend não reiniciou após a restauração."; fi
}
TMP_UPD=""
cmd_update() {
  need_root; lock
  [[ ${1:-} == --force ]] && FORCE=1
  load_conf || die "Não instalado."
  banner
  local latest new old=$HS_VERSION
  latest=$(gh_latest) || exit 1; new=${latest#v}
  if ! version_gt "$new" "$old" && ((!FORCE)); then ok "Já está na versão mais recente (v$old)."; return 0; fi
  info "Versão anterior: v$old  →  nova versão: v$new"

  local tmp base exp act newv; tmp=$(mktemp -d); TMP_UPD=$tmp
  trap '[[ -n ${TMP_UPD:-} ]] && rm -rf "$TMP_UPD"' EXIT
  base="https://github.com/$UPDATE_REPO/releases/download/$latest"
  curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 -o "$tmp/dropnet-handshake.sh" "$base/dropnet-handshake.sh" || die "Falha ao baixar o script da release."
  curl -fsSL --proto '=https' --tlsv1.2 --max-time 30 -o "$tmp/dropnet-handshake.sh.sha256" "$base/dropnet-handshake.sh.sha256" || die "Checksum (dropnet-handshake.sh.sha256) ausente na release — atualização abortada."
  exp=$(awk '{print $1; exit}' "$tmp/dropnet-handshake.sh.sha256"); act=$(sha256sum "$tmp/dropnet-handshake.sh" | awk '{print $1}')
  [[ ${#exp} -eq 64 && $exp == "$act" ]] || die "Integridade FALHOU (sha256 não confere). Nada foi alterado."
  ok "Integridade verificada (sha256)"
  bash -n "$tmp/dropnet-handshake.sh" || die "Script baixado possui erro de sintaxe. Nada foi alterado."
  grep -q 'DROPNET_HANDSHAKE_MARKER' "$tmp/dropnet-handshake.sh" || die "Arquivo não é um DROPNET HANDSHAKE válido."
  grep -q 'DROPNET_HANDSHAKE_U2004_MARKER' "$tmp/dropnet-handshake.sh" \
    || die "A release não é a edição Ubuntu 20.04 — abortado para não substituir a adaptação por uma versão incompatível."
  newv=$(grep -m1 '^HS_VERSION=' "$tmp/dropnet-handshake.sh" | cut -d'"' -f2)
  [[ $newv == "$new" ]] || die "Versão interna ($newv) difere da tag ($new). Abortado."

  snapshot "pre-update-v$old" || die "Sem backup, atualização abortada."
  local snap=$SNAP_OWN rc=0
  chmod 0755 "$tmp/dropnet-handshake.sh"
  bash "$tmp/dropnet-handshake.sh" _deploy || rc=$?
  if ((rc != 0 && rc != 10)); then
    err "Falha ao aplicar a nova versão."; rollback_from "$snap"; die "Versão restaurada: v$old"
  fi
  if ((rc == 10)) && systemctl is-active --quiet "$UNIT_NAME"; then
    info "Mudanças no backend/unit: reiniciando o serviço..."
    systemctl restart "$UNIT_NAME" || { err "Backend não reiniciou."; rollback_from "$snap"; die "Versão restaurada: v$old"; }
    sleep 1
  else info "Reinício do backend desnecessário."; fi

  if ! any_enabled; then info "Nenhum modo ativo: testes de conexão não aplicáveis."
  elif ! "$BIN_PATH" test >/dev/null 2>&1; then
    err "Testes pós-atualização falharam."; rollback_from "$snap"
    die "Versão restaurada: v$old (a v$new não foi mantida)."
  fi
  echo; ok "${C_BLD}Atualizado: v$old → v$new${C_RST} (domínio, portas, certificados e destino preservados)"
  info "Backup pré-atualização: $snap"
}
cmd_deploy() { # interno: chamado pelo script NOVO durante o update
  need_root; load_conf || die "Sem configuração."
  RESTART=0
  deploy_files
  apply_sites keep keep || exit 1
  ((RESTART)) && exit 10
  exit 0
}

# ----------------------------- desinstalação ----------------------------------
cmd_uninstall() {
  need_root; lock
  local purge_conf=0 purge_bk=0 rm_cert=0
  while (($#)); do
    case $1 in
      --yes|-y) ASSUME_YES=1 ;;
      --purge-config) purge_conf=1 ;;
      --purge-backups) purge_bk=1 ;;
      --remove-cert) rm_cert=1 ;;
      *) die "Opção desconhecida: $1" ;;
    esac; shift
  done
  banner
  load_conf || { warn "Configuração não encontrada; removerei apenas o que existir."; init_defaults; }
  info "Serão removidos SOMENTE componentes do DROPNET HANDSHAKE: serviço, vhosts no Nginx, regras de firewall criadas por ele, arquivos em $APP_DIR e os comandos handshake/dp."
  info "Não serão tocados: OpenSSH, sshd_config, sites de terceiros, certificados compartilhados."
  if ((!ASSUME_YES)); then confirm "Desinstalar o DROPNET HANDSHAKE?" n || { info "Cancelado."; return 0; }; fi
  snapshot "pre-uninstall" || warn "Não foi possível criar o backup final."

  systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1
  rm -f "$UNIT_FILE"; systemctl daemon-reload; ok "Serviço parado, desabilitado e removido"

  rm -f "$NGX_WS_EN" "$NGX_WSS_EN" "$NGX_ACME_EN" "$NGX_WS_AV" "$NGX_WSS_AV" "$NGX_ACME_AV" "$LEG_EN" "$LEG_AV"
  if [[ ${DEFAULT_SITE_DISABLED:-0} == 1 && -f /etc/nginx/sites-available/default && ! -e /etc/nginx/sites-enabled/default ]]; then
    ln -s /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default; info "Site padrão do Nginx restaurado"
  fi
  if command -v nginx >/dev/null 2>&1; then
    if systemctl is-active --quiet nginx; then ngx_reload && ok "Vhosts removidos; Nginx recarregado" || warn "Nginx não recarregou — verifique 'nginx -t'."
    else ok "Vhosts removidos"; fi
  fi

  fw_close_ours

  rm -f "$HOOK_FILE"
  if [[ ${CERT_BY_US:-0} == 1 && $CERT_MODE == letsencrypt && -n $DOMAIN ]]; then
    if grep -Rqs "live/$DOMAIN/" /etc/nginx 2>/dev/null; then
      info "Certificado de $DOMAIN é usado por outro site — mantido."
    elif ((rm_cert)) || { ((!ASSUME_YES)) && confirm "Remover o certificado Let's Encrypt de $DOMAIN (emitido por este projeto)?" n; }; then
      certbot delete --cert-name "$DOMAIN" --non-interactive >/dev/null 2>&1 && ok "Certificado de $DOMAIN removido" || warn "Não foi possível remover o certificado."
    else info "Certificado de $DOMAIN mantido."; fi
  fi

  if [[ ${NGINX_BY_US:-0} == 1 ]] && pkg_installed nginx; then
    local others; others=$(find /etc/nginx/sites-enabled /etc/nginx/conf.d -mindepth 1 \( -type f -o -type l \) 2>/dev/null | wc -l)
    if ((others > 0)); then info "Nginx mantido: existem outros sites/configurações dependendo dele."
    elif ((!ASSUME_YES)) && confirm "Remover o pacote nginx (instalado por este projeto e sem outros sites)?" n; then
      apt-get remove -y -qq nginx >/dev/null 2>&1 && ok "Pacote nginx removido" || warn "Falha ao remover o nginx."
    else info "Pacote nginx mantido."; fi
  fi
  if [[ ${CERTBOT_BY_US:-0} == 1 ]] && pkg_installed certbot; then
    if [[ -n $(ls -A /etc/letsencrypt/live 2>/dev/null | grep -v '^README$') ]]; then info "certbot mantido: há outros certificados."
    elif ((!ASSUME_YES)) && confirm "Remover o pacote certbot (instalado por este projeto)?" n; then
      apt-get remove -y -qq certbot >/dev/null 2>&1 && ok "Pacote certbot removido" || warn "Falha ao remover o certbot."
    else info "Pacote certbot mantido."; fi
  fi

  rm -f "$LOGROTATE_FILE"
  rm -rf "$APP_DIR" "$STATE_DIR"
  getent passwd "$SVC_USER" >/dev/null && userdel "$SVC_USER" 2>/dev/null
  ok "Arquivos de programa e usuário de serviço removidos"

  if ((purge_conf)) || { ((!ASSUME_YES)) && confirm "Excluir configurações ($CONF_DIR) e logs ($LOG_DIR)?" n; }; then
    rm -rf "$CONF_DIR" "$LOG_DIR"; ok "Configurações e logs excluídos"
  else info "Configurações ($CONF_DIR) e logs ($LOG_DIR) mantidos."; fi
  if ((purge_bk)) || { ((!ASSUME_YES)) && confirm "Excluir os backups em $BACKUP_DIR?" n; }; then
    rm -rf "$BACKUP_DIR"; ok "Backups excluídos"
  else info "Backups mantidos em $BACKUP_DIR."; fi

  rm -f "$BIN_PATH" "$DP_PATH"
  echo; ok "${C_BLD}DROPNET HANDSHAKE desinstalado.${C_RST}"
}

# ----------------------------- painel interativo (dp) -------------------------
panel_pause() { read -r -p "  Pressione Enter para voltar ao menu... " _ || true; }
panel_run() { # panel_run "título" comando args...   — executa de verdade e mostra o resultado
  local title=$1 rc; shift
  echo; printf '%s▶ %s%s\n\n' "$C_CYN" "$title" "$C_RST"
  "$@"; rc=$?
  echo
  if ((rc == 0)); then ok "Operação concluída."
  elif ((rc == 130)); then info "Interrompido pelo usuário."
  else err "A operação terminou com erro (código $rc)."; fi
  panel_pause
}
panel_need_installed() {
  is_installed && return 0
  echo; warn "DROPNET HANDSHAKE não está instalado. Use a opção 1 para instalar."
  panel_pause; return 1
}
panel_toggle() { # panel_toggle enable|disable ws|wss
  panel_need_installed || return 0
  load_conf
  local label=${2^^} verb port
  if [[ $2 == ws ]]; then port=$WS_PORT; else port=$WSS_PORT; fi
  if [[ $1 == enable ]]; then verb=Ativar; else verb=Desativar; fi
  if [[ -z $port ]]; then
    echo; warn "$label não está configurado neste servidor."
    if [[ $1 == enable ]] && confirm "Configurar $label agora?" y; then
      panel_run "Configurar e ativar $label" "$BIN_PATH" config --mode "$2"
    else panel_pause; fi
    return 0
  fi
  panel_run "$verb $label" "$BIN_PATH" "$1" "$2"
}
panel_header() {
  [[ -t 1 ]] && clear
  printf '\n%s%s ╔══════════════════════════════════════╗%s\n' "$C_BLD" "$C_CYN" "$C_RST"
  printf '%s%s ║        DROPNET  HANDSHAKE            ║%s\n' "$C_BLD" "$C_CYN" "$C_RST"
  printf '%s%s ╚══════════════════════════════════════╝%s\n' "$C_BLD" "$C_CYN" "$C_RST"
  printf '%s  v%s · WebSocket → TCP (SSH)%s\n\n' "$C_DIM" "$HS_VERSION" "$C_RST"
  if is_installed; then
    load_conf
    local st; if systemctl is-active --quiet "$UNIT_NAME"; then st="${C_GRN}ativo${C_RST}"; else st="${C_DIM}parado${C_RST}"; fi
    row "Backend" "$st"
    row "WS" "$(mode_state ws)"
    row "WSS" "$(mode_state wss)"
    row "Domínio" "${DOMAIN:-—}"
    row "Destino TCP" "$TARGET_HOST:$TARGET_PORT"
  else
    row "Estado" "${C_YEL}não instalado${C_RST} — use a opção 1"
  fi
  echo
}
panel_menu() {
  cat <<EOT
   1) Instalar Handshake
   2) Ativar WS
   3) Desativar WS
   4) Ativar WSS
   5) Desativar WSS
   6) Reiniciar serviços
   7) Status dos serviços
   8) Configurar domínio e portas
   9) Verificar conexão WebSocket
  10) Consultar logs
  11) Verificar atualizações
  12) Atualizar sistema
  13) Mostrar versão instalada
  14) Desinstalar Handshake
  15) Sair

EOT
}
cmd_panel() {
  [[ -t 0 && -t 1 ]] || die "O painel precisa de um terminal interativo."
  if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 && exec sudo "$BIN_PATH" panel
    die "Execute como root."
  fi
  trap 'printf "\n"' INT        # Ctrl+C interrompe o comando em andamento, mas não fecha o painel
  local opt sub
  while true; do
    panel_header; panel_menu
    read -r -p "  Escolha uma opção [1-15]: " opt || { (($? > 128)) && continue; break; }
    case ${opt// /} in
      1) panel_run "Instalar Handshake" "$BIN_PATH" install ;;
      2) panel_toggle enable ws ;;
      3) panel_toggle disable ws ;;
      4) panel_toggle enable wss ;;
      5) panel_toggle disable wss ;;
      6) panel_need_installed && panel_run "Reiniciar serviços" "$BIN_PATH" restart ;;
      7) panel_need_installed && panel_run "Status dos serviços" "$BIN_PATH" status ;;
      8) panel_need_installed || continue
         echo; printf '   1) Alterar domínio, portas e destino\n   2) Adicionar/reconfigurar modo WS\n   3) Adicionar/reconfigurar modo WSS\n   0) Voltar\n\n'
         read -r -p "  Escolha: " sub || continue
         case ${sub// /} in
           1) panel_run "Configurar domínio, portas e destino" "$BIN_PATH" config ;;
           2) panel_run "Configurar WS" "$BIN_PATH" config --mode ws ;;
           3) panel_run "Configurar WSS" "$BIN_PATH" config --mode wss ;;
         esac ;;
      9) panel_need_installed && panel_run "Verificar conexão WebSocket" "$BIN_PATH" test ;;
      10) panel_need_installed || continue
         echo; printf '   1) Backend (últimas 50 linhas)\n   2) Nginx (access/error)\n   3) Somente erros\n   4) Acompanhar backend ao vivo (Ctrl+C volta)\n   0) Voltar\n\n'
         read -r -p "  Escolha: " sub || continue
         case ${sub// /} in
           1) panel_run "Logs do backend" "$BIN_PATH" logs -n 50 backend ;;
           2) panel_run "Logs do Nginx" "$BIN_PATH" logs -n 50 nginx ;;
           3) panel_run "Erros recentes" "$BIN_PATH" logs -n 50 erros ;;
           4) panel_run "Logs ao vivo" "$BIN_PATH" logs -f ;;
         esac ;;
      11) panel_need_installed && panel_run "Verificar atualizações" "$BIN_PATH" check-update ;;
      12) panel_need_installed || continue
          if confirm "Atualizar o DROPNET HANDSHAKE agora?" y; then panel_run "Atualizar sistema" "$BIN_PATH" update; fi ;;
      13) panel_run "Versão instalada" "$BIN_PATH" version ;;
      14) panel_need_installed || continue
          panel_run "Desinstalar Handshake" "$BIN_PATH" uninstall
          if [[ ! -x $BIN_PATH ]]; then echo; info "Handshake removido. Saindo do painel."; break; fi ;;
      15|q|Q|sair) break ;;
      "") ;;
      *) echo; warn "Opção inválida: '$opt'"; sleep 1 ;;
    esac
  done
  echo; info "Até logo."
}

# ----------------------------- entrada ---------------------------------------
main() {
  local cmd=${1:-}
  if [[ -z $cmd ]]; then
    if [[ $SELF != "$BIN_PATH" ]]; then   # primeira execução a partir do arquivo baixado
      need_root; install_cli
      ok "Comandos 'handshake' e 'dp' instalados em /usr/local/sbin (nada mais foi alterado)."
      exec "$BIN_PATH" panel
    fi
    usage; exit 0
  fi
  shift
  case $cmd in
    install)       cmd_install "$@" ;;
    config)        cmd_config "$@" ;;
    enable)        cmd_enable "$@" ;;
    disable)       cmd_disable "$@" ;;
    on|start)      cmd_on ;;
    off|stop)      cmd_off ;;
    restart)       cmd_restart ;;
    status)        cmd_status ;;
    logs)          cmd_logs "$@" ;;
    test)          cmd_test "$@" ;;
    update)        cmd_update "$@" ;;
    check-update)  cmd_check_update ;;
    version|--version|-v) cmd_version ;;
    set-repo)      cmd_set_repo "$@" ;;
    uninstall)     cmd_uninstall "$@" ;;
    panel|dp)      cmd_panel ;;
    _deploy)       cmd_deploy ;;
    help|-h|--help) usage ;;
    *) err "Comando desconhecido: $cmd"; usage; exit 1 ;;
  esac
}
main "$@"
exit $?
