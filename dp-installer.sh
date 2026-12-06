#!/usr/bin/env bash
# DP PANEL - instalador leve para Debian/Ubuntu
set -Eeuo pipefail

APP_DIR="/opt/dp-panel"
BIN="/usr/local/bin/dp"
CONFIG_DIR="/etc/dp-panel"
LOG_FILE="/var/log/dp-panel-install.log"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Execute como root: sudo bash dp-installer.sh"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

log() { printf '[DP] %s\n' "$*" | tee -a "$LOG_FILE"; }
die() { echo "[ERRO] $*" >&2; exit 1; }

. /etc/os-release
case "${ID:-}" in
  debian|ubuntu) ;;
  *) die "Sistema não suportado automaticamente. Use Debian ou Ubuntu." ;;
esac

mkdir -p "$APP_DIR" "$CONFIG_DIR/protocols" "$CONFIG_DIR/services"
touch "$LOG_FILE"

log "Atualizando lista de pacotes..."
apt-get update -y

log "Instalando somente dependências essenciais..."
apt-get install -y --no-install-recommends \
  bash coreutils procps iproute2 curl ca-certificates

cat > "$APP_DIR/dp" <<'DP_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

CONFIG_DIR="/etc/dp-panel"
VERSION="1.0.0"

green='\033[1;32m'
cyan='\033[1;36m'
yellow='\033[1;33m'
red='\033[1;31m'
reset='\033[0m'

pause() { read -r -p "Pressione ENTER para continuar..." _; }
line() { printf '%s\n' "----------------------------------------------"; }

header() {
  clear 2>/dev/null || true
  echo -e "${green}          DP PANEL  |  v${VERSION}${reset}"
  echo -e "${cyan}     Gerenciamento leve de conexões${reset}"
  line
}

service_state() {
  local unit="$1"
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files "${unit}.service" --no-legend 2>/dev/null | grep -q .; then
    if systemctl is-active --quiet "$unit"; then
      printf "${green}ATIVO${reset}"
    else
      printf "${red}PARADO${reset}"
    fi
  else
    printf "${yellow}NÃO INSTALADO${reset}"
  fi
}

system_info() {
  echo -e "${cyan}Sistema:${reset} $(. /etc/os-release; echo "${PRETTY_NAME:-Linux}")"
  echo -e "${cyan}Host:${reset} $(hostname)"
  echo -e "${cyan}Uptime:${reset} $(uptime -p 2>/dev/null || uptime)"
  echo -e "${cyan}Memória:${reset}"
  free -h 2>/dev/null | awk 'NR==2 {print "  Usada: "$3" / "$2}'
  echo -e "${cyan}Disco raiz:${reset} $(df -h / | awk 'NR==2 {print $3" usados de "$2" ("$5")"}')"
  echo
}

services_menu() {
  header
  echo "SERVIÇOS DETECTADOS"
  line
  for s in ssh dropbear nginx haproxy xray sing-box; do
    printf "%-12s " "$s"
    service_state "$s"
    echo
  done
  echo
  echo "Protocolos previstos para integração:"
  echo " SSH | WebSocket (WS) | WebSocket TLS (WSS)"
  echo " HTTP Upgrade | TCP | TLS"
  echo
  echo "As opções acima são compatibilidades de arquitetura."
  echo "Um protocolo só funciona quando seu serviço/engine estiver instalado"
  echo "e configurado com upstream, porta e autenticação."
  pause
}

users_menu() {
  while true; do
    header
    echo "GERENCIAMENTO DE CONTAS LINUX/SSH"
    line
    echo "[1] Criar usuário"
    echo "[2] Listar usuários comuns"
    echo "[3] Excluir usuário"
    echo "[0] Voltar"
    read -r -p "Opção: " op
    case "$op" in
      1)
        read -r -p "Nome do usuário: " username
        [[ "$username" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || {
          echo -e "${red}Nome inválido.${reset}"; pause; continue;
        }
        if id "$username" >/dev/null 2>&1; then
          echo "Esse usuário já existe."
        else
          useradd -m -s /bin/bash "$username"
          echo "Defina a senha para $username:"
          passwd "$username"
          echo "Conta criada. Limite de sessões SSH depende da configuração do serviço SSH."
        fi
        pause
        ;;
      2)
        awk -F: '$3 >= 1000 && $1 != "nobody" {print $1}' /etc/passwd
        pause
        ;;
      3)
        read -r -p "Usuário a excluir: " username
        [[ "$username" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || {
          echo "Nome inválido."; pause; continue;
        }
        if ! id "$username" >/dev/null 2>&1; then
          echo "Usuário não encontrado."
        elif [[ "$username" == "root" || "$(id -u "$username")" -lt 1000 ]]; then
          echo "Por segurança, contas de sistema não podem ser excluídas por este painel."
        else
          read -r -p "Confirma excluir $username e sua pasta pessoal? (s/N): " confirm
          if [[ "$confirm" =~ ^[sS]$ ]]; then
            userdel -r "$username"
            echo "Usuário removido."
          else
            echo "Cancelado."
          fi
        fi
        pause
        ;;
      0) return ;;
      *) echo "Opção inválida."; sleep 1 ;;
    esac
  done
}

ports_menu() {
  header
  echo "PORTAS EM ESCUTA"
  line
  if command -v ss >/dev/null 2>&1; then
    ss -tuln
  else
    echo "Comando ss não encontrado (iproute2)."
  fi
  pause
}

main() {
  while true; do
    header
    system_info
    echo "[1] Status dos serviços e protocolos"
    echo "[2] Gerenciar usuários SSH"
    echo "[3] Ver portas em escuta"
    echo "[4] Abrir diretório de configurações"
    echo "[0] Sair"
    line
    read -r -p "DP > " op
    case "$op" in
      1) services_menu ;;
      2) users_menu ;;
      3) ports_menu ;;
      4) echo "$CONFIG_DIR"; ls -la "$CONFIG_DIR"; pause ;;
      0) exit 0 ;;
      *) echo "Opção inválida."; sleep 1 ;;
    esac
  done
}

main
DP_EOF

chmod 0755 "$APP_DIR/dp"
ln -sfn "$APP_DIR/dp" "$BIN"

cat > "$CONFIG_DIR/README.txt" <<'DOC_EOF'
DP PANEL - CONFIGURAÇÕES

protocols/
  Arquivos de configuração por protocolo.

services/
  Arquivos auxiliares para integrações de serviços.

O painel detecta serviços instalados e apresenta o estado deles.
Ele não instala nem configura automaticamente um proxy WebSocket,
WSS, HTTP Upgrade ou túnel multiprotocolo. Para ativar esses recursos
é necessário definir o engine, portas, upstream e autenticação.
DOC_EOF

log "Instalação concluída."
echo
echo "DP PANEL instalado."
echo "Execute: dp"
