#!/usr/bin/env bash
# ============================================================
#  INSTALADOR OPENPROTO - Proxy aberto estilo DTProto Server
#  Portas 80/443, auth PAM/arquivo/URL, SlowDNS HC (flux-dnstt), menu `proto`
#  Sem token, sem licença, sem validação online.
#
#  Uso na VPS (Debian/Ubuntu, como root):
#    sudo bash install-openproto.sh
# ============================================================
set -euo pipefail

INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/openproto"
CONFIG_FILE="${CONFIG_DIR}/config.json"
STATS_FILE="${CONFIG_DIR}/stats.json"
DNS_IPTABLES_SCRIPT="${CONFIG_DIR}/dns-iptables.sh"
SERVICE_FILE="/etc/systemd/system/openproto.service"
DNS_SERVICE_FILE="/etc/systemd/system/openproto-dns.service"
DNS_BINARY="${INSTALL_DIR}/flux-dnstt"
FLUX_DNSTT_BASE="https://raw.githubusercontent.com/fluxvpnx/flux-protocol/refs/heads/main"
PAM_SERVICE_FILE="/etc/pam.d/openproto-server"
LEGACY_SERVICES=("proto-server.service" "dtproto.service" "proxydt.service" "proxy-443.service" "proxy-80.service" "openproto.service" "openproto-dns.service")

declare -A COLORS=([INFO]=$'\033[1;36m' [WARN]=$'\033[1;33m' [ERROR]=$'\033[1;31m'
        [SUCCESS]=$'\033[1;32m' [TITLE]=$'\033[1;34m' [PROMPT]=$'\033[1;33m' [RESET]=$'\033[0m')
print_message() {
  local type="$1"; shift; local prefix="[INFO]"
  case "$type" in SUCCESS) prefix="[OK]";; WARN) prefix="[AVISO]";; ERROR) prefix="[ERRO]";; PROMPT) prefix="[>]";; esac
  echo -e "${COLORS[$type]}${prefix} $*${COLORS[RESET]}" >&2
}

check_root() { [[ "${EUID}" -eq 0 ]] || { print_message "ERROR" "Execute como root (sudo)."; exit 1; }; }

ensure_dependencies() {
  print_message "INFO" "Instalando dependências do sistema e PAM..."
  export DEBIAN_FRONTEND=noninteractive
  if command -v apt-get >/dev/null 2>&1; then
    # Sem esconder a saída: se o apt falhar, o erro real aparece no terminal.
    apt-get update || { print_message "ERROR" "apt-get update falhou. Confira a conexão/DNS da VPS."; exit 1; }
    if ! apt-get install -y curl jq iptables python3 libpam0g libpam-modules openssl; then
      print_message "WARN" "Falha na instalação completa; tentando só o essencial (curl jq python3 libpam)..."
      apt-get install -y curl jq python3 libpam0g libpam-modules || \
        { print_message "ERROR" "Não foi possível instalar as dependências. Veja o erro do apt acima."; exit 1; }
    fi
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl jq iptables pam openssl >/dev/null
  else
    print_message "ERROR" "Distribuição não suportada (use Debian/Ubuntu)."; exit 1
  fi
  ldconfig 2>/dev/null || true
  command -v jq >/dev/null && command -v python3 >/dev/null || { print_message "ERROR" "jq/python3 indisponíveis."; exit 1; }
  if ! ldconfig -p 2>/dev/null | grep -q 'libpam\.so\.0'; then
    print_message "WARN" "libpam.so.0 não apareceu no cache; tentando localizar o arquivo..."
    if find /lib /usr/lib -name 'libpam.so.0*' 2>/dev/null | grep -q .; then
      ldconfig 2>/dev/null || true
    fi
    ldconfig -p 2>/dev/null | grep -q 'libpam\.so\.0' || \
      { print_message "ERROR" "libpam.so.0 não disponível. Rode manualmente: apt-get install -y libpam0g libpam-modules"; exit 1; }
  fi
  print_message "SUCCESS" "Dependências instaladas."
}

ensure_glibc() { getconf GNU_LIBC_VERSION >/dev/null 2>&1 || { print_message "ERROR" "Requer glibc (Alpine/musl não suportado)."; exit 1; }; }

cleanup_legacy_installations() {
  print_message "INFO" "Detectando e removendo versões anteriores (DTProto etc.)..."
  for svc in "${LEGACY_SERVICES[@]}"; do
    systemctl stop "${svc}" 2>/dev/null || true
    systemctl disable "${svc}" 2>/dev/null || true
    [[ -f "/etc/systemd/system/${svc}" ]] && rm -f "/etc/systemd/system/${svc}"
  done
  systemctl daemon-reload 2>/dev/null || true
  pkill -9 -f "proto-server" 2>/dev/null || true
  pkill -9 -f "proxy-server" 2>/dev/null || true
  pkill -9 -f "iodined" 2>/dev/null || true
  print_message "SUCCESS" "Limpeza prévia concluída."
}

configure_sysctl() {
  print_message "INFO" "Otimizando parâmetros de rede (sysctl, BBR, buffers)..."
  cat > /etc/sysctl.d/99-openproto.conf <<'EOF'
net.ipv4.ip_forward = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 33554432
net.core.wmem_default = 33554432
net.ipv4.tcp_rmem = 4096 87380 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.core.netdev_max_backlog = 100000
net.ipv4.tcp_fastopen = 3
EOF
  modprobe tcp_bbr 2>/dev/null || true
  sysctl --system >/dev/null 2>&1 || true
  print_message "SUCCESS" "Parâmetros sysctl otimizados."
}

setup_config() {
  mkdir -p "${CONFIG_DIR}"
  if [[ -f "${CONFIG_FILE}" ]]; then
    local tmp; tmp=$(mktemp)
    jq '.server.auth = {"system": true} | .server.tun.buffer_size = 65536 | .proxy.response = (.proxy.response // "DTunnel") | .dns = ((.dns // {}) + {engine: "hc", binary: "/usr/local/bin/flux-dnstt", privkey_file: (.dns.privkey_file // "/etc/openproto/dns.key"), pubkey_file: (.dns.pubkey_file // "/etc/openproto/dns.pub"), mtu: (if ((.dns.mtu // 1232) | tonumber) > 1232 then 1232 else ((.dns.mtu // 1232) | tonumber) end), ssh_port: (.dns.ssh_port // 22), nat_redirect: (.dns.nat_redirect // true)})' \
      "${CONFIG_FILE}" > "${tmp}" && mv "${tmp}" "${CONFIG_FILE}"
    print_message "SUCCESS" "Config existente mantida (auth PAM + buffers otimizados)."
    return 0
  fi
  print_message "INFO" "Criando configuração padrão em ${CONFIG_FILE}..."
  cat > "${CONFIG_FILE}" <<EOF
{
  "server": {
    "virtual_subnet_cidr": "10.10.0.0/16",
    "stats_file": "${STATS_FILE}",
    "ssh_port": 22,
    "auth": { "system": true },
    "tun": { "name": "tun0", "buffer_size": 65536 }
  },
  "proxy": {
    "enabled": true,
    "response": "DTunnel",
    "listen": [
      { "host": "0.0.0.0", "port": 443, "ssl": true, "ssh_port": 22, "buffer_size": 32000 },
      { "host": "0.0.0.0", "port": 80, "ssl": false, "ssh_port": 22, "buffer_size": 32000 }
    ]
  },
  "dns": { "enabled": false, "engine": "hc", "binary": "/usr/local/bin/flux-dnstt", "listen": ":5300", "domain": "", "ns": "", "mtu": 1232, "ssh_port": 22, "ssh_only": false, "privkey_file": "/etc/openproto/dns.key", "pubkey_file": "/etc/openproto/dns.pub", "nat_redirect": true }
}
EOF
  print_message "SUCCESS" "Configuração criada."
}

install_pam_service() {
  print_message "INFO" "Configurando serviço PAM em ${PAM_SERVICE_FILE}..."
  cat > "${PAM_SERVICE_FILE}" <<'EOF'
auth required pam_unix.so nodelay
account required pam_unix.so
EOF
  chmod 0644 "${PAM_SERVICE_FILE}"
  print_message "SUCCESS" "Serviço PAM configurado."
}

install_dns_iptables_script() {
  mkdir -p "${CONFIG_DIR}"
  cat > "${DNS_IPTABLES_SCRIPT}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
CONFIG_FILE="${CONFIG_FILE:-/etc/openproto/config.json}"
COMMENT_TAG="openproto-slowdns"
clear_rules_with() {
  local bin="$1"; command -v "${bin}" >/dev/null 2>&1 || return 0
  local numbers num
  numbers=$("${bin}" -t nat -L PREROUTING --line-numbers -n 2>/dev/null | awk -v tag="${COMMENT_TAG}" 'index($0, tag) > 0 { print $1 }' | sort -rn || true)
  while IFS= read -r num; do [[ -n "${num}" ]] || continue
    "${bin}" -t nat -D PREROUTING "${num}" 2>/dev/null || true; done <<< "${numbers}"
}
clear_rules() { clear_rules_with iptables; clear_rules_with ip6tables; }
sync_rules() {
  clear_rules
  [[ -f "${CONFIG_FILE}" ]] || return 0
  command -v jq >/dev/null 2>&1 || return 0
  command -v iptables >/dev/null 2>&1 || return 0
  local enabled redirect raw_port port
  enabled=$(jq -r '.dns.enabled // false' "${CONFIG_FILE}" 2>/dev/null || echo "false")
  [[ "${enabled}" == "true" ]] || return 0
  redirect=$(jq -r 'if .dns.nat_redirect == null then true else .dns.nat_redirect end' "${CONFIG_FILE}" 2>/dev/null || echo "true")
  [[ "${redirect}" == "true" ]] || return 0
  raw_port=$(jq -r '.dns.listen // ":53" | tostring | split(":") | last' "${CONFIG_FILE}" 2>/dev/null || echo "53")
  [[ "${raw_port}" =~ ^[0-9]+$ ]] || return 0
  (( ${#raw_port} <= 5 )) || return 0
  port=$((10#${raw_port}))
  (( port >= 1 && port <= 65535 && port != 53 )) || return 0
  iptables -t nat -A PREROUTING -p udp --dport 53 -m comment --comment "${COMMENT_TAG}" -j REDIRECT --to-ports "${port}"
  if command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -L PREROUTING >/dev/null 2>&1; then
    ip6tables -t nat -A PREROUTING -p udp --dport 53 -m comment --comment "${COMMENT_TAG}" -j REDIRECT --to-ports "${port}" 2>/dev/null || true
  fi
}
case "${1:-}" in
  sync) sync_rules ;;
  clear) clear_rules ;;
  *) echo "Usage: $0 {sync|clear}" >&2; exit 1 ;;
esac
EOF
  chmod 0755 "${DNS_IPTABLES_SCRIPT}"
}

# O instalador copia os arquivos que estiverem ao lado dele; se não estiverem,
# baixa do repositório aberto (ajuste OPENPROTO_REPO_URL se for publicar o seu fork).
OPENPROTO_REPO_URL="${OPENPROTO_REPO_URL:-}"
find_asset() { # find_asset <nome> <destino>
  local name="$1" dest="$2" here=""
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "${here}/${name}" ]]; then cp "${here}/${name}" "${dest}"; return 0; fi
  if [[ -n "${OPENPROTO_REPO_URL}" ]]; then
    curl -fsSL -o "${dest}" "${OPENPROTO_REPO_URL}/${name}" && return 0
  fi
  print_message "ERROR" "Arquivo '${name}' não encontrado ao lado do instalador."
  print_message "ERROR" "Envie install-openproto.sh JUNTO de openproto-server.py e openproto para a VPS."
  exit 1
}

install_binary() {
  cleanup_legacy_installations
  find_asset "openproto-server.py" "${INSTALL_DIR}/openproto-server"
  chmod 0755 "${INSTALL_DIR}/openproto-server"
  head -n1 "${INSTALL_DIR}/openproto-server" | grep -q python3 || \
    sed -i '1i#!/usr/bin/env python3' "${INSTALL_DIR}/openproto-server"
  "${INSTALL_DIR}/openproto-server" --version >/dev/null

  find_asset "openproto" "${INSTALL_DIR}/openproto"
  chmod 0755 "${INSTALL_DIR}/openproto"

  # Motor SlowDNS HC (flux-dnstt): substitui o iodine ("slow puro").
  local here_dns; here_dns="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "${here_dns}/flux-dnstt" ]]; then
    cp "${here_dns}/flux-dnstt" "${DNS_BINARY}"
  else
    local arch; arch="$(uname -m)"
    case "${arch}" in
      x86_64|amd64) arch="x86_64" ;;
      aarch64|arm64) arch="arm64" ;;
      *) print_message "ERROR" "Arquitetura nao suportada para o flux-dnstt: ${arch}"; exit 1 ;;
    esac
    print_message "INFO" "Baixando motor SlowDNS HC (flux-dnstt ${arch})..."
    curl -fsSL -o "${DNS_BINARY}" "${FLUX_DNSTT_BASE}/flux-dnstt-${arch}" || { print_message "ERROR" "Falha ao baixar o flux-dnstt. Verifique a internet da VPS."; exit 1; }
  fi
  chmod 0755 "${DNS_BINARY}"
  "${DNS_BINARY}" --version >/dev/null || { print_message "ERROR" "flux-dnstt instalado nao executa nesta VPS."; exit 1; }
  print_message "SUCCESS" "Motor SlowDNS HC instalado: ${DNS_BINARY} ($("${DNS_BINARY}" --version 2>/dev/null | head -n1))."

  install_dns_iptables_script

  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=OpenProto Server (proxy aberto, sem token)
After=network.target

[Service]
Type=simple
ExecStartPre=${DNS_IPTABLES_SCRIPT} sync
ExecStart=${INSTALL_DIR}/openproto-server --config ${CONFIG_FILE}
ExecStopPost=${DNS_IPTABLES_SCRIPT} clear
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

  cat > "${DNS_SERVICE_FILE}" <<'EOF'
[Unit]
Description=OpenProto SlowDNS HC (flux-dnstt)
After=network.target

[Service]
Type=simple
ExecStart=/bin/bash -c 'DOMAIN=$(jq -r ".dns.domain // empty" /etc/openproto/config.json); PORT=$(jq -r ".dns.listen // \":5300\"" /etc/openproto/config.json); MTU=$(jq -r ".dns.mtu // 1232" /etc/openproto/config.json); SSH=$(jq -r ".dns.ssh_port // 22" /etc/openproto/config.json); [[ -n "$DOMAIN" ]] && exec /usr/local/bin/flux-dnstt -udp "$PORT" -privkey-file /etc/openproto/dns.key -pubkey-file /etc/openproto/dns.pub -record-type hc -mtu "$MTU" -upstream "127.0.0.1:$SSH" "$DOMAIN" || exec sleep infinity'
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  print_message "SUCCESS" "Serviço openproto.service configurado."
  if systemctl start openproto.service; then
    systemctl enable openproto.service >/dev/null 2>&1 || true
    print_message "SUCCESS" "Serviço openproto.service iniciado (portas 80/443)."
  else
    print_message "WARN" "O serviço não iniciou. Rode openproto ou cheque: journalctl -u openproto.service -e"
  fi
  if [[ "$(jq -r '.dns.enabled // false' "${CONFIG_FILE}" 2>/dev/null)" == "true" ]]; then
    systemctl enable openproto-dns.service >/dev/null 2>&1 || true
    systemctl restart openproto-dns.service 2>/dev/null && print_message "SUCCESS" "SlowDNS HC (openproto-dns.service) iniciado." || print_message "WARN" "SlowDNS HC nao subiu. Cheque: journalctl -u openproto-dns.service -e"
  fi
  echo "1.0.0" > "${CONFIG_DIR}/VERSION"
}

main() {
  clear 2>/dev/null || true
  local title="OPENPROTO SERVER"
  local subtitle="instalador  •  proxy aberto, sem token"
  local w=58 i
  echo ""
  printf "  ${COLORS[TITLE]}"; for ((i=0;i<w+2;i++)); do printf "═"; done; printf "${COLORS[RESET]}\n"
  printf "  ${COLORS[TITLE]}║${COLORS[RESET]} %-58s ${COLORS[TITLE]}║${COLORS[RESET]}\n" "$title"
  printf "  ${COLORS[TITLE]}║${COLORS[RESET]} %-58s ${COLORS[TITLE]}║${COLORS[RESET]}\n" "$subtitle"
  printf "  ${COLORS[TITLE]}"; for ((i=0;i<w+2;i++)); do printf "═"; done; printf "${COLORS[RESET]}\n"
  echo ""

  check_root
  ensure_dependencies
  ensure_glibc
  configure_sysctl
  setup_config
  install_pam_service
  install_binary

  echo ""
  print_message "SUCCESS" "Instalação concluída! Gerencie com o comando: openproto"
  print_message "INFO" "Crie usuários Linux para o modo PAM: menu Usuários (04) ou: useradd -m -s /usr/sbin/nologin <user> && passwd <user>"
  print_message "INFO" "SlowDNS HC: menu 08 (precisa de subdominio delegado no seu DNS; iodine removido)."
}
main "$@"
