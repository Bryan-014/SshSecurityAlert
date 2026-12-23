#!/usr/bin/env bash
set -euo pipefail

SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

TARGET_DIR="/usr/local/lib/ssh-security-email-alert"
CONFIG_DIR="/etc/ssh-security-email-alert"
CONFIG_FILE="$CONFIG_DIR/config.ini"

ACTION_FILE="/etc/fail2ban/action.d/ssh-security-email-alert.conf"
JAIL_FILE="/etc/fail2ban/jail.d/99-ssh-security-email-alert.local"

PAM_HOOK="/usr/local/sbin/ssh-security-login-hook"
PAM_FILE="/etc/pam.d/sshd"
PAM_COMMENT="# SSH Security Email Alert - successful login hook"
PAM_LINE="session optional pam_exec.so quiet /usr/local/sbin/ssh-security-login-hook"

ENABLE_FAIL2BAN=true
ENABLE_PAM=true

usage() {
  cat <<'EOF'
Uso:
  sudo ./install.sh [opções]

Opções:
  --skip-fail2ban  Não instala a action e a configuração da jail.
  --skip-pam       Não instala o hook de login SSH.
  -h, --help       Exibe esta ajuda.

O instalador preserva config.ini caso ele já exista.
EOF
}

fail() {
  printf 'ERRO: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-fail2ban)
      ENABLE_FAIL2BAN=false
      shift
      ;;
    --skip-pam)
      ENABLE_PAM=false
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "Opção desconhecida: $1"
      ;;
  esac
done

if [[ ${EUID} -ne 0 ]]; then
  fail "Execute como root: sudo $0"
fi

required_files=(
  "ssh_security_email_alert.py"
  "config.ini.example"
  "ssh-security-login-hook"
)

if "$ENABLE_FAIL2BAN"; then
  required_files+=(
    "ssh-security-email-alert.conf"
    "99-ssh-security-email-alert.local.example"
  )
fi

for file_name in "${required_files[@]}"; do
  [[ -f "$SOURCE_DIR/$file_name" ]] \
    || fail "Arquivo obrigatório ausente: $SOURCE_DIR/$file_name"
done

for command_name in python3 systemd-run; do
  command -v "$command_name" >/dev/null 2>&1 \
    || fail "Dependência ausente: $command_name"
done

install -d -o root -g root -m 0755 "$TARGET_DIR"
install -d -o root -g root -m 0755 "$CONFIG_DIR"

install -o root -g root -m 0755 \
  "$SOURCE_DIR/ssh_security_email_alert.py" \
  "$TARGET_DIR/ssh_security_email_alert.py"

install -o root -g root -m 0755 \
  "$SOURCE_DIR/ssh-security-login-hook" \
  "$PAM_HOOK"

if [[ ! -e "$CONFIG_FILE" ]]; then
  install -o root -g root -m 0600 \
    "$SOURCE_DIR/config.ini.example" \
    "$CONFIG_FILE"

  echo "Configuração criada: $CONFIG_FILE"
else
  echo "Configuração preservada: $CONFIG_FILE"
fi

python3 -m py_compile "$TARGET_DIR/ssh_security_email_alert.py"

if "$ENABLE_FAIL2BAN"; then
  command -v fail2ban-client >/dev/null 2>&1 \
    || fail "Fail2Ban não encontrado."

  install -o root -g root -m 0644 \
    "$SOURCE_DIR/ssh-security-email-alert.conf" \
    "$ACTION_FILE"

  if [[ ! -e "$JAIL_FILE" ]]; then
    install -o root -g root -m 0644 \
      "$SOURCE_DIR/99-ssh-security-email-alert.local.example" \
      "$JAIL_FILE"
  else
    echo "Configuração da jail preservada: $JAIL_FILE"
  fi
fi

if "$ENABLE_PAM"; then
  [[ -f "$PAM_FILE" ]] \
    || fail "Arquivo PAM do SSH não encontrado: $PAM_FILE"

  if ! grep -Fqx "$PAM_LINE" "$PAM_FILE"; then
    backup_file="${PAM_FILE}.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "$PAM_FILE" "$backup_file"

    {
      echo
      echo "$PAM_COMMENT"
      echo "$PAM_LINE"
    } >> "$PAM_FILE"

    echo "Hook PAM instalado. Backup: $backup_file"
  else
    echo "Hook PAM já estava instalado."
  fi

  if command -v sshd >/dev/null 2>&1; then
    sshd -t

    if ! sshd -T 2>/dev/null | grep -qi '^usepam yes$'; then
      echo "AVISO: o sshd não está com UsePAM yes." >&2
    fi
  fi
fi

if "$ENABLE_FAIL2BAN"; then
  fail2ban-client -t
  systemctl reload fail2ban
fi

echo
echo "Instalação concluída."
echo "Edite: $CONFIG_FILE"
echo
echo "Durante o teste do PAM, mantenha a sessão SSH atual aberta."
