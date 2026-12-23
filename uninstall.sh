#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="/usr/local/lib/ssh-security-email-alert"
CONFIG_DIR="/etc/ssh-security-email-alert"
CONFIG_FILE="$CONFIG_DIR/config.ini"

ACTION_FILE="/etc/fail2ban/action.d/ssh-security-email-alert.conf"
JAIL_FILE="/etc/fail2ban/jail.d/99-ssh-security-email-alert.local"

PAM_HOOK="/usr/local/sbin/ssh-security-login-hook"
PAM_FILE="/etc/pam.d/sshd"
PAM_COMMENT="# SSH Security Email Alert - successful login hook"
PAM_LINE="session optional pam_exec.so quiet /usr/local/sbin/ssh-security-login-hook"

PURGE_CONFIG=false
NO_RELOAD=false

usage() {
  cat <<'EOF'
Uso:
  sudo ./uninstall.sh [opções]

Opções:
  --purge-config  Exclui também config.ini com token e credenciais.
  --no-reload     Não valida nem recarrega os serviços.
  -h, --help      Exibe esta ajuda.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge-config)
      PURGE_CONFIG=true
      shift
      ;;
    --no-reload)
      NO_RELOAD=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Opção desconhecida: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ${EUID} -ne 0 ]]; then
  echo "Execute como root: sudo $0" >&2
  exit 1
fi

if [[ -f "$PAM_FILE" ]] \
    && { grep -Fqx "$PAM_LINE" "$PAM_FILE" \
      || grep -Fqx "$PAM_COMMENT" "$PAM_FILE"; }; then
  backup_file="${PAM_FILE}.bak.uninstall.$(date +%Y%m%d%H%M%S)"
  temporary_file="$(mktemp)"

  cp -a "$PAM_FILE" "$backup_file"

  grep -Fvx \
    -e "$PAM_COMMENT" \
    -e "$PAM_LINE" \
    "$PAM_FILE" > "$temporary_file" || true

  chown --reference="$PAM_FILE" "$temporary_file"
  chmod --reference="$PAM_FILE" "$temporary_file"
  mv -f "$temporary_file" "$PAM_FILE"

  echo "Hook PAM removido. Backup: $backup_file"
fi

rm -f \
  "$ACTION_FILE" \
  "$JAIL_FILE" \
  "$PAM_HOOK"

rm -rf "$TARGET_DIR"

if "$PURGE_CONFIG"; then
  rm -f "$CONFIG_FILE"
  rmdir "$CONFIG_DIR" 2>/dev/null || true
else
  if [[ -f "$CONFIG_FILE" ]]; then
    echo "Configuração preservada: $CONFIG_FILE"
  fi
fi

if ! "$NO_RELOAD"; then
  if command -v sshd >/dev/null 2>&1; then
    sshd -t
  fi

  if command -v fail2ban-client >/dev/null 2>&1; then
    fail2ban-client -t
    systemctl reload fail2ban
  fi

  if systemctl list-unit-files ssh.service >/dev/null 2>&1; then
    systemctl reload ssh
  elif systemctl list-unit-files sshd.service >/dev/null 2>&1; then
    systemctl reload sshd
  fi
fi

echo "Desinstalação concluída."
