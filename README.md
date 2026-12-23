# SSH Security Email Alert

Automação genérica para Linux com dois tipos de alerta:

1. IP bloqueado pelo Fail2Ban.
2. Login SSH concluído com sucesso.

A geolocalização usa IP2Location. O token é transmitido exclusivamente por:

```http
Authorization: Bearer <token>
```

## Requisitos

- Linux com systemd;
- Python 3;
- OpenSSH com PAM;
- Fail2Ban para os alertas de bloqueio;
- credenciais SMTP;
- token da IP2Location.

## Instalação

```bash
unzip ssh-security-email-alert.zip
cd ssh-security-email-alert
chmod +x install.sh uninstall.sh ssh-security-login-hook
sudo ./install.sh
```

Edite:

```bash
sudo nano /etc/ssh-security-email-alert/config.ini
```

O arquivo possui permissão `0600`.

## Instalação parcial

Somente login SSH:

```bash
sudo ./install.sh --skip-fail2ban
```

Somente Fail2Ban:

```bash
sudo ./install.sh --skip-pam
```

## Fail2Ban

O pacote instala:

```text
/etc/fail2ban/action.d/ssh-security-email-alert.conf
/etc/fail2ban/jail.d/99-ssh-security-email-alert.local
```

A configuração usa:

```ini
[sshd]
action = %(action_)s
         ssh-security-email-alert[name=sshd]
```

Revise esse arquivo caso sua jail já possua actions personalizadas.

Verificação:

```bash
sudo fail2ban-client -t
sudo fail2ban-client get sshd actions
```

## Login SSH

O hook é instalado em:

```text
/usr/local/sbin/ssh-security-login-hook
```

E adicionado ao PAM:

```text
session optional pam_exec.so quiet /usr/local/sbin/ssh-security-login-hook
```

O uso de `optional` evita que uma falha no alerta bloqueie o login.

Mantenha a sessão SSH atual aberta durante o primeiro teste e conecte-se por
uma segunda sessão.

## Localizações permitidas

Formato:

```ini
allowed_locations =
    BR|Paraná|Curitiba
    BR|Paraná|*
```

A comparação ignora maiúsculas, minúsculas e acentos. `*` funciona como
curinga.

A geolocalização por IP é aproximada. Uma cidade divergente deve gerar
investigação, não bloqueio automático.

## Teste manual

Login SSH:

```bash
sudo /usr/bin/python3 \
  /usr/local/lib/ssh-security-email-alert/ssh_security_email_alert.py \
  --event-type ssh-login \
  --ip SEU_IP_PUBLICO \
  --username SEU_USUARIO
```

Banimento:

```bash
sudo /usr/bin/python3 \
  /usr/local/lib/ssh-security-email-alert/ssh_security_email_alert.py \
  --event-type ban \
  --ip SEU_IP_PUBLICO \
  --jail sshd \
  --failures 5
```

## Logs

```bash
sudo journalctl --since "30 minutes ago" \
  | grep ssh-security-email-alert
```

## Desinstalação

Preservando a configuração:

```bash
sudo ./uninstall.sh
```

Removendo também token e credenciais:

```bash
sudo ./uninstall.sh --purge-config
```
