#!/usr/bin/env python3
"""Alertas por e-mail para bloqueios do Fail2Ban e logins SSH bem-sucedidos.

A geolocalização usa a API IP2Location com o token exclusivamente no header
Authorization: Bearer. A URL contém somente o IP e o formato da resposta.

O script utiliza apenas a biblioteca padrão do Python.
"""

from __future__ import annotations

import argparse
import configparser
import html
import ipaddress
import json
import logging
import smtplib
import ssl
import sys
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage
from email.utils import formataddr
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


DEFAULT_CONFIG_PATH = Path("/etc/ssh-security-email-alert/config.ini")
IP2LOCATION_ENDPOINT = "https://api.ip2location.io/"
MAX_API_RESPONSE_BYTES = 1_048_576
LOGGER = logging.getLogger("ssh-security-email-alert")


class ConfigurationError(RuntimeError):
    """Erro de configuração local."""


@dataclass(frozen=True)
class AllowedLocation:
    country_code: str
    region_name: str
    city_name: str


@dataclass(frozen=True)
class Settings:
    server_name: str
    timezone: str
    subject_prefix: str

    ip2location_token: str
    ip2location_timeout_seconds: float

    smtp_host: str
    smtp_port: int
    smtp_security: str
    smtp_username: str
    smtp_password: str
    smtp_from_email: str
    smtp_from_name: str
    smtp_to_emails: tuple[str, ...]
    smtp_timeout_seconds: float

    ssh_login_enabled: bool
    ssh_alert_all_successful_logins: bool
    ssh_alert_unknown_location: bool
    ssh_allowed_locations: tuple[AllowedLocation, ...]
    ssh_trusted_networks: tuple[
        ipaddress.IPv4Network | ipaddress.IPv6Network, ...
    ]


def required(
    config: configparser.ConfigParser,
    section: str,
    option: str,
) -> str:
    value = config.get(section, option, fallback="").strip()

    if not value:
        raise ConfigurationError(
            f"Configuração obrigatória ausente: [{section}] {option}"
        )

    return value


def positive_float(value: str, field_name: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise ConfigurationError(
            f"{field_name} deve ser numérico"
        ) from exc

    if parsed <= 0:
        raise ConfigurationError(
            f"{field_name} deve ser maior que zero"
        )

    return parsed


def split_config_list(value: str) -> list[str]:
    normalized = value.replace(";", "\n")
    return [
        item.strip()
        for item in normalized.splitlines()
        if item.strip() and not item.strip().startswith("#")
    ]


def parse_recipients(value: str) -> tuple[str, ...]:
    recipients = tuple(
        email_address.strip()
        for chunk in value.split(";")
        for email_address in chunk.split(",")
        if email_address.strip()
    )

    if not recipients:
        raise ConfigurationError(
            "Informe ao menos um destinatário em [smtp] to_emails"
        )

    return recipients


def parse_allowed_locations(value: str) -> tuple[AllowedLocation, ...]:
    locations: list[AllowedLocation] = []

    for line in split_config_list(value):
        parts = [part.strip() for part in line.split("|")]

        if len(parts) != 3 or any(not part for part in parts):
            raise ConfigurationError(
                "Cada localização deve usar o formato "
                "PAIS|ESTADO_OU_REGIAO|CIDADE"
            )

        locations.append(
            AllowedLocation(
                country_code=parts[0],
                region_name=parts[1],
                city_name=parts[2],
            )
        )

    return tuple(locations)


def parse_trusted_networks(
    value: str,
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks: list[
        ipaddress.IPv4Network | ipaddress.IPv6Network
    ] = []

    for item in split_config_list(value):
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ConfigurationError(
                f"Rede inválida em [ssh_login] trusted_networks: {item}"
            ) from exc

    return tuple(networks)


def load_settings(path: Path) -> Settings:
    if not path.is_file():
        raise ConfigurationError(
            f"Arquivo de configuração não encontrado: {path}"
        )

    config = configparser.ConfigParser(interpolation=None)
    loaded = config.read(path, encoding="utf-8")

    if not loaded:
        raise ConfigurationError(
            f"Não foi possível ler o arquivo: {path}"
        )

    smtp_security = config.get(
        "smtp",
        "security",
        fallback="starttls",
    ).strip().lower()

    if smtp_security not in {"starttls", "ssl"}:
        raise ConfigurationError(
            "[smtp] security deve ser 'starttls' ou 'ssl'"
        )

    try:
        smtp_port = config.getint("smtp", "port")
    except (ValueError, configparser.Error) as exc:
        raise ConfigurationError(
            "[smtp] port deve ser um número inteiro"
        ) from exc

    if not 1 <= smtp_port <= 65535:
        raise ConfigurationError(
            "[smtp] port deve estar entre 1 e 65535"
        )

    smtp_username = config.get("smtp", "username", fallback="").strip()
    smtp_password = config.get("smtp", "password", fallback="")

    if smtp_username and not smtp_password:
        raise ConfigurationError(
            "[smtp] password é obrigatório quando username é informado"
        )

    token = config.get("ip2location", "token", fallback="").strip()

    # Compatibilidade com configurações antigas.
    if not token:
        token = config.get("ip2location", "api_key", fallback="").strip()

    if not token:
        raise ConfigurationError(
            "Configuração obrigatória ausente: [ip2location] token"
        )

    return Settings(
        server_name=config.get(
            "general",
            "server_name",
            fallback="Servidor Linux",
        ).strip() or "Servidor Linux",
        timezone=config.get(
            "general",
            "timezone",
            fallback="UTC",
        ).strip() or "UTC",
        subject_prefix=config.get(
            "general",
            "subject_prefix",
            fallback="[SSH Security]",
        ).strip() or "[SSH Security]",

        ip2location_token=token,
        ip2location_timeout_seconds=positive_float(
            config.get(
                "ip2location",
                "timeout_seconds",
                fallback="8",
            ),
            "[ip2location] timeout_seconds",
        ),

        smtp_host=required(config, "smtp", "host"),
        smtp_port=smtp_port,
        smtp_security=smtp_security,
        smtp_username=smtp_username,
        smtp_password=smtp_password,
        smtp_from_email=required(config, "smtp", "from_email"),
        smtp_from_name=config.get(
            "smtp",
            "from_name",
            fallback="SSH Security Alert",
        ).strip() or "SSH Security Alert",
        smtp_to_emails=parse_recipients(
            required(config, "smtp", "to_emails")
        ),
        smtp_timeout_seconds=positive_float(
            config.get(
                "smtp",
                "timeout_seconds",
                fallback="15",
            ),
            "[smtp] timeout_seconds",
        ),

        ssh_login_enabled=config.getboolean(
            "ssh_login",
            "enabled",
            fallback=True,
        ),
        ssh_alert_all_successful_logins=config.getboolean(
            "ssh_login",
            "alert_all_successful_logins",
            fallback=True,
        ),
        ssh_alert_unknown_location=config.getboolean(
            "ssh_login",
            "alert_unknown_location",
            fallback=True,
        ),
        ssh_allowed_locations=parse_allowed_locations(
            config.get(
                "ssh_login",
                "allowed_locations",
                fallback="",
            )
        ),
        ssh_trusted_networks=parse_trusted_networks(
            config.get(
                "ssh_login",
                "trusted_networks",
                fallback="",
            )
        ),
    )


def lookup_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    settings: Settings,
) -> tuple[dict[str, Any], str | None]:
    if not ip.is_global:
        return (
            {"ip": str(ip)},
            "A consulta não foi realizada porque o endereço "
            "não é um IP público global.",
        )

    query = urlencode({
        "ip": str(ip),
        "format": "json",
    })

    request = Request(
        f"{IP2LOCATION_ENDPOINT}?{query}",
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {settings.ip2location_token}",
            "User-Agent": "SSH-Security-Email-Alert/1.0",
        },
        method="GET",
    )

    try:
        with urlopen(
            request,
            timeout=settings.ip2location_timeout_seconds,
        ) as response:
            payload = response.read(MAX_API_RESPONSE_BYTES + 1)

        if len(payload) > MAX_API_RESPONSE_BYTES:
            return {}, "A resposta da API excedeu o limite permitido."

        decoded = json.loads(payload.decode("utf-8"))

        if not isinstance(decoded, dict):
            return {}, "A API retornou uma estrutura JSON inesperada."

        api_error = decoded.get("error")

        if api_error:
            if isinstance(api_error, dict):
                code = api_error.get("error_code", "desconhecido")
                message = api_error.get(
                    "error_message",
                    "Erro não informado",
                )
                return {}, f"IP2Location: código {code} — {message}"

            return {}, f"IP2Location: {api_error}"

        returned_ip = decoded.get("ip")

        if returned_ip and str(returned_ip) != str(ip):
            return (
                {},
                "A API retornou dados para um IP diferente do solicitado.",
            )

        return decoded, None

    except HTTPError as exc:
        return {}, f"A IP2Location respondeu com HTTP {exc.code}."
    except URLError as exc:
        reason = getattr(exc, "reason", "falha de conexão")
        return {}, f"Não foi possível acessar a IP2Location: {reason}."
    except TimeoutError:
        return {}, "A consulta à IP2Location excedeu o tempo limite."
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}, "A IP2Location retornou uma resposta inválida."
    except OSError as exc:
        return {}, f"Falha de rede durante a consulta: {exc}."


def display(value: Any, fallback: str = "Não informado") -> str:
    if value is None or value == "":
        return fallback

    if isinstance(value, bool):
        return "Sim" if value else "Não"

    return str(value)


def safe(value: Any, fallback: str = "Não informado") -> str:
    return html.escape(display(value, fallback), quote=True)


def safe_header(value: str) -> str:
    return " ".join(
        value.replace("\r", " ").replace("\n", " ").split()
    )


def normalize_location(value: Any) -> str:
    text = display(value, "").strip().casefold()
    normalized = unicodedata.normalize("NFKD", text)

    return "".join(
        character
        for character in normalized
        if not unicodedata.combining(character)
    )


def location_part_matches(configured: str, actual: Any) -> bool:
    if configured.strip() == "*":
        return True

    return normalize_location(configured) == normalize_location(actual)


def is_trusted_network(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    settings: Settings,
) -> bool:
    return any(
        ip.version == network.version and ip in network
        for network in settings.ssh_trusted_networks
    )


def is_allowed_location(
    geo: dict[str, Any],
    settings: Settings,
) -> bool | None:
    if not settings.ssh_allowed_locations:
        return None

    country = geo.get("country_code")
    region = geo.get("region_name")
    city = geo.get("city_name")

    if not country or not region or not city:
        return False

    return any(
        location_part_matches(location.country_code, country)
        and location_part_matches(location.region_name, region)
        and location_part_matches(location.city_name, city)
        for location in settings.ssh_allowed_locations
    )


def local_datetime(timezone_name: str) -> datetime:
    try:
        return datetime.now(ZoneInfo(timezone_name))
    except ZoneInfoNotFoundError:
        LOGGER.warning(
            "Fuso horário inválido '%s'; usando UTC",
            timezone_name,
        )
        return datetime.now(ZoneInfo("UTC"))


def coordinates(
    geo: dict[str, Any],
) -> tuple[float, float] | None:
    try:
        latitude = float(geo["latitude"])
        longitude = float(geo["longitude"])
    except (KeyError, TypeError, ValueError):
        return None

    if not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
        return None

    return latitude, longitude


def geo_rows(geo: dict[str, Any]) -> list[tuple[str, Any]]:
    country = " — ".join(
        value
        for value in (
            display(geo.get("country_name"), ""),
            display(geo.get("country_code"), ""),
        )
        if value
    ) or "Não informado"

    asn_number = display(geo.get("asn"), "")
    as_name = display(geo.get("as"), "")

    if asn_number and not asn_number.upper().startswith("AS"):
        asn_number = f"AS{asn_number}"

    asn = " — ".join(
        value for value in (asn_number, as_name) if value
    ) or "Não informado"

    point = coordinates(geo)
    point_text = (
        f"{point[0]:.6f}, {point[1]:.6f}"
        if point
        else "Não informado"
    )

    return [
        ("País", country),
        ("Estado / região", geo.get("region_name")),
        ("Cidade", geo.get("city_name")),
        ("CEP", geo.get("zip_code")),
        ("Fuso horário do IP", geo.get("time_zone")),
        ("ASN / operadora", asn),
        ("Proxy detectado", geo.get("is_proxy")),
        ("Coordenadas aproximadas", point_text),
    ]


def information_row(
    label: str,
    value: Any,
    alternate: bool,
) -> str:
    background = "#fafafa" if alternate else "#ffffff"

    return f"""
    <tr>
      <td style="padding:12px 15px;width:35%;background:{background};border-bottom:1px solid #e6e6e6;color:#666;font-size:13px;font-weight:700;vertical-align:top;">
        {safe(label)}
      </td>
      <td style="padding:12px 15px;background:{background};border-bottom:1px solid #e6e6e6;color:#222;font-size:14px;line-height:1.5;word-break:break-word;vertical-align:top;">
        {safe(value)}
      </td>
    </tr>
    """


def build_email(
    *,
    event_type: str,
    ip: str,
    jail: str | None,
    failures: int,
    username: str | None,
    geo: dict[str, Any],
    lookup_error: str | None,
    location_allowed: bool | None,
    trusted_network: bool,
    settings: Settings,
) -> tuple[str, str, str]:
    timestamp = local_datetime(settings.timezone).strftime(
        "%d/%m/%Y às %H:%M:%S %Z"
    )

    if event_type == "ban":
        title = "IP bloqueado pelo Fail2Ban"
        subject = (
            f"{settings.subject_prefix} IP {ip} bloqueado "
            f"em {jail or 'jail desconhecida'}"
        )
        introduction = (
            "O Fail2Ban bloqueou um endereço IP. "
            "Abaixo estão os dados do evento e a localização estimada."
        )
        rows: list[tuple[str, Any]] = [
            ("IP bloqueado", ip),
            ("Jail", jail),
            ("Falhas registradas", failures),
            ("Servidor", settings.server_name),
            ("Data e hora", timestamp),
        ]

        if lookup_error:
            context = (
                "O bloqueio ocorreu normalmente, mas a geolocalização "
                f"não pôde ser obtida: {lookup_error}"
            )
            context_background = "#fff8e8"
            context_color = "#8a4b08"
        else:
            context = (
                "A geolocalização é aproximada e identifica a "
                "infraestrutura de rede, não necessariamente a localização "
                "física da pessoa responsável."
            )
            context_background = "#f8f8f8"
            context_color = "#333333"

        plain_title = "IP BLOQUEADO PELO FAIL2BAN"

    else:
        title = "Login SSH bem-sucedido"
        rows = [
            ("Usuário SSH", username),
            ("IP de origem", ip),
            ("Servidor", settings.server_name),
            ("Data e hora", timestamp),
        ]

        if trusted_network:
            classification = "rede confiável"
            context = (
                "O IP pertence a uma rede configurada como confiável."
            )
            context_background = "#edf8ef"
            context_color = "#255b2b"
        elif lookup_error:
            classification = "localização indisponível"
            context = (
                "O login foi concluído, mas a geolocalização "
                f"não pôde ser obtida: {lookup_error}"
            )
            context_background = "#fff8e8"
            context_color = "#8a4b08"
        elif location_allowed is True:
            classification = "localização esperada"
            context = (
                "A localização estimada corresponde a uma das "
                "localizações autorizadas."
            )
            context_background = "#edf8ef"
            context_color = "#255b2b"
        elif location_allowed is False:
            classification = "localização divergente"
            context = (
                "A localização estimada não corresponde às localizações "
                "autorizadas. Verifique se o acesso foi legítimo. "
                "Não use a cidade isoladamente como prova de invasão."
            )
            context_background = "#fff0ec"
            context_color = "#992d0b"
        else:
            classification = "sem política de localização"
            context = (
                "Nenhuma lista de localizações autorizadas foi configurada. "
                "O alerta é apenas informativo."
            )
            context_background = "#f8f8f8"
            context_color = "#333333"

        subject = (
            f"{settings.subject_prefix} Login SSH — "
            f"{username or 'usuário desconhecido'} — {classification}"
        )
        introduction = (
            "Uma autenticação SSH foi concluída com sucesso. "
            "Confira a conta utilizada, o IP e a localização estimada."
        )
        plain_title = "LOGIN SSH BEM-SUCEDIDO"

    rows.extend(geo_rows(geo))

    rows_html = "".join(
        information_row(label, value, index % 2 == 1)
        for index, (label, value) in enumerate(rows)
    )

    point = coordinates(geo)
    map_button = ""

    if point:
        map_url = html.escape(
            f"https://www.google.com/maps?q={point[0]},{point[1]}",
            quote=True,
        )
        map_button = f"""
        <p style="margin:18px 0 0;">
          <a href="{map_url}" target="_blank" style="display:inline-block;padding:10px 16px;background:#8f2d12;color:#fff;text-decoration:none;border-radius:5px;font-size:13px;font-weight:700;">
            Abrir localização aproximada
          </a>
        </p>
        """

    html_body = f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{safe(title)}</title>
</head>
<body style="margin:0;padding:0;background:#f1f1f1;font-family:Arial,Helvetica,sans-serif;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f1f1;">
    <tr>
      <td align="center" style="padding:28px 12px;">
        <table role="presentation" width="680" cellpadding="0" cellspacing="0" style="width:100%;max-width:680px;background:#fff;border-radius:9px;overflow:hidden;">
          <tr>
            <td style="padding:25px 30px;background:#8f2d12;text-align:center;">
              <p style="margin:0 0 6px;color:#f4d8ce;font-size:12px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;">Segurança de infraestrutura</p>
              <h1 style="margin:0;color:#fff;font-size:23px;">{safe(title)}</h1>
            </td>
          </tr>
          <tr>
            <td style="padding:28px 30px 15px;">
              <p style="margin:0 0 20px;color:#444;font-size:15px;line-height:1.6;text-align:center;">{safe(introduction)}</p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #e6e6e6;border-radius:7px;overflow:hidden;border-collapse:separate;border-spacing:0;">
                {rows_html}
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 30px 30px;">
              <div style="padding:18px;border:1px solid #e6e6e6;border-radius:7px;background:{context_background};color:{context_color};font-size:14px;line-height:1.7;">
                {safe(context)}
                {map_button}
              </div>
            </td>
          </tr>
          <tr>
            <td style="padding:17px 30px;background:#f7f7f7;border-top:1px solid #e6e6e6;text-align:center;color:#777;font-size:12px;">
              Mensagem automática de {safe(settings.server_name)}.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""

    plain_lines = [plain_title, ""]
    plain_lines.extend(
        f"{label}: {display(value)}"
        for label, value in rows
    )
    plain_lines.extend(["", context])

    return safe_header(subject), "\n".join(plain_lines), html_body


def send_email(
    *,
    subject: str,
    plain_body: str,
    html_body: str,
    settings: Settings,
) -> None:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = formataddr(
        (
            safe_header(settings.smtp_from_name),
            settings.smtp_from_email,
        )
    )
    message["To"] = ", ".join(settings.smtp_to_emails)
    message.set_content(plain_body, charset="utf-8")
    message.add_alternative(
        html_body,
        subtype="html",
        charset="utf-8",
    )

    tls_context = ssl.create_default_context()

    if settings.smtp_security == "ssl":
        with smtplib.SMTP_SSL(
            settings.smtp_host,
            settings.smtp_port,
            timeout=settings.smtp_timeout_seconds,
            context=tls_context,
        ) as smtp:
            if settings.smtp_username:
                smtp.login(
                    settings.smtp_username,
                    settings.smtp_password,
                )
            smtp.send_message(message)
        return

    with smtplib.SMTP(
        settings.smtp_host,
        settings.smtp_port,
        timeout=settings.smtp_timeout_seconds,
    ) as smtp:
        smtp.ehlo()
        smtp.starttls(context=tls_context)
        smtp.ehlo()

        if settings.smtp_username:
            smtp.login(
                settings.smtp_username,
                settings.smtp_password,
            )

        smtp.send_message(message)


def validate_text(
    value: str,
    field_name: str,
    max_length: int,
) -> str:
    normalized = value.strip()

    if (
        not normalized
        or len(normalized) > max_length
        or "\r" in normalized
        or "\n" in normalized
        or "\x00" in normalized
    ):
        raise ValueError(f"{field_name} inválido")

    return normalized


def should_send_login_email(
    *,
    trusted_network: bool,
    location_allowed: bool | None,
    lookup_error: str | None,
    settings: Settings,
) -> bool:
    if not settings.ssh_login_enabled:
        return False

    if settings.ssh_alert_all_successful_logins:
        return True

    if trusted_network:
        return False

    if lookup_error:
        return settings.ssh_alert_unknown_location

    return location_allowed is False


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Envia e-mail para bloqueios do Fail2Ban "
            "e logins SSH bem-sucedidos."
        )
    )

    parser.add_argument(
        "--event-type",
        choices=("ban", "ssh-login"),
        default="ban",
    )
    parser.add_argument("--ip", required=True)
    parser.add_argument("--jail", default="sshd")
    parser.add_argument("--failures", type=int, default=0)
    parser.add_argument("--username", default="")
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
    )

    return parser.parse_args()


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    args = parse_arguments()

    try:
        ip = ipaddress.ip_address(args.ip.strip())
    except ValueError:
        LOGGER.error("Endereço IP inválido: %r", args.ip)
        return 2

    if args.failures < 0 or args.failures > 1_000_000:
        LOGGER.error("Quantidade de falhas inválida: %s", args.failures)
        return 2

    try:
        settings = load_settings(args.config)

        jail: str | None = None
        username: str | None = None

        if args.event_type == "ban":
            jail = validate_text(args.jail, "Nome da jail", 128)
        else:
            username = validate_text(
                args.username,
                "Nome do usuário",
                128,
            )

        geo, lookup_error = lookup_ip(ip, settings)

        if lookup_error:
            LOGGER.warning(
                "Geolocalização indisponível para %s: %s",
                ip,
                lookup_error,
            )

        trusted_network = (
            args.event_type == "ssh-login"
            and is_trusted_network(ip, settings)
        )

        location_allowed = (
            is_allowed_location(geo, settings)
            if args.event_type == "ssh-login"
            and not trusted_network
            and lookup_error is None
            else None
        )

        if (
            args.event_type == "ssh-login"
            and not should_send_login_email(
                trusted_network=trusted_network,
                location_allowed=location_allowed,
                lookup_error=lookup_error,
                settings=settings,
            )
        ):
            LOGGER.info(
                "Login SSH não gerou e-mail: usuário=%s ip=%s",
                username,
                ip,
            )
            return 0

        subject, plain_body, html_body = build_email(
            event_type=args.event_type,
            ip=str(ip),
            jail=jail,
            failures=args.failures,
            username=username,
            geo=geo,
            lookup_error=lookup_error,
            location_allowed=location_allowed,
            trusted_network=trusted_network,
            settings=settings,
        )

        send_email(
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
            settings=settings,
        )

        LOGGER.info(
            "Alerta enviado: evento=%s ip=%s usuário=%s jail=%s",
            args.event_type,
            ip,
            username,
            jail,
        )
        return 0

    except ConfigurationError as exc:
        LOGGER.error("Erro de configuração: %s", exc)
        return 2
    except ValueError as exc:
        LOGGER.error("%s", exc)
        return 2
    except (smtplib.SMTPException, OSError) as exc:
        LOGGER.error("Falha no envio SMTP: %s", exc)
        return 1
    except Exception:
        LOGGER.exception("Falha inesperada")
        return 1


if __name__ == "__main__":
    sys.exit(main())
