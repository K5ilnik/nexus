"""Парсер VLESS URI (формат sing-box/V2RayN: vless://uuid@host:port?params#name)."""
from __future__ import annotations

import base64
import binascii
import re
import uuid as uuid_mod
from urllib.parse import parse_qs, unquote, urlsplit

from nexus.common.errors import ParseError
from nexus.common.models import VLESSProfile

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TRANSPORTS = {"tcp", "ws", "grpc", "httpupgrade"}
_SECURITIES = {"none", "tls", "reality"}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _first(qs: dict, *keys: str, default: str = "") -> str:
    for k in keys:
        v = qs.get(k)
        if v:
            return v[0]
    return default


def _clean_text(value: str, what: str, max_len: int = 256) -> str:
    if _CONTROL_RE.search(value):
        raise ParseError(f"VLESS URI: управляющие символы в поле {what}")
    if len(value) > max_len:
        raise ParseError(f"VLESS URI: слишком длинное поле {what}")
    return value


def _valid_x25519_key(value: str) -> bool:
    """REALITY pbk: 32 байта в base64url/base64, обычно 43 символа без '='."""
    if not value or len(value) > 44:
        return False
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        return False
    return len(raw) == 32


def parse_vless_uri(uri: str) -> VLESSProfile:
    uri = uri.strip()
    if uri.startswith("\ufeff"):
        uri = uri[1:]
    if not uri.startswith("vless://"):
        raise ParseError("строка не является VLESS URI")
    try:
        parts = urlsplit(uri)
        username = unquote(parts.username or "")
        host = parts.hostname or ""
        port = parts.port
    except ValueError as e:
        raise ParseError(f"некорректный VLESS URI: {e}") from e
    if not _UUID_RE.match(username):
        raise ParseError("VLESS URI: отсутствует или некорректен UUID")
    try:
        uuid_mod.UUID(username)
    except ValueError as e:
        raise ParseError("VLESS URI: некорректный UUID") from e
    if not host:
        raise ParseError("VLESS URI: отсутствует адрес сервера")
    _clean_text(host, "server", 253)
    if port is None:
        raise ParseError("VLESS URI: отсутствует порт сервера")
    if not (1 <= port <= 65535):
        raise ParseError("VLESS URI: порт вне диапазона 1..65535")

    qs = parse_qs(parts.query, keep_blank_values=True)
    encryption = _first(qs, "encryption", default="none").lower()
    if encryption not in ("none", ""):
        raise ParseError(f"VLESS URI: неподдерживаемое encryption={encryption!r} (нужно none)")

    security = _first(qs, "security", default="none").lower()
    if security not in _SECURITIES:
        raise ParseError(f"VLESS URI: неподдерживаемый security={security!r}")
    transport = _first(qs, "type", "transport", default="tcp").lower()
    if transport not in _TRANSPORTS:
        raise ParseError(f"VLESS URI: неподдерживаемый транспорт type={transport!r}")

    flow = _first(qs, "flow")
    if flow and flow not in ("xtls-rprx-vision",):
        raise ParseError(f"VLESS URI: неподдерживаемый flow={flow!r}")
    if flow and security == "none":
        raise ParseError("VLESS URI: flow=xtls-rprx-vision требует TLS/REALITY")

    sni = _first(qs, "sni", "peer") or host
    _clean_text(sni, "sni", 253)
    public_key = _first(qs, "pbk", "publicKey")
    short_id = _first(qs, "sid", "shortId")
    if security == "reality":
        if not public_key:
            raise ParseError("VLESS URI: для REALITY обязателен параметр pbk (public key)")
        if not _valid_x25519_key(public_key):
            raise ParseError("VLESS URI: некорректный REALITY pbk (ожидается 32-байтный ключ)")
        if short_id and not re.fullmatch(r"[0-9A-Fa-f]{0,16}", short_id):
            raise ParseError("VLESS URI: некорректный REALITY sid (hex, до 16 символов)")

    alpn_raw = _first(qs, "alpn")
    alpn = tuple(p.strip() for p in alpn_raw.split(",") if p.strip()) if alpn_raw else ()
    for token in alpn:
        _clean_text(token, "alpn", 32)

    # parse_qs уже выполняет percent-decoding; повторный unquote недопустим.
    path = _first(qs, "path", default="/") or "/"
    _clean_text(path, "path", 512)
    if not path.startswith("/"):
        path = "/" + path
    ws_host = _first(qs, "host")
    if ws_host:
        _clean_text(ws_host, "host", 253)
    service_name = _first(qs, "serviceName", "service_name")
    if service_name:
        _clean_text(service_name, "serviceName", 256)
    name = unquote(parts.fragment or "")
    if name:
        _clean_text(name, "name", 64)

    return VLESSProfile(
        server=host,
        port=port,
        uuid=username.lower(),
        name=name,
        flow=flow,
        security=security,
        sni=sni,
        fingerprint=_first(qs, "fp", default="chrome") or "chrome",
        public_key=public_key,
        short_id=short_id,
        transport=transport,
        ws_path=path,
        ws_host=ws_host,
        grpc_service_name=service_name,
        alpn=alpn,
        allow_insecure=_first(qs, "allowInsecure", "insecure").lower() in ("1", "true"),
    )


def parse_vless_lines(text: str) -> list[VLESSProfile]:
    profiles: list[VLESSProfile] = []
    errors: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("vless://"):
            continue
        try:
            profiles.append(parse_vless_uri(line))
        except ParseError as e:
            errors.append(str(e))
    if errors and not profiles:
        raise ParseError("; ".join(errors[:3]))
    return profiles
