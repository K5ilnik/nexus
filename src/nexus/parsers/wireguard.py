"""Парсер WireGuard .conf: БЕЛЫЙ СПИСОК полей, запрет многострочных значений.

Любые команды (PostUp/PreDown/Table/SaveConfig и т.п.) из удалённого профиля
игнорируются и никогда не попадают в генерируемый файл. Многострочные значения
отклоняются целиком: именно так в исходной версии можно было внедрить секцию
[Interface] и PostUp через Endpoint.
"""
from __future__ import annotations

import base64
import ipaddress
import re

from nexus.common.errors import ParseError
from nexus.common.models import WireGuardPeer, WireGuardProfile

ALLOWED_INTERFACE = {"PrivateKey", "Address", "ListenPort", "DNS", "MTU"}
ALLOWED_PEER = {"PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"}
FORBIDDEN = {
    "PostUp", "PostDown", "PreUp", "PreDown", "Table", "SaveConfig",
    "Script", "Exec", "Run",
}
_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_SECTION_RE = re.compile(r"^\[([A-Za-z]+)\]$")
# hostname (RFC 1123, без пробелов/скобок/переводов строк) или [IPv6]:port
_ENDPOINT_RE = re.compile(
    r"^(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<host>[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?)):(?P<port>[0-9]{1,5})$"
)
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _valid_key(v: str) -> bool:
    if not _KEY_RE.match(v):
        return False
    try:
        return len(base64.b64decode(v, validate=True)) == 32
    except Exception:
        return False


def _validate_hostname(host: str) -> None:
    if not host or len(host) > 253:
        raise ParseError("WireGuard: некорректный хост в Endpoint")
    if _CONTROL_RE.search(host) or any(c in host for c in " \t[]/\\"):
        raise ParseError("WireGuard: некорректный хост в Endpoint")
    labels = host.rstrip(".").split(".")
    if not all(_HOST_LABEL_RE.match(label) for label in labels):
        raise ParseError("WireGuard: некорректный хост в Endpoint")


def _parse_endpoint(value: str) -> str:
    m = _ENDPOINT_RE.match(value)
    if not m:
        raise ParseError("WireGuard: некорректный Endpoint (ожидается host:port)")
    port = int(m.group("port"))
    if not (1 <= port <= 65535):
        raise ParseError("WireGuard: порт Endpoint вне диапазона 1..65535")
    if m.group("v6"):
        try:
            ipaddress.IPv6Address(m.group("v6"))
        except ValueError as e:
            raise ParseError("WireGuard: некорректный IPv6 в Endpoint") from e
    else:
        host = m.group("host") or ""
        # Если это IPv4 — проверим напрямую, иначе строгий hostname.
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            _validate_hostname(host)
    return value


def _parse_sections(text: str) -> list[tuple[str, dict[str, str]]]:
    sections: list[tuple[str, dict[str, str]]] = []
    current: dict[str, str] | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw[:1] in (" ", "\t"):
            # configparser склеивал такие строки — это и был вектор инъекции.
            raise ParseError("WireGuard: многострочные значения и отступы не допускаются")
        if _CONTROL_RE.search(raw):
            raise ParseError(f"WireGuard: управляющие символы в строке {lineno}")
        m = _SECTION_RE.match(stripped)
        if m:
            name = m.group(1)
            if name not in ("Interface", "Peer"):
                raise ParseError(f"WireGuard: неизвестная секция [{name}]")
            current = {}
            sections.append((name, current))
            continue
        if current is None:
            raise ParseError(f"WireGuard: поле вне секции (строка {lineno})")
        if "=" not in stripped:
            raise ParseError(f"WireGuard: ожидается key = value (строка {lineno})")
        key, _, value = stripped.partition("=")
        key, value = key.strip(), value.strip()
        if not key:
            raise ParseError(f"WireGuard: пустое имя поля (строка {lineno})")
        if key in current:
            raise ParseError(f"WireGuard: дублирующееся поле {key}")
        if _CONTROL_RE.search(value):
            raise ParseError("WireGuard: управляющие символы в значении")
        current[key] = value
    return sections


def parse_wireguard_conf(text: str, name: str = "") -> WireGuardProfile:
    sections = _parse_sections(text)
    interfaces = [d for n, d in sections if n == "Interface"]
    peers_raw = [d for n, d in sections if n == "Peer"]
    if not interfaces:
        raise ParseError("WireGuard: отсутствует секция [Interface]")
    if len(interfaces) > 1:
        raise ParseError("WireGuard: несколько секций [Interface] в одном профиле")
    if not peers_raw:
        raise ParseError("WireGuard: отсутствует секция [Peer]")

    warnings: list[str] = []
    iface = dict(interfaces[0])

    def clean(d: dict[str, str], allowed: set[str], where: str) -> None:
        for key in list(d):
            if key in FORBIDDEN:
                warnings.append(f"игнорируется опасное поле {key} (команды из профиля не выполняются)")
                del d[key]
            elif key not in allowed:
                warnings.append(f"игнорируется неподдерживаемое поле {key}")
                del d[key]

    clean(iface, ALLOWED_INTERFACE, "Interface")
    for peer in peers_raw:
        clean(peer, ALLOWED_PEER, "Peer")

    private_key = iface.get("PrivateKey", "")
    if not private_key:
        raise ParseError("WireGuard: отсутствует PrivateKey")
    if not _valid_key(private_key):
        raise ParseError("WireGuard: некорректный PrivateKey (ожидается ключ WireGuard 32 байта, base64)")
    addresses_raw = iface.get("Address", "")
    if not addresses_raw:
        raise ParseError("WireGuard: отсутствует Address")
    addresses = tuple(a.strip() for a in addresses_raw.split(",") if a.strip())
    for a in addresses:
        try:
            ipaddress.ip_interface(a)
        except ValueError as e:
            raise ParseError(f"WireGuard: некорректный Address {a!r}") from e

    peers: list[WireGuardPeer] = []
    for peer in peers_raw:
        public_key = peer.get("PublicKey", "")
        if not public_key or not _valid_key(public_key):
            raise ParseError("WireGuard: отсутствует или некорректен PublicKey пира")
        preshared = peer.get("PresharedKey", "")
        if preshared and not _valid_key(preshared):
            raise ParseError("WireGuard: некорректный PresharedKey")
        endpoint = _parse_endpoint(peer.get("Endpoint", ""))
        allowed_raw = peer.get("AllowedIPs") or "0.0.0.0/0, ::/0"
        allowed = tuple(a.strip() for a in allowed_raw.split(",") if a.strip())
        for a in allowed:
            try:
                ipaddress.ip_network(a, strict=False)
            except ValueError as e:
                raise ParseError(f"WireGuard: некорректный AllowedIPs {a!r}") from e
        peers.append(WireGuardPeer(
            public_key=public_key,
            endpoint=endpoint,
            preshared_key=preshared,
            allowed_ips=allowed,
            persistent_keepalive=_int(peer.get("PersistentKeepalive", ""), "PersistentKeepalive"),
        ))

    dns = tuple(d.strip() for d in iface.get("DNS", "").split(",") if d.strip())
    for d in dns:
        try:
            ipaddress.ip_address(d)
        except ValueError as e:
            raise ParseError("WireGuard: DNS должен содержать IP-адреса") from e

    return WireGuardProfile(
        name=name or "WireGuard",
        private_key=private_key,
        addresses=addresses,
        peers=tuple(peers),
        dns=dns,
        listen_port=_int(iface.get("ListenPort", ""), "ListenPort"),
        mtu=_int(iface.get("MTU", ""), "MTU"),
        warnings=tuple(warnings),
    )


def _int(value: str, field_name: str) -> int:
    if not value:
        return 0
    try:
        return int(value)
    except ValueError as e:
        raise ParseError(f"WireGuard: поле {field_name} должно быть числом") from e


def parse_wireguard_uri(uri: str) -> WireGuardProfile:
    """Единого универсального формата WG URI нет (разные провайдеры — разные схемы).

    Поддержку не заявляем: возвращаем понятную диагностическую ошибку,
    а не угадываем формат. Формат .conf поддерживается полностью.
    """
    raise ParseError(
        "WireGuard URI неподдерживаемой формы: универсального стандарта WG URI не существует; "
        "используйте обычный .conf профиль WireGuard"
    )
