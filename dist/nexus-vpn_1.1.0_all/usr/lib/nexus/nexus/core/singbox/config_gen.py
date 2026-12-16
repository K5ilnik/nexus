"""Генерация конфигурации sing-box (VLESS + TUN).

Формат сверен с официальной документацией sing-box 1.12+/1.14 и проверен
реальным `sing-box check` 1.14.9:
- DNS: новый формат серверов {"type": "https"|"local", ...}; legacy удалён в 1.14;
- route.default_domain_resolver обязателен;
- inbound type=tun (address/auto_route/strict_route);
- outbound type=vless, tls.utls, tls.reality;
- transport ws/grpc/httpupgrade;
- DNS hijack через route rule action=sniff + hijack-dns.
"""
from __future__ import annotations

from nexus.common.errors import ValidationError
from nexus.common.models import VLESSProfile


def vless_outbound(p: VLESSProfile, tag: str = "proxy") -> dict:
    ob: dict = {
        "type": "vless",
        "tag": tag,
        "server": p.server,
        "server_port": p.port,
        "uuid": p.uuid,
    }
    if p.flow:
        ob["flow"] = p.flow
    if p.transport == "ws":
        tr: dict = {"type": "ws", "path": p.ws_path or "/"}
        if p.ws_host:
            tr["headers"] = {"Host": p.ws_host}
        ob["transport"] = tr
    elif p.transport == "grpc":
        if not p.grpc_service_name:
            raise ValidationError("VLESS gRPC: отсутствует serviceName")
        ob["transport"] = {"type": "grpc", "service_name": p.grpc_service_name}
    elif p.transport == "httpupgrade":
        tr = {"type": "httpupgrade", "path": p.ws_path or "/"}
        if p.ws_host:
            tr["headers"] = {"Host": p.ws_host}
        ob["transport"] = tr
    elif p.transport == "tcp":
        pass
    else:
        raise ValidationError(f"неподдерживаемый транспорт: {p.transport}")

    if p.security in ("tls", "reality"):
        tls: dict = {
            "enabled": True,
            "server_name": p.sni or p.server,
            "insecure": bool(p.allow_insecure),
            "utls": {"enabled": True, "fingerprint": p.fingerprint or "chrome"},
        }
        if p.alpn:
            tls["alpn"] = list(p.alpn)
        if p.security == "reality":
            if not p.public_key:
                raise ValidationError("VLESS REALITY: отсутствует public_key (pbk)")
            tls["reality"] = {
                "enabled": True,
                "public_key": p.public_key,
                "short_id": p.short_id or "",
            }
        ob["tls"] = tls
    elif p.security != "none":
        raise ValidationError(f"неподдерживаемый security: {p.security}")
    return ob


def _modern_dns() -> dict:
    """Новый формат DNS sing-box 1.12+ (legacy удалён в 1.14)."""
    return {
        "servers": [
            {"type": "https", "tag": "remote-dns", "server": "1.1.1.1", "detour": "proxy"},
            {"type": "local", "tag": "local-dns"},
        ],
    }


def build_tun_config(p: VLESSProfile, tun_interface: str = "nexus-tun") -> dict:
    outbound = vless_outbound(p)
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": _modern_dns(),
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": tun_interface,
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": True,
            "strict_route": True,
            "stack": "system",
        }],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [
                {"inbound": ["tun-in"], "action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"action": "route", "outbound": "proxy"},
            ],
            "final": "proxy",
            "auto_detect_interface": True,
            "default_domain_resolver": "local-dns",
        },
    }


def build_probe_config(p: VLESSProfile, listen_port: int) -> dict:
    """Проба одного VLESS-сервера: mixed inbound на localhost + один outbound.
    Реальный HTTP-запрос через SOCKS5 доказывает передачу данных, а не ping."""
    return {
        "log": {"level": "error", "timestamp": True},
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": listen_port,
        }],
        "outbounds": [vless_outbound(p, tag="proxy"), {"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [{"inbound": ["mixed-in"], "action": "route", "outbound": "proxy"}],
            "final": "proxy",
            "default_domain_resolver": "local-dns",
        },
        "dns": {
            "servers": [
                {"type": "local", "tag": "local-dns"},
            ],
        },
    }
