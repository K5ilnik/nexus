"""Каноническое представление профилей (для объединённого хранения нескольких подписок)."""
from __future__ import annotations

from urllib.parse import quote, urlencode

from nexus.common.models import ServerProfile, VLESSProfile, WireGuardProfile
from nexus.core.wireguard.backend import render_wg_conf


def render_vless_uri(p: VLESSProfile) -> str:
    params: dict[str, str] = {"encryption": "none", "security": p.security, "type": p.transport}
    if p.flow:
        params["flow"] = p.flow
    if p.security in ("tls", "reality"):
        params["sni"] = p.sni or p.server
        params["fp"] = p.fingerprint or "chrome"
    if p.security == "reality":
        params["pbk"] = p.public_key
        if p.short_id:
            params["sid"] = p.short_id
    if p.transport in ("ws", "httpupgrade"):
        params["path"] = p.ws_path or "/"
        if p.ws_host:
            params["host"] = p.ws_host
    if p.transport == "grpc" and p.grpc_service_name:
        params["serviceName"] = p.grpc_service_name
    if p.alpn:
        params["alpn"] = ",".join(p.alpn)
    if p.allow_insecure:
        params["allowInsecure"] = "1"
    host = f"[{p.server}]" if ":" in p.server else p.server
    return f"vless://{p.uuid}@{host}:{p.port}?{urlencode(params)}#{quote(p.name)}"


def render_profile_text(profiles: list[ServerProfile]) -> str:
    parts: list[str] = []
    for p in profiles:
        if isinstance(p, VLESSProfile):
            parts.append(render_vless_uri(p))
        else:
            assert isinstance(p, WireGuardProfile)
            parts.append(render_wg_conf(p).rstrip("\n"))
    return "\n".join(parts) + "\n"
