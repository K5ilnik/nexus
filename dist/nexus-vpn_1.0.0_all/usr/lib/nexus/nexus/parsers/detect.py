"""Определение формата подписки и диспетчеризация на отдельный parser."""
from __future__ import annotations

import base64
import binascii

from nexus.common.errors import ParseError
from nexus.common.models import ServerProfile
from nexus.parsers.vless import parse_vless_lines
from nexus.parsers.wireguard import parse_wireguard_conf


def try_decode_base64(text: str) -> str | None:
    compact = "".join(text.split())
    if len(compact) < 16:
        return None
    if len(compact) % 4 != 0:
        compact = compact + "=" * (-len(compact) % 4)
    try:
        decoded = base64.b64decode(compact, validate=True)
        return decoded.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _split_wg_and_uris(text: str) -> tuple[list[str], list[str]]:
    """Разделяет смешанный текст на WG-документы (по [Interface]) и строки vless://."""
    wg_chunks: list[str] = []
    uri_lines: list[str] = []
    current: list[str] | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if s == "[Interface]":
            if current is not None:
                wg_chunks.append("\n".join(current))
            current = [raw]
        elif current is not None and s.startswith("vless://"):
            wg_chunks.append("\n".join(current))
            current = None
            uri_lines.append(raw)
        elif current is not None:
            current.append(raw)
        elif s.startswith("vless://"):
            uri_lines.append(raw)
    if current is not None:
        wg_chunks.append("\n".join(current))
    return wg_chunks, uri_lines


def parse_subscription_text(text: str) -> list[ServerProfile]:
    """Поддерживаемые форматы:
    1) текстовый список VLESS URI; 2) Base64-список VLESS URI;
    3) WireGuard .conf (в том числе несколько конфигов/пиров и смесь с VLESS).
    Неизвестное не угадываем.
    """
    if not text or not text.strip():
        raise ParseError("подписка пустая")
    stripped = text.strip()

    if "[Interface]" in text:
        chunks, uri_lines = _split_wg_and_uris(text)
        profiles: list[ServerProfile] = []
        multi = len(chunks) > 1
        for i, chunk in enumerate(chunks):
            profiles.append(parse_wireguard_conf(
                chunk, name=f"WireGuard {i + 1}" if multi else ""))
        if uri_lines:
            profiles.extend(parse_vless_lines("\n".join(uri_lines)))
        if not profiles:
            raise ParseError("подписка не содержит распознанных профилей")
        return profiles

    if "vless://" in text:
        profiles = parse_vless_lines(text)
        if profiles:
            return profiles

    decoded = try_decode_base64(stripped)
    if decoded is not None and decoded.strip() != stripped:
        return parse_subscription_text(decoded)

    if stripped.startswith("wireguard://") or stripped.startswith("wg://"):
        raise ParseError(
            "WireGuard URI: универсального формата не существует, URI-подписки не поддерживаются; "
            "нужен .conf профиль"
        )
    raise ParseError(
        "не удалось определить формат подписки (поддерживаются: список VLESS URI, "
        "Base64-список VLESS URI, WireGuard .conf)"
    )
