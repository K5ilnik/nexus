"""Редактирование секретов в логах/диагностике.

Секреты: UUID, приватные/preshared ключи WireGuard, URL подписок с токенами,
public_key REALITY не секрет, но редактируется агрессивно.
"""
from __future__ import annotations

import re

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_B64KEY = re.compile(r"[A-Za-z0-9+/]{43}=")
_URL = re.compile(r"https?://\S+")
_KW = re.compile(r"(?i)(PrivateKey|PresharedKey|PublicKey|uuid|password|token)\s*[:=]\s*\S+")
_VLESS = re.compile(r"vless://\S+")


def redact(text: str) -> str:
    if not text:
        return text
    text = _VLESS.sub("vless://***", text)
    text = _URL.sub("https://***", text)
    text = _KW.sub(r"\1=***", text)
    text = _UUID.sub("***", text)
    text = _B64KEY.sub("***", text)
    return text


def mask_host(host: str) -> str:
    """Безопасное отображение хоста в GUI: 'de.example.com' -> '***mple.com'."""
    if not host:
        return "***"
    if "." in host:
        head, _, tld = host.rpartition(".")
        return "***." + tld if len(head) > 3 else "***"
    return "***"


def safe_argv(argv: list[str]) -> str:
    return redact(" ".join(argv))
