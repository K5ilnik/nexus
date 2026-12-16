"""Загрузка подписок по HTTPS: проверка сертификата (по умолчанию), лимит размера,
ограниченные редиректы, повтор при 429/сетевых ошибках. URL/секреты не логируются.
При ошибке предыдущая рабочая подписка не удаляется.
"""
from __future__ import annotations

import logging
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from nexus.common.errors import SubscriptionError
from nexus.common.models import ServerProfile
from nexus.parsers.detect import parse_subscription_text
from nexus.subscriptions.store import SubscriptionStore

log = logging.getLogger(__name__)

MAX_BYTES = 5 * 1024 * 1024
MAX_REDIRECTS = 5


class _LimitedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.count += 1
        if self.count > MAX_REDIRECTS:
            raise SubscriptionError("превышено число HTTP-редиректов подписки")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_url(url: str, allow_http_loopback: bool) -> None:
    parts = urlsplit(url)
    if parts.scheme == "https":
        return
    if allow_http_loopback and parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1"):
        return
    raise SubscriptionError("URL подписки должен быть HTTPS (HTTP допускается только для loopback-тестов)")


def fetch_text(url: str, *, timeout: float = 15.0, attempts: int = 3,
               allow_http_loopback: bool = False, sleep=None) -> str:
    _validate_url(url, allow_http_loopback)
    sleep = sleep or time.sleep
    redirect_handler = _LimitedRedirectHandler()
    opener = urllib.request.build_opener(redirect_handler, urllib.request.ProxyHandler({}))
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "NexusVPN/1.0", "Accept": "text/plain, */*"})
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise SubscriptionError(f"HTTP {status} при загрузке подписки")
                data = resp.read(MAX_BYTES + 1)
                if len(data) > MAX_BYTES:
                    raise SubscriptionError("ответ подписки превышает допустимый размер (5 МБ)")
                return data.decode("utf-8", errors="strict")
        except urllib.error.HTTPError as e:
            last_error = e
            if e.code == 429:
                retry_after = e.headers.get("Retry-After") if e.headers else None
                try:
                    delay = min(float(retry_after), 60.0) if retry_after else 5.0
                except ValueError:
                    delay = 5.0
                log.warning("подписка: HTTP 429, повтор через %.0f с", delay)
                if attempt < attempts - 1:
                    sleep(delay)
                    continue
                raise SubscriptionError("HTTP 429: сервер подписки просит подождать") from e
            if 500 <= e.code < 600 and attempt < attempts - 1:
                sleep(min(2 ** attempt * 2, 30))
                continue
            raise SubscriptionError(f"HTTP {e.code} при загрузке подписки") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_error = e
            if attempt < attempts - 1:
                sleep(min(2 ** attempt * 2, 30))
                continue
            raise SubscriptionError("сетевая ошибка при загрузке подписки") from e
        except UnicodeDecodeError as e:
            raise SubscriptionError("подписка не является текстовой/UTF-8") from e
    raise SubscriptionError(f"не удалось загрузить подписку: {last_error}")  # pragma: no cover


def refresh_subscription(url: str, store: SubscriptionStore, *, timeout: float = 15.0,
                         attempts: int = 3, allow_http_loopback: bool = False) -> list[ServerProfile]:
    """Скачать -> распарсить -> проверить преобразуемость каждого профиля -> атомарно сохранить.
    При любой ошибке текущая рабочая подписка остаётся нетронутой."""
    text = fetch_text(url, timeout=timeout, attempts=attempts, allow_http_loopback=allow_http_loopback)
    try:
        profiles = parse_subscription_text(text)
    except Exception as e:
        raise SubscriptionError(f"не удалось разобрать подписку: {e}") from e
    if not profiles:
        raise SubscriptionError("подписка не содержит ни одного пригодного профиля")
    from nexus.common.models import VLESSProfile
    from nexus.core.singbox.config_gen import build_tun_config
    from nexus.core.wireguard.backend import render_wg_conf
    for p in profiles:
        if isinstance(p, VLESSProfile):
            build_tun_config(p)
        else:
            render_wg_conf(p)
    store.save_new(text, count=len(profiles))
    return profiles
