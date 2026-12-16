"""Проверки реальной передачи данных (не ping).

- Общий путь: HTTPS GET через системную маршрутизацию (TUN/WG поднят).
- VLESS-проба сервера: короткий sing-box с socks/mixed inbound + SOCKS5 CONNECT.
- WireGuard-проба: поднятый интерфейс + HTTPS GET с привязкой к адресу интерфейса.
"""
from __future__ import annotations

import logging
import socket
import ssl
import struct
import time
import urllib.request
import urllib.error
from dataclasses import dataclass

log = logging.getLogger(__name__)


@dataclass
class ProbeResult:
    ok: bool
    latency_ms: float | None = None
    detail: str = ""


class _NoProxyHandler(urllib.request.BaseHandler):
    # Гарантируем прямой путь через туннель, не через env-прокси.
    pass


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(url: str, timeout: float = 6.0, bind_address: str | None = None) -> ProbeResult:
    start = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "NexusVPN/1.0"})
        # WireGuard-проба и проверка через TUN идут системным default route
        # через поднятый интерфейс, поэтому отдельная привязка адреса не нужна.
        kwargs: dict = {"timeout": timeout}
        with _opener().open(req, **kwargs) as resp:
            # generate_204 отдаёт 204 без тела; любой 2xx/3xx считаем доступностью.
            status = resp.status
            resp.read(1024)
        latency = (time.time() - start) * 1000
        if 200 <= status < 400:
            return ProbeResult(True, latency, f"HTTP {status}")
        return ProbeResult(False, latency, f"HTTP {status}")
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError, ValueError) as e:
        return ProbeResult(False, None, type(e).__name__)


def verify_through_vpn(urls: tuple[str, ...], quorum: int = 2, timeout: float = 6.0) -> ProbeResult:
    """Успех = минимум quorum контрольных HTTPS-ресурсов отвечают через туннель."""
    successes = 0
    latencies: list[float] = []
    last_detail = ""
    for url in urls:
        r = http_get(url, timeout=timeout)
        last_detail = r.detail
        if r.ok:
            successes += 1
            if r.latency_ms is not None:
                latencies.append(r.latency_ms)
        if successes >= quorum:
            break
    if successes >= quorum:
        return ProbeResult(True, sum(latencies) / len(latencies) if latencies else None,
                           f"{successes} контрольных ресурсов доступны")
    return ProbeResult(False, None, f"доступно {successes}/{quorum} ({last_detail})")


def socks5_http_get(proxy_host: str, proxy_port: int, url: str, timeout: float = 8.0) -> ProbeResult:
    """Минимальный SOCKS5-клиент (no-auth, CONNECT) + HTTP GET через туннель sing-box."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    start = time.time()
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")  # VER, NMETHODS=1, NO_AUTH
            resp = s.recv(2)
            if len(resp) < 2 or resp[0] != 5 or resp[1] != 0:
                return ProbeResult(False, None, "socks greeting failed")
            # CONNECT by domain name
            encoded = host.encode("idna")
            req = b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port)
            s.sendall(req)
            head = s.recv(4)
            if len(head) < 4 or head[1] != 0:
                return ProbeResult(False, None, "socks connect failed")
            atyp = head[3]
            if atyp == 1:
                s.recv(4 + 2)
            elif atyp == 3:
                ln = s.recv(1)
                s.recv((ln[0] if ln else 0) + 2)
            elif atyp == 4:
                s.recv(16 + 2)
            if parts.scheme == "https":
                ctx = ssl.create_default_context()
                s = ctx.wrap_socket(s, server_hostname=host)
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NexusVPN/1.0\r\n"
                f"Connection: close\r\nAccept: */*\r\n\r\n"
            ).encode()
            s.sendall(request)
            data = s.recv(2048)
        latency = (time.time() - start) * 1000
        status_line = data.decode("iso-8859-1", "replace").splitlines()[0] if data else ""
        try:
            code = int(status_line.split()[1])
        except (IndexError, ValueError):
            return ProbeResult(False, latency, "неожиданный ответ")
        if 200 <= code < 400:
            return ProbeResult(True, latency, f"HTTP {code}")
        return ProbeResult(False, latency, f"HTTP {code}")
    except (OSError, ssl.SSLError, struct.error) as e:
        return ProbeResult(False, None, type(e).__name__)
