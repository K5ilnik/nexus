"""Адаптеры проверки серверов по типам протоколов."""
from __future__ import annotations

import logging
import os
import tempfile

from nexus.common.models import VLESSProfile, WireGuardProfile
from nexus.core.singbox.config_gen import build_probe_config
from nexus.core.singbox.process_manager import SingBoxProcess, free_local_port, write_config_atomic
from nexus.core.singbox.validator import validate_config_dict
from nexus.health.probes import ProbeResult, socks5_http_get, verify_through_vpn
from nexus.networking.runner import Runner

log = logging.getLogger(__name__)


class VLESSProber:
    """Поднимает короткий sing-box (socks inbound) на каждый сервер и выполняет
    реальный HTTP(S) запрос через outbound. Ping не используется."""

    def __init__(self, binary: str, runner: Runner,
                 probe_url: str = "https://www.gstatic.com/generate_204"):
        self.binary = binary
        self.runner = runner
        self.probe_url = probe_url

    def probe(self, p: VLESSProfile) -> ProbeResult:
        if self.runner.dry_run:
            return ProbeResult(False, None, "dry-run: проба пропущена")
        if not os.path.exists(self.binary):
            return ProbeResult(False, None, "sing-box не установлен")
        port = free_local_port()
        cfg = build_probe_config(p, listen_port=port)
        try:
            validate_config_dict(cfg, self.binary, self.runner)
        except Exception as e:
            return ProbeResult(False, None, f"конфигурация не проходит sing-box check: {e}")
        fd, path = tempfile.mkstemp(prefix="nexus-probe-", suffix=".json")
        os.close(fd)
        proc = SingBoxProcess(self.binary, path)
        try:
            write_config_atomic(cfg, path)
            proc.start(ready_check=lambda: _port_open("127.0.0.1", port), ready_timeout=6.0)
            return socks5_http_get("127.0.0.1", port, self.probe_url, timeout=8.0)
        except Exception as e:
            log.warning("VLESS-проба не удалась для %s: %s", p.display_name, type(e).__name__)
            return ProbeResult(False, None, type(e).__name__)
        finally:
            proc.stop()
            try:
                os.unlink(path)
            except OSError:
                pass


def _port_open(host: str, port: int) -> bool:
    import socket
    try:
        with socket.create_connection((host, port), timeout=0.25):
            return True
    except OSError:
        return False


class WireGuardProber:
    """Реальная проверка WireGuard: поднятый интерфейс + HTTPS через него, затем down."""

    def __init__(self, backend, probe_urls: tuple[str, ...], dry_run: bool = False):
        self.backend = backend
        self.probe_urls = probe_urls
        self.dry_run = dry_run

    def probe(self, p: WireGuardProfile) -> ProbeResult:
        if self.dry_run:
            return ProbeResult(False, None, "dry-run: проба пропущена")
        try:
            self.backend.start(p)
            return verify_through_vpn(self.probe_urls, quorum=1, timeout=6.0)
        except Exception as e:
            log.warning("WireGuard-проба не удалась для %s: %s", p.display_name, type(e).__name__)
            return ProbeResult(False, None, type(e).__name__)
        finally:
            try:
                self.backend.stop()
            except Exception:
                pass
