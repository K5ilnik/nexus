"""WireGuard backend: штатный kernel WireGuard через wg-quick на САНИТИЗИРОВАННОМ конфиге.

В сгенерированный файл попадают только разрешённые поля (см. parsers.wireguard).
PostUp/PreDown/Table/DNS из удалённого профиля не переносятся.
"""
from __future__ import annotations

import logging
import os
import time

from nexus.common.errors import BackendError
from nexus.common.models import WireGuardProfile
from nexus.networking.binaries import resolve_binary
from nexus.networking.runner import Runner

log = logging.getLogger(__name__)


def render_wg_conf(p: WireGuardProfile) -> str:
    lines = ["[Interface]"]
    lines.append(f"PrivateKey = {p.private_key}")
    lines.append(f"Address = {', '.join(p.addresses)}")
    if p.listen_port:
        lines.append(f"ListenPort = {p.listen_port}")
    if p.mtu:
        lines.append(f"MTU = {p.mtu}")
    for peer in p.peers:
        lines.append("")
        lines.append("[Peer]")
        lines.append(f"PublicKey = {peer.public_key}")
        if peer.preshared_key:
            lines.append(f"PresharedKey = {peer.preshared_key}")
        lines.append(f"Endpoint = {peer.endpoint}")
        lines.append(f"AllowedIPs = {', '.join(peer.allowed_ips)}")
        if peer.persistent_keepalive:
            lines.append(f"PersistentKeepalive = {peer.persistent_keepalive}")
    return "\n".join(lines) + "\n"


class WireGuardBackend:
    def __init__(self, runner: Runner, wg_dir: str, interface: str = "wg-nexus"):
        self.runner = runner
        self.wg_dir = wg_dir
        self.interface = interface
        self._current: WireGuardProfile | None = None

    @property
    def conf_path(self) -> str:
        return os.path.join(self.wg_dir, f"{self.interface}.conf")

    def start(self, p: WireGuardProfile) -> None:
        os.makedirs(self.wg_dir, exist_ok=True)
        tmp = self.conf_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(render_wg_conf(p))
                f.flush()
                os.fsync(f.fileno())
            os.rename(tmp, self.conf_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.chmod(self.conf_path, 0o600)
        wg_quick = resolve_binary("wg-quick", "/usr/bin/wg-quick")
        if not self.runner.dry_run:
            self.runner.run([wg_quick, "down", self.conf_path], check=False, timeout=15)
        self.runner.run([wg_quick, "up", self.conf_path], timeout=30)
        self._current = p
        for _ in range(5):
            if self.runner.dry_run or self.last_handshake_age() is not None:
                break
            time.sleep(1)

    def stop(self) -> None:
        wg_quick = resolve_binary("wg-quick", "/usr/bin/wg-quick")
        if self._current is not None or not self.runner.dry_run:
            self.runner.run([wg_quick, "down", self.conf_path], check=False, timeout=20)
        self._current = None

    def is_running(self) -> bool:
        if self.runner.dry_run:
            return self._current is not None
        ip = resolve_binary("ip", "/usr/sbin/ip")
        r = self.runner.run([ip, "link", "show", self.interface], check=False, timeout=10)
        return r.returncode == 0

    def last_handshake_age(self) -> int | None:
        if self.runner.dry_run:
            return 0
        wg = resolve_binary("wg", "/usr/bin/wg")
        r = self.runner.run([wg, "show", self.interface, "latest-handshakes"], check=False, timeout=10)
        if r.returncode != 0:
            return None
        now = int(time.time())
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                try:
                    ts = int(parts[1])
                    return now - ts if ts > 0 else None
                except ValueError:
                    return None
        return None
