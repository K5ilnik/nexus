"""Конфигурация демона (без секретов; секреты подписок — отдельный файл 0600)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class DaemonConfig:
    state_dir: str = "/var/lib/nexus"
    etc_dir: str = "/etc/nexus"
    socket_path: str = "/run/nexus/nexus.sock"
    admin_socket_path: str = ""
    singbox_binary: str = "/usr/bin/sing-box"
    tun_interface: str = "nexus-tun"
    wg_interface: str = "wg-nexus"
    dry_run: bool = False
    allow_http_loopback: bool = False
    lan_networks: tuple[str, ...] = (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "169.254.0.0/16", "224.0.0.0/4",
    )
    lan_networks6: tuple[str, ...] = ("fe80::/10", "fd00::/8")
    bootstrap_dns: tuple[str, ...] = ()
    probe_urls: tuple[str, ...] = (
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
        "https://www.google.com/generate_204",
    )
    subscription_refresh_hours: float = 6.0
    monitor_interval_s: float = 15.0
    min_hold_s: float = 120.0
    hysteresis_ratio: float = 0.30
    killswitch_watchdog_s: int = 120
    network_wait_s: int = 60
    _runtime_dir: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if not self._runtime_dir:
            # /run — tmpfs: маркеры сбрасываются при перезагрузке.
            self._runtime_dir = "/run/nexus" if os.geteuid() == 0 else os.path.join(self.state_dir, "run")

    @property
    def runtime_dir(self) -> str:
        return self._runtime_dir

    @runtime_dir.setter
    def runtime_dir(self, value: str) -> None:
        self._runtime_dir = value

    @property
    def admin_socket(self) -> str:
        return self.admin_socket_path or (self.socket_path + ".admin")

    @classmethod
    def from_env(cls) -> "DaemonConfig":
        cfg = cls()
        if os.environ.get("NEXUS_DRY_RUN") == "1":
            cfg.dry_run = True
        if os.environ.get("NEXUS_ALLOW_HTTP_LOOPBACK") == "1":
            cfg.allow_http_loopback = True
        for key, attr in (("NEXUS_STATE_DIR", "state_dir"), ("NEXUS_ETC_DIR", "etc_dir"),
                          ("NEXUS_SOCKET", "socket_path"), ("NEXUS_ADMIN_SOCKET", "admin_socket_path"),
                          ("NEXUS_SINGBOX", "singbox_binary"), ("NEXUS_RUNTIME_DIR", "runtime_dir")):
            if os.environ.get(key):
                setattr(cfg, attr, os.environ[key])
        return cfg

    @property
    def subscriptions_file(self) -> str:
        return os.path.join(self.etc_dir, "subscriptions.conf")

    @property
    def subscriptions_dir(self) -> str:
        return os.path.join(self.state_dir, "subscriptions")

    @property
    def wg_dir(self) -> str:
        return os.path.join(self.etc_dir, "wg")
