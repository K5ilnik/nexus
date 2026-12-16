"""Kill Switch на nftables: отдельная таблица `nexus`, без flush ruleset других приложений.

Политика output: drop по умолчанию. Разрешено узко:
- loopback, DHCP (v4/v6);
- локальные/приватные сети и broadcast/multicast;
- трафик через туннельные интерфейсы (nexus-tun, wg-nexus);
- соединения ровно к endpoint'ам известных VPN-серверов (все IP, все порты/протоколы);
- служебный DNS (только системные резолверы, для разрешения endpoint).
IPv6 вне туннеля блокируется тем же drop.
Повторное применение атомарно заменяет таблицу через `destroy table` в той же
транзакции (nft >= 1.0.6); для старых версий — fallback delete + apply.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
import tempfile

from nexus.common.config import DaemonConfig
from nexus.common.errors import CommandError, FirewallError
from nexus.common.models import ServerProfile
from nexus.networking.binaries import resolve_binary
from nexus.networking.runner import Runner

log = logging.getLogger(__name__)


def resolve_host(host: str) -> str | None:
    ips = resolve_hosts(host)
    return ips[0] if ips else None


def resolve_hosts(host: str) -> list[str]:
    """Все IPv4/IPv6 адреса хоста (CDN и несколько A-записей)."""
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    result: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    for info in infos:
        addr = info[4][0]
        if addr not in result:
            result.append(addr)
    return result


def read_resolv_conf_dns(path: str = "/etc/resolv.conf") -> tuple[str, ...]:
    """Системные резолверы — единственный разрешённый служебный DNS для endpoint."""
    servers = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and parts[0] == "nameserver":
                    try:
                        ipaddress.ip_address(parts[1])
                        servers.append(parts[1])
                    except ValueError:
                        pass
    except OSError:
        pass
    return tuple(servers)


def endpoints_for(profiles: list[ServerProfile]) -> list[tuple[str, int, str]]:
    """Уникальные (ip, port, proto) для всех известных серверов."""
    seen: set[tuple[str, int, str]] = set()
    out: list[tuple[str, int, str]] = []
    for p in profiles:
        if p.protocol == "vless":
            host, port, proto = p.server, p.port, "tcp"
        else:
            host, port, proto = p.endpoint_host, p.endpoint_port, "udp"
        for ip in resolve_hosts(host):
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            key = (ip, port, proto)
            if key not in seen:
                seen.add(key)
                out.append(key)
    return out


def build_ruleset(cfg: DaemonConfig, endpoints: list[tuple[str, int, str]],
                  dns_servers: tuple[str, ...] = (), include_destroy: bool = True) -> str:
    lan4 = ", ".join(cfg.lan_networks)
    lan6 = ", ".join(cfg.lan_networks6)

    endpoint_rules = ""
    for ip_s, port, proto in endpoints:
        try:
            ip = ipaddress.ip_address(ip_s)
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv4Address):
            endpoint_rules += f"        ip daddr {ip} {proto} dport {port} accept\n"
        else:
            endpoint_rules += f"        ip6 daddr {ip} {proto} dport {port} accept\n"

    dns_rules = ""
    for server in (cfg.bootstrap_dns or dns_servers):
        try:
            ip = ipaddress.ip_address(server)
        except ValueError:
            continue
        fam = "ip" if isinstance(ip, ipaddress.IPv4Address) else "ip6"
        dns_rules += f"        {fam} daddr {ip} udp dport 53 accept\n"
        dns_rules += f"        {fam} daddr {ip} tcp dport 53 accept\n"

    prefix = "destroy table inet nexus\n" if include_destroy else ""
    return f"""{prefix}table inet nexus {{
    chain output {{
        type filter hook output priority -100; policy drop;
        oifname "lo" accept
        meta oifname "{cfg.tun_interface}" accept
        meta oifname "{cfg.wg_interface}" accept
        ip daddr {{ {lan4}, 255.255.255.255/32 }} accept
        ip6 daddr {{ {lan6} }} accept
        udp sport 68 udp dport 67 accept
        udp sport 547 udp dport 546 accept
{endpoint_rules}{dns_rules}        # всё остальное — только через VPN; иначе drop (kill switch)
    }}
    chain input {{
        type filter hook input priority -100; policy accept;
        iifname "lo" accept
        ct state established,related accept
        udp sport 67 udp dport 68 accept
        udp sport 546 udp dport 547 accept
    }}
}}
"""


class FirewallManager:
    def __init__(self, cfg: DaemonConfig, runner: Runner):
        self.cfg = cfg
        self.runner = runner
        self._applied = False
        self.last_endpoints: list[tuple[str, int, str]] = []

    def apply_for(self, profiles: list[ServerProfile] | None) -> None:
        profiles = profiles or []
        if not profiles:
            # Без известных серверов kill-switch не включаем: иначе нечем выйти в сеть
            # и нечего разрешить. Это осознанная защита от «кирпича».
            raise FirewallError("нет серверов: kill-switch не применяется")
        endpoints = endpoints_for(profiles)
        if not endpoints:
            raise FirewallError("не удалось разрешить адреса VPN-серверов: kill-switch не применяется")
        ruleset = build_ruleset(self.cfg, endpoints, dns_servers=read_resolv_conf_dns())
        self._apply_text(ruleset, endpoints)

    def _apply_text(self, ruleset: str, endpoints: list[tuple[str, int, str]]) -> None:
        nft = resolve_binary("nft", "/usr/sbin/nft")
        fd, path = tempfile.mkstemp(prefix="nexus-nft-", suffix=".nft")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(ruleset)
            try:
                self.runner.run([nft, "-c", "-f", path], timeout=15)
            except CommandError as e:
                if "destroy" not in ruleset:
                    raise
                # Старый nftables: fallback на явное удаление (небольшое окно).
                log.warning("nft не поддерживает destroy, fallback: %s", e)
                fallback = build_ruleset(self.cfg, endpoints,
                                         dns_servers=read_resolv_conf_dns(),
                                         include_destroy=False)
                with open(path, "w") as f:
                    f.write(fallback)
                self.runner.run([nft, "-c", "-f", path], timeout=15)
                if not self.runner.dry_run:
                    self.runner.run([nft, "delete", "table", "inet", "nexus"],
                                    check=False, timeout=15)
                ruleset = fallback
            if not self.runner.dry_run:
                # Один файл = одна транзакция: destroy + создание таблицы.
                self.runner.run([nft, "-f", path], timeout=15)
            else:
                log.info("dry-run: nft применён только в проверке (-c)")
            self._applied = True
            self.last_endpoints = endpoints
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def remove(self) -> None:
        """Штатная установка/удаление: удаляем только собственную таблицу."""
        nft = resolve_binary("nft", "/usr/sbin/nft")
        self.runner.run([nft, "delete", "table", "inet", "nexus"], check=False, timeout=15)
        self._applied = False

    def is_applied(self) -> bool:
        """Реальная проверка наличия таблицы (не внутренний флаг)."""
        if self.runner.dry_run:
            return self._applied
        nft = resolve_binary("nft", "/usr/sbin/nft")
        r = self.runner.run([nft, "list", "table", "inet", "nexus"], check=False, timeout=10)
        self._applied = r.returncode == 0
        return self._applied

    @property
    def applied(self) -> bool:
        return self._applied
