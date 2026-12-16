"""Модели профилей серверов. Секреты не попадают в repr/логи."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field


def _stable_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


@dataclass
class VLESSProfile:
    server: str
    port: int
    uuid: str
    name: str = ""
    flow: str = ""
    security: str = "none"  # none | tls | reality
    sni: str = ""
    fingerprint: str = "chrome"
    public_key: str = ""  # REALITY pbk
    short_id: str = ""
    transport: str = "tcp"  # tcp | ws | grpc | httpupgrade
    ws_path: str = "/"
    ws_host: str = ""
    grpc_service_name: str = ""
    alpn: tuple[str, ...] = ()
    allow_insecure: bool = False

    @property
    def protocol(self) -> str:
        return "vless"

    @property
    def id(self) -> str:
        return _stable_id("vless", self.server, str(self.port), self.uuid, self.name)

    @property
    def display_name(self) -> str:
        return self.name or f"VLESS {self.port}"

    def __repr__(self) -> str:  # без UUID
        return f"<VLESSProfile id={self.id} name={self.display_name!r} security={self.security} transport={self.transport}>"


@dataclass
class WireGuardPeer:
    public_key: str
    endpoint: str  # host:port
    preshared_key: str = ""
    allowed_ips: tuple[str, ...] = ("0.0.0.0/0", "::/0")
    persistent_keepalive: int = 0

    @property
    def endpoint_host(self) -> str:
        return self.endpoint.rsplit(":", 1)[0].strip("[]")

    @property
    def endpoint_port(self) -> int:
        try:
            return int(self.endpoint.rsplit(":", 1)[1])
        except (ValueError, IndexError):
            return 51820


@dataclass
class WireGuardProfile:
    name: str
    private_key: str
    addresses: tuple[str, ...]
    peers: tuple[WireGuardPeer, ...]
    dns: tuple[str, ...] = ()
    listen_port: int = 0
    mtu: int = 0
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def protocol(self) -> str:
        return "wireguard"

    # Совместимость с одним пиром (основной сценарий). Все пиры рендерятся в .conf.
    @property
    def peer_public_key(self) -> str:
        return self.peers[0].public_key if self.peers else ""

    @property
    def endpoint(self) -> str:
        return self.peers[0].endpoint if self.peers else ""

    @property
    def preshared_key(self) -> str:
        return self.peers[0].preshared_key if self.peers else ""

    @property
    def allowed_ips(self) -> tuple[str, ...]:
        return self.peers[0].allowed_ips if self.peers else ("0.0.0.0/0", "::/0")

    @property
    def persistent_keepalive(self) -> int:
        return self.peers[0].persistent_keepalive if self.peers else 0

    @property
    def endpoint_host(self) -> str:
        return self.peers[0].endpoint_host if self.peers else ""

    @property
    def endpoint_port(self) -> int:
        return self.peers[0].endpoint_port if self.peers else 51820

    @property
    def id(self) -> str:
        key = "|".join(f"{p.public_key}@{p.endpoint}" for p in self.peers)
        return _stable_id("wireguard", key, self.name)

    @property
    def display_name(self) -> str:
        return self.name or "WireGuard"

    def __repr__(self) -> str:  # без ключей
        return f"<WireGuardProfile id={self.id} name={self.display_name!r} peers={len(self.peers)}>"


ServerProfile = VLESSProfile | WireGuardProfile
