"""Генерация nft-правил kill-switch (без применения к рабочей системе)."""
import pytest

from nexus.common.config import DaemonConfig
from nexus.common.errors import FirewallError
from nexus.common.models import VLESSProfile, WireGuardProfile
from nexus.firewall.nftables import FirewallManager, build_ruleset, endpoints_for
from nexus.networking.runner import Runner


def _vless():
    return VLESSProfile(server="203.0.113.10", port=443,
                        uuid="11111111-2222-3333-4444-555555555555", security="tls")


def _output_part(text: str) -> str:
    return text.split("chain input", 1)[0]


def test_ruleset_blocks_by_default_and_allows_exceptions():
    cfg = DaemonConfig()
    text = build_ruleset(cfg, [("203.0.113.10", 443, "tcp")], dns_servers=("192.168.1.1",))
    assert "table inet nexus" in text
    assert "destroy table inet nexus" in text
    assert "policy drop" in text
    assert 'oifname "nexus-tun"' in text
    assert 'oifname "wg-nexus"' in text
    assert "ip daddr 203.0.113.10 tcp dport 443 accept" in text
    assert "udp sport 68 udp dport 67 accept" in text
    assert "udp sport 547 udp dport 546 accept" in text
    assert "ip daddr 192.168.1.1 udp dport 53 accept" in text
    assert "flush" not in text
    assert "table inet filter" not in text
    # В output нет «разрешить всё established» (иначе старые соединения переживают VPN).
    assert "ct state established,related accept" not in _output_part(text)


def test_no_endpoint_rules_when_empty():
    text = build_ruleset(DaemonConfig(), [])
    assert "dport 443" not in text
    assert "policy drop" in text


def test_endpoints_for_wireguard_udp(wg_conf):
    from nexus.parsers.wireguard import parse_wireguard_conf
    p = parse_wireguard_conf(wg_conf)
    assert isinstance(p, WireGuardProfile)
    eps = endpoints_for([p])
    # Домен не резолвится в тестовой среде -> пусто, но для IP работает.
    p.peers[0].endpoint = "198.51.100.5:51820"
    eps = endpoints_for([p])
    assert ("198.51.100.5", 51820, "udp") in eps


def test_firewall_dry_run_uses_check_only(tmp_path):
    cfg = DaemonConfig()
    cfg.state_dir = str(tmp_path)
    runner = Runner(dry_run=True)
    fw = FirewallManager(cfg, runner)
    fw.apply_for([_vless()])
    argvs = [" ".join(a) for a in runner.history]
    assert any(a.startswith("nft -c -f") or " -c -f " in a for a in argvs)
    assert not any(" -f " in a and " -c " not in a for a in argvs)
    fw.remove()
    assert any("delete table inet nexus" in a for a in [" ".join(x) for x in runner.history])


def test_firewall_refuses_without_profiles(tmp_path):
    cfg = DaemonConfig()
    cfg.state_dir = str(tmp_path)
    fw = FirewallManager(cfg, Runner(dry_run=True))
    with pytest.raises(FirewallError):
        fw.apply_for([])
