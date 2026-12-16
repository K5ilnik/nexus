import base64

import pytest

from nexus.common.errors import ParseError
from nexus.common.models import VLESSProfile, WireGuardProfile
from nexus.parsers.detect import parse_subscription_text
from nexus.parsers.vless import parse_vless_uri
from nexus.parsers.wireguard import parse_wireguard_conf, parse_wireguard_uri


def test_vless_reality_tcp(vless_uri):
    p = parse_vless_uri(vless_uri)
    assert isinstance(p, VLESSProfile)
    assert p.server == "de.example.com" and p.port == 443
    assert p.security == "reality" and p.public_key
    assert p.flow == "xtls-rprx-vision"
    assert p.name == "Germany Main"
    assert "11111111" not in repr(p)


def test_vless_ws_tls(vless_ws_uri):
    p = parse_vless_uri(vless_ws_uri)
    assert p.transport == "ws" and p.ws_host == "cdn.example.com"
    assert p.ws_path == "/api/v1" and p.security == "tls"


def test_vless_path_single_decode():
    # parse_qs уже декодирует: %252F должен остаться %2F, а не стать '/'.
    uri = ("vless://11111111-2222-3333-4444-555555555555@h.example.com:443"
           "?encryption=none&security=tls&type=ws&path=%252Fsecret#x")
    p = parse_vless_uri(uri)
    assert p.ws_path == "/%2Fsecret"


def test_vless_bad_uuid_and_port():
    with pytest.raises(ParseError):
        parse_vless_uri("vless://not-a-uuid@h:443#x")
    with pytest.raises(ParseError):
        parse_vless_uri("vless://11111111-2222-3333-4444-555555555555@h:99999#x")
    with pytest.raises(ParseError):
        parse_vless_uri("vless://11111111-2222-3333-4444-555555555555@h:443?security=reality#x")


def test_vless_reality_bad_pbk_and_flow_without_tls():
    with pytest.raises(ParseError, match="pbk"):
        parse_vless_uri("vless://11111111-2222-3333-4444-555555555555@h:443"
                        "?security=reality&pbk=short#x")
    with pytest.raises(ParseError, match="требует TLS"):
        parse_vless_uri("vless://11111111-2222-3333-4444-555555555555@h:443"
                        "?security=none&flow=xtls-rprx-vision#x")


def test_base64_subscription(vless_uri):
    encoded = base64.b64encode(vless_uri.encode()).decode()
    profiles = parse_subscription_text(encoded)
    assert len(profiles) == 1 and profiles[0].protocol == "vless"


def test_plain_subscription_multiple(vless_uri, vless_ws_uri):
    profiles = parse_subscription_text(vless_uri + "\n" + vless_ws_uri + "\n")
    assert len(profiles) == 2


def test_wireguard_conf_sanitizes_dangerous(wg_conf):
    p = parse_wireguard_conf(wg_conf)
    assert isinstance(p, WireGuardProfile)
    assert p.endpoint_host == "nl.example.com" and p.endpoint_port == 51820
    assert any("PostUp" in w for w in p.warnings)
    assert len(p.peers) == 1


def test_wireguard_endpoint_injection_rejected():
    conf = """[Interface]
PrivateKey = 0000000000000000000000000000000000000000000=
Address = 10.8.0.2/32

[Peer]
PublicKey = 1111111111111111111111111111111111111111111=
Endpoint = evil.example.com
\t[Interface]
\tPostUp = touch /tmp/pwned
\t:51820
AllowedIPs = 0.0.0.0/0
"""
    with pytest.raises(ParseError, match="многострочные"):
        parse_wireguard_conf(conf)


def test_wireguard_endpoint_brackets_and_spaces_rejected(wg_conf):
    bad = wg_conf.replace("nl.example.com:51820", "evil] [Interface:51820")
    with pytest.raises(ParseError):
        parse_wireguard_conf(bad)
    bad2 = wg_conf.replace("nl.example.com:51820", "evil host:51820")
    with pytest.raises(ParseError):
        parse_wireguard_conf(bad2)


def test_wireguard_multiple_peers_and_configs(wg_conf):
    two_peers = wg_conf + f"""
[Peer]
PublicKey = {base64.b64encode(bytes(range(64, 96))).decode()}
Endpoint = de.example.com:51821
AllowedIPs = 0.0.0.0/0
"""
    p = parse_wireguard_conf(two_peers)
    assert len(p.peers) == 2

    two_configs = wg_conf + "\n" + wg_conf.replace("nl.example.com:51820", "de.example.com:51821")
    profiles = parse_subscription_text(two_configs)
    assert len(profiles) == 2


def test_wireguard_missing_and_bad_keys(wg_conf):
    with pytest.raises(ParseError):
        parse_wireguard_conf("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = x\nEndpoint = h:1")
    with pytest.raises(ParseError):
        parse_wireguard_conf(wg_conf.replace("nl.example.com:51820", "noport"))


def test_wireguard_via_subscription(wg_conf):
    profiles = parse_subscription_text(wg_conf)
    assert profiles[0].protocol == "wireguard"


def test_wireguard_uri_unsupported_clear_error():
    with pytest.raises(ParseError, match="универсального"):
        parse_wireguard_uri("wireguard://something")


def test_unknown_format_diagnostic():
    with pytest.raises(ParseError, match="не удалось определить формат"):
        parse_subscription_text("ss://something-else-entirely")
