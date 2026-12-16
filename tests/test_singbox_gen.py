import json
import os
import shutil

import pytest

from nexus.common.errors import ValidationError
from nexus.core.singbox.config_gen import build_probe_config, build_tun_config, vless_outbound
from nexus.core.singbox.validator import validate_config_dict
from nexus.parsers.vless import parse_vless_uri


def _fake_singbox(tmp_path, rc=0):
    script = tmp_path / "sing-box"
    script.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = check ]; then cat \"$3\" >/dev/null; exit %d; fi\n"
        "exit 0\n" % rc)
    script.chmod(0o755)
    return str(script)


def test_tun_config_modern_dns_and_reality(vless_uri):
    p = parse_vless_uri(vless_uri)
    cfg = build_tun_config(p)
    inbound = cfg["inbounds"][0]
    assert inbound["type"] == "tun" and inbound["auto_route"] is True
    ob = [o for o in cfg["outbounds"] if o["tag"] == "proxy"][0]
    assert ob["type"] == "vless" and ob["tls"]["reality"]["enabled"] is True
    assert ob["tls"]["utls"]["fingerprint"] == "chrome"
    assert cfg["route"]["final"] == "proxy"
    # Актуальный формат DNS (legacy удалён в sing-box 1.14).
    assert cfg["dns"]["servers"][0]["type"] == "https"
    assert cfg["dns"]["servers"][0]["server"] == "1.1.1.1"
    assert cfg["route"]["default_domain_resolver"] == "local-dns"
    json.dumps(cfg)


def test_ws_and_grpc_transports(vless_ws_uri):
    p = parse_vless_uri(vless_ws_uri)
    cfg = build_probe_config(p, listen_port=23456)
    ob = cfg["outbounds"][0]
    assert ob["transport"]["type"] == "ws"
    assert ob["transport"]["headers"]["Host"] == "cdn.example.com"


def test_validator_with_fake_binary(vless_uri, tmp_path):
    p = parse_vless_uri(vless_uri)
    fake = _fake_singbox(tmp_path, rc=0)
    validate_config_dict(build_tun_config(p), fake)
    fake_bad = _fake_singbox(tmp_path, rc=1)
    with pytest.raises(ValidationError):
        validate_config_dict(build_tun_config(p), fake_bad)


def test_validator_missing_binary(vless_uri, tmp_path):
    p = parse_vless_uri(vless_uri)
    with pytest.raises(ValidationError, match="sing-box не найден"):
        validate_config_dict(build_tun_config(p), str(tmp_path / "absent"))


def test_real_singbox_check_if_available(vless_uri):
    binary = os.environ.get("NEXUS_SINGBOX_BIN") or shutil.which("sing-box") or "/usr/bin/sing-box"
    if not os.path.exists(binary):
        pytest.skip("sing-box не установлен в тестовой среде (ставится официальным скриптом SagerNet)")
    p = parse_vless_uri(vless_uri)
    validate_config_dict(build_tun_config(p), binary)
    validate_config_dict(build_probe_config(p, listen_port=23457), binary)


def test_grpc_requires_service_name(vless_uri):
    p = parse_vless_uri(vless_uri)
    p.transport = "grpc"
    with pytest.raises(ValidationError):
        vless_outbound(p)
