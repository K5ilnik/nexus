import os
import stat

from nexus.core.wireguard.backend import WireGuardBackend, render_wg_conf
from nexus.networking.runner import Runner
from nexus.parsers.wireguard import parse_wireguard_conf


def test_render_strips_dangerous_and_dns(wg_conf, tmp_path):
    p = parse_wireguard_conf(wg_conf)
    text = render_wg_conf(p)
    assert "PostUp" not in text and "Table" not in text
    assert "DNS" not in text
    assert "echo pwned" not in text
    assert "Endpoint = nl.example.com:51820" in text


def test_render_multiple_peers(wg_conf, tmp_path):
    import base64
    p = parse_wireguard_conf(wg_conf + f"""
[Peer]
PublicKey = {base64.b64encode(bytes(range(64, 96))).decode()}
Endpoint = de.example.com:51821
AllowedIPs = 0.0.0.0/0
""")
    text = render_wg_conf(p)
    assert text.count("[Peer]") == 2
    assert "de.example.com:51821" in text


def test_backend_dry_run_writes_0600(wg_conf, tmp_path):
    p = parse_wireguard_conf(wg_conf)
    backend = WireGuardBackend(Runner(dry_run=True), str(tmp_path), "wg-nexus")
    backend.start(p)
    mode = stat.S_IMODE(os.stat(backend.conf_path).st_mode)
    assert mode == 0o600
    assert backend.is_running()
    backend.stop()
    assert not backend.is_running()
