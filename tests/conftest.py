import base64
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

UUID = "11111111-2222-3333-4444-555555555555"
WG_PRIVATE = base64.b64encode(bytes(range(32))).decode()
WG_PUBLIC = base64.b64encode(bytes(range(32, 64))).decode()
WG_PSK = base64.b64encode(b"\x07" * 32).decode()
REALITY_PBK = base64.urlsafe_b64encode(bytes(range(40, 72))).decode().rstrip("=")


@pytest.fixture
def vless_uri():
    return (f"vless://{UUID}@de.example.com:443?encryption=none&security=reality"
            f"&sni=www.microsoft.com&fp=chrome&pbk={REALITY_PBK}&sid=ab12"
            f"&type=tcp&flow=xtls-rprx-vision#Germany%20Main")


@pytest.fixture
def vless_ws_uri():
    return (f"vless://{UUID}@cdn.example.com:8443?encryption=none&security=tls"
            f"&type=ws&host=cdn.example.com&path=%2Fapi%2Fv1#WS%20Node")


@pytest.fixture
def wg_conf():
    return f"""[Interface]
PrivateKey = {WG_PRIVATE}
Address = 10.8.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = {WG_PUBLIC}
PresharedKey = {WG_PSK}
Endpoint = nl.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
PostUp = echo pwned > /tmp/pwned
Table = off
"""
