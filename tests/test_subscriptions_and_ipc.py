import base64
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from nexus.common.errors import IPCError
from nexus.ipc.client import request
from nexus.ipc.protocol import groups_from_status
from nexus.ipc.server import IPCServer
from nexus.subscriptions.fetcher import refresh_subscription
from nexus.subscriptions.store import SubscriptionStore


def _server(payload: bytes, status=200):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/sub"


def test_atomic_save_rollback_and_history(tmp_path):
    store = SubscriptionStore(str(tmp_path), keep_history=3)
    store.save_new("vless://old", count=1)
    store.save_new("vless://new", count=1)
    assert store.load_current() == "vless://new"
    assert store.rollback() == "vless://old"
    assert store.manifest() is not None
    # Быстрые сохранения не должны перезаписывать историю.
    for i in range(6):
        store.save_new(f"vless://v{i}", count=1)
    assert len(list(tmp_path.glob("prev-*.txt"))) == 3
    mode = stat.S_IMODE(os.stat(store.current_path).st_mode)
    assert mode == 0o600


def test_fetch_ok_and_bad_keeps_old(tmp_path, vless_uri):
    srv, url = _server(vless_uri.encode())
    try:
        store = SubscriptionStore(str(tmp_path))
        profiles = refresh_subscription(url, store, allow_http_loopback=True)
        assert len(profiles) == 1
        good = store.load_current()
    finally:
        srv.shutdown()
    srv2, url2 = _server(b"total garbage not a subscription")
    try:
        with pytest.raises(Exception):
            refresh_subscription(url2, store, allow_http_loopback=True)
        assert store.load_current() == good
    finally:
        srv2.shutdown()


def test_fetch_rejects_plain_http_non_loopback(tmp_path):
    store = SubscriptionStore(str(tmp_path))
    with pytest.raises(Exception):
        refresh_subscription("http://example.com/sub", store)


def test_ipc_status_and_admin_socket(tmp_path):
    sock = str(tmp_path / "nexus.sock")
    admin = str(tmp_path / "nexus-admin.sock")
    handler = lambda op, uid, is_admin: {"state": "CONNECTED", "server_name": "Test"}
    srv = IPCServer(sock, handler, admin_socket_path=admin, admin_gid=os.getgid())
    srv.start()
    try:
        assert request(sock, "status")["state"] == "CONNECTED"
        # Админ-операция на status-сокете недоступна.
        with pytest.raises(IPCError):
            request(sock, "diagnostics")
        # Текущий пользователь входит в admin_gid (основная группа) -> разрешено.
        assert request(admin, "diagnostics")["state"] == "CONNECTED"
    finally:
        srv.stop()


def test_ipc_admin_denied_without_group(tmp_path):
    sock = str(tmp_path / "nexus.sock")
    admin = str(tmp_path / "nexus-admin.sock")
    srv = IPCServer(sock, lambda op, uid, is_admin: {}, admin_socket_path=admin,
                    admin_gid=1234567)  # заведомо чужая группа
    srv.start()
    try:
        with pytest.raises(IPCError, match="права администратора"):
            request(admin, "diagnostics")
    finally:
        srv.stop()


def test_groups_from_status_parser():
    text = "Name:\tpython3\nGroups:\t1000 44 27 981\n"
    assert groups_from_status(text) == {1000, 44, 27, 981}


def test_redact_hides_secrets():
    from nexus.common.redact import redact
    uuid = "11111111-2222-3333-4444-555555555555"
    text = f"vless://{uuid}@h:443 and https://provider.example/sub?token=SECRET123"
    out = redact(text)
    assert uuid not in out and "SECRET123" not in out
    assert "***" in out
