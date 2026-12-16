"""IPC-сервер демона: отдельные сокеты для статуса и администрирования."""
from __future__ import annotations

import logging
import os
import socket
import threading

from nexus.common.errors import IPCError
from nexus.ipc.protocol import ADMIN_OPS, STATUS_OPS, decode_line, encode, peer_creds, peer_groups

log = logging.getLogger(__name__)


class _Listener:
    def __init__(self, server: "IPCServer", path: str, admin: bool, mode: int):
        self.server = server
        self.path = path
        self.admin = admin
        self.mode = mode
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(self.path)
        os.chmod(self.path, self.mode)
        if self.admin and self.server.admin_gid is not None and os.geteuid() == 0:
            try:
                os.chown(self.path, 0, self.server.admin_gid)
            except OSError as e:
                log.warning("не удалось сменить владельца admin-сокета: %s", e)
        sock.listen(16)
        sock.settimeout(0.5)
        self.sock = sock
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        log.info("IPC слушает %s (%s)", self.path, "admin" if self.admin else "status")

    def _loop(self) -> None:
        assert self.sock is not None
        while not self.server._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10)
            try:
                data = b""
                while b"\n" not in data and len(data) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if not data:
                    return
                msg = decode_line(data.split(b"\n", 1)[0])
                op = msg["op"]
                creds = peer_creds(conn)
                uid = creds[1] if creds else None
                gid = creds[2] if creds else None
                groups = peer_groups(creds[0], gid) if creds else set()
                is_admin = uid == 0 or (
                    self.server.admin_gid is not None and self.server.admin_gid in groups)
                allowed = STATUS_OPS if not self.admin else ADMIN_OPS
                if op not in allowed:
                    conn.sendall(encode({"ok": False, "error": "операция недоступна на этом сокете"}))
                    return
                if op in ADMIN_OPS and not is_admin:
                    conn.sendall(encode({"ok": False, "error": "требуются права администратора"}))
                    return
                result = self.server.handler(op, uid, is_admin)
                conn.sendall(encode({"ok": True, **result}))
            except IPCError as e:
                try:
                    conn.sendall(encode({"ok": False, "error": str(e)}))
                except OSError:
                    pass
            except Exception:
                log.exception("IPC handler error")
                try:
                    conn.sendall(encode({"ok": False, "error": "внутренняя ошибка IPC"}))
                except OSError:
                    pass

    def stop(self) -> None:
        if self.thread:
            self.thread.join(timeout=2)
        if self.sock:
            self.sock.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


class IPCServer:
    def __init__(self, socket_path: str, handler, admin_socket_path: str | None = None,
                 admin_gid: int | None = None):
        """handler(op: str, peer_uid: int|None, is_admin: bool) -> dict"""
        self.socket_path = socket_path
        self.admin_socket_path = admin_socket_path
        self.handler = handler
        self.admin_gid = admin_gid
        self._stop = threading.Event()
        self._listeners: list[_Listener] = []

    def start(self) -> None:
        status = _Listener(self, self.socket_path, admin=False, mode=0o666)
        status.start()
        self._listeners.append(status)
        if self.admin_socket_path:
            admin = _Listener(self, self.admin_socket_path, admin=True, mode=0o660)
            admin.start()
            self._listeners.append(admin)

    def stop(self) -> None:
        self._stop.set()
        for listener in self._listeners:
            listener.stop()
        self._listeners.clear()
