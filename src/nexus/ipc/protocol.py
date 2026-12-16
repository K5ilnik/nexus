"""IPC по Unix Domain Socket: JSON-строки {op} -> {ok, ...}. Без shell-команд, без TCP.

Два сокета:
- status-сокет (0666): только op=status, доступен любому локальному пользователю;
- admin-сокет (0660 root:nexus-admin): diagnostics/refresh/reconnect.
"""
from __future__ import annotations

import json
import socket
import struct

from nexus.common.errors import IPCError

STATUS_OPS = {"status"}
ADMIN_OPS = {"diagnostics", "refresh_subscription", "reconnect"}
ALLOWED_OPS = STATUS_OPS | ADMIN_OPS


def peer_creds(sock: socket.socket) -> tuple[int, int, int] | None:
    """SO_PEERCRED: (pid, uid, gid)."""
    try:
        data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        return struct.unpack("iII", data)
    except (OSError, struct.error):
        return None


def groups_from_status(text: str) -> set[int]:
    """Дополнительные группы процесса из /proc/<pid>/status (строка Groups:)."""
    groups: set[int] = set()
    for line in text.splitlines():
        if line.startswith("Groups:"):
            for token in line.split()[1:]:
                try:
                    groups.add(int(token))
                except ValueError:
                    pass
    return groups


def peer_groups(pid: int, primary_gid: int | None = None) -> set[int]:
    groups: set[int] = set()
    if primary_gid is not None:
        groups.add(primary_gid)
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="ignore") as f:
            groups |= groups_from_status(f.read())
    except OSError:
        pass
    return groups


def encode(msg: dict) -> bytes:
    return (json.dumps(msg) + "\n").encode()


def decode_line(line: bytes) -> dict:
    try:
        msg = json.loads(line.decode("utf-8").strip())
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise IPCError("некорректный IPC-запрос") from e
    if not isinstance(msg, dict) or "op" not in msg:
        raise IPCError("IPC-запрос без op")
    if msg["op"] not in ALLOWED_OPS:
        raise IPCError(f"IPC-операция не разрешена: {msg.get('op')!r}")
    return msg
