"""IPC-клиент для GUI/трея."""
from __future__ import annotations

import json
import socket

from nexus.common.errors import IPCError


def request(socket_path: str, op: str, timeout: float = 5.0) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(socket_path)
            s.sendall((json.dumps({"op": op}) + "\n").encode())
            data = b""
            while b"\n" not in data:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    except (OSError, socket.timeout) as e:
        raise IPCError("демон Nexus недоступен") from e
    try:
        result = json.loads(data.decode("utf-8").strip().splitlines()[0])
    except (UnicodeDecodeError, json.JSONDecodeError, IndexError) as e:
        raise IPCError("некорректный ответ демона") from e
    if not result.get("ok"):
        raise IPCError(result.get("error", "ошибка демона"))
    return result
