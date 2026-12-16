"""Rollback-watchdog: если после применения kill-switch подтверждение не пришло
за N секунд, таблица nexus удаляется, а в runtime-каталог пишется маркер
killswitch.disabled, чтобы демон не включал защиту повторно до перезагрузки.

Запуск: python3 -m nexus.firewall.rollback <seconds> <token_dir> <token>
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

from nexus.networking.binaries import resolve_binary


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    seconds = int(argv[0]) if argv else 120
    token_dir = argv[1] if len(argv) > 1 else "/run/nexus"
    token = argv[2] if len(argv) > 2 else ""
    confirmed_path = os.path.join(token_dir, "confirmed")
    disabled_path = os.path.join(token_dir, "killswitch.disabled")
    token_path = os.path.join(token_dir, "killswitch.token")
    deadline = time.time() + seconds
    while time.time() < deadline:
        # Если демон перезапустился и выпустил новый токен, этот watchdog устарел
        # и не должен снимать свежую таблицу.
        try:
            with open(token_path, encoding="utf-8") as f:
                if token and f.read().strip() != token:
                    return 0
        except OSError:
            pass
        try:
            with open(confirmed_path, encoding="utf-8") as f:
                if f.read().strip() == token:
                    return 0
        except OSError:
            pass
        time.sleep(1)
    nft = resolve_binary("nft", "/usr/sbin/nft")
    subprocess.run([nft, "delete", "table", "inet", "nexus"], check=False, timeout=15)
    try:
        os.makedirs(token_dir, exist_ok=True)
        with open(disabled_path, "w", encoding="utf-8") as f:
            f.write("rollback watchdog: kill-switch отключён до перезагрузки\n")
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
