"""Управление процессом sing-box: старт/стоп только списком аргументов, без shell.

Готовность определяется реальным признаком (интерфейс/порт), а не безусловной
пятисекундной паузой.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import subprocess
import threading
import time
from typing import Callable

from nexus.common.errors import BackendError
from nexus.common.redact import redact

log = logging.getLogger(__name__)


class SingBoxProcess:
    def __init__(self, binary: str, config_path: str):
        self.binary = binary
        self.config_path = config_path
        self._proc: subprocess.Popen | None = None
        self._log_thread: threading.Thread | None = None
        self._stop = threading.Event()

    def start(self, ready_check: Callable[[], bool] | None = None,
              ready_timeout: float = 6.0) -> None:
        if self._proc and self._proc.poll() is None:
            return
        if not os.path.exists(self.binary):
            raise BackendError(f"sing-box не найден: {self.binary}")
        self._proc = subprocess.Popen(
            [self.binary, "run", "-c", self.config_path],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            shell=False, start_new_session=True,
        )
        self._stop.clear()
        self._log_thread = threading.Thread(target=self._reader, daemon=True)
        self._log_thread.start()
        deadline = time.time() + ready_timeout
        while time.time() < deadline:
            if self._proc.poll() is not None:
                raise BackendError(f"sing-box завершился сразу (код {self._proc.returncode})")
            if ready_check is None or ready_check():
                return
            time.sleep(0.05)
        if ready_check is not None:
            raise BackendError("sing-box не поднял туннель за отведённое время")

    def _reader(self) -> None:
        if not self._proc or not self._proc.stdout:
            return
        for line in self._proc.stdout:
            if self._stop.is_set():
                break
            log.info("sing-box: %s", redact(line.rstrip())[:300])

    def is_running(self) -> bool:
        return bool(self._proc and self._proc.poll() is None)

    def stop(self) -> None:
        self._stop.set()
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.send_signal(signal.SIGTERM)
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        self._proc = None


def free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def write_config_atomic(config: dict, path: str) -> None:
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(config, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
