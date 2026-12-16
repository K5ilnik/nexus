"""Атомарное хранение подписок: новая версия -> fsync -> rename; прошлые версии; откат."""
from __future__ import annotations

import glob
import hashlib
import json
import logging
import os
import time

from nexus.common.errors import SubscriptionError

log = logging.getLogger(__name__)


class SubscriptionStore:
    def __init__(self, directory: str, keep_history: int = 3):
        self.directory = directory
        self.keep_history = keep_history
        os.makedirs(directory, exist_ok=True)

    @property
    def current_path(self) -> str:
        return os.path.join(self.directory, "current.txt")

    @property
    def manifest_path(self) -> str:
        return os.path.join(self.directory, "manifest.json")

    def _history_files(self) -> list[str]:
        return sorted(glob.glob(os.path.join(self.directory, "prev-*.txt")))

    def _atomic_write(self, path: str, data: bytes) -> None:
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.rename(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _write_manifest(self, data: bytes, count: int) -> dict:
        manifest = {
            "fetched_at": int(time.time()),
            "sha256": hashlib.sha256(data).hexdigest(),
            "profiles": count,
        }
        self._atomic_write(self.manifest_path, json.dumps(manifest).encode())
        return manifest

    def save_new(self, text: str, count: int) -> dict:
        data = text.encode("utf-8")
        if os.path.exists(self.current_path):
            try:
                with open(self.current_path, "rb") as f:
                    previous = f.read()
                if previous != data:
                    # time_ns + pid исключают потерю версий при быстрых сохранениях.
                    prev = os.path.join(
                        self.directory, f"prev-{time.time_ns()}-{os.getpid()}.txt")
                    self._atomic_write(prev, previous)
            except OSError:
                pass
        self._atomic_write(self.current_path, data)
        files = self._history_files()
        for old in files[: max(0, len(files) - self.keep_history)]:
            try:
                os.unlink(old)
            except OSError:
                pass
        return self._write_manifest(data, count)

    def load_current(self) -> str | None:
        try:
            with open(self.current_path, encoding="utf-8") as f:
                return f.read()
        except (OSError, UnicodeDecodeError):
            return None

    def manifest(self) -> dict | None:
        try:
            with open(self.manifest_path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return None

    def rollback(self) -> str:
        files = self._history_files()
        if not files:
            raise SubscriptionError("нет предыдущей рабочей версии подписки для отката")
        latest = files[-1]
        with open(latest, encoding="utf-8") as f:
            text = f.read()
        data = text.encode("utf-8")
        self._atomic_write(self.current_path, data)
        # Манифест должен соответствовать фактически активной версии.
        self._write_manifest(data, self._count_profiles(text))
        return text

    @staticmethod
    def _count_profiles(text: str) -> int:
        try:
            from nexus.parsers.detect import parse_subscription_text
            return len(parse_subscription_text(text))
        except Exception:
            return 0

    def has_current(self) -> bool:
        return os.path.exists(self.current_path) and os.path.getsize(self.current_path) > 0
