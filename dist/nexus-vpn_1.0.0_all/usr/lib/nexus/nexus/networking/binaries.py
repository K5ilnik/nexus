"""Поиск системных бинарников с учётом /usr/sbin и /sbin (systemd PATH, sudo)."""
from __future__ import annotations

import shutil

_DEFAULT_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")


def resolve_binary(name: str, fallback: str | None = None) -> str:
    found = shutil.which(name)
    if found:
        return found
    for directory in _DEFAULT_DIRS:
        candidate = f"{directory}/{name}"
        import os
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return fallback or name
