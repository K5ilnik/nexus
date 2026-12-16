"""Проверка конфигурации официальным инструментом: `sing-box check -c <file>`."""
from __future__ import annotations

import json
import logging
import os
import tempfile

from nexus.common.errors import ValidationError
from nexus.common.redact import redact
from nexus.networking.runner import Runner

log = logging.getLogger(__name__)


def validate_config_dict(config: dict, binary: str, runner: Runner | None = None) -> None:
    """Записывает временный файл 0600, проверяет, удаляет. Без бинаря — только
    структурная проверка (в проде отсутствие бинаря = ошибка установки)."""
    # Структурная проверка в любом случае.
    if not isinstance(config.get("outbounds"), list) or not config["outbounds"]:
        raise ValidationError("sing-box config: нет outbounds")
    if runner is not None and runner.dry_run:
        return
    if not os.path.exists(binary):
        raise ValidationError(f"sing-box не найден по пути {binary}; установите официальный пакет SagerNet")
    fd, path = tempfile.mkstemp(prefix="nexus-singbox-", suffix=".json")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(config, f)
        r = Runner(dry_run=False)
        result = r.run([binary, "check", "-c", path], check=False, timeout=20)
        if result.returncode != 0:
            raise ValidationError(f"sing-box check провалился: {redact(result.stderr)[:400]}")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
