"""Безопасный запуск команд: список аргументов, без shell, с редактированием логов."""
from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass

from nexus.common.errors import CommandError
from nexus.common.redact import safe_argv

log = logging.getLogger(__name__)


@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class Runner:
    """dry_run=True: команды только журналируются (для тестов/проверки на рабочей системе)."""

    def __init__(self, dry_run: bool = False, timeout: float = 30.0):
        self.dry_run = dry_run
        self.timeout = timeout
        self.history: list[list[str]] = []

    def run(self, argv: list[str], *, check: bool = True, timeout: float | None = None,
            input_data: str | None = None) -> CommandResult:
        assert argv and isinstance(argv[0], str)
        self.history.append(list(argv))
        log.info("exec: %s", safe_argv(argv))
        if self.dry_run:
            return CommandResult(0, "", "")
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=timeout or self.timeout,
                shell=False, check=False, input=input_data,
            )
        except FileNotFoundError as e:
            raise CommandError(safe_argv(argv), 127, f"binary not found: {argv[0]}") from e
        except subprocess.TimeoutExpired as e:
            raise CommandError(safe_argv(argv), 124, "timeout") from e
        if check and proc.returncode != 0:
            from nexus.common.redact import redact
            raise CommandError(safe_argv(argv), proc.returncode, redact(proc.stderr)[:500])
        return CommandResult(proc.returncode, proc.stdout, proc.stderr)
