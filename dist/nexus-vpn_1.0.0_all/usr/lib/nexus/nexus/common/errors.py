"""Типизированные ошибки Nexus. Сообщения никогда не содержат секретов."""


class NexusError(Exception):
    """Базовая ошибка продукта."""


class ParseError(NexusError):
    """Невозможно разобрать входную конфигурацию."""


class ValidationError(NexusError):
    """Конфигурация не проходит обязательную проверку."""


class BackendError(NexusError):
    """Ошибка VPN-backend (sing-box / WireGuard)."""


class FirewallError(NexusError):
    """Ошибка nftables."""


class SubscriptionError(NexusError):
    """Ошибка загрузки/обработки подписки."""


class IPCError(NexusError):
    """Ошибка IPC."""


class CommandError(NexusError):
    def __init__(self, argv_redacted: str, returncode: int, stderr_redacted: str = ""):
        super().__init__(f"команда завершилась с кодом {returncode}: {argv_redacted}")
        self.argv_redacted = argv_redacted
        self.returncode = returncode
        self.stderr_redacted = stderr_redacted
