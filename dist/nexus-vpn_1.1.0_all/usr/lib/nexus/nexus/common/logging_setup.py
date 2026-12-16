from __future__ import annotations

import logging
import logging.handlers
import os
import sys


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            from nexus.common.redact import redact
            record.msg = redact(str(record.msg))
            record.args = tuple(redact(str(a)) if isinstance(a, str) else a for a in (record.args or ()))
        except Exception:
            pass
        return True


def setup_logging(prog: str = "nexus") -> logging.Logger:
    logger = logging.getLogger("nexus")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(fmt)
    handler.addFilter(RedactFilter())
    logger.addHandler(handler)
    # journald подхватит stderr при запуске через systemd.
    logger.propagate = False
    return logger
