"""Точка входа демона nexus-daemon (root, systemd)."""
from __future__ import annotations

import grp
import logging
import os
import signal
import sys

from nexus.common.config import DaemonConfig
from nexus.common.logging_setup import setup_logging
from nexus.daemon.manager import ConnectionManager
from nexus.ipc.server import IPCServer

log = logging.getLogger(__name__)


def _admin_gid() -> int | None:
    try:
        return grp.getgrnam("nexus-admin").gr_gid
    except KeyError:
        return None


def build_manager(cfg: DaemonConfig) -> ConnectionManager:
    return ConnectionManager(cfg)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    setup_logging("nexus-daemon")
    cfg = DaemonConfig.from_env()
    if "--dry-run" in argv:
        cfg.dry_run = True
    os.makedirs(cfg.runtime_dir, exist_ok=True)
    if os.geteuid() == 0:
        try:
            os.chmod(cfg.runtime_dir, 0o755)
        except OSError:
            pass
    os.makedirs(cfg.state_dir, exist_ok=True)
    manager = build_manager(cfg)

    def handle(op: str, uid: int | None, is_admin: bool) -> dict:
        if op == "status":
            return manager.snapshot()
        if op == "diagnostics":
            return manager.diagnostics()
        if op == "refresh_subscription":
            profiles = manager.refresh_subscriptions()
            return {"refreshed": profiles is not None,
                    "count": len(profiles) if profiles else 0}
        if op == "reconnect":
            import threading
            threading.Thread(target=manager.bootstrap, daemon=True).start()
            return {"reconnecting": True}
        return {}

    ipc = IPCServer(cfg.socket_path, handle, admin_socket_path=cfg.admin_socket,
                    admin_gid=_admin_gid())
    ipc.start()

    def _shutdown(signum, frame):
        log.info("получен сигнал %s, остановка демона", signum)
        manager.stop()
        ipc.stop()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        manager.run()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            ipc.stop()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
