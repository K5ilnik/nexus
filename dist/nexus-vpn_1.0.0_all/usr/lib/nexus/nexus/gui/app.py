"""Nexus Tray + главное окно (Qt6/PySide6, запасные PyQt6/PyQt5).

Требования UX:
- три состояния трея: зелёный (работает), жёлтый (подключение/переключение), красный (ошибка/восстановление);
- простое русское окно без технических деталей и без кнопки отключения VPN;
- закрытие окна скрывает в трей, VPN не останавливает;
- диагностика — отдельное окно, доступ только root/группе nexus-admin (проверяет демон).
"""
from __future__ import annotations

import os
import sys
import time

from nexus.common.config import DaemonConfig
from nexus.common.errors import IPCError
from nexus.gui.qtcompat import (
    ALIGN_CENTER, ANTIALIASING, NO_PEN, TRANSPARENT, TRAY_TRIGGER, API,
    QAction, QApplication, QColor, QHBoxLayout, QIcon, QLabel, QListWidget,
    QMainWindow, QMenu, QMessageBox, QPainter, QPixmap, QPushButton,
    QSystemTrayIcon, QTextEdit, QTimer, QVBoxLayout, QWidget, exec_app,
)
from nexus.ipc.client import request

STATE_TEXT_RU = {
    "CONNECTED": ("VPN работает", "green"),
    "CONNECTING": ("Подключение…", "yellow"),
    "VERIFYING": ("Проверка соединения…", "yellow"),
    "CHECKING": ("Поиск лучшего сервера…", "yellow"),
    "BOOTSTRAPPING": ("Запуск…", "yellow"),
    "SWITCHING": ("Переключение сервера…", "yellow"),
    "RECOVERING": ("Восстановление соединения…", "red"),
    "FAILED": ("Соединение отсутствует", "red"),
    "STOPPED": ("Служба остановлена", "red"),
}


def status_style(state: str) -> str:
    return STATE_TEXT_RU.get(state, (state, "red"))[1]


def make_status_icon(style: str, size: int = 64) -> QIcon:
    pix = QPixmap(size, size)
    pix.fill(TRANSPARENT)
    p = QPainter(pix)
    p.setRenderHint(ANTIALIASING)
    colors = {"green": "#2e9e4f", "yellow": "#e8a317", "red": "#c93b3b"}
    p.setPen(NO_PEN)
    p.setBrush(QColor(colors.get(style, "#888888")))
    p.drawEllipse(6, 6, size - 12, size - 12)
    p.setBrush(QColor("#ffffff"))
    cx, cy = size // 2, size // 2
    if style == "green":
        p.drawEllipse(cx - 4, cy - 4, 8, 8)
    elif style == "yellow":
        p.drawRect(cx - 3, cy - 12, 6, 16)
        p.drawRect(cx - 3, cy + 8, 6, 6)
    else:
        p.drawRect(cx - 10, cy - 3, 20, 6)
    p.end()
    return QIcon(pix)


class StatusWindow(QMainWindow):
    def __init__(self, app: "TrayApp"):
        super().__init__()
        self.tray_app = app
        self.setWindowTitle("Nexus VPN")
        self.setMinimumSize(420, 320)
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(12)

        self.icon_label = QLabel()
        self.icon_label.setAlignment(ALIGN_CENTER)
        layout.addWidget(self.icon_label)

        self.status_label = QLabel("Подключение…")
        self.status_label.setAlignment(ALIGN_CENTER)
        font = self.status_label.font()
        font.setPointSize(18)
        font.setBold(True)
        self.status_label.setFont(font)
        layout.addWidget(self.status_label)

        self.details_label = QLabel("")
        self.details_label.setAlignment(ALIGN_CENTER)
        self.details_label.setWordWrap(True)
        layout.addWidget(self.details_label)

        self.event_label = QLabel("")
        self.event_label.setAlignment(ALIGN_CENTER)
        self.event_label.setWordWrap(True)
        layout.addWidget(self.event_label)

        diag_btn = QPushButton("Диагностика")
        diag_btn.setVisible(bool(os.environ.get("NEXUS_DIAGNOSTIC")))
        diag_btn.clicked.connect(app.open_diagnostics)
        layout.addWidget(diag_btn)
        layout.addStretch(1)

        hint = QLabel("VPN работает автоматически. Закрытие окна не отключает VPN.")
        hint.setAlignment(ALIGN_CENTER)
        layout.addWidget(hint)

    def closeEvent(self, event):  # noqa: N802 - Qt API
        event.ignore()
        self.hide()

    def update_from_snapshot(self, snap: dict) -> None:
        state = snap.get("state", "STOPPED")
        text, style = STATE_TEXT_RU.get(state, (state, "red"))
        self.status_label.setText(text)
        self.icon_label.setPixmap(make_status_icon(style, 96).pixmap(96, 96))
        lines = []
        if snap.get("server_name"):
            proto = {"vless": "VLESS", "wireguard": "WireGuard"}.get(str(snap.get("protocol")), "")
            lines.append(f"Сервер: {snap['server_name']}" + (f"  ·  {proto}" if proto else ""))
        if snap.get("latency_ms") is not None:
            lines.append(f"Задержка: {int(snap['latency_ms'])} мс")
        if snap.get("last_check_at"):
            lines.append(f"Последняя проверка: {time.strftime('%H:%M:%S', time.localtime(snap['last_check_at']))}")
        self.details_label.setText("\n".join(lines))
        self.event_label.setText(str(snap.get("last_event") or ""))


class DiagnosticsWindow(QMainWindow):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Nexus VPN — диагностика (администратор)")
        self.setMinimumSize(640, 480)
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        self.servers = QListWidget()
        layout.addWidget(self.servers)
        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        layout.addWidget(self.log_view)
        self.refresh_btn = QPushButton("Обновить")
        self.refresh_btn.clicked.connect(self.refresh)
        layout.addWidget(self.refresh_btn)

    def refresh(self, socket_path: str | None = None) -> None:
        cfg = DaemonConfig.from_env()
        try:
            data = request(socket_path or cfg.admin_socket, "diagnostics")
        except IPCError as e:
            QMessageBox.warning(
                self, "Диагностика",
                f"{e}\n\nДиагностика доступна root или участникам группы nexus-admin.")
            return
        self.servers.clear()
        for s in data.get("servers", []):
            lat = f"{int(s['latency_ms'])} мс" if s.get("latency_ms") is not None else "—"
            flag = " ● текущий" if s.get("current") else (" ⛔ отключён временно" if s.get("banned") else "")
            self.servers.addItem(f"{s['name']} ({s['protocol']}) — {lat}{flag}")
        events = data.get("events") or []
        self.log_view.setPlainText("\n".join(events))


class TrayApp:
    def __init__(self, socket_path: str | None = None):
        cfg = DaemonConfig.from_env()
        self.socket_path = socket_path or cfg.socket_path
        self.app = QApplication.instance() or QApplication(sys.argv)
        self.app.setQuitOnLastWindowClosed(False)
        self.window = StatusWindow(self)
        self.diagnostics_window: DiagnosticsWindow | None = None

        self.tray = QSystemTrayIcon()
        self.tray.setIcon(make_status_icon("yellow"))
        self.tray.setToolTip("Nexus VPN: подключение…")
        menu = QMenu()
        open_action = QAction("Статус VPN", self.app)
        open_action.triggered.connect(self.show_window)
        menu.addAction(open_action)
        diag_action = QAction("Диагностика (администратор)", self.app)
        diag_action.triggered.connect(self.open_diagnostics)
        menu.addAction(diag_action)
        menu.addSeparator()
        quit_tray = QAction("Скрыть значок (VPN продолжит работу)", self.app)
        quit_tray.triggered.connect(self.app.quit)
        menu.addAction(quit_tray)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda r: self.show_window() if r == TRAY_TRIGGER else None)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()
        self._timer = QTimer()
        self._timer.timeout.connect(self.poll)
        self._timer.start(2000)
        self.poll()

    def show_window(self) -> None:
        self.window.show()
        self.window.raise_()
        self.window.activateWindow()

    def open_diagnostics(self) -> None:
        if self.diagnostics_window is None:
            self.diagnostics_window = DiagnosticsWindow()
        self.diagnostics_window.refresh()
        self.diagnostics_window.show()

    def poll(self) -> None:
        try:
            snap = request(self.socket_path, "status", timeout=3)
        except IPCError:
            snap = {"state": "STOPPED", "last_event": "Служба Nexus недоступна"}
        state = snap.get("state", "STOPPED")
        text, style = STATE_TEXT_RU.get(state, (state, "red"))
        self.tray.setIcon(make_status_icon(style, 32))
        name = snap.get("server_name")
        self.tray.setToolTip(f"Nexus VPN: {text}" + (f" — {name}" if name else ""))
        self.window.update_from_snapshot(snap)

    def run(self) -> int:
        return exec_app(self.app)


def main(argv: list[str] | None = None) -> int:
    app = TrayApp()
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
