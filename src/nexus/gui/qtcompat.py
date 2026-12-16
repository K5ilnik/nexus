"""Совместимость Qt6 (PySide6 — приоритет) и запасных привязок PyQt6/PyQt5.

Спецификация требует PySide6 + Qt6; на Linux Mint 22 (Ubuntu 24.04) в apt
PySide6 отсутствует, поэтому GUI остаётся работоспособным и на PyQt6/PyQt5.
Все различия enum/API инкапсулированы здесь.
"""
from __future__ import annotations

API = ""
_IMPORT_ERROR: Exception | None = None

try:  # приоритет — PySide6 (Qt6)
    from PySide6.QtCore import QRectF, Qt, QTimer
    from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap
    from PySide6.QtWidgets import (
        QApplication, QHBoxLayout, QLabel, QListWidget, QMainWindow, QMenu,
        QMessageBox, QPushButton, QSystemTrayIcon, QTextEdit, QVBoxLayout, QWidget,
    )
    API = "PySide6"
except ImportError as _e1:  # pragma: no cover - зависит от системы
    _IMPORT_ERROR = _e1
    try:  # PyQt6 (Qt6)
        from PyQt6.QtCore import QRectF, Qt, QTimer
        from PyQt6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap
        from PyQt6.QtWidgets import (
            QApplication, QHBoxLayout, QLabel, QListWidget, QMainWindow, QMenu,
            QMessageBox, QPushButton, QSystemTrayIcon, QTextEdit, QVBoxLayout, QWidget,
        )
        API = "PyQt6"
    except ImportError as _e2:  # pragma: no cover
        _IMPORT_ERROR = _e2
        try:  # PyQt5 (Qt5) — есть в Linux Mint 22 по умолчанию
            from PyQt5.QtCore import QRectF, Qt, QTimer
            from PyQt5.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
            from PyQt5.QtWidgets import (
                QAction, QApplication, QHBoxLayout, QLabel, QListWidget, QMainWindow,
                QMenu, QMessageBox, QPushButton, QSystemTrayIcon, QTextEdit,
                QVBoxLayout, QWidget,
            )
            API = "PyQt5"
        except ImportError:  # pragma: no cover
            raise ImportError(
                "Не установлены привязки Qt (PySide6, PyQt6 или PyQt5). "
                "Установите python3-pyqt5 либо PySide6."
            ) from _IMPORT_ERROR


def _scoped(owner, scope: str, name: str):
    return getattr(getattr(owner, scope, owner), name)


ALIGN_CENTER = _scoped(Qt, "AlignmentFlag", "AlignCenter")
TRANSPARENT = _scoped(Qt, "GlobalColor", "transparent")
NO_PEN = _scoped(Qt, "PenStyle", "NoPen")
ROUND_CAP = _scoped(Qt, "PenCapStyle", "RoundCap")
ANTIALIASING = _scoped(QPainter, "RenderHint", "Antialiasing")
TRAY_TRIGGER = _scoped(QSystemTrayIcon, "ActivationReason", "Trigger")


def exec_app(app) -> int:
    return app.exec() if hasattr(app, "exec") else app.exec_()  # type: ignore[attr-defined]
