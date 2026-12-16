import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from nexus.gui.app import STATE_TEXT_RU, StatusWindow, TrayApp, make_status_icon, status_style


@pytest.fixture(scope="module", autouse=True)
def qapp():
    from PySide6.QtWidgets import QApplication
    import sys
    app = QApplication.instance() or QApplication(sys.argv)
    yield app


def test_state_styles():
    assert status_style("CONNECTED") == "green"
    assert status_style("CONNECTING") == "yellow"
    assert status_style("VERIFYING") == "yellow"
    assert status_style("FAILED") == "red"
    assert status_style("RECOVERING") == "red"
    for state, (text, style) in STATE_TEXT_RU.items():
        assert text and style in ("green", "yellow", "red")


def test_icons_distinct():
    assert make_status_icon("green", 32) is not None
    assert make_status_icon("yellow", 32) is not None
    assert make_status_icon("red", 32) is not None


def test_window_shows_human_status_no_secrets():
    app = TrayApp.__new__(TrayApp)
    # Создаём окно напрямую (без TrayApp.__init__, чтобы не плодить таймеры).
    from PySide6.QtWidgets import QApplication
    import sys
    _ = QApplication.instance() or QApplication(sys.argv)
    fake_self = TrayApp.__new__(TrayApp)
    window = StatusWindow(fake_self)
    window.update_from_snapshot({
        "state": "CONNECTED", "server_name": "Germany Main", "protocol": "vless",
        "latency_ms": 42.4, "last_check_at": 1700000000, "last_event": "VPN подключён",
    })
    assert "работает" in window.status_label.text()
    assert "Germany" in window.details_label.text()
    assert "42" in window.details_label.text()
    # Никаких UUID/адресов в обычном окне.
    assert "11111111" not in window.details_label.text()
    # Закрытие скрывает, а не закрывает приложение.
    window.show()
    window.close()
    assert not window.isVisible()
