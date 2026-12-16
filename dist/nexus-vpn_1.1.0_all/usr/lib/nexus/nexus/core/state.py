"""Конечный автомат состояний соединения."""
from __future__ import annotations

import enum
import threading
from typing import Callable


class State(enum.Enum):
    STOPPED = "STOPPED"
    BOOTSTRAPPING = "BOOTSTRAPPING"
    CHECKING = "CHECKING"
    CONNECTING = "CONNECTING"
    VERIFYING = "VERIFYING"
    CONNECTED = "CONNECTED"
    SWITCHING = "SWITCHING"
    RECOVERING = "RECOVERING"
    FAILED = "FAILED"


# Разрешённые переходы. FAILED/STOPPED — терминальные для попытки, не для процесса.
TRANSITIONS: dict[State, set[State]] = {
    State.STOPPED: {State.BOOTSTRAPPING},
    State.BOOTSTRAPPING: {State.CHECKING, State.CONNECTING, State.FAILED, State.STOPPED},
    State.CHECKING: {State.CONNECTING, State.FAILED, State.BOOTSTRAPPING},
    State.CONNECTING: {State.VERIFYING, State.FAILED, State.RECOVERING},
    State.VERIFYING: {State.CONNECTED, State.RECOVERING, State.FAILED},
    State.CONNECTED: {State.SWITCHING, State.RECOVERING, State.CHECKING, State.STOPPED},
    State.SWITCHING: {State.CONNECTING, State.VERIFYING, State.FAILED},
    State.RECOVERING: {State.CONNECTING, State.CHECKING, State.FAILED, State.BOOTSTRAPPING},
    State.FAILED: {State.BOOTSTRAPPING, State.RECOVERING, State.STOPPED},
}


class StateMachine:
    def __init__(self, initial: State = State.STOPPED):
        self._state = initial
        self._lock = threading.Lock()
        self._listeners: list[Callable[[State, State], None]] = []
        self.history: list[tuple[State, State]] = []

    @property
    def state(self) -> State:
        with self._lock:
            return self._state

    def on_change(self, fn: Callable[[State, State], None]) -> None:
        self._listeners.append(fn)

    def transition(self, target: State) -> bool:
        with self._lock:
            current = self._state
            if target == current:
                return True
            if target not in TRANSITIONS.get(current, set()):
                return False
            self._state = target
            self.history.append((current, target))
        for fn in list(self._listeners):
            try:
                fn(current, target)
            except Exception:
                pass
        return True

    def force(self, target: State) -> bool:
        """Только для bootstrap/аварийных путей, где автомат иначе застревает."""
        with self._lock:
            current = self._state
            self._state = target
            self.history.append((current, target))
        for fn in list(self._listeners):
            try:
                fn(current, target)
            except Exception:
                pass
        return True
