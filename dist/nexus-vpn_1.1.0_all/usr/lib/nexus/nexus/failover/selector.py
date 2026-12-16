"""Выбор сервера: задержка + стабильность, гистерезис, удержание, временный бан.

Принципы:
- единичный всплеск задержки не вызывает переключения;
- текущий сервер держится минимум min_hold_s, если он здоров;
- новый сервер выбирается только при существенном преимуществе (> hysteresis);
- после >=3 неудач подряд сервер временно исключается (бан с экспонентой),
  по истечении бана снова тестируется пробами.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from nexus.common.models import ServerProfile


@dataclass
class ServerStats:
    server_id: str
    latency_ms: float | None = None
    successes: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    banned_until: float = 0.0
    ban_streak: int = 0
    last_test_at: float = 0.0
    last_ok_at: float = 0.0
    selected_count: int = 0

    @property
    def score(self) -> float:
        """Меньше — лучше. Штраф за неудачи существеннее голой задержки."""
        base = self.latency_ms if self.latency_ms is not None else 10_000.0
        return base + self.consecutive_failures * 1_000.0 + self.failures * 10.0

    def is_banned(self, now: float) -> bool:
        return now < self.banned_until


class Selector:
    def __init__(self, min_hold_s: float = 120.0, hysteresis_ratio: float = 0.30,
                 ban_threshold: int = 3, ban_base_s: float = 600.0):
        self.min_hold_s = min_hold_s
        self.hysteresis_ratio = hysteresis_ratio
        self.ban_threshold = ban_threshold
        self.ban_base_s = ban_base_s
        self._stats: dict[str, ServerStats] = {}
        self._profiles: dict[str, ServerProfile] = {}
        self._current_id: str | None = None
        self._selected_at: float = 0.0
        self._lock = threading.Lock()

    def register(self, profiles: list[ServerProfile], replace: bool = False) -> None:
        with self._lock:
            new_ids = {p.id for p in profiles}
            if replace:
                for sid in list(self._profiles):
                    if sid not in new_ids:
                        del self._profiles[sid]
                        self._stats.pop(sid, None)
                if self._current_id not in new_ids:
                    self._current_id = None
            for p in profiles:
                self._profiles[p.id] = p
                self._stats.setdefault(p.id, ServerStats(server_id=p.id))

    def stats_for(self, server_id: str) -> ServerStats:
        with self._lock:
            return self._stats.setdefault(server_id, ServerStats(server_id=server_id))

    def record_result(self, server_id: str, ok: bool, latency_ms: float | None = None,
                      now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            st = self._stats.setdefault(server_id, ServerStats(server_id=server_id))
            st.last_test_at = now
            if ok:
                st.successes += 1
                st.consecutive_failures = 0
                st.ban_streak = 0
                st.banned_until = 0.0
                st.last_ok_at = now
                if latency_ms is not None:
                    # EMA сглаживает единичные всплески.
                    st.latency_ms = latency_ms if st.latency_ms is None else 0.7 * st.latency_ms + 0.3 * latency_ms
            else:
                st.failures += 1
                st.consecutive_failures += 1
                if st.consecutive_failures >= self.ban_threshold:
                    st.ban_streak += 1
                    st.banned_until = now + self.ban_base_s * (2 ** min(st.ban_streak - 1, 4))
                    st.consecutive_failures = 0  # после бана проверяем заново

    def _ranked(self, now: float) -> list[ServerStats]:
        items = [s for s in self._stats.values()
                 if s.server_id in self._profiles and not s.is_banned(now)]
        return sorted(items, key=lambda s: s.score)

    def pick(self, now: float | None = None, force: bool = False) -> ServerProfile | None:
        now = time.time() if now is None else now
        with self._lock:
            ranked = self._ranked(now)
            if not ranked:
                return None
            current = self._stats.get(self._current_id or "")
            best = ranked[0]
            chosen = best
            if (current is not None and not force and current.server_id != best.server_id
                    and not current.is_banned(now)):
                held_for = now - self._selected_at
                healthy = current.consecutive_failures == 0 and current.latency_ms is not None
                # Гистерезис: преимущество должно быть заметным.
                advantage = (current.score - best.score) / max(current.score, 1.0)
                if held_for < self.min_hold_s and healthy:
                    chosen = current
                elif advantage < self.hysteresis_ratio and healthy:
                    chosen = current
            if chosen.server_id != self._current_id:
                self._current_id = chosen.server_id
                self._selected_at = now
                chosen.selected_count += 1
            return self._profiles.get(chosen.server_id)

    @property
    def current(self) -> ServerProfile | None:
        with self._lock:
            return self._profiles.get(self._current_id or "")

    def current_id(self) -> str | None:
        with self._lock:
            return self._current_id

    def set_current(self, server_id: str, now: float | None = None) -> None:
        with self._lock:
            if server_id != self._current_id:
                self._current_id = server_id
                self._selected_at = time.time() if now is None else now
                st = self._stats.get(server_id)
                if st:
                    st.selected_count += 1

    def snapshot(self) -> list[dict]:
        with self._lock:
            out = []
            now = time.time()
            for sid, p in self._profiles.items():
                st = self._stats.get(sid, ServerStats(server_id=sid))
                out.append({
                    "id": sid,
                    "name": p.display_name,
                    "protocol": p.protocol,
                    "latency_ms": round(st.latency_ms, 1) if st.latency_ms is not None else None,
                    "successes": st.successes,
                    "failures": st.failures,
                    "banned": st.is_banned(now),
                    "current": sid == self._current_id,
                })
            return sorted(out, key=lambda d: (not d["current"], d["latency_ms"] is None))
