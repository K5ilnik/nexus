"""Менеджер соединения: конечный автомат, bootstrap, мониторинг, восстановление, failover.

Ключевые гарантии:
- ни одна ошибка backend/firewall не роняет демон (всё ловится в цикле);
- kill-switch включается только когда известны endpoint'ы серверов (иначе
  машина осталась бы без сети и без возможности подключиться);
- при первом включении запускается watchdog, который снимет таблицу, если
  подключение не подтвердилось, и запретит повторное включение до перезагрузки;
- все операции сериализованы, IPC-запросы не гоняются с главным циклом.
"""
from __future__ import annotations

import logging
import os
import random
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from typing import Callable

from nexus.common.config import DaemonConfig
from nexus.common.errors import NexusError
from nexus.common.models import ServerProfile, VLESSProfile
from nexus.common.redact import redact
from nexus.core.singbox.config_gen import build_tun_config
from nexus.core.singbox.process_manager import SingBoxProcess, write_config_atomic
from nexus.core.singbox.validator import validate_config_dict
from nexus.core.state import State, StateMachine
from nexus.core.wireguard.backend import WireGuardBackend
from nexus.failover.selector import Selector
from nexus.firewall.nftables import FirewallManager
from nexus.health.probes import ProbeResult, verify_through_vpn
from nexus.networking.binaries import resolve_binary
from nexus.networking.runner import Runner
from nexus.parsers.detect import parse_subscription_text
from nexus.subscriptions.fetcher import fetch_text
from nexus.subscriptions.store import SubscriptionStore

log = logging.getLogger(__name__)


def backoff_delay(attempt: int, rng: random.Random | None = None) -> float:
    """Ограниченный exponential backoff с jitter: 2,4,8,...cap 60."""
    rng = rng or random
    base = min(2.0 ** max(attempt, 0), 60.0)
    return base * rng.uniform(0.75, 1.25)


class SingBoxBackend:
    def __init__(self, cfg: DaemonConfig, runner: Runner):
        self.cfg = cfg
        self.runner = runner
        self._proc: SingBoxProcess | None = None
        self._current: VLESSProfile | None = None

    @property
    def config_path(self) -> str:
        return os.path.join(self.cfg.runtime_dir, "singbox.json")

    def _interface_ready(self) -> bool:
        ip = resolve_binary("ip", "/usr/sbin/ip")
        r = self.runner.run([ip, "link", "show", self.cfg.tun_interface], check=False, timeout=5)
        return r.returncode == 0

    def start(self, p: VLESSProfile) -> None:
        os.makedirs(self.cfg.runtime_dir, exist_ok=True)
        config = build_tun_config(p, tun_interface=self.cfg.tun_interface)
        if not self.runner.dry_run:
            validate_config_dict(config, self.cfg.singbox_binary, self.runner)
            write_config_atomic(config, self.config_path)
            self.stop()
            self._proc = SingBoxProcess(self.cfg.singbox_binary, self.config_path)
            self._proc.start(ready_check=self._interface_ready, ready_timeout=8.0)
        self._current = p

    def stop(self) -> None:
        if self._proc:
            self._proc.stop()
            self._proc = None
        self._current = None

    def is_running(self) -> bool:
        if self.runner.dry_run:
            return self._current is not None
        return bool(self._proc and self._proc.is_running())


class ConnectionManager:
    def __init__(self, cfg: DaemonConfig, runner: Runner | None = None,
                 firewall: FirewallManager | None = None,
                 selector: Selector | None = None,
                 store: SubscriptionStore | None = None,
                 verifier: Callable[[tuple[str, ...]], ProbeResult] | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 rng: random.Random | None = None):
        self.cfg = cfg
        self.runner = runner or Runner(dry_run=cfg.dry_run)
        self.firewall = firewall or FirewallManager(cfg, self.runner)
        self.selector = selector or Selector(min_hold_s=cfg.min_hold_s, hysteresis_ratio=cfg.hysteresis_ratio)
        self.store = store or SubscriptionStore(cfg.subscriptions_dir)
        self.verifier = verifier or (lambda urls: verify_through_vpn(urls, quorum=2, timeout=6.0))
        self.sleep = sleep
        self.rng = rng or random.Random()
        self.sm = StateMachine()
        self.singbox = SingBoxBackend(cfg, self.runner)
        self.wireguard = WireGuardBackend(self.runner, cfg.wg_dir, cfg.wg_interface)
        self._backend = None
        self._active: ServerProfile | None = None
        self._profiles: list[ServerProfile] = []
        self._last_latency_ms: float | None = None
        self._last_check_at: float | None = None
        self._last_event: str = "Ожидание запуска"
        self._events: deque[str] = deque(maxlen=50)
        self._verify_failures = 0
        self._recover_attempt = 0
        self._cycle_failures = 0
        self._lock = threading.Lock()
        self._op_lock = threading.RLock()
        self._stop = threading.Event()
        self._watchdog_started = False
        self._watchdog_token = ""
        self._killswitch_disabled = False
        self._killswitch_armed = False
        self.sm.on_change(self._on_state_change)

    # --- события/состояние для IPC ---
    def _on_state_change(self, old: State, new: State) -> None:
        self._push_event(f"Состояние: {old.value} → {new.value}")

    def _push_event(self, text: str) -> None:
        with self._lock:
            self._last_event = redact(text)
            self._events.append(self._last_event)

    @property
    def state(self) -> State:
        return self.sm.state

    def snapshot(self) -> dict:
        with self._lock:
            active = self._active if self.sm.state != State.FAILED else None
            return {
                "state": self.sm.state.value,
                "server_name": active.display_name if active else None,
                "protocol": active.protocol if active else None,
                "latency_ms": round(self._last_latency_ms, 1) if self._last_latency_ms else None,
                "last_check_at": self._last_check_at,
                "last_event": self._last_event,
                "backend_running": self._backend_running(),
                "killswitch": self._killswitch_armed and not self._killswitch_is_disabled(),
            }

    def diagnostics(self) -> dict:
        snap = self.snapshot()
        snap.update({
            "firewall_applied": self.firewall.is_applied(),
            "firewall_endpoints": len(getattr(self.firewall, "last_endpoints", [])),
            "killswitch_disabled": self._killswitch_disabled,
            "servers": self.selector.snapshot(),
            "events": list(self._events)[-20:],
            "subscription": self.store.manifest(),
            "dry_run": self.cfg.dry_run,
        })
        return snap

    def _backend_running(self) -> bool:
        if self._backend is None:
            return False
        try:
            return bool(self._backend.is_running())
        except Exception:
            return False

    # --- пауза с реакцией на SIGTERM ---
    def _pause(self, seconds: float) -> None:
        if self.sleep is time.sleep:
            self._stop.wait(seconds)
        else:
            self.sleep(seconds)

    # --- подписки ---
    def load_subscription_urls(self) -> list[str]:
        try:
            with open(self.cfg.subscriptions_file, encoding="utf-8") as f:
                return [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
        except OSError:
            return []

    def load_profiles(self) -> list[ServerProfile]:
        text = self.store.load_current()
        if not text:
            return []
        try:
            return parse_subscription_text(text)
        except NexusError as e:
            self._push_event("Сохранённая подписка повреждена, нужен повторный импорт")
            log.warning("cached subscription invalid: %s", redact(str(e)))
            return []

    def refresh_subscriptions(self) -> list[ServerProfile] | None:
        """Скачать ВСЕ настроенные URL, объединить профили, атомарно сохранить.
        При полном провале предыдущая подписка остаётся нетронутой."""
        with self._op_lock:
            urls = self.load_subscription_urls()
            if not urls:
                self._push_event("Подписки не настроены администратором")
                return None
            texts: list[str] = []
            merged: list[ServerProfile] = []
            errors = 0
            for url in urls:
                try:
                    text = fetch_text(url, allow_http_loopback=self.cfg.allow_http_loopback)
                    profiles = parse_subscription_text(text)
                    if not profiles:
                        raise NexusError("пустая подписка")
                    texts.append(text)
                    merged.extend(profiles)
                except Exception as e:
                    errors += 1
                    log.warning("subscription refresh failed: %s", redact(str(e)))
            if not merged:
                self._push_event("Обновление подписки не удалось, используется прежняя версия")
                return None
            unique: dict[str, ServerProfile] = {}
            for p in merged:
                unique.setdefault(p.id, p)
            # Каноническое представление: корректно смешивает VLESS/Base64/WG из разных URL.
            from nexus.parsers.render import render_profile_text
            combined = render_profile_text(list(unique.values()))
            try:
                self.store.save_new(combined, count=len(unique))
            except OSError as e:
                self._push_event("Не удалось сохранить подписку")
                log.error("store save failed: %s", e)
                return None
            self._profiles = list(unique.values())
            self.selector.register(self._profiles, replace=True)
            suffix = f", ошибок: {errors}" if errors else ""
            self._push_event(f"Подписка обновлена: серверов {len(unique)}{suffix}")
            return self._profiles

    # --- пробы ---
    def probe_profile(self, p: ServerProfile, probers: dict | None = None) -> ProbeResult:
        probers = probers or {}
        if p.protocol == "vless":
            prober = probers.get("vless")
            if prober is None:
                from nexus.daemon.probers import VLESSProber
                prober = VLESSProber(self.cfg.singbox_binary, self.runner)
            return prober.probe(p)
        prober = probers.get("wireguard")
        if prober is None:
            from nexus.daemon.probers import WireGuardProber
            prober = WireGuardProber(self.wireguard, self.cfg.probe_urls, dry_run=self.runner.dry_run)
        return prober.probe(p)

    def probe_all(self, profiles: list[ServerProfile], probers: dict | None = None) -> None:
        self.selector.register(profiles)
        for p in profiles:
            try:
                result = self.probe_profile(p, probers)
            except Exception as e:
                log.warning("probe crashed for %s: %s", p.display_name, type(e).__name__)
                result = ProbeResult(False, None, "probe crashed")
            self.selector.record_result(p.id, result.ok, result.latency_ms)
            log.info("probe %s %s ok=%s latency=%s", p.protocol, p.display_name,
                     result.ok, result.latency_ms)

    # --- kill-switch ---
    def _runtime_file(self, name: str) -> str:
        return os.path.join(self.cfg.runtime_dir, name)

    def _killswitch_is_disabled(self) -> bool:
        return os.path.exists(self._runtime_file("killswitch.disabled"))

    def _start_watchdog(self) -> None:
        if self.runner.dry_run:
            self._watchdog_started = True
            return
        os.makedirs(self.cfg.runtime_dir, exist_ok=True)
        token = uuid.uuid4().hex
        try:
            # Останавливаем watchdog предыдущего запуска демона, если он ещё жив.
            try:
                with open(self._runtime_file("watchdog.pid"), encoding="utf-8") as f:
                    old_pid = int(f.read().strip())
                if old_pid > 1 and old_pid != os.getpid():
                    os.kill(old_pid, 15)
            except (OSError, ValueError):
                pass
            with open(self._runtime_file("killswitch.token"), "w", encoding="utf-8") as f:
                f.write(token)
            for stale in ("confirmed",):
                try:
                    os.unlink(self._runtime_file(stale))
                except OSError:
                    pass
            proc = subprocess.Popen(
                [sys.executable, "-m", "nexus.firewall.rollback",
                 str(self.cfg.killswitch_watchdog_s), self.cfg.runtime_dir, token],
                start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                with open(self._runtime_file("watchdog.pid"), "w", encoding="utf-8") as f:
                    f.write(str(proc.pid))
            except OSError:
                pass
            self._watchdog_token = token
            self._watchdog_started = True
            self._push_event(
                f"Kill Switch включён; аварийный откат через {self.cfg.killswitch_watchdog_s} с")
        except OSError as e:
            log.warning("rollback watchdog не запустился: %s", e)

    def _confirm_watchdog(self) -> None:
        if not self._watchdog_token or self.runner.dry_run:
            return
        try:
            os.makedirs(self.cfg.runtime_dir, exist_ok=True)
            with open(self._runtime_file("confirmed"), "w", encoding="utf-8") as f:
                f.write(self._watchdog_token)
        except OSError:
            pass

    def _arm_killswitch(self, profiles: list[ServerProfile]) -> bool:
        if not profiles:
            return False
        if self._killswitch_disabled or self._killswitch_is_disabled():
            self._killswitch_disabled = True
            self._killswitch_armed = False
            return False
        try:
            self.firewall.apply_for(profiles)
        except Exception as e:
            log.error("kill-switch apply failed: %s", redact(str(e)))
            self._push_event("Не удалось включить защиту трафика; VPN продолжит работу")
            # Ранее применённая таблица могла остаться активной.
            try:
                self._killswitch_armed = bool(self.firewall.is_applied())
            except Exception:
                self._killswitch_armed = False
            return False
        self._killswitch_armed = True
        if not self._watchdog_started:
            self._start_watchdog()
        return True

    # --- подключение ---
    def _start_backend(self, p: ServerProfile) -> None:
        self._stop_backends()
        if p.protocol == "vless":
            assert isinstance(p, VLESSProfile)
            self.singbox.start(p)
            self._backend = self.singbox
        else:
            self.wireguard.start(p)  # type: ignore[arg-type]
            self._backend = self.wireguard
        self._active = p

    def _stop_backends(self) -> None:
        try:
            self.singbox.stop()
        except Exception:
            pass
        try:
            self.wireguard.stop()
        except Exception:
            pass
        self._backend = None
        self._active = None

    def attempt_connect(self, p: ServerProfile) -> bool:
        """CONNECTING -> VERIFYING -> CONNECTED. Kill-switch применяется до старта
        backend и не снимается при переключении."""
        with self._op_lock:
            if self.sm.state != State.CONNECTING:
                self.sm.force(State.CONNECTING)
            self._arm_killswitch(self._profiles or [p])
            try:
                self._start_backend(p)
            except Exception as e:
                log.error("backend start failed for %s: %s", p.display_name, redact(str(e)))
                self._stop_backends()
                self.selector.record_result(p.id, False, None)
                self._push_event("Не удалось запустить VPN-движок")
                return False
            self.sm.force(State.VERIFYING)
            try:
                result = self.verifier(self.cfg.probe_urls)
            except Exception as e:
                log.warning("verifier failed: %s", e)
                result = ProbeResult(False, None, "verifier error")
            self._last_check_at = time.time()
            if result.ok:
                self._last_latency_ms = result.latency_ms
                self._verify_failures = 0
                self._recover_attempt = 0
                self.selector.record_result(p.id, True, result.latency_ms)
                self.selector.set_current(p.id)
                self.sm.force(State.CONNECTED)
                self._confirm_watchdog()
                self._push_event(f"VPN подключён ({p.display_name})")
                return True
            self.selector.record_result(p.id, False, None)
            self._push_event("Проверка через VPN не пройдена")
            self._stop_backends()
            return False

    def bootstrap(self, probers: dict | None = None) -> bool:
        with self._op_lock:
            self.sm.force(State.BOOTSTRAPPING)
            profiles = self.load_profiles()
            if not profiles:
                # Первичное скачивание ДО kill-switch: иначе нечем выйти в сеть.
                profiles = self.refresh_subscriptions() or []
            if not profiles:
                self._active = None
                self.sm.force(State.FAILED)
                self._push_event("Нет доступных серверов. Защита не включена, чтобы не оставить без сети")
                return False
            self._profiles = profiles
            self.selector.register(profiles, replace=True)
            self._arm_killswitch(profiles)
            self.sm.force(State.CHECKING)
            self.probe_all(profiles, probers)
            chosen = self.selector.pick(force=True)
            if chosen is None:
                self._active = None
                self.sm.force(State.FAILED)
                self._push_event("Ни один сервер не прошёл проверку")
                return False
            if self.attempt_connect(chosen):
                return True
            return self.recover(probers)

    def recover(self, probers: dict | None = None, max_attempts: int = 6) -> bool:
        """Восстановление: тот же сервер -> следующий лучший, с backoff+jitter.
        Kill-switch не снимается."""
        with self._op_lock:
            current = self._active or self.selector.current
            for attempt in range(max_attempts):
                if self._stop.is_set():
                    return False
                self.sm.force(State.RECOVERING)
                if attempt > 0:
                    self._pause(backoff_delay(attempt, self.rng))
                if attempt == 0 and current is not None:
                    target = current
                else:
                    target = self.selector.pick(force=True)
                if target is None:
                    break
                if target is not current:
                    self.sm.force(State.SWITCHING)
                if self.attempt_connect(target):
                    return True
                current = target
            self._active = None
            self.sm.force(State.FAILED)
            self._push_event("Восстановление не удалось: трафик заблокирован, повтор по расписанию")
            return False

    def switch(self, probers: dict | None = None) -> bool:
        with self._op_lock:
            if self.sm.state == State.CONNECTED:
                self.sm.force(State.SWITCHING)
            target = self.selector.pick()
            if target is None or (self._active and target.id == self._active.id):
                if self.sm.state == State.SWITCHING:
                    self.sm.force(State.CONNECTED)
                return self.sm.state == State.CONNECTED
            if self.attempt_connect(target):
                return True
            return self.recover(probers)

    def monitor_once(self) -> None:
        """Одна итерация мониторинга: реальная проверка передачи данных через VPN."""
        with self._op_lock:
            if self.sm.state != State.CONNECTED:
                return
            try:
                result = self.verifier(self.cfg.probe_urls)
            except Exception:
                result = ProbeResult(False, None, "verifier error")
            self._last_check_at = time.time()
            if result.ok:
                self._verify_failures = 0
                self._last_latency_ms = result.latency_ms
                if self._active:
                    self.selector.record_result(self._active.id, True, result.latency_ms)
                return
            self._verify_failures += 1
            self._push_event("Мониторинг: соединение через VPN не отвечает")
            if self._active:
                self.selector.record_result(self._active.id, False, None)
            if self._verify_failures >= 2 or not self._backend_running():
                self._verify_failures = 0
                self.recover()

    def refresh_due(self) -> bool:
        manifest = self.store.manifest()
        if manifest is None:
            return True
        return (time.time() - float(manifest.get("fetched_at", 0))) > self.cfg.subscription_refresh_hours * 3600

    def _wait_for_network(self, timeout: int | None = None) -> None:
        if self.runner.dry_run:
            return
        ip = resolve_binary("ip", "/usr/sbin/ip")
        deadline = time.time() + (timeout if timeout is not None else self.cfg.network_wait_s)
        while time.time() < deadline and not self._stop.is_set():
            r = self.runner.run([ip, "route", "show", "default"], check=False, timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                return
            self._stop.wait(2)
        self._push_event("Сеть ещё не готова, продолжаю попытки в фоне")

    def run(self, probers: dict | None = None) -> None:
        """Главный цикл демона. Не блокирует загрузку ОС: все ожидания в фоне."""
        self._wait_for_network()
        while not self._stop.is_set():
            try:
                if self.sm.state != State.CONNECTED:
                    if self.bootstrap(probers):
                        self._cycle_failures = 0
                    else:
                        self._cycle_failures += 1
                        self._pause(backoff_delay(min(self._cycle_failures, 5), self.rng))
                    continue
                self._cycle_failures = 0
                self.monitor_once()
                if self.sm.state == State.CONNECTED and self.refresh_due():
                    self.refresh_subscriptions()
                self._pause(self.cfg.monitor_interval_s)
            except Exception:
                log.exception("manager loop error")
                self.sm.force(State.FAILED)
                self._pause(5)

    def stop(self) -> None:
        self._stop.set()
        with self._op_lock:
            self._stop_backends()
        # Kill-switch при завершении НЕ снимаем автоматически: защита остаётся до
        # штатного uninstall (postrm) — это требование спецификации.
        self.sm.force(State.STOPPED)
