import time

from nexus.common.models import VLESSProfile
from nexus.core.state import State, StateMachine
from nexus.failover.selector import Selector


def _prof(name, port):
    return VLESSProfile(server=f"{name}.example.com", port=port,
                        uuid="11111111-2222-3333-4444-555555555555", name=name)


def test_state_transitions_valid_and_invalid():
    sm = StateMachine()
    assert sm.transition(State.BOOTSTRAPPING)
    assert sm.transition(State.CHECKING)
    assert sm.transition(State.CONNECTING)
    assert sm.transition(State.VERIFYING)
    assert sm.transition(State.CONNECTED)
    # Прямой переход CONNECTED->BOOTSTRAPPING запрещён автоматом.
    assert not sm.transition(State.BOOTSTRAPPING)
    assert sm.transition(State.RECOVERING)


def test_selector_min_hold_and_hysteresis():
    a, b = _prof("A", 443), _prof("B", 443)
    sel = Selector(min_hold_s=120, hysteresis_ratio=0.30)
    sel.register([a, b])
    now = time.time()
    sel.record_result(a.id, True, 100.0, now)
    sel.record_result(b.id, True, 90.0, now)  # чуть лучше, но не существенно
    picked = sel.pick(now=now, force=True)
    assert picked.id == b.id  # force выбирает лучший скор (B: 90 < 100)
    # Дальше проверяем удержание без force:
    sel.set_current(a.id, now=now)
    now2 = now + 10  # внутри min_hold
    assert sel.pick(now=now2).id == a.id
    now3 = now + 200  # удержание истекло, но преимущество B лишь 10% < 30% гистерезиса
    assert sel.pick(now=now3).id == a.id


def test_selector_switch_when_much_better_or_current_bad():
    a, b = _prof("A", 443), _prof("B", 443)
    sel = Selector(min_hold_s=120, hysteresis_ratio=0.30)
    sel.register([a, b])
    now = time.time()
    sel.record_result(a.id, True, 500.0, now)
    sel.record_result(b.id, True, 50.0, now)
    sel.set_current(a.id, now=now)
    # Преимущество 90% >> гистерезиса, но min_hold ещё не истёк и A здоров -> держим A
    assert sel.pick(now=now + 10).id == a.id
    # А теперь A начал падать
    sel.record_result(a.id, False, None, now + 11)
    assert sel.pick(now=now + 12).id == b.id


def test_selector_ban_after_failures_and_retest():
    a, b = _prof("A", 443), _prof("B", 443)
    sel = Selector(ban_threshold=3, ban_base_s=600)
    sel.register([a, b])
    now = time.time()
    sel.record_result(b.id, True, 80.0, now)
    for _ in range(3):
        sel.record_result(a.id, False, None, now)
    assert sel.stats_for(a.id).is_banned(now)
    assert sel.pick(now=now, force=True).id == b.id
    # После бана успешная проба реанимирует сервер.
    sel.record_result(a.id, True, 40.0, now + 700)
    assert not sel.stats_for(a.id).is_banned(now + 700)


def test_flap_protection_single_spike():
    a, b = _prof("A", 443), _prof("B", 443)
    sel = Selector(min_hold_s=120, hysteresis_ratio=0.30)
    sel.register([a, b])
    now = time.time()
    sel.record_result(a.id, True, 100.0, now)
    sel.record_result(b.id, True, 110.0, now)
    sel.set_current(a.id, now=now)
    sel.record_result(a.id, True, 900.0, now + 5)  # единичный всплеск: EMA не прыгает
    assert sel.latency_of(a.id) if hasattr(sel, "latency_of") else sel.stats_for(a.id).latency_ms < 400
    assert sel.pick(now=now + 6).id == a.id
