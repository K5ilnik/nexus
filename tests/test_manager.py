"""Менеджер соединения с fake-prober/verifier/backend (dry-run runner, без сети/root)."""
import random

from nexus.common.config import DaemonConfig
from nexus.common.models import VLESSProfile
from nexus.core.state import State
from nexus.daemon.manager import ConnectionManager, backoff_delay
from nexus.health.probes import ProbeResult
from nexus.networking.runner import Runner
from nexus.subscriptions.store import SubscriptionStore


_IPS = {"A": "203.0.113.10", "B": "203.0.113.11", "C": "203.0.113.12"}


def _prof(name, port=443):
    return VLESSProfile(server=_IPS.get(name, "203.0.113.99"), port=port,
                        uuid="11111111-2222-3333-4444-555555555555", name=name)


def _prof_uri(p: VLESSProfile) -> str:
    return f"vless://{p.uuid}@{p.server}:{p.port}?encryption=none&security=tls&type=tcp#{p.name}"


class FakeProber:
    def __init__(self, results):
        self.results = results

    def probe(self, p):
        return self.results.get(p.id, ProbeResult(True, 50.0))


def _manager(tmp_path, verifier_results):
    cfg = DaemonConfig(dry_run=True)
    cfg.state_dir = str(tmp_path / "state")
    cfg.etc_dir = str(tmp_path / "etc")
    cfg.runtime_dir = str(tmp_path / "run")
    calls = {"n": 0}

    def verifier(urls):
        i = min(calls["n"], len(verifier_results) - 1)
        calls["n"] += 1
        return verifier_results[i]

    return ConnectionManager(
        cfg, runner=Runner(dry_run=True),
        store=SubscriptionStore(str(tmp_path / "state" / "subscriptions")),
        verifier=verifier, sleep=lambda s: None, rng=random.Random(1))


def test_bootstrap_connects_best(tmp_path):
    mgr = _manager(tmp_path, [ProbeResult(True, 42.0)])
    a, b = _prof("A"), _prof("B")
    mgr.store.save_new(_prof_uri(a) + "\n" + _prof_uri(b), count=2)
    profiles = mgr.load_profiles()
    probers = {"vless": FakeProber({profiles[0].id: ProbeResult(True, 200.0),
                                     profiles[1].id: ProbeResult(True, 30.0)})}
    assert mgr.bootstrap(probers) is True
    assert mgr.state == State.CONNECTED
    snap = mgr.snapshot()
    assert snap["state"] == "CONNECTED" and snap["protocol"] == "vless"
    assert snap["server_name"] == profiles[1].display_name
    assert snap["killswitch"] is True


def test_bootstrap_no_servers_does_not_brick(tmp_path):
    """Без серверов kill-switch НЕ включается, иначе нечем выйти в сеть."""
    mgr = _manager(tmp_path, [ProbeResult(False)])
    assert mgr.bootstrap({"vless": FakeProber({})}) is False
    assert mgr.state == State.FAILED
    assert mgr.firewall.applied is False


def test_killswitch_disabled_marker_prevents_arming(tmp_path):
    mgr = _manager(tmp_path, [ProbeResult(True, 10.0)])
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "killswitch.disabled").write_text("test")
    a = _prof("A")
    mgr.store.save_new(_prof_uri(a), count=1)
    profiles = mgr.load_profiles()
    probers = {"vless": FakeProber({profiles[0].id: ProbeResult(True, 10.0)})}
    assert mgr.bootstrap(probers) is True
    assert mgr.snapshot()["killswitch"] is False


def test_recovery_switches_after_verify_failures(tmp_path):
    # bootstrap ok; monitor fail x2 -> recover: тот же A fail, затем B ok
    seq = [ProbeResult(True, 50.0), ProbeResult(False), ProbeResult(False),
           ProbeResult(False), ProbeResult(True, 60.0)]
    mgr = _manager(tmp_path, seq)
    a, b = _prof("A"), _prof("B")
    mgr.store.save_new(_prof_uri(a) + "\n" + _prof_uri(b), count=2)
    profiles = mgr.load_profiles()
    probers = {"vless": FakeProber({profiles[0].id: ProbeResult(True, 10.0),
                                     profiles[1].id: ProbeResult(True, 100.0)})}
    assert mgr.bootstrap(probers)
    first = mgr.snapshot()["server_name"]
    mgr.monitor_once()
    mgr.monitor_once()
    assert mgr.state == State.CONNECTED
    assert mgr.snapshot()["server_name"] != first


def test_backend_crash_is_contained(tmp_path, monkeypatch):
    mgr = _manager(tmp_path, [ProbeResult(False)])
    a = _prof("A")
    mgr.store.save_new(_prof_uri(a), count=1)
    profiles = mgr.load_profiles()
    probers = {"vless": FakeProber({profiles[0].id: ProbeResult(True, 10.0)})}

    def boom(profile):
        raise RuntimeError("backend exploded")

    monkeypatch.setattr(mgr, "_start_backend", boom)
    # Не должно бросить исключение наружу.
    assert mgr.bootstrap(probers) is False
    assert mgr.state == State.FAILED


def test_refresh_merges_all_urls_base64_and_wireguard(tmp_path, vless_uri, wg_conf):
    import base64
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    def serve(payload: bytes):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, f"http://127.0.0.1:{srv.server_address[1]}/sub"

    s1, u1 = serve(base64.b64encode(vless_uri.encode()))
    s2, u2 = serve(wg_conf.encode())
    try:
        mgr = _manager(tmp_path, [ProbeResult(True, 10.0)])
        mgr.cfg.allow_http_loopback = True
        import os
        os.makedirs(mgr.cfg.etc_dir, exist_ok=True)
        with open(mgr.cfg.subscriptions_file, "w") as f:
            f.write(u1 + "\n" + u2 + "\n")
        profiles = mgr.refresh_subscriptions()
        assert profiles is not None and len(profiles) == 2
        assert {p.protocol for p in profiles} == {"vless", "wireguard"}
        # Сохранённое каноническое представление читается обратно без потерь.
        reloaded = mgr.load_profiles()
        assert len(reloaded) == 2
        assert {p.protocol for p in reloaded} == {"vless", "wireguard"}
    finally:
        s1.shutdown()
        s2.shutdown()


def test_selector_replace_removes_stale():
    from nexus.failover.selector import Selector
    a, b = _prof("A"), _prof("B")
    sel = Selector()
    sel.register([a, b])
    assert len(sel.snapshot()) == 2
    sel.register([a], replace=True)
    assert [s["id"] for s in sel.snapshot()] == [a.id]


def test_backoff_bounds():
    rng = random.Random(42)
    for attempt in range(12):
        d = backoff_delay(attempt, rng)
        assert 0 < d <= 75.0
