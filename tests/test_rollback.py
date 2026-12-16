"""Rollback-watchdog: устаревший токен не должен снимать свежую таблицу."""
import os

from nexus.firewall import rollback


def test_rollback_ignores_stale_token(tmp_path):
    (tmp_path / "killswitch.token").write_text("new-token")
    old_cwd = os.getcwd()
    try:
        # CommandError/отсутствие nft не должны достигаться: watchdog выходит раньше.
        rc = rollback.main(["1", str(tmp_path), "old-token"])
    finally:
        os.chdir(old_cwd)
    assert rc == 0
    assert not (tmp_path / "killswitch.disabled").exists()


def test_rollback_confirmed_token_exits_ok(tmp_path):
    (tmp_path / "killswitch.token").write_text("tok")
    (tmp_path / "confirmed").write_text("tok")
    assert rollback.main(["5", str(tmp_path), "tok"]) == 0
    assert not (tmp_path / "killswitch.disabled").exists()
