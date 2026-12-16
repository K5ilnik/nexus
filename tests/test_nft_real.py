"""Реальная проверка nftables-синтаксиса и повторного применения.

Требует user namespaces (unshare -rn). Если окружение их не разрешает —
тест пропускается, а не падает.
"""
import os
import shutil
import subprocess

import pytest

from nexus.common.config import DaemonConfig
from nexus.common.models import VLESSProfile
from nexus.firewall.nftables import build_ruleset


def _nft():
    return shutil.which("nft") or ("/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else None)


def _unshare():
    return shutil.which("unshare")


@pytest.fixture
def nft_env(tmp_path):
    nft = _nft()
    unshare = _unshare()
    if not nft or not unshare:
        pytest.skip("nft/unshare недоступны")
    probe = subprocess.run([unshare, "-rn", nft, "list", "ruleset"],
                           capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("user namespaces недоступны в этом окружении")
    return nft, unshare


def test_real_nft_syntax_and_atomic_replace(nft_env, tmp_path):
    nft, unshare = nft_env
    rules = build_ruleset(DaemonConfig(), [("203.0.113.10", 443, "tcp")],
                          dns_servers=("192.168.1.1",))
    first = tmp_path / "rules1.nft"
    first.write_text(rules)

    check = subprocess.run([unshare, "-rn", nft, "-c", "-f", str(first)],
                           capture_output=True, text=True)
    assert check.returncode == 0, check.stderr

    rules2 = build_ruleset(DaemonConfig(), [("198.51.100.20", 443, "tcp")],
                           dns_servers=("192.168.1.1",))
    second = tmp_path / "rules2.nft"
    second.write_text(rules2)

    # Один namespace: применяем оба набора и смотрим итоговую цепочку.
    script = (
        f"'{nft}' -f '{first}' && "
        f"'{nft}' -f '{second}' && "
        f"'{nft}' list chain inet nexus output"
    )
    result = subprocess.run([unshare, "-rn", "sh", "-c", script],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "198.51.100.20" in result.stdout
    assert "203.0.113.10" not in result.stdout
