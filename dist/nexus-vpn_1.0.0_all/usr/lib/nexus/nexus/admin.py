"""Административный CLI: nexus-admin add/list/remove/grant/revoke.

URL подписки НЕ передаётся аргументом командной строки (не попадает в ps/history):
вводится скрыто через getpass или читается из stdin/file по явному флагу админа.
"""
from __future__ import annotations

import getpass
import os
import re
import subprocess
import sys
from urllib.parse import urlsplit

_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def _etc_dir() -> str:
    return os.environ.get("NEXUS_ETC_DIR", "/etc/nexus")


def _path() -> str:
    return os.path.join(_etc_dir(), "subscriptions.conf")


def _is_https(url: str) -> bool:
    p = urlsplit(url)
    return p.scheme == "https" and bool(p.hostname)


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        return []


def _write_lines(path: str, lines: list[str]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            for ln in lines:
                f.write(ln + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def cmd_add(from_file: str | None = None) -> int:
    try:
        if from_file:
            with open(from_file, encoding="utf-8") as f:
                url = f.read().strip()
        elif not sys.stdin.isatty():
            url = sys.stdin.read().strip()
        else:
            url = getpass.getpass("URL подписки (HTTPS, ввод скрыт): ").strip()
    except OSError as e:
        print(f"Ошибка чтения файла: {e}", file=sys.stderr)
        return 2
    if not url or not _is_https(url):
        print("Ошибка: нужен корректный HTTPS URL подписки", file=sys.stderr)
        return 2
    lines = _read_lines(_path())
    if url in lines:
        print("Эта подписка уже добавлена")
        return 0
    lines.append(url)
    _write_lines(_path(), lines)
    host = urlsplit(url).hostname or "***"
    print(f"Подписка добавлена (хост: {host}). URL не отображается из соображений безопасности.")
    print("Перезапустите службу: sudo systemctl restart nexus-daemon")
    return 0


def cmd_list() -> int:
    lines = _read_lines(_path())
    if not lines:
        print("Подписки не настроены")
        return 0
    for i, url in enumerate(lines, 1):
        print(f"{i}. хост={urlsplit(url).hostname or '***'} (URL скрыт)")
    return 0


def cmd_remove(index_s: str) -> int:
    try:
        index = int(index_s)
    except ValueError:
        print("Ошибка: номер подписки должен быть числом", file=sys.stderr)
        return 2
    lines = _read_lines(_path())
    if not (1 <= index <= len(lines)):
        print("Ошибка: нет подписки с таким номером", file=sys.stderr)
        return 2
    lines.pop(index - 1)
    _write_lines(_path(), lines)
    print("Подписка удалена")
    return 0


def cmd_grant(user: str) -> int:
    """Добавить пользователя в группу nexus-admin (диагностика GUI)."""
    if not _USER_RE.match(user):
        print("Ошибка: некорректное имя пользователя", file=sys.stderr)
        return 2
    try:
        subprocess.run(["usermod", "-aG", "nexus-admin", user], check=True, timeout=20)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"Ошибка: не удалось изменить группы ({e})", file=sys.stderr)
        return 1
    print(f"Пользователь {user} добавлен в nexus-admin. Нужен повторный вход в сеанс.")
    return 0


def cmd_revoke(user: str) -> int:
    if not _USER_RE.match(user):
        print("Ошибка: некорректное имя пользователя", file=sys.stderr)
        return 2
    try:
        subprocess.run(["gpasswd", "-d", user, "nexus-admin"], check=True, timeout=20)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"Ошибка: не удалось изменить группы ({e})", file=sys.stderr)
        return 1
    print(f"Пользователь {user} удалён из nexus-admin")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("Использование: nexus-admin add [--from-file FILE] | list | remove N | grant USER | revoke USER")
        return 2
    cmd = argv[0]
    if cmd == "add":
        from_file = None
        if "--from-file" in argv:
            idx = argv.index("--from-file")
            if idx + 1 >= len(argv):
                print("Ошибка: после --from-file нужен путь", file=sys.stderr)
                return 2
            from_file = argv[idx + 1]
        return cmd_add(from_file)
    if cmd == "list":
        return cmd_list()
    if cmd == "remove":
        if len(argv) < 2:
            print("Ошибка: укажите номер подписки", file=sys.stderr)
            return 2
        return cmd_remove(argv[1])
    if cmd == "grant":
        if len(argv) < 2:
            print("Ошибка: укажите пользователя", file=sys.stderr)
            return 2
        return cmd_grant(argv[1])
    if cmd == "revoke":
        if len(argv) < 2:
            print("Ошибка: укажите пользователя", file=sys.stderr)
            return 2
        return cmd_revoke(argv[1])
    print(f"Неизвестная команда: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
