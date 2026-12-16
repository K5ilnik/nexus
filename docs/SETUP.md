# Первоначальная настройка (один раз, администратор)

> Обычному пользователю делать ничего не нужно.

1. Установите зависимости и пакет, sing-box — официальным скриптом:

   ```bash
   sudo apt install -y python3 python3-pyqt5 nftables iproute2 wireguard-tools curl ca-certificates
   sudo sh scripts/install-singbox.sh
   sudo apt install ./dist/nexus-vpn_1.1.0_all.deb
   ```

2. Добавьте URL подписки. URL **нельзя** передавать аргументом команды
   (он попадёт в `ps` и историю shell) — введите его в скрытый промпт:

   ```bash
   sudo nexus-admin add
   # URL подписки (HTTPS, ввод скрыт): <вставьте>
   ```

   Поддерживаются: список VLESS URI (plain и Base64), WireGuard `.conf` по HTTPS
   (несколько `.conf`/`[Peer]` в одной подписке поддерживаются; смешивать
   можно несколько URL — профили объединяются).
   Диагностика в GUI доступна root или участникам группы `nexus-admin`:
   `sudo nexus-admin grant ИМЯ_ПОЛЬЗОВАТЕЛЯ` (нужен повторный вход в сеанс).

3. Перезапустите службу и войдите в рабочий стол:

   ```bash
   sudo systemctl restart nexus-daemon
   journalctl -u nexus-daemon -f   # контроль: CONNECTED без раскрытия секретов
   ```

4. Проверка глазами пользователя: после входа в систему открывается окно
   Nexus VPN с вращающимся индикатором. Когда демон подтвердит подключение,
   через 3 секунды окно само свернётся в трей, а значок станет зелёным.
   Если подключения нет — окно остаётся открытым и продолжает анимироваться.

## Если что-то не так

- Трей красный: `journalctl -u nexus-daemon` + диагностика из меню трея
  (нужны права root или группа `nexus-admin`).
- sing-box не найден: `sudo sh /usr/share/doc/nexus-vpn/install-singbox.sh`.
- Полностью без сети после первой установки: подождите 120 секунд —
  сработает аварийный откат kill-switch (и до перезагрузки защита не
  включится повторно); затем смотрите журнал.

## Удаление

```bash
sudo apt remove nexus-vpn   # служба и таблица nexus убраны, подписки сохранены
sudo apt purge nexus-vpn    # + /etc/nexus и /var/lib/nexus полностью
```
