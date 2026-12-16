# Архитектура Nexus VPN Manager

```
systemd (multi-user, до GUI)
└── nexus-daemon (root, единственная привилегированная служба)
    ├── ConnectionManager   — конечный автомат, мониторинг, восстановление
    ├── Selector (failover) — скоринг, EMA задержки, гистерезис, min-hold, бан/перетест
    ├── Probers             — VLESS: короткий sing-box+socks5 HTTPS; WG: поднятый интерфейс+HTTPS
    ├── SingBoxBackend      — sing-box check + TUN (auto_route/strict_route), VLESS outbound
    ├── WireGuardBackend    — санитизированный .conf (белый список полей) -> wg-quick
    ├── FirewallManager     — nft table inet nexus (одна транзакция), rollback-watchdog
    ├── SubscriptionStore   — атомарно (tmp+fsync+rename, 0600), 3 прошлые версии, откат
    └── IPCServer           — два Unix-сокета: /run/nexus/nexus.sock (0666, только status)
                              и /run/nexus/nexus.sock.admin (0660 root:nexus-admin,
                              diagnostics/refresh/reconnect; группы через /proc/<pid>/status)

Пользовательская сессия (без привилегий)
└── nexus-gui (PySide6; запасные PyQt6/PyQt5) — трей (Cinnamon SNI), окно статуса, окно диагностики
    └── IPCClient poll 2с -> только status/diagnostics, никаких команд shell
```

## Ключевые решения и trade-off

1. **Kill-switch прежде всего.** `attempt_connect` применяет nft *до* старта
   backend, и при переключении таблица переписывается атомарно для нового
   endpoint — окно без защиты не образуется. Исключения только: lo, DHCP
   (v4/v6), LAN-приватные сети, туннельные интерфейсы, endpoint'ы всех
   известных серверов (все A/AAAA, IP:порт/протокол), системный DNS из
   resolv.conf (только для разрешения endpoint; DNS приложений идёт в туннель
   и hijack-ится sing-box/WG-маршрутом). В output нет правила «разрешить всё
   established» — старые прямые соединения не переживают включение VPN.
   IPv6 вне туннеля подпадает под общий drop. Правила генерируются для
   nftables >= 1.0.6 с атомарным `destroy table inet nexus`; для старых
   версий — fallback delete + apply.
2. **Проверка = передача данных.** CONNECTED только после ≥2 успешных HTTPS
   (quorum) через туннель. Появление интерфейса/процесса недостаточно.
3. **Failover без флаппинга.** EMA задержки, штраф за неудачи в скоринге,
   min-hold 120с для здорового текущего, гистерезис 30% преимущества,
   бан после 3 неудач подряд (600с ×2ⁿ, cap), восстановление бана успешной пробой.
4. **Подписки недоверенны.** Отдельный parser на формат; неизвестное
   отклоняется диагностикой. WG: белый список полей, PostUp/PreDown
   игнорируются с предупреждением и не переносятся в генерируемый конфиг.
5. **Секреты.** URL подписки — только `/etc/nexus/subscriptions.conf` (0600),
   ввод скрыто (`nexus-admin add`, не argv). Логи прогоняются через
   `RedactFilter`. UUID/ключи отсутствуют в repr и IPC-снапшоте.
6. **Watchdog.** При первом применении kill-switch отдельный процесс
   (`nexus.firewall.rollback`) ждёт 120с файл `confirmed` с текущим токеном
   в runtime_dir; демон пишет его после первой успешной VERIFYING.
   Не подтвердилось — таблица `nexus` снимается, в runtime_dir остаётся
   маркер `killswitch.disabled`, и защита не включается повторно до
   перезагрузки (runtime_dir — tmpfs). Устаревший watchdog после перезапуска
   демона видит смену токена и завершается, не трогая свежую таблицу.

## Известные компромиссы

- Первое скачивание подписки при пустом кэше идёт до kill-switch (нужен выход
  в сеть); при наличии кэша boot-сценарий использует кэш, обновление — через VPN.
- DNS-исключение из resolv.conf разрешает запросы к системному резолверу
  напрямую; это минимальный служебный трафик, требуемый для разрешения endpoint.
- VLESS-пробы выполняются последовательно (по одному sing-box процессу):
  надёжнее, но медленнее при больших подписках.
- GUI-трей зависит от SNI-заглушки DE (Cinnamon поддерживает).
- В Ubuntu 24.04 / Linux Mint 22 в apt нет `python3-pyside6`, поэтому пакет
  зависит от `python3-pyqt5 | python3-pyqt6 | python3-pyside6...`; код
  использует PySide6 при наличии (приоритет) с совместимым слоем
  `gui/qtcompat.py` для PyQt6/PyQt5, а не несуществующий пакет в Depends.

## Проверка на живой системе (не выполнялась в рабочей среде разработки)

Требуется root-машина с настоящими серверами; в рабочей среде эти действия
запрещены ТЗ §14. Чек-лист:

1. `sing-box check` на реальных VLESS URI из подписки (TLS/REALITY/WS/gRPC/Vision).
2. В netns: при выключенном туннеле — нет прямого выхода в интернет, нет
   DNS/IPv6 утечек, DHCP и LAN работают; после `pkill sing-box` трафик
   остаётся заблокирован; восстановление после потери Wi-Fi.
3. Переключение VLESS↔WireGuard, перезагрузка после отключения питания.
4. `nft list table inet nexus` до/после uninstall; правила UFW не задеты.
