<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>Каждое приложение, его дочерние процессы и WSL 2 — в своём прокси-канале</strong><br />
  Прозрачный прокси для отдельных приложений в Windows и постоянный Kill Switch уровня ядра — встроенное ядро, наследование процессов, AI Exit Guard и прозрачный DNS без правки системного прокси, TUN-адаптера и MITM-сертификатов
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="#скачивание-и-быстрый-старт">📥 Скачать</a> · <a href="#основные-возможности">✨ Возможности</a> · <a href="./docs/en/features.md">📖 Все функции (EN)</a> · <a href="./docs/en/themes.md">🎨 Темы (EN)</a> · <a href="./docs/en/cli.md">🖥️ CLI (EN)</a> · <a href="./docs/en/security.md">🛡️ Безопасность (EN)</a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <a href="./README.zh-TW.md">繁體中文</a> · <a href="./README.en.md">English</a> · <strong>Русский</strong> · <a href="./CHANGELOG.md">Журнал изменений</a>
</p>

</div>

---

## Скриншоты

| Обзор (чистота IP, AI-проверка и режим) | Правила приложений (прозрачный прокси, WSL 2 и прямой обход) |
| :---: | :---: |
| ![Antlane Dashboard](docs/screenshots/dashboard.png) | ![Antlane App Rules](docs/screenshots/rules.png) |

| Журнал соединений (однострочный поток и SNI-сниффинг) | Статистика трафика (графики и разбивка по правилам/приложениям) |
| :---: | :---: |
| ![Antlane Connections](docs/screenshots/connections.png) | ![Antlane Traffic Stats](docs/screenshots/traffic-stats.png) |

---

## Зачем нужен Antlane?

При работе с AI IDE, агентами (Cursor, Claude Desktop, VS Code, CLI-утилитами) и нативными программами Windows обычные прокси сталкиваются с тремя проблемами:

- **Прямые утечки и локальный DNS**: нативные клиенты и среды выполнения (Node.js, Python, Go, Rust) часто игнорируют системный прокси, резолвят DNS локально или обходят прокси через IPv6 и QUIC.
- **Утечка дочерних процессов**: агенты постоянно запускают `cmd.exe`, `powershell.exe`, MCP-серверы, Git и `curl`; после выхода промежуточного лаунчера обычное отслеживание PID теряет цепочку.
- **Fail-Open при сбоях**: при падении прокси, остановке службы или перезагрузке Windows приложения могут пойти напрямую и раскрыть реальный IP, а глобальный TUN/VPN часто конфликтует с другим ПО.

| Возможность | Системный прокси Windows | Глобальный TUN / VPN | **Antlane** |
| :--- | :---: | :---: | :---: |
| Покрытие нативных / CLI / Agent приложений | ✗ | ✓ | **✓ (перехват WinDivert на уровне ядра)** |
| Без виртуального TUN-адаптера и конфликтов VPN | ✓ | ✗ | **✓** |
| Без MITM (без корневых CA и расшифровки HTTPS) | ✓ | ✓ | **✓ (SNI/Host из первого пакета)** |
| Полное наследование дочерних процессов | ✗ | Только глобально | **✓ (дерево процессов + Job Objects)** |
| Постоянная блокировка утечек (Kill Switch) | ✗ | Редко | **✓ (постоянный WFP Kill Switch)** |
| Split-Lane по правилам, WSL 2 и AI Exit Guard | ✗ | Ограничено | **✓ (встроено)** |

---

## Основные возможности

- **Прозрачный прокси без MITM**: WinDivert 2.2 перехватывает TCP/UDP выбранных приложений (`.exe`, папка, MSIX `PackageFamily`, фильтры для общих сред, условные правила по доменам/IP/портам и массовое добавление) без правки системного прокси, TUN-адаптера и корневых сертификатов.
- **Наследование процессов и CLI-обёртки**: передача правил дочерним процессам (`cmd`, `powershell`, MCP, Git) через дерево процессов и вложенные Job Objects; `antlane run` для разовых сессий и `antlane shim` для прозрачных обёрток (`claude`, `codex`, `git` и др.).
- **Постоянный Kill Switch уровня ядра**: правила Windows Filtering Platform (WFP) сохраняют блокировку Fail-Closed при сбоях, принудительной остановке службы и перезагрузках Windows.
- **Прозрачный DNS, QUIC и 3-уровневая защита IPv6**: перехват DNS без изменения настроек адаптера (`Redir-Host` / `Fake-IP` + синхронизация NRPT), блокировка DoT/DoQ, отключение QUIC по умолчанию с опцией включения на правило и 3-уровневая блокировка IPv6.
- **Встроенное ядро, пресеты и автоматизация**: управляемое ядро mihomo (подписки, 7 протоколов ссылок, кросс-профильные узлы, мультипротокольные отдельные прокси, цепочки dialer-proxy и пользовательские группы с динамическим кросс-профильным отбором и балансировкой), независимые пресеты, автопереключение по Wi-Fi / шлюзу / VPN / категории сети и защита доступа из LAN.
- **Split-Lane, прямой обход и прокси WSL 2**: перенаправление или блокировка трафика внутри правила (по дочернему процессу, доменам, IP/портам или пресетам) через запасной выход или локальный `DIRECT`; встроенный прокси WSL 2 и белые списки Tailscale / LAN.
- **AI Exit Guard и наглядная диагностика**: проверка чистоты выходного IP и доступности ChatGPT / Claude / Gemini с автоматической тревогой, блокировкой или переключением; живая карта каналов, диагностика в один клик, дерево процессов и статистика трафика за 65 дней.
- **Лёгкий интерфейс и защита**: Rust + Tauri v2 + Windows 11 Mica, встроенные и пользовательские темы, облегчённый режим в трее, 3-уровневая изоляция Named Pipe, шифрование DPAPI, зашифрованные резервные копии и безопасное автообновление.

> Подробное описание всех функций, ограничений и безопасности см. в [Full Features (EN)](./docs/en/features.md) и [Security Guide (EN)](./docs/en/security.md) (также доступно на [китайском](./docs/features.md)).

---

## Скачивание и быстрый старт

Скачайте последний релиз со страницы [GitHub Releases](https://github.com/lprensoft/antlane/releases) (оба варианта поддерживают безопасное автообновление и статически линкуют MSVC runtime):

### Вариант 1: Установщик Windows (рекомендуется)

1. Скачайте `Antlane-<version>-windows-x64-setup.exe` и `SHA256SUMS.txt`.
2. Запустите мастер установки — он установит программу в `C:\Program Files\Antlane` и зарегистрирует службу `AntlaneService` (автозапуск без UAC).
3. Запустите Antlane, импортируйте подписку в **«Подписки»** (или добавьте свой сервер в **«Прокси»**), затем добавьте нужные программы в **«Правила приложений»**.

### Вариант 2: Портативная версия (ZIP)

1. Скачайте `Antlane-<version>-windows-x64.zip` и `SHA256SUMS.txt`.
2. Распакуйте в отдельную **несистемную папку** (например, `D:\Tools\Antlane\`), оставив все бинарные файлы и драйвер рядом.
3. Запустите `antlane.exe` и подтвердите UAC. Для автозапуска без UAC установите службу Windows в **«Настройки»**.

> [!NOTE]
> **SmartScreen и проверка контрольных сумм**: у Antlane пока нет коммерческого сертификата подписи кода, поэтому SmartScreen может показать предупреждение при первом запуске. Сверьте хеш файла по `SHA256SUMS.txt` (`Get-FileHash .\Antlane-* -Algorithm SHA256`). Драйвер `WinDivert64.sys` берётся из официально подписанного релиза WinDivert 2.2.2 и проверяется по SHA-256 при сборке.

---

## Быстрый старт с CLI

Установщик может добавить `antlane.com` в `PATH` (также поддерживается `antlane.exe`) для прозрачного проксирования консольных команд и переключения пресетов:

```powershell
# Прозрачный прокси для любой команды и её дочерних процессов (строгий режим)
antlane run --fail-closed -t Japan curl -v https://api.ip.sb

# Включить User PATH и создать CLI-обёртку (запускайте `claude` напрямую в новом терминале)
antlane shim path enable
antlane shim add claude --strict -t Japan

# Список и переключение пресетов
antlane preset list
antlane preset use Work
```

> Полный справочник `antlane run` / `shim` / `preset` / `inbound` / `antlane-service.exe` доступен в [CLI Guide (EN)](./docs/en/cli.md).

> [!WARNING]
> **Экстренная разблокировка (Emergency Unlock)**: используйте только для восстановления сети, если приложение с Kill Switch не может подключиться при остановленной или неисправной службе. Команда `antlane-service.exe unlock-all` (или кнопка **Settings → Emergency Unlock** в GUI) не только удаляет все постоянные фильтры WFP, но и **сохраняет на диск** отключение Kill Switch во **всех пресетах**, отключение активных правил `Block`, сброс политики по умолчанию `Block` на `Direct` и отключение сетевой автоматизации (защита LAN Exposure Guard сохраняется). После восстановления включите нужные политики и автоматизацию обратно в GUI или восстановите резервную копию. Точные пути запуска для установщика, портативной версии и сборки из исходников см. в [Security Guide (EN)](./docs/en/security.md).

---

## Архитектура и сборка из исходников

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"AntlaneControl / AntlaneUser IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["Движок antlane-core"]
        WD["WinDivert 2.2 (TCP/UDP + Прозрачный DNS 53)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP Relay, прямой обход и DNS-прокси"]
        WSL["Смешанный канал WSL 2"] --> KERNEL
        WFP["6-уровневый WFP Kill Switch (BLOCK / PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / Встроенный DNS"| KERNEL["Встроенное ядро (Профили / Шаблоны / Группы / Свои прокси)"]
    KERNEL --> REMOTE["Удалённые прокси-узлы / AI-проверка / Прямой выход"]
```

**Требования**: Windows 10 / 11 (x64), права администратора, [Rust](https://www.rust-lang.org/tools/install) (Edition 2021 + MSVC Build Tools), [Node.js](https://nodejs.org/) (v18+) и WebView2 Runtime (опционально NSIS 3 для сборки `-setup.exe`).

> Структуру workspace, пошаговую сборку и скрипты упаковки релизов см. в [Architecture & Build (EN)](./docs/en/building.md).

---

## Сообщество

- **Ошибки и предложения**: сообщайте о багах и предлагайте функции в [GitHub Issues](https://github.com/lprensoft/antlane/issues).
- **Сообщество**: обсуждения и отзывы разработчиков на [LINUX DO](https://linux.do).

---

## Благодарности и лицензия

- Перехват пакетов и сокетов работает на базе [WinDivert 2.2](https://github.com/basil00/WinDivert), бинарники которого загружаются отдельно через `scripts\fetch-windivert.ps1` под собственной лицензией WinDivert.
- Встроенная маршрутизация работает на базе [mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo) (**GPL-3.0**), запускаемого как отдельный внешний процесс через `scripts\fetch-mihomo.ps1`; базы правил GeoIP / GeoSite предоставляются проектом [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat).
- Десктопный интерфейс создан на [Tauri v2](https://tauri.app/), а постоянная блокировка на уровне ядра использует Microsoft Windows Filtering Platform (WFP).

Исходный код самого Antlane распространяется по лицензии **MIT License** — подробности см. в файле [LICENSE](./LICENSE).
