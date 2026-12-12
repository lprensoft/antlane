<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>Изолируйте каждое приложение и его дочерние процессы в собственном прокси-канале — прозрачный прокси для отдельных приложений в Windows и постоянный Kill Switch уровня ядра</strong><br />
  Встроенное прокси-ядро из коробки, полное наследование дочерних процессов и прозрачный DNS без утечек — без изменения системного прокси, без TUN-адаптера и без корневых MITM-сертификатов
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <a href="./README.zh-TW.md">繁體中文</a> · <a href="./README.en.md">English</a> · <strong>Русский</strong> · <a href="./CHANGELOG.md">Журнал изменений</a>
</p>

</div>

---

## Зачем нужен Antlane?

При запуске AI IDE, AI-агентов для разработки (Cursor, Claude Desktop, VS Code и различные CLI-утилиты) и нативных десктопных программ на Windows обычные прокси-решения часто сталкиваются с тремя проблемами:

1. **Прямые утечки и локальный DNS**: многие нативные приложения и среды выполнения (Node.js, Python, Go, Rust) игнорируют системный прокси Windows, разрешают DNS локально до подключения или незаметно обходят TCP-прокси через IPv6 и QUIC (UDP 443).
2. **Дочерние процессы выходят из-под контроля**: проксирования только главного `.exe` недостаточно. AI-агенты постоянно запускают `cmd.exe`, `powershell.exe`, MCP-серверы, Git, `curl` и вспомогательные бинарники — как только промежуточный лаунчер завершается, обычное отслеживание PID теряет цепочку наследования.
3. **Утечки при сбоях (Fail-Open)**: при падении прокси-клиента, принудительной остановке службы или перезагрузке Windows целевые приложения могут незаметно переключиться на прямое соединение и раскрыть ваш реальный IP. Глобальный же режим TUN/VPN часто конфликтует с другими сетевыми инструментами и не даёт защиты Fail-Closed на уровне ядра для отдельных приложений.

**Antlane** объединяет **встроенное прокси-ядро из коробки + двухуровневый перехват WinDivert 2.2 (TCP/UDP и прозрачный DNS) + дерево процессов Windows с вложенными Job Objects + постоянный Kill Switch на базе Windows Filtering Platform (WFP)**, обеспечивая строгую прозрачную маршрутизацию по приложениям и блокировку утечек Fail-Closed — **без правки системного прокси, без виртуального TUN-интерфейса и без установки MITM-сертификатов**.

---

## Скриншоты

> Предпросмотр автоматически подстраивается под **светлую / тёмную** тему GitHub; в раскрывающемся блоке ниже можно посмотреть все скриншоты для обеих тем.

| Обзор (статус, выбор режима и защита) | Правила приложений (прозрачная маршрутизация, MSIX и Kill Switch) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/dashboard-light.png" /><img src="docs/screenshots/dashboard.png" alt="Antlane Dashboard" /></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/rules.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/rules-light.png" /><img src="docs/screenshots/rules.png" alt="Antlane App Rules" /></picture> |

| Журнал соединений (однострочный поток и SNI-сниффинг) | Статистика трафика (графики и разбивка по правилам/приложениям) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/connections.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/connections-light.png" /><img src="docs/screenshots/connections.png" alt="Antlane Connections" /></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/traffic-stats.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/traffic-stats-light.png" /><img src="docs/screenshots/traffic-stats.png" alt="Antlane Traffic Stats" /></picture> |

<details>
<summary>Показать все скриншоты в светлой и тёмной темах</summary>

#### Светлая тема (Light)

| Обзор | Правила приложений |
| :---: | :---: |
| ![Antlane Dashboard Light](docs/screenshots/dashboard-light.png) | ![Antlane App Rules Light](docs/screenshots/rules-light.png) |

| Журнал соединений | Статистика трафика |
| :---: | :---: |
| ![Antlane Connections Light](docs/screenshots/connections-light.png) | ![Antlane Traffic Stats Light](docs/screenshots/traffic-stats-light.png) |

#### Тёмная тема (Dark)

| Обзор | Правила приложений |
| :---: | :---: |
| ![Antlane Dashboard Dark](docs/screenshots/dashboard.png) | ![Antlane App Rules Dark](docs/screenshots/rules.png) |

| Журнал соединений | Статистика трафика |
| :---: | :---: |
| ![Antlane Connections Dark](docs/screenshots/connections.png) | ![Antlane Traffic Stats Dark](docs/screenshots/traffic-stats.png) |

</details>

---

## Основные возможности

### 1. Прозрачный прокси для отдельных приложений без MITM и наследование процессов
- **Двухуровневый перехват WinDivert 2.2**: сочетает синхронную фильтрацию `SOCKET` и перенаправление пакетов `NETWORK` для TCP и UDP без модификации самого приложения.
- **Zero-MITM анализ первого пакета**: извлекает TLS `SNI` и HTTP `Host` из первого пакета без расшифровки HTTPS и установки корневых CA, работая в паре с прозрачным DNS и удалённым разрешением имён.
- **Полное наследование дочерних процессов**: синхронно определяет иерархию процессов `(PID, CreationTime)` при `connect()` / `bind()` и объединяет кэш завершившихся предков (Tombstone) с вложенными Windows Job Objects (`CreateJobObjectW` / `AssignProcessToJobObject` / `IsProcessInJob`), поэтому CLI-утилиты, MCP-серверы, Git, `curl` и вспомогательные процессы наследуют правила даже после выхода промежуточных оболочек (`cmd.exe`, `powershell.exe`).
- **Гибкое сопоставление и поддержка MSIX**: сопоставление по **пути к `.exe` (рекомендуется, поддерживает постоянную блокировку ядра)**, **префиксу папки**, **семейству пакетов MSIX (`PackageFamily` — сохраняет правила и WFP-блокировки при обновлении папок версий в `WindowsApps`)** или **имени процесса**; действия `Прокси`, `Блокировать` и `Напрямую`, автоопределение MSIX в окне выбора процесса и опциональный **канал обновлений приложений Windows (MSIX / AppInstaller)** для фоновых обновлений приложений вроде Claude Desktop.

### 2. Встроенное прокси-ядро, подписки и правила маршрутизации
- **Управляемое встроенное ядро**: запускается внутри `antlane-service.exe` с изоляцией Job Object, автоматическим восстановлением при сбое и защитой от взаимоблокировки; поддерживает режимы `По правилам` / `Глобальный` / `Прямой`, тест **Unified Delay (`unified-delay`)** и опциональный локальный порт `Mixed` (HTTP + SOCKS5).
- **Подписки и мультипрофили**: импорт удалённых подписок с автообновлением по расписанию, отображением квоты трафика и срока действия, переключением профилей с автоматическим откатом при ошибке валидации, а также пакетный импорт **7 форматов ссылок** (`vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `socks5://`) и блоков Base64.
- **Закрепление групп/узлов и свои серверы**: привязка правила приложения к конкретной группе или узлу встроенного ядра (действует для TCP/UDP и наследуется дочерними процессами); добавление своих серверов **SOCKS5** (TCP + UDP ASSOCIATE + авторизация) и **HTTP CONNECT** с **транспортным шифрованием TLS 1.2+** (проверка сертификатов ОС, пользовательский SNI и предупреждение о незашифрованных учётных данных), управляемых единым ядром с проверкой задержки.
- **Виртуализированная таблица правил и геобазы**: страница **Маршрутизация** плавно отображает до 100 000 правил, включает визуальный конструктор приоритетных правил (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `GEOIP`, `GEOSITE` и др.), шаблоны маршрутизации и загрузчик геобаз (`geoip.metadb`, `geoip.dat`, `geosite.dat`).

### 3. Прозрачный DNS-прокси, защита от утечек и 3-уровневая блокировка IPv6
- **Прозрачный перехват DNS**: перехватывает запросы UDP/TCP на порту 53 через WinDivert в режимах **Контролируемые приложения** или **Вся система**, не меняя настройки DNS сетевых адаптеров Windows.
- **Два режима DNS и раздельная маршрутизация**: поддерживает `Redir-Host` и `Fake-IP` с раздельным DNS, автоматической очисткой кэша DNS Windows и блокировкой `DoT / DoQ (порт 853)`.
- **Строгий DNS Fail-Closed и 3-уровневая защита IPv6**: опциональный режим **DNS Fail-Closed** блокирует системный DNS при сбое ядра; синхронизированная **3-уровневая блокировка IPv6** охватывает сброс пакетов WinDivert, подавление `AAAA`-записей DNS и фильтры ядра WFP; автоматическая блокировка QUIC (UDP 443) принудительно переводит трафик на TCP, если UDP-проксирование отключено.

### 4. Постоянный Kill Switch уровня ядра (WFP)
- **Фильтры Windows Filtering Platform**: использует `fwpuclnt.dll` для установки постоянных блокирующих фильтров `Weight = 1` (`FWPM_FILTER_FLAG_PERSISTENT`, с исключением loopback) для целевых приложений и соседних вспомогательных утилит в их каталоге.
- **Динамическое разрешение и Fail-Closed**: во время штатной работы `antlane-service.exe` держит динамическую сессию `FWPM_SESSION_FLAG_DYNAMIC` с разрешающими правилами `Weight = 10` (`PERMIT`). При падении службы, принудительном завершении (`taskkill /F`), паузе, перезагрузке ОС или недоступности прокси ядро Windows мгновенно снимает динамические разрешения и применяет постоянный `BLOCK` — утечка прямого трафика исключена.
- **Защита от утечек во встроенном ядре**: автоматически блокирует прямой выход для строгих правил с Kill Switch, если ядро переключено в режим `Прямой`, группа/узел указывают на `DIRECT` или закреплённая цель отсутствует в профиле.
- **Быстрое переключение и экстренная разблокировка**: включение Kill Switch по каждому правилу и снятие всех постоянных фильтров в один клик в разделе **«Настройки»** или через CLI.

### 5. Шифрованное хранение конфигурации и резервное копирование
- **DPAPI-шифрование и строгие ACL**: конфигурация хранится в `%ProgramData%\Antlane\config.json`, пароли прокси шифруются через **Windows DPAPI** (`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`), доступ к именованному каналу `AntlaneControl` ограничен `SYSTEM`/Администраторами, перед регистрацией и запуском службы проверяются владелец NTFS, DACL и точки повторной обработки (reparse points).
- **Резервная копия в один файл**: полная зашифрованная резервная копия (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`, сохраняет пароли, подписки и профили) или открытый JSON без секретов для диагностики и публикации.
- **Предпросмотр и автоматические снимки отката**: предпросмотр содержимого перед импортом, автоматическое сохранение до 3 снимков для отката в `%ProgramData%\Antlane\backups\` и безопасное восстановление между версиями.

### 6. Нативный интерфейс Windows, трей и безопасные обновления
- **Лёгкий нативный стек**: **Rust + Tauri v2 + React 19**, 9 полнофункциональных разделов (**Обзор, Правила приложений, Маршрутизация, Прокси, Профили, Соединения, Трафик, Системные логи, Настройки**), светлая/тёмная/системная темы, автоопределение языков **简体中文 / 繁體中文 / English / Русский** и встроенный шрифт Twemoji для цветных флагов стран в WebView2.
- **Обзор, проверка выходного IP, иконки приложений и журналы**: **Обзор** показывает нагрузку, память, статус защиты и позволяет проверить **Выходной IP и геолокацию**; извлекаются оригинальные иконки `.exe` и **MSIX / Microsoft Store** пакетов; журнал соединений поддерживает фильтрацию Include/Exclude, сворачивание подряд идущих событий `×N` и подробную карточку соединения; системные логи поддерживают безопасное копирование и экспорт без секретов.
- **Статистика проксированного трафика**: учитывает только исходящий трафик через прокси (TCP и UDP, включая порт Mixed и канал обновлений системы), хранит почасовую статистику до 65 дней в пределах 32 МиБ с разбивкой по **Правилам / Прокси / Приложениям**.
- **Облегчённый режим, режим обычного пользователя, трей и автообновление**: включённый по умолчанию **Облегчённый режим** выгружает WebView2 при закрытии окна, оставляя иконку в трее; запуск без прав администратора открывает безопасный **режим чтения/обычного пользователя** с повышением прав по одному клику; автообновление проверяет GitHub Releases, сверяет `SHA256SUMS.txt` и сохраняет постоянные правила WFP Kill Switch при перезапуске службы.

---

## Архитектура и структура проекта

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"Named Pipe IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["Движок antlane-core"]
        WD["WinDivert 2.2 (TCP/UDP + Прозрачный DNS 53)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["Прозрачный TCP / UDP Relay и DNS-прокси"]
        WFP["WFP Kernel Kill Switch (Постоянный BLOCK / Динамический PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / Встроенный DNS"| KERNEL["Встроенное ядро (Профили / Маршрутизация / Группы / Свои прокси)"]
    KERNEL --> REMOTE["Удалённые прокси-узлы / Прямой выход"]
```

### Структура workspace

| Путь | Описание |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | Общие схемы конфигурации (правила, профили, маршрутизация, DNS, резервное копирование), протокол IPC и модели диагностики |
| [`crates/antlane-core`](./crates/antlane-core) | Основной движок: FFI и перехватчик WinDivert, таблица NAT, дерево процессов и Job Objects, сниффер SNI/Host, прозрачный DNS-прокси, сборщик статистики трафика, супервизор встроенного ядра, менеджер WFP Kill Switch, DPAPI и зашифрованное резервное копирование и восстановление |
| [`crates/antlane-service`](./crates/antlane-service) | Привилегированный демон и служба Windows (`AntlaneService`), IPC-сервер Named Pipe, журнал службы, безопасное самообновление, миграция пути службы и CLI-подкоманды |
| [`src-tauri`](./src-tauri) | Оболочка Tauri v2 (`antlane.exe`): облегчённый режим, запуск службы через UAC, автозапуск Windows, системный трей, блокировка повторного запуска, извлечение иконок `.exe` / MSIX и автообновление через GitHub Releases |
| [`ui`](./ui) | Интерфейс на React 19 + TypeScript + Vite (Обзор, Правила приложений, Маршрутизация, Прокси, Профили, Соединения, Трафик, Системные логи, Настройки) |
| [`installer`](./installer) | Установщик NSIS 3 (x64) на 4 языках и безопасный деинсталлятор (`antlane.nsi`: проверка архитектуры и WebView2, установка/миграция `AntlaneService`, очистка WFP и драйвера) |
| [`scripts`](./scripts) | Вспомогательные скрипты: `fetch-windivert.ps1` (загрузка и проверка SHA-256 WinDivert 2.2.2), `fetch-mihomo.ps1` (загрузка и проверка SHA-256 встроенного ядра и GeoIP), `run-dev-elevated.ps1` и `package-release.ps1` (сборка Portable ZIP, NSIS-установщика и `SHA256SUMS.txt`) |

---

## Скачивание и быстрый старт

Готовые сборки доступны на странице [GitHub Releases](https://github.com/lprensoft/antlane/releases) в двух вариантах (**установщик Windows** и **портативный ZIP-архив**, оба поддерживают безопасное автообновление):

### Вариант 1: Установщик Windows (рекомендуется)

1. Скачайте `Antlane-<version>-windows-x64-setup.exe` и `SHA256SUMS.txt` из последнего релиза.
2. Запустите мастер установки (поддерживает русский язык): он установит Antlane в `C:\Program Files\Antlane`, зарегистрирует и запустит службу `AntlaneService` (для работы без запросов UAC), создаст ярлыки и установит безопасный деинсталлятор.
3. Откройте Antlane, импортируйте подписку или ссылки узлов в разделе **Профили** (или добавьте свои серверы в **Прокси**), а затем настройте правила в разделе **«Правила приложений»**.

### Вариант 2: Портативный ZIP-архив

1. Скачайте `Antlane-<version>-windows-x64.zip` и `SHA256SUMS.txt` из последнего релиза.
2. Распакуйте архив в отдельную **несистемную папку** (например, `D:\Tools\Antlane\`) и убедитесь, что рядом лежат `antlane.exe`, `antlane-service.exe`, `mihomo.exe`, `geoip.metadb`, `WinDivert.dll` и `WinDivert64.sys`.
3. Запустите `antlane.exe`, подтвердите запрос UAC для запуска движка, настройте **Профили** / **Прокси** и **Правила приложений**. Для запуска без UAC при старте Windows можно установить **Системную службу Windows** в разделе **«Настройки»**.

> [!NOTE]
> **Windows SmartScreen и проверка целостности**: поскольку у открытого проекта пока нет коммерческой подписи Authenticode, Windows SmartScreen может показать предупреждение при первом запуске. Перед запуском сверяйте хэш установщика или архива с `SHA256SUMS.txt` (`Get-FileHash .\Antlane-* -Algorithm SHA256`). Драйвер `WinDivert64.sys` берётся напрямую из официально подписанного релиза WinDivert 2.2.2 и проверяется по SHA-256 при сборке.

---

## Требования и сборка из исходников

### Требования
- **ОС**: Windows 10 / 11 (x64)
- **Права**: права администратора (нужны для загрузки драйвера `WinDivert64.sys` и управления фильтрами WFP)
- **Инструменты**:
  - [Rust](https://www.rust-lang.org/tools/install) (Edition 2021) + MSVC Build Tools
  - [Node.js](https://nodejs.org/) (v18+; в CI используется Node 24) и `npm`
  - Microsoft Edge WebView2 Runtime (предустановлен в Windows 10/11)
  - Дополнительно: [NSIS 3](https://nsis.sourceforge.io/) для локальной сборки `-setup.exe` (`winget install NSIS.NSIS`)

### Сборка и запуск

Из корня репозитория в PowerShell:

```powershell
# 1. Скачать и проверить по SHA-256 бинарники WinDivert 2.2.2
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. Скачать и проверить по SHA-256 встроенное ядро и базу GeoIP
powershell -ExecutionPolicy Bypass -File scripts\fetch-mihomo.ps1

# 3. Установить зависимости и собрать фронтенд
npm --prefix ui install
npm --prefix ui run build

# 4. Запустить модульные и интеграционные тесты
cargo test --workspace

# 5. Собрать релизные бинарники (antlane-service.exe и antlane.exe)
cargo build --workspace --release

# 6. Скопировать рантайм и запустить фоновый процесс с правами администратора + GUI
powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1
```

> [!TIP]
> - При разработке можно передать `-InstallService` для регистрации службы `AntlaneService` с автозапуском или `-DebugBuild` для отладочной сборки:
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1 -InstallService
>   ```
> - Для локальной сборки полного релиза (Portable ZIP, NSIS `-setup.exe` при установленном NSIS и `SHA256SUMS.txt`):
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1
>   ```

---

## Команды CLI и службы Windows

`antlane-service.exe` поддерживает подкоманды для управления фоновым процессом, службой Windows, IPC и экстренной разблокировки (требуются права администратора):

| Команда | Описание |
| :--- | :--- |
| `antlane-service.exe daemon` | Запуск движка в фоновом режиме (по умолчанию) |
| `antlane-service.exe install-service` | Регистрация и запуск `AntlaneService` (`LocalSystem`, автозапуск, перезапуск при сбое) |
| `antlane-service.exe start-service` | Запуск уже установленной службы `AntlaneService` |
| `antlane-service.exe uninstall-service` | Остановка и удаление `AntlaneService`, а также очистка постоянных фильтров WFP |
| `antlane-service.exe status` | Запрос состояния движка и диагностики по Named Pipe IPC (JSON) |
| `antlane-service.exe stop` | Корректная остановка запущенного демона по IPC |
| `antlane-service.exe wfp-status` | Просмотр активных фильтров ядра WFP Antlane (JSON) |
| `antlane-service.exe unlock-all` | **Экстренная разблокировка**: удалить все постоянные блокирующие фильтры WFP Antlane |

> [!WARNING]
> **Экстренная разблокировка**: если для приложения включён Kill Switch и оно потеряло доступ к сети при остановленной службе, восстановить сеть можно одним из двух способов:
> 1. Открыть **Настройки** в интерфейсе и нажать **Снять блокировки**;
> 2. Выполнить в **PowerShell от имени администратора**:
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```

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
