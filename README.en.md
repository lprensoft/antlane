<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>Keep every app and child process in its proxy lane — Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch</strong><br />
  Out-of-the-box built-in core, full-chain subprocess inheritance, and transparent anti-leak DNS — no system proxy edits, no TUN adapter, and no MITM root certificates
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <a href="./README.zh-TW.md">繁體中文</a> · <strong>English</strong> · <a href="./README.ru.md">Русский</a> · <a href="./CHANGELOG.md">Changelog</a>
</p>

</div>

---

## Why Antlane?

Running AI IDEs, Coding Agents (such as Cursor, Claude Desktop, VS Code, or CLI tools), and native Windows desktop apps behind a proxy often hits three major roadblocks:

1. **Direct Leaks & Local DNS Exposure**: Many native apps and language runtimes (Node.js, Python, Go, Rust) ignore Windows system proxy settings, resolve DNS locally before connecting, or silently bypass TCP proxies over IPv6 and QUIC (UDP 443).
2. **Spawned Child Processes Escape Rules**: Proxying the main GUI executable isn't enough. AI agents constantly spawn `cmd.exe`, `powershell.exe`, MCP servers, Git, `curl`, and helper binaries — once intermediate launcher processes exit, naive PID tracking loses the inheritance chain.
3. **Fail-Open Leaks When Things Break**: If a proxy client crashes, a background daemon is killed, or Windows restarts, target applications can silently fall back to direct connections and expose your real IP. Meanwhile, global TUN/VPN drivers often conflict with existing tools and lack per-app fail-closed kernel guarantees.

**Antlane** combines an **out-of-the-box built-in core + dual-layer WinDivert 2.2 interception (TCP/UDP & transparent DNS) + Windows process-tree & nested Job Object lineage + Windows Filtering Platform (WFP) persistent Kill Switch** to enforce strict per-app transparent proxying and fail-closed leak protection — **without touching Windows system proxy settings, creating TUN adapters, or installing MITM root certificates**.

---

## Screenshots

> Previews automatically adapt to your GitHub **Light / Dark** theme; expand the section below to inspect both themes side by side.

| Dashboard (Overview, Mode Switch & Guard Status) | App Rules (Transparent Routing, MSIX & Kill Switch) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/dashboard-light.png" /><img src="docs/screenshots/dashboard.png" alt="Antlane Dashboard" /></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/rules.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/rules-light.png" /><img src="docs/screenshots/rules.png" alt="Antlane App Rules" /></picture> |

| Connection Logs (Single-Line Stream & SNI Sniffing) | Traffic Stats (Proxied Traffic Trends & Breakdown) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/connections.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/connections-light.png" /><img src="docs/screenshots/connections.png" alt="Antlane Connections" /></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/traffic-stats.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/traffic-stats-light.png" /><img src="docs/screenshots/traffic-stats.png" alt="Antlane Traffic Stats" /></picture> |

<details>
<summary>View all Light &amp; Dark mode screenshots</summary>

#### Light Mode

| Dashboard | App Rules |
| :---: | :---: |
| ![Antlane Dashboard Light](docs/screenshots/dashboard-light.png) | ![Antlane App Rules Light](docs/screenshots/rules-light.png) |

| Connection Logs | Traffic Stats |
| :---: | :---: |
| ![Antlane Connections Light](docs/screenshots/connections-light.png) | ![Antlane Traffic Stats Light](docs/screenshots/traffic-stats-light.png) |

#### Dark Mode

| Dashboard | App Rules |
| :---: | :---: |
| ![Antlane Dashboard Dark](docs/screenshots/dashboard.png) | ![Antlane App Rules Dark](docs/screenshots/rules.png) |

| Connection Logs | Traffic Stats |
| :---: | :---: |
| ![Antlane Connections Dark](docs/screenshots/connections.png) | ![Antlane Traffic Stats Dark](docs/screenshots/traffic-stats.png) |

</details>

---

## Key Features

### 1. Zero-MITM Per-App Transparent Proxy & Subprocess Lineage
- **Dual-Layer WinDivert 2.2 Interception**: Combines `SOCKET` synchronous gating with `NETWORK` packet reflection across both TCP and UDP without modifying the target app.
- **Zero-MITM First-Packet Sniffing**: Extracts TLS `SNI` and HTTP `Host` from the initial packet without decrypting HTTPS or installing root CAs, pairing with transparent DNS and remote hostname resolution to prevent direct leaks.
- **Full-Chain Subprocess & Helper Inheritance**: Resolves `(PID, CreationTime)` ancestry synchronously at socket `connect()` / `bind()` time and combines a tombstone lineage cache with Windows Nested Job Objects (`CreateJobObjectW` / `AssignProcessToJobObject` / `IsProcessInJob`) so spawned CLIs, MCP servers, Git, `curl`, and helper binaries inherit rules even after intermediate launchers (`cmd.exe`, `powershell.exe`) exit.
- **Flexible Matching & MSIX Support**: Match by **Executable Path (`.exe` — recommended, supports persistent kernel lock)**, **Folder Prefix (covers all binaries inside a folder)**, **MSIX Package Family (`PackageFamily` — survives `WindowsApps` version folder changes across app updates while keeping rules and WFP locks active)**, or **Process Name**; assign `Proxy`, `Block`, or `Direct` actions, auto-detect MSIX packages in the **Find Process** picker, and optionally enable the **Windows App Update Channel Proxy (MSIX / AppInstaller)** so background updates for MSIX apps like Claude Desktop stay routed without altering system proxy settings.

### 2. Out-of-the-Box Built-in Core, Subscriptions & Routing Rules
- **Managed Built-in Core**: Supervised inside `antlane-service.exe` with Windows Job Object isolation, automatic crash backoff recovery, and anti-deadlock self-exemption; supports `Rule` / `Global` / `Direct` modes, an enabled-by-default **Unified Delay Test (`unified-delay`)** toggle, and an optional local `Mixed` (HTTP + SOCKS5) port for explicit proxy clients.
- **Subscriptions & Multi-Profile Management**: Import remote subscriptions with scheduled auto-refresh, traffic/expiry stats, multi-profile switching with automatic validation rollback, and batch import of **7 share-link protocols** (`vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `socks5://`) as well as Base64 payloads.
- **Per-App Proxy Group / Node Pinning & Custom Proxies**: Pin any app rule directly to a specific proxy group or node (inherited by TCP/UDP and child processes); also supports adding custom **SOCKS5** (TCP + UDP ASSOCIATE + username/password auth) and **HTTP CONNECT** servers with **TLS 1.2+ transport encryption** (strict OS cert verification, optional HTTP custom SNI, and non-loopback plaintext credential warnings), uniformly managed by the built-in core with live latency probes and periodic health checks.
- **Dedicated Routing Rules & Geo Databases**: Virtualized **Routing Rules** page (handles up to 100k rules smoothly), a visual prepend custom rule composer (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `GEOIP`, `GEOSITE`, etc.), and built-in Geo database management (`geoip.metadb`, `geoip.dat`, `geosite.dat`).

### 3. Transparent DNS Proxy, Anti-Leak Split DNS & 3-Layer IPv6 Protection
- **Transparent DNS Capture**: Intercepts UDP/TCP port 53 DNS queries via WinDivert with both **Controlled Apps** and **System-wide** scopes, without altering Windows network adapter DNS settings.
- **Dual DNS Modes & Split Routing**: Supports both `Redir-Host` and `Fake-IP` modes with direct/proxied anti-leak split DNS, automatic Windows DNS cache flushing, and automatic `DoT / DoQ (port 853)` blocking.
- **Strict DNS Fail-Closed & 3-Layer IPv6 Blocking**: Optional strict **DNS Fail-Closed** guard prevents direct fallback when DNS resolution fails; synchronized **3-layer IPv6 leak blocking** spans WinDivert packet drop, DNS `AAAA` suppression, and WFP kernel filters; automatic QUIC (UDP 443) blocking forces safe TCP fallback when UDP forwarding is disabled or unsupported.

### 4. Persistent Kernel Kill Switch (WFP)
- **Windows Filtering Platform Enforcement**: Uses `fwpuclnt.dll` to install persistent `Weight = 1` `BLOCK` filters (`FWPM_FILTER_FLAG_PERSISTENT`, loopback-exempt) for each target executable and bundled helpers in its app folder.
- **Dynamic Permit & Fail-Closed Protection**: While running and healthy, `antlane-service.exe` holds a `FWPM_SESSION_FLAG_DYNAMIC` session with `Weight = 10` `PERMIT` overrides (plus `Weight = 15` self-exemption for the local relay). If the service crashes, is terminated (`taskkill /F`), paused, the OS reboots, or the upstream proxy fails, the Windows kernel immediately strips dynamic permits and enforces persistent `BLOCK` — zero direct-traffic leaks.
- **Strict Built-in Core Anti-Leak Routing**: Enforces fail-closed protection for built-in core Kill Switch rules by automatically blocking direct egress whenever the core is in `Direct` mode, a group or `Global` selection resolves to `DIRECT`, or the pinned target is missing; blocks binding Kill Switch rules directly to `DIRECT` and surfaces live warning banners with quick recovery actions plus per-rule block badges.
- **Live Per-Rule Toggle & Emergency Unlock**: Toggle Kill Switch per app directly in **App Rules**, or wipe all persistent filters in one click from **Settings** or CLI.

### 5. Encrypted Config Storage & Single-File Backup/Restore
- **DPAPI Secret Encryption & Strict ACLs**: Stores configuration at `%ProgramData%\Antlane\config.json` with proxy credentials encrypted at rest via **Windows DPAPI** (`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`) and hardened file DACLs; locks the `AntlaneControl` named pipe to `SYSTEM`/Administrators, exposes a minimal read-only `AntlaneStatus` pipe with remote-client rejection, validates NTFS owner/DACL/reparse points before registering or starting `AntlaneService`, and disables legacy services installed in unprotected directories.
- **Single-File Encrypted Backup & Sanitized Export**: Create passphrase-encrypted full backups (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`, preserving secrets, subscriptions, and profiles) or export sanitized plaintext JSON for diagnostics and sharing.
- **Pre-Restore Preview & Automatic Snapshots**: Preview backup contents before applying, retain the latest 3 automatic pre-restore snapshots under `%ProgramData%\Antlane\backups\`, and restore safely across versions.

### 6. Native Windows Desktop Experience, Quick Tray & Safe Updates
- **Lightweight Native Stack**: Built with **Rust + Tauri v2 + React 19** across 9 full views (**Dashboard, App Rules, Routing Rules, Proxies, Profiles, Connection Logs, Traffic Stats, System Logs, Settings**), supporting **Light / Dark / System** themes and automatic **简体中文 / 繁體中文 / English / Русский** localization; bundles an offline Twemoji country flag color font so node and group names display crisp flag icons in Windows WebView2 instead of two-letter codes.
- **Dashboard, Exit IP Probe, App Icons & Connection / System Logs**: Live **Dashboard** tracks throughput, memory usage, core/mode/Mixed/protection status (clicking Built-in Core, IPv6 Guard, or Transparent DNS rows jumps directly to and highlights the matching row in **Settings**), and **Proxy Exit IP & Geolocation** (automatic/manual multi-provider fallback probing public IPv4/IPv6, country flag, location, and ASN/ISP with click-to-copy and persistent masking); extracts authentic icons for both `.exe` and **MSIX / Microsoft Store** packages; compact single-line **Connection Logs** display native app icons, parent/child lineage, `SNI / Host`, Include/Exclude search, verdict filters, pause toggle, consecutive `×N` folding, and a detail modal; persistent **System Logs** provide filtered inspection and one-click sanitized diagnostic report copy/export.
- **Proxied Traffic Statistics & Breakdowns**: Background traffic collector and **Traffic Stats** page count outbound proxied TCP and UDP traffic only (including mixed-port external proxy clients and the system app update channel, excluding direct, virtual, and blocked outbounds); persists up to 65 days of hourly aggregates locally within a 32 MiB budget (excluded from configuration backups), featuring 6 time ranges (**Today, Yesterday, Last 24 Hours, This Month, Last Month, Last 30 Days**), an interactive stacked upload/download bar chart, sortable **Rules / Proxies / Apps** breakdown tables, and one-click clear with confirmation.
- **Lightweight Mode, Standard User Mode, System Tray & Service Lifecycle**: Enabled-by-default **Lightweight Mode** unloads the WebView2 window on close to stay resident in the tray with minimal memory, defers window creation at startup, and persists window bounds (with multi-monitor validation), theme, and language preferences (switchable anytime to hide-on-close under **Settings → General & Appearance**); launching non-elevated opens **Standard User Mode** (managing subscriptions, nodes, modes, routing, and Mixed Port safely, with one-click UAC elevation for App Rules and security settings); the tray menu offers quick engine toggle, `Rule / Global / Direct` mode switch, `Mixed` port toggle, one-click copy local proxy address, active profile/node shortcut, and jump to Connection Logs, alongside **Launch at Startup**, one-click UAC elevation or `AntlaneService` installation, and single-instance window wake.
- **Safe Auto-Updater**: Silently checks GitHub Releases on startup (with an opt-in Beta channel), displays cumulative multi-release notes, falls back through configured upstream proxies when needed, verifies `SHA256SUMS.txt` and driver hashes, preserves persistent WFP Kill Switch rules across restarts, and automatically syncs the Windows Installed Apps version entry.

---

## Architecture & Project Structure

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"Named Pipe IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core Engine"]
        WD["WinDivert 2.2 (TCP/UDP + Transparent DNS 53)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP Transparent Relay & Transparent DNS Proxy"]
        WFP["WFP Kernel Kill Switch (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / Built-in DNS"| KERNEL["Built-in Core (Profiles / Routing Rules / Groups / Custom Proxies)"]
    KERNEL --> REMOTE["Remote Proxy Nodes / Direct Egress"]
```

### Workspace Layout

| Path | Description |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | Shared config schema (app rules, profiles, routing, DNS, backup), IPC protocol, and diagnostics models |
| [`crates/antlane-core`](./crates/antlane-core) | Core engine: WinDivert FFI & interceptor, NAT table, ProcessTree & Job Object lineage, Zero-MITM SNI/Host sniffer, transparent DNS proxy, proxied traffic statistics collector & hourly persistence, built-in core supervision & subscription/share-link parser, WFP Kill Switch manager, DPAPI persistence & encrypted backup/restore |
| [`crates/antlane-service`](./crates/antlane-service) | Elevated daemon & Windows Service (`AntlaneService`), Named Pipe IPC server, persistent system log store, safe self-update swap & service migration / Uninstall registry sync, and CLI subcommands |
| [`src-tauri`](./src-tauri) | Tauri v2 desktop shell (`antlane.exe`): Lightweight Mode (close-to-unload WebView2 & persisted UI preferences), UAC service bootstrap, Windows startup registration, expanded system tray lifecycle, single-instance guard, native `.exe` & MSIX package icon extractor, and GitHub Releases auto-updater |
| [`ui`](./ui) | React 19 + TypeScript + Vite frontend (Dashboard, App Rules, Routing Rules, Proxies, Profiles, Connection Logs, Traffic Stats, System Logs, Settings) |
| [`installer`](./installer) | NSIS 3 x64 multilingual installer & safe uninstaller (`antlane.nsi`: architecture & WebView2 checks, `AntlaneService` setup/migration, safe WFP & driver cleanup) |
| [`scripts`](./scripts) | Helper scripts: `fetch-windivert.ps1` (downloads & SHA-256 verifies WinDivert 2.2.2), `fetch-mihomo.ps1` (downloads & SHA-256 verifies the built-in core & GeoIP database), `run-dev-elevated.ps1` (elevated dev launcher), and `package-release.ps1` (builds Portable ZIP, NSIS installer, and `SHA256SUMS.txt`) |

---

## Download & Quick Start

If you do not want to build from source, download a release from [GitHub Releases](https://github.com/lprensoft/antlane/releases) (available as both a **Windows Installer** and a **Portable ZIP**, with built-in safe auto-updates on both):

### Option 1: Windows Installer (Recommended)

1. Download `Antlane-<version>-windows-x64-setup.exe` and `SHA256SUMS.txt` from the latest release.
2. Run the multilingual setup wizard to install to `C:\Program Files\Antlane`, register and start `AntlaneService` (with safe cross-folder path migration on upgrades and UAC-free startup), create Start Menu / Desktop shortcuts, and provide a safe uninstaller (stops service/driver, clears WFP Kill Switch rules, and offers optional data cleanup).
3. Launch Antlane, import a subscription or share links in **Profiles** (or add custom servers in **Proxies**), then configure rules in **App Rules** (optionally pinning a proxy group/node and enabling the kernel Kill Switch).

### Option 2: Portable ZIP

1. Download `Antlane-<version>-windows-x64.zip` and `SHA256SUMS.txt` from the latest release.
2. Extract the archive into a dedicated **non-system folder** (e.g. `D:\Tools\Antlane\`) and verify that `antlane.exe`, `antlane-service.exe`, `mihomo.exe`, `geoip.metadb`, `WinDivert.dll`, and `WinDivert64.sys` sit side by side.
3. Launch `antlane.exe`, approve the UAC prompt to start the engine, set up **Profiles** / **Proxies**, and configure **App Rules**. For UAC-free startup on boot, install the **Windows System Service** in **Settings**.

> [!NOTE]
> **Windows SmartScreen & Integrity Verification**: Because Antlane is an open-source project without a commercial Authenticode certificate yet, Windows SmartScreen may show an unrecognized publisher warning on first launch. Always verify the installer or archive against `SHA256SUMS.txt` (`Get-FileHash .\Antlane-* -Algorithm SHA256`) before running. The bundled `WinDivert64.sys` driver comes directly from the officially signed WinDivert 2.2.2 release and is SHA-256 verified during build.

---

## Requirements & Build from Source

### Prerequisites
- **OS**: Windows 10 / 11 (x64)
- **Privileges**: Administrator privileges (required to load `WinDivert64.sys` and manage WFP filters)
- **Toolchain**:
  - [Rust](https://www.rust-lang.org/tools/install) (Edition 2021) + MSVC Build Tools
  - [Node.js](https://nodejs.org/) (v18+; CI uses Node 24) & `npm`
  - Microsoft Edge WebView2 Runtime (pre-installed on Windows 10/11)
  - Optional: [NSIS 3](https://nsis.sourceforge.io/) if building the `-setup.exe` installer locally (`winget install NSIS.NSIS`)

### Build & Run

From the repository root in PowerShell:

```powershell
# 1. Fetch and SHA-256 verify WinDivert 2.2.2 runtime binaries
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. Fetch and SHA-256 verify the built-in core and GeoIP database
powershell -ExecutionPolicy Bypass -File scripts\fetch-mihomo.ps1

# 3. Install frontend dependencies and build the UI
npm --prefix ui install
npm --prefix ui run build

# 4. Run automated unit & integration tests
cargo test --workspace

# 5. Build release binaries (produces antlane-service.exe and antlane.exe)
cargo build --workspace --release

# 6. Copy runtime binaries and launch elevated daemon + GUI
powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1
```

> [!TIP]
> - During development, pass `-InstallService` to register and start the auto-start Windows Service (`AntlaneService`), or `-DebugBuild` to run the debug build:
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1 -InstallService
>   ```
> - To build full release artifacts locally (Portable ZIP, NSIS `-setup.exe` installer when NSIS is installed, and `SHA256SUMS.txt`), run:
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1
>   ```

---

## CLI Runner (`antlane run`) & Windows Service Commands

### 1. Transparent Per-Command Proxy (`antlane run`)

Using `antlane.com` (optionally added to the system `PATH` by the installer; `antlane.exe run` is also supported), you can launch any command and its child process tree transparently through Antlane without adding persistent App Rules:

```powershell
antlane run [ANTLANE_OPTIONS...] [--] <COMMAND> [COMMAND_ARGS...]
```

- **Argument boundary**: Only options before `<COMMAND>` (or `--`) belong to `antlane run`. Parsing stops immediately at `<COMMAND>` (or `--`), forwarding all trailing flags (including `-h`, `-p`, `-t`, `-v`) verbatim to `.exe`/`.com` targets. `.bat`/`.cmd` scripts are launched via `cmd.exe /d /v:off /s /c` with CMD-specific quoting and reject arguments containing `"`, `%`, or `CR`/`LF` (prefer `.exe` or `powershell.exe -File` when passing arbitrary untrusted strings).
- **Permissions, child processes & upgrading**: Available to both standard users and administrators; creates an ephemeral session only (no `config.json` or persistent WFP edits), and existing persistent App Rules always take precedence. Default foreground mode returns the root process exit code while keeping surviving child processes protected until the process tree exits (use `--wait-children` to block until the entire child tree finishes). When upgrading from `v0.8.1` or earlier, running the `-setup.exe` installer is recommended to install `antlane.com` and register `PATH` together; if you updated via the legacy in-app updater and `antlane.com` is missing, click **Restore CLI Launcher** in **Settings** (`antlane.exe run` also works directly in the meantime).

| `antlane run` Option | Description |
| :--- | :--- |
| `-t, --target <GROUP_OR_NODE>` | Temporarily bind to a built-in core policy group or proxy node (mutually exclusive with `-p`) |
| `-p, --proxy <NAME_OR_ID>` | Temporarily bind to a configured standalone proxy by name or UUID (mutually exclusive with `-t`) |
| `--no-children` | Proxy only the root process without inheriting to child processes |
| `-d, --detach` | Launch detached and exit `0` immediately; the service reaps the session when the process tree exits |
| `--wait-children` | Wait for the entire spawned process tree (Job Object) to exit before returning |
| `--fail-closed, --strict` | Enable session-level strict anti-leak (disables `DIRECT` fallback and blocks direct leaks) |
| `--allow-quic` | Allow QUIC (`UDP/443`) for this session |
| `--bypass-tailscale` | Bypass Tailscale CIDR ranges for direct access |
| `--bypass-lan` | Bypass Antlane's configured LAN/NAS direct allowlist |
| `-C, --cwd <DIR>` | Set the working directory for `<COMMAND>` |
| `-v, --verbose` | Print session, routing, and exit diagnostics to `stderr` |
| `-q, --quiet` | Suppress non-fatal warnings (mutually exclusive with `-v`) |
| `--dry-run` | Parse arguments, resolve `<COMMAND>`, and validate service/policy via IPC without spawning |
| `-h, --help` | Show `antlane run` help |

```powershell
# Forward -v / --proxy cleanly to curl without affecting antlane run
antlane run -t Japan curl -v --proxy http://ignored.local https://api.ip.sb

# Strict fail-closed mode waiting for the full child process tree
antlane run --fail-closed --wait-children cmd /c "git pull && npm install"

# Use `--` explicitly when the command itself starts with '-'
antlane run -p MyProxy -- -custom-tool.exe --help
```

### 2. `antlane-service.exe` Service & Recovery Commands

`antlane-service.exe` provides subcommands for daemon, Windows Service, IPC, and emergency recovery (administrator privileges required for kernel/service actions):

| Command | Description |
| :--- | :--- |
| `antlane-service.exe daemon` | Run the background engine in daemon mode (default) |
| `antlane-service.exe install-service` | Register and start `AntlaneService` (`LocalSystem`, auto-start, automatic restart on failure) |
| `antlane-service.exe start-service` | Start an already-installed `AntlaneService` |
| `antlane-service.exe uninstall-service` | Stop and remove `AntlaneService` and clear persistent Antlane WFP block filters |
| `antlane-service.exe status` | Query live engine & diagnostics status over Named Pipe IPC (JSON) |
| `antlane-service.exe stop` | Gracefully stop a running daemon via IPC |
| `antlane-service.exe wfp-status` | Inspect currently active Antlane WFP kernel filters (JSON) |
| `antlane-service.exe unlock-all` | **Emergency unlock**: remove all persistent Antlane WFP block filters |

> [!WARNING]
> **Emergency Unlock**: If a target app has Kill Switch armed and cannot connect while the background service is offline or stopped, restore connectivity immediately using either method:
> 1. Open **Settings** in the GUI and click **Emergency Unlock**;
> 2. Run in an **elevated Administrator PowerShell**:
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```

---

## Community

- **Issues & Feedback**: Report bugs or request features via [GitHub Issues](https://github.com/lprensoft/antlane/issues).
- **Partner Community**: Join discussions and share feedback with fellow developers on [LINUX DO](https://linux.do) (a vibrant Chinese tech & developer community).

---

## Acknowledgments & License

- Packet and socket interception is powered by [WinDivert 2.2](https://github.com/basil00/WinDivert), whose binaries are fetched separately via `scripts\fetch-windivert.ps1` under WinDivert's own license.
- Built-in proxy routing capabilities are powered by [mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo) (**GPL-3.0**), whose binary is fetched separately via `scripts\fetch-mihomo.ps1` and invoked as a standalone external subprocess; GeoIP / GeoSite rule databases come from [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat).
- Desktop UI is built with [Tauri v2](https://tauri.app/), and persistent kernel blocking uses the Microsoft Windows Filtering Platform (WFP).

Antlane's own source code is licensed under the **MIT License** — see [LICENSE](./LICENSE) for details.
