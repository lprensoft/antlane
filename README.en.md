<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>Keep every app and child process in its proxy lane — Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch</strong><br />
  Built for AI Coding Agents, Desktop IDEs, and privacy-sensitive apps — no system proxy edits, no TUN adapter, and no MITM root certificates
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <a href="./README.zh-TW.md">繁體中文</a> · <strong>English</strong> · <a href="./CHANGELOG.md">Changelog</a>
</p>

</div>

---

## Why Antlane?

Running AI IDEs, Coding Agents (such as Cursor, Claude Desktop, VS Code, or CLI tools), and native Windows desktop apps behind a proxy often hits three major roadblocks:

1. **Direct Leaks & Local DNS Exposure**: Many native apps and language runtimes (Node.js, Python, Go, Rust) ignore Windows system proxy settings, resolve DNS locally before connecting, or silently bypass TCP proxies over IPv6 and QUIC (UDP 443).
2. **Spawned Child Processes Escape Rules**: Proxying the main GUI executable isn't enough. AI agents constantly spawn `cmd.exe`, `powershell.exe`, MCP servers, Git, `curl`, and helper binaries — once intermediate launcher processes exit, naive PID tracking loses the inheritance chain.
3. **Fail-Open Leaks When Things Break**: If a proxy client crashes, a background daemon is killed, or Windows restarts, target applications can silently fall back to direct connections and expose your real IP. Meanwhile, global TUN/VPN drivers often conflict with existing tools and lack per-app fail-closed kernel guarantees.

**Antlane** combines **dual-layer WinDivert 2.2 interception + Windows process-tree & nested Job Object lineage + Windows Filtering Platform (WFP) persistent Kill Switch** to enforce strict per-app transparent proxying and fail-closed leak protection — **without touching Windows system proxy settings, creating TUN adapters, or installing MITM root certificates**.

---

## Screenshots

| App Rules (Per-App Policy & WFP Kill Switch) | Connection Logs (Compact Single-Line Stream & SNI Sniffing) |
| :---: | :---: |
| ![Antlane App Rules](docs/screenshots/rules.png) | ![Antlane Connections](docs/screenshots/connections.png) |

---

## Key Features

### 1. Zero-MITM Per-App Transparent Proxy & Anti-Direct Leak
- **Dual-Layer WinDivert 2.2 Interception**: Combines `SOCKET` synchronous gating with `NETWORK` packet reflection across both TCP and UDP without modifying the target app.
- **Zero-MITM First-Packet Sniffing & Remote DNS**: Extracts TLS `SNI` and HTTP `Host` from the initial packet without decrypting TLS or installing root CAs, forwarding hostnames over `SOCKS5 (ATYP=0x03)` or `HTTP CONNECT` so DNS resolution happens remotely on your upstream proxy.
- **Automatic IPv6 & QUIC Fallback Blocking**: Automatically drops IPv6 and QUIC (UDP 443) traffic when using TCP-only proxies or when UDP ASSOCIATE is disabled, forcing a clean fallback to TCP.
- **Flexible Matching & Live Process Picker**: Match by **Executable Path (`.exe` — recommended, supports persistent kernel lock)**, **Folder Prefix (covers all binaries inside a folder)**, or **Process Name**; assign `Proxy`, `Block`, or `Direct` actions, and pick any live app via the built-in **Find Process** picker to bind its exact executable path.

### 2. Full-Chain Subprocess & Helper Inheritance
- **Synchronous Lineage Resolution**: Verifies `(PID, CreationTime)` ancestry synchronously at socket `connect()` / `bind()` time to trace spawned tools back to their root rule.
- **Tombstone Genealogy Cache + Windows Nested Job Objects**: Retains process lineage across exited intermediate launchers (such as `cmd.exe` or `powershell.exe`) and pairs it with `CreateJobObjectW` / `AssignProcessToJobObject` / `IsProcessInJob` so child CLIs, MCP servers, and helper binaries inherit rules reliably.

### 3. Persistent Kernel Kill Switch (WFP)
- **Windows Filtering Platform Enforcement**: Uses `fwpuclnt.dll` to install persistent `Weight = 1` `BLOCK` filters (`FWPM_FILTER_FLAG_PERSISTENT`, loopback-exempt) for each target executable and bundled helpers in its app folder.
- **Dynamic Permit & Fail-Closed Protection**: While running and healthy, `antlane-service.exe` holds a `FWPM_SESSION_FLAG_DYNAMIC` session with `Weight = 10` `PERMIT` overrides (plus `Weight = 15` self-exemption for the local relay). If the service crashes, is terminated (`taskkill /F`), paused, the OS reboots, or the upstream proxy fails, the Windows kernel immediately strips dynamic permits and enforces persistent `BLOCK` — zero direct-traffic leaks.
- **Live Per-Rule Toggle & Emergency Unlock**: Toggle Kill Switch per app directly in the App Rules table, or wipe all persistent filters in one click from the UI or CLI.

### 4. Upstream Proxy Management & Encrypted Storage
- **Multi-Protocol Support**: Supports **SOCKS5** (TCP + UDP ASSOCIATE + username/password auth) and **HTTP CONNECT** (TCP).
- **mihomo / Clash `IN-USER` Compatible**: Configure per-proxy usernames for downstream `IN-USER` routing rules.
- **Live Connectivity Probes**: Run on-demand connection tests when adding/editing proxies alongside background health and latency monitoring.
- **DPAPI Secret Encryption & Strict ACLs**: Stores configuration at `%ProgramData%\Antlane\config.json` with proxy passwords encrypted at rest via **Windows DPAPI** (`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`) and hardened file DACLs.

### 5. Modern Native Windows Desktop Experience
- **Lightweight Native Stack**: Built with **Rust + Tauri v2 + React 19** in a clean split-pane desktop UI supporting **Light / Dark / System** themes and a live sidebar version badge.
- **Built-in Multilingual UI**: Ships with **简体中文 / 繁體中文 / English** translations and automatic OS locale detection.
- **Compact Single-Line Connection Logs**: Stream traffic in a compact single-line view showing native process icons, parent/child lineage, sniffed `SNI / Host` domains, TCP/UDP pills, localized verdicts, and matched rules — complete with **Include / Exclude** search, verdict filters, **Recording / Paused** toggle, consecutive duplicate folding (`×N`), and a detail modal.
- **Built-in Safe Auto-Updater**: Silently checks GitHub Releases on startup (with an opt-in Beta channel toggle), displays cumulative multi-release notes and download progress, routes checks/downloads via configured upstream proxies when available, verifies `SHA256SUMS.txt` and driver hashes, and swaps binaries without dropping persistent WFP Kill Switch rules.
- **Auto-Start, App Icons & Tray Lifecycle**: Automatically extracts native `.exe` icons for the rules table; supports a one-click **Launch at Startup** toggle (starts silently in the system tray), one-click UAC elevation or auto-start Windows Service installation (`AntlaneService` under `LocalSystem` with automatic crash recovery), and single-instance window wake.

---

## Architecture & Project Structure

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"Named Pipe IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core Engine"]
        WD["WinDivert 2.2 (SOCKET + NETWORK)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP Transparent Relay & NAT Table"]
        WFP["WFP Kernel Kill Switch (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / HTTP CONNECT"| UP["Upstream Proxy (mihomo / Clash / Local or Remote)"]
```

### Workspace Layout

| Path | Description |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | Shared config schema (`AppConfig`, `AppRule`, `ProxyServerConfig`), IPC protocol, and diagnostics models |
| [`crates/antlane-core`](./crates/antlane-core) | Core engine: WinDivert FFI & interceptor, NAT table, ProcessTree & Job Object lineage, Zero-MITM SNI/Host sniffer, SOCKS5/HTTP client, WFP Kill Switch manager, DPAPI config persistence |
| [`crates/antlane-service`](./crates/antlane-service) | Elevated daemon & Windows Service (`AntlaneService`), Named Pipe IPC server, safe self-update swap, and CLI subcommands |
| [`src-tauri`](./src-tauri) | Tauri v2 desktop shell (`antlane.exe`): UAC service bootstrap, Windows startup registration, persistent system tray, single-instance guard, native `.exe` icon extractor, and GitHub Releases auto-updater |
| [`ui`](./ui) | React 19 + TypeScript + Vite frontend (App Rules, Proxies, Connection Logs, Settings) |
| [`scripts`](./scripts) | Helper scripts: `fetch-windivert.ps1` (downloads & SHA-256 verifies WinDivert 2.2.2) and `run-dev-elevated.ps1` (elevated launcher) |

---

## Download & Quick Start

If you do not want to build from source, download a release from [GitHub Releases](https://github.com/lprensoft/antlane/releases) (available as both a **Windows Installer** and a **Portable ZIP**, with built-in safe auto-updates on both):

### Option 1: Windows Installer (Recommended)

1. Download `Antlane-<version>-windows-x64-setup.exe` and `SHA256SUMS.txt` from the latest release.
2. Run the setup wizard to install to `C:\Program Files\Antlane`, automatically register and start `AntlaneService` (for UAC-free startup), create Start Menu / Desktop shortcuts, and provide a safe uninstaller that removes the service and WFP Kill Switch rules cleanly.
3. Launch Antlane, add an upstream proxy in **Proxies**, and configure rules in **App Rules**.

### Option 2: Portable ZIP

1. Download `Antlane-<version>-windows-x64.zip` and `SHA256SUMS.txt` from the latest release.
2. Extract the archive into a dedicated **non-system folder** (e.g. `D:\Tools\Antlane\`) and verify that `antlane.exe`, `antlane-service.exe`, `WinDivert.dll`, and `WinDivert64.sys` sit side by side.
3. Launch `antlane.exe`, approve the UAC prompt to start the engine, add an upstream proxy in **Proxies**, and configure rules in **App Rules**. For UAC-free startup on boot, install the **Windows System Service** in **Settings**.

> [!NOTE]
> **Windows SmartScreen & Integrity Verification**: Because Antlane is an open-source project without a commercial Authenticode certificate yet, Windows SmartScreen may show an unrecognized publisher warning on first launch. Always verify the installer or archive against `SHA256SUMS.txt` (`Get-FileHash .\Antlane-* -Algorithm SHA256`) before running. The bundled `WinDivert64.sys` driver comes directly from the officially signed WinDivert 2.2.2 release and is SHA-256 verified during build.

---

## Requirements & Build from Source

### Prerequisites
- **OS**: Windows 10 / 11 (x64)
- **Privileges**: Administrator privileges (required to load `WinDivert64.sys` and manage WFP filters)
- **Toolchain**:
  - [Rust](https://www.rust-lang.org/tools/install) (Edition 2021) + MSVC Build Tools
  - [Node.js](https://nodejs.org/) (v18+) & `npm`
  - Microsoft Edge WebView2 Runtime (pre-installed on Windows 10/11)

### Build & Run

From the repository root in PowerShell:

```powershell
# 1. Fetch and SHA-256 verify WinDivert 2.2.2 runtime binaries
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. Install frontend dependencies and build the UI
npm --prefix ui install
npm --prefix ui run build

# 3. Run automated unit & integration tests
cargo test --workspace --exclude antlane

# 4. Build release binaries (produces antlane-service.exe and antlane.exe)
cargo build --workspace --release

# 5. Copy WinDivert binaries and launch elevated daemon + GUI
powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1
```

> [!TIP]
> Pass `-InstallService` to register and start the auto-start Windows Service (`AntlaneService`), or `-DebugBuild` to run the debug build:
> ```powershell
> powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1 -InstallService
> ```

---

## CLI & Windows Service Commands

`antlane-service.exe` provides subcommands for daemon, Windows Service, IPC, and emergency recovery (administrator privileges required for kernel/service actions):

| Command | Description |
| :--- | :--- |
| `antlane-service.exe daemon` | Run the background engine in daemon mode (default) |
| `antlane-service.exe install-service` | Register and start `AntlaneService` (`LocalSystem`, auto-start, automatic restart on failure) |
| `antlane-service.exe start-service` | Start an already-installed `AntlaneService` |
| `antlane-service.exe uninstall-service` | Stop and remove `AntlaneService` |
| `antlane-service.exe status` | Query live engine & diagnostics status over Named Pipe IPC (JSON) |
| `antlane-service.exe stop` | Gracefully stop a running daemon via IPC |
| `antlane-service.exe unlock-all` | **Emergency unlock**: remove all persistent Antlane WFP block filters |

> [!WARNING]
> **Emergency Unlock**: If a target app has Kill Switch armed and cannot connect while the background service is offline or stopped, restore connectivity immediately using either method:
> 1. Open **Settings** in the GUI and click **Emergency Unlock**;
> 2. Run in an **elevated Administrator PowerShell**:
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```

---

## Acknowledgments & License

- Packet and socket interception is powered by [WinDivert 2.2](https://github.com/basil00/WinDivert), whose binaries are fetched separately via `scripts\fetch-windivert.ps1` under WinDivert's own license.
- Desktop UI is built with [Tauri v2](https://tauri.app/), and persistent kernel blocking uses the Microsoft Windows Filtering Platform (WFP).

This project is licensed under the **MIT License** — see [LICENSE](./LICENSE) for details.
