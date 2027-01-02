<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>Keep every app, child process, and WSL 2 in its proxy lane</strong><br />
  Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch — built-in core, full-chain subprocess inheritance, AI Exit Guard &amp; transparent DNS, with no system proxy edits, no TUN adapter, and no MITM root certificates
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="#download-and-quick-start">📥 Download</a> · <a href="#key-features">✨ Key Features</a> · <a href="./docs/en/features.md">📖 Full Features</a> · <a href="./docs/en/themes.md">🎨 Custom Themes</a> · <a href="./docs/en/cli.md">🖥️ CLI Guide</a> · <a href="./docs/en/security.md">🛡️ Security</a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <a href="./README.zh-TW.md">繁體中文</a> · <strong>English</strong> · <a href="./README.ru.md">Русский</a> · <a href="./CHANGELOG.md">Changelog</a>
</p>

</div>

---

## Screenshots

| Dashboard (Overview, Exit Purity & AI Probe) | App Rules (Transparent Routing, WSL 2 & Direct Bypass) |
| :---: | :---: |
| ![Antlane Dashboard](docs/screenshots/dashboard.png) | ![Antlane App Rules](docs/screenshots/rules.png) |

| Connection Logs (Single-Line Stream & SNI Sniffing) | Traffic Stats (Proxied Traffic Trends & Breakdown) |
| :---: | :---: |
| ![Antlane Connections](docs/screenshots/connections.png) | ![Antlane Traffic Stats](docs/screenshots/traffic-stats.png) |

---

## Why Antlane?

Running AI IDEs, Coding Agents (Cursor, Claude Desktop, VS Code, or CLI tools), and native Windows desktop apps behind a proxy typically hits three roadblocks:

- **Direct Leaks & Local DNS Exposure**: Native apps and runtimes (Node.js, Python, Go, Rust) often ignore system proxy settings, resolve DNS locally before connecting, or silently bypass proxies via IPv6 and QUIC.
- **Child Processes Escape Rules**: Agents constantly spawn `cmd.exe`, `powershell.exe`, MCP servers, Git, and `curl`; once intermediate launchers exit, naive PID tracking loses the inheritance chain.
- **Fail-Open Leaks on Failure**: When a proxy crashes, is killed, or Windows reboots, apps can fall back to direct connections and expose your real IP — while global TUN/VPN drivers conflict with other tools.

| Capability | Windows System Proxy | Global TUN / VPN | **Antlane** |
| :--- | :---: | :---: | :---: |
| Covers native / CLI / Agent apps ignoring system proxy | ✗ | ✓ | **✓ (WinDivert kernel interception)** |
| No virtual TUN adapter / no VPN conflict | ✓ | ✗ | **✓** |
| Zero MITM (no root CA, no HTTPS decryption) | ✓ | ✓ | **✓ (first-packet SNI/Host sniffing)** |
| Full-chain subprocess inheritance (survives launcher exit) | ✗ | Global only | **✓ (ProcessTree + nested Job Objects)** |
| Persistent fail-closed leak lock (Kill Switch) | ✗ | Rare | **✓ (WFP persistent kernel lock)** |
| Per-app split-lane, WSL 2 proxy & AI Exit Guard | ✗ | Limited | **✓ (built-in)** |

---

## Key Features

- **Zero-MITM Per-App Transparent Proxy**: Uses WinDivert 2.2 to capture TCP/UDP for matched apps (`.exe`, folder prefix, MSIX `PackageFamily`, shared-runtime filters, target-scoped domain/IP/port rules, and batch creation) with no system proxy edits, no TUN adapter, and no root certificates.
- **Full-Chain Subprocess Inheritance & CLI Shims**: Propagates rules across `cmd`, `powershell`, MCP servers, Git, and helpers via process-tree & nested Job Object lineage; includes `antlane run` ephemeral sessions and `antlane shim` transparent command shims for `claude`, `codex`, `git`, and more.
- **Persistent Kernel Kill Switch**: Installs Windows Filtering Platform (WFP) persistent block rules so traffic fails closed across crashes, forced kills, and OS reboots — zero real-IP leaks.
- **Transparent DNS, QUIC Control & 3-Layer IPv6 Protection**: Intercepts DNS without changing adapter settings (`Redir-Host` / `Fake-IP` + Windows NRPT sync), blocks DoT/DoQ, drops QUIC by default with per-rule opt-in, and blocks IPv6 leaks across 3 synchronized layers.
- **Built-in Core, Multi-Presets & Network Automation**: Supervises the mihomo core (subscriptions, 7 share-link protocols, cross-profile static nodes, multi-protocol standalone proxies, dialer-proxy chaining, and custom proxy groups with dynamic cross-profile filtering and load-balancing), independent presets, Wi-Fi / gateway / VPN / network-category auto-switching, and LAN Exposure Guard.
- **Per-App Split-Lane, Direct Bypass & WSL 2 Proxy**: Route or block traffic per app (child processes, domains, IPs/ports, or built-in presets) via secondary targets or authenticated local `DIRECT`; includes a WSL 2 mixed proxy channel and Tailscale / LAN allowlists.
- **AI Exit Guard & Visual Diagnostics**: Multi-source exit IP purity and ChatGPT / Claude / Gemini probes with continuous guardrails (alert, block, or failover); live channel map, one-click connection diagnostics, process lineage tree, and 65-day traffic stats.
- **Lightweight Native UI & Hardened Security**: Rust + Tauri v2 + Windows 11 Mica backdrop, built-in & custom theme packs, tray Lightweight Mode, 3-tier named pipe isolation, DPAPI credential encryption, single-file encrypted backup/restore, and safe auto-updates.

> For full capability details, limits, and security guarantees, see [Full Features](./docs/en/features.md) and the [Security Guide](./docs/en/security.md).

---

## Download and Quick Start

Download the latest release from [GitHub Releases](https://github.com/lprensoft/antlane/releases) (both editions include built-in safe auto-updates and statically link the MSVC runtime for clean Windows 10/11 systems):

### Option 1: Windows Installer (Recommended)

1. Download `Antlane-<version>-windows-x64-setup.exe` and `SHA256SUMS.txt`.
2. Run the setup wizard to install to `C:\Program Files\Antlane` and register the UAC-free `AntlaneService` Windows Service.
3. Launch Antlane, import a subscription or share links in **Subscriptions** (or add custom servers in **Proxies**), then add apps in **App Rules**.

### Option 2: Portable ZIP

1. Download `Antlane-<version>-windows-x64.zip` and `SHA256SUMS.txt`.
2. Extract to a dedicated **non-system folder** (e.g. `D:\Tools\Antlane\`) keeping all runtime binaries and drivers together.
3. Launch `antlane.exe` and approve UAC to start the engine. To enable UAC-free startup on boot, install the Windows Service from **Settings**.

> [!NOTE]
> **SmartScreen & Verification**: Antlane does not yet use a commercial Authenticode certificate, so Windows SmartScreen may show a warning on first launch. Verify downloads against `SHA256SUMS.txt` (`Get-FileHash .\Antlane-* -Algorithm SHA256`) before running. The bundled `WinDivert64.sys` driver is taken directly from the officially signed WinDivert 2.2.2 release and SHA-256 verified during build.

---

## CLI Quick Reference

The installer can add `antlane.com` to `PATH` (`antlane.exe` works too) to proxy CLI tools transparently or switch presets from scripts:

```powershell
# Proxy any command and its child process tree transparently (strict fail-closed)
antlane run --fail-closed -t Japan curl -v https://api.ip.sb

# Enable User PATH and add a transparent CLI shim (run `claude` directly in new terminals)
antlane shim path enable
antlane shim add claude --strict -t Japan

# List and switch configuration presets
antlane preset list
antlane preset use Work
```

> See the [CLI Guide](./docs/en/cli.md) for full `antlane run` / `shim` / `preset` / `inbound` / `antlane-service.exe` options.

> [!WARNING]
> **Emergency Unlock**: Use only to restore connectivity when an app with Kill Switch enabled cannot connect while the service is offline or stopped. Running `antlane-service.exe unlock-all` (or clicking **Settings → Emergency Unlock** in the GUI) clears all persistent WFP block filters **and persists** disabling Kill Switch across **all presets**, disabling enabled `Block` rules, resetting a `Block` default app policy to `Direct`, and disabling network automation (LAN Exposure Guard stays intact). Afterward, re-enable those policies and automation in the GUI or restore from a backup/snapshot. See the [Security Guide](./docs/en/security.md) for exact Installer, Portable, and source-build command paths.

---

## Architecture and Build from Source

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"AntlaneControl / AntlaneUser IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core Engine"]
        WD["WinDivert 2.2 (TCP/UDP + Transparent DNS 53)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP Relay, Direct Bypass & Transparent DNS"]
        WSL["WSL 2 Mixed Proxy Channel"] --> KERNEL
        WFP["WFP 6-Level Kernel Kill Switch (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / Built-in DNS"| KERNEL["Built-in Core (Profiles / Templates / Groups / Custom Proxies)"]
    KERNEL --> REMOTE["Remote Proxy Nodes / Exit Probes / Direct Egress"]
```

**Prerequisites**: Windows 10 / 11 (x64), Administrator privileges, [Rust](https://www.rust-lang.org/tools/install) (Edition 2021 + MSVC Build Tools), [Node.js](https://nodejs.org/) (v18+), and WebView2 Runtime (optional NSIS 3 for `-setup.exe` packaging).

> See [Architecture & Build from Source](./docs/en/building.md) for the workspace crate layout, full build commands, and release packaging scripts.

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
