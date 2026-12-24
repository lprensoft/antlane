<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>Keep every app, child process, and WSL 2 in its proxy lane — Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch</strong><br />
  Out-of-the-box built-in core, full-chain subprocess inheritance, per-app split-lane routing, AI Exit Guard, transparent anti-leak DNS, WSL 2 mixed proxy, and Exit IP purity &amp; AI probes — no system proxy edits, no TUN adapter, and no MITM root certificates
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red?style=flat-square" alt="License: MITNC-1.0" /></a>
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

**Antlane** combines an **out-of-the-box built-in core + dual-layer WinDivert 2.2 interception (TCP/UDP & transparent DNS) + Windows process-tree & nested Job Object lineage + Windows Filtering Platform (WFP) six-level persistent Kill Switch + WSL 2 mixed proxy channel** to enforce strict per-app transparent proxying, granular direct bypasses, and fail-closed leak protection — **without touching Windows system proxy settings, creating TUN adapters, or installing MITM root certificates**.

---

## Screenshots

| Dashboard (Overview, Exit Purity & AI Probe) | App Rules (Transparent Routing, WSL 2 & Direct Bypass) |
| :---: | :---: |
| ![Antlane Dashboard](docs/screenshots/dashboard.png) | ![Antlane App Rules](docs/screenshots/rules.png) |

| Connection Logs (Single-Line Stream & SNI Sniffing) | Traffic Stats (Proxied Traffic Trends & Breakdown) |
| :---: | :---: |
| ![Antlane Connections](docs/screenshots/connections.png) | ![Antlane Traffic Stats](docs/screenshots/traffic-stats.png) |

---

## Key Features

### 1. Zero-MITM Per-App Transparent Proxy, Direct Bypass & WSL 2 Support
- **Dual-Layer WinDivert 2.2 Interception**: Combines `SOCKET` synchronous gating with `NETWORK` packet reflection across both TCP and UDP without modifying target apps; supports runtime WinDivert driver hot-reload in **Settings** without restarting the service, paired with actionable troubleshooting guides for common Win32 error codes (`1450`, `2`, `5`, `577`/`1275`, `1058`/`1072`, `1753`).
- **Zero-MITM First-Packet Sniffing, ECH Domain Preservation & SSRF Hardening**: Extracts TLS `SNI` and HTTP `Host` from the initial packet without decrypting HTTPS or installing root CAs (strictly rejecting IP literals, `localhost`, and malformed DNS labels); when browsers use TLS ECH (such as `cloudflare-ech.com`), preserves real target domains from Fake-IP mappings and ambiguity-checked DNS lookups for built-in core routing and automatically closes stale connections after custom rule, template, or mode changes, pairing with transparent DNS and remote hostname resolution to prevent direct leaks.
- **Full-Chain Subprocess & Helper Inheritance**: Resolves `(PID, CreationTime)` ancestry synchronously at socket `connect()` / `bind()` time and combines a tombstone lineage cache, strict nested Job Object rule precedence, and fail-closed dual-stack TCP/UDP 4-tuple PID attribution so spawned CLIs, MCP servers, Git, `curl`, and helper binaries inherit rules even after intermediate launchers (`cmd.exe`, `powershell.exe`) exit.
- **Flexible Matching, Installed App Picker & Shortcut Resolver**: Match by **Executable Path (`.exe` — recommended, supports persistent kernel lock)**, **Folder Prefix**, **MSIX Package Family (`PackageFamily` — survives `WindowsApps` folder updates across app upgrades while keeping rules and WFP locks active)**, or **Process Name** with `Proxy`, `Block`, or `Direct` actions and a searchable proxy/group selector; includes split **Installed Apps** (enumerating MSIX and classic desktop apps with icons) and **Running Processes** pickers, automatic resolution of browsed `.lnk` shortcuts (blocking indirect shell launchers), `.msix` / `.msixbundle` packages, and `AppExecLink` execution aliases with smart rule-name autofill, plus the **Windows App Update Channel Proxy (MSIX / AppInstaller)** with unprivileged outbound route protection.
- **Per-App Split-Lane Routing**: Configure up to 16 priority-ordered split-lane exceptions per proxy rule to route heavy traffic by derivative child process name, custom domain patterns (exact, `+.` suffix, `*.` single-level wildcard), or 4 inspectable built-in heavy-traffic presets (Dev Package Managers, GitHub Releases & Assets, AI Model Hubs, IDE Marketplaces & Updates) to secondary targets — including proxy groups/nodes, cross-profile static nodes, standalone proxies, built-in auto-routing, or a dedicated authenticated local `DIRECT` listener (without punching WFP firewall holes) — while strictly enforcing the never-direct port `53` / `853` redline and Kill Switch fail-closed protection for unmatched traffic and offline states.
- **Per-Rule Tailscale & Private LAN / NAS Direct Allowlist**: Enable **Bypass Tailscale IPs** (`100.64.0.0/10`, and `fd7a:115c:a1e0::/48` when IPv6 blocking is off) and **Bypass LAN Allowlist** per proxy rule; Administrators can manage a shared **LAN / NAS Direct Allowlist** (up to 32 private IPv4/IPv6 hosts, CIDRs, and port ranges with automatic local IPv4 default-gateway detection and exclusion), strictly enforcing the **never-bypass DNS ports `53` / `853`** redline and **IPv6-block precedence**.
- **Default App Policy & System Exemption**: Configure per-preset fallback policies (**Direct** / **Proxy** / **Block**) for apps not matched by any explicit rule, with dedicated attribution in **Traffic Stats**. **Proxy** and **Block** automatically exempt Windows system-directory components, Windows Defender, kernel/self processes, protected system processes, loopback, private LAN, and non-global addresses (transparent DNS still strictly follows DNS proxy policy); Default **Proxy** fails open to direct when the built-in core is unavailable, and Default **Block** runs purely in the runtime interceptor without installing persistent WFP locks.
- **WSL 2 Mixed Proxy Channel**: Provides a dedicated **WSL Subsystem Proxy** card on **App Rules** (with a header status chip) serving HTTP / SOCKS5 mixed ports on `127.0.0.1` and detected WSL host virtual adapters (compatible with both WSL 2 NAT and Mirrored networking); supports outbound target selection, host/LAN direct bypass, automatic WSL-scoped Windows Firewall rules, one-click `socks5h://` env snippets, and dedicated **WSL Proxy** attribution in **Connection Logs** and **Traffic Stats**.

### 2. Out-of-the-Box Built-in Core, Presets, Automation & Routing Templates
- **Managed Built-in Core, Online Updates & Custom Rename**: Supervised inside `antlane-service.exe` with Windows Job Object isolation, automatic crash backoff recovery, and anti-deadlock self-exemption; supports `Rule` / `Global` / `Direct` modes, an enabled-by-default **Unified Delay Test (`unified-delay`)** toggle, and an optional local `Mixed` (HTTP + SOCKS5) port (with an independent **Allow LAN** toggle that automatically syncs Windows Firewall inbound rules and surfaces sync drift); Administrators can check, download, and install managed Stable / Alpha core updates via **Settings → Built-in Proxy Core** (with SHA-256 verification, pre-swap config validation, automatic rollback, crash recovery, and one-click reset to the bundled binary, isolated from custom external binaries), and customize the `mihomo.exe` executable name (automatically synced across updates).
- **Managed Custom Local Inbound Listeners**: Add and manage up to 16 custom local proxy listeners (`Mixed` / `SOCKS5` / `HTTP`) with per-listener localhost or LAN scope, optional username/password authentication, UDP forwarding, LAN bypass, fixed exit target override, fail-closed protection, and hot-reload protocol/config fingerprint verification; automatically synchronizes Windows Firewall inbound rules for LAN listeners (with cleanup on uninstall) and integrates with Connection Logs, Traffic Stats, backup/restore, the **Local Inbounds** system tray submenu, and `antlane inbound` CLI commands.
- **Multi-Presets, Multi-Condition Network Automation & LAN Exposure Guard**: Create, duplicate, edit, and switch up to 32 independent **Presets** (with a non-deletable `Default` preset and lossless migration from legacy single-config setups), each storing its own default app policy, App Rules, active subscription, routing template, core mode, and proxy-group selections; switching validates reference integrity, resets active connections, restricts standard users by default with per-preset opt-in authorization, and is accessible from the UI, Dashboard quick card, system tray **Presets** submenu, and CLI (`antlane preset list` / `use`); the background service provides **multi-condition network auto-switching** (active even when the tray UI is closed) matching **Wi-Fi SSID, IPv4 Default Gateway, Local Subnet (CIDR), Network Adapter / VPN (contains or exact match), DNS Suffix, and Windows Network Category (Public / Private / Domain)** with priority ordering, live context quick-fill, debouncing, manual-override preservation, and fallback policies including **Restore Previous**; also includes an independent **LAN Exposure Guard** (**Public Network Only** and **Strict Trusted Only** modes) that fail-closed clamps the default Mixed port and custom LAN listeners to `127.0.0.1` and cleans up corresponding Windows Firewall rules while active or initializing without overwriting saved LAN settings.
- **Subscriptions & Multi-Profile Management**: Import remote HTTP/HTTPS subscriptions (supporting both Clash/mihomo YAML including YAML merge keys and Base64 or plaintext share-URI node lists, rejecting non-Clash JSON and error-status payloads) with scheduled auto-refresh (guarded by `profile_restore_epoch` against stale async overwrites), traffic/expiry stats, multi-profile switching with automatic validation rollback, and batch import of **7 share-link protocols** (`vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `socks5://`) as well as Base64 payloads.
- **Per-App Proxy Group / Node Pinning, Cross-Profile Static Nodes & Custom Proxies**: Pin any app rule directly to a proxy group or node in the active profile, or directly bind a static proxy node from any other imported subscription without manual YAML merging (automatically injects the node and rewrites static `dialer-proxy` chains up to 8 hops, isolates injected nodes from proxy groups, and fails closed even without Kill Switch when missing to prevent IP jumps; inherited by TCP/UDP and child processes); also supports adding custom **SOCKS5** (TCP + UDP ASSOCIATE + username/password auth) and **HTTP CONNECT** servers with **TLS 1.2+ transport encryption** (strict OS cert verification, optional HTTP custom SNI, and non-loopback plaintext credential warnings), uniformly managed by the built-in core with live latency probes and periodic health checks.
- **Manual Provider Updates, Group Collapse & Routing Templates**: View and manually refresh external `proxy-providers` (**Proxies → Proxy Providers**) and `rule-providers` (**Routing Rules → Rule Providers**) individually or in batches (serialized with profile/generation checks, system-updater privilege enforcement, and post-update DNS / Kill Switch realignment); **Proxies** supports per-group collapse toggles, toolbar **Collapse All / Expand All**, expand-on-search, and a **Collapse Proxy Groups by Default** preference in **Settings → General & Appearance**; **Routing Rules → Templates** proactively inspects **Subscription Built-in** routing alongside curated presets, custom YAML templates, a virtualized 100k-rule viewer, visual prepend rules (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `GEOIP`, `GEOSITE`, etc.), and Geo databases (`geoip.metadb`, `geoip.dat`, `geosite.dat`).

### 3. Transparent DNS Proxy, Opt-In QUIC Control & 3-Layer IPv6 Protection
- **Transparent DNS Capture**: Intercepts UDP/TCP port 53 DNS queries via WinDivert with both **Controlled Apps** and **System-wide** scopes, without altering Windows network adapter DNS settings.
- **Dual DNS Modes, Custom Policies & NRPT Split-DNS**: Supports both `Redir-Host` and `Fake-IP` modes with direct/proxied anti-leak split DNS, **Custom DNS Split-Routing Policies**, and automatic **Windows NRPT Split-DNS Synchronization** (such as Tailscale MagicDNS and corporate VPNs, enforcing `Custom > Windows NRPT > Built-in` precedence with hot reload), automatic Windows DNS cache flushing, and automatic `DoT / DoQ (port 853)` blocking.
- **Default QUIC Block & Per-Rule Allow QUIC**: To prevent QUIC packet-loss stalls or template rejections, proxy rules block `UDP/443` QUIC by default at the transparent interceptor so clients fall back cleanly to proxied TCP (HTTP/2); upstreams with UDP support can opt in per rule via **Allow QUIC via Proxy**, automatically provisioning dedicated listeners, surgically stripping generic `UDP/443` `REJECT` rules, and injecting safe QUIC sniffing.
- **Strict DNS Fail-Closed & 3-Layer IPv6 Blocking**: Optional strict **DNS Fail-Closed** guard prevents direct fallback when DNS resolution fails; synchronized **3-layer IPv6 leak blocking** spans WinDivert packet drop, DNS `AAAA` suppression, and WFP kernel filters.

### 4. Persistent Kernel Kill Switch (WFP)
- **Windows Filtering Platform Enforcement**: Uses `fwpuclnt.dll` to install persistent `Weight = 1` `BLOCK` filters (`FWPM_FILTER_FLAG_PERSISTENT`, loopback-exempt) for each target executable and bundled helpers in its app folder.
- **Dynamic Permit & Fail-Closed Protection**: While running and healthy, `antlane-service.exe` holds a `FWPM_SESSION_FLAG_DYNAMIC` session with `Weight = 10` `PERMIT` overrides (plus `Weight = 15` self-exemption for the local relay). If the service crashes, is terminated (`taskkill /F`), paused, the OS reboots, or the upstream proxy fails, the Windows kernel immediately strips dynamic permits and enforces persistent `BLOCK` — zero direct-traffic leaks.
- **Strict Built-in Core Anti-Leak Routing**: Enforces fail-closed protection for built-in core Kill Switch rules by automatically blocking direct egress whenever the core is in `Direct` mode, a group or `Global` selection resolves to `DIRECT`, or the pinned target is missing; blocks binding Kill Switch rules directly to `DIRECT` and surfaces live warning banners with quick recovery actions plus per-rule block badges.
- **Six-Level WFP Weight Ladder & Opt-In Offline Direct Bypass**: Toggle Kill Switch per app in real time or emergency-unlock from **Settings** / CLI; includes an opt-in **Allow Direct Bypass During Kill Switch** toggle (disabled by default) installing atomic six-level WFP direct-bypass filters with fail-closed intersection across overlapping rules and unconditional `Block` / port `53`/`853` / IPv6-block precedence.

### 5. Three-Tier Pipe Isolation, Encrypted Storage & Three-Stage Backup Recovery
- **DPAPI Secret Encryption & Three-Pipe Identity Checks**: Stores configuration at `%ProgramData%\Antlane\config.json` with credentials encrypted via **Windows DPAPI** and hardened file DACLs; separates IPC into three privilege-scoped named pipes — `AntlaneControl` (SYSTEM/Admin only, verified by the GUI via server SID and executable path), `AntlaneUser` (strict Standard User allowlist blocking privileged or System Updater outbound mutations), and minimal read-only `AntlaneStatus` (rejecting remote clients); validates command-line quoting, NTFS owner/DACL, and reparse points before registering or starting `AntlaneService`, automatically disabling legacy services in unprotected paths.
- **Single-File Encrypted Backup & Sanitized Export (Schema v3)**: Create passphrase-encrypted full backups (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`, preserving secrets, presets, default app policies, split-lane exceptions, per-rule Exit Guard configs, desktop notification preferences, network automation rules & LAN Exposure Guard, subscriptions, custom routing templates, LAN allowlists, default Mixed port LAN settings, custom local inbound listeners, and WSL proxy settings, backward-compatible with v1 / v2 backups) or export sanitized plaintext JSON for diagnostics and sharing.
- **Three-Stage Recovery Journal & Automatic Snapshots**: Preview backup contents before applying, retain the latest 3 automatic pre-restore snapshots under `%ProgramData%\Antlane\backups\`, and persist a three-stage same-version recovery journal with a full Mihomo disk baseline snapshot so crashes or rollback errors never split main and core config versions.

### 6. Native Windows Desktop Experience, Exit Purity / AI Probe & Safe Updates
- **Lightweight Native Stack & Unified Aesthetics**: Built with **Rust + Tauri v2 + React 19** with native **Windows 11 Mica backdrop** (automatically falling back to a solid background on Windows 10) across 11 full views (**Dashboard, App Rules, Routing Rules, Proxies, Subscriptions, Presets, Automation, Connection Logs, Traffic Stats, System Logs, Settings**) with a unified `1200px` workspace layout, icon segmented **Light / Dark / System** theme switcher, automatic **简体中文 / 繁體中文 / English / Русский** localization, an offline Twemoji country flag font, rounded-rectangle badge styling, and **custom themed global rounded-rectangle tooltips** (with keyboard focus accessibility, `Escape` dismissal, and scroll-out occlusion).
- **Dashboard, Exit Purity / AI Exit Guard & Connection / System Logs**: **Dashboard** features symmetrical **Preset** and **Automation** top-row quick cards, a compact header status pill, an **Exit Guard** alert banner (jumping straight to affected rules on block or failover), real-time **Active Connections** and **Active Apps** counters (degrading cleanly to `-` when core polling is unavailable), and **Live Lanes** (an interactive "app → Antlane → outcome" flow map for active transparent-proxy apps and WSL 2 showing per-rule exit details, Exit Guard status, and real-time Kill Switch block states), alongside a compact 3-column metric strip (Proxies / Rules / Subscriptions), live throughput, memory usage, and Core/Mode/Mixed/Guard status (clicking Built-in Core, IPv6 Guard, or Transparent DNS rows jumps directly to **Settings**); the **Exit & AI Probe** card checks public exit IP, country flag, ASN/ISP, **risk score & Residential / Datacenter / Mobile / Native classification** (safely upgrading incomplete IPv6 exits via self-IP lookup without cross-country geo stitching), and concurrently probes **ChatGPT, Claude regional policies, and live Gemini web availability** with SVG icons, independent caches, and multi-line tooltips, paired with per-rule on-demand exit probing and **AI Exit Guard** (continuous and event-driven enforcement of allowed countries, required AI availability, max risk score, datacenter rejection, and drift lock (`Off` / `Country` / `Exact IP`) with opt-in pre-flight blocking until verified and `AlertOnly`, per-rule `Block`, or zero-restart `Failover` actions); extracts `.exe` and theme-matched **MSIX** icons (resolving light/dark variants and adapting low-contrast icons); **Connection Logs** track lineage, `SNI / Host`, built-in core actual outbound, proxy chain, and matched routing rule, direct bypasses, QUIC fallbacks, custom local inbound listeners, and **WSL Proxy** connections; persistent **System Logs** offer filtered inspection and sanitized diagnostic export.
- **Proxied Traffic Statistics & Breakdowns**: Counts outbound proxied TCP and UDP traffic only (including default Mixed port, custom local inbound listeners, **WSL Proxy**, **CLI Run** via `antlane run`, **Default Policy**, and System App Update Channel, excluding direct, virtual, and blocked outbounds); persists up to 65 days of hourly aggregates locally within a 32 MiB budget across 6 time ranges with an interactive stacked bar chart, 4 breakdown tabs (**Rules / Domains / Proxies / Apps**), 4-column sorting (**Name / Upload / Download / Connections**), keyword search, an **Apps / Domains** toggle inside expanded rule rows, and an administrator one-click **Add to Split-Lane** jump (with domain entries redacted for standard users).
- **Lightweight Mode, Two-Tier Privileges, Quick Tray & Native Toast Alerts**: Enabled-by-default **Lightweight Mode** unloads WebView2 on close to stay resident in the tray; built-in **Windows native Toast alert notifications** deliver real-time alerts for AI Exit Guard alerts, failovers, blocks, and recoveries even when the main window is closed in Lightweight Mode (compatible with both installer and portable builds, with a **Settings** toggle and test button); **Standard User Mode** allows safe management of subscriptions, nodes, modes, routing, Mixed port, authorized preset switching, and sanitized monitoring views, while Administrators can **drop back to Standard User Mode in one click** from the sidebar switcher, Settings, or tray; the expanded tray menu exposes engine toggle, **Presets** quick-switch submenu, mode switch, `Mixed` toggle (with a `LAN` badge when LAN access is enabled), copy local proxy address, **Local Inbounds** submenu (one-click copy URL and jump to management), active subscription/node shortcuts, a **compact multi-line hover tooltip** with dynamic UTF-16 preset name budgeting, Launch at Startup, and single-instance window wake.
- **Safe Auto-Updater**: Silently checks GitHub Releases on startup (with an opt-in Beta channel), displays cumulative multi-release notes, offers an optional **Update via Proxy** toggle (direct by default; when enabled, routes through the running built-in proxy core or a configured external proxy), verifies `SHA256SUMS.txt` and driver hashes, preserves persistent WFP Kill Switch rules across restarts, and automatically syncs the Windows Installed Apps version entry.

---

## Architecture & Project Structure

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

### Workspace Layout

| Path | Description |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | Shared config schema (default app policy, app rules, split-lane exceptions, per-rule Exit Guard, desktop notification preferences, LAN allowlist, custom local inbound listeners, WSL proxy, presets, automation, subscriptions, routing, DNS, backup v3), IPC protocol, and diagnostics models |
| [`crates/antlane-core`](./crates/antlane-core) | Core engine: WinDivert FFI & interceptor (with split-lane routing and direct flow caching), NAT table, ProcessTree & Job Object lineage, Zero-MITM SNI/Host sniffer, transparent DNS proxy, custom local inbound listeners & WSL 2 mixed proxy channel, Windows Firewall COM rule sync, proxied traffic (with domain attribution) & live connection stats collector, Exit IP purity & AI service probes, per-rule AI Exit Guard (`exit_guard`), preset registry & switch journal, multi-condition network watcher & LAN Exposure Guard, built-in core supervision/updater & template parser, 6-level WFP Kill Switch manager, DPAPI persistence & 3-stage backup recovery |
| [`crates/antlane-service`](./crates/antlane-service) | Elevated daemon & Windows Service (`AntlaneService`), 3-tier Named Pipe IPC server, automation coordinator, persistent system log store, safe self-update swap & service migration / Uninstall registry sync, and CLI subcommands |
| [`crates/antlane-cli`](./crates/antlane-cli) | Lightweight console launcher (`antlane.com`: `antlane run` transparent proxy with strict process-tree anti-leak tracking, `antlane preset list/use` quick preset switching, and `antlane inbound list/url` local inbound inspection) |
| [`src-tauri`](./src-tauri) | Tauri v2 desktop shell (`antlane.exe`): Windows 11 Mica backdrop, Lightweight Mode (close-to-unload WebView2 & persisted UI preferences), Windows native Toast alert notifications (`notifications.rs`), two-tier privilege switching & UAC service bootstrap, Windows startup registration, expanded system tray (Presets & Local Inbounds submenus, multi-line tooltip) lifecycle, single-instance guard, native `.exe` & MSIX icon extractor, and GitHub Releases auto-updater |
| [`ui`](./ui) | React 19 + TypeScript + Vite frontend (Dashboard, App Rules, Routing Rules, Proxies, Subscriptions, Presets, Automation, Connection Logs, Traffic Stats, System Logs, Settings) |
| [`installer`](./installer) | NSIS 3 x64 multilingual installer & safe uninstaller (`antlane.nsi`: architecture & WebView2 checks, `AntlaneService` setup/migration, safe WFP, driver & custom inbound firewall cleanup) |
| [`scripts`](./scripts) | Helper scripts: `fetch-windivert.ps1` (downloads & SHA-256 verifies WinDivert 2.2.2), `fetch-mihomo.ps1` (downloads & SHA-256 verifies the built-in core & `geoip.metadb` / `geoip.dat` / `geosite.dat`), `run-dev-elevated.ps1` (elevated dev launcher), and `package-release.ps1` (PE DLL import check, Portable ZIP, NSIS installer, and `SHA256SUMS.txt`) |

---

## Download & Quick Start

If you do not want to build from source, download a release from [GitHub Releases](https://github.com/lprensoft/antlane/releases) (available as both a **Windows Installer** and a **Portable ZIP**, with built-in safe auto-updates on both; release service binaries statically link the MSVC runtime so clean Windows 10/11 machines run out of the box without installing Visual C++ Redistributable):

### Option 1: Windows Installer (Recommended)

1. Download `Antlane-<version>-windows-x64-setup.exe` and `SHA256SUMS.txt` from the latest release.
2. Run the multilingual setup wizard to install to `C:\Program Files\Antlane`, register and start `AntlaneService` (with safe cross-folder path migration on upgrades and UAC-free startup), create Start Menu / Desktop shortcuts, and provide a safe uninstaller (stops service/driver, clears WFP Kill Switch rules, and offers optional data cleanup).
3. Launch Antlane, import a subscription or share links in **Subscriptions** (or add custom servers in **Proxies**), then configure rules in **App Rules** (or manage default policies and multi-exit setups in **Presets**).

### Option 2: Portable ZIP

1. Download `Antlane-<version>-windows-x64.zip` and `SHA256SUMS.txt` from the latest release.
2. Extract the archive into a dedicated **non-system folder** (e.g. `D:\Tools\Antlane\`) and verify that `antlane.exe`, `antlane.com`, `antlane-service.exe`, `mihomo.exe`, `geoip.metadb`, `geoip.dat`, `geosite.dat`, `WinDivert.dll`, and `WinDivert64.sys` sit side by side.
3. Launch `antlane.exe`, approve the UAC prompt to start the engine, set up **Subscriptions** / **Proxies**, and configure **App Rules**. For UAC-free startup on boot, install the **Windows System Service** in **Settings**.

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

# 5. Build release binaries (produces antlane-service.exe, antlane.exe, and antlane-cli.exe)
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
- **Permissions, child processes, strict boundaries & local telemetry**: Available to both standard users and administrators; creates an ephemeral session only (no `config.json` or persistent WFP edits), and existing persistent App Rules always take precedence. Default foreground mode returns the root process exit code while keeping surviving child processes protected until the process tree exits (use `--wait-children` to block until the entire child tree finishes). With `--fail-closed` / `--strict`, Antlane independently blocks IPv6 leaks, refuses to start if shadowed by an incompatible persistent rule (such as `DIRECT`, or a persistent rule containing enabled direct-capable split lanes or direct-like failover targets), and binds a service-owned `KILL_ON_JOB_CLOSE` Job Object so the OS terminates the strict process tree if the service stops, crashes, or disables the engine (use persistent App Rules with Kill Switch for cross-reboot or offline network locks). Note that **ephemeral sessions are not incognito**: proxied traffic is still recorded in local `traffic_stats.json` (65-day retention of app name, executable path, domain stats, byte counts, connection count, and proxy; app and domain details are redacted for standard users and visible to administrators) and in-memory connection logs. When upgrading from `v0.8.0` or earlier, running the `-setup.exe` installer is recommended to install `antlane.com` and register `PATH` together; if you updated via the legacy in-app updater and `antlane.com` is missing, click **Restore CLI Launcher** in **Settings** (`antlane.exe run` also works directly in the meantime).

| `antlane run` Option | Description |
| :--- | :--- |
| `-t, --target <GROUP_OR_NODE>` | Temporarily bind to a built-in core policy group or proxy node (mutually exclusive with `-p`) |
| `-p, --proxy <NAME_OR_ID>` | Temporarily bind to a configured standalone proxy by name or UUID (mutually exclusive with `-t`) |
| `--no-children` | Proxy only the root process without inheriting to child processes |
| `-d, --detach` | Launch detached and exit `0` immediately; the service reaps the session when the process tree exits |
| `--wait-children` | Wait for the entire spawned process tree (Job Object) to exit before returning |
| `--fail-closed, --strict` | Enable session-level strict anti-leak (disables `DIRECT` fallback, blocks IPv6 independently, rejects conflicting persistent rules, and binds a service-exit `KILL_ON_JOB_CLOSE` guard) |
| `--allow-quic` | Allow QUIC (`UDP/443`) for this session |
| `--bypass-tailscale` | Bypass Tailscale CIDR ranges for direct access |
| `--bypass-lan` | Bypass Antlane's configured LAN/NAS direct allowlist |
| `-C, --cwd <DIR>` | Set the working directory for `<COMMAND>` |
| `-v, --verbose` | Print session, routing, and exit diagnostics to `stderr` |
| `-q, --quiet` | Suppress non-fatal warnings (mutually exclusive with `-v`) |
| `--dry-run` | Parse arguments, resolve `<COMMAND>`, and validate service/policy via IPC without spawning (redacts target command arguments by default) |
| `--show-args` | Used with `--dry-run` to print target command arguments in plaintext (may contain secrets/tokens) |
| `-h, --help` | Show `antlane run` help |

```powershell
# Forward -v / --proxy cleanly to curl without affecting antlane run
antlane run -t Japan curl -v --proxy http://ignored.local https://api.ip.sb

# Strict fail-closed mode waiting for the full child process tree
antlane run --fail-closed --wait-children cmd /c "git pull && npm install"

# Use `--` explicitly when the command itself starts with '-'
antlane run -p MyProxy -- -custom-tool.exe --help
```

> [!TIP]
> **Tips for CLI tools (e.g., Claude Code, Codex)**:
> - When using persistent App Rules with WFP Kill Switch, prefer **native standalone `.exe` installs**. For `LocalSystem` trust-boundary and boot-time consistency, Antlane skips sibling `.exe` scanning only for default Windows shared CLI directories (e.g., `%USERPROFILE%\.local\bin`, `.cargo\bin`, `%LOCALAPPDATA%\Volta\bin`, `scoop\shims`), administrator-configured machine `HKLM` environment paths, and recognized package-manager markers (Cargo / Scoop / Volta / Chocolatey / npm / pnpm / Go / Bun). If you place multiple unrelated CLIs in a custom folder outside those, isolate the `.exe`, disable sibling scanning, or launch via `antlane run --fail-closed <command>`.
> - For **npm / script-wrapped** CLIs (`.cmd` → `node.exe` → `node_modules`) or multi-hop child processes, launch via `antlane run --fail-closed <command>` for isolated process-tree proxying and kernel `KILL_ON_JOB_CLOSE` fail-closed protection without locking global `node.exe`.

### 2. Quick Preset Inspection & Switching (`antlane preset`)

Using `antlane.com` (or `antlane.exe preset`), you can list and switch configuration presets from scripts or the terminal (standard users can only switch presets explicitly authorized by an administrator):

| Command | Description |
| :--- | :--- |
| `antlane preset list` | List all configuration presets and show the active preset |
| `antlane preset use <NAME_OR_ID>` | Switch the active preset by name or UUID |

### 3. Local Inbound Inspection (`antlane inbound`)

Using `antlane.com` (or `antlane.exe inbound`), you can inspect configured local proxy listeners, their Windows Firewall sync status, and proxy URLs:

| Command | Description |
| :--- | :--- |
| `antlane inbound list [--json]` | List the default Mixed port and all custom local inbound listeners with runtime and firewall status |
| `antlane inbound url <NAME_OR_ID>` | Print the proxy URL for a listener by name or UUID |

### 4. `antlane-service.exe` Service & Recovery Commands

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

Antlane's own source code is licensed under the **[MIT + NO CLAUDE License (MITNC-1.0)](https://github.com/the-shop/mitnc)** (source-available; MIT-style permissive terms for everyone except Anthropic, PBC) — see [LICENSE](./LICENSE) for details.
