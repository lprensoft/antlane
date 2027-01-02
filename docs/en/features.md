<p>
  <a href="../../README.en.md">← Back to README</a> · <strong>Full Features</strong> · <a href="./themes.md">Themes</a> · <a href="./cli.md">CLI Guide</a> · <a href="./security.md">Security</a> · <a href="./building.md">Architecture &amp; Build</a> · <a href="../features.md">简体中文</a>
</p>

# Antlane Full Feature & Capability Reference

This document provides the complete reference for Antlane's capabilities, limits, and operational details. For an overview and quick download instructions, see [README.en.md](../../README.en.md).

---

## 1. Zero-MITM Per-App Transparent Proxy, Direct Bypass & WSL 2

### 1.1 Dual-Layer WinDivert 2.2 Interception & Batched I/O
- Combines `SOCKET` synchronous gating with `NETWORK` packet reflection across both TCP and UDP without modifying target apps.
- Uses batched `WinDivertRecvEx` / `WinDivertSendEx` I/O and a zero-copy fast path to reduce syscall and CPU overhead under high throughput.
- Supports runtime WinDivert driver hot-reload in **Settings** without restarting the service.
- Provides actionable troubleshooting guides for common Win32 error codes (`1450`, `2`, `5`, `577`/`1275`, `1058`/`1072`, `1753`).

### 1.2 Zero-MITM First-Packet Sniffing, ECH Domain Preservation & SSRF Hardening
- Extracts TLS `SNI` and HTTP `Host` from the initial packet without decrypting HTTPS or installing root CAs, strictly rejecting IP literals, `localhost`, and malformed DNS labels.
- When browsers use TLS ECH (such as `cloudflare-ech.com`), preserves real target domains from Fake-IP mappings and ambiguity-checked DNS lookups for built-in core routing.
- Automatically closes stale connections after custom rule, template, or mode changes, pairing with transparent DNS and remote hostname resolution to prevent direct leaks.

### 1.3 Full-Chain Subprocess & Helper Inheritance
- Resolves `(PID, CreationTime)` ancestry synchronously at socket `connect()` / `bind()` time.
- Combines a tombstone lineage cache, strict nested Job Object rule precedence, and fail-closed dual-stack TCP/UDP 4-tuple PID attribution.
- Spawned CLIs, MCP servers, Git, `curl`, and helper binaries inherit rules even after intermediate launchers (`cmd.exe`, `powershell.exe`) exit.

### 1.4 Flexible Matching, Installed App Picker & Shortcut Resolver
- Supports four matching modes:
  - **Executable Path (`.exe` — recommended)**: supports persistent kernel Kill Switch locks.
  - **Folder Prefix**: matches executables under a specified folder.
  - **MSIX Package Family (`PackageFamily`)**: survives `WindowsApps` folder updates across app upgrades while keeping rules and WFP locks active.
  - **Process Name**: matches by executable image name.
- Supports `Proxy`, `Block`, or `Direct` actions, a searchable proxy / group selector, and a **Select multiple nodes** shortcut (pick nodes across subscriptions to create or reuse a shared custom proxy group).
- Uses a **Basic / Advanced dual-tab modal** rule editor and supports multi-selecting apps/processes or pasting multiline process names to create up to **64** independent rules at once.
- **Target-Scoped Conditional Rules**: `Proxy` / `Block` rules can match only specified domains, IPs/CIDRs, IP ranges, wildcards, ports, or presets, letting unmatched traffic go direct automatically (using automatic TLS SNI / HTTP Host detection for common connections when transparent DNS is off; conditional rules do not install image-level persistent WFP Kill Switch locks).
- Includes split **Installed Apps** (enumerating MSIX and classic desktop apps with icons) and **Running Processes** pickers.
- Automatically resolves browsed `.lnk` shortcuts (blocking indirect shell launchers), `.msix` / `.msixbundle` packages, and `AppExecLink` execution aliases with smart rule-name autofill.
- Includes the **Windows App Update Channel Proxy (MSIX / AppInstaller)** with unprivileged outbound route protection.

### 1.5 Per-App Split-Lane Routing
- Configure up to **16** priority-ordered split-lane exceptions per proxy rule.
- Route heavy traffic by:
  - Derivative child process name
  - Custom domain patterns (exact, `+.` suffix, `*.` single-level wildcard), IPs/CIDRs/ranges, and port ranges
  - **4** inspectable built-in heavy-traffic presets: Dev Package Managers, GitHub Releases & Assets, AI Model Hubs, IDE Marketplaces & Updates
- Secondary targets support: proxy groups / nodes, cross-profile static nodes, standalone proxies, built-in auto-routing, **Block** (including IPv6 flows), or a dedicated authenticated local `DIRECT` listener (without punching WFP firewall holes).
- Strictly enforces the never-direct port `53` / `853` redline and Kill Switch fail-closed protection for unmatched traffic and offline states.

### 1.6 Fine-Grained Process Filtering for Shared Runtimes (Cmdline / CWD)
- For shared runtimes / script hosts (`node.exe`, `python.exe`, `pythonw.exe`, `bun.exe`, `deno.exe`, `uv.exe`, `pwsh.exe`, `powershell.exe`, `cmd.exe`, `java.exe`) matched by executable path or process name.
- Configure up to **16** command-line patterns (substring or `*` / `?` wildcards, up to 256 chars) and up to **16** absolute Windows working-directory (CWD) prefixes (rejecting `..` traversal) with **All (AND)** / **Any (OR)** combine mode.
- Administrators can expand live runtime instances in the **Running Processes** picker (showing command line and CWD) to select and prefill filters in one click.
- **Safety boundary**: rules with active cmdline/CWD filters apply dynamically at runtime only and **do not install image-level persistent WFP Kill Switch filters**, preventing accidental blocking of unrelated scripts sharing the runtime.

### 1.7 Transparent CLI Command Shims
- Available in **App Rules → CLI Shims** and via `antlane shim` for both Standard Users and Administrators.
- Generates `<name>.exe` shim entrypoints managed in User `PATH` (`HKCU\Environment\Path`) so AI CLIs and terminal tools (`claude`, `codex`, `git`, `curl`, etc.) run transparently through Antlane without typing `antlane run` every time.
- Includes quick CLI discovery, target auto-detection, per-shim route binding (default / policy group or node / cross-profile static node / standalone proxy), protection flags (`--strict`, child-process inheritance, QUIC, Tailscale, LAN), and optional default CWD & extra prefix args.
- Supports instant Proxied / Passthrough toggle, binary version sync (`sync`), and health diagnostics (`doctor`, checking User `PATH` order, `HKLM` system `PATH` shadowing, target resolution, and SHA-256 hash integrity).

### 1.8 Per-Rule Tailscale & Private LAN / NAS Direct Allowlist
- Enable **Bypass Tailscale IPs** (`100.64.0.0/10`, and `fd7a:115c:a1e0::/48` when IPv6 blocking is off) and **Bypass LAN Allowlist** per proxy rule.
- Administrators can manage a shared **LAN / NAS Direct Allowlist** (up to **32** private IPv4/IPv6 hosts, CIDRs, and port ranges with automatic local IPv4 default-gateway detection and exclusion).
- Strictly enforces the **never-bypass DNS ports `53` / `853`** redline and **IPv6-block precedence**.

### 1.9 Default App Policy & System Exemption
- Configure per-preset fallback policies (**Direct** / **Proxy** / **Block**) for apps not matched by any explicit rule, with dedicated attribution in **Traffic Stats**.
- **Proxy** and **Block** automatically exempt Windows system-directory components, Windows Defender, kernel/self processes, protected system processes, loopback, private LAN, and non-global addresses (transparent DNS still strictly follows DNS proxy policy).
- Default **Proxy** fails open to direct when the built-in core is unavailable; Default **Block** runs purely in the runtime interceptor without installing persistent WFP locks.

### 1.10 WSL 2 Mixed Proxy Channel
- Dedicated **WSL Subsystem Proxy** card on **App Rules** (with a header status chip).
- Serves HTTP / SOCKS5 mixed ports on `127.0.0.1` and detected WSL host virtual adapters (compatible with both WSL 2 NAT and Mirrored networking).
- Supports outbound target selection, host/LAN direct bypass, automatic WSL-scoped Windows Firewall rules, and one-click `socks5h://` env snippets.
- Dedicated **WSL Proxy** attribution in **Connection Logs** and **Traffic Stats**.

---

## 2. Built-in Core, Local Inbounds, Presets & Routing Templates

### 2.1 Managed Built-in Core, Online Updates & Custom Rename
- Supervised inside `antlane-service.exe` with Windows Job Object isolation, automatic crash backoff recovery, and anti-deadlock self-exemption.
- Supports `Rule` / `Global` / `Direct` modes, an enabled-by-default **Unified Delay Test (`unified-delay`)** toggle, and an optional local `Mixed` (HTTP + SOCKS5) port.
- Default `Mixed` port and **Allow LAN** are managed centrally under **App Rules → Local Inbounds** (automatically syncing Windows Firewall inbound rules and surfacing sync drift); **Settings → Built-in Proxy Core** keeps a single runtime status summary row with a shortcut button clearly distinguishing listening, core-stopped, not-listening, and drift states.
- Administrators can check, download, and install managed Stable / Alpha core updates via **Settings → Built-in Proxy Core** (with SHA-256 verification, pre-swap config validation, automatic rollback, crash recovery, and one-click reset to the bundled binary, isolated from custom external binaries).
- Supports customizing the `mihomo.exe` executable name (automatically synced across updates).

### 2.2 Managed Custom Local Inbound Listeners
- Add and manage up to **16** custom local proxy listeners (`Mixed` / `SOCKS5` / `HTTP`).
- Per-listener localhost or LAN scope, optional username/password authentication, UDP forwarding, LAN bypass, fixed exit target override, fail-closed protection, and hot-reload protocol/config fingerprint verification.
- Automatically synchronizes Windows Firewall inbound rules for LAN listeners (with cleanup on uninstall).
- Integrates with Connection Logs, Traffic Stats, backup/restore, the **Local Inbounds** system tray submenu, and `antlane inbound` CLI commands.

### 2.3 Multi-Presets, Multi-Condition Network Automation & LAN Exposure Guard
- Create, duplicate, edit, and switch up to **32** independent **Presets** (with a non-deletable `Default` preset and lossless migration from legacy single-config setups).
- Each preset stores its own default app policy, App Rules, active subscription, routing template, core mode, and proxy-group selections; switching validates reference integrity and resets active connections.
- Restricts standard users by default with per-preset opt-in authorization; accessible from the UI, Dashboard quick card, system tray **Presets** submenu, and CLI (`antlane preset list` / `use`).
- Background service provides **multi-condition network auto-switching** (active even when the tray UI is closed) matching **Wi-Fi SSID, IPv4 Default Gateway, Local Subnet (CIDR), Network Adapter / VPN (contains or exact match), DNS Suffix, and Windows Network Category (Public / Private / Domain)** with priority ordering, live context quick-fill, debouncing, manual-override preservation, and fallback policies including **Restore Previous**.
- Includes an independent **LAN Exposure Guard** (**Public Network Only** and **Strict Trusted Only** modes) that fail-closed clamps the default Mixed port and custom LAN listeners to `127.0.0.1` and cleans up corresponding Windows Firewall rules while active or initializing without overwriting saved LAN settings.

### 2.4 Subscriptions & Multi-Profile Management
- Import remote HTTP/HTTPS subscriptions (supporting both Clash/mihomo YAML including YAML merge keys and Base64 or plaintext share-URI node lists, rejecting non-Clash JSON and error-status payloads).
- Scheduled auto-refresh (guarded by `profile_restore_epoch` against stale async overwrites), traffic/expiry stats, and multi-profile switching with automatic validation rollback.
- Batch import of **7 share-link protocols**: `vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `socks5://`, plus Base64 payloads.

### 2.5 Per-App Pinning, Cross-Profile Nodes, Multi-Protocol Proxies & Custom Groups
- Pin any app rule directly to a proxy group or node in the active profile, or directly bind a static proxy node from any other imported subscription without manual YAML merging.
- Cross-profile bindings automatically inject the node and rewrite static `dialer-proxy` chains up to **8 hops**, isolate injected nodes from proxy groups, and fail closed even without Kill Switch when missing to prevent IP jumps (inherited by TCP/UDP and child processes).
- Add custom **SOCKS5** (TCP + UDP ASSOCIATE + username/password auth) and **HTTP CONNECT** servers with **TLS 1.2+ transport encryption** (strict OS cert verification, optional HTTP custom SNI, and non-loopback plaintext credential warnings), or use **multi-protocol import mode** accepting a single share URI (`vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://` / `hy2://`, `tuic://`, `socks5://` / `socks://`) or single-node Clash/Mihomo YAML (VLESS, VMess, Shadowsocks, SSR, Trojan, Hysteria, Hysteria2, TUIC, SOCKS5, HTTP, AnyTLS, WireGuard) with automatic stripping of local file-path and reserved fields and encrypted storage, uniformly managed by the built-in core with live latency probes and periodic health checks.
- Configure optional **upstream relay (`dialer-proxy`)** chaining on standalone proxies to hop outbound traffic through another standalone proxy, custom proxy group, subscription group, or cross-profile node via the built-in core (up to **8 hops**, with cycle detection, fail-closed broken-chain protection, and core-only relay delay testing).
- Manage lightweight **custom proxy groups** in the dedicated **Proxies → Custom Groups** sub-tab supporting `select`, `fallback`, `url-test` (60–3600 s interval, 0–1000 ms tolerance, reusing the configured delay test URL), and `load-balance` (Consistent Hashing, Round Robin, Sticky Sessions). Combine static members or dynamic subscription sources (including include/exclude regexes and cross-profile `proxy-providers` with node previews), or create/reuse shared groups via **Select multiple nodes** right inside App Rules. Targetable by `dialer-proxy` relays, app rules, and routing rules, integrated with the live core proxy panel for switching and delay testing, surfacing degraded/broken fail-closed states, enforcing standard-user read-only protection on admin-bound groups, and persisting across presets and encrypted backups.

### 2.6 Manual Provider Updates, Group Collapse & Routing Templates
- View and manually refresh external `proxy-providers` (**Proxies → Proxy Providers**) and `rule-providers` (**Routing Rules → Rule Providers**) individually or in batches (serialized with profile/generation checks, system-updater privilege enforcement, and post-update DNS / Kill Switch realignment).
- **Proxies** supports per-group collapse toggles, toolbar **Collapse All / Expand All**, expand-on-search, and a **Collapse Proxy Groups by Default** preference in **Settings → General & Appearance**.
- **Routing Rules → Templates** proactively inspects **Subscription Built-in** routing alongside curated presets, custom YAML templates, a virtualized 100k-rule viewer, visual prepend rules (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `GEOIP`, `GEOSITE`, etc.), and Geo databases (`geoip.metadb`, `geoip.dat`, `geosite.dat`).

---

## 3. Transparent DNS Proxy, Opt-In QUIC Control & 3-Layer IPv6 Protection

- **Transparent DNS Capture**: Intercepts UDP/TCP port 53 DNS queries via WinDivert with both **Controlled Apps** and **System-wide** scopes, without altering Windows network adapter DNS settings.
- **Dual DNS Modes, Custom Policies & NRPT Split-DNS**: Supports `Redir-Host` and `Fake-IP` modes with direct/proxied anti-leak split DNS, **Custom DNS Split-Routing Policies**, and automatic **Windows NRPT Split-DNS Synchronization** (e.g., Tailscale MagicDNS and corporate VPNs, enforcing `Custom > Windows NRPT > Built-in` precedence with hot reload), automatic Windows DNS cache flushing, and automatic `DoT / DoQ (port 853)` blocking.
- **Default QUIC Block & Per-Rule Allow QUIC**: Proxy rules block `UDP/443` QUIC by default at the transparent interceptor so clients fall back cleanly to proxied TCP (HTTP/2); upstreams with UDP support can opt in per rule via **Allow QUIC via Proxy**, automatically provisioning dedicated listeners, surgically stripping generic `UDP/443` `REJECT` rules, and injecting safe QUIC sniffing.
- **Strict DNS Fail-Closed & 3-Layer IPv6 Blocking**: Optional strict **DNS Fail-Closed** guard prevents direct fallback when DNS resolution fails; synchronized **3-layer IPv6 leak blocking** spans WinDivert packet drop, DNS `AAAA` suppression, and WFP kernel filters.

> See the [Security Guide](./security.md) for anti-leak redlines and the six-level WFP weight ladder.

---

## 4. Desktop Experience, Observability & Safe Updates

### 4.1 Native Desktop Stack & 11 Full Views
- Built with **Rust + Tauri v2 + React 19** with native **Windows 11 Mica backdrop** (automatically falling back to a solid background on Windows 10).
- 11 full views: **Dashboard, App Rules, Routing Rules, Proxies, Subscriptions, Presets, Automation, Connection Logs, Traffic Stats, System Logs, Settings**, with a collapsible and resizable sidebar (`232–360px`, reserving at least `668px` for the workspace) and configurable content width (**Narrow** `1000px` / **Medium** `1200px` default / **Wide** full width) persisted across sessions.
- **Light / Dark / System** mode switcher, built-in theme palettes (Default, Atelier, Spring Festival, New Year's Eve) plus declarative custom theme packs (`.antlane-theme.json`, see [Themes Guide](./themes.md)), unified bundled icon font, and automatic **简体中文 / 繁體中文 / English / Русский** localization.
- Offline Twemoji country flag font, rounded-rectangle badge styling, and **custom themed global rounded-rectangle tooltips** (with keyboard focus accessibility, `Escape` dismissal, and scroll-out occlusion).
- Extracts `.exe` and theme-matched **MSIX** icons (resolving light/dark variants and adapting low-contrast icons).

### 4.2 Dashboard & Live Lanes
- Symmetrical **Preset** and **Automation** top-row quick cards, compact header status pill, and an **Exit Guard** alert banner (jumping straight to affected rules on block or failover).
- Real-time **Active Connections** and **Active Apps** counters (degrading cleanly to `-` when core polling is unavailable).
- **Live Lanes**: in administrator mode, automatically detects active TCP apps routing through local inbounds (even without configured rules), displaying the "app → Antlane → outcome" flow with a theme-adaptive monochrome icon-font hub mark, breaking down active connections by actual destination (proxied, direct, and blocked), highlighting all active output lanes on hover with detailed splits, alongside per-rule exit details, Exit Guard status, and real-time Kill Switch block states.
- Compact 3-column metric strip (Proxies / Rules / Subscriptions), live throughput, memory usage, and Core/Mode/Mixed/Guard status (clicking Built-in Core, IPv6 Guard, or Transparent DNS rows jumps directly to **Settings**).

### 4.3 Exit IP Purity & AI Exit Guard
- **Exit & AI Probe** card checks public exit IP, country flag, ASN/ISP, **risk score & Residential / Datacenter / Mobile / Native classification** (safely upgrading incomplete IPv6 exits via self-IP lookup without cross-country geo stitching).
- Concurrently probes **ChatGPT, Claude regional policies, and live Gemini web availability** with SVG icons, independent caches, and multi-line tooltips.
- Per-rule on-demand exit probing with a localized multiline hover card showing exit IP, location, risk/type, AI availability, and `Escape` dismissal.
- **AI Exit Guard**: continuous and event-driven enforcement of allowed countries, required AI availability, max risk score, datacenter rejection, and drift lock (`Off` / `Country` / `Exact IP`) with opt-in pre-flight blocking until verified and `AlertOnly`, per-rule `Block`, or zero-restart `Failover` actions.

### 4.4 Connection Logs: Live Connections & Diagnostics
- Tracks lineage, `SNI / Host`, built-in core actual outbound, proxy chain, and matched routing rule, direct bypasses, QUIC fallbacks, custom local inbound listeners, and **WSL Proxy** connections.
- Supports Include/Exclude search, verdict filters, repeated-entry collapsing (`×N`), and a detail modal.
- **Connection Diagnostics & One-Click Actions**: automatically identifies QUIC fallbacks, unsupported upstream UDP, IPv6 leak / DNS redirect / strict-session blocks, Kill Switch core-offline or `DIRECT` blocks, stale targets, Exit Guard blocks, upstream errors, DNS fail-closed, and unmatched direct traffic.
- Offers one-click fixes: Allow QUIC, Disable IPv6 Block, Start Built-in Core, Edit Rule / Rebind Target, Accept Baseline, Pause Guard 30m, Create Scoped Rule, Append Target to Existing Rule / Split-Lane, or Open Settings (safely read-only for cross-preset/legacy entries).

### 4.5 Connection Logs: Process Lineage Tree (Admin Only)
- Displays up to **128** live process trees / **512** nodes with scope filters (Controlled / CLI & Shims / All Active), an active-only toggle, live refresh, and search.
- Shows `PID / PPID`, live vs. exited tombstone bridge nodes, server-redacted command lines, CWD, inheritance source badges (`Direct`, `Parent`, `Tombstone`, `Job`, `CLI`, `Shim`, `Default Policy`), effective rule/action/target, and top 5 recent domains.
- One-click actions: filter Live Connections, create rule for process, or add child process / domain to parent rule's Split-Lane.

### 4.6 Traffic Stats & System Logs
- **Proxied Traffic Statistics**: counts outbound proxied TCP and UDP traffic only (including default Mixed port, custom local inbound listeners, **WSL Proxy**, **CLI Run** via `antlane run`, **Default Policy**, and System App Update Channel; excludes direct, virtual, and blocked outbounds).
- Persists up to **65 days** of hourly aggregates locally within a **32 MiB** budget (excluded from config backups).
- 6 time ranges, interactive stacked bar chart, 4 breakdown tabs (**Rules / Domains / Proxies / Apps**), 4-column sorting (**Name / Upload / Download / Connections**), keyword search, **Apps / Domains** toggle inside expanded rule rows, and an administrator one-click **Add to Split-Lane** jump (with domain entries redacted for standard users).
- **System Logs**: persistent filtered inspection and sanitized diagnostic export.

### 4.7 Lightweight Mode, Tray, Native Toast Alerts & Safe Auto-Updater
- **Lightweight Mode**: enabled by default; unloads WebView2 on close to stay resident in the tray. Supports Launch at Startup and single-instance window wake.
- **Windows Native Toast Alerts**: delivers real-time alerts for AI Exit Guard alerts, failovers, blocks, and recoveries even when the main window is closed in Lightweight Mode (compatible with both installer and portable builds, with a **Settings** toggle and test button).
- **Two-Tier Privileges**: **Standard User Mode** allows safe management of subscriptions, nodes, modes, routing, Mixed port, authorized preset switching, and sanitized monitoring views; Administrators can **drop back to Standard User Mode in one click** from the sidebar switcher or tray.
- **Expanded System Tray**: exposes engine toggle, **Presets** quick-switch submenu, mode switch, `Mixed` toggle (with a `LAN` badge when LAN access is enabled), copy local proxy address, **Local Inbounds** submenu (one-click copy URL and jump to management), active subscription/node shortcuts, and a **compact multi-line hover tooltip** with dynamic UTF-16 preset name budgeting.
- **Safe Auto-Updater**: silently checks GitHub Releases on startup (with an opt-in Beta channel), displays cumulative multi-release notes, and lets you click **Changelog** when already up to date to read the current version's notes. A unified **Use Proxy for Downloads & Updates** toggle under **Settings → Version & Updates** (off by default) governs app updates, built-in Mihomo core updates/repairs, CLI launcher repairs, and Geo database downloads—falling back to configured standalone proxies when the built-in core is stopped, and failing closed with localized errors when no proxy is available. Uses a static release manifest, zero-API-quota GitHub web fallback, and `ETag` conditional caching, verifies `SHA256SUMS.txt` and driver hashes, preserves persistent WFP Kill Switch rules across restarts, and automatically syncs the Windows Installed Apps version entry.
