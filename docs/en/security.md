<p>
  <a href="../../README.en.md">← Back to README</a> · <a href="./features.md">Full Features</a> · <a href="./cli.md">CLI Guide</a> · <strong>Security</strong> · <a href="./building.md">Architecture &amp; Build</a> · <a href="../security.md">简体中文</a>
</p>

# Security Architecture, Kernel Kill Switch & Backup Recovery

This document details Antlane's kernel-level leak protection, DNS / QUIC / IPv6 security boundaries, privilege isolation, and encrypted backup/recovery design.

---

## 1. Persistent Kernel Kill Switch (WFP)

### 1.1 Windows Filtering Platform Enforcement
- Uses `fwpuclnt.dll` to install persistent `Weight = 1` `BLOCK` filters (`FWPM_FILTER_FLAG_PERSISTENT`, loopback-exempt) for each target executable and bundled helpers in its app folder.
- Rules matched by MSIX `PackageFamily` keep both routing rules and WFP locks active across `WindowsApps` folder updates.

### 1.2 Dynamic Permit & Fail-Closed Protection
- While running and healthy, `antlane-service.exe` holds a `FWPM_SESSION_FLAG_DYNAMIC` session with `Weight = 10` `PERMIT` overrides, plus `Weight = 15` self-exemption for the local relay.
- If the service crashes, is terminated (`taskkill /F`), paused, the OS reboots, or the upstream proxy fails, the Windows kernel immediately strips dynamic permits and enforces persistent `BLOCK` — zero direct-traffic leaks.

### 1.3 Strict Built-in Core Anti-Leak Routing
- Enforces fail-closed protection for built-in core Kill Switch rules by automatically blocking direct egress whenever the core is in `Direct` mode, a group or `Global` selection resolves to `DIRECT`, or the pinned target is missing.
- Blocks binding Kill Switch rules directly to `DIRECT` and surfaces live warning banners with quick recovery actions plus per-rule block badges.

### 1.4 Six-Level WFP Weight Ladder & Opt-In Offline Direct Bypass
- Toggle Kill Switch per app in real time or emergency-unlock from **Settings** / CLI.
- Includes an opt-in **Allow Direct Bypass During Kill Switch** toggle (disabled by default) installing atomic six-level WFP direct-bypass filters with fail-closed intersection across overlapping rules and unconditional `Block` / port `53`/`853` / IPv6-block precedence.

> [!WARNING]
> **Emergency Unlock**: If a target app has Kill Switch armed and cannot connect while the background service is offline or stopped, restore connectivity immediately using either method:
> 1. Open **Settings** in the GUI and click **Emergency Unlock**;
> 2. Run **one** of the following in an **elevated Administrator PowerShell**, matching your installation type:
>
>    Windows Installer (default install path):
>    ```powershell
>    & "C:\Program Files\Antlane\antlane-service.exe" unlock-all
>    ```
>
>    Portable ZIP (run inside the extracted folder, e.g. `D:\Tools\Antlane\`):
>    ```powershell
>    .\antlane-service.exe unlock-all
>    ```
>
>    Build from source (run from the repository root):
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```
>
> **Scope of persisted changes & recovery**: In addition to removing all persistent WFP block filters, this command persists the following changes to disk: **disables Kill Switch in all presets, disables enabled `Block` rules, resets any `Block` default app policy to `Direct`, and disables network automation** (while keeping LAN Exposure Guard intact). After connectivity is restored, re-enable your desired Kill Switch / `Block` rules, default policy, and network automation in the GUI, or restore from a backup/snapshot.

---

## 2. DNS, QUIC & IPv6 Anti-Leak Boundaries

### 2.1 Transparent DNS & Port Redlines
- Intercepts UDP/TCP port `53` DNS queries via WinDivert with both **Controlled Apps** and **System-wide** scopes, without altering Windows network adapter DNS settings.
- **Never-direct redline**: Ports **`53` / `853`** are never allowed to bypass directly — whether via Split-Lane, Tailscale bypass, or the LAN/NAS allowlist.
- Automatically blocks `DoT / DoQ (port 853)` bypass queries and flushes the Windows DNS cache.
- Supports `Redir-Host` and `Fake-IP` modes, strictly enforcing `Custom > Windows NRPT > Built-in` precedence.

### 2.2 Strict DNS Fail-Closed & 3-Layer IPv6 Blocking
- Optional strict **DNS Fail-Closed** guard prevents direct fallback when DNS resolution fails.
- Synchronized **3-layer IPv6 leak blocking** spans WinDivert packet drop, DNS `AAAA` suppression, and WFP kernel filters.
- **IPv6-block precedence**: Tailscale IPv6 direct bypass (`fd7a:115c:a1e0::/48`) only applies when IPv6 blocking is turned off.

### 2.3 QUIC Control
- Proxy rules block `UDP/443` QUIC by default at the transparent interceptor so clients fall back cleanly to proxied TCP (HTTP/2), avoiding packet-loss stalls and template rejections.
- Only upstreams with UDP support that explicitly opt in via **Allow QUIC via Proxy** are permitted, automatically provisioning dedicated listeners, stripping generic `UDP/443` `REJECT` rules, and injecting safe QUIC sniffing.

---

## 3. Three-Tier Pipe Isolation, Storage Security & Runtime Boundaries

### 3.1 DPAPI Secret Encryption & Three-Pipe Identity Checks
- Stores configuration at `%ProgramData%\Antlane\config.json` with credentials encrypted via **Windows DPAPI** and hardened file DACLs.
- Separates IPC into three privilege-scoped named pipes:
  - **`AntlaneControl`**: SYSTEM/Admin only, verified by the GUI via server SID and executable path.
  - **`AntlaneUser`**: strict Standard User allowlist blocking privileged or System Updater outbound mutations.
  - **`AntlaneStatus`**: minimal read-only status pipe rejecting remote clients.
- Validates command-line quoting, NTFS owner/DACL, and reparse points before registering or starting `AntlaneService`, automatically disabling legacy services in unprotected paths.

### 3.2 Shared-Runtime & Conditional-Rule Non-WFP Boundary
- Rules with active command-line or working-directory (CWD) filters on shared runtimes (`node.exe`, `python.exe`, `pwsh.exe`, etc.)—as well as target-scoped conditional rules limited to specified domains, IPs, or ports—apply dynamically at runtime only and **do not install image-level persistent WFP Kill Switch filters**, preventing accidental blocking of unrelated scripts or unmatched direct traffic.
- For strict fail-closed protection on npm / script-wrapped CLIs, note that `antlane shim` has strict mode **off by default**: use `antlane shim add <name> --strict` (or enable strict mode in **App Rules → CLI Shims**) or `antlane run --fail-closed` to bind the service-owned `KILL_ON_JOB_CLOSE` Job Object (see the [CLI Guide](./cli.md)).

### 3.3 LAN Exposure Guard
- Independent from network auto-switching rules, supporting **Public Network Only** and **Strict Trusted Only** modes.
- Fail-closed clamps the default Mixed port and custom LAN listeners to `127.0.0.1` and cleans up corresponding Windows Firewall rules while active or initializing without overwriting saved LAN settings.

### 3.4 Zero-MITM & SSRF Hardening
- Never decrypts HTTPS or installs root CAs; extracts TLS `SNI` and HTTP `Host` strictly from the initial packet while rejecting IP literals, `localhost`, and malformed DNS labels.

---

## 4. Encrypted Backup & Three-Stage Atomic Recovery

### 4.1 Single-File Encrypted Backup & Sanitized Export (Schema v3)
- Create passphrase-encrypted full backups (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`) preserving:
  - Secrets and credentials
  - Presets, default app policies, app rules, fine-grained process filters, and split-lane exceptions
  - Per-rule Exit Guard configs and desktop notification preferences
  - Network automation rules and LAN Exposure Guard
  - Subscriptions, custom routing templates, and LAN allowlists
  - Default Mixed port LAN settings, custom local inbound listeners, and WSL proxy settings
- Backward-compatible with **v1 / v2** backups.
- Also supports **sanitized plaintext JSON** export for diagnostics and template sharing (`traffic_stats.json` is excluded from config backups).

### 4.2 Three-Stage Recovery Journal & Automatic Snapshots
- Preview backup contents before applying.
- Retains the latest **3** automatic pre-restore snapshots under `%ProgramData%\Antlane\backups\`.
- Persists a **three-stage same-version recovery journal** with a full Mihomo disk baseline snapshot so crashes or rollback errors never split main and core config versions.
