# AgentWall (Windows Per-App Transparent Proxy & Kill Switch)

Windows counterpart to Antify (`antifyapp.com`), built with **Rust + Tauri v2 + WinDivert 2.2 + Windows Filtering Platform (WFP)**.

## Phase 1 Core Capabilities

1. **防直连 (Anti-Direct Leak)**:
   - Dual-layer `WinDivert 2.2` (`SOCKET` synchronous gating + `NETWORK` packet reflection) intercepts TCP & UDP without modifying system proxy or installing root certificates.
   - Zero-MITM first-packet sniffer extracts TLS `SNI` and HTTP `Host` so domains are resolved remotely on the upstream proxy (`SOCKS5 ATYP=0x03` / `HTTP CONNECT`).
   - Automatic IPv6 & QUIC (UDP 443) fallback blocking when using TCP-only proxies.
2. **子进程/子应用继承 (Subprocess Inheritance)**:
   - Synchronous `(PID, CreationTime)` ancestor resolution at socket `connect()`/`bind()` time.
   - Tombstone genealogy cache for exited intermediate launchers (`cmd.exe` / `powershell.exe`) + Windows **Nested Job Objects** (`CreateJobObjectW` / `IsProcessInJob`).
3. **硬核网络锁 (Persistent Kernel Kill Switch)**:
   - Windows Filtering Platform (`fwpuclnt.dll`) installs persistent `Weight = 1` `BLOCK` filters (`FWPM_FILTER_FLAG_PERSISTENT`, loopback-exempt) per target app & its bundled directory helpers.
   - While healthy and active, `agentwall-service.exe` holds a `FWPM_SESSION_FLAG_DYNAMIC` session with `Weight = 10` `PERMIT` rules. If the service crashes, is killed (`taskkill /F`), or upstream proxy fails, the kernel immediately strips the dynamic permits and enforces the persistent `BLOCK`.

## Build & Test

```powershell
# 1. Fetch WinDivert 2.2.2 binaries
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. Build Frontend UI
npm --prefix ui install
npm --prefix ui run build

# 3. Run automated unit & integration tests
cargo test --workspace --exclude agentwall-gui

# 4. Build service + GUI binaries
cargo build --workspace
```

## Emergency Unlock (CLI)

If you ever need to remove all persistent AgentWall WFP rules outside the GUI:

```powershell
# Run in an elevated Administrator PowerShell:
.\target\debug\agentwall-service.exe unlock-all
```
