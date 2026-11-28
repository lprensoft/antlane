# Changelog

All notable changes to **Antlane** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Format Convention / 格式约定**：严格遵循 Keep a Changelog 1.1.0 规范与项目约定（见 `AGENTS.md`）。每个版本章节（`## [version] - YYYY-MM-DD`）均采用「中文在上（`### 中文说明`）、英文在下（`### English`）」的独立分栏排版，避免行内中英混编；版本内仅按顺序使用标准分类 `新增 / 变更 / 弃用 / 移除 / 修复 / 安全`（对应 `Added / Changed / Deprecated / Removed / Fixed / Security`），且禁止使用 `## [` 级标题，以便 GitHub Release 工作流自动提取完整双语发布说明。

## [0.1.0-beta.2] - 2026-11-28

### 中文说明

#### 新增功能

- **按运行进程查找并绑定绝对路径**：在规则表单中新增「按进程查找」选择器（支持按进程名、路径或 PID 搜索与刷新，同路径多实例聚合展示），点击即可按可执行文件绝对路径填入目标并自动切换为「程序路径」匹配模式；同步移除原有的静态快捷预设按钮。
- **紧急解锁二次确认对话框**：点击「紧急解除所有网络锁」后弹出二次确认弹窗，明确提示解除后的直连外泄真实 IP 风险，避免误触；默认聚焦取消按钮并支持 `Escape` 关闭。
- **实时连接裁决三语展示与解释**：将实时连接页全部 7 种裁决（`PROXY`、`DIRECT`、`BLOCK`、`KILL_SWITCH_DROP`、`PROXY_ERROR`、`QUIC_FALLBACK_DROP`、`RESET_STALE_DIRECT`）及 4 类固定原因说明本地化为简体中文、繁體中文与英文（英文移除下划线改用自然短语），支持悬停查看解释与原始裁决码、按裁决文本搜索过滤，并区分告警与错误颜色。

#### 安全与可靠性加固

- **WFP 网络锁与目录扫描安全加固**：修复动态扫描目录前缀、提升 Kill Switch 规则跟踪准确度、防止自我或关键系统进程死锁，并完善清理与审计清单逻辑。
- **WebView2 原生层级与前端纵深防护**：
  - 禁用原生浏览器右键菜单、URL 状态栏、页面缩放与双指缩放、内置错误页、自动填充/密码保存与触摸滑动导航。
  - Release 构建中关闭 WebView2 DevTools、浏览器调试快捷键与外部 CDP/运行时环境变量注入（`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` 等），启用严格 CSP、弹窗拦截与来源白名单导航校验，并显式关闭 Vite `sourcemap`。

#### 界面与文档优化

- **侧边栏名称精简**：将左侧导航及页面标题由「引擎与设置 / 引擎與設定 / Engine & Settings」精简为「设置 / 設定 / Settings」。
- **界面文档更新**：更新应用规则页截图与说明文档，并调整 `CHANGELOG.md` 为「中文在上、英文在下」的双语分段格式。

---

### English

#### Added

- **Running Process Picker with Absolute Path Binding**: Replaced the static quick presets in the rule form with a live **Find Process** picker (searchable by process name, path, or PID, grouping multi-instance processes by executable path) that automatically sets Match Mode to Executable Path.
- **Emergency Unlock Confirmation Dialog**: Added a secondary confirmation modal before executing **Emergency Unlock All Kill Switches**, clearly warning about direct-connection real-IP leak risks, focusing Cancel by default, and supporting `Escape` to dismiss.
- **Localized Live Connection Verdicts & Tooltips**: Localized all 7 connection verdicts (`PROXY`, `DIRECT`, `BLOCK`, `KILL_SWITCH_DROP`, `PROXY_ERROR`, `QUIC_FALLBACK_DROP`, `RESET_STALE_DIRECT`) and 4 standard backend reason notes into Simplified Chinese, Traditional Chinese, and natural English without underscores, complete with explanatory hover tooltips showing the raw `[CODE]`, tone-appropriate note styling, and verdict search support.

#### Security & Reliability

- **WFP Kill Switch & Directory Scan Hardening**: Improved WFP Kill Switch rule tracking, hardened directory prefix scanning against unsafe system/root paths and parent traversal, and reinforced persistent filter cleanup and audit manifests.
- **WebView2 & Release Hardening**:
  - Disabled native browser context menus, status bar, zoom controls, pinch zoom, built-in error pages, autofill/password autosave, and swipe navigation.
  - Disabled DevTools, browser debug shortcuts, and CDP/runtime override environment variables (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, etc.) in Release builds; enforced a strict CSP, popup blocking, and navigation URI allowlist; and explicitly set `build.sourcemap: false`.

#### UI & Documentation

- Simplified the sidebar navigation and page title from **Engine & Settings** to **Settings** (across 简体中文 / 繁體中文 / English).
- Updated the App Rules screenshot, documentation references, and reformatted `CHANGELOG.md` into clean Chinese-above / English-below sections for GitHub Release notes.

## [0.1.0-beta.1] - 2026-11-28

### 中文说明

首个公开测试版。

#### 核心亮点

- **零 MITM 分应用透明代理**
  - 基于 `WinDivert 2.2` 双层机制（`SOCKET` 同步门控 + `NETWORK` 数据包反射）透明转发 TCP 与 UDP 流量，无需修改 Windows 系统代理设置、无需安装虚拟网卡（TUN），也无需信任 MITM 根证书。
  - 内置零 MITM 首包嗅探器，自动提取 TLS `SNI` 与 HTTP `Host`，并通过上游代理进行远端域名解析（`SOCKS5 ATYP=0x03` / `HTTP CONNECT`）。
  - 在使用纯 TCP 代理或关闭 UDP ASSOCIATE 时，自动拦截 IPv6 与 QUIC（`UDP 443`）以迫使流量回退至 TCP 代理，防止漏连。
  - 支持按程序路径（`.exe`）、应用目录前缀或进程名称配置 `Proxy` / `Block` / `Direct` 规则，并提供常用应用一键预设（`Cursor`、`Claude`、`VS Code`、`curl`）。

- **全链路子进程继承**
  - 在 socket `connect()` / `bind()` 发生时基于 `(PID, CreationTime)` 进行同步父进程溯源。
  - 结合已退出启动器进程（如 `cmd.exe` / `powershell.exe`）的墓碑谱系缓存与 Windows 嵌套 Job Object，自动继承控制衍生 CLI 与辅助工具进程。

- **内核级常驻网络锁（Kill Switch）**
  - 通过 Windows Filtering Platform（`fwpuclnt.dll`）下发 `Weight = 1` 持久 `BLOCK` 过滤规则（`FWPM_FILTER_FLAG_PERSISTENT`，自动豁免回环），并在引擎启用且代理健康时以 `Weight = 10` 动态 `PERMIT` 规则放行中转。
  - 当后台服务退出、崩溃、被强制结束或上游代理不可用时自动断网保护；支持规则级开关、GUI「紧急解除网络锁」以及命令行 `antlane-service.exe unlock-all` 一键恢复。

- **上游代理管理与凭证安全**
  - 支持 SOCKS5（TCP + UDP ASSOCIATE + 用户名/密码认证）与 HTTP CONNECT，兼容 mihomo / Clash `IN-USER` 用户名分流。
  - 支持按需连通性探测、后台周期健康检查与延迟监控，配置文件 `%ProgramData%\Antlane\config.json` 使用 DPAPI（`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`）加密代理密码并施加严格 DACL 权限保护。

- **原生 Windows 桌面端与服务生命周期**
  - 基于 Rust + Tauri v2 + React 19 构建，提供浅色 / 深色 / 跟随系统主题、简体中文 / 繁體中文 / English 三语界面、实时连接监控、原生 `.exe` 图标提取与侧边栏版本展示。
  - 为 `antlane.exe` 与 `antlane-service.exe` 提供单实例互斥锁（`Global\AntlaneServiceSingleInstance` + 同步 Named Pipe 绑定）。
  - 支持登录时静默托盘自启（`--autostart`）以及一键安装/卸载 `AntlaneService` Windows 系统服务，实现开机免 UAC 无感运行。

#### 测试版注意事项

- **未签名程序提示**：Antlane 暂未使用商业代码签名证书签名，首次运行时 Windows SmartScreen 可能会弹出未知发布者警告。请使用发布页附带的 `SHA256SUMS.txt` 校验下载文件；随包分发的 `WinDivert64.sys` 为官方已签名的 WinDivert 2.2.2 驱动，并在构建阶段经过 SHA-256 校验。
- **紧急解锁**：如果服务已停止但某条网络锁规则仍处于阻断状态，可前往「**引擎与设置 → 紧急解除所有网络锁**」，或以管理员权限在 PowerShell 中运行 `antlane-service.exe unlock-all`。

---

### English

First Public Beta Release.

#### Highlights

- **Zero-MITM Per-App Transparent Proxy**
  - Dual-layer `WinDivert 2.2` interception (`SOCKET` synchronous gating + `NETWORK` packet reflection) for TCP & UDP without modifying Windows system proxy settings, installing TUN adapters, or trusting MITM root certificates.
  - Zero-MITM first-packet sniffer extracts TLS `SNI` and HTTP `Host` so domains resolve remotely on the upstream proxy (`SOCKS5 ATYP=0x03` / `HTTP CONNECT`).
  - Automatic IPv6 and QUIC (`UDP 443`) fallback blocking when using TCP-only proxies or when UDP ASSOCIATE is disabled.
  - Rule matching by Executable Path (`.exe`), Folder Prefix, or Process Name with `Proxy` / `Block` / `Direct` actions and one-click presets (`Cursor`, `Claude`, `VS Code`, `curl`).

- **Subprocess & Helper Inheritance**
  - Synchronous `(PID, CreationTime)` ancestor resolution at socket `connect()` / `bind()` time.
  - Tombstone genealogy cache across exited intermediate launchers (`cmd.exe` / `powershell.exe`) combined with Windows Nested Job Objects.

- **Persistent WFP Kernel Kill Switch**
  - Installs `Weight = 1` persistent `BLOCK` filters (`FWPM_FILTER_FLAG_PERSISTENT`, loopback-exempt) via Windows Filtering Platform (`fwpuclnt.dll`) and `Weight = 10` dynamic `PERMIT` overrides while healthy and active.
  - Fail-closed protection if the service exits, crashes, is force-killed, or the upstream proxy goes down, with live per-rule toggle and GUI/CLI Emergency Unlock (`antlane-service.exe unlock-all`).

- **Upstream Proxies & DPAPI Security**
  - Supports SOCKS5 (TCP + UDP ASSOCIATE + username/password auth) and HTTP CONNECT, compatible with mihomo / Clash `IN-USER` routing.
  - On-demand connectivity testing, background latency probing, and DPAPI (`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`) secret encryption at `%ProgramData%\Antlane\config.json` with strict DACL protection.

- **Native Windows Desktop UI & Service Lifecycle**
  - Built with Rust + Tauri v2 + React 19 featuring Light / Dark / System themes, Simplified Chinese / Traditional Chinese / English i18n, real-time connections inspector, native `.exe` icon extraction, and sidebar version badge.
  - Single-instance enforcement for both `antlane.exe` and `antlane-service.exe` (`Global\AntlaneServiceSingleInstance` + synchronous first-instance Named Pipe bind).
  - Optional silent Tray UI sign-in launch (`--autostart`) and one-click `AntlaneService` Windows Service install/uninstall for UAC-free startup.

#### Beta Notes

- **Unsigned Binary Notice**: Antlane is not yet signed with a commercial Authenticode certificate, so Windows SmartScreen may show an unrecognized app warning on first launch. Verify your download against `SHA256SUMS.txt` in the release assets; the bundled `WinDivert64.sys` is the official signed WinDivert 2.2.2 driver verified by SHA-256.
- **Emergency Recovery**: If a Kill Switch rule blocks an app while the service is stopped, open **Engine & Settings → Emergency Unlock** or run `antlane-service.exe unlock-all` in an elevated Administrator PowerShell.
