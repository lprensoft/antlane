# Changelog

All notable changes to **Antlane** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Format Convention / 格式约定**：严格遵循 Keep a Changelog 1.1.0 规范与项目约定（见 `AGENTS.md`）。每个版本章节（`## [version] - YYYY-MM-DD`）均采用「中文在上（`### 中文说明`）、英文在下（`### English`）」的独立分栏排版，避免行内中英混编；版本内仅按顺序使用标准分类 `新增 / 变更 / 弃用 / 移除 / 修复 / 安全`（对应 `Added / Changed / Deprecated / Removed / Fixed / Security`），且禁止使用 `## [` 级标题，以便 GitHub Release 工作流自动提取完整双语发布说明。

## [Unreleased]

### 中文说明

#### 新增

- **内置透明 DNS 代理与防泄漏（Redir-Host / Fake-IP）**：在不修改 Windows 网卡 DNS 注册表的前提下，通过 WinDivert `NETWORK` 层透明接管受控应用或全局系统的 UDP/TCP 53 端口 DNS 查询并转发至内置 `mihomo` 独立回环 DNS 监听端口，支持 `Redir-Host` 与 `Fake-IP (198.18.0.0/16)` 双模式、`Fake-IP` 未匹配进程兜底透明分流、基于 PID 的防死锁自我豁免，以及 IPv6 53 端口兜底拦截。
- **DoT (TCP/853) 直连阻断与系统 DNS 缓存刷新**：新增 TCP/853 DNS-over-TLS 阻断开关，并支持通过 `DnsFlushResolverCache` 手动或在切换 DNS 模式、关闭服务时自动清理 Windows DNS 缓存；连接日志新增「DNS 代理」与「DoT 阻断」标识，设置页与仪表盘同步提供配置及状态展示。
- **Geo 规则数据库管理与分享链接导入**：支持在设置页查看与一键下载/更新 `geoip.metadb`、`geoip.dat` 与 `geosite.dat`（可选经当前代理通道拉取）；在订阅配置页新增多协议分享链接导入（支持 `vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://`、`tuic://`、`socks5://` 与 Base64 批量解析）。
- **前置自定义规则覆写、规则集查看与内核实时速率**：支持在设置页添加并校验优先于订阅生效的前置分流规则、实时检索当前内核生效规则列表，并在仪表盘展示内核实时上下行速率与内存占用；补充守护进程崩溃自重启实时回归验证。

---

### English

#### Added

- **Transparent DNS Proxy & Leak Guard (Redir-Host / Fake-IP)**: Captures UDP/TCP port 53 DNS queries for controlled apps or system-wide via WinDivert without modifying Windows adapter registry DNS settings, forwarding queries into `mihomo`'s managed loopback DNS listener with O(1) self/core deadlock exemption, IPv6 port 53 fallback blocking, `Redir-Host` and `Fake-IP (198.18.0.0/16)` modes, and safety fallback routing for unmatched apps hitting `198.18.0.0/16`.
- **DoT (TCP/853) Blocking & Windows DNS Cache Flush**: Added DNS-over-TLS port 853 blocking, manual and automatic Windows `DnsFlushResolverCache` clearing on DNS transitions or service shutdown, `DNS Proxy` / `DoT Blocked` Connection Log badges, Dashboard DNS badge, and Settings DNS/Upstream/Fake-IP filter controls.
- **Geo Database Lifecycle & Share-Link URI Import**: Added Settings controls to inspect and download/update `geoip.metadb`, `geoip.dat`, and `geosite.dat` (optionally over the active proxy), plus a multi-protocol share-link importer in Profiles supporting `vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `socks5://`, and Base64 bundles.
- **Custom Prepend Rules, Rule Inspector & Live Core Telemetry**: Added visual custom prepend routing rules (validated via `mihomo -t` while protecting internal listeners), a searchable active `/rules` viewer, live `/traffic` throughput and `/memory` usage in Dashboard, and live sidecar watchdog crash-recovery test coverage.

## [0.2.0-alpha.1] - 2026-11-29

### 中文说明

#### 新增

- **内置 mihomo 内核托管与防死锁循环**：在后台服务 `antlane-service` 中集成 `mihomo.exe` 进程托管（绑定作业对象防止僵尸进程残留、崩溃退避自重启），通过独立回环端口与高熵鉴权密钥提供控制接口，并将内置及自定义内核自动纳入 `WinDivert` 拦截豁免、WFP 自豁免放行与受保护进程列表。
- **内置构建与校验脚本**：新增 `scripts/fetch-mihomo.ps1` 自动下载并校验 `mihomo.exe` 与 `geoip.metadb`，同步接入 CI、Release 打包与自动更新白名单。
- **全新仪表盘与 Mixed 端口默认路由**：新增仪表盘首页，集成服务总开关状态横幅、`Mixed` 端口快捷启停与默认规则切换（直连 / 代理 / 按规则）、内核与 WFP 防护状态卡片、实时运行时长统计及代理/规则/配置快捷入口。
- **远程订阅与多配置管理**：新增「订阅配置」页面，支持远程订阅导入与一键刷新、流量与到期信息解析、按更新间隔定时自动刷新、多份本地 YAML 共存与切换、`mihomo -t` 校验失败自动回滚保留原配置，以及手动节点选择持久化。
- **策略组切换与节点延迟测速**：在「代理节点」页面新增内置策略组与节点网格视图，支持 `Rule / Global / Direct` 模式秒切、搜索与延迟/名称排序、单节点与整组并发测速及热切换，同时完整保留原有外部上游代理管理。
- **按应用固定策略组或单节点分流**：关联内置内核的应用规则支持固定指定策略组或单个代理节点，通过每目标独立回环 SOCKS5 监听端口与前置 `IN-NAME` 规则统一接管 TCP、UDP 及子进程流量；若切换订阅后原目标失效则平滑回退并在列表展示预警徽标。
- **三层联动 IPv6 防泄漏开关**：在设置页新增 IPv6 泄漏阻断开关，并在仪表盘显示其状态，实时联动 WFP 内核放行规则、`WinDivert` IPv6 TCP RST 快速回退注入与限流连接日志，以及内核 `ipv6` 与 DNS 解析策略热重载。

#### 变更

- **侧边栏导航重组**：重构左侧导航为「仪表盘」与「配置 / 监控 / 系统」分组结构，并将单文件 YAML 导入整合至多配置管理体系。
- **旧版应用内升级补全内置内核入口**：从 `v0.1.0` 通过旧版更新器升级至 `0.2.0-alpha.1` 时，旧白名单不会首次释放 `mihomo.exe` 与 `geoip.metadb`；新版在「设置 → 内建内核」提供「下载并补全内置内核」校验补齐操作（也可直接下载完整便携压缩包覆盖升级）。

#### 修复

- **双协议回环端口分配可靠性**：改用优先绑定 UDP 的端口分配与跨区间步进探测策略，避免命中 Windows UDP 保留端口区间导致默认入口或按应用分流规则保存失败。
- **订阅索引与异常 YAML 容错**：修复订阅索引损坏或缺失但已记录活动配置时可能误退回直连或误迁移残留旧配置的问题；从列表重新激活有效配置时自动清除阻断错误并恢复运行；导入空白 YAML 时提前拒绝并保留原活动配置。
- **并发保存规则、提权检测与节点列表**：为规则变更与热重载增加串行互斥锁防止并发覆盖；将命名管道客户端提权检测移至首条请求读取之后；为应用规则目标下拉框补齐单个具名代理节点选项与一致的缺失判定。

#### 安全

- **订阅 `tunnels` 与隧道端口剥离**：生成运行时配置前强制剥离导入订阅中的 `tunnels` 与 `tunnels-port` 字段，杜绝订阅私自开启额外转发端口。
- **订阅凭据全链路脱敏与 Fail-Closed 校验**：通过命名管道返回列表或详情时对订阅 URL 进行掩码脱敏，并清理请求异常及历史错误记录中携带完整令牌的链接（含国际化域名、IPv6 重定向、点段路径规范化与独立凭据字段）；内核修复模式要求解包后的 `mihomo.exe` 与 `geoip.metadb` 均通过 `SHA256SUMS.txt` 哈希校验。

---

### English

#### Added

- **Built-in mihomo Sidecar Supervision & Anti-Deadlock Loop**: Integrated `mihomo.exe` supervision into `antlane-service` with Windows Job Object lifecycle isolation, crash backoff recovery, ephemeral loopback controller authentication, and automatic exemptions in `WinDivert`, WFP filters, and the protected process guard.
- **Bundled Core Packaging & Verification Script**: Added `scripts/fetch-mihomo.ps1` to download and SHA-256 verify `mihomo.exe` and `geoip.metadb`, integrated across CI builds, Release packaging, and the updater allowlist.
- **Dashboard & Mixed Port Default Routing**: Added a new **Dashboard** landing view with a status/toggle banner, quick `Mixed` port control with 1-click default routing policies (**Direct / Proxy / Rules**), core & WFP protection overview, live runtime statistics, and quick navigation cards.
- **Remote Subscriptions & Multi-Profile Management**: Added a **Profiles** view supporting remote subscription import, manual and scheduled updates, traffic quota & expiry parsing, multi-profile YAML switching, `mihomo -t` validation with rollback on error, and persistent selected-node state.
- **Proxy Group Selection & Latency Testing**: Added an interactive proxy groups and nodes view inside **Proxies** with `Rule / Global / Direct` mode switching, search, latency/name sorting, single-node and whole-group delay testing, and hot switching alongside manual upstream servers.
- **Per-App Pinned Proxy Group or Node Routing**: App rules bound to the built-in core can now pin a proxy group or individual proxy node across TCP, UDP, and inherited child processes via per-target loopback SOCKS5 listeners (`IN-NAME`), displaying stale-binding badges and falling back cleanly if a target disappears across profile switches.
- **3-Layer IPv6 Leak Prevention Toggle**: Added an IPv6 leak guard toggle in Settings (with live status shown on the Dashboard) synchronized across WFP kernel rules, fast `WinDivert` IPv6 TCP RST injection with rate-limited connection logs, and hot-reloaded sidecar `ipv6` and DNS IPv6 settings.

#### Changed

- **Sidebar Navigation Structure**: Reorganized navigation into **Dashboard** plus **Configuration / Monitor / System** sections and unified local YAML import into multi-profile management.
- **Built-in Core Repair Path for v0.1.0 In-App Upgrades**: Upgrading in-app from `v0.1.0` via the legacy updater skips `mihomo.exe` and `geoip.metadb`; `0.2.0-alpha.1` adds a **Download Built-in Core** repair button in **Settings → Built-in Core** (or install from the full portable archive).

#### Fixed

- **Dual-Protocol Loopback Port Allocation**: Switched to UDP-first dual-protocol port allocation with stride probing across `[20000, 60000)` so Windows UDP excluded port ranges do not break default SOCKS5 startup or per-app rule saves.
- **Fail-Closed Registry Loading & Recovery**: Prevented falling back to direct skeleton mode or migrating stale legacy files when `profiles.json` is missing or corrupt while an active profile is recorded, cleared blocking registry errors upon valid profile re-activation, and rejected blank YAML imports before altering active state.
- **Concurrent Rule Saves, Pipe Elevation & Node Options**: Serialized rule saves and reloads to prevent lost bindings, evaluated Named Pipe elevation after reading requests, and surfaced individual proxy nodes in the rule target selector.

#### Security

- **Subscription `tunnels` Stripping**: Stripped top-level `tunnels` and `tunnels-port` keys when building runtime YAML so imported profiles cannot open unintended forwarding listeners.
- **Subscription Credential Redaction & Verified Core Repair**: Masked subscription URLs across IPC responses, scrubbed secret tokens and standalone credentials from download and historical `last_error` messages (including IDN, IPv6 redirect, and dot-segment URL variants), and enforced SHA-256 verification of `mihomo.exe` and `geoip.metadb` before built-in core repair installs.

## [0.1.0] - 2026-11-28

### 中文说明

#### 新增

- **首个正式版本发布**：在 `0.1.0-beta.1` 与 `0.1.0-beta.2` 基础上完成全面打磨，正式晋升为 `v0.1.0` 稳定版。
- **内置 GitHub Releases 自动更新与安全热替换**：在「设置 → 版本与更新」中新增「自动检查更新」开关（默认开启，发现新版本时在侧边栏「设置」旁显示红点）、「接收测试版更新 (Beta)」通道开关（默认关闭），以及跨版本更新日志汇总与下载进度条；支持通过受控本地 GitHub 代理桥接优先借道上游代理检查与下载（不向前端暴露代理密码），安装前校验 `SHA256SUMS.txt` 与 WinDivert 驱动哈希，并在不中断 WFP 持久网络锁的情况下平滑重启服务与界面。
- **连接日志增强筛选与详情查看**：新增搜索框「包含 / 排除」匹配模式、「记录中 / 已暂停」开关、连续重复记录自动合并折叠（`×N`），以及点击 `ⓘ` 查看完整 PID、可执行文件路径、父进程溯源、目标 IP 与原始原因的详情弹窗。

#### 变更

- **连接日志紧凑单行流**：将左侧导航及页面标题由「实时连接」调整为「连接日志」并移除侧边栏条数角标，列表由宽表格重构为紧凑单行流布局（展示时间、TCP/UDP 协议标签、原生进程图标与父子进程名、目标域名/IP、裁决与命中规则）。
- **窗口与分栏布局优化**：主窗口启动自动居中，左右分栏改为直线分隔并移除右侧顶部间隔；移除侧边栏快捷主题切换（统一在「设置」中管理），并收敛界面文本可选范围至输入框与日志/诊断数据区。
- **文档与截图同步**：更新三语 `README` 截图与功能说明，反映进程查找器、紧凑连接日志与内置自动更新等正式版特性。

---

### English

#### Added

- **First Stable Release (`v0.1.0`)**: Promoted from `0.1.0-beta.1` and `0.1.0-beta.2` to the first stable release.
- **Built-in GitHub Releases Auto-Updater & Safe Swap**: Added an **Automatically Check for Updates** toggle (enabled by default, surfacing a sidebar red dot on Settings when a new release is found), a **Receive Pre-release Updates (Beta)** opt-in toggle (disabled by default), cumulative multi-release changelog viewer, and download progress tracking in **Settings → Version & Updates**; supports checking/downloading via configured upstream proxies through a scoped local GitHub bridge (keeping proxy credentials inside the privileged service), verifies `SHA256SUMS.txt` and WinDivert hashes before install, and swaps/restarts the service and UI without dropping persistent WFP Kill Switch rules.
- **Connection Logs Filtering & Detail Inspector**: Added **Include / Exclude** search mode, a **Recording / Paused** toggle, consecutive duplicate folding (`×N`), and a click-to-inspect **Connection Details** modal displaying full PID, executable path, parent lineage, destination IP, verdict explanation, and raw error details.

#### Changed

- **Compact Single-Line Connection Logs**: Renamed the sidebar item and page title from **Connections** to **Connection Logs**, removed the sidebar count badge, and redesigned the list from a multi-line table into a compact single-line stream (timestamp, TCP/UDP pill, native process icon & parent/child lineage, target host/IP, verdict, and matched rule).
- **Window & Split-Pane Polish**: Centered the main window on launch, straightened the left/right split-pane divider with no top gap, removed the redundant sidebar theme toggle (managed in **Settings**), and scoped text selection to inputs and copyable log/diagnostic fields.
- **Documentation & Screenshots**: Updated screenshots and feature descriptions across all three READMEs to reflect the live process picker, compact connection logs, and built-in auto-updater.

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
