<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>让每个应用、子进程与 WSL 2 严守专属代理通道</strong><br />
  Windows 内核级分应用透明代理与持久网络锁（Kill Switch）— 内置内核、全链路子进程继承、AI 出口风控守护与透明 DNS，无需系统代理、无需 TUN 网卡、无需安装根证书
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="#下载与快速开始">📥 立即下载</a> · <a href="#核心特性">✨ 核心特性</a> · <a href="./docs/features.md">📖 完整功能</a> · <a href="./docs/themes.md">🎨 自定义主题</a> · <a href="./docs/cli.md">🖥️ CLI 手册</a> · <a href="./docs/security.md">🛡️ 安全机制</a>
</p>

<p>
  <strong>简体中文</strong> · <a href="./README.zh-TW.md">繁體中文</a> · <a href="./README.en.md">English</a> · <a href="./README.ru.md">Русский</a> · <a href="./CHANGELOG.md">更新日志</a>
</p>

</div>

---

## 界面预览

| 仪表盘（运行总览、出口纯净度与 AI 探测） | 应用规则（透明路由、WSL 2 与直连放行） |
| :---: | :---: |
| ![Antlane Dashboard](docs/screenshots/dashboard.png) | ![Antlane App Rules](docs/screenshots/rules.png) |

| 连接日志（紧凑单行流、子进程溯源与 SNI 嗅探） | 流量统计（代理出站流量趋势与多维明细） |
| :---: | :---: |
| ![Antlane Connections](docs/screenshots/connections.png) | ![Antlane Traffic Stats](docs/screenshots/traffic-stats.png) |

---

## 为什么选择 Antlane？

在 Windows 上运行 AI IDE、Coding Agent（Cursor、Claude Desktop、VS Code、各类 CLI）或原生桌面软件时，传统代理方案通常面临三个痛点：

- **绕过系统代理与 DNS 泄漏**：原生客户端和运行时（Node.js / Python / Go / Rust）经常忽略系统代理，或在本地解析 DNS 后直连，甚至通过 IPv6 / QUIC 悄悄旁路。
- **子进程脱离管控**：Agent 频繁拉起 `cmd.exe`、`powershell.exe`、MCP Server、Git、curl 等子进程；一旦中间启动器退出，传统追踪会丢失继承链。
- **异常断线时直连泄漏**：代理崩溃、服务被强杀或系统重启期间，应用可能回退直连暴露真实 IP；而全局 TUN/VPN 又容易与其他网络工具冲突。

| 能力维度 | Windows 系统代理 | 全局 TUN / VPN | **Antlane** |
| :--- | :---: | :---: | :---: |
| 覆盖忽略系统代理的原生 / CLI / Agent 应用 | ✗ | ✓ | **✓（WinDivert 内核层透明拦截）** |
| 无需虚拟网卡 / 不冲突其他 VPN | ✓ | ✗ | **✓** |
| 零 MITM（无需根证书、不解密 HTTPS） | ✓ | ✓ | **✓（首包 SNI/Host 嗅探）** |
| 全链路子进程继承（启动器退出后仍生效） | ✗ | 仅全局 | **✓（进程树 + 嵌套 Job Object）** |
| 异常崩溃 / 重启后持久防泄漏（Kill Switch） | ✗ | 少部分支持 | **✓（WFP 内核持久网络锁）** |
| 按应用副通道分流、WSL 2 代理与 AI 出口风控 | ✗ | 弱 | **✓（原生内置）** |

---

## 核心特性

- **分应用透明代理与零 MITM**：基于 WinDivert 2.2 透明接管指定应用的 TCP/UDP 流量，支持路径、目录、MSIX 应用包、共享运行时过滤及按域名/IP/端口的条件规则与批量添加，不改系统代理、不装 TUN、不装根证书。
- **全链路子进程继承与 CLI 托管**：通过进程树与嵌套 Job Object 无损继承至 `cmd` / `powershell` / MCP / Git 等衍生子进程；提供 `antlane run` 会话代理与 `antlane shim` 透明命令托管，让 `claude`、`codex`、`git` 等终端工具直接走专属通道。
- **内核级持久网络锁（Kill Switch）**：基于 Windows WFP 下发持久化阻断规则，服务崩溃、被强杀或系统重启期间严格 Fail-Closed，彻底杜绝真实 IP 泄漏。
- **透明 DNS、QUIC 与三层 IPv6 防泄漏**：无需修改网卡 DNS，内置 `Redir-Host` / `Fake-IP` 与系统 NRPT 分流，拦截 DoT/DoQ，默认阻止 QUIC 旁路（支持按规则放行）并三层阻断 IPv6 泄漏。
- **内置内核、多配置方案与网络自动化**：托管 mihomo 内核（支持订阅、7 种分享链接、跨订阅节点绑定、多协议独立代理、链式前置中转，以及支持动态跨订阅筛选与负载均衡的自定义代理组），支持多套配置方案、按 Wi-Fi / 网关 / 网卡 / 网络类别自动切换及局域网暴露防护。
- **应用内副通道分流与 WSL 2 代理**：单条应用规则可按子进程、域名、IP/端口或大流量预设将流量分流至备用通道、直连或拦截；内置 WSL 2 混合代理通道与 Tailscale / 内网 NAS 直连白名单。
- **AI 出口风控守护与可视化诊断**：多源检测出口 IP 纯净度与 ChatGPT / Claude / Gemini 可用性，支持按规则自动巡检、告警、熔断或无感切备；配备实时通道图、连接诊断一键修复、进程血缘树与 65 天流量统计。
- **原生轻量体验与安全架构**：Rust + Tauri v2 + Windows 11 Mica 材质，支持内置与自定义主题包、轻量模式驻留托盘、三层管道权限隔离、DPAPI 凭据加密、单文件加密备份恢复及安全自动更新。

> 完整能力说明、配置边界与安全设计请查阅 [完整功能参考](./docs/features.md) 与 [安全机制文档](./docs/security.md)。

---

## 下载与快速开始

前往 [GitHub Releases](https://github.com/lprensoft/antlane/releases) 下载最新版本（均内置安全自动更新，静态链接 MSVC 运行时，干净的 Windows 10/11 可直接运行）：

### 方式一：标准安装版（推荐）

1. 下载 `Antlane-<version>-windows-x64-setup.exe` 与 `SHA256SUMS.txt`。
2. 运行安装向导，自动部署至 `C:\Program Files\Antlane` 并注册开机免 UAC 的 `AntlaneService` 系统服务。
3. 启动 Antlane，在 **「订阅管理」** 导入订阅或分享链接（或在 **「代理节点」** 添加自定义代理），再前往 **「应用规则」** 添加受控应用。

### 方式二：绿色便携版

1. 下载 `Antlane-<version>-windows-x64.zip` 与 `SHA256SUMS.txt`。
2. 解压至**非系统目录**的独立文件夹（如 `D:\Tools\Antlane\`），保持目录内所有运行时文件与驱动在同一层级。
3. 双击运行 `antlane.exe`（按 UAC 提示授权启动引擎），配置订阅与规则即可；如需开机免 UAC，可在 **「设置」** 中安装系统服务。

> [!NOTE]
> **SmartScreen 与校验说明**：Antlane 暂未购置商业代码签名证书，首次运行未签名安装包或 `antlane.exe` 时若出现 SmartScreen 提示，可点击「仍要运行」。建议运行前对照 `SHA256SUMS.txt` 执行 `Get-FileHash .\Antlane-* -Algorithm SHA256` 校验哈希；内置驱动 `WinDivert64.sys` 来自官方签名发行版并经构建期校验。

---

## 命令行快速上手

安装版可将 `antlane.com` 加入系统 `PATH`（`antlane.exe` 同样兼容），无需手动添加永久规则即可透明代理 CLI 工具或快速切换配置方案：

```powershell
# 临时透明代理任意命令及其子进程树（严格防泄漏模式）
antlane run --fail-closed -t Japan curl -v https://api.ip.sb

# 启用用户 PATH 并创建透明命令托管（新终端直接输入 claude 即走代理）
antlane shim path enable
antlane shim add claude --strict -t Japan

# 查看并切换配置方案
antlane preset list
antlane preset use Work
```

> 完整的 `antlane run` / `antlane shim` / `antlane preset` / `antlane inbound` / `antlane-service.exe` 参数表与 CLI 使用建议见 [CLI 手册](./docs/cli.md)。

> [!WARNING]
> **紧急解除网络锁**：仅当开启 Kill Switch 的应用在服务离线/异常时无法联网，才需执行紧急解锁。执行 `antlane-service.exe unlock-all`（或在桌面端点击 **「设置 → 紧急解除网络锁」**）除清除所有持久化 WFP 拦截规则外，还会持久化**关闭所有配置方案的 Kill Switch、禁用已启用的 `Block` 规则、将默认阻断策略重置为直连，并停用网络自动化**（保留局域网暴露防护）。恢复后请在界面中重新开启相关策略与自动化，或从备份/快照还原；安装版、便携版与源码构建的准确执行路径见 [安全机制](./docs/security.md)。

---

## 工作原理与从源码构建

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"AntlaneControl / AntlaneUser IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core 核心引擎"]
        WD["WinDivert 2.2 (TCP/UDP + 透明 DNS 53)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP 透明中继、直连绕过与透明 DNS"]
        WSL["WSL 2 Mixed 代理通道"] --> KERNEL
        WFP["WFP 六级内核网络锁 (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / 内置 DNS"| KERNEL["内置内核 (订阅 / 分流模板 / 节点组 / 自定义代理)"]
    KERNEL --> REMOTE["远端代理节点 / 出口探测 / 直连出口"]
```

**构建前置条件**：Windows 10 / 11（x64）、管理员权限、[Rust 工具链](https://www.rust-lang.org/tools/install)（Edition 2021 + MSVC Build Tools）、[Node.js](https://nodejs.org/)（v18+）与 WebView2 Runtime（可选 NSIS 3 用于打包安装程序）。

> 工作区 crate 目录说明、完整编译步骤与发行版打包脚本见 [架构与从源码构建指南](./docs/building.md)。

---

## 社区与交流

- **问题反馈与建议**：欢迎通过 [GitHub Issues](https://github.com/lprensoft/antlane/issues) 提交缺陷报告或功能需求。
- **友情链接 · 技术社区**：欢迎在 [LINUX DO](https://linux.do) 社区交流讨论与分享 Antlane 的使用体验。

---

## 致谢与许可

- 本项目网络拦截能力基于 [WinDivert 2.2](https://github.com/basil00/WinDivert) 构建，WinDivert 二进制文件通过 `scripts\fetch-windivert.ps1` 单独下载并受其自身开源协议约束。
- 本项目内置的代理内核能力由 [mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo)（基于 **GPL-3.0** 协议开源）提供，相关二进制文件通过 `scripts\fetch-mihomo.ps1` 独立获取并在运行时作为独立外部子进程托管调用；GeoIP / GeoSite 规则数据库来自 [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)。
- 桌面框架基于 [Tauri v2](https://tauri.app/)，内核网络锁基于 Microsoft Windows Filtering Platform（WFP）。

本项目自身源码基于 **MIT License** 开源，详见 [LICENSE](./LICENSE)。
