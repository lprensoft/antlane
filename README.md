<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>让每个应用与子进程严守专属代理通道 · Windows 内核级分应用透明代理与硬核网络锁</strong><br />
  Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch — 专为 AI Coding Agent、桌面 IDE 与隐私敏感型应用打造，无需修改系统代理、无需 TUN 网卡、无需安装根证书
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <strong>简体中文</strong> · <a href="./README.zh-TW.md">繁體中文</a> · <a href="./README.en.md">English</a> · <a href="./CHANGELOG.md">更新日志</a>
</p>

</div>

---

## 为什么选择 Antlane？

在 Windows 上运行 AI IDE、Coding Agent（如 Cursor、Claude Desktop、VS Code、各类 CLI 工具）或原生桌面软件时，传统代理方案往往面临三大痛点：

1. **绕过系统代理与 DNS 泄漏**：许多原生客户端、底层运行时（Node.js / Python / Go / Rust）会忽略 Windows 系统代理设置，或先在本地解析 DNS 再发起直连，甚至通过 IPv6 / QUIC（UDP 443）悄然旁路。
2. **子进程与工具链脱离管控**：主程序本身走代理还不够，AI Agent 频繁拉起 `cmd.exe`、`powershell.exe`、MCP Server、Git、curl 等子进程或辅助工具，一旦中间启动器退出，传统进程追踪很容易丢失继承链。
3. **异常断线时发生直连泄漏**：当代理客户端崩溃、守护服务被强杀或系统重启恢复的瞬间，目标应用仍可能以直连方式把真实 IP 和流量暴露出去；而全局 TUN/VPN 模式又容易与其他网络工具冲突，且无法做到精细的内核级断网保护。

**Antlane** 通过 **WinDivert 2.2 双层拦截 + Windows 进程树与嵌套 Job Object 溯源 + WFP 内核持久网络锁（Kill Switch）**，在内核与传输层实现严格的分应用透明代理与 Fail-Closed（失效即阻断）防护——**无需修改系统代理、无需虚拟 TUN 网卡、无需安装任何 MITM 根证书**。

---

## 界面预览

| 应用规则（规则配置与 WFP 网络锁） | 连接日志（紧凑单行流、子进程溯源与 SNI 嗅探） |
| :---: | :---: |
| ![Antlane App Rules](docs/screenshots/rules.png) | ![Antlane Connections](docs/screenshots/connections.png) |

---

## 核心卖点

### 1. 零 MITM 分应用透明代理与防直连
- **双层 WinDivert 2.2 拦截**：结合 `SOCKET` 层同步门控与 `NETWORK` 层数据包重定向，覆盖 TCP 与 UDP 流量，应用无感知透明转发。
- **零 MITM 首包嗅探与远端 DNS 解析**：在不解密 HTTPS、不安装根证书的前提下，通过首包嗅探提取 TLS `SNI` 与 HTTP `Host`，并通过 `SOCKS5 (ATYP=0x03)` 或 `HTTP CONNECT` 将域名交由上游代理进行远端 DNS 解析，杜绝本地 DNS 泄漏。
- **IPv6 与 QUIC 自动兜底阻断**：在使用仅支持 TCP 的上游代理或关闭 UDP 转发时，自动拦截 IPv6 及 QUIC（UDP 443）流量，迫使连接安全回退至 TCP 代理通道。
- **灵活的规则匹配与进程查找**：支持 **程序路径（`.exe`，推荐，支持内核持久网络锁）**、**目录前缀（覆盖目录下全部组件）** 与 **进程名称** 三种匹配模式；支持 `Proxy`（代理）/ `Block`（拦截）/ `Direct`（直连）动作，并提供「按进程查找」选择器实时搜索运行中进程并一键绑定其绝对路径。

### 2. 全链路子进程与衍生工具继承
- **同步祖先溯源**：在 socket `connect()` / `bind()` 发生瞬间，基于 `(PID, CreationTime)` 精确校验进程血缘并向上溯源至规则根进程。
- **墓碑血缘缓存 + Windows 嵌套 Job Objects**：即使 `cmd.exe`、`powershell.exe` 等中间启动器已退出，仍可通过 Tombstone 墓碑缓存与 `CreateJobObjectW` / `AssignProcessToJobObject` / `IsProcessInJob` 将规则无损继承给衍生的 CLI、MCP Server 与各类 Helper 子进程。

### 3. 内核级硬核网络锁（Persistent Kernel Kill Switch）
- **Windows Filtering Platform (WFP) 内核强制执行**：直接调用 `fwpuclnt.dll` 为受控应用及其同目录组件安装 `Weight = 1` 的持久化拦截规则（`FWPM_FILTER_FLAG_PERSISTENT`，自动豁免本地回环 Loopback）。
- **动态放行与失效即阻断（Fail-Closed）**：守护引擎 `antlane-service.exe` 正常运行时持有 `FWPM_SESSION_FLAG_DYNAMIC` 动态会话，注入 `Weight = 10` 的放行规则（并为本地中继保留 `Weight = 15` 自豁免）。一旦服务崩溃、被 `taskkill /F` 强制结束、引擎暂停、系统重启或上游代理失效，Windows 内核会立即收回动态放行权限并无缝激活持久 `BLOCK` 规则，彻底杜绝直连泄漏。
- **单规则实时切换与紧急解锁**：可在「应用规则」表格中按应用即时开关网络锁，并支持界面与 CLI 一键紧急清除所有持久规则。

### 4. 上游代理管理与凭证加密存储
- **多协议支持**：完整支持 **SOCKS5**（TCP + UDP ASSOCIATE + 用户名/密码认证）与 **HTTP CONNECT**（TCP）。
- **兼容 mihomo / Clash `IN-USER` 分流**：可为不同代理节点配置独立用户名，便于上游内核按用户标识精细路由。
- **延迟探测与连通性测试**：支持创建/编辑时即时测试连通性，以及后台周期性健康与延迟监控。
- **DPAPI 静态加密与严格权限控制**：配置文件位于 `%ProgramData%\Antlane\config.json`，代理密码通过 **Windows DPAPI**（`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`）加密保存，并配置文件级 DACL 访问控制。

### 5. 原生 Windows 桌面体验
- **轻量高性能技术栈**：基于 **Rust + Tauri v2 + React 19** 构建，流畅的分栏式 Windows 桌面界面，支持**浅色 / 深色 / 跟随系统**外观主题与标题版本展示。
- **原生多语言支持**：内置**简体中文 / 繁體中文 / English** 三语切换，首次启动自动匹配系统语言。
- **紧凑连接日志流**：以紧凑单行流实时展示受控连接，呈现原生进程图标、父子进程继承关系、嗅探到的 `SNI / Host` 域名、TCP/UDP 协议标签、三语裁决与命中规则；支持「包含 / 排除」搜索、裁决筛选、暂停记录、连续重复折叠（`×N`）与详情弹窗查看。
- **内置安全自动更新**：支持启动静默检查 GitHub Releases（可选是否接收 Beta 测试版）、跨版本更新日志汇总与下载进度展示；可优先借道已配置的上游代理检查下载，安装前严格校验 `SHA256SUMS.txt` 与驱动哈希，并在不中断 WFP 持久网络锁的前提下平滑重启更新。
- **开机自启与后台托盘驻留**：规则列表自动提取本地 `.exe` 原生图标；支持设置中一键开启**开机自动启动**（静默驻留系统托盘）、一键 UAC 提权或注册为开机自启 Windows 系统服务（`AntlaneService`，内置崩溃自动重启），以及单实例窗口唤醒。

---

## 工作原理与项目架构

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"Named Pipe IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core 后台核心引擎"]
        WD["WinDivert 2.2 (SOCKET + NETWORK)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP 透明中继与 NAT 表"]
        WFP["WFP 内核网络锁 (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / HTTP CONNECT"| UP["上游代理服务器 (mihomo / Clash / 本地或远端节点)"]
```

### 工作区目录说明

| 路径 | 说明 |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | 共享配置模型（`AppConfig`、`AppRule`、`ProxyServerConfig`）、IPC 协议与诊断数据结构 |
| [`crates/antlane-core`](./crates/antlane-core) | 核心引擎：WinDivert FFI 与流量拦截器、NAT 表、进程树与 Job Object 溯源、Zero-MITM SNI/Host 嗅探器、SOCKS5/HTTP 代理客户端、WFP 网络锁管理器、DPAPI 配置持久化 |
| [`crates/antlane-service`](./crates/antlane-service) | 提权后台守护进程与 Windows 服务（`AntlaneService`）、Named Pipe IPC 服务端、受控更新替换与 CLI 管理命令 |
| [`src-tauri`](./src-tauri) | Tauri v2 桌面外壳（`antlane.exe`）：UAC 服务引导、开机自动启动注册表管理、系统托盘生命周期、单实例唤醒、Windows `.exe` 图标提取、GitHub Releases 自动更新检查与下载 |
| [`ui`](./ui) | React 19 + TypeScript + Vite 前端界面（应用规则、代理节点、连接日志、设置） |
| [`scripts`](./scripts) | 辅助脚本：`fetch-windivert.ps1`（自动下载并校验 WinDivert 2.2.2）与 `run-dev-elevated.ps1`（一键提权启动） |

---

## 下载与快速开始

如果您不需要从源码编译，可直接前往 [GitHub Releases](https://github.com/lprensoft/antlane/releases) 下载发行版（支持**标准安装版**与**绿色便携版**，均内置安全自动更新）：

### 方式一：标准安装版（推荐大多数用户）

1. 下载最新版本的 `Antlane-<version>-windows-x64-setup.exe`（与 `SHA256SUMS.txt`）。
2. 双击运行安装程序，将自动部署至 `C:\Program Files\Antlane`、注册并启动 `AntlaneService` 系统服务（开机免 UAC）、创建开始菜单/桌面快捷方式，并提供完整卸载器（自动清理服务与 WFP 内核锁）。
3. 启动 Antlane 后，在「代理节点」中添加您的上游代理，再在「应用规则」中添加需要接管的应用即可。

### 方式二：绿色便携版

1. 下载最新版本的 `Antlane-<version>-windows-x64.zip`（与 `SHA256SUMS.txt`）。
2. 解压到**非系统目录**的独立文件夹（例如 `D:\Tools\Antlane\`），确认目录内同时包含 `antlane.exe`、`antlane-service.exe`、`WinDivert.dll` 与 `WinDivert64.sys`。
3. 双击运行 `antlane.exe`（按 UAC 提示授权启动引擎），在「代理节点」中添加您的上游代理，再在「应用规则」中添加需要接管的应用即可；如需开机免 UAC 自动启动，可在 **「设置」** 中安装 **Windows 系统服务**。

> [!NOTE]
> **SmartScreen 提示与校验说明**：Antlane 当前尚未购置商业代码签名证书，首次运行未签名的安装包或 `antlane.exe` 时可能会触发 Windows SmartScreen 提示，可点击「仍要运行」继续。建议在运行前使用 PowerShell 对照发布页附带的 `SHA256SUMS.txt` 校验安装包或压缩包哈希（`Get-FileHash .\Antlane-* -Algorithm SHA256`）。内置驱动 `WinDivert64.sys` 来自官方签名的 WinDivert 2.2.2 发行版，并已在构建阶段完成 SHA-256 校验。

---

## 环境要求与从源码构建

### 运行与构建前置条件
- **操作系统**：Windows 10 / 11（x64）
- **运行权限**：管理员权限（用于加载 `WinDivert64.sys` 驱动与管理 WFP 内核规则）
- **编译环境**：
  - [Rust 工具链](https://www.rust-lang.org/tools/install)（Edition 2021）及 MSVC Build Tools
  - [Node.js](https://nodejs.org/)（v18+）与 `npm`
  - Microsoft Edge WebView2 Runtime（Windows 10/11 通常已预装）

### 构建与启动步骤

在项目根目录打开 PowerShell 依次执行：

```powershell
# 1. 下载并校验 WinDivert 2.2.2 运行时二进制文件（包含 SHA-256 校验）
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. 安装前端依赖并构建 UI 静态资源
npm --prefix ui install
npm --prefix ui run build

# 3. 运行自动化单元测试与集成测试
cargo test --workspace --exclude antlane

# 4. 编译 Release 版本服务与桌面端程序（生成 antlane-service.exe 与 antlane.exe）
cargo build --workspace --release

# 5. 复制 WinDivert 驱动并提权启动后台守护引擎 + GUI
powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1
```

> [!TIP]
> 若希望直接将后台服务安装为开机自启 Windows 服务，可附加 `-InstallService` 参数；若运行 Debug 构建，可附加 `-DebugBuild` 参数：
> ```powershell
> powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1 -InstallService
> ```

---

## 命令行管理与紧急解锁

`antlane-service.exe` 提供完整的后台与系统服务管理子命令（涉及内核操作或系统服务管理时需以管理员权限运行）：

| 命令 | 功能说明 |
| :--- | :--- |
| `antlane-service.exe daemon` | 以后台守护模式运行核心引擎（默认参数） |
| `antlane-service.exe install-service` | 注册并启动 `AntlaneService` Windows 服务（`LocalSystem` 权限，开机自启并配置崩溃自动重启） |
| `antlane-service.exe start-service` | 启动已安装的 `AntlaneService` 服务 |
| `antlane-service.exe uninstall-service` | 停止并卸载 `AntlaneService` 服务 |
| `antlane-service.exe status` | 通过 Named Pipe IPC 查询当前引擎与诊断状态（输出 JSON） |
| `antlane-service.exe stop` | 通过 IPC 优雅停止正在运行的守护进程 |
| `antlane-service.exe unlock-all` | **紧急解除**所有持久化的 Antlane WFP 内核封锁规则 |

> [!WARNING]
> **紧急解除网络锁**：当目标应用因开启了「内核网络锁」且服务处于离线/异常状态而无法联网时，您可以通过以下任一方式立即恢复联网：
> 1. 在桌面端进入 **「设置」** → 点击 **「紧急解除网络锁」**；
> 2. 在**管理员权限**的 PowerShell 中执行：
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```

---

## 致谢与许可

- 本项目网络拦截能力基于 [WinDivert 2.2](https://github.com/basil00/WinDivert) 构建，WinDivert 二进制文件通过 `scripts\fetch-windivert.ps1` 单独下载并受其自身开源协议约束。
- 桌面框架基于 [Tauri v2](https://tauri.app/)，内核网络锁基于 Microsoft Windows Filtering Platform（WFP）。

本项目代码基于 **MIT License** 开源，详见 [LICENSE](./LICENSE)。
