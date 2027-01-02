<p>
  <a href="../README.md">← 返回 README</a> · <a href="./features.md">完整功能</a> · <a href="./cli.md">CLI 手册</a> · <strong>安全机制</strong> · <a href="./building.md">架构与构建</a> · <a href="./en/security.md">English</a>
</p>

# 安全架构、内核网络锁与备份恢复

本文档详细说明 Antlane 的内核级防泄漏保护、DNS / QUIC / IPv6 安全边界、权限隔离与加密备份恢复机制。

---

## 1. 内核级硬核网络锁（Persistent Kernel Kill Switch）

### 1.1 Windows Filtering Platform (WFP) 内核强制执行
- 直接调用 `fwpuclnt.dll` 为受控应用及其同目录组件安装 `Weight = 1` 的持久化拦截规则（`FWPM_FILTER_FLAG_PERSISTENT`，自动豁免本地回环 Loopback）。
- 基于 MSIX `PackageFamily` 匹配的规则在应用自动更新更换 `WindowsApps` 目录后，WFP 网络锁仍持续有效。

### 1.2 动态放行与失效即阻断（Fail-Closed）
- 守护引擎 `antlane-service.exe` 正常运行时持有 `FWPM_SESSION_FLAG_DYNAMIC` 动态会话，注入 `Weight = 10` 的放行规则，并为本地中继保留 `Weight = 15` 自豁免。
- 一旦服务崩溃、被 `taskkill /F` 强制结束、引擎暂停、系统重启或上游代理失效，Windows 内核会立即收回动态放行权限并无缝激活持久 `BLOCK` 规则，彻底杜绝直连泄漏。

### 1.3 内置内核严格防泄漏路由
- 对绑定内置内核的 Kill Switch 规则实施严格 Fail-Closed 策略：在直连（`Direct`）模式、策略组或全局模式解析到 `DIRECT`、或绑定目标缺失时自动阻断直连流量。
- 禁止将防泄漏规则直接绑定至 `DIRECT`，并在顶部横幅与规则列表展示实时阻断提示与快捷恢复入口。

### 1.4 WFP 六级权重分层与可选离线直连
- 支持按规则即时开关网络锁以及界面 / CLI 一键紧急解锁。
- 提供默认关闭的 **防泄露离线时继续放行直连** 管理员开关，开启后通过原子提交的 WFP 六级权重分层在离线期严格按交集放行内网白名单，并保持 `Block` 规则及 `53`/`853`/IPv6 阻断绝对优先。

> [!WARNING]
> **紧急解除网络锁**：当目标应用因开启了「内核网络锁」且服务处于离线 / 异常状态而无法联网时，可通过以下任一方式立即恢复联网：
> 1. 在桌面端进入 **「设置」** → 点击 **「紧急解除网络锁」**；
> 2. 在**管理员权限**的 PowerShell 中按您的安装方式选择**其中一条**执行：
>
>    标准安装版（默认安装目录）：
>    ```powershell
>    & "C:\Program Files\Antlane\antlane-service.exe" unlock-all
>    ```
>
>    绿色便携版（在解压目录下执行，如 `D:\Tools\Antlane\`）：
>    ```powershell
>    .\antlane-service.exe unlock-all
>    ```
>
>    从源码构建（在仓库根目录执行）：
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```
>
> **影响范围与恢复方式**：该操作除清除所有持久化 WFP 拦截规则外，还会将以下修改持久化写入配置：**关闭所有配置方案中的 Kill Switch、禁用已启用的 `Block` 规则、将默认 `Block` 应用策略重置为 `Direct`（直连）、并停用网络自动化**（保留局域网暴露防护）。恢复联网后，请前往桌面端重新开启所需方案的 Kill Switch / `Block` 规则、默认策略与网络自动化，或从备份/快照还原配置。

---

## 2. DNS、QUIC 与 IPv6 防泄漏边界

### 2.1 透明 DNS 与端口红线
- 通过 WinDivert 透明接管 UDP/TCP `53` 端口 DNS 查询（支持 **受控应用** 与 **全局系统** 两种拦截范围），无需修改 Windows 网卡 DNS 设置。
- **永不直连红线**：无论在应用内副通道分流（Split-Lane）、Tailscale 直连还是内网 / NAS 白名单模式下，目标端口 **`53` / `853`** 永不允许直连绕过。
- 自动拦截 `DoT / DoQ（853 端口）` 加密旁路查询，并自动刷新 Windows DNS 缓存。
- 支持 `Redir-Host` 与 `Fake-IP` 双模式，严格遵循「自定义 DNS 规则 > Windows NRPT > 内置规则」优先级。

### 2.2 严格 DNS Fail-Closed 与三层 IPv6 阻断
- 支持开启严格 **DNS Fail-Closed**（解析异常即阻断直连回退）。
- 提供 **WinDivert 封包层 + DNS `AAAA` 抑制 + WFP 内核规则** 三层联动 IPv6 防泄漏阻断。
- **IPv6 阻断优先原则**：Tailscale IPv6 网段（`fd7a:115c:a1e0::/48`）直连仅在关闭 IPv6 阻断时生效。

### 2.3 QUIC 控制
- 代理规则默认在透明拦截层丢弃 `UDP/443` QUIC 流量，使客户端稳定回退至代理 TCP（HTTP/2），避免弱网丢包或分流模板拦截导致的卡顿与旁路。
- 仅当上游代理启用 UDP 转发且用户按规则显式开启 **允许 QUIC 走代理** 时放行，并在规则模式下自动分配独立监听、剥离通用 `UDP/443` `REJECT` 规则与补充安全 QUIC 嗅探。

---

## 3. 三层管道权限隔离、存储安全与运行边界

### 3.1 DPAPI 静态加密与三管道身份校验
- 配置文件位于 `%ProgramData%\Antlane\config.json`，代理凭据通过 **Windows DPAPI** 加密存储并配置文件级 DACL。
- 服务端划分为三条权限边界清晰的命名管道：
  - **`AntlaneControl`**：仅限 `SYSTEM` 与管理员，桌面端双重校验对端 SID 与进程路径防冒充。
  - **`AntlaneUser`**：普通用户安全操作白名单，禁止越权修改应用规则、系统更新路由或导出凭据。
  - **`AntlaneStatus`**：最小化状态管道，拒绝远端连接。
- 注册、更新与启动 `AntlaneService` 前严格校验命令行格式、NTFS 所有者、DACL 与重解析点，并自动禁用不安全旧服务。

### 3.2 共享运行时与条件规则的非 WFP 安全边界
- 启用命令行或工作目录（CWD）过滤的共享运行时规则（如 `node.exe`、`python.exe`、`pwsh.exe` 等）以及配置了「目标流量范围（域名 / IP / 端口）」的条件规则仅在服务运行期间动态生效，**不会安装 WFP 映像级持久网络锁**，避免误锁共享同一运行时的其他脚本或阻断未命中的直连流量。
- 若需对 npm / 脚本包装类 CLI 实现严格防泄漏，注意 `antlane shim` 默认**不开启**严格模式：请使用 `antlane shim add <名称> --strict`（或在 **「应用规则 → 命令托管」** 中开启严格防泄漏）或 `antlane run --fail-closed`，才会绑定服务持有的 `KILL_ON_JOB_CLOSE` 内核作业（详情见 [CLI 手册](./cli.md)）。

### 3.3 局域网暴露防护（LAN Exposure Guard）
- 独立于网络自动切换规则，支持 **「仅公用网络」** 与 **「仅信任匹配网络」** 两种模式。
- 在触发防护或启动初始化阶段自动将主混合端口与自定义局域网入站临时收窄至 `127.0.0.1` 并清理对应 Windows 防火墙入站规则，且不覆盖用户已保存的局域网开关配置。

### 3.4 零 MITM 与 SSRF 防护
- 不解密 HTTPS、不安装根证书，仅通过首包嗅探提取 TLS `SNI` 与 HTTP `Host` 域名，严格拒绝 IP 字面量、`localhost` 与非法标签。

---

## 4. 加密备份与三阶段原子恢复

### 4.1 单文件加密备份与脱敏导出（Schema v3）
- 支持口令加密的单文件完整备份（`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`），完整保留：
  - 密钥与凭据
  - 多配置方案、默认应用策略、应用规则、精细进程过滤与副通道分流例外
  - 按规则 AI 出口风控守护配置、桌面告警通知偏好
  - 网络自动化规则与局域网暴露防护
  - 订阅、自定义分流模板、内网直连白名单
  - 默认 Mixed 端口局域网设置、自定义本地代理入口与 WSL 代理配置
- 向后兼容 **v1 / v2** 备份。
- 同时支持**脱敏明文 JSON** 导出以便排查或模板分享（`traffic_stats.json` 流量统计数据排除在配置备份之外）。

### 4.2 三阶段同版本恢复日志与自动快照
- 导入恢复前支持内容预览与校验。
- 自动在 `%ProgramData%\Antlane\backups\` 保留最近 **3 份**恢复前快照。
- 通过持久化的**三阶段恢复日志**与内核全量磁盘基线快照在失败时原子回滚，防止异常中断导致主配置与内置内核版本分裂。
