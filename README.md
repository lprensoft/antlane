<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>让每个应用、子进程与 WSL 2 严守专属代理通道 · Windows 内核级分应用透明代理与硬核网络锁</strong><br />
  Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch — 开箱即用的内置内核、全链路子进程继承、应用内副通道分流、AI 出口风控守护、透明防泄漏 DNS、WSL 2 混合代理与出口 IP 纯净度 / AI 探测，无需修改系统代理、无需 TUN 网卡、无需安装根证书
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red?style=flat-square" alt="License: MITNC-1.0" /></a>
</p>

<p>
  <strong>简体中文</strong> · <a href="./README.zh-TW.md">繁體中文</a> · <a href="./README.en.md">English</a> · <a href="./README.ru.md">Русский</a> · <a href="./CHANGELOG.md">更新日志</a>
</p>

</div>

---

## 为什么选择 Antlane？

在 Windows 上运行 AI IDE、Coding Agent（如 Cursor、Claude Desktop、VS Code、各类 CLI 工具）或原生桌面软件时，传统代理方案往往面临三大痛点：

1. **绕过系统代理与 DNS 泄漏**：许多原生客户端、底层运行时（Node.js / Python / Go / Rust）会忽略 Windows 系统代理设置，或先在本地解析 DNS 再发起直连，甚至通过 IPv6 / QUIC（UDP 443）悄然旁路。
2. **子进程与工具链脱离管控**：主程序本身走代理还不够，AI Agent 频繁拉起 `cmd.exe`、`powershell.exe`、MCP Server、Git、curl 等子进程或辅助工具，一旦中间启动器退出，传统进程追踪很容易丢失继承链。
3. **异常断线时发生直连泄漏**：当代理客户端崩溃、守护服务被强杀或系统重启恢复的瞬间，目标应用仍可能以直连方式把真实 IP 和流量暴露出去；而全局 TUN/VPN 模式又容易与其他网络工具冲突，且无法做到精细的内核级断网保护。

**Antlane** 通过 **开箱即用的内置内核 + WinDivert 2.2 双层拦截（TCP/UDP 与透明 DNS）+ Windows 进程树与嵌套 Job Object 溯源 + WFP 六级内核持久网络锁（Kill Switch）+ WSL 2 混合代理通道**，在内核与传输层实现严格的分应用透明代理、按需直连白名单与 Fail-Closed（失效即阻断）防护——**无需修改系统代理、无需虚拟 TUN 网卡、无需安装任何 MITM 根证书**。

---

## 界面预览

| 仪表盘（运行总览、出口纯净度与 AI 探测） | 应用规则（透明路由、WSL 2 与直连放行） |
| :---: | :---: |
| ![Antlane Dashboard](docs/screenshots/dashboard.png) | ![Antlane App Rules](docs/screenshots/rules.png) |

| 连接日志（紧凑单行流、子进程溯源与 SNI 嗅探） | 流量统计（代理出站流量趋势与多维明细） |
| :---: | :---: |
| ![Antlane Connections](docs/screenshots/connections.png) | ![Antlane Traffic Stats](docs/screenshots/traffic-stats.png) |

---

## 核心卖点

### 1. 零 MITM 分应用透明代理、直连绕过与 WSL 2 支持
- **双层 WinDivert 2.2 拦截**：结合 `SOCKET` 层同步门控与 `NETWORK` 层数据包重定向，完整覆盖 TCP 与 UDP 流量，应用无感知透明转发；支持在「设置」中无须重启服务热重载 WinDivert 驱动，并提供面向常见 Win32 错误码（`1450`、`2`、`5`、`577`/`1275`、`1058`/`1072`、`1753`）的可操作诊断指引。
- **零 MITM 首包嗅探、ECH 真实域名保留与 SSRF 防护**：在不解密 HTTPS、不安装根证书的前提下，通过首包嗅探提取 TLS `SNI` 与 HTTP `Host` 域名（严格拒绝 IP 字面量、`localhost` 与非法标签）；当浏览器启用 TLS ECH 扩展（例如外层 SNI 为 `cloudflare-ech.com`）时，优先保留 Fake-IP 映射及安全消歧后的 DNS 真实目标域名参与内置内核分流，并在自定义分流规则、模板或内核模式变更后自动清理旧连接，结合透明 DNS 与远端域名解析消除明文直连泄漏。
- **全链路子进程与衍生工具继承**：在 socket `connect()` / `bind()` 瞬间基于 `(PID, CreationTime)` 同步向上溯源；结合 Tombstone 墓碑血缘缓存、Windows 嵌套 Job Objects 严格优先级裁决，以及双栈 TCP/UDP 四元组 Fail-Closed PID 归属校验，即使 `cmd.exe`、`powershell.exe` 等中间启动器已退出，仍可将规则无损继承给衍生的 CLI、MCP Server、Git、curl 等辅助进程。
- **灵活的规则匹配、已安装应用选择器与快捷方式解析**：支持 **程序路径（`.exe`，推荐，支持内核持久网络锁）**、**目录前缀**、**MSIX 应用包（`PackageFamily`，应用自动更新更换 `WindowsApps` 目录后规则与 WFP 网络锁持续有效）** 与 **进程名称** 四种匹配模式，支持 `Proxy` / `Block` / `Direct` 动作与可搜索的代理/策略组选择器；内置 **已安装应用**（直接枚举 MSIX 与传统桌面应用并展示图标）与 **运行中进程** 选择器，浏览本地文件可自动解析 `.lnk` 快捷方式（拦截非直接目标的 Shell 启动器）、`.msix` / `.msixbundle` 安装包及 `AppExecLink` 执行别名并预填规则名称；同时提供独立的 **Windows 应用更新通道代理（MSIX / AppInstaller）**，配合严格的普通用户出站路径防护。
- **按规则应用内副通道分流（Split-Lane）**：每条代理规则可配置最多 16 条优先级有序的副通道分流例外，按衍生子进程名、自定义域名模式（精确 / `+.` 后缀 / `*.` 单级通配）或 4 套可预览域名的内置大流量预设（开发包管理器、GitHub 发布与大文件、AI 模型仓库、IDE 插件市场与更新）将大流量分流至备用策略组/节点、跨订阅静态节点、独立代理、跟随内核默认分流，或经由专用带认证的本地 `DIRECT` 监听直连出站（无需为应用打开 WFP 防火墙放行孔洞），同时严守目标端口 `53` / `853` 永不副通道直连红线与 Kill Switch 未命中流量及内核离线 Fail-Closed 防护。
- **按规则 Tailscale 与内网 / NAS 直连白名单**：每条代理规则均可独立开启 **放行 Tailscale IP 直连**（`100.64.0.0/10` 及关闭 IPv6 阻断时的 `fd7a:115c:a1e0::/48`）与 **放行内网白名单直连**；管理员可配置全局共享的 **内网 / NAS 直连白名单**（最多 32 条私有 IPv4/IPv6 主机、CIDR 与端口范围，自动检测并排除本机 IPv4 默认网关），同时严守 **目标端口 `53` / `853` 永不直连绕过** 与 **IPv6 防泄漏优先** 的安全红线。
- **默认应用策略与系统豁免保护**：支持按配置方案为未命中任何显式应用规则的程序设置默认网络策略（**直连 / 代理 / 阻止**），并在「流量统计」中单独归类为默认策略流量。启用默认代理或阻止时，自动豁免 Windows 系统根目录组件、Windows Defender、内核与自身进程、受保护系统进程以及回环、私有局域网与非公网地址（透明 DNS 查询仍严格遵循 DNS 代理策略）；默认代理在内置内核不可用时自动回退直连，默认阻止仅在运行时透明拦截层生效而不下发持久化 WFP 锁规则，避免误阻断整机网络。
- **WSL 2 混合代理通道**：在「应用规则」页提供专属 **WSL 子系统代理**（并在页头展示运行状态），支持在 `127.0.0.1` 与检测到的 WSL 宿主机虚拟网卡上开放 HTTP / SOCKS5 混合代理端口（兼容 WSL 2 NAT 与 Mirrored 网络模式），支持指定出站目标与宿主机/局域网直连、按 WSL 网段自动同步 Windows 防火墙规则及一键复制 `socks5h://` 环境变量命令，「连接日志」与「流量统计」同步归属为 **WSL 代理**。

### 2. 开箱即用的内置内核、多配置方案、自动化与分流模板
- **受管内置内核、在线更新与自定义改名**：由 `antlane-service.exe` 托管运行，具备 Windows Job Object 隔离、崩溃退避自动拉起与防环路自豁免；支持 `Rule` / `Global` / `Direct` 模式、默认开启的 **统一延迟测试（`unified-delay`）** 开关与可选本地 `Mixed`（HTTP + SOCKS5）端口（支持独立开启 **允许局域网访问**，自动通过 Windows 防火墙接口同步入站规则并检测规则状态漂移）；支持管理员通过在线更新弹窗按稳定版 / 测试版通道检测、下载并安装托管内核更新（具备 SHA-256 校验、预检、自动回滚、崩溃恢复与一键重置回内置版本，且与自定义外部内核隔离），并支持自定义内核运行文件名（在数据目录 `bin` 下维护校验副本并随更新自动同步）。
- **托管自定义本地代理入口**：支持新增并统一管理最多 16 个自定义本地代理入口（`Mixed` / `SOCKS5` / `HTTP`），可独立配置仅本机或局域网监听、可选用户名密码认证、UDP 转发、局域网直连绕过、固定出口覆盖与故障阻断保护，热重载时校验协议与配置指纹；开放局域网监听时自动同步 Windows 防火墙入站规则（卸载时自动清理），并完整接入连接日志、流量统计、配置备份还原、系统托盘 **本地入口** 子菜单及命令行 `antlane inbound`。
- **多配置方案、多条件网络自动化与局域网暴露防护**：支持创建、复制、编辑与切换最多 32 套独立 **配置方案**（保留不可删除的 `Default` 方案并从旧版单配置自动无损迁移），每套方案独立保存默认应用策略、应用规则、当前订阅、分流模板、核心模式与策略组节点选择，切换时校验引用完整性并清理存量连接，默认限制普通用户切换并支持按方案显式授权，可通过界面、仪表盘快捷卡片、系统托盘右键子菜单及 CLI（`antlane preset list` / `use`）随时切换；后台服务内置 **多条件网络自动切换**（关闭托盘后仍持续生效），支持按 **Wi-Fi 名称 (SSID)、IPv4 默认网关、本地子网 (CIDR)、网卡 / VPN（包含或精确匹配）、DNS 后缀以及 Windows 网络类别（公用 / 专用 / 域网络）** 进行优先级匹配与实时上下文一键填入，支持防抖、手动覆盖保护及包括 **「恢复之前方案」** 在内的未匹配回退策略；同时提供独立于自动切换规则的 **局域网暴露防护**（支持 **「仅公用网络」** 与 **「仅信任匹配网络」** 两种模式），在触发防护或启动初始化阶段自动将主混合端口与自定义局域网入站临时收窄至 `127.0.0.1` 并清理对应 Windows 防火墙入站规则，且不覆盖用户已保存的局域网开关配置。
- **订阅与多配置管理**：支持导入远端 HTTP/HTTPS 订阅链接（兼容 Clash/mihomo YAML（含 YAML 合并键）以及返回 Base64 / 明文分享链接节点列表的订阅地址，自动拒绝非订阅 JSON 或异常状态错误页）并定时自动刷新（通过还原纪元校验防止旧异步刷新覆盖回滚配置），展示流量用量与到期时间；支持多份订阅配置安全切换并在校验失败时自动回滚；支持 **7 种主流协议分享链接**（`vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://`、`tuic://`、`socks5://`）与 Base64 订阅内容批量解析导入。
- **应用级策略组 / 节点绑定、跨订阅静态节点与自定义代理**：支持为单个应用直接绑定当前订阅的策略组/具体代理节点，或跨订阅直接绑定任意已导入订阅中的静态代理节点（无需手动合并配置，运行时自动注入并重写最多 8 跳的静态 `dialer-proxy` 链式前置依赖、自动从策略组中隔离，目标缺失时即使未开启网络锁也会阻断以防出口漂移，TCP/UDP 及子进程统一继承）；同时支持添加自定义 **SOCKS5**（TCP + UDP ASSOCIATE + 用户名/密码认证）与 **HTTP CONNECT** 代理服务器，内置 **TLS 1.2+ 传输加密**（基于系统证书库严格校验并支持 HTTP 自定义 SNI 与非回环明文认证风险提示），统一由内置内核托管调度，并支持实时延迟测速与后台健康监测。
- **手动更新集合、策略组折叠与分流规则模板**：在 **代理节点 → 代理集合** 与 **分流规则 → 规则集合** 支持查看外部 `proxy-providers` / `rule-providers` 并执行单项或批量手动刷新（更新后自动重新对齐内置内核策略组、透明 DNS 与 Kill Switch 状态，并按版本串行防护）；「代理节点」支持单个策略组标题折叠、工具栏「全部折叠 / 全部展开」、搜索自动展开及 **设置 → 常规与外观** 默认折叠选项；在 **分流规则 → 规则模板** 支持「订阅自带分流」主动感知策略组/规则集/规则统计、默认预设模板与自定义 YAML 模板导入编辑，提供十万级规则虚拟检索、前置自定义规则编排及内置 Geo 数据库管理（`geoip.metadb`、`geoip.dat`、`geosite.dat`）。

### 3. 透明 DNS 代理、QUIC 按需放行与三层 IPv6 防护
- **透明 DNS 劫持**：通过 WinDivert 透明接管 UDP/TCP 53 端口 DNS 查询，支持 **受控应用** 与 **全局系统** 两种拦截范围，无需修改 Windows 网卡 DNS 设置即可防污染解析。
- **双模式与自定义 / NRPT 分流 DNS**：支持 `Redir-Host` 与 `Fake-IP` 两种 DNS 工作模式，内置国内外防泄漏分流 DNS 策略，支持 **自定义 DNS 分流策略** 与 **跟随系统 Windows NRPT 分流 DNS** 自动同步（如 Tailscale MagicDNS、企业 VPN，严格遵循「自定义规则 > Windows NRPT > 内置规则」优先级并实时热重载），自动刷新 Windows DNS 缓存并拦截 `DoT / DoQ（853 端口）` 加密旁路查询。
- **默认阻止 QUIC 与按规则开启**：为避免弱网 QUIC 丢包或分流模板拦截导致应用卡顿，代理规则默认在透明拦截层丢弃 `UDP/443` QUIC 流量使客户端稳定回退至代理 TCP（HTTP/2）；支持为启用 UDP 转发的上游代理按规则单独开启 **允许 QUIC 走代理**，在规则模式下自动分配独立监听并精确剥离模板中的通用 `UDP/443` `REJECT` 规则与补充安全 QUIC 嗅探。
- **严格 DNS Fail-Closed 与三层 IPv6 阻断**：支持开启严格 **DNS Fail-Closed**（解析异常即阻断直连回退）；提供 **WinDivert 封包层 + DNS `AAAA` 抑制 + WFP 内核规则** 三层联动 IPv6 防泄漏阻断。

### 4. 内核级硬核网络锁（Persistent Kernel Kill Switch）
- **Windows Filtering Platform (WFP) 内核强制执行**：直接调用 `fwpuclnt.dll` 为受控应用及其同目录组件安装 `Weight = 1` 的持久化拦截规则（`FWPM_FILTER_FLAG_PERSISTENT`，自动豁免本地回环 Loopback）。
- **动态放行与失效即阻断（Fail-Closed）**：守护引擎 `antlane-service.exe` 正常运行时持有 `FWPM_SESSION_FLAG_DYNAMIC` 动态会话，注入 `Weight = 10` 的放行规则（并为本地中继保留 `Weight = 15` 自豁免）。一旦服务崩溃、被 `taskkill /F` 强制结束、引擎暂停、系统重启或上游代理失效，Windows 内核会立即收回动态放行权限并无缝激活持久 `BLOCK` 规则，彻底杜绝直连泄漏。
- **内置内核严格防泄漏路由**：对绑定内置内核的 Kill Switch 规则实施严格 Fail-Closed 策略，在直连（`Direct`）模式、策略组或全局模式解析到 `DIRECT`、或绑定目标缺失时自动阻断直连流量；禁止将防泄漏规则直接绑定至 `DIRECT`，并在顶部横幅与规则列表展示实时阻断提示与快捷恢复入口。
- **WFP 六级权重分层与可选离线直连**：支持按规则即时开关网络锁以及界面 / CLI 一键紧急解锁；同时提供默认关闭的 **防泄露离线时继续放行直连** 管理员开关，开启后通过原子提交的 WFP 六级权重分层在离线期严格按交集放行内网白名单，并保持 `Block` 规则及 `53`/`853`/IPv6 阻断绝对优先。

### 5. 三层管道权限隔离、加密存储与三阶段恢复备份
- **DPAPI 静态加密与三管道身份校验**：配置文件位于 `%ProgramData%\Antlane\config.json`，代理凭据通过 **Windows DPAPI** 加密存储并配置文件级 DACL；服务端划分为三条权限边界清晰的命名管道——`AntlaneControl`（仅限 `SYSTEM` 与管理员，桌面端双重校验对端 SID 与进程路径防冒充）、`AntlaneUser`（普通用户安全操作白名单，禁止越权修改应用规则、系统更新路由或导出凭据）与最小化状态管道 `AntlaneStatus`（拒绝远端连接）；注册、更新与启动 `AntlaneService` 前严格校验命令行格式、NTFS 所有者、DACL 与重解析点，并自动禁用不安全旧服务。
- **单文件加密备份与脱敏导出（Schema v3）**：支持口令加密的单文件完整备份（`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`，完整保留密钥、多配置方案、默认应用策略、副通道分流例外、按规则 AI 出口风控守护配置、桌面告警通知偏好、网络自动化规则与局域网暴露防护、订阅、自定义分流模板、内网直连白名单、默认 Mixed 端口局域网设置、自定义本地代理入口与 WSL 代理配置，向后兼容 v1 / v2 备份），也支持脱敏明文 JSON 导出以便排查或模板分享。
- **三阶段同版本恢复日志与自动快照**：导入恢复前支持内容预览与校验，自动在 `%ProgramData%\Antlane\backups\` 保留最近 3 份快照；并通过持久化的三阶段恢复日志与内核全量磁盘基线快照在失败时原子回滚，防止异常中断导致主配置与内置内核版本分裂。

### 6. 原生 Windows 桌面体验、出口纯净度 / AI 探测与安全更新
- **轻量高性能界面与统一圆角风格**：基于 **Rust + Tauri v2 + React 19** 构建，在 Windows 11 上启用原生 **Mica 窗口材质**（Windows 10 自动回落纯色背景），完整涵盖 **仪表盘、应用规则、分流规则、代理节点、订阅管理、配置方案、自动化、连接日志、流量统计、系统日志、设置** 十一大视图，工作区统一 `1200px` 居中布局，支持**浅色 / 深色 / 跟随系统**图标分段主题切换与**简体中文 / 繁體中文 / English / Русский** 四语自动识别切换；内置离线彩色国旗字体（Twemoji Country Flags）、全局统一圆角矩形徽标视觉体系与跟随主题令牌的**全局圆角悬停提示**（支持键盘焦点辅助访问、`Escape` 关闭与滚出可视区自动隐藏）。
- **仪表盘、出口 IP 纯净度 / AI 出口风控守护与连接/系统日志**：**仪表盘**顶部配备对称的「配置方案」与「自动化」快捷卡片、标题栏紧凑状态胶囊、出口风控告警横幅（异常熔断或自动切备时一键直达对应规则）、实时 **活动连接** 与 **活动应用** 计数（轮询不可用时优雅降级为 `-`），内置 **实时通道图**（动态呈现当前活跃透明代理应用与 WSL 2 的「应用 → Antlane → 出口」流向、按规则实时出口与风控守护详情及网络锁阻断状态），并以紧凑三栏指标条汇总节点/规则/订阅与实时吞吐、内存占用及内核/模式/Mixed/防护状态（点击内核、IPv6 与 DNS 状态项可直达「设置」对应行并高亮定位）；核心卡片 **出口与 AI 探测** 支持多源探测出口公网 IP、国旗归属地、ASN/运营商、**风险评分与家宽 / 机房 / 移动 / 原生属性**（IPv6 缺评分时安全切自身 IP 补全并防跨国拼接），并并发探测 **ChatGPT、Claude 出口地区政策与 Gemini 网页可用性**（配备 SVG 状态图标、独立缓存退避与分行悬浮详情），同时支持按应用规则一键手动探测实际出口并启用 **AI 出口风控守护（Exit Guard）**（按允许国家、必需 AI 服务可用性、最大风险评分、拒绝机房 IP 与出口漂移锁定「关闭 / 锁国家 / 锁精确 IP」持续巡检，支持可选的启动/变更前验放行阻断，异常时可执行仅告警、按规则熔断阻断或零重启自动切备）；支持 `.exe` 与主题自适应的 **MSIX** 应用图标提取（按浅色 / 深色主题优先匹配对应图标变体并自适应增强低对比度图标）；**连接日志**展示应用图标、父子血缘、`SNI / Host`、内置内核实际出站/代理链路与命中分流规则、直连绕过 / QUIC 回退 / 自定义本地入口 / WSL 代理记录、Include/Exclude 搜索、裁决筛选、连续重复折叠（`×N`）与详情弹窗；**系统日志**支持持久化分级检索与一键复制/导出脱敏诊断报告。
- **代理流量统计与多维明细**：内置后台流量采集器与 **流量统计** 页面，仅统计经代理出站的 TCP/UDP 流量（包含 Mixed 端口、自定义本地代理入口、WSL 代理、`antlane run` 命令行启动、默认策略与系统应用更新通道，自动排除直连、虚拟出站与被拦截连接）；支持本地按小时持久化留存最近 65 天记录（设 32 MiB 存储上限并排除出配置备份），提供「今天 / 昨天 / 最近 24 小时 / 本月 / 上月 / 最近 30 天」6 个时间维度、交互式上传/下载堆叠柱状图、按「规则 / 域名 / 代理 / 应用」4 个维度切换的明细表、按「名称 / 上传 / 下载 / 连接数」4 列排序与关键词检索、规则展开行「应用 / 域名」明细切换，以及管理员一键 **「加入副通道分流」** 快捷跳转（普通用户模式下自动脱敏隐藏域名明细）。
- **轻量模式、双向分层权限、快捷系统托盘与原生通知**：默认开启 **轻量模式**，关闭主窗口自动释放 WebView2 仅驻留低内存系统托盘；内置 **Windows 原生 Toast 桌面告警通知**（当 AI 出口风控守护触发告警、自动切备、熔断阻断或恢复时即时提醒，轻量模式关闭主窗口后同样生效，同时兼容标准安装版与绿色便携版，并在「设置」提供开关与测试通知按钮）；支持 **普通用户模式** 安全管理日常订阅、节点、模式、分流与 Mixed 端口，并支持管理员通过侧边栏左下角状态触发器、设置或托盘 **一键返回普通用户模式**；扩展托盘菜单提供引擎总开关、**配置方案**快捷切换子菜单、模式切换、`Mixed` 端口开关（开放局域网时显示 `LAN` 标记）、一键复制本地代理地址、**本地入口**子菜单、当前激活订阅/节点快捷入口与直达连接日志，并配备紧凑的**多行悬停状态提示**（动态按 Windows 127 个 UTF-16 码元上限保留方案名）；同时支持**开机自动启动**与单实例窗口唤醒。
- **内置安全自动更新**：支持启动静默检查 GitHub Releases（可选 Beta 测试通道）、跨版本更新日志汇总、可选「使用代理更新」（默认直连，开启后优先通过运行中的内置代理内核或已配置外部代理检查与下载）、严格校验 `SHA256SUMS.txt` 与驱动哈希、无感保持 WFP 持久网络锁重启更新，并自动同步 Windows「安装的应用」卸载条目版本号。

---

## 工作原理与项目架构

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

### 工作区目录说明

| 路径 | 说明 |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | 共享配置模型（默认应用策略、应用规则、副通道分流、按规则 AI 出口风控守护、桌面告警通知偏好、直连白名单、自定义本地代理入口、WSL 代理、多配置方案、自动化、订阅/分流/DNS/备份 v3 结构）、IPC 协议与诊断数据结构 |
| [`crates/antlane-core`](./crates/antlane-core) | 核心引擎：WinDivert FFI 与拦截器（含副通道分流与直连流缓存）、NAT 表、进程树与 Job Object 溯源、Zero-MITM 嗅探器、透明 DNS 代理、自定义本地代理入口与 WSL 2 混合代理通道、Windows 防火墙 COM 规则同步、代理流量（含域名归属）与实时连接统计、出口 IP 纯净度与 AI 服务探测、AI 出口风控守护（`exit_guard`）、配置方案注册与切换日志、多条件网络监听与局域网暴露防护、内置内核托管/在线更新与分流模板解析、WFP 六级网络锁管理、DPAPI 持久化与三阶段加密备份恢复 |
| [`crates/antlane-service`](./crates/antlane-service) | 提权后台守护进程与 Windows 服务（`AntlaneService`）、三层 Named Pipe IPC 服务端、自动化协调器、持久化系统日志存储、安全原地更新与服务迁移/卸载版本号同步、CLI 管理命令 |
| [`crates/antlane-cli`](./crates/antlane-cli) | 轻量级控制台入口（`antlane.com`：`antlane run` 透明代理与严格子进程树防泄漏追踪、`antlane preset list/use` 快捷切换配置方案、`antlane inbound list/url` 管理查询本地入口） |
| [`src-tauri`](./src-tauri) | Tauri v2 桌面外壳（`antlane.exe`）：Windows 11 Mica 窗口材质、轻量模式（关闭销毁 WebView2 与本地界面偏好持久化）、Windows 原生 Toast 告警通知（`notifications.rs`）、双向身份切换与 UAC 服务引导、开机自动启动注册表管理、快捷系统托盘（配置方案与本地入口子菜单、多行状态提示）生命周期、单实例唤醒、Windows `.exe` 与 MSIX 应用包图标提取、GitHub Releases 自动更新检查与下载 |
| [`ui`](./ui) | React 19 + TypeScript + Vite 前端界面（仪表盘、应用规则、分流规则、代理节点、订阅管理、配置方案、自动化、连接日志、流量统计、系统日志、设置） |
| [`installer`](./installer) | NSIS 3 x64 四语安装与安全卸载脚本（`antlane.nsi`：系统架构与 WebView2 检测、`AntlaneService` 注册与路径迁移、驱动 / WFP / 自定义入口防火墙规则安全清理） |
| [`scripts`](./scripts) | 辅助脚本：`fetch-windivert.ps1`（下载校验 WinDivert 2.2.2）、`fetch-mihomo.ps1`（下载校验内置内核与 `geoip.metadb` / `geoip.dat` / `geosite.dat` 数据库）、`run-dev-elevated.ps1`（一键提权启动）与 `package-release.ps1`（PE 运行时依赖校验、构建便携包、NSIS 安装包与校验清单） |

---

## 下载与快速开始

如果您不需要从源码编译，可直接前往 [GitHub Releases](https://github.com/lprensoft/antlane/releases) 下载发行版（提供**标准安装版**与**绿色便携版**，均内置安全自动更新；发行版服务二进制已静态链接 MSVC 运行时，未预装 Visual C++ 运行库的干净 Windows 10/11 亦可直接安装运行）：

### 方式一：标准安装版（推荐大多数用户）

1. 下载最新版本的 `Antlane-<version>-windows-x64-setup.exe`（与 `SHA256SUMS.txt`）。
2. 运行四语安装向导，将自动部署至 `C:\Program Files\Antlane`、注册并启动 `AntlaneService` 系统服务（开机免 UAC，支持安全跨目录升级迁移）、创建开始菜单/桌面快捷方式，并提供完整卸载器（安全停止服务与驱动、清理 WFP 内核锁及可选清理配置数据）。
3. 启动 Antlane 后，在 **「订阅管理」** 导入订阅或分享链接（或在 **「代理节点」** 添加自定义代理），再前往 **「应用规则」** 添加需要接管的应用（也可在 **「配置方案」** 配置默认策略或切换多套出口方案）。

### 方式二：绿色便携版

1. 下载最新版本的 `Antlane-<version>-windows-x64.zip`（与 `SHA256SUMS.txt`）。
2. 解压到**非系统目录**的独立文件夹（例如 `D:\Tools\Antlane\`），确认目录内同时包含 `antlane.exe`、`antlane.com`、`antlane-service.exe`、`mihomo.exe`、`geoip.metadb`、`geoip.dat`、`geosite.dat`、`WinDivert.dll` 与 `WinDivert64.sys`。
3. 双击运行 `antlane.exe`（按 UAC 提示授权启动引擎），在 **「订阅管理」** / **「代理节点」** 完成节点配置后，到 **「应用规则」** 添加受控应用；如需开机免 UAC 自动启动，可在 **「设置」** 中安装 **Windows 系统服务**。

> [!NOTE]
> **SmartScreen 提示与校验说明**：Antlane 当前尚未购置商业代码签名证书，首次运行未签名的安装包或 `antlane.exe` 时可能会触发 Windows SmartScreen 提示，可点击「仍要运行」继续。建议在运行前使用 PowerShell 对照发布页附带的 `SHA256SUMS.txt` 校验安装包或压缩包哈希（`Get-FileHash .\Antlane-* -Algorithm SHA256`）。内置驱动 `WinDivert64.sys` 来自官方签名的 WinDivert 2.2.2 发行版，并已在构建阶段完成 SHA-256 校验。

---

## 环境要求与从源码构建

### 运行与构建前置条件
- **操作系统**：Windows 10 / 11（x64）
- **运行权限**：管理员权限（用于加载 `WinDivert64.sys` 驱动与管理 WFP 内核规则）
- **编译环境**：
  - [Rust 工具链](https://www.rust-lang.org/tools/install)（Edition 2021）及 MSVC Build Tools
  - [Node.js](https://nodejs.org/)（v18+，CI 使用 Node 24）与 `npm`
  - Microsoft Edge WebView2 Runtime（Windows 10/11 通常已预装）
  - 可选：[NSIS 3](https://nsis.sourceforge.io/)（如需本地打包 `-setup.exe` 安装程序，可通过 `winget install NSIS.NSIS` 安装）

### 构建与启动步骤

在项目根目录打开 PowerShell 依次执行：

```powershell
# 1. 下载并校验 WinDivert 2.2.2 运行时二进制文件（包含 SHA-256 校验）
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. 下载并校验内置内核与 GeoIP 数据库（包含 SHA-256 校验）
powershell -ExecutionPolicy Bypass -File scripts\fetch-mihomo.ps1

# 3. 安装前端依赖并构建 UI 静态资源
npm --prefix ui install
npm --prefix ui run build

# 4. 运行自动化单元测试与集成测试
cargo test --workspace

# 5. 编译 Release 版本服务、桌面端与 CLI 启动器（生成 antlane-service.exe、antlane.exe 与 antlane-cli.exe）
cargo build --workspace --release

# 6. 复制运行时文件并提权启动后台守护引擎 + GUI
powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1
```

> [!TIP]
> - 开发调试时，若希望直接注册开机自启 Windows 服务可附加 `-InstallService`，若运行 Debug 构建可附加 `-DebugBuild`：
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1 -InstallService
>   ```
> - 如需在本地构建完整发行产物（便携版 ZIP、NSIS `-setup.exe` 安装包与 `SHA256SUMS.txt`），可执行：
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1
>   ```

---

## 命令行运行（`antlane run`）与后台服务管理

### 1. 使用 `antlane run` 为任意命令行程序透明代理

通过 `antlane.com`（安装版可选择自动加入系统 `PATH`，`antlane.exe run` 同样兼容），无需提前添加永久规则，即可直接以会话级透明代理运行任意程序及其子进程树：

```powershell
antlane run [ANTLANE_OPTIONS...] [--] <COMMAND> [COMMAND_ARGS...]
```

- **参数边界规则**：仅位于 `<COMMAND>`（或 `--`）之前的参数归 `antlane run` 解析；遇到目标命令或 `--` 后立即停止解析，其后所有参数（包括 `-h`、`-p`、`-t`、`-v` 等）原样透传给 `.exe`/`.com` 程序。若目标为 `.bat`/`.cmd` 批处理脚本，将通过 `cmd.exe /d /v:off /s /c` 隔离环境变量展开并用批处理规则引用，且为防二次解析歧义会拒绝包含 `"`、`%`、`CR`/`LF` 的参数（建议改用 `.exe` 或 `powershell.exe -File`）。
- **权限、子进程、严格边界与本地记录说明**：普通用户与管理员均可直接使用；不修改 `config.json` 与持久化 WFP 网络锁，已有管理员应用规则始终优先。默认前台模式返回主进程退出码，若主进程先行退出，服务会继续保持存活子进程的代理与严格策略直至整棵子进程树退出（需要等待子进程树退出再返回可加 `--wait-children`）。开启 `--fail-closed` / `--strict` 时会独立强制阻断 IPv6 直连泄漏、若被不兼容的持久化规则（如 `DIRECT`、包含已启用可直连副通道分流或直连类切备目标的规则）覆盖则拒绝启动，并通过服务持有的 `KILL_ON_JOB_CLOSE` 内核作业绑定目标进程树（若服务停止、关闭引擎或异常退出，系统将自动中止严格会话进程树以防直连泄漏；如需跨重启或离线持久化网络锁，请在桌面端配置启用 Kill Switch 的持久化规则）。注意：**临时会话并非无痕运行**，代理流量仍会记录到本地 `traffic_stats.json`（保留 65 天，含程序名称、可执行文件路径、域名统计、上传/下载流量、连接次数与所用代理；普通用户查询时隐藏应用与域名明细，管理员可查看）及内存连接日志。从 `v0.8.0` 及更早版本首次升级时，推荐使用新版 `-setup.exe` 安装程序以一步释放 `antlane.com` 并配置系统 `PATH`；若通过旧版应用内更新器直接升级后缺少 `antlane.com`，可在 **设置 → 补全 CLI 入口** 中一键校验补全（期间亦可直接使用 `antlane.exe run`）。

| `antlane run` 参数 | 说明 |
| :--- | :--- |
| `-t, --target <GROUP_OR_NODE>` | 临时绑定内置内核策略组或代理节点（与 `-p` 互斥） |
| `-p, --proxy <NAME_OR_ID>` | 临时绑定已配置的独立代理服务器名称或 UUID（与 `-t` 互斥） |
| `--no-children` | 仅代理目标主进程，不继承到衍生子进程 |
| `-d, --detach` | 后台启动后立即返回（退出码 `0`），服务将在进程树退出后自动清理会话 |
| `--wait-children` | 等待主进程及其全部子进程退出后再返回（与 `-d` / `--no-children` 互斥） |
| `--fail-closed, --strict` | 开启会话级严格防泄漏：禁用 `DIRECT` 回退、独立阻断 IPv6、冲突持久规则拒绝启动并绑定服务退出保护作业 |
| `--allow-quic` | 允许本次会话使用 QUIC（UDP 443） |
| `--bypass-tailscale` | 放行 Tailscale 网段直连 |
| `--bypass-lan` | 放行 Antlane 全局局域网/NAS 直连白名单 |
| `-C, --cwd <DIR>` | 指定目标程序的工作目录 |
| `-v, --verbose` | 将会话、路由与退出诊断信息输出到 `stderr` |
| `-q, --quiet` | 静默模式，抑制非致命警告提示（与 `-v` 互斥） |
| `--dry-run` | 仅解析参数、定位命令并向服务校验策略，不实际启动目标进程（默认隐藏目标命令参数） |
| `--show-args` | 与 `--dry-run` 联用，明文显示目标命令参数（可能包含凭据/Token） |
| `-h, --help` | 显示 `antlane run` 帮助信息 |

```powershell
# 示例：透传目标程序自身的 -v / --proxy / -h 参数
antlane run -t Japan curl -v --proxy http://ignored.local https://api.ip.sb

# 示例：严格防泄漏模式等待整棵子进程树退出
antlane run --fail-closed --wait-children cmd /c "git pull && npm install"

# 示例：目标程序名以 '-' 开头时使用 `--` 显式分隔
antlane run -p MyProxy -- -custom-tool.exe --help
```

> [!TIP]
> **CLI 工具（如 Claude Code、Codex）使用建议**：
> - 如需配置持久化应用规则 + WFP 离线网络锁，优先使用**原生独立 `.exe` 安装**。出于 `LocalSystem` 服务的信任边界与开机一致性考虑，Antlane 仅对 Windows 默认共享 CLI 目录（如 `%USERPROFILE%\.local\bin`、`.cargo\bin`、`%LOCALAPPDATA%\Volta\bin`、`scoop\shims` 等）、管理员配置的系统级 `HKLM` 环境变量路径以及可识别的包管理器目录特征（Cargo / Scoop / Volta / Chocolatey / npm / pnpm / Go / Bun）自动跳过同级 `.exe` 扫描；若自定义多工具混放目录不在上述范围内，建议将其单独放置、关闭同级目录扫描，或改用 `antlane run --fail-closed <命令>`。
> - 对于通过 **npm / 脚本包装器**（`.cmd` → `node.exe` → `node_modules`）安装或存在多层子进程跳转的 CLI 工具，建议使用 `antlane run --fail-closed <命令>` 启动：整棵子进程树隔离继承代理并绑定内核 `KILL_ON_JOB_CLOSE` 防泄漏作业，无需锁定全局共享的 `node.exe`。

### 2. 使用 `antlane preset` 快速查看与切换配置方案

通过 `antlane.com`（或 `antlane.exe preset`）可在命令行或脚本中查看和切换配置方案（普通用户仅可切换管理员已授权允许普通用户切换的方案）：

| 命令 | 说明 |
| :--- | :--- |
| `antlane preset list` | 列出所有配置方案及当前激活状态 |
| `antlane preset use <NAME_OR_ID>` | 按方案名称或 UUID 切换当前激活的配置方案 |

### 3. 使用 `antlane inbound` 查询自定义本地代理入口

通过 `antlane.com`（或 `antlane.exe inbound`）可查询已配置的本地代理入口及其防火墙同步状态与连接地址：

| 命令 | 说明 |
| :--- | :--- |
| `antlane inbound list [--json]` | 列出默认 Mixed 端口及所有自定义本地代理入口的监听与防火墙状态 |
| `antlane inbound url <NAME_OR_ID>` | 按入口名称或 UUID 输出对应的代理连接地址 |

### 4. `antlane-service.exe` 后台服务与紧急解锁

`antlane-service.exe` 提供完整的后台与系统服务管理子命令（涉及内核操作或系统服务管理时需以管理员权限运行）：

| 命令 | 功能说明 |
| :--- | :--- |
| `antlane-service.exe daemon` | 以后台守护模式运行核心引擎（默认参数） |
| `antlane-service.exe install-service` | 注册并启动 `AntlaneService` Windows 服务（`LocalSystem` 权限，开机自启并配置崩溃自动重启） |
| `antlane-service.exe start-service` | 启动已安装的 `AntlaneService` 服务 |
| `antlane-service.exe uninstall-service` | 停止并卸载 `AntlaneService` 服务，同时清理持久化的 WFP 内核封锁规则 |
| `antlane-service.exe status` | 通过 Named Pipe IPC 查询当前引擎与诊断状态（输出 JSON） |
| `antlane-service.exe stop` | 通过 IPC 优雅停止正在运行的守护进程 |
| `antlane-service.exe wfp-status` | 查询当前生效的 Antlane WFP 内核规则（输出 JSON） |
| `antlane-service.exe unlock-all` | **紧急解除**所有持久化的 Antlane WFP 内核封锁规则 |

> [!WARNING]
> **紧急解除网络锁**：当目标应用因开启了「内核网络锁」且服务处于离线/异常状态而无法联网时，您可以通过以下任一方式立即恢复联网：
> 1. 在桌面端进入 **「设置」** → 点击 **「紧急解除网络锁」**；
> 2. 在**管理员权限**的 PowerShell 中执行：
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```

---

## 社区与交流

- **问题反馈与建议**：欢迎通过 [GitHub Issues](https://github.com/lprensoft/antlane/issues) 提交缺陷报告或功能需求。
- **友情链接 · 技术社区**：欢迎在 [LINUX DO](https://linux.do) 社区交流讨论与分享 Antlane 的使用体验。

---

## 致谢与许可

- 本项目网络拦截能力基于 [WinDivert 2.2](https://github.com/basil00/WinDivert) 构建，WinDivert 二进制文件通过 `scripts\fetch-windivert.ps1` 单独下载并受其自身开源协议约束。
- 本项目内置的代理内核能力由 [mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo)（基于 **GPL-3.0** 协议开源）提供，相关二进制文件通过 `scripts\fetch-mihomo.ps1` 独立获取并在运行时作为独立外部子进程托管调用；GeoIP / GeoSite 规则数据库来自 [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)。
- 桌面框架基于 [Tauri v2](https://tauri.app/)，内核网络锁基于 Microsoft Windows Filtering Platform（WFP）。

本项目自身源码采用 **[MIT + NO CLAUDE License (MITNC-1.0)](https://github.com/the-shop/mitnc)**（面向除 Anthropic, PBC 外所有人的 MIT 风格宽松源码可用协议）发布，详见 [LICENSE](./LICENSE)。
