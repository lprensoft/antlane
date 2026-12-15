# 默认应用策略、多配置方案与 Wi-Fi 自动化设计规格书

- **所属分支**：`feat/presets-automation`
- **基线版本**：`main`（`36cf3d6` / `v0.9.0-beta.1`）
- **涉及范围**：`antlane-common`、`antlane-core`、`antlane-service`、`antlane-cli`、`src-tauri`、`ui`
- **文档状态**：已按设计审查意见完成修订定稿，作为后续分阶段实施与验收的唯一基准

---

## 一、背景、目标与范围边界

### 1.1 背景与目标

当前 Antlane 的全局代理配置实际上是一份单一配置（`config.json` + `mihomo.json`），且未命中任何应用规则的流量在 WinDivert 拦截层默认直接放行。随着多环境、多出口隔离需求的增长，本规格书旨在落地三项协同能力，并顺畅整合全局菜单与仪表盘信息架构：

1. **未命中应用规则的默认策略（`DefaultAppPolicy`）**：支持按配置方案设置未匹配任何规则的应用默认走 **直连 / 代理 / 阻止**，配合系统进程与局域网自动豁免机制，既实现类 TUN 全局分流与白名单出网控制，又确保 Windows 系统网络与核心服务不瘫痪。
2. **多配置方案体系（`ConfigPreset`）**：内置不可删除的 `Default` 方案并支持创建/复制多套方案（含同一订阅下切换不同出口节点、切换不同订阅与分流模板、切换核心模式与默认应用策略），支持从老版本单配置平滑无损迁移。
3. **稳定可靠的 Wi-Fi 自动化引擎**：在 `antlane-service` 内基于 Windows 原生 WLAN 事件驱动实现「Wi-Fi SSID 自动切换配置方案」，支持防抖、边沿触发、手动覆盖保护与未匹配回退。
4. **一致的 UI 与快捷交互**：严格复用项目现有全局组件库与 CSS 变量体系，统一「订阅管理 / 配置方案 / 自动化」术语，优化仪表盘首屏信息结构，并补齐系统托盘右键菜单与 CLI 快捷切换。

### 1.2 明确不做项（Non-Goals）

为保证架构清晰、安全隐私零争议与运行时可预期，以下事项**明确纳入不做清单**：

1. **不做被动扫描第三方 AI 应用本地账号文件以自动切代理**：
   - 不读取 Claude Code（`.claude.json`）、ChatGPT / Codex CLI（`.codex/auth.json`、浏览器/MSIX Cookie）、Antigravity（`state.vscdb`）或 Windows 凭据管理器中的账号与认证状态。
   - **决策依据**：
     - **隐私与安全红线**：访问第三方应用状态文件或凭据存储存在敏感边界风险，不符合 Antlane 严控权限与最小信任面的设计原则；
     - **风控时序竞态**：OAuth 登录或切号请求发出时，本地文件尚未写入新账号信息，被动监听“慢半拍”会导致新账号首次请求沿用旧出口 IP；
     - **多工具并行串扰**：同时运行多个 AI Agent 时，被动全局切换会导致彼此出口被意外覆盖；
     - **维护脆弱性**：第三方内部 Schema 与路径变更频繁，强绑定会导致持续维护负担。
   - **替代解法**：多账号隔离统一通过「手动主动切换配置方案（主界面 / 系统托盘右键 / CLI）」完成。主动切换方案可在新账号登录前即切好目标出口，避免被动检测的“慢半拍”时序漏洞；需注意配置方案为全局生效，切换时会按目标方案规则同步刷新并重置受影响应用的出口连接。
2. **不把默认「阻止」下发为全局 WFP 持久化或开机锁规则**：
   - 防止服务异常退出、配置损坏或系统启动阶段锁死整机网络；默认策略仅在 WinDivert 运行时层执行。

---

## 二、已确认的核心产品与架构决策汇总

| 决策项 | 确认方案 | 说明与约束 |
|---|---|---|
| **全局术语统一** | `订阅配置` → **`订阅管理` / `当前订阅` / `订阅`**；新增 **`配置方案`** 与 **`自动化`** | 侧边栏菜单统一保持 3–4 字视觉节奏；消除旧称「配置」与新功能「配置方案」的歧义。 |
| **订阅与方案关系** | **不包含订阅 YAML 实体，按 UUID 引用关联** | 避免单份最高 6MB YAML 冗余复制；切换前校验关联订阅/模板/独立代理完整性，缺失则拒绝切换并报错；删除底层资源前做反向引用拦截。 |
| **配置归属边界** | **全局共享** vs **方案独立** | **全局共享**：订阅库、分流模板库、独立代理池（DPAPI）、内核路径/日志级别/测速参数、`engine_enabled`、`dns`、`mixed_port`、`wsl_proxy`、`system_updater`、`direct_bypass`、`block_ipv6_on_proxy`、`scan_app_dir_for_kill_switch`。<br>**方案独立**：`default_app_policy`、`rules`、`active_profile_id`、`active_routing_template_id`、`mihomo_mode`、`group_selections`。 |
| **同订阅切不同出口节点** | **完整策略组快照 + 确定性还原 + 强制断旧连** | 维护完整策略组选择快照（`group_selections` + `group_selections_initialized`）；未记录策略组确定性还原 YAML 默认首项（不串用 `store-selected` 残留）；切换时强制清理存量连接。 |
| **默认策略的系统保护** | **基于系统目录与身份自动判定（仅管控非系统应用）** | 通过 `%SystemRoot%\`、Windows Defender 目录、`PID <= 4`、自身/内置内核进程及无法读取路径的 PPL 系统进程自动豁免直连，零进程名白名单维护成本；页面明确告知用户；Store/MSIX（`WindowsApps`）等用户应用正常受控；显式 `AppRule` 始终优先。 |
| **默认策略=`Proxy` 异常降级** | **按故障域三级分类处理** | 内核不可用/`probe_health` 失败时 **Fail-Open 回退直连**；指定 `mihomo_target` 监听器缺失时降级内置自动分流并告警；远端节点故障交由 Mihomo 内部策略组处理（已配置 Kill Switch 的显式规则仍严格断网保护）。 |
| **老版本迁移与备份** | **自动迁移至内置 `Default` 方案 + 备份 Schema v3** | `presets.json` 作为方案域唯一权威数据源，配套跨文件事务日志保障崩溃恢复；首次升级自动封装为固定 UUID 的 `Default` 方案；沿用防损写保护；`backup.rs` 升至 v3，脱敏导出省略订阅与 Wi-Fi 规则且支持跨机导入。 |
| **权限边界** | **编辑与自动化限管理员；方案切换需管理员显式授权** | 增删改方案/自动化/独立代理校验全方案引用；新增 `allow_standard_user_switch` 字段（管理员授权普通用户切入该方案完整规则集，含解禁/放宽其他方案限制），`PresetSwitchSource` 由服务端确定并复用系统更新通道/WSL 校验；`is_pid_controlled` 仍严格拒绝。 |
| **快捷切换入口** | **主界面 + 系统托盘右键 + CLI** | 主界面配置方案页与仪表盘首行卡片；系统托盘右键「配置方案」勾选子菜单（仅列出允许当前权限切换的方案或按权限拦截）；`antlane preset list` / `antlane preset use`。 |
| **自动化范围** | **仅服务态 Wi-Fi SSID 事件监听** | `antlane-service` 内通过 Windows Native Wi-Fi API 事件监听（1.5s 防抖 + 多网卡集合匹配 + 边沿触发 + 手动覆盖优先），区分断开与查询不可用状态；紧急解锁同步关闭自动化并全方案降级；托盘关闭时依然生效。 |
| **UI 与样式规范** | **100% 复用全局组件库与 CSS 变量** | 严格基于 `ui/src/components/ui/index.ts` 与 `ui/src/styles.css` 现有 Token 实现，完整兼容浅/深双主题与 `zh-CN` / `zh-TW` / `en` / `ru` 四国语言。 |

---

## 三、模块一：未命中应用规则默认策略（`DefaultAppPolicy`）

### 3.1 数据模型与保留标识

在 `crates/antlane-common/src/config.rs` 中定义：

```rust
pub const DEFAULT_POLICY_RULE_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_6465_6670_6f6c);
pub const TRAFFIC_DEFAULT_POLICY_KEY: &str = "__default_policy__";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DefaultAppPolicy {
    #[default]
    Direct,
    Proxy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mihomo_target: Option<String>,
        #[serde(default)]
        allow_quic: bool,
    },
    Block,
}
```

- `AppConfig` 增加字段：
  ```rust
  #[serde(default)]
  pub default_app_policy: DefaultAppPolicy,
  ```
- 向后兼容：旧 `config.json` 缺少 `default_app_policy` 时自动反序列化为 `DefaultAppPolicy::Direct`，行为与旧版 100% 一致。
- `DefaultAppPolicy::Proxy` 仅路由到内置 Mihomo 核心（`BUILTIN_MIHOMO_PROXY_ID`）：`mihomo_target` 为 `None` 时跟随当前订阅/模式分流；为 `Some(target)` 时转发至对应节点/策略组监听端口。

### 3.2 系统应用与底层网络强制豁免边界

当 `default_app_policy` 为 `Proxy` 或 `Block` 时，在进入默认策略前必须通过**系统进程判定**与**底层地址判定**双重豁免保护。判定结果直接随进程记录缓存在 `ProcessTreeTracker` 中（按目录前缀快速匹配），保证网络包热路径零磁盘/API 额外开销：

1. **进程级豁免（`is_windows_system_process`）**：
   - `PID <= 4`（System Idle / System 内核进程）；
   - Antlane 自身与核心进程：`self_pid`、`mihomo_pid`、`antlane.exe`、`antlane-service.exe`；
   - **Windows 系统根目录组件**：动态获取系统目录（`GetSystemWindowsDirectoryW` / `SystemRoot`，默认 `C:\Windows\`），凡可执行文件路径（或子进程未继承显式用户规则时其自身路径）规范化后位于 `<SystemRoot>\` 下的进程一律判定为系统应用（自动涵盖 `System32`、`SysWOW64`、`WinSxS`、`SystemApps`、`svchost.exe`、`lsass.exe`、`services.exe`、`explorer.exe`、`SearchHost.exe`、`RuntimeBroker.exe`、`Taskmgr.exe` 等全部 Windows 内置组件）；
   - **Windows Defender 安全目录**：位于 `%ProgramData%\Microsoft\Windows Defender\Platform\` 与 `%ProgramFiles%\Windows Defender\` 下的安全服务进程（如 `MsMpEng.exe`）；
   - **无法获取路径的受保护进程**：因 PPL（Protected Process Light）或权限受限导致无法解析有效可执行路径的进程，不纳入默认策略控制，避免误杀系统核心组件。
   - **非系统应用边界明确**：用户自行安装的程序、`C:\Program Files\` / `C:\Program Files (x86)\` 第三方软件、便携软件、以及 `%ProgramFiles%\WindowsApps\`（含多卷 `Appx` 卷）下的 Microsoft Store / MSIX 用户应用，均**不属于**系统组件，正常受 `DefaultAppPolicy` 管控。
2. **网络目标级豁免**：
   - 回环（`127.0.0.0/8`、`::1`）、未指定地址、广播/组播、DHCP（UDP 67/68）；
   - 私有及局域网地址：`is_non_global_ipv4` / `is_non_global_ipv6`（RFC1918 私网、链路本地 `169.254.0.0/16` / `fe80::/10`、CGNAT/Tailscale `100.64.0.0/10` / `fd7a:115c:a1e0::/48`、ULA `fc00::/7`）。
   - **DNS 红线不变**：端口 `53` / `853` 不因局域网豁免而绕过透明 DNS 策略，仍严格服从 `MihomoDnsConfig` 的范围与防泄漏决策。

### 3.3 匹配优先级与三条拦截路径处理

在 `crates/antlane-core/src/interceptor.rs` 中，每个出站连接的判定优先级严格如下：

```text
1. 显式 AppRule（含子进程 Job 继承） / antlane run 会话   （最高优先级，可覆盖系统工具如 curl.exe）
2. 系统应用更新通道（SystemUpdaterProxyConfig，若已启用）
3. 基础网络豁免 & 系统组件保护（is_windows_system_process / 非公网地址）→ 强制直连放行
4. DefaultAppPolicy（Direct / Proxy / Block）
```

具体路径行为：

1. **IPv4 TCP（`handle_ipv4_tcp_packet`）**：
   - `DefaultAppPolicy::Direct`：写入 `tcp_bypass` 并直接放行。
   - `DefaultAppPolicy::Block`：
     - 无论 SYN 还是已建立的非 SYN 存量连接，统一注入客户端 RST 并丢弃（决策标签 `DEFAULT_BLOCK`，规则名 `"默认策略"`），触发 `total_blocked` 计数与事件限流上报。
   - `DefaultAppPolicy::Proxy { mihomo_target, .. }`：
     - **故障三级分级处理**：
       1. **内核未运行 / 本地基础健康失败**（`BUILTIN_MIHOMO_PROXY_ID` 不健康或端口未就绪）：**Fail-Open 自动写入 `tcp_bypass` 并直连放行**，同时发射限流提示事件（`DEFAULT_PROXY_FALLBACK`），确保不断网；
       2. **显式 `mihomo_target` 监听器缺失/过期**（如节点已被订阅删除但内核本身健康）：降级使用内置 Mihomo 默认自动分流监听器（不再静默直连），并在连接事件/状态中告警；仅当默认分流监听器也不可用时才 Fail-Open 直连；
       3. **本地内核与监听器健康但远端节点故障**：`probe_health` 仅反映 Controller 与本地 SOCKS5 服务就绪性，不探测远端节点；远端节点可用性由 Mihomo 内部策略组（如 `fallback` / `url-test` / `select`）处理，WinDivert 层不做绕过直连；
     - 代理可用时：对非 SYN 存量连接注入 RST（`RESET_STALE_DIRECT`）促使其重建走代理；对 SYN 写入 `NatTable`（`rule_id = DEFAULT_POLICY_RULE_ID`，`kill_switch = false`）并重定向至本地 TCP Relay → Mihomo。
2. **IPv4 UDP（`handle_outbound_ipv4_udp`）**：
   - `Direct`：清理可能存在的旧 `UdpRelayChannel` 并放行；
   - `Block`：清理旧 Relay、丢包并按 `UdpPolicyKey` 首次记录 `DEFAULT_BLOCK` 事件；
   - `Proxy { mihomo_target, allow_quic }`：
     - 故障降级遵循上述三级分级（内核不可用 **Fail-Open 直连放行**；目标监听器缺失降级内置自动分流监听器；远端节点故障交由 Mihomo 处理）；
     - 代理可用且 `!allow_quic && dst_port == 443` 时，丢弃 QUIC（`QUIC_FALLBACK_DROP`）促使降级走 TCP/HTTPS；
     - 其余流量走 SOCKS5 UDP Relay 转发给 Mihomo（`rule_id = DEFAULT_POLICY_RULE_ID`）。
3. **IPv6 出站（`handle_outbound_ipv6_packet`）**：
   - `Direct`：放行；
   - `Block`：TCP 注入 IPv6 RST、UDP 丢包并限流上报 `DEFAULT_BLOCK`；
   - `Proxy`：当内核健康且 `cfg.block_ipv6_on_proxy == true` 时阻断 IPv6 出站（`IPV6_BLOCK`）以强制回退 IPv4 代理；若 `cfg.block_ipv6_on_proxy == false` 或内核不可用则放行直连。
4. **策略变更即时生效**：
   - 每当 `default_app_policy` 变更或切换配置方案时，调用 `state.clear_caches()`（清空 `tcp_bypass`、`udp_policies`、`udp_relays` 并递增 `policy_tx`），随后未匹配应用的存量非 SYN 直连在下一个出站包立即触发重置或按新策略重判。
5. **观测与统计**：
   - `TrafficStatsCollector` 将 `rule_id == DEFAULT_POLICY_RULE_ID` 的流量独立归入 `TRAFFIC_DEFAULT_POLICY_KEY`（`"__default_policy__"`），不混入未知进程或显式规则统计；
   - `evaluate_policy` 对 `DEFAULT_POLICY_RULE_ID` 下的事件做每 PID 限流，避免默认阻止/代理下后台进程重试导致日志刷屏。
6. **WFP 交互**：
   - `wfp.rs` 不针对 `DefaultAppPolicy` 生成任何持久/动态 WFP 规则；仅在 `DefaultAppPolicy::Proxy` 指定了显式 `mihomo_target` 时，将该目标纳入 `mihomo.rs` 非 Kill-Switch 普通规则监听器集合（与 `extract_mihomo_rule_bindings` 一致）。

### 3.4 与 DNS / Fake-IP / IPv6 / PID 归属 / `antlane run` 的交互决策矩阵

| 交互场景 | 确定行为 | 设计说明与实现位置 |
|---|---|---|
| **默认 `Block` + Fake-IP 目标（`198.18.0.0/16`）** | **保持阻止（`DEFAULT_BLOCK`）** | 禁止进入 `interceptor.rs`（IPv4 TCP / UDP）中的 Fake-IP 安全兜底分支；同时 `decide_ipv4_dns_53` / `should_block_dot_853` / `should_block_ipv6_dns_53_decision` 对默认 `Block` 非系统进程不放行 53/853 转发或直接按 `DEFAULT_BLOCK` 拦截。 |
| **默认 `Direct` + Fake-IP 目标（`198.18.0.0/16`）** | **保留现有 Fake-IP 安全兜底转发** | 与现行 `interceptor.rs` 一致，防止开启系统透明 Fake-IP DNS 后直连应用拿到 `198.18.x.x` 黑洞连接失败。 |
| **默认 `Proxy` + `DnsProxyScope::ControlledApps`** | **非系统默认代理应用纳入受控 DNS 代理范围** | 在 `ControlledApps` 模式下，命中 `DefaultAppPolicy::Proxy` 的非系统进程，其 53 端口查询通过内置 Mihomo DNS 代理、853 端口遵循 `block_dot_853`，防止 DNS 泄漏与 Fake-IP 失效；内核不可用时因非严格规则 Fail-Open 放行。 |
| **默认 `Proxy` + `block_ipv6_on_proxy == false`** | **允许出站 IPv6 直连，并在界面明确提醒** | 遵循全局 `block_ipv6_on_proxy` 开关放行 IPv6；在配置方案编辑弹窗选中「默认：代理」且全局关闭 IPv6 阻断时展示 `.inline-hint` 提示引导开启。 |
| **默认 `Block` + 无法确定 PID** | **沿用严格归属保护策略 + 记录可观测日志** | `Ambiguous` / `TableQueryFailed` 只要存在严格规则（含显式规则或需受控保护场景）按现行 Guard 丢弃并上报；`NotFound` **不因默认 Block 盲目丢弃未知归属内核/短生命周期包**，沿用 `classify_unresolved_ipv4_tcp_packet` / `should_drop_unknown_pid_ipv4_udp` 现有严格规则判定并记录限流日志。 |
| **默认 `Proxy` + 指定 `mihomo_target` 节点消失** | **允许切换方案并告警，运行时降级至内置自动分流** | 切换校验返回非阻塞 `warnings` 提示指定目标失效；运行时落回 Mihomo 默认自动分流监听器，不静默直连。 |
| **默认 `Block` + 临时 `antlane run` 会话** | **`antlane run` 优先于默认策略，正常放行代理** | `antlane run` 在 `ProcessTreeTracker` 中与显式 `AppRule` 同优先级（第 1 级），即使默认策略为 `Block`，通过 `antlane run` 启动的进程树仍可正常走对应代理通道。 |

---

## 四、模块二：多配置方案体系（`ConfigPreset` & `PresetRegistry`）

### 4.1 数据结构定义

在 `crates/antlane-common/src/config.rs` 中定义固定保留 UUID 与结构体：

```rust
pub const DEFAULT_PRESET_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_6465_6670_7273);
pub const MAX_PRESETS: usize = 32;
pub const MAX_PRESET_NAME_CHARS: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigPreset {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub default_app_policy: DefaultAppPolicy,
    #[serde(default)]
    pub rules: Vec<AppRule>,
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    #[serde(default)]
    pub active_routing_template_id: Option<Uuid>,
    #[serde(default)]
    pub mihomo_mode: MihomoMode,
    /// 记录该方案下各 Mihomo Selector 策略组的完整节点快照，支持同订阅多方案切不同出口
    #[serde(default)]
    pub group_selections: HashMap<String, String>,
    /// 区分是否已完成过运行态策略组完整快照捕获（未初始化的空白/离线迁移方案按 YAML 默认首项还原）
    #[serde(default)]
    pub group_selections_initialized: bool,
    /// 是否授权普通用户模式（USER_PIPE）切换进入该方案（由管理员显式配置；迁移的 Default 默认 true）
    #[serde(default)]
    pub allow_standard_user_switch: bool,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetRegistry {
    pub active_preset_id: Uuid,
    /// 方案域单调递增版本号（每次方案/规则/模式/订阅/选点提交递增，用于乐观并发防冲突）
    #[serde(default = "default_revision_one")]
    pub revision: u64,
    pub presets: Vec<ConfigPreset>,
}
```

> **授权语义明确说明**：管理员为某方案开启 `allow_standard_user_switch = true` 时，即明确授权普通用户切入该方案的**完整规则集与网络策略**（包含解禁或放宽其他方案中设置的 Kill Switch / Block 规则）；若某高敏方案或全局网络锁不允许被普通用户切出，管理员不应授权低限制目标方案的普通用户切换权。同时普通用户切换仍受系统更新通道、WSL 等既有系统保护约束（见 §4.6）。

### 4.2 唯一权威数据源、统一同步提交层、并发控制与紧急解锁

- **唯一权威数据源与物化投影**：
  - **`%ProgramData%\Antlane\presets.json` 为配置方案域的唯一权威数据源**；
  - `%ProgramData%\Antlane\config.json`（`AppConfig` 生效态）、`%ProgramData%\Antlane\mihomo.json`（`MihomoConfig` 生效态）、`profiles.json.active_profile_id` 与 `routing_templates.json.active_template_id` 均为当前激活方案的**物化投影**；
  - **启动校准顺序**：服务启动时先执行崩溃恢复（检查并完成或回滚未决切换事务日志 `pending_preset_switch.journal.json`），再以 `presets.json` 中当前激活方案为权威基准校准投影状态，**不再**沿用旧版启动时由 `profiles.json` 反推覆盖激活订阅的逻辑（修复原 `mihomo.rs:9721` 与权威源的潜在冲突）。
- **统一配置提交层（`sync_active_preset_from_runtime_locked`）**：
  - 不采用在零散 IPC 分支手动拼装回写的方式，而是在引擎与 Mihomo 持久化提交边界设立统一提交函数 `sync_active_preset_from_runtime_locked`，在持锁状态下将当前运行态投影统一回写至 `presets.json` 中的激活方案并递增 `revision`；
  - 覆盖全部变更入口：`SaveRule` / `SaveRuleV2` / `DeleteRule` / `DeleteRuleV2`、`SetDefaultAppPolicy`、`ActivateMihomoProfile`、`AddRemoteMihomoProfile(activate=true)`、`ImportMihomoLocalYaml`、`ImportMihomoShareLinks`、`DeleteMihomoProfile`、`ApplyRoutingTemplate`、`SetMihomoMode`、`SaveMihomoConfig`、`SaveUserMihomoConfig`、`SelectMihomoProxy` 以及紧急解锁。
- **编辑期间自动切换冲突保护（乐观并发控制）**：
  - 为防止用户在 A 方案打开规则/方案编辑器期间，Wi-Fi 自动化或托盘将当前方案切走为 B，导致保存时误写进 B 方案：
  - 方案域写请求（如 `SaveRule*`、`DeleteRule*`、`SavePreset`、`SetDefaultAppPolicy`、`SaveMihomoConfig`、`SaveUserMihomoConfig`）新增可选并发令牌 `{ expected_preset_id: Option<Uuid>, expected_revision: Option<u64> }`；
  - 服务端在持锁校验阶段发现 `expected_preset_id != active_preset_id` 或 `expected_revision != registry.revision` 时，拒绝提交并返回结构化冲突错误（`PRESET_CHANGED_CONFLICT`，含当前激活方案名），由前端提示用户刷新页面后再确认操作。
- **紧急解锁全方案一致性（在线 IPC + 离线命令）**：
  - `AntlaneEngine::emergency_unlock`（在线 IPC）、`AntlaneEngine::disable_all_kill_switches_in_config` 及 `antlane-service unlock-all`（离线恢复）必须执行完全一致的全量解锁语义：
    1. 清除全部 WFP 持久与动态过滤规则；
    2. 遍历 `presets.json` 中**全部配置方案**及当前物化 `config.json`：关闭全部规则的 `kill_switch`、禁用全部 `RuleAction::Block` 规则、将所有 `DefaultAppPolicy::Block` 降级为 `DefaultAppPolicy::Direct`；
    3. 将 `automation.json` 中的 `automation.enabled` 强制置为 `false`（防止重启或 Wi-Fi 变化后自动化重新激活带锁或默认阻止的方案）；
    4. 清理运行态缓存、同步 `ProcessTreeTracker` 并清空 WFP 审计清单，确保服务重启与离线解锁均不会“死灰复燃”。

### 4.3 老版本自动迁移与备份升级

1. **首次升级迁移（`load_or_migrate_presets`）**：
   - 当 `presets.json` 不存在时，构造 `ConfigPreset`：
     - `id = DEFAULT_PRESET_ID`、`name = "Default"`
     - `allow_standard_user_switch = true`
     - `default_app_policy = app_config.default_app_policy.clone()`（默认 `Direct`）
     - `rules = app_config.rules.clone()`
     - `active_profile_id = mihomo_config.active_profile_id`
     - `active_routing_template_id = mihomo_config.active_routing_template_id`
     - `mihomo_mode = mihomo_config.mode`
     - `group_selections` / `group_selections_initialized`：若迁移时核心正在运行且已加载策略组则采集完整快照并置 `true`，否则置空且 `group_selections_initialized = false`。
   - **防损写保护**：严格沿用 `engine.rs` 中 `should_persist_startup_migration` 原则——若启动存在 `config_load_failed` 或 `has_dpapi_decrypt_failure`，仅在内存中构建默认方案，**禁止自动写入 `presets.json` 覆盖磁盘**。
2. **备份与恢复（`crates/antlane-core/src/backup.rs`）**：
   - 将 `CURRENT_BACKUP_SCHEMA_VERSION` 从 `2` 升级为 `3`；
   - `BackupPayload` 新增可选字段 `presets: Option<PresetRegistry>` 与 `automation: Option<AutomationConfig>`；
   - **加密备份（`includes_secrets = true`）**：完整包含 `presets`、`automation`（含 `wifi_rules`）、`profiles`（含 YAML）与 `routing_templates`；导入时执行全量引用校验并事务化恢复。
   - **脱敏备份（`includes_secrets = false`）与跨机导入兼容**：
     - 脱敏导出**不包含**订阅 YAML 与自定义模板，同时**脱敏省略 `automation.wifi_rules`（避免暴露 Wi-Fi SSID 位置隐私）并置 `automation.enabled = false`**，在导出/预览信息中明确返回 `BackupWarning`；
     - 脱敏备份跨机导入时保留本机既有订阅与模板资源：**不因本机缺少备份中方案引用的 `profile_id` / `template_id` 而硬拦截导入**，而是将其降级为 `BackupWarning` 并在方案列表标为「订阅缺失」（待用户重新绑定订阅后才允许切换）；当前激活方案在原引用缺失时沿用本机现有激活订阅，确保跨机恢复可用性。
   - **v1 / v2 旧备份导入**：若备份中不含 `presets`，导入成功后自动将导入的 `app_config` + `mihomo_config` 封装为 `DEFAULT_PRESET_ID`（`"Default"`）方案，自动化置为默认关闭。

### 4.4 引用完整性校验（切换前 & 修改/删除前）

1. **切换配置方案前硬性校验（Fail-Safe）**：
   - 若目标方案 `active_profile_id = Some(pid)`：校验该订阅在 `MihomoProfileRegistry` 中存在，且对应 `profiles/<pid>.yaml` 文件存在且非空；**缺失则直接拒绝切换并返回明确错误信息**（例如：`无法切换到方案「工作」：关联的订阅（ID ...）不存在或订阅文件缺失`）；
   - 若目标方案 `active_routing_template_id = Some(tid)`（且非内置模板）：校验模板存在，缺失则拒绝切换并报错；
   - 若目标方案内**已启用**的 `AppRule` 引用了自定义独立代理（`RuleAction::Proxy { proxy_id }` 且 `proxy_id != BUILTIN_MIHOMO_PROXY_ID`），校验该 `proxy_id` 存在于 `AppConfig.proxies`，缺失则拒绝切换并列出受影响规则名；
   - 若关联订阅存在但某条规则的 `mihomo_target` 或 `group_selections` 中的节点在当前订阅 YAML 中已不存在：**允许切换**，但返回非阻塞警告列表（`warnings`），且含 `kill_switch = true` 的规则继续按既有 `mihomo_direct_blocked_rules` 机制防直连。
2. **资源修改 / 删除前全方案引用检查**：
   - **删除订阅（`DeleteMihomoProfile`）**：若被**非当前激活**的其他配置方案引用，拒绝删除并列出引用该订阅的方案名；若仅被当前激活方案引用，**严格保留现有行为**（`mihomo.rs:15672`）：自动选中剩余列表中的第一条订阅（若无剩余则为 `None`），通过统一提交层同步更新当前方案的 `active_profile_id` 并重置当前方案的 `group_selections`（`group_selections_initialized = false`）；
   - **删除分流模板（`DeleteRoutingTemplate`）**：若被其他方案引用则拦截并提示；若仅被当前方案引用，按现有行为回退并同步至当前方案；
   - **修改与删除独立代理（`SaveProxy` / `SaveProxyV2` / `DeleteProxy`）**：扩展现有规则绑定与管理员提权检查，遍历**所有配置方案**的 `rules`：普通用户无权修改或删除任一方案规则引用的独立代理；管理员删除时只要任一方案存在引用即禁止删除并提示所属方案与规则名；`UserEngineStatus.privileged_proxy_ids` 汇总全方案规则引用集合；
   - **删除配置方案（`DeletePreset`）**：`DEFAULT_PRESET_ID` 禁止删除；当前正在激活的方案禁止直接删除（需先切换其他方案）；若 `automation.wifi_rules` 引用了目标方案，阻止删除并提示先解绑或删除对应自动化规则。

### 4.5 原子切换、崩溃恢复、热切换判定与节点防串用

切换全程严格按 **`rule_mutation_lock` → `mihomo.lock_lifecycle()` → `wfp.lock()`** 顺序持锁执行，防止并发订阅刷新、规则修改或启停撕裂状态：

```text
1. 依次获取锁：rule_mutation_lock → mihomo.lock_lifecycle() → 读取当前全部文件/运行态快照
2. 执行 4.4 引用完整性校验与 4.6 权限校验；不通过直接返回 Err
3. 写入跨文件切换事务日志 `pending_preset_switch.journal.json`（含 from_id、to_id、stage、回滚快照）：
   - 服务启动若检测到残留事务日志，立即按提交阶段执行确定性恢复（未提交预设主文件则回滚至 from_id；已提交则前滚补齐投影文件、Mihomo 与 WFP 状态），完成后清除日志
4. 计算 Mihomo 变更范围并选择更新路径（严禁漏判）：
   - 仅当以下条件**全部同时满足**时，走 Controller API 轻量热切换：
     a) `active_profile_id`、`active_routing_template_id` 未变；
     b) 目标方案计算出的规则监听器绑定、Kill Switch 规则策略、QUIC 监听需求与默认代理监听器需求与当前运行态完全一致；
     c) `mihomo_mode` 未变且 `!alignment_pending`，或 `can_fast_patch_mode_switch(...) == true`；
   - 其余任意情况（含同订阅但规则绑定 / Kill Switch / QUIC / 模式不满足快速条件）一律合并为一次完整的 Mihomo 配置重构与重载
5. 防泄漏预保护与节点完整快照还原（防跨方案串用）：
   - 重载或发布新运行态前，先施加必要的防泄漏预保护（WFP 预置与 `mihomo_direct_blocked_rules` 预标记），避免切换窗口期发生泄漏
   - 若方案涉及内置 Mihomo 运行中：遍历运行时全部 `Selector` 策略组（覆盖 `store-selected: true` / `cache.db` 残留）：
     * 若 `group_selections` 记录了目标节点且仍在 `group.all` → 调用 Controller `PUT /proxies/{group}` 切换至目标节点；
     * 若该策略组未记录（含新建空白方案 / 跨订阅后新增分组）或原节点已消失 → **确定性重置为该策略组在有效 YAML 中的默认首项**（若为 `group_selections_initialized == false` 的首次运行态方案则同时捕获初始快照），并记录非阻塞 `warnings`；
   - 切换后回读校验实际策略组 `now` 选点与预期一致，并刷新 `mihomo_direct_blocked_rules`
6. 提交唯一权威源与投影物化：
   - 原子写入 `presets.json`（标记切换提交点）、更新 `config.json` / `mihomo.json`、`state.config` 与 `ProcessTreeTracker`
   - 清理事务日志 `pending_preset_switch.journal.json`
7. 强制切断存量连接 & 同步 WFP（持 `wfp.lock()`）：
   - **强制执行** `state.clear_caches()`（触发未匹配及规则变更非 SYN 连接 `RESET_STALE_DIRECT`）+ Controller `DELETE /connections`（强制关闭旧长连接，确保即使同订阅切节点也立即生效）；
   - 调用 `sync_wfp` 同步新规则的 WFP Kill Switch 与 Block 锁
8. 若步骤 4–6 发生可捕获异常：按事务快照完整回滚内存、Mihomo、磁盘投影与 WFP，清除日志并返回 Err
9. 返回 `PresetSwitchResult`（含 `active_preset_id`、`warnings`）
```

### 4.6 IPC 协议与 CLI 接口

#### 新增 IPC 数据类型与请求（`crates/antlane-common/src/ipc.rs`）

- **服务端确定切换来源**：客户端调用 `SwitchPreset` 不得传入 `PresetSwitchSource`（如不能伪造 `Automation` 来源），服务端依据请求管道（`CONTROL_PIPE` vs `USER_PIPE`）、CLI/托盘上下文或服务内自动化调度器自行确定来源。
- **新增请求变体与权限矩阵**：

| `IpcRequest` | 参数 / 说明 | `is_standard_user_allowed()` | 权限与校验备注 |
|---|---|---|---|
| `ListPresets` | 无 | **允许（`true`）** | 返回 `PresetRegistrySnapshot`（`active_preset_id`、`revision`、方案摘要、引用有效性、`allow_standard_user_switch`） |
| `SwitchPreset` | `{ preset_id: Uuid }` | **允许（`true`，服务端二次鉴权）** | `is_pid_controlled` 拒绝；普通用户管道必须满足目标方案 `allow_standard_user_switch == true`，且复用系统更新通道/WSL 保护校验 |
| `SavePreset` | `{ preset: ConfigPresetInput, clone_from_id: Option<Uuid>, expected_preset_id: Option<Uuid>, expected_revision: Option<u64> }` | **拒绝（`false`）** | 仅管理员：新建 / 编辑名称、默认策略、关联订阅/模板、`allow_standard_user_switch` |
| `DuplicatePreset` | `{ source_preset_id: Uuid, name: String }` | **拒绝（`false`）** | 仅管理员：完整复制已有方案 |
| `DeletePreset` | `{ preset_id: Uuid }` | **拒绝（`false`）** | 仅管理员：禁止删除 `Default`、当前激活方案及仍被自动化规则引用的方案 |
| `SetDefaultAppPolicy` | `{ policy: DefaultAppPolicy, expected_preset_id: Option<Uuid>, expected_revision: Option<u64> }` | **拒绝（`false`）** | 仅管理员：快捷修改当前激活方案的默认应用策略（带乐观并发令牌） |
| `GetAutomationStatus` | 无 | **允许（`true`）** | 返回 `AutomationStatusSnapshot`（含配置、当前 Wi-Fi 状态与 SSID、最近触发记录） |
| `SaveAutomationConfig` | `{ config: AutomationConfig }` | **拒绝（`false`）** | 仅管理员：保存总开关、回退策略与 Wi-Fi 规则 |
| `RefreshWifiStatus` | 无 | **允许（`true`）** | 立即探测当前 Wi-Fi 接口状态与 SSID |

- **普通用户模式切换安全校验链（`SwitchPreset` on `USER_PIPE`）**：
  1. 拦截 `is_pid_controlled(client_pid)`；
  2. 校验目标方案 `target.allow_standard_user_switch == true`（否则拒绝并提示需要管理员权限或授权）；
  3. 复用 `ensure_profile_change_allowed_for_system_updater`、`ensure_mode_change_allowed_for_system_updater` 及 WSL 保护检查——若管理员启用了受保护的系统更新/WSL 规则且目标方案涉及冲突订阅或模式变更，依然拒绝普通用户切换；
  4. `PresetsPage` 普通用户视图仅在卡片允许切换时启用「启用」按钮，其余明确标示「需管理员权限」。
- `EngineStatus` 与 `UserEngineStatus` 均新增字段：
  - `active_preset_id: Uuid`、`active_preset_name: String`、`presets_revision: u64`
  - `active_default_policy: DefaultAppPolicy`
  - `presets_count: usize`
  - `automation: AutomationRuntimeSummary`（`enabled`、`wlan_state`、`current_ssids`、`last_triggered_rule`、`last_error`）
- `MinimalEngineStatus`（`STATUS_PIPE`，供托盘无特权轻量轮询）同步补充 `active_preset_id`、`active_preset_name`、`presets: Vec<MinimalPresetItem>`（含 `allow_standard_user_switch` 标记），保障托盘菜单实时刷新与权限一致性。

#### CLI 子命令（`crates/antlane-cli/src/args.rs`）

在保留现有 `antlane run` 的同时，新增 `preset` 子命令（通过 `USER_PIPE` / `CONTROL_PIPE` 与服务通信）：
- `antlane preset list`：列出所有配置方案（标记当前激活项、默认策略与规则数）；
- `antlane preset use <名称或UUID>`：切换指定配置方案，输出生效结果与警告信息。

---

## 五、模块三：Wi-Fi 自动化引擎（`AutomationConfig`）

### 5.1 数据结构与存储

存储于 `%ProgramData%\Antlane\automation.json`（原子写入 + ACL 加固）：

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutomationFallback {
    #[default]
    KeepCurrent,
    SwitchToDefault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiAutomationRule {
    pub id: Uuid,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub ssid: String,
    pub target_preset_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub fallback: AutomationFallback,
    #[serde(default)]
    pub wifi_rules: Vec<WifiAutomationRule>,
}
```

运行态摘要（不落盘）：

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WlanProbeState {
    Connected { ssids: Vec<String> },
    Disconnected,
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationRuntimeStatus {
    pub wlan_supported: bool,
    pub wlan_state: Option<WlanProbeState>,
    pub current_ssids: Vec<String>,
    pub current_ssid: Option<String>,
    pub last_matched_rule_id: Option<Uuid>,
    pub last_switched_preset_id: Option<Uuid>,
    pub last_switch_at_ms: Option<u64>,
    pub last_error: Option<String>,
}
```

### 5.2 Windows 原生 Wi-Fi 监听实现（服务态）

- 在 `antlane-core` 新增 `wifi_watcher.rs`（基于 `windows-sys` 的 `Wlanapi`）：
  1. 启动时调用 `WlanOpenHandle`；若目标机器无无线网卡或 `WlanSvc` 未运行，返回 `WlanProbeState::Unavailable`（`wlan_supported = false`）并优雅退化（不报错、不阻塞服务启动）；
  2. 通过 `WlanEnumInterfaces` 遍历**全部无线接口**并调用 `WlanQueryInterface(wlan_intf_opcode_current_connection)` 读取当前已连接的 `dot11Ssid` 集合（UTF-8 解码，去除尾随空字节并去重）；
  3. 注册 `WlanRegisterNotification` 监听 `WLAN_NOTIFICATION_SOURCE_ACM` 下的 `wlan_notification_acm_connection_complete`、`wlan_notification_acm_disconnected`、`wlan_notification_acm_interface_arrival` / `removal`；
  4. **严格区分「确认断开」与「查询不可用」**：仅当至少存在一个可用无线接口且所有接口均返回非连接态时，才判定为 `WlanProbeState::Disconnected`；若遇 `ERROR_ACCESS_DENIED`（Windows 11 24H2+ 位置隐私限制）或瞬时 API 查询失败，一律返回 `WlanProbeState::Unavailable`，向前端状态明确反馈权限引导提示（`wifi_permission_required`），**绝不将其误判为断开并错误触发 `SwitchToDefault`**。

### 5.3 触发状态机：防抖、多网卡、边沿触发与故障边界

1. **1.5 秒防抖**：网络切换或漫游瞬间可能产生多次断开/重连事件，收到变化后防抖 1500ms 再读取稳定的 `WlanProbeState`。
2. **多无线网卡与集合匹配**：
   - 将所有已连接无线接口的 SSID 规范化去重后构成 `BTreeSet<String>`（`Connected { ssids }`）；
   - 按 `wifi_rules` 列表顺序遍历启用的规则，**首条 `rule.ssid` 落入 `ssids` 集合的规则胜出**（若多网卡同时连入多个已配置 SSID，规则排序即优先级）。
3. **边沿触发与即时重评估（含手动覆盖优先）**：
   - 维护运行态 `last_evaluated_ssids: Option<BTreeSet<String>>`、`last_matched_rule_id: Option<Uuid>` 及 `manual_override_active: bool`；
   - **已连接状态下开启自动化 / 新增或修改匹配规则**：在 `SaveAutomationConfig` 提交或服务启动完成崩溃恢复后，立即以当前已知已连接 `ssids` 执行一次**主动重评估**（同时清除受影响规则的旧手动覆盖抑制）；
   - **手动覆盖抑制**：在同一已连接 SSID 集合内（`ssids` 未发生实际变化），若用户通过主界面 / 托盘 / CLI 手动切到了其他配置方案，设置 `manual_override_active = true`，自动化不再强行拉回，直到 `ssids` 集合发生变化或用户重新保存/启用对应规则。
4. **匹配与回退逻辑**：
   - 若为 `WlanProbeState::Unavailable(_)`：**不执行任何切换与回退**，仅更新状态与 `last_error`；
   - 若为 `WlanProbeState::Connected { ssids }` 且命中启用规则 `rule`：
     - 若 `rule.target_preset_id != active_preset_id` 且未被手动覆盖抑制，以内部自动化来源调用 `switch_preset`；
   - 若为 `WlanProbeState::Disconnected` 或当前 `Connected` 未命中任何规则：
     - 仅当此前曾由自动化命中过规则（`last_matched_rule_id.is_some()`）且未被手动覆盖抑制时，若 `fallback == AutomationFallback::SwitchToDefault`，切回 `DEFAULT_PRESET_ID`；若 `fallback == AutomationFallback::KeepCurrent`，保持当前方案不变。
5. **首次自动切换失败不死循环重试**：
   - 若自动切换因目标方案订阅缺失等原因失败，保持当前运行方案不变，将失败原因写入 `AutomationRuntimeStatus.last_error` 与服务日志，并标记当前 `ssids` 已评估过（**禁止定时死循环每秒重试**）；
   - 仅当网络 SSID 集合再次变化、用户修复配置/订阅并保存、或用户在界面点击「刷新 / 重新检测」时触发重新评估。
6. **删除方案与自动化联动**：
   - 删除配置方案前校验 `automation.wifi_rules` 是否引用该方案，若存在引用则阻止删除并提示用户先解绑或删除对应规则。

---

## 六、模块四：UI、交互与系统托盘设计

### 6.1 全局组件库与样式强约束

所有新增及改造页面**必须 100% 使用 Antlane 现有组件与 CSS 变量系统**，严禁照搬外部截图引入自成一派的样式：

- **统一组件引用**（`ui/src/components/ui/index.ts`）：
  `PageHeader`、`Badge`、`Banner`、`Button`、`Modal`、`EmptyState`、`ToggleSwitch`、`SegmentedControl`、`CustomSelect`、`SettingGroup`、`SettingRow`、`HelpTooltip`
- **统一视觉变量**（`ui/src/styles.css`）：
  仅使用 `--accent`（翡翠绿主色）、`--card-bg`、`--pane-bg`、`--shell-bg`、`--border`、`--text`、`--text-secondary`、`--muted`、`--info`/`--warn`/`--danger` 及其 `-soft`/`-border` 变体，确保浅色（`[data-theme="light"]`）与深色（`[data-theme="dark"]`）完美一致。
- **全量国际化**：在 `ui/src/i18n.ts` 中同步补齐 `zh-CN`、`zh-TW`、`en`、`ru` 四国语言词条（托盘文案同步在 `src-tauri/src/tray.rs` 补齐四语）。

### 6.2 侧边栏导航（`ui/src/components/Sidebar.tsx`）

保持 `配置 / 监控 / 系统` 三组 2 字分组标题不变，在 `配置` 分组下统一术语为 3–4 字菜单项（6 项直接展示，无需新增分组、无需滚动）：

```text
  仪表盘

配置
  代理节点      33
  应用规则       5
  分流规则    9079
  订阅管理       1     ← 原「订阅配置」更名
  配置方案       1     ← 新增：显示方案总数
  自动化               ← 新增：不显示状态圆点或徽标（状态已在仪表盘展示，避免侧边栏视觉干扰）

监控
  连接日志
  流量统计
  系统日志

系统
  设置
```

### 6.3 仪表盘布局调整（`ui/src/pages/DashboardPage.tsx`）

- 将原占用整行 ~88px 高度的常驻绿色 `dash-hero` 收纳入 `PageHeader` 右侧 `actions`：
  - **正常态**：`PageHeader` 右侧显示状态胶囊（`● 代理已启用`）+ 启停按钮（`□ 停止` / `▶ 启动`）；
  - **异常态**（服务离线 / 引擎暂停 / WinDivert 驱动降级）：在 `PageHeader` 下方按需展开现有 `Banner` 组件提示原因与恢复操作，平时不占空间。
- 腾出的首屏顶部区域放置与下方 `2×2 Bento` 严格对齐的**首行对称双卡**：

```text
仪表盘                                       [ ● 代理已启用 ]   [ □ 停止 ]
┌───────────────────────────────────┐ ┌───────────────────────────────────┐
│ 🌐 配置方案                       │ │ ((p)) 自动化             [ 开关 ] │
│ ┌───────────────────────────────┐ │ │ ┌───────────────────────────────┐ │
│ │ Default          [默认: 直连] │ │ │ │ Wi-Fi          Office-5G      │ │
│ └───────────────────────────────┘ │ │ └───────────────────────────────┘ │
└───────────────────────────────────┘ └───────────────────────────────────┘
┌───────────────────────────────────┐ ┌───────────────────────────────────┐
│ 🌐 路由与入口                     │ │ 🛡️ 内核与防护          [● 运行中] │
│  代理模式        [规则|全局|直连] │ │  WFP 持久锁                  [48] │
│  当前订阅        xxx · 节点名     │ │  IPv6 泄漏阻断             [已开启]│
│  Mixed 端口 (7890)        [ 开关 ]│ │  DNS 代理                  [关闭] │
└───────────────────────────────────┘ └───────────────────────────────────┘
┌───────────────────────────────────┐ ┌───────────────────────────────────┐
│ 📈 实时状态        [运行 3小时41分]│ │ 🌐 出口与 AI 探测         [👁] [↻]│
│  [ 已代理连接 3024 ] [ 追踪应用 ] │ │  79.176.*.*             [低风险·0]│
│  [       实时流量折线图         ] │ │  ChatGPT ✓ | Claude ✓ | Gemini ✓│
│  ↑ 95.6 KB/s · ↓ 17.0 KB/s        │ ├───────────┬───────────┬───────────┤
│                         内存 64MB │ │ 33 代理 + │ 5 规则 +  │ 1 订阅 +  │
└───────────────────────────────────┘ └───────────┴───────────┴───────────┘
```

- **首行左卡（配置方案）**：标题 `配置方案`（图标 + 标题，与下方卡片风格完全一致）；内容复用 `.dash-pill-row`，左侧显示当前方案名，右侧使用 `Badge` 显示默认策略（`默认: 直连` 绿 / `默认: 代理` 蓝 / `默认: 阻止` 红）；不重复展示规则条数，不加“点击管理”文字，整卡可点击跳转「配置方案」页。
- **首行右卡（自动化）**：标题 `自动化`，右上角放 `ToggleSwitch`（点击阻止冒泡，原地开关自动化）；内容复用 `.dash-pill-row`，左侧显示 `Wi-Fi`，右侧显示当前状态（未开启显示 `已关闭`，已开启显示当前 SSID 或 `未连接`）；整卡可点击跳转「自动化」页。
- **既有卡片微调**：`路由与入口` 中「当前配置」改称 **`当前订阅`**；右下角三联指标卡第三格「配置」改称 **`订阅`**。

### 6.4 配置方案页（新建 `ui/src/pages/PresetsPage.tsx`）

风格直接沿用 `ProfilesPage.tsx` 的 `.profile-card` 卡片体系：
- **页头**：`PageHeader`（标题 `配置方案` + 右侧 `Button variant="primary"` `+ 新建方案`）。
- **方案卡片列表**（当前激活方案使用 `.profile-card.is-active` 主题色高亮边框）：
  - **头部**：方案名称 + `Badge`（`已启用` 绿、`内置` 灰、`默认: 直连 / 代理 / 阻止` 彩色标签）；未激活卡片右侧放置 `Button variant="primary" size="sm"`「启用」按钮；
  - **元信息行**：
    - `X 条规则`
    - `订阅：<订阅名>`（若引用缺失则以 `Badge tone="danger"` 标明 `订阅缺失`，阻止启用并提示）
    - `模式：规则 / 全局 / 直连`
    - 若存在已记录的策略组选点，显示摘要如 `已记录 N 个节点选择`
  - **底部操作栏**：标准 `Button size="sm"`：`编辑`、`复制`、`删除`（`Default` 与当前激活方案禁用删除按钮，被自动化引用时二次确认提示）。
- **新建 / 编辑弹窗（`Modal` + `.form-grid`）**：
  - `方案名称`（文本输入框）
  - **默认应用策略**：`SegmentedControl`（`直连` / `代理` / `阻止`）
    - 当选择 `代理` 时：展开可选「代理线路」`CustomSelect`（默认 `自动（跟随当前分流）` 或指定策略组/节点）+「允许 QUIC」开关；若全局 `block_ipv6_on_proxy == false`，附带 `.inline-hint` 提示引导开启全局 IPv6 泄漏阻断；
    - 当选择 `代理` 或 `阻止` 时：下方展示明确提示框（`.inline-hint`），告知用户：**默认策略仅作用于非系统应用，Windows 系统组件与局域网通信会自动直连豁免（如需管控特定系统工具，请单独添加应用规则）**；
  - `关联订阅`：`CustomSelect`（可选已有订阅或无订阅）
  - `分流模板`：`CustomSelect`
  - `代理模式`：`SegmentedControl`（`规则` / `全局` / `直连`）
  - `允许普通用户模式切换`：`ToggleSwitch`（附明确安全提示：开启后普通用户可切换至此方案并应用其全部规则策略）
  - **仅新建时**：`创建方式`（空白方案 / 从现有方案复制规则与节点选择）。
- **普通用户模式可用性**：普通用户模式下可浏览卡片，且仅对管理员已授权（`allow_standard_user_switch == true`）且未触犯系统保护规则的方案启用「启用」按钮；未授权方案及「新建 / 编辑 / 复制 / 删除」按钮置灰并提示需要管理员权限。

### 6.5 自动化页（新建 `ui/src/pages/AutomationPage.tsx`）

风格沿用 `SettingsPage.tsx`（`SettingGroup` / `SettingRow`）+ `RulesPage.tsx`（规则表与编辑弹窗）：
- **页头**：`PageHeader`（标题 `自动化` + 右侧 `Button variant="primary"` `+ 添加规则`）。
- **通用控制区（`SettingGroup`）**：
  - `启用 Wi-Fi 自动切换`（`ToggleSwitch`）；
  - `当前网络状态`：展示当前已连接 Wi-Fi SSID（或 `有线网络 / 未连接 Wi-Fi` / `未检测到无线网卡` / 位置权限提示）+ `刷新` `Button size="sm"`；
  - `离开已配置 Wi-Fi 时`：`SegmentedControl`（`保持当前方案` / `切回 Default`）。
- **Wi-Fi 触发规则列表**：
  - 列/字段：`启用开关`、`Wi-Fi 名称（SSID）`（当前已连接 SSID 高亮 `已连接` 徽标）、`目标配置方案`（关联缺失时标红告警）、`操作（编辑 / 删除）`；
  - 无规则时渲染全局 `EmptyState` 组件与引导按钮。
- **添加 / 编辑规则弹窗（`Modal`）**：
  - `Wi-Fi 名称（SSID）`输入框 + 若当前已连 Wi-Fi 则在右侧提供快捷按钮「填入当前 Wi-Fi（`<SSID>`）」；
  - `目标配置方案` `CustomSelect`；
  - `启用该规则` `ToggleSwitch`。

### 6.6 系统托盘右键菜单（`src-tauri/src/tray.rs`）

- **菜单结构位置**：在托盘右键菜单中，紧挨「内核模式」子菜单**上方**新增 **「配置方案」子菜单**：
  ```text
  显示主窗口
  ---
  ☑ 代理引擎
  配置方案  ▶    [ ✓ Default / 工作 / Claude 美区 ... ]
  内核模式  ▶    [ 规则 / 全局 / 直连 ]
  Mixed 端口 (7897)
  ---
  打开代理节点
  打开连接日志
  ---
  退出 Antlane
  ```
- **交互与权限**：
  - 托盘子菜单内每个方案使用 `CheckMenuItem` 展示，当前激活方案打勾；
  - 管理员模式可切换全部方案；普通用户模式下仅允许切换到 `allow_standard_user_switch == true` 的方案（未授权项禁用或提示需要管理员权限），底层均通过 `SwitchPreset`（`USER_PIPE` / `CONTROL_PIPE`）执行并由服务端二次鉴权；
  - 若因订阅缺失、权限不足或并发冲突失败，通过托盘状态同步与系统通知/主界面提示错误，菜单勾选保持原激活方案不变；
  - 切换成功后：立即更新托盘 Tooltip（展示当前方案名，如 `Antlane - 运行中 (Default · 规则模式)`）、刷新菜单勾选状态、并 emit 事件通知已打开的主界面即刻刷新。

---

## 七、分阶段实施路线图与回归验收清单

> **前置门禁**：设计规格已按审查意见修订定稿（§3.4、§4.1–§4.6、§5.2–§5.3）；代码实施严格按以下阶段推进，不得跳过权威源与跨文件事务设计。

### 阶段 1：后端基石（`antlane-common`、`antlane-core`、`antlane-service`、`antlane-cli`）

1. 在 `antlane-common` 定义 `DefaultAppPolicy`、`ConfigPreset`（含 `allow_standard_user_switch`、`group_selections_initialized`）、`PresetRegistry`（含 `revision`）、`AutomationConfig`、`WlanProbeState` 及相关常量、IPC 请求/响应与权限矩阵。
2. 在 `antlane-core/src/process_tree.rs` 与 `interceptor.rs` 实现 `is_windows_system_process`（缓存至 `ProcessRecord`）、`DefaultAppPolicy` 三条路径（TCP/UDP/IPv6 + 三级分级降级 + §3.4 交互矩阵 + 流量统计归类 + 事件限流）。
3. 在 `antlane-core` 新增 `presets.rs`（`presets.json` 作为唯一权威源、跨文件切换事务日志 `pending_preset_switch.journal.json` 与启动崩溃恢复、老版本迁移至 `Default`、统一配置提交层 `sync_active_preset_from_runtime_locked`、乐观并发令牌校验、在线/离线全方案紧急解锁、严格热切换判定与完整策略组快照防串用还原、引用完整性校验）并升级 `backup.rs` 至 `schema_version = 3`（含脱敏导出省略 SSID/YAML 与跨机导入兼容）。
4. 在 `antlane-service` 接入 IPC 处理与服务端 `PresetSwitchSource` 判定，并在 `antlane-cli` 实现 `antlane preset list / use`。

### 阶段 2：Wi-Fi 自动化引擎

1. 在 `antlane-core` 实现 `wifi_watcher.rs`（Windows Native Wi-Fi API 多网卡遍历、`Connected` / `Disconnected` / `Unavailable` 三态区分与位置权限反馈）与自动化状态机（1.5s 防抖、多网卡集合优先匹配、边沿触发 + 配置更新主动重评估、手动覆盖抑制、首次切换失败不死循环重试）。
2. 在 `antlane-service` 挂载后台事件循环（启动崩溃恢复完成后执行初始评估）与 IPC 接口。

### 阶段 3：前端 UI 与系统托盘

1. 升级 `ui/src/types.ts`、`ui/src/api.ts`、`ui/src/i18n.ts`（4 国语言全覆盖，包含术语统一及乐观并发冲突提示）。
2. 改造 `Sidebar.tsx`（6 项 3–4 字统一，自动化无圆点）与 `DashboardPage.tsx`（顶栏状态与开关、按需 `Banner`、首行对称双卡、术语统一）。
3. 实现 `PresetsPage.tsx`（含默认代理全局 IPv6 提示、`allow_standard_user_switch` 开关与普通用户权限区分）与 `AutomationPage.tsx`（100% 复用全局组件库与 CSS 变量，兼容浅/深双主题）。
4. 改造 `src-tauri/src/tray.rs` 增加「配置方案」右键勾选子菜单（对齐普通用户授权显示）并更新 Tooltip 与事件同步。

### 核心回归验收清单（必测）

- [ ] **普通用户切换与管理员权限边界**：普通用户切换未授权方案或涉及系统更新通道/WSL 保护的方案被拒绝；切换已授权方案成功；受控子进程（`is_pid_controlled`）调用 `SwitchPreset` 被拒绝；普通用户无法修改/删除任一方案规则引用的独立代理。
- [ ] **同订阅不同策略方案互切**：同一订阅下，不同 Kill Switch / QUIC / 默认策略方案互切能正确触发或复用 Mihomo 重载与 WFP 同步，不误走轻量热切换导致漏保护。
- [ ] **不完整节点选择方案反复切换防串用**：在「工作（AI→US, 默认→JP）」与「娱乐（默认→HK）」间反复切换，及新建空白方案切入时，未记录策略组确定性还原 YAML 默认首项，不残留上一方案选点，且旧长连接被强制关闭。
- [ ] **切换中途写盘失败与崩溃恢复**：模拟切换流程中 `presets.json` / `config.json` / `mihomo.json` / Mihomo 重载失败及中途终止服务，重启后由事务日志确定性回滚或前滚恢复至 `presets.json` 权威源一致状态。
- [ ] **紧急解锁后重启服务与重连 Wi-Fi**：触发 `emergency_unlock` 与离线 `unlock-all` 后，所有方案 Kill Switch 与 Block（含 `DefaultAppPolicy::Block`）均解除且自动化已关闭，重启服务或重新连接 Wi-Fi 后不再恢复锁定。
- [ ] **编辑规则期间自动化切换冲突拦截**：打开规则/方案编辑弹窗后由自动化或托盘切换方案，携带过期 `expected_preset_id` / `expected_revision` 提交被服务端拒绝（`PRESET_CHANGED_CONFLICT`），不误写入错误方案。
- [ ] **Wi-Fi 状态机异常边界**：`ERROR_ACCESS_DENIED` 位置权限异常与无网卡返回 `Unavailable` 不误触发 `SwitchToDefault`；多无线网卡同时连接按规则序命中；已连 Wi-Fi 时开启/编辑规则即时重评估；快速断连防抖；首次切换失败记录错误且不死循环重试。
- [ ] **v3 脱敏备份跨机导入与 v1/v2 升级**：v3 脱敏备份不含 YAML 与 Wi-Fi SSID 规则，跨机导入本机缺对应订阅时降级告警而不硬失败；v1/v2 旧备份导入自动迁入 `Default` 方案。
- [ ] **默认策略交叉矩阵与前端全量验证**：默认 `Block` + Fake-IP 不被兜底放行；默认 `Proxy` + `ControlledApps` DNS 正常代理；默认 `Proxy` + `block_ipv6_on_proxy=false` 允许 IPv6；默认 `Block` 下 `antlane run` 正常代理；通过 `cargo test`、`npm run build`、`cargo check` / `tauri build` 全量构建与浅/深双主题界面实测。
