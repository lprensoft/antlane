# 默认应用策略、多配置方案与 Wi-Fi 自动化设计规格书

- **所属分支**：`feat/presets-automation`
- **基线版本**：`main`（`36cf3d6` / `v0.9.0-beta.1`）
- **涉及范围**：`antlane-common`、`antlane-core`、`antlane-service`、`antlane-cli`、`src-tauri`、`ui`
- **文档状态**：已通过五轮设计审查并补齐全部实施细节约束，可直接进入阶段 1 编码实施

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
| **配置归属边界** | **全局共享** vs **方案独立** | **全局共享**：订阅库、分流模板库、独立代理池（DPAPI）、内核路径/日志级别/测速参数、`engine_enabled`、`dns`、`mixed_port`、`wsl_proxy`、`system_updater`、`direct_bypass`、`block_ipv6_on_proxy`、`scan_app_dir_for_kill_switch`。<br>**方案独立**：`default_app_policy`、`rules`、`active_profile_id`、`active_routing_template_id`、`mihomo_mode`、`group_selections`、`group_selections_state`、`allow_standard_user_switch`。 |
| **同订阅切不同出口节点** | **三态快照 + 4 级还原 + 严格保护评估** | 区分 `Snapshot` / `FreshBlank` / `LegacyMigratedPendingCapture`（无损保留老版本首次离线迁移的 `cache.db` 选点）；还原覆盖静态组、动态 Provider 与内置 `GLOBAL`；切换时强制清理存量连接。 |
| **默认策略的系统保护** | **基于系统目录与身份自动判定（仅管控非系统应用）** | 通过 `%SystemRoot%\`、Windows Defender 目录、`PID <= 4`、自身/内置内核进程及无法读取路径的 PPL 系统进程自动豁免直连，零进程名白名单维护成本；页面明确告知用户；Store/MSIX（`WindowsApps`）等用户应用正常受控；显式 `AppRule` 始终优先。 |
| **默认策略=`Proxy` 异常降级** | **按故障域三级分类处理** | 内核不可用/`probe_health` 失败时 **Fail-Open 回退直连**；指定 `mihomo_target` 监听器缺失时降级内置自动分流并告警；远端节点故障交由 Mihomo 内部策略组处理（已配置 Kill Switch 的显式规则仍严格断网保护）。 |
| **老版本迁移与事务恢复** | **唯一权威源 + 提交事实判定 + 三类编辑协议 + 备份 v3** | `presets.json` 为方案域唯一权威源；切换事务以权威源 `(active_preset_id, revision)` 判定提交事实并阻止并发覆盖未决恢复；普通编辑分为「纯方案字段 / 新增并激活 / 删除或混合修改」三类提交协议；紧急解锁按「写入持久化标记→清理 WFP→全量写盘→清标记」执行并与服务卸载解耦；`backup.rs` 升至 v3。 |
| **权限边界** | **编辑与自动化限管理员；方案切换需管理员显式授权** | `allow_standard_user_switch` 默认 `false`（含迁移 `Default` 与新建方案），管理员显式开启后才允许普通用户切换；`SwitchPreset` 采用「静态配置预检 + 动态 Provider 选点二次鉴权」两阶段校验（覆盖订阅、模板、模式、全量策略组选点及 WSL 保护）；独立代理全方案引用解析复用统一 helper；`is_pid_controlled` 仍严格拒绝。 |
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GroupSelectionsState {
    /// 新建空白方案：尚未采集运行态快照，首次激活按 4 级优先级确定性还原，禁止继承旧 cache.db 残留
    #[default]
    FreshBlank,
    /// 老版本离线升级迁移：首次 Mihomo 启动时保留并捕获用户既有 cache.db 选点，随后转为 Snapshot
    LegacyMigratedPendingCapture,
    /// 已采集完整 Selector 策略组快照
    Snapshot,
}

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
    /// 区分新建空白、老版本离线待捕获与已完整快照三类初始化状态
    #[serde(default)]
    pub group_selections_state: GroupSelectionsState,
    /// 是否授权普通用户模式（USER_PIPE）切换进入该方案（默认 false，必须由管理员显式开启授权）
    #[serde(default)]
    pub allow_standard_user_switch: bool,
    /// 当 Mihomo 关闭态切换或动态 Provider 尚空时延迟应用选点，记录待应用选点列表及调用者权限上下文以便后续重鉴权
    #[serde(default)]
    pub pending_selection_caller_elevated: Option<bool>,
    #[serde(default)]
    pub pending_unverified_groups: Vec<String>,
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

> **延迟鉴权临时状态失效边界**：`pending_selection_caller_elevated` 与 `pending_unverified_groups` 属于特定切换操作产生的临时授权状态，必须严格遵守以下 5 条生命周期规则：
> 1. **重新切换覆盖**：再次切换到该方案或切换至其他方案时，新操作上下文直接覆盖旧授权上下文；
> 2. **验证完成清除**：待处理选点全部完成重鉴权并应用（或被拒绝清理）后，立即将 `pending_selection_caller_elevated = None` 且清空 `pending_unverified_groups`；
> 3. **复制与导入剥离**：执行 `DuplicatePreset` / `SavePreset(clone_from_id)` 复制方案时，**仅清除新创建副本**的 `pending_selection_caller_elevated` 与 `pending_unverified_groups`（原有方案的待处理任务保持不变）；执行（v3）备份导入恢复 `presets` 时，清除**所有导入方案**的上述临时授权状态，严禁把未完成的管理员临时操作状态带入新副本或新环境；
> 4. **方案/订阅变更作废**：目标方案的规则、订阅、分流模板或节点选点被后续编辑修改后，旧的延迟恢复任务自动作废，不得继续沿用旧上下文应用；
> 5. **缺失上下文保守降级**：若 `pending_unverified_groups` 非空但 `pending_selection_caller_elevated == None`，一律按**非提权（`false`，普通用户）**权限执行保护校验。

> **授权语义明确说明**：所有方案（包含首次升级迁移的 `Default` 与新建方案）`allow_standard_user_switch` **默认均为 `false`**。只有当管理员为某方案显式开启 `allow_standard_user_switch = true` 时，才明确授权普通用户切入该方案的**完整规则集与网络策略**（包含解禁或放宽其他方案中设置的 Kill Switch / Block 规则）；若某高敏方案或全局网络锁不允许被普通用户切出，管理员不应授权低限制目标方案的普通用户切换权。同时普通用户切换仍受系统更新通道（含订阅、模板、模式与策略组选点）及 WSL 等既有系统保护约束（见 §4.6）。

### 4.2 唯一权威数据源、权威源优先提交协议、并发控制与紧急解锁

- **唯一权威数据源与物化投影**：
  - **`%ProgramData%\Antlane\presets.json` 为配置方案域的唯一权威数据源**；
  - `%ProgramData%\Antlane\config.json`（`AppConfig` 生效态）、`%ProgramData%\Antlane\mihomo.json`（`MihomoConfig` 生效态）、`profiles.json.active_profile_id` 与 `routing_templates.json.active_template_id` 均为当前激活方案的**物化投影**；
  - **启动校准顺序**：服务启动时按以下严格优先级恢复：
  1. 最高优先级检查 `pending_emergency_unlock.marker`（如有则续跑紧急解锁全量清理并作废冲突日志）；
  2. 检查残留 `pending_preset_switch.journal.json`（按权威源 `presets.json` 的 `(active_preset_id, revision)` 判定提交事实并回滚/前滚，见 §4.5）；
  3. 再以 `presets.json` 中当前激活方案为权威基准校准各投影文件与内存注册表（`config.json`、`mihomo.json`、`profiles.json`、`routing_templates.json`、`MihomoProfileRegistry`、`RoutingTemplateRegistry`），**不再**沿用旧版启动时由 `profiles.json` 反推覆盖激活订阅的逻辑（修复原 `mihomo.rs:9721` 与权威源的潜在冲突）。
- **统一配置提交层——三类差异化提交协议**：
  因为新增订阅/模板涉及外部 YAML 实体与索引（`presets.json` 仅存 UUID），不能统一套用“先写 `presets.json`”从而避免悬空 UUID，所有普通编辑按操作类型分为三类提交协议（均在 `rule_mutation_lock` / `mihomo.lock_lifecycle()` 串行锁与乐观并发校验下执行）：

  | 操作类型 | 涵盖入口 | 确定性提交协议 |
  |---|---|---|
  | **类 A：纯方案字段修改** | `SaveRule*`、`DeleteRule*`、`SetDefaultAppPolicy`、`SetMihomoMode`、`SelectMihomoProxy`、`SavePreset` 元信息、`ActivateMihomoProfile`（已有订阅）、`ApplyRoutingTemplate`（已有模板） | **权威源优先**：先原子写 `presets.json`（`revision + 1`）；若此步失败直接中止。权威源提交成功后，再写投影文件（`config.json` / `mihomo.json` / `profiles.json` / `routing_templates.json`）并更新运行态/WFP；若投影或运行态失败返回 `persisted: true, apply_error: Some(...)`，重启按 `presets.json` 自动修复投影。 |
  | **类 B：新增资源实体并激活（含隐式首订阅激活）** | `AddRemoteMihomoProfile`（含 `activate=true` 及 `reg.active_profile_id.is_none()` 时 `activate=false` 的隐式首次激活，`mihomo.rs:15205`）、`ImportMihomoLocalYaml`、`ImportMihomoShareLinks`、保存并应用新分流模板 | **资源实体优先**：先持久化完整资源实体（`<id>.yaml` 与注册表元信息，保持旧激活 ID 不变）→ 再提交权威源 `presets.json` 指向新 UUID（`revision + 1`）→ 再更新投影激活 ID 并重载 Mihomo；若 `presets.json` 写入失败，立即回滚清理刚写入的未引用资源实体，确保权威源绝不指向不存在的订阅/模板。 |
  | **类 C：删除资源或混合全局+方案字段修改** | `DeleteMihomoProfile`、`DeleteRoutingTemplate`、`SaveMihomoConfig`、`SaveUserMihomoConfig` | **可恢复跨文件顺序**：删除订阅/模板时，先提交权威源 `presets.json`（切至回退订阅或 `None`）及注册表索引，确认成功后再删除底层 `<id>.yaml`（即使 YAML 删除失败也仅产生孤立文件，不破坏权威源引用）；**混合修改全局字段与方案字段时**（如 `SaveUserMihomoConfig` 同时改 `mode` 与 `mixed_port`），先写入全局投影（`mihomo.json`）并做必要回滚，再提交 `presets.json`，任一步失败时通过结构化结果明确告知用户各字段持久化状态并提示重试未落盘的全局字段（不依赖重启恢复全局字段）。 |

- **编辑期间自动切换冲突保护（乐观并发控制）**：
  - 为防止用户在 A 方案打开规则、方案、代理节点（如 `MihomoProxiesPanel.tsx`）、订阅管理或分流模板页面期间，Wi-Fi 自动化或托盘将当前方案切走为 B，导致提交时误修改 B 方案：
  - **强制携带范围**：新版前端（`ui/`）在所有面向当前激活方案内容的写请求中**必须携带** `expected_preset_id` 与 `expected_revision`——涵盖 `SaveRule*`、`DeleteRule*`、`SetDefaultAppPolicy`、`SavePreset`、`SaveMihomoConfig`、`SaveUserMihomoConfig`，以及直接修改当前激活方案状态的 **`SelectMihomoProxy`、`SetMihomoMode`、`ActivateMihomoProfile`、`ApplyRoutingTemplate`**（IPC 字段类型为 `Option<...>` 仅用于向后兼容旧版 CLI/外部客户端）；
  - **显式目标 UUID 例外**：`SwitchPreset { preset_id }`、`DuplicatePreset { source_preset_id, name }` 与 `DeletePreset { preset_id }` 显式按目标方案 UUID 执行，允许基于最新状态直接生效，无需绑定旧激活修订号；
  - 服务端在持锁校验阶段发现 `expected_preset_id != active_preset_id` 或 `expected_revision != registry.revision` 时，拒绝提交并返回结构化冲突错误（`PRESET_CHANGED_CONFLICT`，含当前激活方案名），由前端提示用户刷新页面后再确认操作。
- **紧急解锁持久化标记生命周期、备份恢复衔接、WFP 会话释放与卸载解耦**：
  - **持久化标记 `%ProgramData%\Antlane\pending_emergency_unlock.marker`**（原子写入 + ACL 加固），并与现有备份导入恢复日志（`pending-backup-import.json` 与 `pending-backup-import-mihomo.json`，`engine.rs:6362–6363`）安全衔接，**严禁直接删除未决备份导入日志**以免损坏半导入的订阅/模板/Mihomo 状态：
    ```text
    1. 原子写入 pending_emergency_unlock.marker（持久化紧急解锁意图）
    2. 在线路径（持 rule_mutation_lock → wfp.lock()）：先释放引擎持有的动态 WFP 会话（`*wfp_guard = None`，避免动态会话归属冲突，对齐 engine.rs:4138 / wfp.rs:746）并禁止后台任务在解锁完成前重同步旧 WFP 策略；随后立即执行 WfpManager::unlock_all_persistent() 解除 BFE 阻断
    3. 事务协调：
       - 对残留的 pending_preset_switch.journal.json：直接作废/清除（由后续全方案解锁覆盖）
       - 对残留的 pending-backup-import.json / pending-backup-import-mihomo.json：执行既有备份导入一致性恢复以保全订阅、模板与 Mihomo 配置完整，**但恢复期间禁止重新施加任何 WFP 网络锁**
    4. 对恢复后的完整配置执行全方案解锁：原子更新 presets.json（全方案关闭 kill_switch、禁用全部 RuleAction::Block、将 DefaultAppPolicy::Block 降级为 Direct，并递增 revision）、物化 config.json，以及强制置 automation.json 中 automation.enabled = false
    5. 验证持久化并刷新运行态 ProcessTreeTracker / 内存缓存 / WFP 审计清单
    6. 全部成功后清除 pending_emergency_unlock.marker
    ```
  - **崩溃与写盘失败恢复**：若步骤 2–5 发生异常或写盘失败，**保留 `pending_emergency_unlock.marker`** 并向上返回明确错误；下次服务启动（无论是否曾执行离线 `unlock-all`）在最高优先级检测到该标记后自动续跑步骤 2–6，既解除全部网络锁又完整保全用户备份导入恢复能力。
  - **服务卸载与紧急解锁解耦**：`uninstall_windows_service`（`crates/antlane-service/src/main.rs:1851`）在卸载服务时**仅执行 WFP 过滤规则清理与停止服务（不修改用户保存的 `presets.json` / `automation.json` 规则策略）**，避免重装或升级卸载服务时永久破坏用户原有的多方案与自动化配置。

### 4.3 老版本自动迁移与备份升级

1. **首次升级迁移（`load_or_migrate_presets`）**：
   - 当 `presets.json` 不存在时，构造 `ConfigPreset`：
     - `id = DEFAULT_PRESET_ID`、`name = "Default"`
     - `allow_standard_user_switch = false`（遵循默认不授权、由管理员显式开启原则）
     - `default_app_policy = app_config.default_app_policy.clone()`（默认 `Direct`）
     - `rules = app_config.rules.clone()`
     - `active_profile_id = mihomo_config.active_profile_id`
     - `active_routing_template_id = mihomo_config.active_routing_template_id`
     - `mihomo_mode = mihomo_config.mode`
     - `group_selections` / `group_selections_state`：若迁移时核心正在运行且已加载策略组则采集完整快照并置 `GroupSelectionsState::Snapshot`；若迁移时核心未运行则置空并置 `GroupSelectionsState::LegacyMigratedPendingCapture`（待首次启动保留并捕获 `cache.db` 选点，避免丢失老版本既有出口选择）。
   - **防损写保护**：严格沿用 `engine.rs` 中 `should_persist_startup_migration` 原则——若启动存在 `config_load_failed` 或 `has_dpapi_decrypt_failure`，仅在内存中构建默认方案，**禁止自动写入 `presets.json` 覆盖磁盘**。
2. **备份与恢复（`crates/antlane-core/src/backup.rs`）**：
   - 将 `CURRENT_BACKUP_SCHEMA_VERSION` 从 `2` 升级为 `3`；
   - `BackupPayload` 新增可选字段 `presets: Option<PresetRegistry>` 与 `automation: Option<AutomationConfig>`；
   - **加密备份（`includes_secrets = true`）**：完整包含 `presets`、`automation`（含 `wifi_rules`）、`profiles`（含 YAML）与 `routing_templates`；导入时执行全量引用校验并事务化恢复，同时强制剥离所有方案中的 `pending_selection_caller_elevated` / `pending_unverified_groups` 临时状态。
   - **脱敏备份（`includes_secrets = false`）与跨机导入兼容**：
     - 脱敏导出**不包含**订阅 YAML 与自定义模板，同时**脱敏省略 `automation.wifi_rules`（避免暴露 Wi-Fi SSID 位置隐私）并置 `automation.enabled = false`**，在导出/预览信息中明确返回 `BackupWarning`；
     - 脱敏备份跨机导入时保留本机既有订阅与模板资源：**不因本机缺少备份中方案引用的 `profile_id` / `template_id` 而硬拦截导入**，而是将其降级为 `BackupWarning` 并在方案列表标为「订阅缺失」（待用户重新绑定订阅后才允许切换）；当前激活方案在原引用缺失时沿用本机现有激活订阅，确保跨机恢复可用性。
   - **v1 / v2 旧备份导入**：若备份中不含 `presets`，导入成功后自动将导入的 `app_config` + `mihomo_config` 封装为 `DEFAULT_PRESET_ID`（`"Default"`）方案，自动化置为默认关闭。

### 4.4 引用完整性校验与统一独立代理引用解析

抽取并复用统一的独立代理引用解析函数 **`collect_custom_proxy_references`**（对齐 `engine.rs:5583` `collect_privileged_proxy_ids` 与 `engine.rs:3816–3844` 规范化存储格式），同时识别以下全部来源：
- 旧格式 `RuleAction::Proxy { proxy_id }`（`proxy_id != BUILTIN_MIHOMO_PROXY_ID`）；
- 规范化新格式 `AppRule.mihomo_target`（通过 `parse_custom_proxy_mihomo_name` 解析 `antlane-custom-<32-hex>`）；
- `DefaultAppPolicy::Proxy { mihomo_target }`（若目标指向独立代理，同样经 `parse_custom_proxy_mihomo_name` 解析）；
- 全局 `system_updater` 与 `default_proxy_id` 引用；
- 覆盖 `PresetRegistry` 中**全部激活与非激活方案**。

**切换校验、代理修改权限、代理删除检查、以及 v3 备份恢复四处均共享该解析函数**：

1. **切换配置方案前硬性校验（Fail-Safe）**：
   - 若目标方案 `active_profile_id = Some(pid)`：校验该订阅在 `MihomoProfileRegistry` 中存在，且对应 `profiles/<pid>.yaml` 文件存在且非空；**缺失则直接拒绝切换并返回明确错误信息**（例如：`无法切换到方案「工作」：关联的订阅（ID ...）不存在或订阅文件缺失`）；
   - 若目标方案 `active_routing_template_id = Some(tid)`（且非内置模板）：校验模板存在，缺失则拒绝切换并报错；
   - 通过 `collect_custom_proxy_references` 检查目标方案内**已启用**的规则（及 `DefaultAppPolicy::Proxy`）引用的所有独立代理 ID，若任一 `proxy_id` 不存在于 `AppConfig.proxies`，**拒绝切换并列出受影响规则名或默认策略**；
   - 若关联订阅存在但某条规则的 `mihomo_target`（非独立代理）或 `group_selections` 中的节点在当前订阅 YAML 中已不存在：**允许切换**，但返回非阻塞警告列表（`warnings`），且含 `kill_switch = true` 的规则继续按既有 `mihomo_direct_blocked_rules` 机制防直连。
2. **资源修改 / 删除前全方案引用检查**：
   - **删除订阅（`DeleteMihomoProfile`）**：若被**非当前激活**的其他配置方案引用，拒绝删除并列出引用该订阅的方案名；若仅被当前激活方案引用，**严格保留现有行为**（`mihomo.rs:15672`）：自动选中剩余列表中的第一条订阅（若无剩余则为 `None`），通过权威源优先提交层同步更新当前方案的 `active_profile_id` 并重置当前方案的 `group_selections`（`group_selections_state = GroupSelectionsState::FreshBlank`）；
   - **删除分流模板（`DeleteRoutingTemplate`）**：若被其他方案引用则拦截并提示；若仅被当前方案引用，按现有行为回退并同步至当前方案；
   - **修改与删除独立代理（`SaveProxy` / `SaveProxyV2` / `DeleteProxy`）**：通过 `collect_custom_proxy_references` 汇总**所有配置方案**的引用（同时识别旧 `proxy_id` 与规范化 `mihomo_target`）：普通用户无权修改或删除任一方案引用（含已禁用规则或非激活方案）的独立代理；管理员删除时只要任一方案存在引用即禁止删除并提示所属方案与规则名；`UserEngineStatus.privileged_proxy_ids` 汇总全方案引用集合；
   - **删除配置方案（`DeletePreset`）**：`DEFAULT_PRESET_ID` 禁止删除；当前正在激活的方案禁止直接删除（需先切换其他方案）；若 `automation.wifi_rules` 引用了目标方案，阻止删除并提示先解绑或删除对应自动化规则。

### 4.5 原子切换、6 阶段事务状态机、6 项热切换条件与节点防串用

切换全程严格按 **`rule_mutation_lock` → `mihomo.lock_lifecycle()` → `wfp.lock()`** 顺序持锁执行，防止并发订阅刷新、规则修改或启停撕裂状态。

#### 1. 跨文件切换 6 阶段事务状态机与提交事实判定（`pending_preset_switch.journal.json`）

为彻底消除“`presets.json` 已替换成功但 `journal.stage` 尚未更新为 `Committed` 时崩溃”的判定窗口，事务日志**必须持久化提交基线与目标版本号**：

```rust
pub struct PresetSwitchJournal {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub from_revision: u64,
    pub to_revision: u64,
    pub stage: PresetSwitchStage, // Prepared -> RuntimePrepared -> Committed -> ProjectionsApplied -> WfpSynchronized -> Completed
    pub pre_switch_snapshot: PresetSwitchRollbackSnapshot,
}
```

6 阶段状态流转：

```text
Prepared            ← 锁就绪，通过静态校验与第一阶段鉴权，写入事务日志（含 from/to id 与 revision）
   ↓
RuntimePrepared     ← Mihomo 重载或批量热切换完成、动态选点二次鉴权通过并回读校验（内核未启用时跳过 Controller）
   ↓
Committed           ← 【唯一不可逆提交点】原子替换权威源 presets.json（active_preset_id = to_id, revision = to_revision）
   ↓
ProjectionsApplied  ← 同步更新磁盘与内存全部投影：
                      磁盘：config.json / mihomo.json / profiles.json / routing_templates.json
                      内存：state.config / ProcessTreeTracker / MihomoProfileRegistry / RoutingTemplateRegistry
   ↓
WfpSynchronized     ← 强制断旧连（state.clear_caches() + 内核启用时 DELETE /connections）并完成 sync_wfp
   ↓
Completed           ← 所有投影与运行态已对齐，清除 pending_preset_switch.journal.json
```

- **以权威源 `(active_preset_id, revision)` 作为唯一提交事实判定（`stage` 仅记录恢复进度）**：

  | 启动/恢复时权威源 `presets.json` 状态 | 提交事实结论 | 恢复动作 |
  |---|---|---|
  | `(from_id, from_revision)` | **未提交** | 回滚预备阶段运行态 / Mihomo / WFP，并清除日志 |
  | `(to_id, to_revision)` | **已提交** | 前滚补齐全部磁盘与内存投影、运行态、断旧连与 WFP，完成后清除日志 |
  | 与上述两者均不一致 | **状态异常** | 进入恢复异常保护状态（设置 `config_error` 并保留现场），禁止盲目覆盖 |

- **未完成事务互斥守卫**：若系统存在残留的 `pending_preset_switch.journal.json`（前滚恢复尚未到达 `Completed`），后续任何新的 `SwitchPreset` 或冲突方案写入必须先尝试完成前滚恢复；若仍无法完成则直接拒绝并返回 `PENDING_RECOVERY_REQUIRED`，绝不允许新切换覆盖尚未恢复完的事务日志。
- **提交前 vs 提交后失败返回**：
  - 提交前失败（`presets.json` 仍为 `from_id + from_revision`）：完整回滚并清除日志，返回 `Err`（旧方案继续生效）；
  - 提交后失败（`presets.json` 已为 `to_id + to_revision`，包括写投影失败、`DELETE /connections` 失败或 `sync_wfp` 失败）：**严禁回滚 `presets.json` 且不提前删除事务日志**；尝试有界前滚修复，将未完成错误写入引擎状态告警，保留事务日志供下次启动自动续跑前滚，并返回结构化结果 `PresetSwitchResult { committed: true, active_preset_id, apply_error: Some(...), warnings }`，避免客户端误以为旧方案仍在生效。
- **启动恢复顺序**：服务启动先处理 `pending_emergency_unlock.marker`（如有），再按上表处理残留 `pending_preset_switch.journal.json`，全部完成后再执行自动化初始评估。

#### 2. 完整 6 项热切换条件（对齐 `mihomo.rs:7329`、`9960`、`11799`、`16065`、`16085`、`16290`）

仅当以下 **6 项条件全部同时满足**时，才允许仅通过 Controller API 轻量热切换，否则合并为一次完整的 Mihomo 重载：

- `a)` `active_profile_id` 与 `active_routing_template_id` 未变化；
- `b)` 目标方案计算出的规则监听器绑定、Kill Switch 规则策略、QUIC 监听需求与默认代理监听器需求与当前运行态完全一致；
- `c)` `mihomo_mode` 未变化且 `!alignment_pending`，或 `can_fast_patch_mode_switch(...) == true`；
- `d)` 按目标完整策略组快照（`projected_live`）计算出的 **DNS 出站策略**未变化；
- `e)` 按目标完整策略组快照计算出的 **严格防泄漏配置签名（`strict_yaml_signature`）**未变化；
- `f)` 直接复用 `!self.applied_profile_drifted(&cfg)`（`mihomo.rs:9960`，底层由 `current_profile_fingerprint` 统一比对激活订阅 ID、订阅 YAML 摘要、独立代理配置、激活分流模板 ID 与模板内容摘要，避免两套漂移判定标准）。

> 批量切换策略组复用 `select_proxy_for_caller` 中的严格保护评估逻辑（`apply_batch_group_selections_locked`），先基于目标选点批量计算 `projected_live`、`strict_transition_loosens_protection` 与 `strict_reload_first`，在确保不产生切换窗口期防泄漏降级的前提下执行切换，避免简单循环调用 Controller PUT。

#### 3. 4 级确定性策略组还原优先级与 Mihomo 关闭态处理

切换进入内置 Mihomo 运行态时，针对**每一个**运行时 `Selector` 策略组确定性还原选点（消除 `store-selected: true` / `cache.db` 跨方案残留）：

- **特例（`GroupSelectionsState::LegacyMigratedPendingCapture`）**：老版本离线升级后首次启动/恢复运行态时，保留并回读捕获既有 `cache.db` 选中节点写入 `group_selections`，并转为 `Snapshot`，实现老用户无损迁移；
- **常规（`Snapshot` / `FreshBlank`）按以下 4 级优先级还原**：
  1. **已保存且有效选点**：目标方案 `group_selections` 中记录的节点且仍存在于当前运行态 `group.all`；
  2. **YAML 静态默认首项（含 `GLOBAL` 明确规则）**：
     - 对普通静态声明 `proxies` 的策略组取有效 YAML 中的默认首项；
     - 对内置 **`GLOBAL` 策略组**（`mihomo.rs:5064` 仅负责未确认出口时的严格防直连阻断，不提供选点）：主动选取 `GLOBAL.all` 中**首个非内建虚拟项（排除 `DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE`）的有效策略组或代理节点**；仅当订阅中完全没有任何可用代理节点与策略组时才允许回退 `DIRECT`（记录非阻塞告警，Kill Switch 规则继续由 `mihomo.rs:5064` 保持 fail-closed）；
  3. **动态 Provider 运行态首项**：对通过 `proxy-providers` / `use` 动态填充且无静态 YAML 首项的策略组，取运行态有序 `group.all` 中的首个有效成员；
  4. **无可用成员处理**：若运行态 `group.all` 为空（如远端 Provider 尚未加载完成），执行短时有界等待并重查；仍为空时记录非阻塞 `warnings`（若存在强依赖该组的 Kill Switch 规则且无有效出口，则按既有防直连机制标记 `mihomo_direct_blocked_rules`）。
- 还原完成后**回读校验**全部 `Selector` 策略组实际 `now` 值与预期一致，并刷新 `mihomo_direct_blocked_rules`。
- **Mihomo 未启用/关闭态及动态 Provider 延迟选点重鉴权**：
  - 当 `mihomo.enabled == false`（内置内核主动关闭）时：允许正常切换方案，**跳过所有 Controller API 选点与 `DELETE /connections`**（不调用 `active_controller()`，不报错），仅提交权威源、全部磁盘/内存投影、`state.clear_caches()` 与 `sync_wfp`；同时在方案中**持久化待应用选点状态及调用者授权上下文**（`pending_selection_caller_elevated = Some(caller_elevated)` 及 `pending_unverified_groups`）；
  - 当切换时部分动态 `proxy-providers` 暂时为空（等待后台延迟加载）时：同样在 `pending_selection_caller_elevated` / `pending_unverified_groups` 中保留该授权上下文；
  - 待后续用户启用 Mihomo 且 Controller 就绪，或动态 Provider 加载完成准备应用待执行选点时：**必须按保存的 `pending_selection_caller_elevated`（若缺失则保守按 `false` 非提权处理）基于目标方案有效 YAML 与目标运行态重新执行基于 `SelectionAuthDecision` 的鉴权**；若重鉴权不通过或无法确认受保护出口安全，拒绝应用该选点、保持系统更新保护状态并记录错误告警提示管理员处理；
  - **严格遵守 §4.1 失效边界**：重新切换方案时覆盖旧上下文；验证完成或处理后立即清空；若方案自身或目标订阅已被修改则自动作废旧延迟任务不得再执行；
  - 仅当 `mihomo.enabled == true`（内核应当运行）却无法连接 Controller 时，才按运行态应用失败处理（提交前滚回，提交后返回 `apply_error` 并保留日志）。

#### 4. 两阶段动态鉴权切换步骤总览

```text
1. 依次加锁：rule_mutation_lock → mihomo.lock_lifecycle() → wfp.lock()（按需），校验无未决冲突恢复日志并捕获全量快照
2. 校验调用者身份（!is_pid_controlled）、方案授权（allow_standard_user_switch）及资源引用完整性（collect_custom_proxy_references / 订阅 / YAML / 模板）
3. 计算目标有效配置（目标订阅 + 目标分流模板有效 YAML）、6 项热切换条件（含 !applied_profile_drifted）与可静态确定的预期选点差异（含静态/GLOBAL 默认还原）
4. 执行第一阶段完整变更鉴权（订阅 / 分流模板 / 模式 / 基于目标方案有效 YAML 校验静态可知的全部变更策略组选点 / WSL）
5. 写入事务日志（from_id / to_id / from_revision / to_revision, stage = Prepared），施加防泄漏预保护并准备目标运行态（内核未启用时跳过 Controller 并记录 pending_selection_caller_elevated 与 pending_unverified_groups）
6. 动态选点二次鉴权与校验（仅内核启用时）：对跨订阅或动态 proxy-providers 加载后新解析出的选点变化，在提交前基于目标方案有效 YAML 与目标运行态依赖再次执行 ensure_select_proxy_allowed_for_system_updater_with_live；若仍有 Provider 暂未就绪则记入 pending_unverified_groups + pending_selection_caller_elevated；普通用户鉴权失败立即回滚至旧运行态并中止（严禁发布未鉴权出口）；通过后回读校验实际选点（stage = RuntimePrepared）
7. 原子提交唯一权威源 presets.json（active_preset_id = to_id, revision = to_revision；唯一不可逆提交点）
8. 同步全部磁盘与内存投影：config.json / mihomo.json / profiles.json / routing_templates.json 及 state.config / ProcessTreeTracker / MihomoProfileRegistry / RoutingTemplateRegistry（stage = ProjectionsApplied）
9. 强制断旧连（state.clear_caches() + 内核启用时 DELETE /connections）并完成 sync_wfp（stage = WfpSynchronized）
10. 清除事务日志（stage = Completed），返回 PresetSwitchResult { committed: true, active_preset_id, apply_error: None, warnings }
```

### 4.6 IPC 协议与 CLI 接口

#### 新增 IPC 数据类型与请求（`crates/antlane-common/src/ipc.rs`）

- **服务端确定切换来源**：客户端调用 `SwitchPreset` 不得传入 `PresetSwitchSource`（如不能伪造 `Automation` 来源），服务端依据请求管道（`CONTROL_PIPE` vs `USER_PIPE`）、CLI/托盘上下文或服务内自动化调度器自行确定来源。
- **新增请求变体与权限矩阵**：

| `IpcRequest` | 参数 / 说明 | `is_standard_user_allowed()` | 权限、并发令牌与校验备注 |
|---|---|---|---|
| `ListPresets` | 无 | **允许（`true`）** | 只读查询：返回 `PresetRegistrySnapshot`（`active_preset_id`、`revision`、方案摘要、引用有效性、`allow_standard_user_switch`） |
| `SwitchPreset` | `{ preset_id: Uuid }` | **允许（`true`，服务端两阶段/延迟重鉴权）** | **显式 UUID 例外（无需并发令牌）**；`is_pid_controlled` 拒绝；普通用户必须满足 `allow_standard_user_switch == true` 且通过静态+动态/延迟选点鉴权 |
| `SavePreset` | `{ preset: ConfigPresetInput, clone_from_id: Option<Uuid>, expected_preset_id: Option<Uuid>, expected_revision: Option<u64> }` | **拒绝（`false`）** | 仅管理员：新建 / 编辑方案（**新版前端必传并发令牌**） |
| `DuplicatePreset` | `{ source_preset_id: Uuid, name: String }` | **拒绝（`false`）** | 仅管理员：**显式 UUID 例外（无需并发令牌）**，完整复制指定源方案（强制剥离 `pending_selection_caller_elevated` / `pending_unverified_groups`） |
| `DeletePreset` | `{ preset_id: Uuid }` | **拒绝（`false`）** | 仅管理员：**显式 UUID 例外（无需并发令牌）**，禁止删除 `Default`、当前激活方案及仍被自动化引用的方案 |
| `SetDefaultAppPolicy` | `{ policy: DefaultAppPolicy, expected_preset_id: Option<Uuid>, expected_revision: Option<u64> }` | **拒绝（`false`）** | 仅管理员：修改当前激活方案默认应用策略（**新版前端必传并发令牌**） |
| `SelectMihomoProxy` / `SetMihomoMode` / `ActivateMihomoProfile` / `ApplyRoutingTemplate`（既有 IPC 扩展） | 各自原参数 + `{ expected_preset_id: Option<Uuid>, expected_revision: Option<u64> }` | **按原有策略（`true`，受系统保护限制）** | 直接修改当前激活方案的节点、模式、订阅或模板（**新版前端如 `MihomoProxiesPanel.tsx` 等必传并发令牌**） |
| `GetAutomationStatus` | 无 | **允许（`true`）** | 只读查询：返回 `AutomationStatusSnapshot`（含配置、当前 Wi-Fi 状态与 SSID、最近触发记录） |
| `SaveAutomationConfig` | `{ config: AutomationConfig }` | **拒绝（`false`）** | 仅管理员：保存总开关、回退策略与 Wi-Fi 规则 |
| `RefreshWifiStatus` | 无 | **允许（`true`）** | 只读探测：立即探测当前 Wi-Fi 接口状态与 SSID |

- **显式鉴权返回枚举（替代 `Result<bool>` 防误用）**：
  - 抽取基于目标 YAML 的策略组鉴权辅助函数（对应 `mihomo.rs:17372` `ensure_select_proxy_allowed_for_system_updater_with_live` 原 `Result<bool>` 返回 Provider 依赖语义）时，使用显式枚举防止批量选点或延迟恢复时误用布尔值：
    ```rust
    pub(crate) enum SelectionAuthDecision {
        Allowed,
        RequiresLiveProviderCheck,
    }
    ```
  - 当返回 `SelectionAuthDecision::RequiresLiveProviderCheck` 时，必须采集运行态实时 Provider 成员列表并完成二次复检后方可视为鉴权通过；若 Provider 尚未就绪则纳入 `pending_unverified_groups` 延迟校验。

- **普通用户模式切换两阶段与延迟重鉴权安全校验链（`SwitchPreset` on `USER_PIPE`）**：
  - **第一阶段（运行态准备前，基于目标方案静态有效配置）**：
    1. 拦截 `is_pid_controlled(client_pid)`；
    2. 校验目标方案 `target.allow_standard_user_switch == true`（否则拒绝并提示需要管理员权限或授权）；
    3. 复用 `ensure_profile_change_allowed_for_system_updater`（校验订阅变更，如 `mihomo.rs:17260`）；
    4. 复用 `ensure_template_change_allowed_for_system_updater`（校验分流模板变更，如 `mihomo.rs:17111`）；
    5. 复用 `ensure_mode_change_allowed_for_system_updater`（校验模式变更，如 `mihomo.rs:17273`）；
    6. 基于**目标方案有效 YAML**（目标订阅 + 目标分流模板合并结果，而不误读旧方案 `read_effective_profile_yaml`）执行策略组选点鉴权，返回 `SelectionAuthDecision` 校验静态可知的全部策略组选点变化（包含静态/GLOBAL 默认还原）；
    7. 复用 WSL 保护相关校验（若目标变更影响受保护的 WSL/系统更新通道配置则拒绝）。
  - **第二阶段（运行态准备后、权威源提交前，针对动态解析选点）**：
    8. 对跨订阅切换或动态 `proxy-providers` 加载后新解析出的全部策略组选点变化（或第一阶段返回 `RequiresLiveProviderCheck` 的分组），再次基于目标方案有效 YAML 与目标运行态依赖执行实时 Provider 鉴权（`mihomo.rs:17342` / `17372`）；任一动态选点触发保护拒绝时立即回滚旧运行态并终止，**严禁在鉴权完成前提交或发布目标出口**。
  - **延迟重鉴权（内核关闭态切入或 Provider 暂空延迟加载）**：
    9. 若切换时 Mihomo 处于关闭态或部分 Provider 暂未就绪，持久化保留 `pending_selection_caller_elevated` 与 `pending_unverified_groups`；待内核启动或 Provider 就绪准备应用选点时，按保存的授权上下文（缺失时保守按 `false` 处理）执行相同重鉴权并清除临时状态，失败则拒绝应用该选点、维持保护状态并提示管理员处理。
  - `PresetsPage` 普通用户视图仅在 `allow_standard_user_switch == true` 时启用「启用」按钮，未授权方案标示「需管理员授权/权限」。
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
  - `允许普通用户模式切换`：`ToggleSwitch`（**默认关闭 `false`**，附明确安全提示：开启后普通用户可切换至此方案并应用其全部规则策略）
  - **仅新建时**：`创建方式`（空白方案 / 从现有方案复制规则与节点选择）。
- **普通用户模式可用性**：普通用户模式下可浏览卡片，且仅对管理员已授权（`allow_standard_user_switch == true`）且未触犯系统保护规则（订阅/模板/模式/策略组选点/WSL）的方案启用「启用」按钮；未授权方案及「新建 / 编辑 / 复制 / 删除」按钮置灰并提示需要管理员权限。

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

> **前置门禁**：设计规格已通过五轮设计审查并补齐实施细节约束（§3.4、§4.1–§4.6、§5.2–§5.3）；可直接进入阶段 1 编码实施。

### 阶段 1：后端基石（`antlane-common`、`antlane-core`、`antlane-service`、`antlane-cli`）

1. 在 `antlane-common` 定义 `DefaultAppPolicy`、`GroupSelectionsState`、`ConfigPreset`（含 `allow_standard_user_switch` 默认 `false`、`pending_selection_caller_elevated` 与 `pending_unverified_groups` 及其失效规则）、`PresetRegistry`（含 `revision`）、`AutomationConfig`、`WlanProbeState`、`PresetSwitchResult`（含 `committed` 与 `apply_error`）及相关常量、IPC 请求/响应（含为 `SelectMihomoProxy` / `SetMihomoMode` / `ActivateMihomoProfile` / `ApplyRoutingTemplate` 扩展并发令牌）与权限矩阵。
2. 在 `antlane-core/src/process_tree.rs` 与 `interceptor.rs` 实现 `is_windows_system_process`（缓存至 `ProcessRecord`）、`DefaultAppPolicy` 三条路径（TCP/UDP/IPv6 + 三级分级降级 + §3.4 交互矩阵 + 流量统计归类 + 事件限流）。
3. 在 `antlane-core` 新增 `presets.rs`（`presets.json` 作为唯一权威源、基于 `(active_preset_id, revision)` 提交事实判定的 6 阶段事务状态机与未决恢复互斥守卫、老版本迁移至 `Default` 及 `LegacyMigratedPendingCapture`、三类普通编辑差异化提交协议、乐观并发令牌校验、`pending_emergency_unlock.marker` 持久化解锁释放动态 WFP 会话并衔接 `pending-backup-import.json` / `pending-backup-import-mihomo.json` 一致性恢复且与卸载解耦、6 项热切换条件含 `!applied_profile_drifted`、Mihomo 关闭态切换与基于 `SelectionAuthDecision` 显式枚举的延迟选点重鉴权及失效清理、4 级策略组与 `GLOBAL` 确定性还原、`collect_custom_proxy_references` 统一引用解析）并升级 `backup.rs` 至 `schema_version = 3`。
4. 在 `antlane-service` 接入 IPC 处理、服务端 `PresetSwitchSource` 判定及静态+动态/延迟重鉴权（基于目标方案有效 YAML 校验订阅/模板/模式/策略组选点/WSL），并在 `antlane-cli` 实现 `antlane preset list / use`。

### 阶段 2：Wi-Fi 自动化引擎

1. 在 `antlane-core` 实现 `wifi_watcher.rs`（Windows Native Wi-Fi API 多网卡遍历、`Connected` / `Disconnected` / `Unavailable` 三态区分与位置权限反馈）与自动化状态机（1.5s 防抖、多网卡集合优先匹配、边沿触发 + 配置更新主动重评估、手动覆盖抑制、首次切换失败不死循环重试）。
2. 在 `antlane-service` 挂载后台事件循环（启动事务恢复完成后执行初始评估）与 IPC 接口。

### 阶段 3：前端 UI 与系统托盘

1. 升级 `ui/src/types.ts`、`ui/src/api.ts`、`ui/src/i18n.ts`（4 国语言全覆盖，包含术语统一、乐观并发冲突提示及为方案编辑器、`MihomoProxiesPanel.tsx` 等全部激活方案编辑点必传并发令牌）。
2. 改造 `Sidebar.tsx`（6 项 3–4 字统一，自动化无圆点）与 `DashboardPage.tsx`（顶栏状态与开关、按需 `Banner`、首行对称双卡、术语统一）。
3. 实现 `PresetsPage.tsx`（含默认代理全局 IPv6 提示、`allow_standard_user_switch` 默认关闭开关与普通用户权限区分）与 `AutomationPage.tsx`（100% 复用全局组件库与 CSS 变量，兼容浅/深双主题）。
4. 改造 `src-tauri/src/tray.rs` 增加「配置方案」右键勾选子菜单（对齐普通用户授权显示）并更新 Tooltip 与事件同步。

### 核心回归验收清单（必测）

- [ ] **普通用户两阶段鉴权、延迟重鉴权与管理员权限边界**：`Default` 及新建方案默认不允许普通用户切换；普通用户切换未授权方案、仅分流模板或静态/动态 Provider 加载后产生额外受保护选点变化的方案、或涉及系统更新/WSL 保护的方案均被拒绝并正确回滚；Mihomo 关闭态或 Provider 暂空切入后，重启内核或 Provider 延迟加载完成时基于目标方案有效 YAML 对待应用选点重新执行保护校验；受控子进程（`is_pid_controlled`）调用 `SwitchPreset` 被拒绝。
- [ ] **规范化独立代理全方案引用校验**：同时覆盖旧 `proxy_id`、规范化 `mihomo_target = antlane-custom-<hex>` 与 `DefaultAppPolicy::Proxy` 引用，正确阻止普通用户修改、阻止管理员跨方案删除以及阻止引用缺失方案切换。
- [ ] **同订阅不同策略、节点签名与模板内容漂移互切**：同一订阅下，不同 Kill Switch / QUIC 方案互切、仅节点变化导致 DNS 策略/严格保护签名变化、或同订阅同模板 ID 但模板内容已修改时，`applied_profile_drifted` 正确命中并触发完整 Mihomo 重载而非误走热切换。
- [ ] **不完整节点选择、动态 Provider 与 `GLOBAL` 防串用及内核关闭切换**：在「工作（AI→US, 默认→JP）」与「娱乐（默认→HK）」间反复切换、新建空白方案、`proxy-providers`/`use` 动态组及内置 `GLOBAL` 切入时，按 4 级优先级确定性还原，不残留上一方案选点，且旧长连接被强制关闭；Mihomo 关闭时切换方案成功不报错，随后启动内核自动还原选点。
- [ ] **基于权威源提交事实的崩溃恢复与互斥守卫**：模拟 `presets.json` 已原子替换为 `(to_id, to_revision)` 但 `journal.stage` 尚未更新至 `Committed` 时崩溃，重启准确前滚；模拟上一次前滚恢复未完成时发起第二次切换，正确先完成恢复或拒绝而不覆盖待恢复日志。
- [ ] **三类普通编辑与混合字段提交失败恢复**：模拟纯方案字段写 `presets.json` 成功但投影失败；模拟导入/添加新订阅并激活（含首订阅隐式激活）过程中 YAML / `profiles.json` / `presets.json` 分别写盘失败；模拟同时修改代理模式与 Mixed 端口时 `mihomo.json` 写盘失败的状态反馈与一致性。
- [ ] **紧急解锁持久化标记、在线会话释放、备份恢复衔接与卸载解耦**：服务持有动态 WFP 会话时执行在线 `emergency_unlock` 先释放动态会话且后台不重同步旧锁；存在未完成切换日志或备份导入日志（`pending-backup-import.json` / `pending-backup-import-mihomo.json`）中途崩溃时执行离线/重启紧急解锁，验证订阅、模板及配置恢复一致且无网络锁残留；验证 `uninstall-service` 不永久改写用户保存的方案与自动化配置。
- [ ] **编辑规则期间自动化切换冲突拦截**：打开规则/方案编辑弹窗后由自动化或托盘切换方案，携带过期 `expected_preset_id` / `expected_revision` 提交被服务端拒绝（`PRESET_CHANGED_CONFLICT`），不误写入错误方案。
- [ ] **Wi-Fi 状态机异常边界**：`ERROR_ACCESS_DENIED` 位置权限异常与无网卡返回 `Unavailable` 不误触发 `SwitchToDefault`；多无线网卡同时连接按规则序命中；已连 Wi-Fi 时开启/编辑规则即时重评估；快速断连防抖；首次切换失败记录错误且不死循环重试。
- [ ] **v3 脱敏备份跨机导入与 v1/v2 老版本无损迁移**：v3 脱敏备份不含 YAML 与 Wi-Fi SSID 规则，跨机导入本机缺对应订阅时降级告警而不硬失败；老版本离线迁移保留并捕获 `cache.db` 选点（`LegacyMigratedPendingCapture`）且迁入 `Default` 方案。
- [ ] **默认策略交叉矩阵与前端全量验证**：默认 `Block` + Fake-IP 不被兜底放行；默认 `Proxy` + `ControlledApps` DNS 正常代理；默认 `Proxy` + `block_ipv6_on_proxy=false` 允许 IPv6；默认 `Block` 下 `antlane run` 正常代理；通过 `cargo test`、`npm run build`、`cargo check` / `tauri build` 全量构建与浅/深双主题界面实测。
