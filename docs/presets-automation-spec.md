# 默认应用策略、多配置方案与 Wi-Fi 自动化设计规格书

- **所属分支**：`feat/presets-automation`
- **基线版本**：`main`（`36cf3d6` / `v0.9.0-beta.1`）
- **涉及范围**：`antlane-common`、`antlane-core`、`antlane-service`、`antlane-cli`、`src-tauri`、`ui`
- **文档状态**：设计已确认，作为后续分阶段实施与验收的唯一基准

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
   - **替代解法**：多账号隔离统一通过「手动主动切换配置方案（主界面 / 系统托盘右键 / CLI）」完成，零串扰且从登录第一包即走目标出口。
2. **不把默认「阻止」下发为全局 WFP 持久化或开机锁规则**：
   - 防止服务异常退出、配置损坏或系统启动阶段锁死整机网络；默认策略仅在 WinDivert 运行时层执行。

---

## 二、已确认的核心产品与架构决策汇总

| 决策项 | 确认方案 | 说明与约束 |
|---|---|---|
| **全局术语统一** | `订阅配置` → **`订阅管理` / `当前订阅` / `订阅`**；新增 **`配置方案`** 与 **`自动化`** | 侧边栏菜单统一保持 3–4 字视觉节奏；消除旧称「配置」与新功能「配置方案」的歧义。 |
| **订阅与方案关系** | **不包含订阅 YAML 实体，按 UUID 引用关联** | 避免单份最高 6MB YAML 冗余复制；切换前校验关联订阅/模板/独立代理完整性，缺失则拒绝切换并报错；删除底层资源前做反向引用拦截。 |
| **配置归属边界** | **全局共享** vs **方案独立** | **全局共享**：订阅库、分流模板库、独立代理池（DPAPI）、内核路径/日志级别/测速参数、`engine_enabled`、`dns`、`mixed_port`、`wsl_proxy`、`system_updater`、`direct_bypass`、`block_ipv6_on_proxy`、`scan_app_dir_for_kill_switch`。<br>**方案独立**：`default_app_policy`、`rules`、`active_profile_id`、`active_routing_template_id`、`mihomo_mode`、`group_selections`。 |
| **同订阅切不同出口节点** | **内置 `group_selections` 必做** | 在「代理节点」或托盘切换策略组节点时自动记录到当前方案；切换方案时自动还原并清理存量连接。 |
| **默认策略的系统保护** | **基于系统目录与身份自动判定（仅管控非系统应用）** | 通过 `%SystemRoot%\`、Windows Defender 目录、`PID <= 4`、自身/内置内核进程及无法读取路径的 PPL 系统进程自动豁免直连，零进程名白名单维护成本；页面明确告知用户；Store/MSIX（`WindowsApps`）等用户应用正常受控；显式 `AppRule` 始终优先。 |
| **默认策略=`Proxy` 异常降级** | **Fail-Open 回退直连** | 内置内核未启动或节点不健康时，未命中规则的流量自动回退直连，防止整机断网（已配置 Kill Switch 的显式规则仍严格执行断网保护）。 |
| **老版本迁移与备份** | **自动迁移至内置 `Default` 方案 + 备份 Schema v3** | 首次升级发现无 `presets.json` 时，将现行配置封装为固定 UUID 的 `Default` 方案（不可删除）；沿用 `config_load_failed` / `has_dpapi_decrypt_failure` 防损保护；`backup.rs` 升至 v3 并兼容导入 v1/v2。 |
| **权限边界** | **编辑限管理员，切换允许普通用户** | 新建/编辑/删除配置方案与修改自动化规则限定 `CONTROL_PIPE`（管理员模式）；查看列表与切换已有配置方案允许 `USER_PIPE`（普通用户模式，受控进程及其子进程 `is_pid_controlled` 仍严格禁止）。 |
| **快捷切换入口** | **主界面 + 系统托盘右键 + CLI** | 主界面配置方案页与仪表盘首行卡片；系统托盘右键「配置方案」勾选子菜单（双模式可用）；`antlane preset list` / `antlane preset use`。 |
| **自动化范围** | **仅服务态 Wi-Fi SSID 事件监听** | `antlane-service` 内通过 Windows Native Wi-Fi API 事件监听（~1.5s 防抖 + 边沿触发 + 手动覆盖优先），托盘关闭时依然生效。 |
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
     - 若内置 Mihomo 未运行、端口不可用、或 `BUILTIN_MIHOMO_PROXY_ID` 不健康：**Fail-Open 自动写入 `tcp_bypass` 并直连放行**，同时发射限流提示事件（`DEFAULT_PROXY_FALLBACK`），确保不断网；
     - 代理可用时：对非 SYN 存量连接注入 RST（`RESET_STALE_DIRECT`）促使其重建走代理；对 SYN 写入 `NatTable`（`rule_id = DEFAULT_POLICY_RULE_ID`，`kill_switch = false`）并重定向至本地 TCP Relay → Mihomo。
2. **IPv4 UDP（`handle_outbound_ipv4_udp`）**：
   - `Direct`：清理可能存在的旧 `UdpRelayChannel` 并放行；
   - `Block`：清理旧 Relay、丢包并按 `UdpPolicyKey` 首次记录 `DEFAULT_BLOCK` 事件；
   - `Proxy { mihomo_target, allow_quic }`：
     - 内置 Mihomo 不可用/不健康时 **Fail-Open 直连放行**；
     - 代理可用且 `!allow_quic && dst_port == 443` 时，丢弃 QUIC（`QUIC_FALLBACK_DROP`）促使降级走 TCP/HTTPS；
     - 其余流量走 SOCKS5 UDP Relay 转发给 Mihomo（`rule_id = DEFAULT_POLICY_RULE_ID`）。
3. **IPv6 出站（`handle_outbound_ipv6_packet`）**：
   - `Direct`：放行；
   - `Block`：TCP 注入 IPv6 RST、UDP 丢包并限流上报 `DEFAULT_BLOCK`；
   - `Proxy`：当内核健康且 `cfg.block_ipv6_on_proxy == true` 时阻断 IPv6 出站（`IPV6_BLOCK`）以强制回退 IPv4 代理；若内核不可用则 Fail-Open 放行。
4. **策略变更即时生效**：
   - 每当 `default_app_policy` 变更或切换配置方案时，调用 `state.clear_caches()`（清空 `tcp_bypass`、`udp_policies`、`udp_relays` 并递增 `policy_tx`），随后未匹配应用的存量非 SYN 直连在下一个出站包立即触发重置或按新策略重判。
5. **观测与统计**：
   - `TrafficStatsCollector` 将 `rule_id == DEFAULT_POLICY_RULE_ID` 的流量独立归入 `TRAFFIC_DEFAULT_POLICY_KEY`（`"__default_policy__"`），不混入未知进程或显式规则统计；
   - `evaluate_policy` 对 `DEFAULT_POLICY_RULE_ID` 下的事件做每 PID 限流，避免默认阻止/代理下后台进程重试导致日志刷屏。
6. **WFP 交互**：
   - `wfp.rs` 不针对 `DefaultAppPolicy` 生成任何持久/动态 WFP 规则；仅在 `DefaultAppPolicy::Proxy` 命中并需要更新 `mihomo.rs` 目标端口映射时，按需为 `mihomo_target` 准备非 Kill-Switch 的普通规则监听器（若有显式指定目标）。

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
    /// 记录该方案下各 Mihomo 策略组选中的出口节点/子组名称，支持同订阅多方案切不同出口
    #[serde(default)]
    pub group_selections: HashMap<String, String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetRegistry {
    pub active_preset_id: Uuid,
    pub presets: Vec<ConfigPreset>,
}
```

### 4.2 存储布局与「编辑即自动同步」机制

- **文件落盘位置**：
  - `%ProgramData%\Antlane\config.json`：继续存放当前生效的 `AppConfig`（含 `rules`、`default_app_policy` 与全局共享字段），保证服务底层读取与 DPAPI 加密逻辑零破坏；
  - `%ProgramData%\Antlane\mihomo.json`：继续存放当前生效的 `MihomoConfig`；
  - `%ProgramData%\Antlane\presets.json`：存放 `PresetRegistry`（所有方案与 `active_preset_id`），同样采用临时文件原子 `rename` + `harden_program_data_path` ACL 加固。
- **编辑即自动同步（无感持久化）**：
  为避免用户改完应用规则或切完节点还要再点一次“保存方案”，任何在当前激活状态下发生的以下变更，均在持 `rule_mutation_lock` 时自动同步回 `presets.json` 中当前激活的 `ConfigPreset`：
  1. `SaveRule` / `SaveRuleV2` / `DeleteRule` / `DeleteRuleV2` → 同步 `rules`；
  2. `SetDefaultAppPolicy` → 同步 `default_app_policy`；
  3. `ActivateMihomoProfile` → 同步 `active_profile_id`（并重置或保留适配新订阅的 `group_selections`）；
  4. `ApplyRoutingTemplate` → 同步 `active_routing_template_id`；
  5. `SetMihomoMode` → 同步 `mihomo_mode`；
  6. `SelectMihomoProxy { group, proxy }` → 将 `group -> proxy` 写入当前激活方案的 `group_selections`。

### 4.3 老版本自动迁移与备份升级

1. **首次升级迁移（`load_or_migrate_presets`）**：
   - 当 `presets.json` 不存在时，构造 `ConfigPreset`：
     - `id = DEFAULT_PRESET_ID`
     - `name = "Default"`
     - `default_app_policy = app_config.default_app_policy.clone()`（默认 `Direct`）
     - `rules = app_config.rules.clone()`
     - `active_profile_id = mihomo_config.active_profile_id`
     - `active_routing_template_id = mihomo_config.active_routing_template_id`
     - `mihomo_mode = mihomo_config.mode`
     - `group_selections = mihomo.current_group_selections()`（若运行中则捕获当前选中状态，否则为空）
   - **防损写保护**：严格沿用 `engine.rs` 中 `should_persist_startup_migration` 原则——若启动存在 `config_load_failed` 或 `has_dpapi_decrypt_failure`，仅在内存中构建默认方案，**禁止自动写入 `presets.json` 覆盖磁盘**。
   - 当 `presets.json` 已存在且加载成功时，启动对齐以 `presets.json` 的激活方案为准校正校验一致性。
2. **备份与恢复（`crates/antlane-core/src/backup.rs`）**：
   - 将 `CURRENT_BACKUP_SCHEMA_VERSION` 从 `2` 升级为 `3`；
   - `BackupPayload` 新增可选字段 `presets: Option<PresetRegistry>` 与 `automation: Option<AutomationConfig>`；
   - **v1 / v2 旧备份导入**：若备份中不含 `presets`，导入成功后自动将导入的 `app_config` + `mihomo_config` 封装为 `DEFAULT_PRESET_ID`（`"Default"`）方案，自动化置为默认关闭；
   - **v3 备份导入**：校验所有方案中的订阅、模板、独立代理引用与自动化目标方案 ID 合法性后再原子写入，并生成回滚备份。

### 4.4 引用完整性校验（切换前 & 删除前）

1. **切换配置方案前硬性校验（Fail-Safe）**：
   - 若目标方案 `active_profile_id = Some(pid)`：校验该订阅在 `MihomoProfileRegistry` 中存在，且对应 `profiles/<pid>.yaml` 文件存在且非空；**缺失则直接拒绝切换并返回明确错误信息**（例如：`无法切换到方案「工作」：关联的订阅（ID ...）不存在或订阅文件缺失`）；
   - 若目标方案 `active_routing_template_id = Some(tid)`（且非内置模板）：校验模板存在，缺失则拒绝切换并报错；
   - 若目标方案内**已启用**的 `AppRule` 引用了自定义独立代理（`RuleAction::Proxy { proxy_id }` 且 `proxy_id != BUILTIN_MIHOMO_PROXY_ID`），校验该 `proxy_id` 存在于 `AppConfig.proxies`，缺失则拒绝切换并列出受影响规则名；
   - 若关联订阅存在但某条规则的 `mihomo_target` 或 `group_selections` 中的节点在当前订阅 YAML 中已不存在：**允许切换**，但返回非阻塞警告列表（`warnings`），且含 `kill_switch = true` 的规则继续按既有 `mihomo_direct_blocked_rules` 机制防直连。
2. **删除资源前反向引用拦截**：
   - 删除订阅（`DeleteMihomoProfile`）：若被**非当前激活**的其他配置方案引用，拒绝删除并列出引用该订阅的方案名；若仅被当前激活方案引用，保持现有语义（清空当前方案的 `active_profile_id`）；
   - 删除分流模板（`DeleteRoutingTemplate`）：同上，被其他方案引用时拦截并提示；
   - 删除独立代理（`DeleteProxy`）：扩展现有规则绑定检查，遍历**所有方案**的 `rules`，只要任一方案中存在引用该代理的规则即禁止删除并提示所属方案与规则名；
   - 删除配置方案（`DeletePreset`）：`DEFAULT_PRESET_ID` 禁止删除；当前正在激活的方案禁止直接删除（需先切换其他方案）；若自动化规则引用了目标方案，提示或联动阻止删除（需先解绑或删除对应自动化规则）。

### 4.5 原子切换与回滚流程（`switch_preset`）

切换全程在 `engine.rule_mutation_lock` 串行锁下执行，同时兼容「同订阅切不同节点」的快速热切换：

```text
1. 持 rule_mutation_lock，读取当前状态快照（用于失败回滚）
2. 执行 4.4 引用完整性校验（订阅 / 模板 / 独立代理）；不通过直接返回 Err
3. 校验无误后，判断 Mihomo 运行态变更级别：
   - 情况 A（订阅、分流模板均未变化）：
     无需重启 mihomo 进程，仅在 mode 变更时通过 Controller API 热切换模式，
     并遍历目标方案 `group_selections` 逐组调用 Controller `PUT /proxies/{group}` 切节点；
   - 情况 B（订阅或分流模板发生变化）：
     更新 Mihomo 激活订阅 / 模板 / 模式，重写 runtime.yaml 并执行一次 mihomo 重载，
     待 Controller 就绪后立即应用目标方案的 `group_selections`；
   - （以上过程中，仅变更 rule_policies 时若无需重启，按现有逻辑增量更新）
4. 更新内存与磁盘生效配置：
   - 将目标方案的 `rules` 与 `default_app_policy` 写入 `state.config` 与 `ProcessTreeTracker`
   - 更新 `presets.json` 的 `active_preset_id` 并持久化 `config.json` / `mihomo.json`
5. 切断存量连接 & 同步 WFP：
   - 调用 `state.clear_caches()` 清理连接缓存（未匹配流量与规则变更流量自动触发 `RESET_STALE_DIRECT` 重建）
   - 如有需要可主动触发 Controller `DELETE /connections` 关闭旧长连接（保障节点切换后立刻走新节点）
   - 调用 `sync_wfp` 同步新规则的 WFP Kill Switch 与 Block 锁
6. 若步骤 3–5 任一不可恢复错误发生：
   - 完整回滚内存状态、Mihomo 配置、磁盘文件与 WFP 规则至步骤 1 快照，返回错误信息
7. 返回 `PresetSwitchResult`（含 `active_preset_id`、`warnings`）
```

### 4.6 IPC 协议与 CLI 接口

#### 新增 IPC 数据类型与请求（`crates/antlane-common/src/ipc.rs`）

- 新增请求变体与权限矩阵：

| `IpcRequest` | 参数 / 说明 | `is_standard_user_allowed()` | 备注 |
|---|---|---|---|
| `ListPresets` | 无 | **允许（`true`）** | 返回 `PresetRegistrySnapshot`（含方案摘要、当前激活 ID、引用有效性标记） |
| `SwitchPreset` | `{ preset_id: Uuid, source: PresetSwitchSource }` | **允许（`true`）** | 供普通用户模式、托盘右键、CLI 与自动化调用；`is_pid_controlled` 仍拒绝 |
| `SavePreset` | `{ preset: ConfigPresetInput, clone_from_id: Option<Uuid> }` | **拒绝（`false`）** | 仅管理员：新建 / 编辑名称与默认策略、关联订阅/模板 |
| `DuplicatePreset` | `{ source_preset_id: Uuid, name: String }` | **拒绝（`false`）** | 仅管理员：完整复制已有方案 |
| `DeletePreset` | `{ preset_id: Uuid }` | **拒绝（`false`）** | 仅管理员：禁止删除 `Default` 与当前激活方案 |
| `SetDefaultAppPolicy` | `{ policy: DefaultAppPolicy }` | **拒绝（`false`）** | 仅管理员：快捷修改当前激活方案的默认应用策略 |
| `GetAutomationStatus` | 无 | **允许（`true`）** | 返回 `AutomationStatusSnapshot`（含配置、当前 Wi-Fi SSID、最近触发记录） |
| `SaveAutomationConfig` | `{ config: AutomationConfig }` | **拒绝（`false`）** | 仅管理员：保存总开关、回退策略与 Wi-Fi 规则 |
| `RefreshWifiStatus` | 无 | **允许（`true`）** | 立即探测当前 Wi-Fi 接口与 SSID |

- `EngineStatus` 与 `UserEngineStatus` 均新增字段：
  - `active_preset_id: Uuid`
  - `active_preset_name: String`
  - `active_default_policy: DefaultAppPolicy`
  - `presets_count: usize`
  - `automation: AutomationRuntimeSummary`（`enabled`、`current_ssid`、`wlan_available`、`last_triggered_rule`、`last_error`）
- `MinimalEngineStatus`（`STATUS_PIPE`，供托盘无特权轻量轮询）同步补充 `active_preset_id`、`active_preset_name`、`presets: Vec<MinimalPresetItem>`，保障托盘菜单实时刷新。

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationRuntimeStatus {
    pub wlan_supported: bool,
    pub current_ssid: Option<String>,
    pub last_matched_rule_id: Option<Uuid>,
    pub last_switched_preset_id: Option<Uuid>,
    pub last_switch_at_ms: Option<u64>,
    pub last_error: Option<String>,
}
```

### 5.2 Windows 原生 Wi-Fi 监听实现（服务态）

- 在 `antlane-core` 新增 `wifi_watcher.rs`（基于 `windows-sys` 的 `Wlanapi`）：
  1. 启动时调用 `WlanOpenHandle`；若目标机器无无线网卡或 `WlanSvc` 未运行，将 `wlan_supported = false` 并优雅退化（不报错、不阻塞服务启动）；
  2. 通过 `WlanEnumInterfaces` + `WlanQueryInterface(wlan_intf_opcode_current_connection)` 读取当前已连接的 `dot11Ssid`（UTF-8 解码，去除尾随空字节）；
  3. 注册 `WlanRegisterNotification` 监听 `WLAN_NOTIFICATION_SOURCE_ACM` 下的 `wlan_notification_acm_connection_complete`、`wlan_notification_acm_disconnected`、`wlan_notification_acm_interface_arrival` / `removal`；
  4. **关于 Windows 定位权限说明**：在 Windows 11 24H2+ 环境下，若系统隐私设置限制获取 Wi-Fi SSID 导致 API 返回 `ERROR_ACCESS_DENIED`，向前端状态明确反馈 `wifi_permission_required` 提示引导用户开启系统位置权限（`LocalSystem` 服务通常不受影响，但仍需覆盖此错误分支）。

### 5.3 触发状态机：防抖、边沿触发与手动覆盖优先

1. **1.5 秒防抖**：网络切换或漫游瞬间可能产生多次断开/重连事件，收到变化后防抖 1500ms 再读取稳定的当前 SSID 集合。
2. **边沿触发（仅在网络环境实际变化时评估）**：
   - 维护状态 `last_evaluated_ssid: Option<String>`；
   - 若新 SSID 与 `last_evaluated_ssid` 相同，不做任何动作；
   - **手动覆盖优先**：如果用户在已连入 `Office-5G` 后，手动通过托盘/主界面切到了其他配置方案，自动化引擎**不会**再将其强行拉回，直到 Wi-Fi 切换到另一个 SSID 或断开。
3. **匹配与回退逻辑**：
   - 存在已连接 SSID 且匹配某条 `enabled == true` 的 `WifiAutomationRule`（按列表顺序首条命中，精确匹配区分大小写或去首尾空白）：
     - 若 `target_preset_id != active_preset_id`，调用 `switch_preset(target_preset_id, PresetSwitchSource::Automation)`；
   - 当前无已连接 SSID 或未命中任何规则：
     - 若上一次网络曾命中过自动化规则（即“离开已配置的 Wi-Fi”）且 `fallback == AutomationFallback::SwitchToDefault`，切回 `DEFAULT_PRESET_ID`；
     - 若 `fallback == AutomationFallback::KeepCurrent`，保持当前方案不变。
4. **失败安全与校验**：
   - 若自动切换因目标方案订阅缺失等原因失败，保持当前运行方案不变，将失败原因写入 `AutomationRuntimeStatus.last_error` 与服务日志。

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
    - 当选择 `代理` 时：展开可选「代理线路」`CustomSelect`（默认 `自动（跟随当前分流）` 或指定策略组/节点）+「允许 QUIC」开关；
    - 当选择 `代理` 或 `阻止` 时：下方展示明确提示框（`.inline-hint`），告知用户：**默认策略仅作用于非系统应用，Windows 系统组件与局域网通信会自动直连豁免（如需管控特定系统工具，请单独添加应用规则）**；
  - `关联订阅`：`CustomSelect`（可选已有订阅或无订阅）
  - `分流模板`：`CustomSelect`
  - `代理模式`：`SegmentedControl`（`规则` / `全局` / `直连`）
  - **仅新建时**：`创建方式`（空白方案 / 从现有方案复制规则与节点选择）。
- **普通用户模式可用性**：普通用户模式下可浏览卡片并点击「启用」切换已有方案；「新建 / 编辑 / 复制 / 删除」按钮置灰并提示需要管理员权限（与现有 `RulesPage` 一致）。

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
  - 管理员模式与普通用户模式均可点击切换，底层调用 `SwitchPreset`（`USER_PIPE` / `CONTROL_PIPE`）；
  - 若因订阅缺失等校验失败，通过托盘状态同步与系统通知/主界面提示错误，菜单勾选保持原激活方案不变；
  - 切换成功后：立即更新托盘 Tooltip（展示当前方案名，如 `Antlane - 运行中 (Default · 规则模式)`）、刷新菜单勾选状态、并 emit 事件通知已打开的主界面即刻刷新。

---

## 七、分阶段实施路线图与验证清单

### 阶段 1：后端基石（`antlane-common`、`antlane-core`、`antlane-service`、`antlane-cli`）

1. 在 `antlane-common` 定义 `DefaultAppPolicy`、`ConfigPreset`、`PresetRegistry`、`AutomationConfig` 及相关常量、IPC 请求/响应与权限判定。
2. 在 `antlane-core/src/process_tree.rs` 与 `interceptor.rs` 实现 `is_windows_system_process`（缓存至 `ProcessRecord`）与 `DefaultAppPolicy` 三条路径（TCP/UDP/IPv6 + Fail-Open + 流量统计归类 + 事件限流）。
3. 在 `antlane-core` 新增 `presets.rs`（`presets.json` 读写、老版本迁移至 `Default`、编辑自动同步、引用完整性校验与原子切换/回滚）并升级 `backup.rs` 至 `schema_version = 3`。
4. 在 `antlane-service` 接入 IPC 处理与策略组切换回写 `group_selections`，并在 `antlane-cli` 实现 `antlane preset list / use`。
5. **阶段验收**：补充并跑通 Rust 单元测试（系统目录豁免判定、默认代理 Fail-Open、默认阻止放行系统进程、老配置迁移、引用缺失拦截、切换失败回滚、备份 v1/v2→v3 导入、`USER_PIPE` 权限矩阵）。

### 阶段 2：Wi-Fi 自动化引擎

1. 在 `antlane-core` 实现 `wifi_watcher.rs`（Windows Native Wi-Fi API 事件监听与无网卡降级）与自动化状态机（1.5s 防抖、边沿触发、手动覆盖抑制、回退策略）。
2. 在 `antlane-service` 挂载后台事件循环与 IPC 接口。
3. **阶段验收**：补充并跑通自动化状态机单元测试（防抖、手动覆盖不反切、离开恢复 `Default`、目标失效安全保持）。

### 阶段 3：前端 UI 与系统托盘

1. 升级 `ui/src/types.ts`、`ui/src/api.ts`、`ui/src/i18n.ts`（4 国语言全覆盖，包含术语统一）。
2. 改造 `Sidebar.tsx` 与 `DashboardPage.tsx`（顶栏状态与开关、按需 `Banner`、首行对称双卡、术语统一）。
3. 实现 `PresetsPage.tsx` 与 `AutomationPage.tsx`（100% 复用全局组件库与 CSS 变量，兼容浅/深双主题）。
4. 改造 `src-tauri/src/tray.rs` 增加「配置方案」右键勾选子菜单并更新 Tooltip 与事件同步。
5. **阶段验收**：通过 `cargo test`、`npm run build`、`cargo check` / `tauri build` 全量编译与检查，并在浅色/深色主题下实测仪表盘一屏对齐、方案切换（含同订阅切节点与普通用户模式切换）、默认策略系统保护及托盘切换。
