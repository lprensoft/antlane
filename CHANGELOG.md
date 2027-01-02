# Changelog

All notable changes to **Antlane** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Format Convention / 格式约定**：严格遵循 Keep a Changelog 1.1.0 规范与项目约定（见 `AGENTS.md`）。每个版本章节（`## [version] - YYYY-MM-DD`）均采用「中文在上（`### 中文说明`）、英文在下（`### English`）」的独立分栏排版，避免行内中英混编；版本内仅按顺序使用标准分类 `新增 / 变更 / 弃用 / 移除 / 修复 / 安全`（对应 `Added / Changed / Deprecated / Removed / Fixed / Security`），且禁止使用 `## [` 级标题，以便 GitHub Release 工作流自动提取完整双语发布说明。

## [1.11.0] - 2027-01-02

### 中文说明

#### 新增

- **按目标域名/IP/端口生效的条件规则与副通道增强**（[#18](https://github.com/lprensoft/antlane/issues/18)）：应用规则现可限定生效的域名、IP/网段、端口或快捷预设，仅对命中的目标走代理或拦截，其余流量自动直连（未开启透明 DNS 时也会自动识别常见连接的域名）；在「连接日志」中可直接一键新建条件规则，或将目标快速追加到已有规则与副通道。副通道分流同步支持按 IP/网段、端口匹配及拦截动作（含 IPv6）。
- **应用规则改为弹窗编辑并支持批量添加**（[#18](https://github.com/lprensoft/antlane/issues/18)）：规则编辑器升级为「基础 / 高级」双页签弹窗，界面更清爽；支持多选应用/进程或一次粘贴多行进程名，一次性批量创建最多 64 条独立规则。
- **在应用规则中直接多选节点建组**：在规则出站目标旁新增「多选节点」按钮，可跨订阅勾选节点并快速创建可复用的自定义代理组，支持查看共用数量、随时调整节点或另存为新组。
- **自定义代理组支持跨订阅引入节点集合**：自定义代理组的动态筛选现可勾选纳入其他订阅中的节点集合（`proxy-providers`），支持提前预览节点并标注跨订阅来源。
- **查看当前版本更新日志**：已是最新版本时，可在「设置 → 版本与更新」点击「更新日志」，直接查看当前版本的更新说明。

#### 变更

- **精简设置页并统一「下载与更新使用代理」开关**：
  - 将设置页中重复的 Mixed 端口与局域网开关合并为一行「本地代理入口」状态摘要与跳转入口（清晰显示监听中、内核未运行、未监听等状态），并移除已在侧边栏、仪表盘/代理页和订阅页提供的权限切换、代理模式与本地 YAML 导入项。
  - 将应用更新、Mihomo 内核更新/修复、CLI 补全与 Geo 数据库下载统一归口至「版本与更新 → 下载与更新使用代理」（内置内核未运行时自动回退至已配置的独立外部代理；无可用代理时明确提示而不再静默直连）。
  - **升级提示**：该开关沿用原默认值「关闭」，此前未开启过「使用代理更新」的用户升级后，Geo 数据库与内核更新将默认直连；如需走代理下载，请在「设置 → 版本与更新」中手动开启。
- **自定义代理组独立为专属子页签**：将自定义代理组移至「代理 → 自定义代理组」独立页签管理，窄窗口下排版更清晰，提权切换后也能保留当前页签与编辑进度。
- **实时通道中心图标与标题栏按钮改用图标字体**：统一使用内置矢量图标字体渲染，高分屏下更清晰，并与各外观主题更契合。

---

### English

#### Added

- **Target-Scoped App Rules & Split-Lane Enhancements** ([#18](https://github.com/lprensoft/antlane/issues/18)): App Rules can now apply only to matching domains, IPs/CIDRs, ports, or presets, letting unmatched traffic go direct automatically (even without transparent DNS, domains are detected automatically for common connections). **Connection Logs** also adds one-click actions to create a scoped rule or append a target to an existing rule or Split-Lane. Split-Lanes now support IP/CIDR and port matching as well as the **Block** action (including IPv6).
- **Modal Rule Editor & Batch Rule Creation** ([#18](https://github.com/lprensoft/antlane/issues/18)): Moves the App Rule editor into a cleaner **Basic / Advanced** modal and supports multi-selecting apps/processes or pasting multiline process names to create up to 64 independent rules at once.
- **Quick Multi-Node Group Creation in App Rules**: Adds a **Select multiple nodes** button next to the rule outbound selector to pick nodes across subscriptions and create a reusable custom proxy group on the spot, with shared usage counts, quick node editing, and **Save as New Group**.
- **Cross-Profile Proxy Providers in Custom Proxy Groups**: Dynamic sources for custom proxy groups can now include `proxy-providers` from other subscriptions, with node previews and cross-profile labels.
- **View Current Version Release Notes**: When already up to date, click **Changelog** under **Settings → Version & Updates** to read the release notes for the installed version.

#### Changed

- **Streamlined Settings & Unified "Use Proxy for Downloads & Updates" Toggle**:
  - Replaces the duplicate Mixed Port and Allow LAN rows in **Settings** with a single **Local Proxy Inbounds** status summary and shortcut (clearly showing listening, core-stopped, and not-listening states), and removes redundant **UI Privilege Mode**, **Proxy Mode**, and **Local YAML Profile** rows already available in the sidebar, Dashboard/Proxies, and Profiles pages.
  - Combines proxy download settings for app updates, Mihomo core updates/repairs, CLI launcher repairs, and Geo databases into **Settings → Version & Updates → Use Proxy for Downloads & Updates** (falling back to configured standalone proxies when the built-in core is stopped, and showing a clear error instead of silently connecting directly when no proxy is available).
  - **Upgrade note**: This unified toggle keeps the previous global default (`off`). If you had not enabled **Update via Proxy** before upgrading, Geo database and Mihomo core updates will now connect directly until you turn on **Use Proxy for Downloads & Updates**.
- **Dedicated "Custom Groups" Sub-Tab**: Moves custom proxy groups to a dedicated **Proxies → Custom Groups** sub-tab with better narrow-window layout and preserved tab/draft state across privilege relaunches.
- **Icon Font for Live Lanes Hub Mark & Title Bar Buttons**: Switches the Dashboard **Live Lanes** hub logo and custom title bar buttons to the bundled icon font for sharper HiDPI rendering and theme matching.

## [1.10.0] - 2027-01-01

### 中文说明

> 2027 年新年快乐！在崭新一年的第一天，Antlane 为大家带来这份值得纪念的新年版本，并附带「新春 · 朱金」与「守岁 · 跨年夜」两套节日主题。感谢每一位用户与贡献者的陪伴与支持，祝大家新的一年网络畅通、万事顺遂！

#### 新增

- **新年内置主题「新春 · 朱金」与「守岁 · 跨年夜」**：在「设置 → 外观主题」与「管理主题」中新增两套深浅双模式节日主题，分别呈现黑红漆器/宣纸配鎏金与午夜蓝/初雪配香槟金视觉风格，搭配静态背景纹理、窗花/烟花角饰与印章点缀；状态语义色保持清晰可辨，完整适配 Mica 着色、防闪屏启动与模板导出。
- **外观主题系统、内置「Atelier」主题与自定义主题包**（[#14](https://github.com/lprensoft/antlane/issues/14)）：新增主题风格切换与「管理主题」弹窗，内置由 [@VABorgia](https://github.com/VABorgia) 贡献的「Atelier」深浅色主题，并支持导入/导出声明式自定义主题包（`.antlane-theme.json`），提供实时预览、WCAG 对比度检测、防闪屏启动与加密备份还原兼容。
- **自定义代理组按订阅动态筛选与多组应用绑定**：自定义代理组现支持按当前激活订阅或指定订阅配置包含/排除正则动态聚合节点，内置快捷地区与常见无效节点排除预设、实时节点预览与批量勾选，并随订阅刷新自动同步；可将多个自定义代理组直接配置到不同应用规则中，按应用并行启用多组独立代理。
- **自定义代理组新增负载均衡（`load-balance`）类型**：新增负载均衡策略组，支持一致性哈希、轮询与粘性会话三种均衡策略及可配探测间隔，完整支持应用规则绑定、内置内核测速、透明 DNS 策略对齐与备份还原。
- **仪表盘实时通道自动识别活跃应用与实际出口**：管理员模式下，仪表盘「实时通道」可自动识别经本地 Mihomo 入口通信的活跃 TCP 应用（无需预先配置规则），实时展示各应用的实际出口去向并按活跃度排序，支持多应用分页浏览且保持中心徽标与出口列稳定（主体由 [@VABorgia](https://github.com/VABorgia) 在 [#16](https://github.com/lprensoft/antlane/pull/16) 贡献）。

#### 变更

- **实时通道中心徽标切换为单色矢量图标**（[#17](https://github.com/lprensoft/antlane/issues/17)）：将仪表盘「实时通道」中央的应用位图图标替换为 Antlane 单色矢量标志，自动适配深浅色及自定义主题配色。
- **全界面图标迁移至内置图标字体与单色 UAC 提权盾牌**：将全界面图标统一迁移至内置自定义 WOFF2 图标字体，提升渲染清晰度并换用适配各主题的单色 UAC 盾牌；非默认内置主题的侧边栏激活指示条同步采用对应主题强调色。

#### 修复

- **仪表盘实时指标栏排布、菜单换行与中文标点规范化**：优化仪表盘指标栏响应式布局，确保默认窗口宽度下单行显示且速率折线图自适应拉伸不溢出；修复应用规则下拉菜单中文选项折行问题，并统一规范简繁体中文界面的全角标点。
- **危险与警示按钮悬停背景透底**：改用 `color-mix` 将半透明危险/警示按钮底色合成到不透明输入框背景上，避免带纹理或装饰图案的主题出现透底，同时保持平滑悬停过渡。

---

### English

> Happy New Year 2027! To mark the very first day of the new year, this memorable release brings two festive New Year themes ("Spring Festival" and "New Year's Eve") alongside custom theme packs and proxy enhancements. Thank you to every user and contributor for your continued support—wishing you smooth connections and a wonderful year ahead!

#### Added

- **New Year Built-in Themes: "Spring Festival" & "New Year's Eve"**: Adds two festive dark/light built-in themes under **Settings → Theme Style** and **Manage Themes**, featuring lacquer/rice-paper gold and midnight-blue/champagne-gold palettes with static textures, corner ornaments, and seal stamps. Keeps status colors unambiguous, supports Mica tinting and flash-free startup, and lets you export their colors as editable templates.
- **Theme System, Built-in "Atelier" Palette & Custom Theme Packs** ([#14](https://github.com/lprensoft/antlane/issues/14)): Adds theme selection and the **Manage Themes** modal, introduces the built-in **Atelier** dark/light palette (contributed by [@VABorgia](https://github.com/VABorgia)), and supports declarative custom theme packs (`.antlane-theme.json`) with import/export, live WCAG contrast preview, zero-flash startup, and encrypted backup compatibility.
- **Dynamic Subscription Sources & Multi-Group App Routing for Custom Proxy Groups**: Custom proxy groups can now dynamically collect nodes from the active or pinned subscriptions via include/exclude regexes, quick region/exclusion presets, live node previews, and batch selection, staying in sync on subscription refreshes. Multiple custom proxy groups can be bound directly to different App Rules to run independent proxy groups in parallel per app.
- **Load-Balance (`load-balance`) Custom Proxy Group Type**: Adds `load-balance` custom proxy groups with Consistent Hashing, Round Robin, and Sticky Sessions strategies and configurable probe intervals, fully integrated with App Rule bindings, live delay testing, transparent DNS alignment, and encrypted backups.
- **Auto-Detected Active Apps & Actual Outbounds in Dashboard Live Lanes**: In administrator mode, Dashboard **Live Lanes** now automatically detects active TCP apps routing through local Mihomo inbounds even without configured rules, displays each app's resolved outbound ranked by activity, and adds overflow pagination while keeping the hub and output lanes stationary (originally contributed by [@VABorgia](https://github.com/VABorgia) in [#16](https://github.com/lprensoft/antlane/pull/16)).

#### Changed

- **Monochrome Vector Antlane Mark in Live Lanes Hub** ([#17](https://github.com/lprensoft/antlane/issues/17)): Replaces the raster app icon in the Dashboard **Live Lanes** center hub with a monochrome vector Antlane mark that adapts cleanly to light, dark, and custom themes.
- **Unified Bundled Icon Font & Monochrome UAC Shield**: Migrates UI icons across the app to a custom bundled WOFF2 icon font for crisper rendering with a theme-adaptive monochrome UAC shield; non-default built-in themes now also style the active sidebar indicator with each palette's accent color.

#### Fixed

- **Dashboard Live Metrics Layout, Rule Menu Wrapping & Chinese Punctuation**: Improves Dashboard metrics responsiveness so the strip stays single-row at the default window width with a smoothly stretching, non-overflowing sparkline; prevents wrapping in the App Rules split menu and normalizes Simplified/Traditional Chinese prose punctuation.
- **Danger-Soft Button Surface Compositing**: Composites translucent danger and warning-hover button backgrounds onto the opaque input surface via `color-mix` so textured or ornamented themes never bleed through while preserving smooth hover transitions.

## [1.9.0] - 2026-12-31

### 中文说明

#### 新增

- **多协议独立代理与链式代理（`dialer-proxy` 前置中转）**：在「代理」页新增多协议导入模式，支持直接粘贴单条分享链接（`vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://` / `hy2://`、`tuic://`、`socks5://` / `socks://`）或单节点 Clash / Mihomo YAML 配置（支持 VLESS、VMess、Shadowsocks、SSR、Trojan、Hysteria、Hysteria2、TUIC、SOCKS5、HTTP、AnyTLS、WireGuard）创建独立代理，解析时自动清理本地文件路径与保留字段并加密存储；同时支持为独立代理配置前置中转（`dialer-proxy`）组建链式代理，可将落地代理的出站流量经由另一独立代理、自定义代理组、订阅策略组或跨订阅节点多跳转发（需启用内置内核，内置环路检测、失效封闭保护及防绕过测速约束），完整接入应用规则、副通道、配置方案与加密备份还原。
- **自定义代理组**：在「代理」页新增轻量级自定义代理组管理，可将多个独立代理、订阅节点、订阅策略组或跨订阅节点按顺序组合为手动选择（`select`）、故障转移（`fallback`）或自动测速（`url-test`，支持配置 60–3600 秒探测间隔与 0–1000 毫秒容差，并复用设置页中的测速地址）策略组；支持在内置内核代理面板中实时切换节点与测速、直接作为前置中转或应用规则/分流目标引用，提供成员缺失时的降级与失效封闭状态提示及普通用户受保护组只读隔离，并完整接入配置方案与加密备份还原。
- **可调整侧边栏宽度与内容区宽度设置**：支持通过拖拽侧边栏右边缘或使用键盘方向键自由调整导航栏宽度（232–360 px，自动为右侧工作区保留至少 668 px 宽度，双击恢复默认并跨会话持久化保存）；同时在「设置」中新增「内容区宽度」选项，支持在窄（1000 px）、中（1200 px，默认）与宽（铺满）之间切换并持久化保存。

#### 变更

- **仪表盘实时通道按代理与直连拆分连接计数**：仪表盘实时通道卡片现按连接实际去向实时拆分展示各应用的代理、直连与阻断活跃连接数，悬停应用节点时同步高亮所有存在活跃流量的输出通道，并在悬浮详情卡片中完整列出各去向明细（兼容副通道分流、内置分流及多路复用 UDP 场景）。
- **侧边栏悬停提示定位与系统日志行高优化**：折叠态侧边栏导航项与底部状态按钮的悬停提示统一调整为右侧弹出，并在侧边栏折叠、调宽或切换内容区宽度后自动重新定位已激活的提示气泡；同时微调系统日志条目行高与标签垂直对齐，提升长日志列表的可读性。

---

### English

#### Added

- **Multi-Protocol Standalone Proxies & Chained Proxy Relay (`dialer-proxy`)**: Extends standalone proxies on the **Proxies** page with a multi-protocol import mode accepting a single share URI (`vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://` / `hy2://`, `tuic://`, `socks5://` / `socks://`) or single-node Clash/Mihomo YAML (supporting VLESS, VMess, Shadowsocks, SSR, Trojan, Hysteria, Hysteria2, TUIC, SOCKS5, HTTP, AnyTLS, and WireGuard), automatically stripping local file-path and reserved fields and storing node configs encrypted. Adds optional `dialer-proxy` chaining for standalone proxies so outbound traffic can hop through another standalone proxy, custom proxy group, subscription group, or cross-profile node via the built-in core—with multi-hop cycle detection, fail-closed broken-chain protection, core-only relay delay testing, and full integration across app rules, Split-Lanes, presets, and encrypted backups.
- **Custom Proxy Groups (`select` / `fallback` / `url-test`)**: Adds lightweight custom proxy group management on the **Proxies** page to combine standalone proxies, subscription nodes/groups, and cross-profile nodes in order into `select`, `fallback`, or `url-test` groups (with configurable 60–3600 s probe interval and 0–1000 ms tolerance reusing the configured delay test URL). Integrates directly with the live built-in core proxy panel for switching and delay testing, can be targeted by `dialer-proxy` relays, app rules, and routing rules, surfaces degraded/broken fail-closed states, enforces standard-user read-only protection on admin-bound groups, and persists across presets and encrypted backups.
- **Resizable Sidebar Width & Content Area Width Setting**: Allows resizing the navigation sidebar between 232 px and 360 px by dragging its right edge or using keyboard arrow keys (reserving at least 668 px for the workspace, double-click to reset, persisted across sessions), and adds a **Content Area Width** setting (**Narrow** 1000 px / **Medium** 1200 px default / **Wide** full width) persisted across sessions.

#### Changed

- **Split Proxy & Direct Live Connection Counts on Dashboard Lanes**: Dashboard **Live Lanes** now break down each app's active connections by actual destination (proxied, direct, and blocked), highlight all active output lanes on hover, and show per-destination totals in the hover detail card (accounting for Split-Lanes, built-in routing, and multiplexed UDP flows).
- **Collapsed Sidebar Tooltip Positioning & System Log Row Height Polish**: Places collapsed sidebar navigation and footer tooltips to the right, dynamically repositions active tooltips when sidebar state or content width changes, and adjusts **System Logs** row height and badge alignment for cleaner readability.

## [1.8.0] - 2026-12-30

### 中文说明

#### 新增

- **手动测速地址与超时配置**：在「设置 → 内置内核」中新增手动测速地址（支持 Google `gstatic`、Cloudflare 预设或自定义 `http://` / `https://` 地址）与单次测速超时（500–15000 ms）。配置仅用于手动节点与分组测速，不会覆盖订阅或分流模板中 `url-test` 策略组的内置测速地址，修改后即时生效且无需重载内核；切换测速地址时自动隔离并清理旧地址的测速结果与在途请求。
- **普通用户模式 UAC 提权盾牌与一键提权**（[#13](https://github.com/lprensoft/antlane/issues/13)）：在普通用户模式下，需要管理员权限的按钮、开关、下拉选择器与分段控件不再仅处于灰色不可点状态，而是统一显示 UAC 盾牌标识并支持直接点击以管理员身份重启提权，同时为纯只读区域保留清晰的权限说明提示。
- **可折叠侧边导航栏**（[#13](https://github.com/lprensoft/antlane/issues/13)）：在标题栏新增侧边栏折叠/展开按钮并支持全局快捷键 `Ctrl+B`（在输入框内自动避让），折叠后切换为紧凑图标模式并通过悬停提示展示页面名称与计数徽标，折叠状态自动持久化保存。
- **连接日志与系统日志跨天日期显示**（[#13](https://github.com/lprensoft/antlane/issues/13)）：在「连接日志」与「系统日志」中，非当日记录自动切换为 `MM-DD HH:MM:SS` 格式显示（当日记录保持紧凑的 `HH:MM:SS`），悬停始终展示包含年份的完整本地日期时间，并在跨午夜或系统时区/夏令时变更时自动刷新显示。

#### 变更

- **仪表盘直连通道动态状态副标题**（[#7](https://github.com/lprensoft/antlane/issues/7)）：仪表盘实时通道中的「直连」卡片副标题现根据当前默认应用策略（直连其他应用或仅白名单/局域网）及实际 DNS 接管状态动态更新，并在未启用全局系统透明 DNS 接管时明确标注本地 DNS 路径，与 DNS 防护状态徽标保持单一事实来源一致。
- **出口 IP 并发竞速探测与超时放宽**：将出口 IP 主探测由顺序轮询升级为错峰并发竞速（最多 3 个探测源并发、2.5 秒错峰启动、单源超时 7 秒、总超时 20 秒，并为在途 `ipquery` 纯净度补充保留宽限窗口），同时放宽 AI 可用性探测超时（追踪探测 8 秒、服务探测 10 秒），显著降低高延迟线路与多跳链式代理下的探测失败率与等待耗时。

#### 修复

- **独立自定义代理误入订阅自动分组与权限误锁定**：在生成内置内核运行时配置时，自动将独立自定义代理（`antlane-custom-*`）与跨订阅静态节点一并从订阅中的 `include-all`、`include-all-proxies`、`include-all-providers` 及空成员回退策略组中隔离，避免独立代理意外混入订阅自动选路组，同时保留显式引用、`dialer-proxy` 链式前置（兼容含前后空格的节点名称）及 `GLOBAL` 模式行为；同步修正系统更新走 `include-all-proxies` 策略组时普通用户无法编辑无关自定义代理的问题。

---

### English

#### Added

- **Configurable Manual Delay Test URL & Timeout**: Exposes manual delay test URL settings (Google `gstatic`, Cloudflare presets, or a custom `http://`/`https://` URL) and per-test timeout (500–15000 ms) under **Settings → Built-in Core**. Applies only to manual node/group delay tests without overriding `url-test` URLs in subscriptions or routing templates, takes effect immediately without reloading the core, and scopes/clears cached delay badges and in-flight tests when the URL changes.
- **Clickable UAC Elevation Shields in Standard-User Mode** ([#13](https://github.com/lprensoft/antlane/issues/13)): Replaces passive disabled-only admin controls across buttons, toggles, selects, and segmented controls in standard-user mode with clickable UAC shield indicators that relaunch Antlane as Administrator on click, while keeping clear read-only permission tooltips for non-interactive controls.
- **Collapsible Navigation Sidebar** ([#13](https://github.com/lprensoft/antlane/issues/13)): Adds a titlebar sidebar toggle button and `Ctrl+B` shortcut (ignored inside editable inputs) to collapse the sidebar into a compact icon rail with hover tooltips (including count badges), persisted across sessions.
- **Cross-Day Date Display in Connection & System Logs** ([#13](https://github.com/lprensoft/antlane/issues/13)): Automatically formats non-today rows in **Connection Logs** and **System Logs** as `MM-DD HH:MM:SS` (while keeping today's rows compact as `HH:MM:SS`), shows the full localized date with year on hover, and refreshes automatically across midnight or system timezone/DST changes.

#### Changed

- **Dynamic Policy & DNS Status in Dashboard Direct Lane Subtitle** ([#7](https://github.com/lprensoft/antlane/issues/7)): Updates the Dashboard Live Lanes **Direct** card subtitle to dynamically reflect the active default app policy and effective DNS path (explicitly indicating local DNS when system DNS is not intercepted by the built-in core), unified with the DNS guard badge state across all 4 locales.
- **Hedged Concurrent Exit IP Probing & Relaxed AI Probe Timeouts**: Upgrades primary exit IP lookup from sequential polling to staggered concurrent hedging (up to 3 concurrent providers, 2.5 s stagger, 7 s per-provider timeout, 20 s total timeout, plus a grace window for in-flight `ipquery` purity enrichment) and raises AI availability probe timeouts (8 s trace / 10 s service probe) to reduce timeouts and latency on high-latency or multi-hop proxy chains.

#### Fixed

- **Standalone Custom Proxy Isolation from Subscription `include-all` Groups**: Automatically excludes standalone custom proxies (`antlane-custom-*`) alongside cross-profile static proxies from subscription `include-all`, `include-all-proxies`, `include-all-providers`, and empty-fallback proxy groups during runtime YAML generation, preventing standalone proxies from leaking into subscription auto-select groups while preserving explicit references, `dialer-proxy` chains (including target names with leading/trailing spaces), and `GLOBAL` semantics; also fixes standard-user edits to unrelated custom proxies being blocked when System Updater targets an `include-all-proxies` group.

## [1.7.1] - 2026-12-28

### 中文说明

#### 修复

- **后台服务运行期间初次连接 Wi-Fi 或租约过期无法获取 DHCP 地址**：在 WinDivert `NETWORK` 层内核过滤表达式中直接排除出站 IPv4 DHCP（UDP 67/68）、未指定源/目的地址（`0.0.0.0`）、组播（`224.0.0.0/4`）与受限广播（`255.255.255.255`），并同步排除出站 IPv6 组播（`ff00::/8`）及链路本地 DHCPv6（`fe80::/10` 的 UDP 546/547，兼容非标准源端口），同时在用户态补齐对应纵深放行，修复 `AntlaneService` 运行时因 WinDivert 回注受限广播丢包导致的 DHCP 广播超时（`Event 1001` / `0x79`），同时保持公网单播、ULA 与 `240.0.0.0/4` 流量继续受应用规则与防泄漏策略管控。
- **应用更新与覆盖安装重写未变更驱动触发杀毒误报拦截及更新完整性加固**：应用内更新改为优先在内存中校验压缩包条目，对目标目录中已存在且 SHA-256 一致的 `WinDivert64.sys`、`WinDivert.dll`、`mihomo.exe` 及 GeoIP 数据文件跳过落盘与重写；NSIS 安装程序覆盖安装时独立校验 `WinDivert.dll`、`WinDivert64.sys` 与 SCM 服务注册状态，驱动未变更时保留现有文件与注册，避免重复写盘与重建驱动触发安全软件拦截。同时将更新暂存目录固定为便于加入白名单的 `current` 路径、为更新器就绪握手引入随机令牌、在替换前二次校验清单内全部暂存与保留文件的存在性和 SHA-256（若文件被隔离或缺失则立即中止并安全回滚），并为疑似杀软拦截错误补充包含固定路径与 SHA-256 的多语言排障提示。

---

### English

#### Fixed

- **DHCP Acquisition Timeouts on Initial Wi-Fi Connect or Expired Leases**: Excludes outbound IPv4 DHCP (UDP 67/68), unspecified addresses (`0.0.0.0`), multicast (`224.0.0.0/4`), and limited broadcast (`255.255.255.255`)—along with outbound IPv6 multicast (`ff00::/8`) and link-local DHCPv6 (`fe80::/10` on UDP 546/547, supporting non-standard source ports)—directly in the WinDivert `NETWORK`-layer kernel filter (with matching user-space safeguards). Fixes DHCP broadcast timeouts (`DHCP-Client Event 1001` / `0x79`) caused by Windows dropping broadcast packets reinjected through WinDivert while `AntlaneService` is running, without relaxing app rules or anti-leak policies on global unicast, ULA, or `240.0.0.0/4` traffic.
- **Antivirus Interception During Updates/Upgrades & Updater Integrity Hardening**: Verifies archive entries in memory during in-app updates and skips rewriting unchanged `WinDivert64.sys`, `WinDivert.dll`, `mihomo.exe`, and GeoIP files whose SHA-256 already matches the installed copies; updates the NSIS installer to independently verify `WinDivert.dll`, `WinDivert64.sys`, and SCM driver registration so unchanged driver files and service registrations are preserved during upgrades rather than rewritten and recreated. Stabilizes staging directories to fixed allowlist-friendly `current` paths, secures updater readiness handshakes with random tokens, re-verifies all manifest-listed staged and preserved files right before replacement (aborting and rolling back cleanly if any file goes missing or is quarantined), and adds localized troubleshooting hints with the fixed path and SHA-256 on suspected antivirus I/O blocks.

## [1.7.0] - 2026-12-27

### 中文说明

#### 新增

- **透明 CLI 命令托管（`antlane shim`）**：新增「应用规则 → 命令托管」子页签与命令行 `antlane shim` 子命令（普通用户与管理员均可使用）。可在用户 `PATH`（`HKCU\Environment\Path`）下为 AI CLI 及常用终端工具（如 `claude`、`codex`、`git`、`curl` 等）生成 `<名称>.exe` 托管入口，启用并重开终端后无需输入 `antlane run` 即可直接经 Antlane 透明代理运行；支持快速 CLI 发现、目标自动检测、独立出口绑定（含策略组/节点、跨订阅静态节点与独立代理）、严格防泄漏与子进程/QUIC/直连选项、即时切换「代理中 / 直通模式」、二进制版本同步（`sync`）及健康体检（`doctor`，检查 `PATH` 顺序、`HKLM` 系统 `PATH` 遮蔽、目标解析与文件哈希一致性）。
- **共享运行时精细进程过滤（命令行 / 工作目录）**：针对 `node.exe`、`python.exe`、`bun.exe`、`deno.exe`、`uv.exe`、`pwsh.exe`、`powershell.exe`、`cmd.exe`、`java.exe` 等共享运行时与脚本宿主，应用规则现支持配置最多 16 条命令行匹配模式（子串或 `*` / `?` 通配符）与最多 16 条 Windows 绝对工作目录（CWD）前缀，并支持「全部满足 (AND) / 任一满足 (OR)」组合条件；「运行中进程」选择器支持展开共享运行时活跃实例并一键预填过滤条件。此类过滤规则仅在服务运行期间动态生效，不安装 WFP 映像级持久网络锁，避免误伤同运行时的其他脚本，完整接入配置方案与加密备份还原。
- **进程血缘检查器与连接诊断一键修复**：在「连接日志」中新增「进程血缘」子页签（仅管理员可见），以实时进程树视图展示最多 128 棵树 / 512 个节点，支持按「受控进程 / CLI 与托管 / 全部活跃」与「仅看有连接」筛选及检索，呈现 `PID / PPID`、存活与已退出墓碑桥接状态、服务端脱敏命令行、工作目录、继承来源徽标、生效规则/目标及近期高频域名 Top 5，并支持一键在实时连接中筛选、创建规则或加入父规则副通道；同时在「实时连接」详情中新增自动连接诊断与一键修复操作（涵盖 QUIC 回退、上游不支持 UDP、IPv6 防泄漏/DNS 重定向/严格会话阻断、Kill Switch 内核离线或指向 `DIRECT`、目标失效、出口守卫阻断、上游错误、DNS 失败封闭与未命中直连，跨方案及历史记录安全保持只读）。
- **按规则出口探测多行本地化悬停卡片**：应用规则列表中的出口探测徽标现提供多行本地化悬停详情卡片，清晰展示出口 IP、归属地、风险评分/网络类型与 AI 服务可用性，并支持长字段自动换行、键盘焦点辅助访问与按 `Escape` 关闭。

#### 变更

- **项目开源许可证切换回 MIT**：项目开源许可证由 MITNC-1.0 切换回标准 MIT License。
- **数据面、规则查找与流量统计性能全面优化**：为日志去重缓存引入容量上限与公平淘汰机制；为 UDP 透明中继引入缓冲区复用、收发公平调度与端口分片反向索引以加速关闭清理；预规范化并复用编译后的规则查表与过滤兄弟进程索引以减少热路径内存克隆；为流量统计引入按小时序列化缓存与增量变更持久化（含不可压缩小时跳过与压缩保护），降低长时运行下的 CPU、内存与磁盘 I/O 开销。

#### 修复

- **轻量模式重开窗口 IPC 丢连、规则缺失与内置内核内存飙升**：修复在轻量模式下关闭并重新打开主窗口时可能发生的 IPC 断连、应用规则列表缺失及内置 mihomo 内核内存异常上涨问题；同步加固代理节点快照版本追踪、手动刷新出错时的旧快照保留、切换配置方案时的竞态与错误态隔离，避免仪表盘残留显示旧方案的当前节点名称或触发无限重试。
- **前端轮询与实时连接事件游标一致性**：序列化强制状态刷新并引入单调版本校验，修复高并发刷新或恢复轮询时过时响应覆盖最新连接事件游标、丢失近期事件或触发组件重复挂载的问题。

---

### English

#### Added

- **Transparent CLI Command Shims (`antlane shim`)**: Adds the **App Rules → CLI Shims** sub-tab and `antlane shim` CLI subcommands (available to both standard users and administrators). Generates `<name>.exe` shim entrypoints managed in User `PATH` (`HKCU\Environment\Path`) so AI CLIs and terminal tools (such as `claude`, `codex`, `git`, and `curl`) run transparently through Antlane without typing `antlane run` every time; includes quick CLI discovery, target auto-detection, per-shim routing (policy groups/nodes, cross-profile static nodes, or standalone proxies), strict anti-leak and child/QUIC/bypass toggles, instant Proxied/Passthrough switching, binary version syncing (`sync`), and health diagnostics (`doctor` checking `PATH` order, `HKLM` system `PATH` shadowing, target resolution, and SHA-256 hash integrity).
- **Fine-Grained Process Filtering for Shared Runtimes (Cmdline / CWD)**: Application rules targeting shared runtimes and script hosts (`node.exe`, `python.exe`, `bun.exe`, `deno.exe`, `uv.exe`, `pwsh.exe`, `powershell.exe`, `cmd.exe`, `java.exe`) can now match up to 16 command-line patterns (substring or `*` / `?` wildcards) and up to 16 absolute Windows working-directory (CWD) prefixes with **All (AND)** / **Any (OR)** combine logic, with live instance expansion and one-click filter prefill in the **Running Processes** picker. Filtered rules operate dynamically at runtime without installing image-level persistent WFP Kill Switch locks so unrelated scripts remain unaffected, and are persisted across presets and encrypted backups.
- **Process Lineage Inspector & Connection Diagnostics with One-Click Actions**: Adds an administrator-only **Process Lineage** sub-tab under **Connection Logs** visualizing up to 128 live process trees / 512 nodes with scope filters (Controlled / CLI & Shims / All Active), active-only toggle, and search, showing `PID / PPID`, live vs. exited tombstone bridges, server-redacted command lines, CWD, inheritance badges, effective rule/target, top 5 recent domains, and one-click actions (filter Live Connections, create rule, or add to parent Split-Lane). Also adds structured root-cause diagnostics and one-click remediation actions in **Live Connections** details (covering QUIC fallbacks, unsupported upstream UDP, IPv6 leak/DNS-redirect/strict-session blocks, Kill Switch offline or `DIRECT` blocks, stale targets, Exit Guard blocks, upstream errors, DNS fail-closed, and unmatched direct traffic, staying safely read-only for cross-preset or legacy records).
- **Localized Multiline Hover Card for Per-Rule Exit Probes**: Replaces single-line tooltips on per-rule exit probe badges in **App Rules** with a localized multiline hover card displaying exit IP, location, risk/network classification, and AI availability, with long-value wrapping, keyboard accessibility, and `Escape` dismissal.

#### Changed

- **Project License Switched Back to MIT**: Reverts the project license from MITNC-1.0 back to the standard MIT License.
- **Data-Plane, Rule Lookup & Traffic Stats Performance**: Bounds log deduplication caches with fair eviction; adds UDP relay buffer reuse, fair send/receive scheduling, and port-sharded reverse indexing for faster socket close cleanup; pre-normalizes compiled rule lookups and shares filtered sibling indices to eliminate hot-path map cloning; and caches serialized hourly traffic-stat deltas with guarded compaction to reduce long-running CPU, memory, and disk I/O overhead.

#### Fixed

- **Lightweight-Mode Reopen IPC Drops, Missing Rules & Mihomo Memory Spikes**: Fixes IPC drops, missing application rules, and built-in mihomo memory spikes when reopening the main window in Lightweight Mode; hardens proxy snapshot version tracking, preserves existing proxy snapshots on manual refresh errors, isolates preset hot-switch races, and prevents stale active node names on the Dashboard or infinite retry loops.
- **Frontend Polling & Recent Connection Event Cursor Consistency**: Serializes forced status refreshes and guards recent-event resume snapshots with monotonic versioning, preventing stale responses from overwriting the event cursor, dropping recent events, or remounting proxy panels unnecessarily.

## [1.6.2] - 2026-12-26

### 中文说明

#### 变更

- **WinDivert 批处理与热路径性能优化**：数据面切换至 `WinDivertRecvEx` / `WinDivertSendEx` 同步批处理收发（含 `NETWORK`、`FORWARD`、`SOCKET`、`FLOW` 层事件批收与缓冲扩容），配合零拷贝 `SendBatch` 发送快路径、零克隆 NAT 改写查表、单次校验和计算及栈上 RST 构造，降低高流量场景下的逐包系统调用、内存分配与重复校验和开销。
- **内置代理内核升级至 v1.19.36**：将随安装包内置的 mihomo 代理内核与默认订阅 User-Agent 升级至 `v1.19.36`（`clash.meta/v1.19.36`）。
- **按钮与行内开关控件视觉统一**：将设置页「发送测试通知」与「管理多入口」统一为标准描边按钮并移除多余箭头；取消静默危险按钮（系统日志「清空视图」、仪表盘「停止」、配置删除等）常态下的加粗与深边框，并为连接日志「清空日志」补齐悬停红色警示反馈；移除分流规则页「隐藏应用绑定」开关的外层描边容器，并将「隐藏应用绑定」与自定义规则 `no-resolve` 开关统一为「文案在左、开关在右」的布局。
- **日志页状态指示与协议列可读性优化**：将连接日志与系统日志右上角的实时状态指示点统一为主题绿色，并将连接日志开关文案与系统日志对齐为「实时刷新 / 已暂停」；连接日志协议列保持 TCP 为中性灰，仅为 UDP 与 DNS 增加低饱和度的纯文字轻着色，方便排查且不干扰车道语义色。

#### 修复

- **软件更新与 Mihomo 内核更新 GitHub API 限流（HTTP 403）**：为应用更新（含内置内核与 CLI 修复）引入静态发布清单，并为应用更新与 Mihomo 内核更新增加免 API 配额的 GitHub 网页回退通道与 `ETag` 条件请求缓存，避免在共享代理节点或运营商 NAT 出口 IP 下因 `api.github.com` 匿名配额耗尽而无法检查或下载更新；同时将限流错误提示改为本地化文案，并按当前代理开关状态给出切换节点、直连重试及预计重置等待时间的指引。
- **界面按钮样式与主题配色变量修复**：修复 Mihomo 内核更新弹窗外链按钮缺失样式导致显示为系统默认按钮的问题，统一分流规则表复制与重置筛选、副通道预设预览与子进程快捷标签及仪表盘出口 IP 按钮的悬停、圆角与键盘焦点样式，对齐下拉清除按钮圆角与悬停过渡，并补全多处未定义的主题 CSS 变量。
- **系统日志级别徽标跳转定位**：修复在系统日志页点击内核日志级别徽标跳转至设置页时未滚动并高亮定位到「内核日志记录级别」配置项的问题。

---

### English

#### Changed

- **WinDivert Batched I/O & Hot-Path Performance**: Switched packet and metadata capture/reinjection across `NETWORK`, `FORWARD`, `SOCKET`, and `FLOW` layers to batched `WinDivertRecvEx` / `WinDivertSendEx` with enlarged kernel queue buffers, a zero-copy in-place `SendBatch` fast path, zero-clone NAT rewrite lookups, single-pass checksum calculation, and stack-allocated RST builders to reduce per-packet syscall, allocation, and duplicate checksum overhead under high throughput.
- **Bundled Proxy Core Upgraded to v1.19.36**: Updated the bundled mihomo core binary and default subscription User-Agent to `v1.19.36` (`clash.meta/v1.19.36`).
- **Unified Button & Inline Toggle Styling**: Standardized the Settings "Send Test Notification" and "Manage Inbounds" actions as bordered buttons (removing the redundant arrow from "Manage Inbounds"); removed bold font weight and heavier resting borders from quiet-destructive buttons (such as System Logs "Clear View", Dashboard "Stop", and Profile "Delete") while adding hover danger styling to Connection Logs "Clear Logs"; removed the outer bordered box around Routing Rules "Hide App Bindings" and aligned both "Hide App Bindings" and the custom-rule `no-resolve` toggle to the app-wide label-left, switch-right layout.
- **Log Page Live Indicator & Protocol Readability**: Unified the live status indicator dot across Connection Logs and System Logs to accent green and aligned the Connection Logs toggle wording with System Logs ("Live" / "Paused"); kept TCP neutral in the Connection Logs protocol column while adding understated text-only color accents for UDP and DNS.

#### Fixed

- **GitHub API Rate Limit (HTTP 403) During App & Mihomo Core Updates**: Added a static release manifest for Antlane updates (including bundled core and CLI repair), zero-API-quota GitHub web fallbacks, and `ETag` conditional request caching across both the Antlane updater and the Mihomo core updater to prevent anonymous `api.github.com` quota exhaustion on shared proxy exit nodes or carrier NAT IPs. Rate-limit error messages are now localized with proxy-aware guidance and estimated reset wait times.
- **UI Button Styling & Undefined Theme Variables**: Fixed the unstyled external release-page button in the Mihomo Core Update modal, unified hover, rounded-rectangle, and keyboard focus-visible states across routing-rule copy/reset actions, split-lane preset preview and child-process quick chips, and the Dashboard exit-IP copy button, aligned the select clear button's corner radius and hover transition, and restored undefined CSS theme variables across DNS, Automation, and inbound connection icon styles.
- **System Logs Log-Level Badge Jump & Highlight**: Fixed clicking the core log-level badge on the System Logs page so it smoothly scrolls to and highlights the "Core Log Level" row in Settings, matching the Dashboard settings shortcuts.

## [1.6.1] - 2026-12-25

### 中文说明

#### 修复

- **内置内核订阅与模板的递归 YAML 锚点合并展开**：将订阅解析、安全加固校验、DNS 配置提取与分流模板处理中的 YAML 合并键（`<<`）展开逻辑升级为自底向上的递归展开（带嵌套深度上限保护），修复包含多层或链式锚点合并的订阅及规则集配置出现字段遗漏、规则集缓存路径未重写或校验失败的问题。
- **内置内核大配置启动与热重载超时及退避重试**：将内置 mihomo 内核的启动就绪与热重载等待超时提高至 30 秒，并将涉及内核重载、预设切换、订阅刷新与内核重置的 IPC 请求超时同步放宽至 90 秒（同时保持紧急解锁 8 秒快速超时不受长操作阻塞）；在重载失败时引入带指数退避的后台看门狗自动重试机制，并在回滚路径对超时、断连或畸形响应等不确定错误采取保守标记，避免大配置或远程规则集下载期间反复失败或触发高频重试。
- **热重载失败与预设切换并发时的路由状态收敛**：统一内置内核模式与自定义分流规则变更后的后续处理流程，在热重载失败、部分保存失败或并发切换配置方案时，确保待生效的策略组选择授权失效与旧连接清理在内核配置代次更新后由手动重载或看门狗可靠补完，且不再干扰目标配置方案的待恢复选择。

---

### English

#### Fixed

- **Recursive YAML Merge Key Expansion for Profiles & Routing Templates**: Upgrades YAML merge key (`<<`) handling across subscription parsing, security hardening, DNS extraction, and routing templates to bounded bottom-up recursive expansion, fixing dropped fields, unrewritten rule-provider cache paths, and validation errors in profiles using chained or multi-source YAML anchors.
- **Built-in Core Startup/Reload Timeouts & Watchdog Backoff**: Raises built-in mihomo startup readiness and hot-reload timeouts to 30 seconds and scopes reload-heavy IPC operations (config saves, preset switches, profile refreshes, and core resets) to 90 seconds while keeping Emergency Unlock isolated at 8 seconds. Adds exponential-backoff watchdog retries for pending reloads and fail-closed rollback error classification for ambiguous failures (timeouts, EOF, or malformed responses) to prevent reload loops during large profile or remote rule-set updates.
- **Reliable Post-Reload Routing Convergence Across Failures & Preset Switches**: Serializes and scopes post-routing-change follow-up (pending proxy-group selection invalidation and stale connection cleanup) per preset so changes to core mode or custom routing rules converge reliably upon manual reload or watchdog recovery after failed or partial saves without clobbering another preset's pending selections.

---

## [1.6.0] - 2026-12-25

### 中文说明

#### 新增

- **应用内副通道分流**：每条代理规则现支持配置最多 16 条按优先级匹配的副通道分流例外，可按衍生子进程名、自定义域名模式（精确域名、`+.` 后缀、`*.` 单级通配）或 4 套可预览域名的内置大流量预设（开发包管理器、GitHub 发布与大文件、AI 模型仓库、IDE 插件市场与更新）将特定流量分流至备用策略组、代理节点、跨订阅静态节点、独立代理、跟随内核默认分流，或经由专用带认证本地直连监听出站（无需开放 WFP 防火墙放行孔洞）。严守目标端口 `53` 与 `853` 永不直连绕过红线，并在未命中流量与内核离线期间保持网络锁严格阻断；同步接入配置方案、加密备份还原与 `antlane run --strict` 严格冲突校验。
- **按规则出口探测与 AI 出口风控守护**：应用规则支持一键手动探测当前实际出口，并可启用按规则的 AI 出口风控守护，基于允许国家、必需 AI 服务可用性、最大风险评分、拒绝机房 IP 及出口漂移锁定（关闭、锁国家、锁精确 IP）持续巡检；支持可选的启动及变更前验放行阻断，在异常触发时可执行仅告警、按规则熔断阻断或零重启自动切备，并在仪表盘提供告警横幅、在实时通道图展示按规则出口与守护详情，完整接入配置方案与备份还原。
- **流量统计域名归属、名称排序与搜索**：流量统计页面由 3 个视图扩展为「规则 / 域名 / 代理 / 应用」4 个视图，新增按「名称 / 上传 / 下载 / 连接数」4 列排序与关键词检索；规则展开行支持在「应用」与「域名」明细间切换，管理员可一键点击「加入副通道分流」跳转至对应规则并预填域名，普通用户模式下自动脱敏隐藏域名明细。
- **Windows 原生桌面告警通知**：新增基于 Windows 原生通知中心的桌面告警提醒，在 AI 出口风控守护触发告警、自动切备、熔断阻断或恢复时即时通知；在轻量模式关闭主窗口后依然生效，同时兼容标准安装版与绿色便携版，并在设置页提供开关、测试通知按钮与备份持久化。

#### 变更

- **应用图标**：桌面应用、安装程序和后台服务换用深蓝底、薄荷绿弧线的新图标，并加宽小尺寸图标的笔画和留白，方便在系统托盘和标题栏中辨认。
- **直连绕过流缓存与拦截器热路径优化**：为未命中或直连绕过的 UDP 与 IPv6 流量引入受容量限制且校验应用包身份的直连流缓存，并优化进程溯源与配置快照读取热路径，降低高并发直连流量场景下的拦截器 CPU 开销。
- **系统日志可点击日志级别徽标**：将系统日志页头部冗余的设置跳转按钮整合为可点击的当前日志级别徽标，点击即可直接跳转并定位至设置页的日志级别选项，精简头部操作区布局。
- **界面文案精简与术语统一**：移除规则表单、设置页、状态横幅、连接日志及订阅集合中标题与提示文案的冗余英文括注，并将中文界面中的「网络锁」及内核更新渠道（正式版 / 预览版）相关术语统一规范，减少界面干扰并提升可读性。

#### 修复

- **连接日志出站节点徽标统一与圆角矩形样式**：统一连接日志中主混合端口行与普通应用规则行的代理出站节点徽标样式，修复主混合端口行因规则名与出站节点同名而隐藏出站徽标及代理链路、命中规则悬停提示的问题，并将出站节点徽标调整为与全应用一致的圆角矩形外观。
- **自动化规则表格水平溢出**：修复窄窗口或长条件文案下自动化规则表格出现水平滚动溢出的布局问题。

---

### English

#### Added

- **Per-App Split-Lane Routing**: Application proxy rules now support up to 16 priority-ordered split-lane exceptions matched by derivative child process names, custom domain patterns (exact, `+.` suffix, `*.` single-level wildcard), or 4 inspectable built-in heavy-traffic presets (Dev Package Managers, GitHub Releases & Assets, AI Model Hubs, IDE Marketplaces & Updates). Secondary targets include proxy groups/nodes, cross-profile static nodes, standalone proxies, built-in auto-routing, or a dedicated authenticated local `DIRECT` listener without opening WFP firewall holes. Strictly enforces the never-direct port `53`/`853` redline and Kill Switch fail-closed protection for unmatched traffic and offline states, with full integration across presets, encrypted backup/restore, and `antlane run --strict` validation.
- **Per-Rule Exit Probing & AI Exit Guard**: Adds on-demand per-rule exit probing and continuous per-rule AI Exit Guard monitoring against allowed countries, required AI availability, maximum risk score, datacenter rejection, and exit drift lock (`Off`, `Country`, or `Exact IP`). Supports opt-in pre-flight blocking until verified and `AlertOnly`, per-rule `Block`, or zero-restart `Failover` actions, surfaced via a Dashboard alert banner and per-rule exit details in Live Lanes, with full preset and backup/restore persistence.
- **Domain Attribution, Name Sorting & Search in Traffic Statistics**: Expands **Traffic Statistics** from 3 tabs to 4 (**Rules / Domains / Proxies / Apps**), adds 4-column sorting (**Name / Upload / Download / Connections**) and keyword search, supports toggling between **Apps** and **Domains** inside expanded rule rows, and provides an administrator one-click **Add to Split-Lane** jump (with domain entries redacted for standard users).
- **Windows Native Toast Alert Notifications**: Delivers native Windows Toast alerts when AI Exit Guard triggers an alert, failover, circuit-breaker block, or recovery. Works even when the main window is closed in Lightweight Mode across both installer and portable builds, with a **Settings** toggle, test notification button, and backup persistence.

#### Changed

- **App Icon**: The desktop app, installer, and background service now use a navy icon with a mint curve. Bolder strokes and wider gaps make the small icon easier to recognize in the system tray and title bar.
- **Direct Bypass Flow Caching & Interceptor Hot-Path Optimization**: Adds capacity-bounded, package-verified direct bypass flow caching for unmatched and direct UDP/IPv6 traffic alongside PID attribution and config snapshot hot-path optimizations to reduce interceptor CPU overhead under heavy direct traffic.
- **Clickable Log-Level Badge in System Logs**: Replaces the redundant settings jump button in the **System Logs** header with a clickable log-level badge that navigates directly to the log-level setting, streamlining the header layout.
- **Streamlined UI Copy & Consistent Terminology**: Removes redundant parenthetical glosses from feature titles and helper messages across rules, settings, status banners, connection logs, and providers, and aligns localized terminology for Kill Switch and core update channels to keep the interface cleaner and easier to read.

#### Fixed

- **Connection Log Outbound Node Badge Consistency & Rounded-Rectangle Styling**: Unifies proxy outbound node display across Mixed Port and App Rule rows in **Connection Logs**, restoring the outbound badge and proxy-chain / matched-rule hover tooltip on Mixed Port rows where the rule name matches the outbound node, and updates the badge geometry to match the app-wide rounded-rectangle style.
- **Horizontal Overflow in Automation Rules Table**: Fixes horizontal table overflow in the **Automation** rules table at narrow window widths or with long condition labels.

---

## [1.5.0] - 2026-12-23

### 中文说明

#### 新增

- **多条件网络自动切换与「恢复之前方案」回退**：将原有 Wi-Fi 自动切换扩展为多条件网络自动化，支持按 Wi-Fi 名称 (SSID)、IPv4 默认网关、本地子网 (CIDR)、网卡 / VPN（支持包含与精确匹配）、DNS 后缀以及 Windows 网络类别（公用 / 专用 / 域网络）触发配置方案切换；支持规则优先级排序、从当前实时网络上下文一键快速填入条件，并自动迁移历史 Wi-Fi 规则。未匹配任何规则时的回退策略新增「恢复之前方案」，同时在网络未变化期间尊重用户手动切换的配置方案。
- **局域网暴露防护**：新增独立于自动切换规则的局域网暴露防护，提供「仅公用网络」（在公用网络或无法获取 Windows 网络类别时触发）与「仅信任匹配网络」（仅在命中标记为“信任局域网”的已启用规则时放行）两种模式。触发防护或在启动初始化阶段，自动将主混合端口与自定义局域网入站临时收窄至 `127.0.0.1` 并清理对应的 Windows 防火墙入站规则，且不覆盖用户已保存的局域网开关配置；同步接入仪表盘、自动化页、本地入口页、设置页、侧边栏状态指示、系统托盘、配置备份还原与命令行 `antlane inbound list`。
- **连接日志展示内置内核实际出站与命中规则**：连接日志列表与详情弹窗现已同步展示内置 mihomo 内核的实际出站决策、代理链路与命中分流规则（例如显示实际命中的直连、具体代理节点及规则负载，而非仅显示透明代理层面的转发动作），并在多入站同源端口并发与筛选/合并视图下保持详情数据实时准确。

#### 变更

- **页面二级标签栏视觉重构**：将代理、规则、分流规则与系统日志页面的二级标签栏重构为下划线标签与圆角矩形计数徽章样式，优化窄窗口下的布局紧凑度并提升计数徽章对比度。

#### 修复

- **修复 ECH 连接绕过域名分流规则与规则变更后旧连接复用的问题**：当浏览器使用 TLS ECH 扩展（例如外部 SNI 为 `cloudflare-ech.com`）发起连接时，优先保留 Fake-IP 映射及安全消歧后的 DNS 真实目标域名参与内置内核分流，避免公共 ECH 外层域名覆盖用户自定义直连或代理规则，同时妥善处理分段或超长 TLS ClientHello、共享 IP 多域名歧义回退与首包读取超时；并在自定义分流规则、分流模板或内核模式热重载后自动关闭内置内核中的旧连接，使已复用的 HTTP/2 等长连接立即按新规则生效，无需重启浏览器。
- **修复浅色与深色主题下的应用图标匹配与低对比度显示问题**：改进 Windows MSIX 应用图标解析逻辑，按当前应用主题优先匹配对应的浅色/深色图标资源、校验 PNG 候选并统一回退优先级；对浅色或深色主题下对比度过低的应用图标进行自适应增强，同时保留品牌主色识别度。

---

### English

#### Added

- **Multi-Condition Network Auto-Switch & Restore-Previous Fallback**: Expands Wi-Fi automation into multi-condition network auto-switching supporting Wi-Fi SSID, IPv4 Default Gateway, Local Subnet (CIDR), Network Adapter / VPN (contains or exact match), DNS Suffix, and Windows Network Category (Public / Private / Domain). Adds priority ordering, one-click quick-fill from live network context, automatic migration of legacy Wi-Fi rules, and a new **Restore Previous** fallback option while preserving manual preset selections until the network changes.
- **LAN Exposure Guard**: Adds an independent LAN protection guard with **Public Network Only** (clamping on Public networks or when Windows network category is unavailable) and **Strict Trusted Only** (allowing LAN only when an enabled rule marked "Trust for LAN" matches) modes. While active or initializing fail-closed, it temporarily clamps the default Mixed port and custom LAN listeners to `127.0.0.1` and cleans up corresponding Windows Firewall rules without modifying saved LAN settings. Integrated across Dashboard, Automation, Local Inbounds, Settings, Sidebar status indicators, System Tray, config backup/restore, and `antlane inbound list` CLI output.
- **Built-in Core Outbound & Matched Rule Visibility in Connection Logs**: Enriches connection log entries and the detail modal with the built-in mihomo core's actual outbound decision, proxy chain, and matched routing rule (such as actual `DIRECT` vs. proxy node/chain and rule payload rather than only the interceptor's forwarding decision), with per-inbound port isolation and live synchronization in filtered or grouped views.

#### Changed

- **Redesigned Sub-Tab Bar with Underline Tabs**: Updates secondary tab bars across Proxies, Rules, Routing Rules, and System Logs to an underline tab style with rounded-rectangle count badges, tighter narrow-window layout, and improved badge contrast.

#### Fixed

- **ECH Domain-Rule Bypass & Stale Connection Reuse After Routing Changes**: Preserves real target domains from Fake-IP mappings and ambiguity-checked DNS lookups when browsers use TLS ECH (such as `cloudflare-ech.com`) instead of allowing the public outer SNI to override domain routing rules, with safe handling for segmented or oversized TLS ClientHello payloads, shared-IP fallback, and initial read timeouts. Automatically closes stale built-in core connections after custom routing rule, routing template, or core mode changes so persistent HTTP/2 connections apply updated rules immediately without restarting the browser.
- **Theme-Matched MSIX App Icons & Low-Contrast Icon Adaptation**: Resolves theme-matched light and dark MSIX app icon variants with PNG candidate validation and unified fallback priority across theme switches, and adapts low-contrast app icons in light and dark themes while preserving brand accent colors.

---

## [1.4.0] - 2026-12-22

### 中文说明

#### 新增

- **应用规则跨订阅绑定静态节点**：应用规则（及默认应用策略、配置方案）现已支持直接绑定任意已导入订阅中的静态代理节点，无需手动合并订阅配置。运行时自动注入对应节点及其静态链式前置依赖（支持最多 8 跳并严格校验环引用、深度上限与合并语法，自动从包含全部节点的策略组与面板选择列表中隔离）；当来源订阅中的目标节点缺失或不可用时，即使未开启网络锁也会直接阻断该规则连接以防止出口漂移，并在界面提供独立的失效提示。同时接入未激活来源订阅的刷新预校验与热重载、订阅删除引用保护、DNS 出站策略对齐、仪表盘与流量统计展示以及备份导入导出校验。
- **应用更新支持显式「使用代理更新」开关**：在设置页新增「使用代理更新」开关以取代原先的隐式代理自动回退；开启后通过运行中的内置代理内核或已配置的外部代理检查与下载应用更新及修复包（普通用户模式下同样经由服务代理桥接生效），关闭时直接连接 GitHub，并同步持久化至配置备份与启动自动检查偏好。

#### 变更

- **普通用户模式权限受限提示统一**：统一各页面（含下拉选择器、分段控件及内置内核更新弹窗）在普通用户模式下禁用管理类操作时的悬停提示文案，提供一致的提权说明。
- **项目开源许可证变更**：项目开源许可证由 MIT 调整为 MITNC-1.0。

#### 修复

- **分流规则编辑器新增按钮高度对齐**：修复分流规则编辑器中新增按钮与相邻表单控件高度不一致的问题。

---

### English

#### Added

- **Cross-Profile Static Node Binding for Application Rules**: Application rules (as well as the default app policy and presets) can now bind directly to static proxy nodes from any imported subscription profile without manual YAML merging. The runtime automatically injects referenced nodes together with their static `dialer-proxy` chains (up to 8 hops, enforcing cycle detection, depth limits, and YAML merge validation, while isolating injected nodes from `include-all` groups and proxy selector lists). When a cross-profile target is missing or unavailable, connections for that rule are blocked fail-closed even without Kill Switch to prevent exit IP jumps, accompanied by a dedicated stale-target tooltip. Also integrates with non-active referenced profile refresh validation and hot reload, profile deletion reference protection, DNS outbound strategy alignment, Dashboard and Traffic Statistics displays, and backup/restore validation.
- **Explicit Update via Proxy Toggle for App Updates**: Replaces implicit proxy auto-fallback with an explicit **Update via Proxy** toggle in **Settings** for checking and downloading app updates and repair packages via the running built-in core or a configured external proxy (including standard-user mode via the service proxy bridge); connects directly to GitHub when disabled, with fresh startup check preferences and backup/restore persistence.

#### Changed

- **Unified Standard-User Elevation Tooltips**: Unifies hover tooltips across disabled administrator-only controls on all pages (including dropdowns, segmented controls, and the built-in core update dialog) in standard-user mode with a consistent elevation prompt.
- **Project License Updated to MITNC-1.0**: Updates the project license from MIT to MITNC-1.0.

#### Fixed

- **Routing Rule Composer Button Height Alignment**: Aligns the add button height in the routing rule composer with adjacent form controls.

---

## [1.3.0] - 2026-12-21

### 中文说明

#### 新增

- **自定义 DNS 分流策略**：设置页新增自定义域名分流 DNS 策略配置（每行按 `域名模式 = 上游服务器` 填写），支持 `+.`、`*.`、中间段与多层通配符、`geosite:` 与 `rule-set:` 表达式、逗号分隔组合域名以及 `domain:`、`suffix:`、`full:` 自动标准化。自动为裸 IPv6 上游补齐方括号，在代理模式下自动追加 `#DIRECT` 标签（直连模式除外），自动同步 `fake-ip-filter` 豁免列表；配置加载、热重载与备份还原时严格校验并拒绝无效或重复策略，普通用户模式下自动脱敏隐藏。
- **Windows NRPT 分流 DNS 自动同步**：设置页新增「跟随系统 NRPT 分流 DNS」开关，自动读取 Windows 名称解析策略表（如 Tailscale MagicDNS、企业 VPN 等），严格遵循域组策略覆盖本地策略的原生互斥语义，并保留显式 NRPT 豁免规则及其下属 `geosite:cn,private` 与本地子域分类（如私有地址反向解析）。通过精确的域名匹配优先级修复确保「自定义规则 > Windows NRPT > 内置规则」三层优先级一致，每 4 秒后台轮询实现无重启热重载，在设置页提供实际生效规则的只读预览，并在普通用户模式下脱敏隐藏。
- **侧边栏自动化状态指示器**：侧边栏自动化导航项新增紧凑实时状态指示点与悬停提示，实时反映当前自动化任务运行或告警状态。

#### 变更

- **侧边栏底部紧凑防护状态与权限切换入口**：将防护状态展示由顶部标题栏迁移至侧边栏底部紧凑状态行，提供各防护状态的细分说明提示，并支持桌面端悬停切换与触控设备常驻可见的「管理员 / 普通用户」权限切换入口。

#### 修复

- **内置内核更新事务在 Windows 短暂文件锁下的恢复健壮性**：加固内置 mihomo 内核更新事务恢复逻辑以抵御短暂文件占用，将挂起事务读取改为异步执行，并保护排队备份拷贝产生的临时文件。
- **出口 IP 的 Gemini 地区可用性探测与官方区域列表对齐**：修复出口节点 Gemini 地区探测解析逻辑（完善 `vXmutd` 分隔符配对），并将支持与受限地区映射对齐至 Google 官方 Gemini 可用区域清单。
- **深色 Mica 悬停提示阴影与提示行图标对齐**：消除深色模式 Mica 窗口下自定义全局提示框的异常阴影光晕，并修正提示行内图标的对齐与间距。
- **仪表盘实时通道图悬停卡片裁切与尺寸同步**：修复实时通道图悬停详情卡片在容器边缘被裁切的问题，并在列表变动及工作区尺寸变化时保持卡片定位同步。

---

### English

#### Added

- **Custom DNS Split-Routing Policies**: Adds user-configurable DNS split-routing rules in **Settings** (`pattern = server1, server2`, one per line), supporting `+.`, `*.`, mid-domain and multi-level wildcards, `geosite:` and `rule-set:` expressions, comma-separated domain groups, and automatic normalization of `domain:`, `suffix:`, and `full:` prefixes. Automatically brackets bare IPv6 upstreams, appends `#DIRECT` tags outside direct-only mode, syncs `fake-ip-filter` exemptions, strictly rejects invalid or duplicate saved policies across load, hot-reload, and backup restore, and redacts policy data in standard-user mode.
- **Automatic Windows NRPT Split-DNS Synchronization**: Adds a **Follow Windows NRPT Split-DNS** toggle in **Settings** to sync Windows Name Resolution Policy Table rules (such as Tailscale MagicDNS and corporate VPNs). Enforces native GPO-over-Local exclusivity, preserves explicit NRPT exemption rules along with underlying `geosite:cn,private` and local subdomain classifications (such as private reverse-DNS lookups), and maintains strict three-tier precedence (`Custom > Windows NRPT > Built-in`) via exact domain-trie precedence repair. Polls for changes every 4 seconds for zero-restart hot reload, shows a read-only preview of actually effective synced rules in **Settings**, and redacts them in standard-user mode.
- **Sidebar Automation Status Indicator**: Adds a compact live status dot and tooltip to the **Automation** sidebar navigation item reflecting real-time automation state and warnings.

#### Changed

- **Compact Sidebar Footer Protection Status & Privilege Switcher**: Moves the protection status indicator from the title bar into a compact sidebar footer row with per-state status tooltips, hover-swap **Administrator / Standard User** privilege switching on desktop, and touch-visible switching on touch devices.

#### Fixed

- **Built-in Core Transaction Recovery Under Transient Windows File Locks**: Hardens built-in mihomo update transaction recovery against transient Windows file locks, makes pending transaction reads asynchronous, and guards temporary files created by queued backup copies.
- **Exit-IP Gemini Region Probe & Official Availability Alignment**: Restores exit-IP Gemini region probing (pairing `vXmutd` delimiters) and aligns supported and restricted region mapping with Google's official Gemini availability list.
- **Dark Mica Tooltip Shadow Glow & Hint-Line Icon Alignment**: Removes unwanted dark-mode Mica shadow glow on custom global tooltips and fixes icon alignment and spacing inside hint lines.
- **Dashboard Live Lanes Hover Card Clipping & Resize Sync**: Fixes hover detail card clipping at container boundaries in the Dashboard live lane map and keeps card positioning synchronized across list updates and workspace container resizes.

---

## [1.2.0] - 2026-12-20

### 中文说明

#### 新增

- **托管自定义本地代理入口**：支持新增并统一管理最多 16 个自定义本地代理入口（`Mixed` / `SOCKS5` / `HTTP`），可独立配置仅本机或局域网监听、可选用户名密码认证、UDP 转发、局域网直连绕过、固定出口覆盖与故障阻断保护，热重载时校验协议与配置指纹。开放局域网监听时自动通过 Windows 防火墙接口同步入站规则（卸载时自动清理）；同步接入连接日志、流量统计、配置备份还原、系统托盘「本地入口」子菜单（一键复制代理地址与跳转管理）以及命令行 `antlane inbound list [--json]` 与 `antlane inbound url <名称或UUID>`。
- **默认 Mixed 端口支持局域网监听与防火墙联动**：为内置默认 Mixed 端口新增独立的局域网访问开关，贯穿设置页、仪表盘、本地入口页、系统托盘（显示 `LAN` 标记）、命令行与配置备份；开关变更或端口调整时自动创建、校验并清理对应的 Windows 防火墙规则，在规则不同步时向界面与命令行提示状态漂移。
- **远程订阅支持 Base64 与分享链接节点列表**：HTTP/HTTPS 远程订阅在新增及手动/定时刷新时，除 Clash/mihomo YAML（含 YAML 合并键）外，现已支持自动识别并转换返回 Base64 编码或明文分享链接节点列表的订阅地址（支持常见 `vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://`、`tuic://`、`socks5://` 协议，单次远程订阅最多解析 2048 个节点并保留流量用量、到期时间与更新间隔等响应头信息），自动拒绝非订阅 JSON 或异常状态错误页，并同步更新订阅弹窗说明。

#### 变更

- **全局主题化圆角悬停提示**：将桌面端原生的浏览器默认文字提示统一替换为跟随应用主题令牌的自定义圆角提示框，支持键盘焦点辅助访问、按 `Escape` 关闭、平滑切换目标以及锚点滚出可视区域后自动隐藏。
- **系统托盘多行状态提示**：将系统托盘图标的悬停提示由单行长文本重构为紧凑的 2 至 3 行结构（依次展示运行状态与权限模式、当前配置方案与内核模式、以及已开启的 Mixed 端口；离线与启动阶段统一为 2 行），在四套语言下依据 Windows 127 个 UTF-16 字符上限动态分配方案名展示预算，尽可能保留完整方案名且不截断端口信息。

---

### English

#### Added

- **Managed Custom Local Inbound Listeners**: Adds unified management for up to 16 custom local proxy listeners (`Mixed` / `SOCKS5` / `HTTP`) with per-listener localhost or LAN scope, optional username/password authentication, UDP forwarding, LAN bypass, fixed exit target override, fail-closed protection, and hot-reload protocol/config fingerprint verification. Automatically synchronizes Windows Firewall inbound rules for LAN listeners (with cleanup on uninstall), and integrates with Connection Logs, Traffic Statistics, config backup/restore, the **Local Inbounds** system tray submenu (one-click copy URL and jump to management), and CLI commands (`antlane inbound list [--json]` and `antlane inbound url <name|UUID>`).
- **LAN Access & Automatic Firewall Sync for Default Mixed Port**: Adds an independent Allow LAN toggle for the default built-in Mixed port across Settings, Dashboard, Local Inbounds, the system tray (with a `LAN` indicator), CLI, and backups. Automatically creates, verifies (via the Windows Firewall COM API), and removes matching Windows Firewall rules when LAN access or the port changes, surfacing firewall sync drift directly in the UI and CLI.
- **Base64 and Share-URI Support for Remote Subscriptions**: Remote HTTP/HTTPS subscriptions (on add as well as manual and scheduled refresh) now automatically detect and convert Base64-encoded and plaintext proxy share-URI node lists in addition to Clash/mihomo YAML (including YAML merge keys), supporting `vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, and `socks5://` (up to 2,048 nodes per remote subscription while preserving `Subscription-Userinfo`, update interval, and profile metadata headers). Rejects non-Clash JSON and error-status payloads cleanly and updates the subscription dialog hint.

#### Changed

- **Custom Themed Global Tooltips**: Replaces native browser `title` hover tooltips across the desktop UI with a unified rounded-rectangle tooltip styled with app theme tokens, supporting keyboard focus accessibility, `Escape` dismissal, smooth target transitions, and automatic occlusion when anchored controls scroll out of view.
- **Compact Multi-Line System Tray Tooltip**: Refactors the system tray icon hover tooltip from a single long line into a compact 2–3 line layout across all four locales (engine status & privilege level, active preset & core mode, and Mixed port when active; 2 lines when offline or starting), dynamically budgeting preset name width against Windows's 127 UTF-16 code unit limit to preserve longer preset names without truncating the port line.

---

## [1.1.0] - 2026-12-20

### 中文说明

#### 新增

- **Windows 11 Mica 窗口材质**：在 Windows 11 上为主窗口标题栏与侧边栏启用原生 Mica 背景材质，跟随应用浅色/深色主题及系统主题变化实时切换，内容区保持纯色面板以保证阅读清晰度；在 Windows 10 上自动回落为纯色背景。
- **仪表盘实时通道图**：仪表盘新增「应用 → Antlane → 出口」三段式通道图，实时展示当前活动的透明代理应用与 WSL 2 通道（连接刚结束时短暂保留淡出防抖动），以流动光点体现活跃度与实时吞吐；悬停应用可高亮通道并查看程序路径（或 MSIX 包名）、命中规则、代理目标、连接数、实时流量及网络锁状态。内置内核不可用时，已开启网络锁的应用通道会实时转向拦截出口；普通用户模式下显示提权提示与管理员重启入口。

#### 变更

- **界面全面焕新与布局重构**：采用合并自绘标题栏与更轻量的侧边栏导航，全局主题新增随防护状态变化的氛围色（正常绿、网络锁接管或驱动异常琥珀、暂停灰、离线红）；重组仪表盘为精简状态标题区、横向实时指标条与对称信息卡片，并将配置方案并入「路由与入口」卡片；同步翻新应用规则、连接日志、配置方案及设置等页面，统一控件圆角、悬停操作、危险按钮默认中性交互与列表层级，并在普通用户模式下保留受限功能的只读可见性。
- **内置内核内存与连接生命周期优化**：为内置 mihomo 内核启用默认内存与 GC 调优（`GOGC=50`、`GOMEMLIMIT=256MiB`，支持环境变量覆盖），在无需进程匹配时关闭冗余进程扫描并优先复用 `GeoIP-CN` 规则集合；优化连接状态轮询复用与健康探测缓存，并为透明代理与 WSL TCP 中继启用 Keepalive 与半关闭超时回收，降低长时运行的内存占用。
- **CLI 工具规则校验与共享目录网络锁保护**：WFP 网络锁的同级 `.exe` 目录扫描自动跳过 `%USERPROFILE%\.local\bin`、`.cargo\bin`、`scoop\shims`、`npm` 及受信任的系统共享工具目录，避免锁定单个 CLI 程序时误伤同目录其他工具；拒绝在应用规则中保存 `.cmd` / `.bat` / `.ps1` / `.js` 等脚本包装器，导入旧版配置备份时自动跳过历史脚本规则并给出提示而不中断还原；规则表单针对脚本包装器、共享运行时（如 `node.exe` / `python.exe` / `pwsh.exe`）与 `npm` 路径新增内联指引，建议改用原生 `.exe` 或 `antlane run --fail-closed`。
- **随包预置全部 Geo 规则数据库**：安装包与便携版随包分发并校验最新版 `geoip.metadb`、`geoip.dat` 与 `geosite.dat`（打包与应用内更新均保留归档修改时间），运行时自动同步缺失或较新的数据库至内核目录并保留用户已更新的较新文件，开箱即用。

#### 修复

- **内置内核替换与探测时的 Windows 文件锁冲突**：为内置 mihomo 内核替换、改名副本同步与二进制探测补充异步退避重试与异常取消时的自动回滚保护，避免杀毒软件扫描或刚退出的进程短暂占用文件导致更新或启动失败。
- **代理节点测速按钮中文字体回退异常**：修复节点延迟按钮在「测速」「超时」等非数字文案上因使用等宽字体而在 Windows 上回退为宋体导致显示发虚或锯齿的问题。

---

### English

#### Added

- **Windows 11 Mica Window Backdrop**: Enables the native Mica backdrop for the main window title bar and sidebar on Windows 11, following app light/dark and system theme changes live while keeping the workspace opaque for legibility; automatically falls back to a solid background on Windows 10.
- **Dashboard Live Lanes**: Adds an "app → Antlane → outcome" lane map on the Dashboard showing active transparent-proxy apps and the WSL 2 lane (with brief idle fade-out after connections close) and flowing dots reflecting live throughput. Hovering an app highlights its lane and shows a detail card with the executable path (or MSIX package), matched rule, proxy target, active connections, live traffic, and Kill Switch state. When the built-in core is unavailable, Kill Switch app lanes switch to the block outcome in real time; in standard-user mode, an elevation prompt and restart-as-administrator button are shown instead.

#### Changed

- **UI Visual Refresh & Layout Redesign**: Adopts a merged custom title bar, lighter sidebar navigation, and ambient theme colors reflecting the protection state (green when protected, amber when Kill Switch takes over or the driver is degraded, grey when paused, red when offline). Reorganizes the Dashboard into a streamlined status header, horizontal live metrics strip, and balanced summary cards with Presets integrated into "Routing & Mixed Port". Refreshes Application Rules, Connection Logs, Presets, Settings, and other pages with unified control geometry, hover-revealed row actions, quiet-danger buttons, flatter list surfaces, and read-only visibility for restricted features in standard-user mode.
- **Built-in Core Memory & TCP Relay Optimization**: Applies default Go GC limits (`GOGC=50`, `GOMEMLIMIT=256MiB`, respecting existing environment overrides) to the built-in mihomo core, disables redundant `find-process-mode` lookups when rules do not require process matching, and prefers existing `GeoIP-CN` rule providers. Reuses a persistent controller connection for polling, caches SOCKS5 health probes, and enables TCP keepalive with half-close timeouts on transparent-proxy and WSL relays to reduce long-running memory accumulation.
- **CLI Tool Rule Validation & Shared Directory Kill Switch Protection**: WFP Kill Switch sibling `.exe` scans now skip shared CLI directories (such as `%USERPROFILE%\.local\bin`, `.cargo\bin`, `scoop\shims`, `npm`, and trusted system tool directories) so locking a standalone CLI binary does not block unrelated tools in the same folder. Rejects non-`.exe` script wrappers (`.cmd`, `.bat`, `.ps1`, `.js`, etc.) in app rules, gracefully skips legacy script-wrapper rules with a notice during backup restore, and adds inline guidance in the Application Rules form for script wrappers, shared runtimes (`node.exe`, `python.exe`, `pwsh.exe`), and `npm` paths recommending native `.exe` binaries or `antlane run --fail-closed`.
- **Bundle All Geo Rule Databases**: Portable ZIP and NSIS installers now ship and verify the latest `geoip.metadb`, `geoip.dat`, and `geosite.dat` files (preserving archive timestamps across packaging and in-app updates), syncing missing or newer databases into the Mihomo data directory at runtime while preserving newer user-updated files.

#### Fixed

- **Transient Windows File Lock Failures When Replacing or Probing Core Binaries**: Adds non-blocking async retry backoff and cancellation-safe rollback guards for built-in mihomo binary replacement, custom alias syncing, and probing, preventing failures when antivirus scanners or exiting processes briefly hold file locks.
- **Proxy Node Delay Button CJK Font Fallback**: Fixes localized non-numeric labels ("Test" / "Timeout") on proxy node latency buttons falling back to SimSun on Windows due to monospace font styling.

---

## [1.0.1] - 2026-12-19

### 中文说明

#### 变更

- **权限切换重启保留当前页面与视图状态**：从侧边栏、页面横幅、设置页或系统托盘在「普通用户」与「管理员」模式之间切换重启时，不再强制跳回仪表盘，自动恢复原主页面、页面子页签（代理节点、分流规则、系统日志与流量统计维度及时间范围）以及滚动位置（覆盖主工作区与系统日志、实时连接、生效分流规则的独立滚动容器）；新窗口在首屏恢复目标视图后再显示以避免仪表盘闪烁，滚动恢复会等待异步数据加载就绪并在用户主动操作时立即让位，同时将连接记录首屏拉取上限调整为 400 条以匹配保留历史并支持较深位置恢复。

#### 修复

- **WinDivert 伪造包回环与热路径 CPU 占用异常**：修复拦截器对伪造网络包处理可能触发回环的问题，通过报文生存时间与跳数校验精准丢弃异常包而不全局放过第三方伪造流量；优化热路径进程归属查询，引入双栈 SYN 精确缓存与 UDP 进程查询记忆化，避免频繁扫描系统内核连接表导致的 CPU 占用偏高。
- **NAT 连接关闭窗口生命周期与快速重连冲突**：重构透明代理与子系统代理的 NAT 流生命周期状态管理，以原子位掩码与代际版本号严格隔离过期中继清理守卫，修复连接关闭宽限期内被过早回收、快速直连重连时反向端口保留冲突或 ACK 被旧流误劫持的问题。

---

### English

#### Changed

- **Preserve Active View Across Privilege Relaunches**: Switching between **Standard User** and **Administrator** mode from the sidebar, page banners, **Settings**, or the system tray now restores the previous page, active sub-tab (**Proxies**, **Routing Rules**, **System Logs**, and **Traffic Statistics** breakdown/time range), and scroll position (including independent scroll containers in **System Logs**, **Connections**, and active **Routing Rules**) instead of returning to the **Dashboard**. The relaunched window restores the target view before showing to avoid Dashboard flicker, waits for asynchronous page data readiness while yielding immediately to user input, and fetches 400 initial connection records to match the retained history depth for deep scroll restoration.

#### Fixed

- **WinDivert Impostor Packet Loops & Hot-Path CPU Usage**: Prevented packet re-injection loops by validating IPv4 TTL and IPv6 hop limit on impostor packets without globally excluding third-party traffic, and reduced hot-path CPU overhead by avoiding redundant kernel TCP/UDP table scans through exact dual-stack SYN attribution caching and UDP PID lookup memoization.
- **NAT Closing-Window Lifecycle & Direct Reconnect Conflicts**: Hardened transparent-proxy and WSL NAT flow lifecycles with atomic generation-fenced cleanup guards, fixing premature teardown during the closing grace window, stale guard reactivation, reverse-port reservation collisions, and ACK hijacking during rapid direct reconnects.

---

## [1.0.0] - 2026-12-18

### 中文说明

#### 新增

- **默认应用策略**：支持按配置方案为未命中任何显式应用规则的程序设置默认网络策略（直连、代理或阻止），并在流量统计中单独归类为默认策略流量。启用默认代理或默认阻止时，自动豁免系统根目录组件、安全防护服务、内核与自身进程、受保护系统进程以及回环、私有局域网与非公网地址（透明 DNS 查询仍严格遵循 DNS 代理策略）；默认代理在内置内核不可用时自动回退直连，默认阻止仅在运行时透明拦截层生效而不下发持久化系统防火墙锁规则，避免误阻断整机网络。
- **多配置方案与多入口快捷切换**：新增配置方案管理页、仪表盘顶部方案卡片、系统托盘右键配置方案子菜单及命令行配置方案查看与切换子命令（`antlane preset list` 与 `antlane preset use`），支持创建、复制、编辑与切换最多 32 套独立方案（保留不可删除的默认方案并从旧版单配置自动无损迁移）。每套方案独立保存默认应用策略、应用规则、当前订阅、分流模板、核心模式及各策略组节点选择，支持同订阅下不同出口方案即时切换并清理存量连接；切换前校验订阅、模板与代理引用完整性，默认限制普通用户切换并支持管理员按方案显式授权。
- **Wi-Fi 自动化切换方案**：新增自动化管理页与仪表盘快捷开关卡片，由后台服务基于原生无线网络事件持续监听已连接的无线网络名称（关闭系统托盘界面后仍继续生效），支持多网卡匹配、防抖处理、边沿触发、手动覆盖保护以及离开匹配网络后的回退策略（保持当前方案或切回默认方案）；检测到系统位置权限受限时提供明确指引。
- **内置代理内核手动在线更新**：在设置页内置代理内核区域新增在线更新弹窗，支持管理员按稳定版与测试版通道检测、下载并安装托管内核更新，内置摘要校验、切换前配置预检、失败自动回滚以及一键恢复安装包内置版本，与用户自定义外部内核保持隔离，并自动同步内核自定义改名副本。

#### 变更

- **内置代理内核升级至 v1.19.35**：将随安装包内置的 mihomo 代理内核与默认订阅 User-Agent 升级至 `v1.19.35`。
- **仪表盘实时状态改为活动连接与活动应用**：首页实时状态卡片的两个核心指标由累计代理连接数与整机追踪进程数调整为实时「活动连接」（当前活跃的透明代理连接与混合端口及子系统端口连接总数）与「活动应用」（按可执行文件去重统计的当前活跃透明代理应用数），零逐包热路径额外开销且兼容普通用户脱敏视图；当内置内核连接轮询持续不可用时自动显示为未知横杠而非停留过期数值。
- **仪表盘顶部信息架构与全局术语统一**：首页顶部新增对称布局的配置方案与自动化快捷卡片，将原状态横幅精简为标题栏状态胶囊（仅在服务离线、引擎暂停或驱动异常时展示告警横幅），自动化入口采用闪电触发图标（无线网络状态行保留无线图标）；全局统一将旧称订阅配置调整为订阅管理与当前订阅，并统一子页签上方间距、状态胶囊圆角与卡片内边距。
- **配置备份升级至第三版结构**：完整配置备份与还原现涵盖多配置方案、默认应用策略与无线网络自动化规则，导入前统一校验方案与规则引用并在还原后自动重新同步后台自动化状态，同时保持对旧版第一版与第二版备份文件的向后兼容。

#### 修复

- **系统休眠与睡眠唤醒后的网络与内核自动恢复**：新增系统电源休眠与唤醒事件监听（覆盖传统 S3/S4 休眠、现代待机与系统服务电源事件），设备唤醒后自动等待默认网关就绪、刷新系统 DNS 缓存与过期连接及转发缓存、清理内置内核失效连接并执行带失败退避的内核恢复流程，同时隔离跨休眠周期事件并避免重试时中断新建立的正常连接，解决休眠唤醒后代理与 DNS 解析异常的问题。
- **混合端口与透明代理同源端口归属冲突**：修复内置内核连接对账阶段优先按源端口匹配透明代理流导致与透明代理源端口相同的混合端口或子系统混合端口连接被错误吞并的问题，现优先按入站监听器识别混合端口与子系统端口连接，避免活动连接数漏算或流量被错误归属至桌面应用。

#### 安全

- **内核托管更新崩溃恢复与路径隔离**：内置内核在线更新与重置内置版本采用三阶段事务日志与祖先路径符号链接校验，拒绝在未决恢复状态下继续实时重载或预检，并提供损坏托管内核的一键隔离恢复。
- **配置方案切换事务一致性与权限边界加固**：为配置方案编辑、切换及关联配置修改统一引入并发版本令牌与提交事实恢复日志，切换时执行静态预检与动态代理集合二次权限鉴权、策略组回读收敛以及透明 DNS 与严格规则重新对齐；离线紧急解锁同步关闭自动化并全方案安全降级；加密配置备份导入全程与自动化协调器串行化并强制校验密文完整性。

---

### English

#### Added

- **Default App Policy**: Added per-preset fallback policies (**Direct**, **Proxy**, or **Block**) for applications that do not match any explicit App Rule, with dedicated default-policy attribution in **Traffic Statistics**. **Proxy** and **Block** automatically exempt Windows system-directory components, Windows Defender, kernel/self processes, protected processes, loopback, private LAN, and non-global addresses (while transparent DNS continues to follow DNS proxy policy). Default **Proxy** fails open to direct when the built-in core is unavailable, and default **Block** operates strictly in the runtime interceptor without installing persistent WFP rules.
- **Configuration Presets & Quick Switching**: Added a **Presets** management page, top-row Dashboard preset card, system tray **Presets** submenu, and CLI commands (`antlane preset list` and `antlane preset use`) supporting up to 32 presets (with a built-in non-deletable `Default` preset and lossless migration from legacy single-config setups). Each preset stores its own default app policy, App Rules, active subscription, routing template, core mode, and proxy-group selections, enabling fast exit switching across presets under the same subscription with active connection resets, reference integrity checks before switching, and per-preset opt-in authorization for standard users.
- **Wi-Fi Automation**: Added an **Automation** page and Dashboard quick-toggle card backed by native Windows WLAN event monitoring in the background service (continuing to run when the tray UI is closed). Supports SSID-to-preset rules, multi-adapter matching, debouncing, edge-triggered switches, manual-override preservation, fallback policies (**Keep Current** or **Switch to Default**), and guidance when Windows location permissions restrict SSID access.
- **Built-in Proxy Core Online Updates**: Added a manual core update modal under **Settings → Built-in Proxy Core** allowing administrators to check, download, and install managed updates from Stable or Alpha channels with SHA-256 verification, pre-swap config validation, automatic rollback on failure, and one-click reset to the bundled binary while staying isolated from custom external binaries and syncing custom renamed copies.

#### Changed

- **Bundled Proxy Core Upgraded to v1.19.35**: Updated the bundled mihomo core binary and default subscription User-Agent to `v1.19.35`.
- **Dashboard Live Active Connections & Active Apps**: Replaced the cumulative proxied counter and machine-wide tracked PID count on the Dashboard **Live Status** card with real-time **Active Connections** (live transparent-proxy flows plus live mixed-port and WSL mixed-port connections) and **Active Apps** (unique active transparent-proxy applications deduplicated by executable), with negligible overhead and full standard-user compatibility. When core connection polling becomes stale or unavailable, active connections degrade cleanly to `-` instead of showing outdated counts.
- **Dashboard Top-Row Architecture & Unified Terminology**: Added symmetrical **Preset** and **Automation** quick cards at the top of the Dashboard, streamlined the normal-state status indicator into a header pill (showing the banner only when offline, paused, or degraded), switched Automation entry icons to a trigger bolt icon (retaining the Wi-Fi icon for network status), unified subscription terminology across navigation and cards, and harmonized sub-tab header spacing, pill radii, and card padding.
- **Backup Schema v3**: Extended full configuration backup and restore to include presets, default app policies, and Wi-Fi automation rules with unified reference validation and post-restore automation resynchronization, while maintaining backward compatibility with schema v1 and v2 backups.

#### Fixed

- **Automatic Network & Core Recovery After System Sleep/Hibernate**: Added Windows suspend/resume power monitoring (covering traditional S3/S4 sleep/hibernate, Modern Standby, and Windows Service power events) to wait for default gateway readiness after resume, flush the Windows DNS cache and stale NAT/relay caches, clear dead built-in core connections, and recover the core with failure backoff and suspend-cycle fencing without interrupting newly established live connections on retry.
- **Source-Port Collision Between Mixed-Port and Transparent Flows**: Fixed connection reconciliation matching transparent flows by `(protocol, source_port)` before checking mixed-port and WSL mixed-port inbound listeners, preventing colliding source ports from dropping active connection counts or misattributing WSL/mixed-port traffic to Windows desktop applications.

#### Security

- **Crash-Safe Core Update Transactions & Path Isolation**: Protected managed core updates and resets with three-stage recovery journals, NTFS symlink/reparse-point ancestor checks, live reload/preflight guards while recovery is pending, and quarantined force-reset recovery back to the bundled binary.
- **Preset Transaction Integrity & Authorization Hardening**: Enforced concurrency revision tokens, commit-fact recovery journals, two-phase authorization checks covering static references and dynamic proxy providers, post-reload readback convergence with transparent DNS and strict-policy realignment, fail-closed automation disable during offline emergency unlock, and serialized encrypted backup import with strict integrity verification.

## [0.9.0] - 2026-12-15

### 中文说明

> 特别感谢 [@wansyu](https://github.com/wansyu) 通过 [#4](https://github.com/lprensoft/antlane/pull/4) 贡献了 `antlane run` 命令行透明代理启动器及多项核心安全加固。

#### 新增

- **命令行透明代理启动器（`antlane run`）**：普通用户与管理员均可通过 `antlane run` 为单次命令及其衍生子进程树指定策略组、代理节点或独立代理服务器，无需更改系统代理或添加永久应用规则，并在「流量统计」中单独归类为「命令行启动」。支持严格边界参数解析、批处理脚本安全校验、后台运行（`-d`）、严格防泄漏模式（`--strict` / `--fail-closed`）、等待整棵子进程树退出（`--wait-children`）与脱敏预览（`--dry-run` 默认隐藏命令参数，仅在传入 `--show-args` 时明文显示）；四语 NSIS 安装程序支持将 `antlane.com` 目录加入系统 `PATH`，旧版应用内升级后缺失该文件时亦可在「设置」中一键校验补全或直接使用 `antlane.exe run`（主体由 [@wansyu](https://github.com/wansyu) 在 [#4](https://github.com/lprensoft/antlane/pull/4) 贡献）。
- **已安装应用选择器与快捷方式 / MSIX / 执行别名自动解析**：在「应用规则」新增与编辑流程中提供「选择已安装应用」弹窗，直接枚举本机已安装的 MSIX 商店应用与传统桌面应用并展示应用图标；浏览本地文件时支持自动解析 `.lnk` 快捷方式（拦截非直接目标的 Shell 启动器）、`.msix` / `.msixbundle` 安装包以及 `AppExecLink` 应用执行别名，自动切换匹配模式并预填规则名称。
- **手动更新代理集合与规则集合**：在「代理节点」新增「代理集合」（`proxy-providers`）子页签、在「分流规则」新增「规则集合」（`rule-providers`）子页签，支持搜索过滤、查看节点/规则数量、更新时间与订阅流量配额，以及单项或一键批量刷新非内联外部集合。更新状态在应用级跨页面持久保持并按系统更新通道权限校验；代理集合更新完成后（含响应异常中断场景）会自动重新对齐内置内核策略组、透明 DNS 策略与 Kill Switch 阻断状态，并串行化代理与规则两类集合更新，防止跨订阅或配置切换后的过期提交。
- **代理策略组折叠控制与默认行为设置**：在「代理节点」工具栏新增一键「全部折叠 / 全部展开」按钮，支持点击策略组标题独立折叠或展开并按配置记住当前会话的手动状态；搜索节点时自动展开全部匹配分组（且搜索期间锁定单组点击以免误改折叠状态）；在「设置 → 常规与外观」新增「策略组默认折叠」开关（默认展开，随配置备份导入导出同步）。

#### 变更

- **应用规则编辑表单交互重构**：重新设计「应用规则」新建与编辑表单布局，将目标来源拆分为「已安装应用」「运行中进程」「浏览文件/目录」清晰入口，新增支持关键词搜索与键盘导航的代理/策略组选择器，并优化规则名称自动填充与手动编辑锁定逻辑。
- **设置页主题分段控件与工作区布局统一**：将「设置 → 常规与外观」的主题切换重构为带图标与完整键盘导航（`radiogroup`）的分段控件；统一各页面工作区最大宽度（`1200px`）、顶部留白、标题对齐与滚动条占位，并在切换侧边栏页面时自动复位顶部滚动位置。

#### 修复

- **规则持久化状态与 WFP 同步错误分离**：修复保存、实时开关或删除应用规则时未区分「配置已落盘」与「WFP 规则同步异常」导致前端状态误回滚或失同步的问题；统一跨页面的规则变更并发锁，确保保存与删除后立即同步本地列表并在 WFP 异常时准确提示。
- **应用内更新弹窗更新日志渲染**：完善更新弹窗对引用块、嵌套列表、混合列表、转义字符及白名单链接的 Markdown 解析与线性时间渲染，避免长文本回溯卡顿或排版错乱。
- **浅色主题对比度与界面文案修正**：提升浅色模式下侧边栏导航计数徽章的背景与文字对比度；修正简繁中文界面中 WSL 代理环境变量提示的方位描述（「以下命令」改为「上方命令」），并移除直连放行模式文案中残留的内部方案前缀。

#### 安全

- **命令行严格会话防泄漏加固**：`antlane run --strict`（`--fail-closed`）独立强制阻断 IPv6 直连泄漏，收紧 IPv6 TCP 归属校验并将活动命令行会话纳入 IPv4 TCP 与 IPv6 未知 PID 防护；当主进程或衍生子进程命中不兼容的持久化规则（如 `DIRECT`）时拒绝启动或阻断连接，并绑定服务持有的 `KILL_ON_JOB_CLOSE` 内核作业——关闭引擎或备份还原停用引擎前先确认终止严格进程树（未确认时中止关闭以保持防护），服务关闭时在统一截止时间内校验整棵进程树退出并消除会话注册与关闭之间的并发竞态（由 [@wansyu](https://github.com/wansyu) 在 [#4](https://github.com/lprensoft/antlane/pull/4) 等提交中持续加固）。

---

### English

> Special thanks to [@wansyu](https://github.com/wansyu) for contributing the `antlane run` transparent proxy CLI launcher and core security hardening in [#4](https://github.com/lprensoft/antlane/pull/4).

#### Added

- **Transparent Proxy CLI Launcher (`antlane run`)**: Standard users and administrators can launch any command and its child process tree through a chosen proxy group, node, or standalone proxy without modifying the system proxy or adding persistent App Rules, with dedicated **CLI Run** attribution in **Traffic Statistics**. Supports strict option boundary parsing, batch-argument safety checks, detached runs (`-d`), fail-closed strict mode (`--strict` / `--fail-closed`), full child-tree waits (`--wait-children`), and redacted dry-run previews (`--dry-run` hides command arguments unless `--show-args` is passed). The four-language NSIS installer can add `antlane.com` to the system `PATH`, and users upgrading from legacy in-app updaters can verify and restore it in **Settings** or invoke `antlane.exe run` directly (originally in [#4](https://github.com/lprensoft/antlane/pull/4) by [@wansyu](https://github.com/wansyu)).
- **Installed App Picker & Shortcut / MSIX / AppExecLink Resolver**: Added an **Installed Apps** picker to **App Rules** that enumerates installed MSIX and classic desktop applications with app icons; browsing local files now automatically resolves `.lnk` shortcuts (guarding non-target shell launchers), `.msix` / `.msixbundle` packages, and `AppExecLink` aliases into the appropriate match mode and suggested rule name.
- **Manual Proxy-Provider & Rule-Provider Updates**: Added a **Proxy Providers** sub-tab under **Proxies** and a **Rule Providers** sub-tab under **Routing Rules** to search, inspect node/rule counts, timestamps, and subscription quotas, and trigger single or batch updates for external providers. Update queues persist across page navigation, enforce system-updater privilege rules, realign built-in core proxy groups, transparent DNS strategy, and Kill Switch enforcement after proxy-provider updates (including dropped-response recovery), and serialize proxy and rule provider updates with profile/generation guards against stale submissions.
- **Proxy Group Collapse Controls & Default Preference**: Added toolbar **Collapse All / Expand All** controls and per-group header toggles in **Proxies** with session-persistent overrides and automatic expand-on-search (locking header clicks during active search); added a **Collapse Proxy Groups by Default** preference under **Settings → General & Appearance** (defaults to expanded and syncs with configuration backups).

#### Changed

- **Redesigned App Rule Form UX**: Streamlined the **App Rules** creation and editing form with split target pickers (**Installed Apps**, **Running Processes**, **Browse File/Folder**), a searchable keyboard-accessible proxy/group selector, and safer rule-name autofill and manual-edit locking.
- **Settings Theme Segmented Control & Unified Workspace Layout**: Replaced the theme dropdown under **Settings → General & Appearance** with an icon segmented control supporting roving-tabindex `radiogroup` keyboard navigation; unified workspace max-width (`1200px`), top spacing, title alignment, and scrollbar gutter stability, and reset workspace scroll position when switching pages.

#### Fixed

- **Separated Rule Persistence from WFP Apply Errors**: Fixed an issue where saving, toggling, or deleting App Rules conflated persisted config mutations with WFP sync errors, causing stale UI state or unintended rollbacks; unified cross-page rule mutation locking so local state reflects persisted changes immediately while surfacing any WFP apply warnings accurately.
- **In-App Update Dialog Changelog Rendering**: Improved Markdown parsing and rendering in the update dialog for blockquotes, nested and mixed lists, escaped characters, and allowlisted links with linear-time performance.
- **Light-Theme Contrast & UI Copy Fixes**: Improved sidebar navigation count badge contrast in Light theme, corrected the directional hint wording for WSL proxy environment variables in Simplified and Traditional Chinese UI, and removed internal plan prefixes from direct-bypass mode copy.

#### Security

- **Hardened Strict CLI Anti-Leak Guarantees**: `antlane run --strict` (`--fail-closed`) independently blocks IPv6 direct leaks, tightens IPv6 TCP socket attribution, extends IPv4 TCP and IPv6 unresolved-PID guards to active CLI sessions, rejects launch or blocks connections when root or child processes match incompatible persistent rules (such as `DIRECT`), serializes session registration against engine disable and shutdown, and binds a service-owned `KILL_ON_JOB_CLOSE` Job Object so engine disable and backup restore abort unless strict process termination is confirmed and service shutdown verifies full process-tree exit within a shared deadline (hardened across [#4](https://github.com/lprensoft/antlane/pull/4) by [@wansyu](https://github.com/wansyu) and follow-up fixes).

## [0.9.0-beta.1] - 2026-12-13

### 中文说明

> 特别感谢 [@wansyu](https://github.com/wansyu) 通过 [#4](https://github.com/lprensoft/antlane/pull/4) 贡献了 `antlane run` 命令行透明代理启动器及多项安全加固。

#### 新增

- **命令行透明代理**。普通用户和管理员可用 `antlane run` 为单次命令及其子进程选择代理节点、策略组或独立代理，无需更改系统代理或永久应用规则。流量统计单独列出「命令行启动」。
- **参数与进程管理**。启动器仅解析命令名或 `--` 之前的选项，并对批处理参数进行安全检查。支持后台运行、严格模式和等待子进程树退出。默认前台模式返回主进程的退出码，服务继续跟踪仍在运行的子进程。
- **控制台入口与升级**。安装程序可将 `antlane.com` 所在目录加入系统 `PATH`。通过旧版应用内更新器升级后若缺少该文件，可在设置中校验并补全，也可直接使用 `antlane.exe run`。

#### 变更

- **命令行预览参数脱敏**。`antlane run --dry-run` 现默认隐藏目标命令参数以防止密钥或带凭据的链接被日志记录，仅在显式传入 `--show-args` 时明文显示；帮助文档同步明确临时会话仍会按 65 天保留周期写入本地流量统计。

#### 修复

- **命令行管理员权限检测**。修正 Windows `CheckTokenMembership` 对主进程令牌的调用方式，避免管理员身份在命令行入口被误判为普通用户并影响管道选择。
- **更新日志渲染增强**：完善应用内更新弹窗对引用块、嵌套列表、混合列表及白名单链接的 Markdown 解析与渲染，避免长内容回溯卡顿与转义字符解析异常。
- **WSL 环境变量提示文案修正**：修正简繁中文界面中 WSL 代理环境变量示例的方位描述（「以下命令」改为「上方命令」）。

#### 安全

- **严格会话防泄漏加固**。`antlane run --strict`（`--fail-closed`）现独立强制阻断 IPv6 直连泄漏，收紧 IPv6 TCP 连接归属匹配并将临时命令行会话纳入 IPv4 TCP 与 IPv6 未知进程保护；当主进程或衍生子进程被不兼容的持久化规则（如直连规则）覆盖时拒绝启动或阻断连接，并绑定服务持有的 `KILL_ON_JOB_CLOSE` 内核作业：通过设置或恢复备份关闭引擎时先确认中止严格进程树再撤销保护（未确认时中止关闭并保持引擎启用），服务关闭时采用全局截止时间限制并先触发 `KILL_ON_JOB_CLOSE` 校验整棵进程树退出（超时仍存活将记录错误日志），同时消除会话注册与关闭流程的并发竞态。

---

### English

> Special thanks to [@wansyu](https://github.com/wansyu) for contributing the `antlane run` transparent proxy CLI launcher and core security hardening in [#4](https://github.com/lprensoft/antlane/pull/4).

#### Added

- **Transparent proxy for commands**. Standard users and administrators can use `antlane run` to select a node, group or standalone proxy for a command and its children without changing the system proxy or persistent app rules. Traffic Stats lists CLI runs separately.
- **Arguments and process tracking**. The launcher parses options only before the command name or `--` and checks batch arguments for unsafe characters. It supports detached execution, strict mode and waiting for the whole process tree. By default, it returns the main process exit code while the service continues tracking surviving children.
- **Console launcher and upgrades**. The installer can add the directory containing `antlane.com` to the system `PATH`. If a legacy in-app update leaves the file missing, use Settings to verify and restore it or run `antlane.exe run` directly.

#### Changed

- **Redacted command arguments in dry-run preview**. `antlane run --dry-run` now redacts target command arguments by default to avoid exposing secrets or credentialed URLs in logs, displaying them only when `--show-args` is explicitly passed; CLI help now documents that ephemeral runs still record 65-day local traffic statistics.

#### Fixed

- **CLI administrator elevation check**. Fixed the Windows `CheckTokenMembership` call against the current process token so elevated administrators are not misclassified as standard users when selecting IPC pipes.
- **In-app changelog Markdown rendering**: Improved update-dialog rendering for blockquotes, nested and mixed lists, escaped URL characters, and allowlisted links with linear-time parsing.
- **WSL environment hint wording**: Corrected the directional label for the WSL proxy environment command hint in Simplified and Traditional Chinese UI.

#### Security

- **Hardened strict CLI anti-leak guarantees**. `antlane run --strict` (`--fail-closed`) now enforces independent IPv6 leak blocking, tightens IPv6 TCP socket attribution, covers IPv4 TCP and IPv6 unresolved-PID guards for active CLI sessions, rejects launch or blocks connections when root or child processes match incompatible persistent rules (such as direct rules), serializes session registration against engine disable and shutdown, and binds a service-owned `KILL_ON_JOB_CLOSE` Job Object: engine disable and backup restore abort and keep the engine enabled unless strict process termination is confirmed, while service shutdown bounds termination waits under a shared deadline and verifies full process tree exit (logging an error on timeout) after `KILL_ON_JOB_CLOSE` closes.

## [0.8.0] - 2026-12-13

### 中文说明

> 特别感谢 [@wansyu](https://github.com/wansyu) 通过 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献了应用规则 QUIC / Tailscale / 内网直连放行、连接日志修复、三阶段备份恢复日志及多项核心安全加固，并感谢 [@AlexZander85](https://github.com/AlexZander85) 通过 [#3](https://github.com/lprensoft/antlane/pull/3) 贡献了完整的俄语本地化支持。

#### 新增

- **仪表盘出口 IP 纯净度与 AI 服务出口探测**：扩展仪表盘「出口与 AI 探测」卡片，支持探测当前出口的风险评分与风险等级（低/中/高风险）、网络类型（家宽 / 机房 / 移动）与路由属性（原生 / 广播）；当主探测源对 IPv6 出口未提供纯净度评分时，支持安全切换到同出口自身查询补全 IPv4 与纯净度（对异国家地理字段严格隔离防拼接，并共享 16 秒总超时预算）；新增独立拆分的 ChatGPT、Claude 出口地区推断与 Gemini 网页实测可用性探测，搭配 SVG 状态图标、独立缓存与失败退避策略，以及分行悬浮详情（状态说明、地区与延迟、独立分流出口 IP）。
- **WSL 2 混合代理通道与流量归属**：在「应用规则」页新增「WSL 子系统代理」卡片（并在页面头部展示运行状态标签），支持在 `127.0.0.1` 与检测到的 WSL 宿主机虚拟网卡上提供 HTTP / SOCKS5 混合代理端口；支持指定出站目标与宿主机/局域网直连，按 WSL 网段自动同步 Windows 防火墙放行规则，并提供一键复制的 WSL 环境变量配置命令（兼容 WSL 2 NAT 与 Mirrored 网络模式，通过 `socks5h://` 远端解析域名以避免 DNS 污染）；「连接日志」与「流量统计」同步新增「WSL 代理」归属条目，新建 `wsl.exe` / `vmmem` 等进程规则时提示改用下方的 WSL 代理通道。
- **新增俄语（`ru`）多语言支持**：为桌面界面、系统托盘菜单、后台服务提权提示及 NSIS 安装程序新增完整俄语翻译（由 [@AlexZander85](https://github.com/AlexZander85) 在 [#3](https://github.com/lprensoft/antlane/pull/3) 贡献），并统一梳理润色简中、繁中、英文与俄语四套界面术语。
- **应用规则「允许 QUIC 走代理」开关与内置分流 QUIC 自动适配**：为每条代理规则新增按规则控制的「允许 QUIC 走代理」选项（仅对支持 UDP 转发的代理生效）；在规则模式下对启用该选项的自动分流规则自动分配独立监听端口与子规则，精确剥离模板或订阅中拦截 `UDP/443` 的通用 QUIC `REJECT` 规则（保留非 443 端口规则、特定域名拦截规则与防泄露模式下的全部 `DIRECT` 转 `REJECT` 净化），并在缺失配置时自动补充安全 QUIC 协议嗅探（同时尊重用户显式关闭嗅探器的配置）（主体由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献）。
- **应用规则 Tailscale 内网直连放行与内网 / NAS 直连白名单**：为每条代理规则新增「放行 Tailscale IP 直连」开关，开启后受控应用访问 Tailscale `100.64.0.0/10` 网段（以及在关闭 IPv6 防泄漏时的 `fd7a:115c:a1e0::/48`）将绕过代理直接连通；在「应用规则」页新增全局共享的「内网 / NAS 直连白名单」管理员配置面板，支持填写私有内网 IPv4/IPv6 单主机、CIDR 网段及可选端口或端口范围（上限 32 条，支持配置备份与还原），内置自动识别本机默认网关并默认排除宽网段命中默认网关的开关、配合单条代理规则的「放行内网白名单直连」开关按需生效，并在「连接日志」中新增直连绕过与 QUIC 回退拦截记录；同步提供「防泄露离线时继续放行直连」开关（默认关闭以保持离线严格全阻断，开启后自动下发 WFP 持久化分层放行规则）（由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献）。

#### 变更

- **仪表盘紧凑指标条与全局圆角矩形风格统一**：将仪表盘原有的代理、规则、配置三张独立卡片融合为紧凑的三栏水平指标条（保留键盘可访问与快捷新增入口），为出口 IP 卡片留出更充裕的展示空间；并将出口风险徽标、侧边栏版本号、导航计数与分流模板标签统一为一致的圆角矩形风格。
- **侧边栏权限切换与「应用规则」视图精简**：将左下角权限切换入口重构为紧凑的双行状态触发器，搭配锁形/盾牌与横向切换图标、亮色主题对比度优化及精简的多语言短文案以适应不同语种宽度；同时移除普通用户模式下「应用规则」页顶部的重复提权横幅以及概览网格中冗余的 WSL 代理卡片，并统一移除各页面顶部多余的副标题。
- **订阅自带分流状态感知与预设模板精简**：在「分流规则 - 规则模板」页中，主卡片直接展示当前激活订阅的策略组、规则集与规则统计；若订阅仅含节点而无自带分流，则明确标示并禁用查看与复制操作以避免误点报错；同时简化默认规则模板名称。
- **WSL 代理配置持久化与启动迁移**：WSL 代理配置随主配置保存、随备份导入导出，并在启动迁移与备份导入时结合端口可绑定性探测自动处理混合端口冲突、保留显式端口设置及清理失效的出站目标。
- **代理规则默认阻止 UDP/443 QUIC 以自动回退 TCP**：为避免内置分流模板拦截或弱网环境下 QUIC 丢包导致网页与桌面应用卡顿，代理规则现默认关闭「允许 QUIC 走代理」并在透明拦截层直接丢弃 `UDP/443` 流量，使客户端稳定回退至经代理转发的 TCP（HTTP/2）连接；需要 HTTP/3 或 QUIC 传输的应用可按规则单独开启放行（由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献）。

#### 修复

- **修复未安装运行库的干净 Windows 电脑无法安装或启动后台服务的问题**：仅在发布构建中为后台服务程序静态链接微软运行时库，彻底移除对 `VCRUNTIME140.dll` 的外部动态依赖并增加发行包 DLL 导入预检，解决在未预装对应运行库的电脑上执行安装程序时于预检阶段以 `-1073741515`（`0xC0000135`）中止安装的问题；同步优化安装程序在预检程序启动失败时的错误提示并展示具体退出码（主体由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献）。
- **修复查看或复制含中文/表情名称的订阅自带分流时发生服务中断的问题**：修正规则模板提取中对 `rule-set:` 前缀进行固定字节偏移切片导致的 UTF-8 字符边界崩溃，避免返回 `Empty IPC response from service` 错误，并完善超大配置摘要的校验与多语言错误提示。
- **修复启动与服务重启后「连接日志」留空及并发订阅刷新竞态**：补充主界面连接日志轮询对用户态服务就绪状态与服务启动时间戳的依赖监听，避免状态就绪后未自动启动轮询或服务快速重启后游标未重置；并在远端订阅刷新提交前校验 `profile_restore_epoch` 与激活信息，防止旧异步刷新覆盖备份还原后的配置。
- **修复备份导入失败时主配置回滚错误被静默吞掉的问题并持久化三阶段同版本恢复日志**：在核心生命周期锁内统一执行快照捕获与回滚校验，持久化三阶段恢复日志与内置内核磁盘快照（含 WSL 配置），重试扩大范围时先完成旧事务恢复与核验再捕获基线，避免中断或清理失败导致配置版本分裂，并在待恢复写暂停状态下同步阻止内置内核的自动拉起与各类配置写入（主体由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献）。

#### 安全

- **加固重叠规则优先级、双栈 TCP/UDP PID 识别及 TLS SNI / Host 校验**：
  - 修复进程已处于低优先级规则嵌套作业对象时绕过高优先级直接规则（如独占 `Block` 或更高优先级 `Proxy`）的优先级反转问题，并清理按 `DashMap` 无序兜底的残留分支。
  - 修复跨族通配地址监听掩盖双向端口冲突的问题，使本地端口缓存中的纯本地绑定条目降级为弱匹配、优先采用完整四元组内核表匹配；按四元组键维护 `tcp_bypass` 并在新 TCP SYN 时重新评估规则；彻底移除双栈 IPv4 UDP 对 `[::]` 通配绑定的回退归属，在内核双栈 TCP/UDP 表查询失败或存在归属冲突时严格执行 Fail-Closed 拦截丢弃（仅保留引导 DNS/53 例外）；按最近活跃时间续期 UDP 流表并随套接字关闭清理中继会话。
  - 在 TLS `ClientHello` 与 HTTP `Host` 域名嗅探中拒绝 IP 字面量、`localhost` / `*.localhost`、首尾空白及非法 DNS 标签（防止通过伪造 SNI / `Host` 触发本机回环 SSRF 探测），并强制校验证书记录长度上限（`16384`）、TLS 次版本号及多记录分段数量上限（由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 等提交中持续加固）。
- **收紧普通用户对「系统更新组件代理」出站路径的策略修改权限**：在服务端的内置内核生命周期锁内校验调用者权限，当管理员启用系统更新代理通道时，禁止普通用户切换绑定策略组及其可达子组、`dialer-proxy` 链与规则引用组、修改或删除经由订阅策略组或拨号链被系统更新间接引用的独立代理（以及在关联组含全量代理收集或动态源时新增独立代理）、切换内核代理模式，以及在按订阅规则路由模式下修改自定义分流规则；当系统更新出站依赖可动态刷新的外部节点源时统一要求管理员权限，并在切换前核验运行中内核节点响应（由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献）。
- **直连绕过 DNS 防泄漏红线、WFP 六级权重防护与权限隔离**：无论是否启用 Tailscale 或内网白名单直连，目标端口 `53`（明文 DNS）与 `853`（DoT）在在线透明拦截与离线 WFP 持久规则中均始终禁止直连绕过；宽网段白名单默认自动排除探测到的本机 IPv4 默认网关并在同步失败后自动重试收敛；当「阻止代理应用 IPv6 流量」开启时，IPv6 阻断优先级高于一切直连绕过且不下发任何 IPv6 直连 WFP 规则；离线直连放行采用原子提交的 WFP 六级权重分层，重叠防泄露代理规则间按安全收紧原则取交集且阻止规则始终优先覆盖；配置保存与备份导入均严格拒绝公网地址、跨网段 CIDR、含非零主机位的 CIDR、本机回环、Fake-IP、内网白名单中的 Tailscale 网段及显式 `53`/`853` 端口；直连白名单配置修改限定为管理员权限，普通用户状态接口不暴露内网白名单与探测到的本机网关信息（由 [@wansyu](https://github.com/wansyu) 在 [#2](https://github.com/lprensoft/antlane/pull/2) 贡献）。

---

### English

> Special thanks to [@wansyu](https://github.com/wansyu) for contributing per-rule QUIC/Tailscale/LAN direct bypass, connection log fixes, three-stage backup recovery journaling, and core security hardening in [#2](https://github.com/lprensoft/antlane/pull/2), and to [@AlexZander85](https://github.com/AlexZander85) for contributing full Russian localization in [#3](https://github.com/lprensoft/antlane/pull/3).

#### Added

- **Dashboard Exit IP Purity & AI Service Exit Probes**: Expanded the Dashboard **Exit & AI Probe** card to show exit risk scores and severity levels (Low / Medium / High), network classification (Residential / Datacenter / Mobile), and routing nature (Native / Broadcast); when the primary provider omits purity metrics for an IPv6 exit, safely queries the secondary provider's self-IP endpoint within a shared 16s deadline to adopt IPv4/purity metrics (strictly isolating mismatched-country geo fields against cross-country stitching); added split-IPC concurrent ChatGPT, Claude region-policy probes, and live `gemini.google.com` eligibility checks with SVG status icons, independent cache/backoff tracking, and structured multi-line tooltips (status, region & latency, and split-exit IP).
- **WSL 2 Mixed Proxy Channel & Traffic Attribution**: Added a **WSL Subsystem Proxy** card on the **App Rules** page (with a header status chip) serving HTTP / SOCKS5 mixed ports on `127.0.0.1` and detected WSL host virtual adapters; supports outbound target selection, host/LAN direct bypass, automatic WSL-scoped Windows Firewall synchronization, and a one-click WSL environment command (compatible with both WSL 2 NAT and Mirrored networking, using `socks5h://` remote DNS resolution); **Connections** and **Traffic Statistics** now track dedicated **WSL Proxy** traffic, and creating process rules for `wsl.exe` / `vmmem` suggests using the WSL Proxy channel instead.
- **Russian (`ru`) Localization Support**: Added complete Russian translations across the desktop UI, system tray, service bootstrap prompts, and NSIS installer (contributed by [@AlexZander85](https://github.com/AlexZander85) in [#3](https://github.com/lprensoft/antlane/pull/3)), alongside terminology polish across Simplified Chinese, Traditional Chinese, English, and Russian.
- **Per-Rule Allow QUIC via Proxy with Automatic Core Routing Adaptation**: Added a per-rule **Allow QUIC via Proxy** toggle on proxy App Rules (available when the selected upstream supports UDP relay); for auto-routing rules in `Rule` mode, automatically provisions dedicated listeners and sub-rules that surgically strip generic `UDP/443` QUIC `REJECT` rules from templates and subscriptions (preserving non-443 rules, targeted domain/ad-block rules, and full `DIRECT`-to-`REJECT` sanitization under Kill Switch), and auto-injects safe QUIC protocol sniffing when omitted while respecting an explicit `sniffer.enable: false` (originally in [#2](https://github.com/lprensoft/antlane/pull/2) by [@wansyu](https://github.com/wansyu)).
- **Per-Rule Tailscale Direct Bypass & Shared Private LAN / NAS Direct Allowlist**: Added a per-rule **Bypass Tailscale IPs** toggle for direct access to `100.64.0.0/10` (and `fd7a:115c:a1e0::/48` when IPv6 proxy blocking is disabled); added an Administrator **LAN / NAS Direct Allowlist** panel on **App Rules** supporting up to 32 private IPv4/IPv6 hosts, CIDRs, and optional ports/ranges (included in backups) with automatic local default-gateway exclusion for wide CIDRs, a per-rule **Bypass LAN Allowlist** toggle, dedicated direct-bypass and QUIC-fallback records in **Connection Logs**, and an opt-in **Allow Direct Bypass During Kill Switch** toggle installing persistent tiered WFP filters (contributed by [@wansyu](https://github.com/lprensoft/antlane/pull/2)).

#### Changed

- **Compact Dashboard Metric Strip & Unified Rounded-Rectangle Badge Styling**: Consolidated the Proxies, Rules, and Profiles cards into a single three-column metric strip with keyboard-accessible quick-add buttons, giving the Exit IP card more room; unified remaining capsule badges (exit risk badge, sidebar version badge, navigation counts, and routing template tags) to consistent rounded rectangles.
- **Sidebar Privilege Switcher & Clean Page Headers**: Redesigned the bottom-left privilege widget into a compact two-line trigger with lock/shield and horizontal switch icons, improved light-theme contrast, and concise multilingual labels; removed the duplicate elevation banner and redundant WSL summary tile from the standard-user App Rules view, and removed redundant page-header subtitles across pages.
- **Subscription Built-in Routing Summary & Simplified Template Names**: The **Subscription Built-in** card proactively displays the active subscription's proxy-group, rule-provider, and rule counts, disables View and Duplicate on nodes-only profiles, and uses cleaner default template names.
- **WSL Proxy Config Persistence & Startup Migration**: Included WSL proxy settings in main config saves and backups, automatically resolving mixed-port conflicts (probing OS bindability), preserving explicit ports, and handling stale outbound targets during startup migration and restore.
- **Block UDP/443 QUIC by Default on Proxy Rules for Clean TCP Fallback**: Kept **Allow QUIC via Proxy** disabled by default and dropped outbound `UDP/443` packets in the transparent interceptor so clients fall back cleanly to proxied TCP (HTTP/2), while allowing per-rule opt-in (contributed by [@wansyu](https://github.com/lprensoft/antlane/pull/2)).

#### Fixed

- **Fixed Installer & Background Service Failures on Clean Windows Without Visual C++ Redistributable**: Statically linked the MSVC runtime into release builds of `antlane-service.exe` (and added PE DLL import verification during packaging) to eliminate external `VCRUNTIME140.dll` dependencies that aborted pre-write verification with `-1073741515` (`0xC0000135`), and improved installer preflight failure reporting with exact exit codes (originally in [#2](https://github.com/lprensoft/antlane/pull/2) by [@wansyu](https://github.com/wansyu)).
- **Fixed Service Crash on Built-in Routing Inspection with Chinese/Emoji Names**: Fixed a UTF-8 byte-slice panic on the `rule-set:` prefix (`Empty IPC response from service`), and unified oversized summary validation and localized error messages.
- **Fixed Empty Connection Logs on Startup/Fast Restart & Stale Profile Refresh Race**: Added service readiness and startup-timestamp tracking to the UI polling loop so logs initialize reliably and reset `since_id` on fast restarts, and validated `profile_restore_epoch` before committing async subscription refreshes.
- **Surfaced Backup Rollback Failures & Added Three-Stage Same-Version Recovery Journal**: Executed backup snapshot capture and rollback checks under `lifecycle_lock`, persisted a three-stage recovery journal covering `mihomo.json`, templates, profiles, and WSL settings, recovered narrower prior transactions before widening snapshot scope, and blocked Mihomo mutations and auto-start while recovery is pending (originally in [#2](https://github.com/lprensoft/antlane/pull/2) by [@wansyu](https://github.com/wansyu)).

#### Security

- **Hardened App-Rule Precedence, Dual-Stack IPv4 PID Attribution, and TLS SNI / HTTP Host Validation**:
  - Eliminated a priority inversion where inherited nested Job Objects bypassed higher-priority direct `Block` or `Proxy` rules, and removed unordered `DashMap` fallback scans.
  - Keyed `tcp_bypass` by 4-tuple with re-evaluation on new TCP SYN, demoted local-only TCP cache hits to weak matches so full 4-tuple kernel matches win, removed `[::]` wildcard fallback for IPv4 UDP attribution, enforced symmetric cross-family wildcard conflict detection and fail-closed rejection whenever dual-stack kernel TCP/UDP table lookups fail or conflict (preserving only bootstrap DNS/53), and switched UDP flow expiry to last activity with socket-close relay cleanup.
  - Rejected IP literals, `localhost` / `*.localhost`, leading/trailing whitespace, and malformed DNS labels in sniffed TLS SNI and HTTP `Host` headers to prevent localhost SSRF coercion, enforcing RFC 8446 record length bounds (`16384`), TLS minor-version checks, and handshake record split limits (hardened across [#2](https://github.com/lprensoft/antlane/pull/2) by [@wansyu](https://github.com/wansyu) and follow-up fixes).
- **Protected System Updater Outbound Routing Against Unprivileged Mutations**: Enforced caller-elevation checks under `lifecycle_lock` when `system_updater` is enabled, blocking standard users from modifying updater-reachable proxy groups, `dialer-proxy` chains, dynamic external providers, indirect custom proxies, core mode, or `ProfileRules` routing while keeping provably isolated groups selectable by standard users (contributed by [@wansyu](https://github.com/lprensoft/antlane/pull/2)).
- **Direct-Bypass DNS Leak Redline, Six-Level WFP Weight Ladder & Privilege Isolation**: Strictly blocked direct bypass on outbound ports `53` and `853` both online and in WFP, automatically excluded detected IPv4 default gateways from wide LAN CIDRs with retry-until-converged WFP tracking, prioritized **Block IPv6 on Proxied Apps** over all IPv6 direct bypass, enforced atomic six-level WFP weights with fail-closed intersection across overlapping Kill Switch rules and unconditional `Block` precedence, rejected public/spanning/unmasked CIDRs, loopback, Fake-IP, Tailscale-in-LAN, and ports `53`/`853`, and restricted direct-bypass settings to Administrators while omitting them from `UserEngineStatus` (contributed by [@wansyu](https://github.com/lprensoft/antlane/pull/2)).

## [0.7.1] - 2026-12-10

### 中文说明

> 特别感谢 [@wansyu](https://github.com/wansyu) 通过 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献了本版本的分流规则模板、普通用户分层权限体系、WinDivert 驱动热重载与诊断提示，以及多项核心安全加固。

#### 新增

- **内置内核文件自定义改名与自动更新同步**：在「设置 → 内置代理内核」新增管理员「内核改名」弹窗，支持自定义内置 `mihomo.exe` 运行文件名（自动在数据目录 `bin` 下生成并维护经 SHA-256 校验的托管副本，同时保留安装目录原文件，并在后续应用更新或内核修复时自动同步最新副本）；当安装目录默认内核缺失时仍可继续运行现有改名副本并在设置页提供补全修复入口，同时支持随时一键恢复默认文件名。
- **分流规则模板选择、管理与内置默认模板**：在「分流规则」新增「规则模板」页签（默认即提供「订阅自带分流」与基于 `clash-filter` 精细分流、`clash` 精简分流的两套开箱即用默认模板），支持一键切换应用、查看完整规则内容，以及新建、导入本地 YAML、自动提取与剔除不适用配置项（如 `external-ui`、`tun`、`dns` 等）、编辑、复制与删除自定义模板，自动与当前激活订阅的代理节点合并生成运行时配置，且自定义规则模板支持随加密完整备份一同导出与还原（主体由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。
- **从管理员一键返回普通用户模式**：在侧边栏底部权限栏、「设置」页与系统托盘菜单新增「返回普通用户」入口；以管理员身份运行界面时，可直接复用当前桌面 Explorer 普通用户令牌与环境重启并通过单实例接管切换回普通用户会话（若桌面外壳本身处于提权状态则明确提示并拒绝）（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。
- **WinDivert 驱动运行时热重载与错误码诊断提示**：为 WinDivert 加载告警横幅与「设置」页驱动诊断行新增面向常见 Win32 错误码（包括杀毒拦截/资源不足 `1450`、文件缺失 `2`、权限拒绝 `5`、签名/内存完整性拦截 `577`/`1275`、驱动服务占用或禁用 `1058`/`1072` 及 `BFE` 未就绪 `1753`）的可操作中文排查指引，并提供管理员「重新加载驱动」按钮，支持在不重启服务的情况下完成驱动重载并自动同步新的本地中继端口与 WFP 自放行规则（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。

#### 变更

- **普通用户开放脱敏监控与总览视图**：普通用户会话现可浏览仪表盘聚合计数（已代理连接数与追踪进程数）与精确启用规则数、「应用规则」页只读概况（规则总数、已启用数、网络锁规则数、追踪进程数与系统更新通道开关状态）、「流量统计」的总体趋势与代理节点排行（并将所有应用规则流量合并为单行「应用规则（汇总）」，隐藏程序路径与分应用明细），以及「连接日志」的总体计数与 Mixed 端口实时连接记录；应用规则控制的连接明细、单条规则内容、清空统计/日志及服务/内核日志仍严格限定为管理员权限（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。
- **分层权限模型（仅应用规则与高危安全功能需管理员权限）**：普通用户模式不再锁定为全只读视图，现可完整管理订阅配置、切换代理节点与延迟测速、调整流量模式与 Mixed 端口、编辑自定义分流规则、管理未绑定应用规则的独立代理、探测出口 IP 与更新 Geo 数据库及刷新 DNS 缓存；应用规则与 WFP 网络锁、引擎总开关、内置内核启停与自定义内核路径、IPv6 防泄漏、DNS 透明劫持策略、应用规则连接明细、清除历史统计与日志、服务/内核日志及配置还原与明文导出仍严格要求管理员权限（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。

#### 修复

- **修复 WinDivert 驱动加载失败时仪表盘仍误报「代理已启用」的问题**：当引擎已开启但 WinDivert 驱动未能成功加载时，仪表盘顶部状态横幅现诚实展示琥珀色「透明代理驱动未就绪」告警而非绿色正常状态；并在重新启用代理引擎时自动尝试一次驱动恢复（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。
- **修复安装残留禁用驱动状态与驱动卸载瞬态竞争导致的 WinDivert 启动失败**：对 `WinDivertOpen` 仅因卸载/共享竞争导致的瞬态错误（`32` / `1058` / `1072`）增加短时退避重试，同时确保不自动重试 `1450` 等策略拦截以免反复触发安全软件弹窗；服务安装与迁移前若检测到处于已停止且被禁用状态的 `WinDivert` 驱动服务注册，也会自动清理重建（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。

#### 安全

- **内置内核改名托管隔离与回滚安全防护**：内置内核改名与恢复默认通过独立管理员命令在 `lifecycle_lock` 锁内合并执行，并在同步、校验与清理全链路实施托管清单归属检查、NTFS 符号链接与重解析点祖先路径校验、停机前配置预检、WFP 出站豁免同步以及两阶段原子替换与失败回滚，拒绝覆盖或以服务权限运行非托管同名文件；配置备份导出时自动剔除并在导入时忽略本机内核别名。
- **分流规则模板与订阅切换的系统更新路由防护、凭据脱敏与事务回滚**：当管理员启用系统更新组件代理且出站依赖订阅分流规则或策略组时，普通用户无法通过应用、编辑或删除生效中的分流规则模板，或通过激活、导入、更新、刷新、删除及后台定时刷新订阅篡改系统更新出站路由（并禁止模板策略组使用内置保留目标名）；在导入模板及加载运行时配置时拒绝同名异写或重复关键字段并统一规范化键名，在普通用户查看或复制订阅及旧版自定义模板时遍历扫描全部大小写变体以脱敏非内置规则源链接与认证请求头（同时拒绝越权复制、覆盖或含脱敏占位符的保存请求）；并在规则模板保存、应用或删除的重载阶段失败时自动完整回滚内存与磁盘状态，若回滚写入或旧配置二次重载仍失败则显式上报异常恢复状态（主体由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。
- **普通用户操作管道隔离、错误脱敏与对端身份校验**：新增 `AntlaneUser` 命名管道，沿用不含创建服务端实例权限及拒绝网络/远端连接的受限非管理员 DACL，继续拦截受控进程及其子进程访问；在服务端强制校验普通用户请求白名单，提供仅暴露日常代理/订阅摘要的最小状态响应 `GetUserStatus`（省略应用规则、代理用户名与密码、WFP 过滤器及整机统计指标）、在 `lifecycle_lock` 内原子合并的 `SaveUserMihomoConfig` 局部补丁（防止并发保存覆盖管理员 DNS/内核设置），以及覆盖显式与自动回退路由（含 `fallback_proxy_id`、`default_proxy_id` 与首项节点回退）并在拒绝提示中自动脱敏管理员应用规则名称的独立代理防修改与防删除守卫；同时桌面端在普通用户身份发送订阅链接或代理凭据前，通过内核管道对象所有者 SID（`SYSTEM` 或管理员组）与 SCM 服务进程 PID 双重校验对端服务身份（主体由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。
- **启动、更新重启与开机自启阶段的严格服务路径防护**：在启动已安装的 `AntlaneService` 及应用内更新（包括更新前服务处于停止状态的场景）完成提交前，严格校验 SCM 注册的命令行格式与可执行路径（拒绝含空格未加引号或格式异常的歧义 `ImagePath`，并在重装、服务重启或受保护目录更新迁移时重写规范引号路径）；若发现旧服务指向不安全或存在歧义的路径，除阻止以 `LocalSystem` 权限启动外还会自动禁用其开机自启（禁用失败时由服务端、桌面端与安装程序一致提示管理员手动清理步骤），同时在更新器读取或改写服务配置失败、未确认禁用结果或重读配置未确认指向已校验文件时中止启动与更新提交，防止旧版注册在更新后或开机时继续运行（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。
- **管理控制管道对端身份校验**：桌面端在向 `AntlaneControl` 管理管道写入请求前，校验管道服务端必须具备 `SYSTEM` 身份或已启用的本地 `Administrators` 组提权管理员令牌（与服务端授权条件保持一致），且其映像路径为已安装的 `antlane-service.exe`（或应用同目录的服务程序）；同时以 `SECURITY_IDENTIFICATION` 模拟级别打开管道，防止服务端反向冒充客户端。无法验证对端身份时立即断开并报错，避免本地伪造服务读取代理密码与订阅令牌（由 [@wansyu](https://github.com/wansyu) 在 [#1](https://github.com/lprensoft/antlane/pull/1) 贡献）。

---

### English

> Special thanks to [@wansyu](https://github.com/wansyu) for contributing routing rule templates, two-tier standard-user privileges, WinDivert runtime reload and diagnostics, and major security hardening in [#1](https://github.com/lprensoft/antlane/pull/1).

#### Added

- **Custom Built-in Core Renaming & Automatic Update Sync**: Added an Administrator **Rename Core** modal under **Settings → Built-in Proxy Core** to customize the built-in `mihomo.exe` executable name; maintains a SHA-256-verified managed copy under the data directory's `bin` folder while leaving the install-directory binary intact so subsequent app updates and core repairs automatically synchronize the renamed copy, continues running an existing renamed copy when the default install-directory binary is missing (with a repair entry surfaced in Settings), and supports one-click reset to the default filename.
- **Routing Rule Templates Management & Built-in Presets**: Added a **Templates** tab under **Routing Rules** shipping with **Subscription Built-in** alongside two curated default presets (**Detailed Routing (`clash-filter`)** and **Minimal Routing (`clash`)**); supports one-click apply, YAML inspection, create/edit/duplicate/delete for custom templates, local YAML import, and automatic extraction/cleaning of unsuitable top-level keys (such as `external-ui`, `tun`, and `dns`) before merging template routing with active subscription nodes, with custom templates included in encrypted full backup export and restore (originally in [#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).
- **One-Click Return to Standard User Mode**: Added a **Return to Standard User** action across the sidebar privilege footer, **Settings**, and the system tray menu so an elevated Administrator UI session can de-elevate back to a non-elevated desktop session using the active Explorer user token and single-instance takeover (failing cleanly if the desktop shell itself is elevated) ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).
- **Runtime WinDivert Driver Reload & Win32 Error Diagnostics**: Added localized troubleshooting hints across the top WinDivert warning banner and **Settings** diagnostics row for common Win32 failure codes (`1450`, `2`, `5`, `577`/`1275`, `1058`/`1072`, and `1753`), plus a one-click Administrator **Reload Driver** action that reloads WinDivert without restarting the service and resynchronizes the active relay port with WFP self-exemptions ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).

#### Changed

- **Scoped Read-Only Monitoring & Aggregate Overview for Standard Users**: Standard-user sessions can now view Dashboard aggregate counters (proxied connections and tracked process count) and accurate enabled rule counts, an App Rules read-only summary card (total, enabled, Kill Switch, tracked processes, and system updater toggle), Traffic Stats trends and per-proxy breakdowns (combining all App Rule traffic into a single non-expandable **App Rules (Summary)** row without per-app names or paths), and Connection Logs aggregate counters alongside live Mixed Port connections; individual App Rule details and paths, WinDivert App Rule connection events, clearing stats or logs, and service/core logs remain strictly Administrator-only ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).
- **Two-Tier Privilege Model (Admin Required Only for App Rules & Security Controls)**: Standard-user desktop sessions are no longer locked into a full read-only summary view and can now manage subscriptions/profiles, select proxy nodes and run latency tests, switch proxy modes and toggle Mixed port, edit custom routing rules, manage standalone custom proxies not referenced by privileged policies, probe public exit IP, update Geo databases, and flush DNS cache; App Rules and WFP Kill Switch locks, master engine toggle, built-in core start/stop and custom kernel paths, IPv6 leak guard, DNS hijack policy, App Rule connection details, clearing telemetry, service/core logs, and backup import/plaintext export remain strictly Administrator-only ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).

#### Fixed

- **Fixed Misleading Active Status on Dashboard When WinDivert Fails to Load**: When the engine is enabled while WinDivert failed to load, the Dashboard hero card now displays an amber **Transparent Driver Unavailable** warning instead of a green active card, and enabling the engine triggers a one-shot driver recovery attempt when a prior startup error is present ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).
- **Fixed Transient Driver Unload Races & Stale Disabled Driver Cleanup**: Added short startup backoff retries in `WinDivertInterceptor` strictly for transient driver-unload/sharing races (`32`, `1058`, `1072`) while deliberately skipping automatic retries on policy/antivirus blocks such as `1450`, and cleaned up stale stopped+disabled `WinDivert` driver registrations during service install/migration ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).

#### Security

- **Managed Isolation & Transactional Rollback for Built-in Core Renaming**: Executes built-in core rename and reset through a dedicated Administrator-only command merged under `lifecycle_lock`, enforcing managed-manifest ownership checks, NTFS symlink and reparse-point ancestor validation, pre-stop configuration validation, synchronized WFP outbound exemptions, and two-phase atomic replacement with rollback so unmanaged same-name files are never overwritten or launched with service privileges; configuration backups strip local binary aliases on export and ignore them on import.
- **System-Updater Route Guard Across Templates & Profiles, Credential Redaction & Rollback**: Prevents non-elevated users from altering Administrator-configured `system_updater` outbound routing via active routing templates or via subscription profile activation, import, update, refresh, deletion, and scheduled background refresh (when routed by subscription rules or strategy groups), and forbids templates from shadowing reserved built-in targets; rejects case-variant duplicate fields and canonicalizes keys during template extraction and runtime sanitization, scans every matching case variant in legacy templates to redact non-builtin `rule-providers` URLs and HTTP authentication headers for standard users (blocking non-elevated duplication/overwrite/deletion of credential-bearing templates and rejecting masked placeholders on save); and rolls back in-memory and on-disk state if template save, apply, or active delete reload fails while explicitly reporting disk write or secondary reload failures during rollback (originally in [#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).
- **Restricted Standard-User Operation Pipe, Error Redaction & Peer Verification**: Added the `AntlaneUser` named pipe with a non-admin DACL that omits pipe-instance creation rights and blocks network/remote pipe clients, continues blocking controlled processes and their child trees, and enforces server-side command allowlists alongside a scoped `GetUserStatus` snapshot (omitting App Rules, proxy usernames/passwords, WFP filter records, and machine diagnostics), an atomic `SaveUserMihomoConfig` patch merged inside `lifecycle_lock` so standard-user edits cannot overwrite concurrent Administrator DNS or core settings, and save/delete protection covering all explicit and implicit system-updater fallback proxies (`fallback_proxy_id`, `default_proxy_id`, and list-first fallback) while redacting privileged AppRule names from standard-user rejection errors; non-elevated desktop clients also verify the pipe server kernel owner (`SYSTEM` or `Administrators`) plus SCM service PID / binary identity before transmitting subscription tokens or proxy credentials (originally in [#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).
- **Strict Service Path Enforcement Across Startup, In-App Updates, and Auto-Start**: Before starting an installed `AntlaneService` or committing an in-app update (including when an existing auto-start service was stopped prior to the update), strictly validates the SCM-registered command line and executable path (rejecting ambiguous unquoted paths containing spaces or malformed quoting, and rewriting properly quoted paths on reinstall, service restart, or protected-directory update migration); when an unsafe or ambiguous legacy registration is detected, refuses `LocalSystem` startup and automatically disables auto-start (with manual cleanup guidance surfaced consistently across the service, desktop UI, and installer if disabling fails), while propagating updater SCM read/write failures, verifying disable persistence, and re-verifying the persisted SCM `ImagePath` so an un-migrated registration cannot launch after updates or on Windows reboot ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).
- **Control Pipe Server Identity Verification**: Before writing requests to the `AntlaneControl` management pipe, the desktop verifies that the pipe server holds a `SYSTEM` token or an elevated token with enabled local `Administrators` group membership (matching server-side authorization) and that its image is the installed `antlane-service.exe` (or the service binary shipped next to the app); the pipe is also opened with `SECURITY_IDENTIFICATION` impersonation level so the server cannot impersonate the client. Unverifiable peers are disconnected with an error, preventing a local impersonating process from reading proxy passwords and subscription tokens ([#1](https://github.com/lprensoft/antlane/pull/1) by [@wansyu](https://github.com/wansyu)).

## [0.6.0] - 2026-12-06

### 中文说明

#### 新增

- **自定义 HTTP / SOCKS5 代理 TLS 传输支持**：为自定义独立代理新增基于系统证书库严格校验的 TLS（最低 TLS 1.2）传输加密开关，并为 HTTP 代理提供自定义 SNI 配置；在「代理节点」页面展示 TLS 徽标与非回环地址明文认证风险提示，且完整贯通内置内核转发、应用内更新通道与配置备份/还原。
- **仪表盘代理出口 IP 与归属地卡片**：在仪表盘右侧新增「代理出口」卡片，经主出站通道自动及手动探测公网出口 IPv4/IPv6 地址、国家/地区国旗与归属地及 ASN/运营商信息（内置 `api.ip.sb`、`ipwho.is` 与 Cloudflare 三源自动回退和短期缓存）；支持点击复制完整地址、持久化打码隐藏开关，以及自定义代理名称与直连模式警示徽标。
- **非管理员只读状态模式与一键提权接管**：以普通用户身份打开桌面端时自动进入「只读状态模式」，安全展示服务、引擎、驱动、WFP 持久锁、内置内核及混合端口状态，并在界面与系统托盘提供一键 UAC 管理员提权接管入口；「设置」页同步支持已禁用系统服务状态识别与重新安装/临时提权引导。

#### 安全

- **管理控制管道权限隔离与最小只读状态通道**：将 `AntlaneControl` 管理控制命名管道 ACL 严格限定为 `SYSTEM` 与本地管理员组，并拆分仅暴露最小运行状态的 `AntlaneStatus` 只读管道（拒绝远端管道连接并施加并发与载荷上限），阻断普通权限进程越权修改配置或操控服务；同时限制只读模式下的脱敏明文备份导出仅允许管理员执行。
- **服务安装目录安全校验、不安全旧服务禁用与安装器加固**：在注册、更新与启动 `AntlaneService` 前严格校验可执行路径所在磁盘类型、重解析点、`subst` 映射、NTFS 所有者与 DACL，自动禁用位于非受保护目录的旧版系统服务以防二进制劫持；同步加固 NSIS 安装程序的自定义目录权限与路径检查。
- **自定义代理与备份还原防 TLS 降级保护**：在配置保存、备份导入/导出与内置内核配置生成链路中强制保持 TLS 证书校验（`skip-cert-verify: false`）与传输安全属性，防止配置合并或更新时被意外降级为明文传输。

---

### English

#### Added

- **TLS Transport Support for Custom HTTP & SOCKS5 Proxies**: Added a TLS transport encryption toggle (enforcing TLS 1.2+ with strict OS certificate verification) for custom standalone proxies plus optional custom SNI for HTTP proxies; surfaces TLS badges and non-loopback plaintext credential warnings on the **Proxies** page, with full integration across built-in core forwarding, the in-app updater, and configuration backup/restore.
- **Dashboard Proxy Exit IP & Geolocation Card**: Added a **Proxy Exit** card to the right column of the **Dashboard** that automatically and manually probes the primary outbound's public IPv4/IPv6 address, country/region flag and location, and ASN/ISP details (with 3-provider fallback across `api.ip.sb`, `ipwho.is`, and Cloudflare plus short-lived caching); supports click-to-copy, persistent IP masking, and non-redundant badges for custom proxy names and Direct mode warnings.
- **Read-Only Status Mode & One-Click Elevated Takeover**: Launching the desktop UI without administrator privileges now enters **Read-Only Status Mode**, safely displaying service, engine, driver, persistent WFP lock, built-in core, and mixed-port status with one-click UAC elevation from both the window and system tray; **Settings** now recognizes disabled Windows services and guides users to reinstall or start a temporary elevated daemon.

#### Security

- **Admin-Only Control Pipe Isolation & Minimal Read-Only Status Pipe**: Restricted the `AntlaneControl` named pipe ACL strictly to `SYSTEM` and local Administrators while introducing a separate minimal `AntlaneStatus` read-only pipe (rejecting remote named-pipe clients with concurrency and payload bounds) to prevent non-elevated processes from modifying configuration or controlling the service; also restricted sanitized plaintext backup export in read-only mode to elevated sessions.
- **Service Install-Path ACL Validation, Legacy Unsafe Service Disabling & Installer Hardening**: Enforced strict fixed-drive, reparse-point, `subst`, NTFS owner, and DACL checks before registering, updating, or starting `AntlaneService`, automatically disabling legacy services installed in unprotected directories to prevent binary hijacking, alongside hardened custom directory ACL and path checks in the NSIS installer.
- **TLS Downgrade Protection Across Proxy Configuration & Backup Restore**: Preserved strict TLS verification (`skip-cert-verify: false`) and transport security attributes when saving proxies, restoring backups, and generating built-in core configurations so updates or merges cannot silently downgrade encrypted proxies to plaintext.

## [0.5.0] - 2026-12-05

### 中文说明

#### 新增

- **代理流量统计与监控页面**：新增后台代理流量采集器与侧边栏「流量统计」监控页，仅统计经代理出站的 TCP 与 UDP 流量（含混合端口外部代理接入与系统应用更新通道，自动排除直连、虚拟出站与被拦截连接）；支持本地按小时持久化留存最近 65 天记录（设 32 MiB 存储上限并排除出配置备份），提供「今天 / 昨天 / 最近 24 小时 / 本月 / 上月 / 最近 30 天」6 个时间维度、交互式上传/下载堆叠柱状图、按「规则 / 代理 / 应用」分类的可排序明细表，以及带二次确认的一键清除功能。
- **MSIX / Microsoft Store 应用图标解析**：新增基于 Windows Shell 接口与 `AppxManifest.xml` 回退机制的 MSIX 应用包图标提取与缓存能力，在「应用规则」（含进程选择器）、「连接日志」与「流量统计」页面中为 `PackageFamily` 规则及商店应用完整展示真实应用图标。
- **离线国旗图标字体内置**：内置离线彩色国旗 Emoji 字体（Twemoji Country Flags）并限定字符子集按需加载，解决 Windows WebView2 下节点与策略组名称中的国家/地区国旗仅显示双字母缩写的问题。

#### 变更

- **仪表盘状态项直达设置并高亮定位**：点击仪表盘中的内置代理内核、IPv6 防泄漏及透明 DNS 代理状态项时，自动跳转至「设置」页面对应配置行、平滑滚动定位并短暂高亮提示。
- **界面控件视觉与三语交互文案统一**：统一搜索框、分段控件与交互按钮高度、仪表盘卡片间距、状态徽章圆角及侧边栏计数排版；全面统一简体中文、繁體中文与英文三语的术语、措辞、标点及测试版更新与代理总流量等标签文案。

---

### English

#### Added

- **Proxied Traffic Statistics & Monitoring Page**: Added a background proxied-traffic collector and a **Traffic Stats** monitoring view that tracks outbound proxied TCP and UDP traffic (including mixed-port external proxy clients and the system app update channel, while excluding direct, virtual, and blocked outbounds); persists up to 65 days of hourly aggregates locally within a 32 MiB budget (excluded from configuration backups) and provides 6 time ranges (**Today**, **Yesterday**, **Last 24 Hours**, **This Month**, **Last Month**, **Last 30 Days**), an interactive stacked upload/download bar chart, sortable **Rules / Proxies / Apps** breakdown tables, and one-click reset with confirmation.
- **MSIX / Microsoft Store App Icon Resolution**: Added native MSIX package icon extraction and caching via Windows Shell APIs with an `AppxManifest.xml` fallback, rendering authentic app icons for `PackageFamily` rules and Store apps across **App Rules** (including the process picker), **Connection Logs**, and **Traffic Stats**.
- **Bundled Offline Country Flag Font**: Bundled an offline Twemoji country flag color font scoped to regional indicator codepoints so node and group names display crisp flag icons in Windows WebView2 instead of two-letter country codes.

#### Changed

- **Dashboard-to-Settings Deep Linking & Row Highlighting**: Clicking the Built-in Proxy Core, IPv6 Leak Guard, or Transparent DNS Proxy status rows on the **Dashboard** now navigates directly to the matching row in **Settings**, scrolling it into view with a brief highlight.
- **UI Control Polish & Trilingual Terminology Unification**: Standardized search input, segmented control, and button heights, dashboard card spacing, status badge radii, and sidebar counter typography, while unifying terminology, phrasing, punctuation, pre-release update channel titles, and proxied traffic summary labels across Simplified Chinese, Traditional Chinese, and English.

## [0.4.0] - 2026-12-05

### 中文说明

#### 新增

- **桌面端轻量模式与托盘后台驻留**：新增默认开启的「轻量模式」，关闭主窗口时自动销毁 WebView2 界面进程仅驻留系统托盘，开机自启时延迟创建主窗口，显著降低常驻内存占用；同步持久化窗口位置尺寸（含多显示器边界校验）、主题与语言偏好，并在后台持续处理托盘状态同步、自动更新缓存与订阅批量刷新；用户可在「设置 → 常规与外观」随时关闭以改为隐藏窗口（秒开并保留页面状态），该偏好已纳入配置备份与还原。
- **内置内核统一延迟测试开关（`unified-delay`）**：在「设置 → 内置代理内核」新增「统一延迟测试」开关（默认开启，纳入配置备份与还原），可按需排除首次连接与握手耗时以展示更贴近真实传输的延迟，或关闭以查看包含完整握手的测速结果。

#### 变更

- **常规设置重组、分段模式控件与界面文案统一**：将「开机自动启动」与「轻量模式」统一收纳至设置页顶部「常规与外观」分组，并将「代理运行模式」由下拉菜单调整为「规则 / 全局 / 直连」分段控件；同步统一安装程序与界面中的开机自启、代理引擎总开关及多处引导文案，并统一「分流规则」页面头部按钮尺寸。

#### 安全

- **内置内核严格 Kill Switch 防泄漏路由**：为绑定内置内核且启用 Kill Switch 的应用规则实施严格 Fail-Closed 防泄漏策略，联动 WFP、WinDivert 与内置内核专用监听器/子规则，在处于直连（`Direct`）模式、策略组或全局模式解析到 `DIRECT`、或绑定目标缺失时自动阻断直连流量；同时在规则编辑页禁止将防泄漏规则直接绑定至 `DIRECT` / `PASS` / `COMPATIBLE`，并在顶部横幅与规则列表展示实时防泄漏阻断状态与快捷恢复入口。

---

### English

#### Added

- **Desktop Lightweight Mode & Low-Memory Tray Residency**: Added an enabled-by-default **Lightweight Mode** that destroys the main WebView2 window on close to stay resident solely in the system tray and defers window creation on startup, significantly reducing idle memory usage; persists window bounds (with multi-monitor validation), theme, and language preferences locally while handling tray sync, cached update checks, and batch profile refreshes in the background; can be toggled off anytime under **Settings → General & Appearance** to hide the window for instant reopen with preserved UI state, and is included in configuration backup and restore.
- **Built-in Core Unified Delay Toggle (`unified-delay`)**: Added a **Unified Delay Test** toggle (enabled by default and included in backup/restore) under **Settings → Built-in Proxy Core** to either exclude initial connection and handshake overhead for transport-accurate latency measurements or include full handshake time when disabled.

#### Changed

- **Reorganized General Settings, Segmented Mode Control & UI Consistency**: Consolidated **Launch at Startup** and **Lightweight Mode** into the top **General & Appearance** settings group, replaced the built-in core **Proxy Mode** dropdown with a segmented control (**Rule / Global / Direct**), refined startup, master switch, and hint copy across Settings and the NSIS installer, and unified header action button sizing on the **Routing Rules** page.

#### Security

- **Strict Kill Switch Anti-Leak Routing for Built-in Core**: Enforced fail-closed anti-leak routing across WFP, WinDivert, and dedicated built-in core listeners/sub-rules for Kill Switch app rules, automatically blocking direct outbound traffic whenever the core is in `Direct` mode, a group or `Global` selection resolves to `DIRECT`, or the pinned target is missing; prevented binding Kill Switch rules directly to `DIRECT` / `PASS` / `COMPATIBLE` in the rule editor and surfaced live protection banners with quick recovery actions plus per-rule block badges.

## [0.3.0] - 2026-12-04

### 中文说明

#### 新增

- **MSIX / Microsoft Store 应用包规则（`PackageFamily`）**：在「应用规则」新增「MSIX 应用包」匹配模式，支持按 `PackageFamilyName`（如 `claude_pzs8sxrjxfjjc`）匹配应用，并在应用自动更新导致 `WindowsApps` 版本目录变更后保持代理规则、子进程继承与 WFP 内核网络锁持续有效；进程选择器与规则编辑页可自动识别 MSIX 应用并一键切换，同时仅信任已注册的 `WindowsApps` 卷目录以防路径伪造。
- **Windows 应用更新通道代理（MSIX / AppInstaller）**：在「设置」新增独立的系统应用更新通道开关，仅针对受信任的 Windows 应用部署与传输服务（`AppXSvc`、`DoSvc`、`BITS`、`AppInstaller`）生效，无需修改系统代理且不施加网络锁，解决 Claude Desktop 等 MSIX 应用后台更新下载绕过子进程规则的问题；支持自动或指定策略组/节点出站、默认直连排除 Windows Update 域名与中国大陆流量、在检测到 MSIX 应用规则时提供一键开启横幅，并完整纳入配置备份与迁移。

#### 修复

- **多层级嵌套 Job Object 支持与系统日志降噪**：将每条规则的嵌套 Job Object 由单句柄扩展为多槽位管理（支持自动回收空闲 Job），解决 Electron / Chromium / Store 多实例或不同父 Job 层级进程频繁触发 `AssignProcessToJobObject` 权限拒绝（`win32 error 5`）的问题；同时缓存不可绑定进程以消除每秒重复系统调用，并将预期的权限拒绝日志降级为 `DEBUG`，避免污染系统日志。
- **更新通道连接重评估、UDP 中继保留与进程树竞态加固**：在切换订阅、代理模式、策略组或规则配置时及时重评估活跃的更新通道连接，并保留同规则下的 `Fake-IP` UDP 中继会话；原子化发布规则列表与版本代次，阻止规则更换目标或 PID 复用期间将旧进程、已退出祖先或无关新进程误绑入规则 Job 或覆盖活动进程记录。

---

### English

#### Added

- **MSIX / Microsoft Store Package Family Rules (`PackageFamily`)**: Added an **MSIX Package Family** match mode in **App Rules** that targets apps by `PackageFamilyName` (for example, `claude_pzs8sxrjxfjjc`) so proxying, child-process inheritance, and persistent WFP Kill Switch rules survive `WindowsApps` version folder changes across updates; includes automatic MSIX detection with one-click switching in the process picker and rule editor, while restricting path fallback to registered `WindowsApps` volumes.
- **Windows App Update Channel Proxy (MSIX / AppInstaller)**: Added a dedicated toggle in **Settings** that proxies only trusted Windows app deployment and transfer services (`AppXSvc`, `DoSvc`, `BITS`, and `AppInstaller`) without altering system proxy settings or applying Kill Switch locks, fixing MSIX background updates such as Claude Desktop bypassing child-process rules; supports automatic or pinned outbound targets, default direct bypass for Windows Update domains and Mainland China traffic, a one-click enablement banner when MSIX app rules are present, and full backup/restore migration support.

#### Fixed

- **Multi-Hierarchy Nested Job Objects & System Log Noise Reduction**: Expanded per-rule nested Job Object tracking from a single handle to multiple auto-pruned slots so Electron, Chromium, and Store apps spanning separate Windows parent job hierarchies can be tracked reliably instead of failing with `AssignProcessToJobObject` access denied (`win32 error 5`); cached unassignable processes to eliminate redundant 1-second syscalls and downgraded expected access-denied denials to `DEBUG`.
- **Updater Connection Re-Evaluation, Fake-IP UDP Preservation & Process Tree Race Hardening**: Re-evaluated active update-channel connections across subscription, mode, route, and proxy-graph changes while preserving same-rule `Fake-IP` UDP relays; published rule snapshots, epochs, and per-rule job generations atomically and verified live process creation times so rule retargeting or PID reuse cannot attach stale, exited, or unrelated processes to the wrong rule job or overwrite live records.

## [0.2.1] - 2026-12-02

### 中文说明

#### 变更

- **仪表盘与连接日志 DNS 状态展示优化**：在仪表盘状态卡片中清晰区分内置内核与透明 DNS 代理的运行状态与提示，并在连接日志的 `DNS_PROXY` 条目中补充说明其对应由 Antlane 透明 DNS 代理接管并转发的域名查询请求。
- **三语文档界面截图更新**：同步更新简体中文、繁體中文与英文 README 中展示的分流规则与连接日志界面截图。

#### 修复

- **便携版迁移至安装版的驱动与自启项清理**：修复从便携版迁移升级至标准安装版后系统服务 `WinDivert` 仍可能指向旧目录导致透明 DNS 解析失效的问题，安装程序与后台服务启动时均会检测并重置不匹配的 `WinDivert` 驱动路径；同时在安装程序取消勾选“开机自动启动”时一并清除旧便携目录残留的 `antlane.exe` 自启注册表项。
- **同端口 DNS 策略漂移感知与缓存刷新**：追踪并比对内置内核实际生效的 DNS 与 `proxy-providers` 策略配置，在看门狗巡检、配置保存重试与内核热重载后及时刷新活跃连接以及 Windows 系统 DNS / `Fake-IP` 缓存，避免切回内置内核或变更代理模式后仍沿用旧的 DNS 解析结果。
- **`Global` 模式选定节点与远端策略集 DNS 对齐**：在 `Global` 全局模式下同步校验并应用当前选中的全局节点配置，确保内置内核在全局模式及包含 `proxy-providers` 的订阅配置下按预期执行 DNS 分流与防泄漏策略。
- **安装器、卸载器与应用内更新并发及退出加固**：为安装器、卸载器与应用内更新接入同一共享互斥锁与就绪握手，在锁冲突时保留桌面界面并提示重试；卸载时按完整可执行路径精准关闭并确认当前目录界面与后台服务已退出、避免强杀进行中的更新事务、为 `stop` 命令补充等待超时、`WinDivert` 删除完成（`1060`）后再继续覆盖安装，并仅清理安装器自建快捷方式以保留开始菜单自定义入口。
- **安装版 Windows 防火墙透明中继放行与服务开机依赖**：修复安装版 `AntlaneService` 在 Session 0 运行时被 Windows Defender 防火墙静默拦截透明 TCP 中继入站端口（默认 `19081` 及动态回退端口）导致已接管应用无法连网的问题；现会在安装服务与拦截器绑定端口前自动同步最小权限入站放行规则（覆盖安装版、应用内更新与便携版），并在卸载服务及卸载程序兜底路径中自动清理；同时为 `AntlaneService` 声明 `Tcpip` 与 `BFE` 服务依赖以提升开机自启稳定性。

---

### English

#### Changed

- **Dashboard & Connection Log DNS Status Clarity**: Clarified the Dashboard core and transparent DNS proxy status cards and hints, and added explanatory tooltips and details for `DNS_PROXY` entries in **Connection Logs** so users can see when domain lookups are handled by Antlane's transparent DNS proxy.
- **Updated README Screenshots**: Refreshed the Rules and Connection Logs screenshots across the English, Simplified Chinese, and Traditional Chinese README documentation.

#### Fixed

- **Portable-to-Installer Driver Path & Autostart Cleanup**: Fixed transparent DNS resolution failures after migrating from a portable folder to the installer by automatically resetting mismatched `WinDivert` driver paths during both installation and service startup, and cleared legacy portable `antlane.exe` autostart entries when **Launch GUI at Windows Startup** is unchecked in the installer.
- **Same-Port DNS Strategy Drift Detection & Cache Flushing**: Tracked controller-applied DNS and `proxy-providers` state so watchdog checks, save retries, and core reloads detect same-port DNS configuration drift and flush active connections along with Windows DNS and `Fake-IP` caches.
- **`Global` Mode Selection & `proxy-providers` DNS Alignment**: Aligned live `GLOBAL` proxy selection and `proxy-providers` DNS handling so built-in core routing and anti-leak DNS enforcement remain consistent in `Global` mode.
- **Installer, Uninstaller & In-App Updater Concurrency Hardening**: Coordinated installer, uninstaller, and in-app `apply-update` with a shared mutex and ready-file handshake so the GUI stays open and reports conflicts instead of exiting silently; scoped uninstaller process termination by full executable path with post-kill exit verification, avoided terminating active `apply-update` processes, bounded `stop` pipe waits with timeouts, verified `WinDivert` deletion (`1060`) before overwriting files during upgrades, and preserved user-created Start Menu items.
- **Installed Windows Firewall Relay Rule & Service Boot Dependencies**: Fixed installed `AntlaneService` builds being silently blocked in Session 0 by Windows Defender Firewall on the reflected TCP transparent relay port (default `19081` or dynamic fallback), which prevented proxied apps from reaching the internet; Antlane now automatically syncs a least-privilege inbound TCP allow rule during service installation and before opening WinDivert (covering installed builds, in-app updates, and portable mode) and cleans it up on service or app uninstallation, while declaring `Tcpip` and `BFE` service dependencies for reliable boot startup.

## [0.2.0] - 2026-12-01

### 中文说明

#### 新增

- **Windows x64 标准安装程序与安全卸载器**：新增简体中文 / 繁體中文 / English 三语 NSIS 安装程序（`Antlane-v0.2.0-windows-x64-setup.exe`），内置 x64 架构与 WebView2 运行时检测、自动注册并启动 `AntlaneService` 系统服务（支持跨目录升级安全迁移）、创建开始菜单与桌面快捷方式，并提供完整安全卸载器（自动停止服务与 `WinDivert` 驱动、清除 WFP 持久网络锁，并可选清理配置数据）。
- **开箱即用的内置内核托管与策略组调度**：在 `antlane-service` 中托管运行内置内核，支持 Windows 作业对象隔离、崩溃退避拉起与防环路自豁免，支持 `Rule` / `Global` / `Direct` 三种内核模式、可选本地 `Mixed`（HTTP + SOCKS5）混合端口、可配置内核日志级别，以及「代理节点」页面交互式策略组切换、单节点与整组延迟测速及热切换。
- **订阅管理、多配置切换与分享链接导入**：新增「订阅配置」页面，支持导入远端订阅并定时自动刷新、解析展示流量用量与到期时间、多份 YAML 配置安全切换与校验失败自动回滚，以及 `vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://`、`tuic://`、`socks5://` 7 种分享链接与 Base64 订阅内容批量导入。
- **应用级策略组 / 节点固定分流**：支持为单条应用规则直接固定策略组或指定节点，通过独立回环入口与前置规则统一接管 TCP、UDP 及衍生子进程流量，并在切换订阅导致原目标失效时展示预警徽标与平滑回退。
- **独立「分流规则」页面与内置 Geo 数据库管理**：提供独立侧边栏页面「分流规则」，支持最高 10 万条生效规则的虚拟滚动检索、按类型与目标筛选、「隐藏应用绑定」切换及单条规则复制、可视化前置自定义规则编排，并在「设置」页提供 `geoip.metadb`、`geoip.dat`、`geosite.dat` 的版本检测与下载更新。
- **透明防泄漏 DNS 代理与三层 IPv6 防护**：在不修改 Windows 网卡 DNS 设置的前提下，通过 WinDivert 透明接管 UDP/TCP 53 端口查询，支持 `Redir-Host` 与 `Fake-IP` 双模式及国内外分流防泄漏策略、`DoT / DoQ`（853 端口）阻断、可选严格 DNS 断网锁、自动刷新 Windows DNS 缓存，以及「WinDivert 封包层 + DNS `AAAA` 抑制 + WFP 内核规则」三层联动 IPv6 防泄漏阻断。
- **单文件加密配置备份与还原**：在「设置」页面支持密码加密完整备份（`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`，完整保留代理密码、订阅与配置档案）与脱敏明文 JSON 导出，提供导入前配置预览确认、自动在 `ProgramData\Antlane\backups\` 保留最近 3 份还原前快照，并支持高低版本兼容与 `v0.1` 规则自动迁移。
- **仪表盘、系统日志与扩展系统托盘快控**：新增「仪表盘」（汇总实时速率、内存占用及引擎/模式/Mixed/防护状态）与持久化「系统日志」页面（支持分级筛选、关键词检索、一键复制排查报告与导出脱敏诊断包），并扩展系统托盘菜单支持引擎启停、内核模式子菜单、`Mixed` 端口开关、一键复制本地代理地址、当前「订阅 · 节点」快捷跳转及直达连接日志。

#### 变更

- **自动更新同步 Windows 卸载版本号与校验覆盖**：应用内更新器原地更新安装版时自动同步 Windows「已安装的应用」中的 `DisplayVersion` 与 `EstimatedSize`，并在安装前严格校验内置内核与 Geo 数据库的 `SHA256SUMS.txt` 哈希（注：`v0.1.0` 用户通过旧版更新器原地升级后，可在「设置 → 内置内核」点击「下载并补全内置内核」，或直接下载新版安装程序 / 完整便携压缩包升级）。
- **统一自定义代理服务器至内置内核托管**：将用户手动添加的 SOCKS5/HTTP 代理服务器统一注入内置内核托管调度，启动时自动迁移 `v0.1` 旧规则，并在所有页面展示服务器友好名称与强引用完整性校验。
- **界面组件重构、三语规范与日志视口统一**：重构 8 个侧边栏视图与公共 UI 组件库，统一连接日志与系统日志为固定高度内部滚动单页视口，Release 构建默认静默后台 `DEBUG` 日志（可通过 `RUST_LOG` 按需覆盖），并全面同步更新简体中文、繁體中文与英文三语 `README` 文档。

#### 修复

- **DNS 策略同步超时传播与内核稳定性修复**：修复策略组降级查询返回 0 个组时吞掉控制器超时错误导致未能触发待同步重试的问题，并修复双协议回环端口分配命中系统保留区间及订阅索引缺失时的状态恢复边界。
- **服务迁移、重复安装与卸载边界修复**：加固 `AntlaneService` 跨目录升级迁移流程（等待 `StartPending` 进入 `Running` 再停止并确认 `Stopped`、向安装器返回配置与状态查询错误、仅在错误码 `1060` 即 `ERROR_SERVICE_DOES_NOT_EXIST` 时新建服务，以及同目录重装时避免误关正在启动的服务），并确保卸载器在服务归属查询异常时安全中止、其他目录持有活动服务时保留共享配置数据。
- **WFP 逐层枚举与透明 DNS 防泄漏修复**：按 3 个受管 WFP 过滤层分别枚举以消除 `FWP_E_LAYER_NOT_FOUND` 启动告警，完善透明 DNS 转发队列满或不可用时的 Fail-Closed 丢弃策略，并修复 IPv6 53 端口防泄漏及 Geo 数据库更新回滚与超时处理。

#### 安全

- **备份导入、卸载器与服务提权路径加固**：配置导入导出强制剥离或忽略 `custom_binary_path`，严格校验订阅链接、YAML 载荷、规则路径及回环端口冲突，敏感加密缓冲使用后清零，桌面端采用原子写入并在停用引擎前撤销 WFP 动态放行；同时限制安装/卸载器仅清理精确白名单备份文件并使用随包校验的服务执行停服。
- **订阅凭据全链路脱敏与 `tunnels` 剥离**：通过命名管道返回列表与报错详情时对订阅链接及密钥字段源头脱敏，生成运行时配置前强制剥离订阅中的 `tunnels` 与 `tunnels-port` 字段，并要求内核修复下载通过 `SHA256SUMS.txt` 严格校验。

---

### English

#### Added

- **Windows x64 Standard Installer & Safe Uninstaller**: Added a trilingual (Simplified Chinese / Traditional Chinese / English) NSIS installer (`Antlane-v0.2.0-windows-x64-setup.exe`) featuring x64 architecture and WebView2 Runtime checks, automatic `AntlaneService` registration with safe cross-directory upgrade migration, Start Menu and Desktop shortcuts, and a safe uninstaller that stops the service and `WinDivert` driver, clears persistent WFP Kill Switch rules, and optionally removes configuration data.
- **Out-of-the-Box Built-in Core & Proxy Group Management**: Supervised the built-in core inside `antlane-service` with Windows Job Object isolation, crash backoff recovery, and anti-deadlock self-exemption, supporting `Rule` / `Global` / `Direct` modes, an optional local `Mixed` (HTTP + SOCKS5) port, configurable log levels, and interactive group/node latency testing and hot switching in **Proxies**.
- **Subscriptions, Multi-Profile Management & Share-Link Import**: Added the **Profiles** page supporting remote subscription imports with scheduled auto-refresh, quota and expiry tracking, multi-profile YAML switching with validation rollback, and batch import for 7 share-link schemes (`vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `socks5://`) plus Base64 bundles.
- **Per-App Strategy Group & Node Pinning**: Enabled pinning individual app rules directly to a specific proxy group or node across TCP, UDP, and inherited child processes via per-target loopback listeners, with stale-target badges and smooth fallback on profile switches.
- **Dedicated Routing Rules Page & Geo Database Management**: Added the **Routing Rules** sidebar view with virtualized search and filtering for up to 100k active rules, a **Hide App Bindings** toggle, one-click rule copy, a visual prepend rule composer, and built-in download/update controls for `geoip.metadb`, `geoip.dat`, and `geosite.dat` in **Settings**.
- **Transparent Anti-Leak DNS Proxy & 3-Layer IPv6 Protection**: Intercepted UDP/TCP port 53 queries via WinDivert without altering Windows adapter DNS settings, adding unified domestic/overseas split DNS across `Redir-Host` and `Fake-IP` modes, `DoT / DoQ` (port 853) blocking, an optional strict DNS Fail-Closed guard, automatic Windows DNS cache flushing, and synchronized 3-layer IPv6 leak blocking across WinDivert, DNS `AAAA` suppression, and WFP filters.
- **Single-File Encrypted Backup & Restore**: Added passphrase-encrypted full backups (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`, preserving secrets, subscriptions, and profiles) and sanitized plaintext JSON exports in **Settings**, with pre-import preview confirmation, automatic pre-restore snapshots (keeping the latest 3 under `ProgramData\Antlane\backups\`), cross-version compatibility, and legacy `v0.1` rule migration.
- **Dashboard, System Logs & Expanded System Tray Controls**: Added the **Dashboard** overview (live throughput, memory usage, and core/mode/Mixed/protection status), persistent **System Logs** with level filtering, search, one-click issue report copy, and sanitized diagnostic export, plus an expanded tray menu (engine toggle, mode submenu, **Mixed** port toggle, one-click copy proxy address, active **Profile · Node** shortcut, and **Connection Logs** entry).

#### Changed

- **In-App Updater Uninstall Registry Sync & Verification Coverage**: Synced Windows Installed Apps `DisplayVersion` and `EstimatedSize` automatically during in-place updates of installed copies, and enforced `SHA256SUMS.txt` verification for the bundled core and geodata assets. (When upgrading in-app from `v0.1.0`, use **Settings → Built-in Core → Download Built-in Core** to fetch bundled assets, or upgrade with the new Windows installer or full portable ZIP.)
- **Unified Custom Proxy Servers into Built-in Core**: Migrated user-defined SOCKS5/HTTP servers into unified built-in core management with automatic startup migration of legacy `v0.1` rules, friendly names across views, and referential integrity enforcement.
- **UI Componentization, Trilingual Copy & Unified Log Viewports**: Reorganized navigation across 8 views, extracted shared UI primitives, locked **Connection Logs** and **System Logs** to fixed-height internal-scroll viewports, defaulted release service logging to `info` (overridable via `RUST_LOG`), and updated all three README files (`README.md`, `README.zh-TW.md`, `README.en.md`).

#### Fixed

- **DNS Controller Timeout Propagation & Core Reliability**: Propagated controller timeout errors when per-group fallback yields zero groups so DNS strategy alignment retries reliably, and fixed dual-protocol loopback port allocation across excluded Windows UDP ranges as well as fail-closed profile registry recovery.
- **Service Migration, Reinstall & Uninstall Edge Cases**: Hardened `AntlaneService` cross-directory migration (waiting through `StartPending -> Running -> Stopped`, propagating config and status query errors, restricting service creation strictly to `ERROR_SERVICE_DOES_NOT_EXIST` (`1060`), and avoiding shutting down starting services during same-directory reinstalls), and ensured the uninstaller aborts safely on service-ownership query failures while preserving shared data owned by another directory.
- **Per-Layer WFP Enumeration & Transparent DNS Fail-Closed Fixes**: Enumerated WFP filters explicitly per managed layer to eliminate `FWP_E_LAYER_NOT_FOUND` startup warnings, enforced fail-closed drops when the DNS forward queue is full or unavailable, and fixed IPv6 port 53 leak and Geo database rollback timeout edge cases.

#### Security

- **Backup Import, Uninstaller & Service Hardening**: Stripped or ignored `custom_binary_path` during backup export and import, enforced URL, YAML, rule-path, and internal loopback port validation, zeroized sensitive cryptographic buffers, used atomic desktop file I/O with WFP permit revocation before disabling the engine on restore, and confined installer/uninstaller cleanup and privileged stops to exact allowlisted paths and bundled executables.
- **Subscription Credential Redaction & `tunnels` Stripping**: Masked subscription URLs across IPC responses, scrubbed credentials at source in validation and refresh errors, stripped `tunnels` and `tunnels-port` from imported YAML before core execution, and required SHA-256 verification for core repair downloads.

## [0.2.0-beta.2] - 2026-11-30

### 中文说明

#### 新增

- **单文件 JSON 配置备份与还原**：在「设置」页面新增配置导出与导入能力，支持密码加密完整备份（`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip` 压缩，完整保存代理密码、订阅链接及节点配置）与脱敏明文 JSON 两种格式，提供导入前配置摘要与告警二次确认弹窗，自动在 `ProgramData\Antlane\backups\` 生成最近 3 份还原前快照，并支持高低版本双向兼容与 `v0.1` 规则自动迁移。
- **独立「分流规则」页面与全量虚拟化查看器**：将原设置页中的分流规则管理升级为独立侧边栏页面「分流规则」，启动后自动预取生效规则数量徽标，支持最高 10 万条规则的虚拟滚动检索、按类型与目标出口筛选、「隐藏应用绑定」开关与说明气泡、单条规则复制以及可视化前置规则编排与优先级调整。
- **国内外分流防泄漏 DNS 与严格断网锁**：为 `Redir-Host` 与 `Fake-IP` 双模式统一启用国内外分流防泄漏策略，新增 `DoT/DoQ`（853 端口）阻断、可选全局严格 DNS 断网锁（内核异常时阻断系统解析以防泄漏），以及「受控应用」范围或缺少 `geosite.dat` 时的主动配置提示。

#### 变更

- **统一独立代理服务器至内置内核托管**：下线 `v0.1` 外部直连代理转发通道，改为将用户添加的独立 SOCKS5/HTTP 服务器统一注入内置核心作为独立出站与监听通道托管，启动时自动迁移 `v0.1` 旧规则，并在应用规则选择、仪表盘、系统托盘与分流规则页中直接展示服务器友好名称与强引用完整性校验。

#### 安全

- **配置导入校验、回环防环与原子写入加固**：导出与导入始终剥离或忽略 `custom_binary_path` 以防止权限提升，严格校验订阅链接、YAML 载荷、规则路径及内部回环端口冲突，敏感加密缓冲使用后立即清零，桌面端采用有界流式读取与临时文件原子重命名写入，并在通过导入停用引擎前先撤销 WFP 动态放行规则。

---

### English

#### Added

- **Single-File JSON Configuration Backup & Restore**: Added full backup and restore controls in **Settings** supporting both passphrase-encrypted backups (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`, preserving proxy credentials, subscription URLs, and profile YAML files) and sanitized plaintext JSON exports, complete with a two-step preview dialog, automatic pre-import rollback snapshots under `ProgramData\Antlane\backups\` (keeping the latest 3), bidirectional cross-version compatibility, and legacy `v0.1` rule migration.
- **Dedicated Routing Rules Page & Virtualized Ruleset Viewer**: Promoted routing rules management into its own sidebar page with background rule count prefetching, a virtualized viewer supporting up to 100k active rules, type and target filters, a **Hide App Bindings** toggle with contextual tooltip, one-click rule copying, and a prepend rule composer with priority reordering.
- **Anti-Leak Split DNS & Strict Fail-Closed Guard**: Enforced domestic/overseas split DNS across both **Redir-Host** and **Fake-IP** modes, added `DoT/DoQ` port 853 blocking and an optional system-wide strict DNS fail-closed switch, and added proactive guidance when **Controlled Apps** scope or a missing `geosite.dat` weakens leak coverage.

#### Changed

- **Unified Custom Proxy Servers into Built-in Core**: Retired `v0.1` direct external-proxy forwarding so user-managed SOCKS5/HTTP servers run as dedicated listeners inside the built-in core with automatic startup migration of legacy `v0.1` rules, unified outbound selection in **App Rules**, friendly names across **Dashboard**, tray, and **Routing Rules**, and referential integrity enforcement.

#### Security

- **Hardened Backup Import Validation, Loopback Guards & Atomic I/O**: Stripped or ignored `custom_binary_path` during backup export and import, enforced strict URL, YAML, rule-path, and internal loopback port conflict checks, zeroized sensitive cryptographic buffers, used bounded stream reads and atomic temp-file renames on desktop file I/O, and revoked WFP dynamic permits before disabling the engine during restore.

## [0.2.0-beta.1] - 2026-11-29

### 中文说明

#### 新增

- **系统日志与脱敏诊断导出**：新增「系统日志」页面，统一查看后台服务、桌面端与内置内核日志，支持按日志级别筛选、关键词检索、实时更新开关、一键复制问题排查报告及导出完整诊断日志包（自动对密码、令牌与本机用户名脱敏）。
- **内置内核日志级别配置**：支持在「设置 → 内置内核」动态调整并持久化内核日志级别（`silent` / `error` / `warning` / `info` / `debug`，默认 `info`），方便按需排障。
- **扩展系统托盘快捷控制**：托盘右键菜单新增「代理引擎」启停开关、「内核模式（规则 / 全局 / 直连）」子菜单、「Mixed 端口」开关、一键复制本地代理地址（`http://127.0.0.1:<port>`）、当前「订阅 · 节点」快捷跳转「代理节点」页及「打开连接日志」入口，并与主界面实时双向同步，同时增强托盘悬停状态摘要。

#### 变更

- **仪表盘与规则列表布局精简**：移除仪表盘中易与内核模式混淆的「Mixed 默认」独立策略选项，使 Mixed 端口统一跟随内核模式（保留旧版配置文件向后兼容）；将「当前订阅」移至左侧「路由与入口」卡片并按「订阅名 · 节点名」展示（与右侧 3 项安全防护形成 3×3 对称），将「内核与防护」右上角版本号按钮改为跳转设置页的纯状态胶囊；应用规则列表中指定了内置内核节点的出口列改为双行居中显示（节点名小号副行展示）。
- **统一日志单页视口与倒序阅读体验**：将连接日志统一调整为与系统日志一致的单页固定高度内部滚动布局，消除页面外层双滚动条；将系统日志展示顺序统一改为最新置顶（倒序）并在滚动离开顶部时提供「回到顶部」按钮，同时保持复制与导出的诊断日志按时间正序输出。
- **界面组件体系化与多语言文案统一**：抽象公共 UI 基础组件（按钮、分段切换、弹窗、横幅、空状态、自定义下拉菜单等），全面替换原生下拉框；统一简中、繁中、英文三语文案，将面向用户的内核表述统一为「内置内核」并清理冗余提示与内部实现术语。
- **Release 构建默认静默服务 DEBUG 日志**：后台服务在 Release 发布构建中默认使用 `info` 日志级别（不再默认输出调试级日志），同时保留通过 `RUST_LOG` 环境变量按需开启调试日志的能力。

#### 修复

- **WFP 过滤器枚举层模板告警修复**：按受管的 3 个 WFP 过滤层（`ALE_AUTH_CONNECT_V4`、`ALE_AUTH_CONNECT_V6`、`ALE_AUTH_RECV_ACCEPT_V4`）分别传入合法 `layerKey` 枚举并去重合并，消除每次启动或同步 WFP 时触发的 `FWP_E_LAYER_NOT_FOUND (0x80320004)` 告警，并确保 `BOOTTIME` 与禁用态过滤器的枚举标志正常生效。
- **弹窗与交互边界问题修复**：修复订阅弹窗表单滚动与错误提示撑出底部操作栏、模态框拖拽划选文本误关闭、编辑应用规则期间轮询覆盖选中代理、窄屏日志横向溢出及筛选收窄后「回到顶部」按钮残留等问题。

---

### English

#### Added

- **System Logs View & Sanitized Diagnostic Export**: Added a dedicated **System Logs** page combining background service, desktop app, and built-in core logs with level filters, search, live-update toggle, one-click issue report copy, and full diagnostic bundle export (automatically redacting passwords, tokens, and local usernames).
- **Configurable Built-in Core Log Level**: Added a persisted log-level selector (`silent` / `error` / `warning` / `info` / `debug`, defaulting to `info`) under **Settings → Built-in Core**.
- **Expanded System Tray Quick Controls**: Extended the tray context menu with a **Proxy Engine** toggle (or **Start Background Service** when offline), **Core Mode** submenu (`Rule` / `Global` / `Direct`), **Mixed Port** toggle, one-click **Copy Proxy Address** (`http://127.0.0.1:<port>`), an active **Profile · Node** shortcut to **Proxies**, and **Open Connection Logs**, with bidirectional UI sync and an enriched hover tooltip.

#### Changed

- **Streamlined Dashboard & Two-Line Rule Targets**: Removed the redundant **Mixed Default** policy switch so the Mixed port always follows the active core mode (preserving backward compatibility for legacy config files); moved **Active Subscription** into the left **Routing & Mixed Port** card displaying `Profile · Node` for a symmetric 3×3 top layout; converted the top-right version toggle chip on **Core & Protection** into a status pill linking to **Settings**; and stacked built-in core rule target nodes onto a compact second line in the **App Rules** table.
- **Unified Single-Page Log Viewports & Reverse-Chronological Display**: Locked **Connection Logs** into the same fixed-height internal-scroll viewport as **System Logs** to eliminate double scrollbars, and unified **System Logs** display to newest-first with a **Back to top** shortcut while keeping copied and exported diagnostic logs in chronological order.
- **Reusable UI Primitives & Trilingual Copy Polish**: Extracted shared UI primitives (buttons, segmented controls, sub-tabs, modals, banners, empty states, custom selects), modularized page components out of `App.tsx`, and standardized Simplified Chinese, Traditional Chinese, and English copy around user-facing **Built-in Core** terminology.
- **Info-Level Default Service Logging in Release Builds**: Changed `antlane-service`'s default log filter in release builds to `info` (suppressing verbose `antlane_core` debug logs by default while preserving `RUST_LOG` override support).

#### Fixed

- **Per-Layer WFP Filter Enumeration**: Enumerated managed WFP filters explicitly across `ALE_AUTH_CONNECT_V4`, `ALE_AUTH_CONNECT_V6`, and `ALE_AUTH_RECV_ACCEPT_V4` with valid `layerKey` templates and deduplication, eliminating the recurring `FWP_E_LAYER_NOT_FOUND (0x80320004)` startup warning and ensuring `BOOTTIME` and disabled filter enumeration flags take effect.
- **Modal, Selection & Viewport Edge Cases**: Fixed subscription modal footer overflow when validation errors appear, backdrop drag-select dismissal in modals, polling overwriting selected proxies while editing rules, horizontal scrollbar overflow in narrow log viewports, and stale **Back to top** button state after narrowing filters.

## [0.2.0-alpha.2] - 2026-11-29

### 中文说明

#### 新增

- **内置透明 DNS 代理与防泄漏（Redir-Host / Fake-IP）**：在不修改 Windows 网卡 DNS 注册表的前提下，通过 WinDivert `NETWORK` 层透明接管受控应用或全局系统的 UDP/TCP 53 端口 DNS 查询并转发至内置 `mihomo` 独立回环 DNS 监听端口，支持 `Redir-Host` 与 `Fake-IP (198.18.0.0/16)` 双模式、`Fake-IP` 未匹配进程兜底透明分流、基于 PID 的防死锁自我豁免，以及 IPv6 53 端口兜底拦截。
- **DoT (TCP/853) 直连阻断与系统 DNS 缓存刷新**：新增 TCP/853 DNS-over-TLS 阻断开关，支持通过 `DnsFlushResolverCache` 手动或在切换 DNS 模式、启停引擎、关闭服务时自动清理 Windows DNS 缓存；连接日志新增「DNS 代理」与「DoT 阻断」标识，设置页与仪表盘同步提供配置及状态展示。
- **Geo 规则数据库管理与分享链接导入**：支持在设置页查看与一键下载/更新 `geoip.metadb`、`geoip.dat` 与 `geosite.dat`（可选经当前代理通道拉取）；在订阅配置页新增多协议分享链接导入（支持 `vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://`、`tuic://`、`socks5://` 与 Base64 批量解析，并明确拦截当前不支持的 Shadowsocks `plugin` 插件参数）。
- **前置自定义规则覆写、规则集查看与内核实时速率**：支持在设置页添加并校验优先于订阅生效的前置分流规则、实时检索当前内核生效规则列表（支持最多 20,000 条规则），并在仪表盘展示内核实时上下行速率与内存占用。
- **合入 `v0.1.1` 代理探测与 WFP 告警能力**：支持为单个 HTTP 代理配置自定义连通性探测目标（`host:port`），并在 `config.json` 读取失败或 WFP 内核规则同步失败时展示顶部告警、一键重试入口及规则「未生效」标记。

#### 变更

- **合入 `v0.1.1` 代理探针与更新器白名单调整**：HTTP 代理健康检查直接校验 `CONNECT` `2xx` 响应，手动「测试连通性」保持只读不覆盖生产在线状态，同时扩充应用内更新器对 `mihomo.exe` 及全部地理数据库文件（`geoip.metadb`、`geoip.dat`、`geosite.dat`、`country.mmdb`）的白名单与哈希校验覆盖。
- **界面交互与多语言细节打磨**：移除左侧栏底部冗余的代理引擎开关；为「规则 / 全局 / 直连」运行模式补充简中、繁中、英文三语本地化；重构仪表盘「路由与入口」卡片，明确区分并标注「内核模式」与「Mixed 默认」（非规则模式或端口关闭时置灰提示），使用统一 SVG 图标替换主启停按钮文本符号并修正快捷入口 `+` 按钮居中和弹窗开关行排版；为订阅删除按钮补充危险样式、精简订阅页副标题，并将订阅刷新失败提示收敛为仅当次运行期间展示而不再跨重启持久化保留。

#### 修复

- **透明 DNS 队列满、IPv6 53 泄漏与 Fake-IP 误拦截加固**：UDP/53 转发队列满或通道不可用时改为 Fail-Closed 丢弃而不放行直连，分配空闲 DNS 事务 ID 并原子匹配取出避免回绕串包；受控应用模式独立于通用 IPv6 开关拦截发往 IPv6 53 端口的明文 DNS，并将 `198.18.0.0/16` 外部代理 TCP 限制收敛至实际启用 `Fake-IP` 模式时生效。
- **Geo 数据库更新备份回滚与超时保护**：更新已有地理数据库前若备份复制失败则立即中止更新，并在确认旧文件恢复成功后再报告回滚完成；将 Geo 数据库更新请求的 IPC 超时放宽至 90 秒以覆盖慢速下载与内核重载。
- **合入 `v0.1.1` 稳定性修复并完善跨层同步一致性**：合入配置损坏时保留 WFP 持久网络锁、WFP 单次目录扫描与暂停原子临界区、长连接 TCP 中继防老化清理、规则改靶重建 Job Object 与存量流吊销、SOCKS5 域名形式 UDP 中继及更新器事务锁与回滚保留标记等修复；同时修复 WFP 同步失败时跳过 `mihomo` IPv6 热重载、跳过引擎切换 DNS 缓存刷新以及前端未立即刷新告警横幅的问题。

#### 安全

- **订阅错误凭据源头脱敏与合入 `v0.1.1` 安全加固**：在 `mihomo` 校验与订阅刷新报错源头清理凭据信息（含带引号及驼峰命名的密钥字段），绑定代理掩码密码（`********`）复用身份至 `(protocol, host, port, username)`，并加固 GitHub Release 自动发布工作流的版本一致性与非草稿覆盖防护。

---

### English

#### Added

- **Transparent DNS Proxy & Leak Guard (Redir-Host / Fake-IP)**: Captures UDP/TCP port 53 DNS queries for controlled apps or system-wide via WinDivert without modifying Windows adapter DNS settings, forwarding queries into `mihomo`'s managed loopback DNS listener with O(1) self/core deadlock exemption, IPv6 port 53 fallback blocking, `Redir-Host` and `Fake-IP (198.18.0.0/16)` modes, and safety fallback routing for unmatched apps hitting `198.18.0.0/16`.
- **DoT (TCP/853) Blocking & Windows DNS Cache Flush**: Added a DNS-over-TLS port 853 blocking toggle, manual and automatic Windows `DnsFlushResolverCache` clearing on DNS transitions, engine toggles, or service shutdown, `DNS Proxy` and `DoT Blocked` Connection Log badges, and Settings/Dashboard controls.
- **Geo Database Lifecycle & Share-Link URI Import**: Added Settings controls to inspect and download/update `geoip.metadb`, `geoip.dat`, and `geosite.dat` (optionally via the active proxy), plus a multi-protocol share-link importer in Profiles supporting `vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `socks5://`, and Base64 bundles while explicitly rejecting unsupported Shadowsocks `plugin` parameters.
- **Custom Prepend Rules, Rule Inspector & Live Core Telemetry**: Added visual custom prepend routing rules validated via `mihomo -t`, a searchable active `/rules` viewer supporting up to 20,000 rules, and live `/traffic` throughput and `/memory` usage in Dashboard.
- **Integrated `v0.1.1` Probe Target & WFP Failure Alerts**: Added optional per-proxy HTTP `CONNECT` probe targets (`host:port`) and top-bar alerts with one-click **Retry Sync** and per-rule unapplied badges whenever `config.json` loading or WFP enforcement sync fails.

#### Changed

- **Integrated `v0.1.1` Proxy Probing & Updater Coverage**: Switched HTTP proxy health checks to require a `2xx` `CONNECT` tunnel response, kept manual **Test Connection** side-effect-free, and expanded both GUI and service updater allowlists and mandatory SHA-256 verification to cover `mihomo.exe` and geodata assets (`geoip.metadb`, `geoip.dat`, `geosite.dat`, `country.mmdb`).
- **UI/UX & Localization Polish**: Removed the redundant sidebar footer engine toggle; localized `Rule / Global / Direct` mode switches across Simplified Chinese, Traditional Chinese, and English; reorganized the Dashboard routing card with labeled **Core Mode** and **Mixed Default** controls (muting Mixed default outside Rule mode or when disabled), switched Dashboard Start/Stop glyphs to SVG icons, centered Dashboard quick-add buttons, fixed Profiles modal toggle alignment and danger delete button styling, simplified the Profiles subtitle, and kept subscription refresh errors session-only rather than persisting across restarts.

#### Fixed

- **Hardened Transparent DNS Fail-Closed Path, IPv6 Port 53 & Fake-IP Gating**: Dropped managed UDP/53 queries fail-closed when the forward queue is full or unavailable instead of passing them direct, allocated vacant DNS transaction IDs with atomic matching removal to prevent wraparound collisions, enforced `ControlledApps` IPv6 port 53 blocking independently of the general IPv6 toggle, and restricted `198.18.0.0/16` external TCP rejection to active `Fake-IP` mode.
- **Geo Database Backup Rollback & IPC Timeout Safety**: Aborted Geo asset updates immediately if backing up an existing file fails, verified backup restoration before reporting rollback success, and extended the IPC timeout for Geo updates to 90 seconds to cover slow downloads and core reloads.
- **Integrated `v0.1.1` Reliability Fixes & Cross-Layer Sync Consistency**: Integrated `v0.1.1` fixes (preserving persistent WFP locks on config failure, single-scan WFP targets and atomic pause critical section, keeping active long-lived TCP relay flows alive in NAT pruning, rebuilding Job Objects and revoking TCP flows on rule retargeting, SOCKS5 domain UDP relay resolution, and updater transaction locks with rollback retention markers) and fixed post-merge edge cases so WFP sync failures never skip `mihomo` IPv6 reloads, DNS cache flushes on engine toggle, or immediate UI alert refreshes.

#### Security

- **Source-Level Credential Sanitization & `v0.1.1` Security Hardening**: Sanitized credentials at source in `mihomo` validation and subscription refresh errors (including quoted and camelCase secret fields), bound masked proxy password (`********`) reuse to matching `(protocol, host, port, username)` identity, and hardened the GitHub Release workflow with tag-to-manifest semver verification and published-release overwrite protection.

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

## [0.1.1] - 2026-11-29

### 中文说明

#### 新增

- **HTTP 代理自定义探测目标**：支持为单个 HTTP 代理节点配置可选的连通性探测目标（`host:port`，默认 `cp.cloudflare.com:443`），适配仅放行特定业务域名的企业白名单代理场景。
- **WFP 与配置状态显式告警及一键重试**：当 `config.json` 加载失败或 WFP 内核规则应用失败时，界面顶部展示对应告警与重试入口，并在受影响规则卡片标记“未生效”状态，避免静默失效。

#### 变更

- **扩充应用内更新白名单与哈希校验覆盖**：在图形界面更新器与服务更新器中补充允许安装并强制校验 `mihomo.exe` 及地理数据库文件（`geoip.metadb`、`geoip.dat`、`geosite.dat`、`country.mmdb`），确保从后续 `0.1.x` 维护版本应用内升级至 `0.2.x` 时可完整释放内置内核与地理数据文件。
- **HTTP 代理健康探针直接校验 `CONNECT` 隧道**：健康检查直接发送 `CONNECT` 请求并要求 `2xx` 建隧成功响应，避免将返回 `503` 的故障代理误判在线，同时兼容拒绝 `OPTIONS` 请求的纯 `CONNECT` 代理。
- **手动测试代理节点保持只读**：在编辑表单点击「测试连通性」仅返回临时探测结果，不再覆盖生产代理池的在线健康状态。

#### 修复

- **配置异常时保留既有持久网络锁**：区分首次无配置、有效空配置与读取/解析失败，配置故障时跳过启动清扫并保留原 WFP 持久规则，且紧急解锁操作仍可用且不误覆盖损坏的配置文件。
- **完善 WFP 同步保护与暂停一致性**：当配置目标程序或目录暂时缺失、目录枚举受限或 `App ID` 解析失败时保留原有持久过滤器并报错；暂停引擎时与后台同步共享 WFP 互斥临界区，先原子撤销动态放行再切换并保存状态（保存失败时自动恢复放行），且持久阻断与动态放行复用单次目录扫描快照。
- **长连接 TCP 中继不被老化误清理**：NAT 表清理跳过仍有中继协程持有的活动 TCP 会话，修复长会话在 10 分钟后触发旧连接重置断流的问题。
- **规则变更目标后彻底解除旧进程关联**：修改规则匹配目标时重建嵌套 Job Object 以脱离旧进程，并吊销由原目标建立的存量 TCP 中继流授权。
- **支持 SOCKS5 域名形式 UDP 中继地址**：解析并保留代理返回的 `ATYP=0x03` 中继域名并完成异步解析后再发送 UDP 数据包。
- **加固应用内更新事务与回滚可靠性**：引入独占事务锁避免保留历史时间戳的旧文件备份被清理线程误删；部分文件回滚失败时如实报告混合版本风险，并为未恢复的备份写入 `.keep` / `RETAIN` 持久保留标记；文件替换失败时自动重启旧后台，并修复清理器处理非 ASCII 中文文件名时的切片异常。

#### 安全

- **绑定代理掩码密码复用身份**：编辑或测试代理节点复用 `********` 掩码密码时严格校验协议、地址、端口与用户名均未变化，防止修改节点地址后将旧凭据发送到新端点。
- **加固 GitHub Release 自动发布工作流**：构建前强制校验标签版本与项目版本一致并从已有标签指向的提交检出代码，拒绝使用 `--clobber` 覆盖已公开发布的非草稿 Release。

---

### English

#### Added

- **Per-Proxy HTTP Probe Target**: Added an optional `host:port` connectivity probe target setting for HTTP proxies (defaulting to `cp.cloudflare.com:443`) to support allowlist-only corporate HTTP proxies.
- **Explicit WFP & Config Failure Alerts with Retry**: Surfaced configuration load errors and persistent WFP enforcement failures in the status bar alongside a one-click **Retry WFP Sync** action and per-rule unapplied badges.

#### Changed

- **Expanded In-App Updater Allowlist & Checksum Coverage**: Added `mihomo.exe` and geodata assets (`geoip.metadb`, `geoip.dat`, `geosite.dat`, `country.mmdb`) to both the GUI updater and service updater allowlists with mandatory `SHA256SUMS.txt` verification, ensuring in-app upgrades from `0.1.x` maintenance releases to `0.2.x` install bundled core and geodata assets cleanly.
- **Direct `CONNECT` Tunnel Verification for HTTP Proxies**: Switched HTTP proxy health checks to issue a direct `CONNECT` request requiring a `2xx` status, preventing `503` upstream failures from reporting healthy and supporting `CONNECT`-only proxies that reject `OPTIONS`.
- **Side-Effect-Free Manual Proxy Testing**: Running **Test Connection** from the proxy editor now returns an isolated probe result without overwriting production upstream health state.

#### Fixed

- **Preserved Persistent Kill Switches on Corrupted Config**: Distinguished first-run missing configs from unreadable or invalid `config.json` files, skipping startup WFP sweeps on load failure while keeping **Emergency Unlock** functional without clobbering disk configuration.
- **Consistent WFP Target Protection & Pause Atomicity**: Preserved existing persistent WFP filters and surfaced specific paths when configured executables or directories are missing, fail enumeration, or fail App ID resolution; pausing the engine now revokes dynamic permits, persists config, and syncs WFP inside a single critical section (restoring permits on save failure) while reusing one directory scan snapshot across persistent blocks and dynamic permits.
- **Long-Lived Relayed TCP Flows Kept Alive**: Prevented 10-minute NAT table pruning from evicting TCP flows actively held by running relay tasks.
- **Clean Detachment on Rule Retargeting**: Rebuilt nested Windows Job Objects when a rule's target changes and revoked existing relayed TCP authorizations belonging to the previous target.
- **SOCKS5 Domain UDP Relay Resolution**: Preserved and asynchronously resolved domain-type (`ATYP=0x03`) UDP relay addresses returned by SOCKS5 proxies.
- **Hardened Updater Transactions & Backup Retention**: Protected active backups whose Windows rename preserved old timestamps with exclusive transaction locks, separated backend restart status from partial file rollback failures with persistent `.keep` / `RETAIN` retention markers, restarted the previous backend when replacement fails, and fixed UTF-8 character-boundary slicing panics on non-ASCII filenames during cleanup.

#### Security

- **Identity-Bound Proxy Credential Reuse**: Bound masked password (`********`) reuse in proxy save and test flows to matching `(protocol, host, port, username)` identity so editing an endpoint never leaks stored credentials to a different server.
- **Hardened Release Publishing Workflow**: Verified tag-to-manifest semver alignment, checked out existing tags at their exact tagged commit, and refused to clobber published non-draft GitHub Releases.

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
