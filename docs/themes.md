# 自定义主题包指南（Schema v1）

Antlane 支持通过声明式 JSON 主题包（`.antlane-theme.json`）自由定制界面配色、卡片阴影、Mica 窗口着色浓度以及平铺纹理。主题包仅由桌面端（普通用户权限）读取与校验，后台系统服务（`antlane-service`）不会接触任何主题文件，也无需 UAC 提权。

---

## 快速开始

1. 打开 **设置 → 外观主题 → 管理主题**。
2. 在任一内置主题（**默认**、**Atelier**、**新春 · 朱金**、**守岁 · 跨年夜**）右侧点击 **导出**，保存一份仅包含配色的 `.antlane-theme.json` 起始模板（内置主题的纹理、角饰与印章等装饰不会导出）；已安装的自定义主题同样可以点击 **导出** 另存原始主题包以便分享。
3. 使用任意文本编辑器修改 `id`、`name` 以及 `dark` / `light` 下的颜色值。
4. 回到 **管理主题** 点击 **导入主题**，选择编辑后的 `.antlane-theme.json` 文件。
5. 在导入预览面板中检查深浅色色板、纹理标识与 WCAG 对比度提示：
   - 点击 **导入并应用**：写入本地并立即切换；
   - 点击 **仅导入**：写入本地但不立即切换；
   - 修改同 `id` 文件后再次导入，会弹出覆盖提示，方便本地迭代调试。

自定义主题存储在当前用户的本地应用数据目录（`%LOCALAPPDATA%\...\themes\<id>.json`）中，卸载重装或升级后仍可正常管理；删除当前正在使用的主题会自动回退到**默认**主题。

---

## 文件格式与 Schema v1 规范

主题包是 UTF-8 编码的 JSON 对象，最大体积 **768 KB**，最多同时安装 **32** 个自定义主题（覆盖已有 `id` 不受数量上限限制）。

### 顶层字段

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `schema_version` | integer | 是 | 固定为 `1`。 |
| `id` | string | 是 | 唯一标识，须匹配 `^[a-z0-9][a-z0-9-]{0,39}$`（小写字母、数字、连字符，最长 40 字符）。不能使用保留名称 `default` 或 `atelier`。运行时完整 palette ID 为 `custom:<id>`。 |
| `name` | string | 是 | 主题显示名称，去除首尾空白后长度 `1..=48` 字符，禁止控制字符。 |
| `author` | string | 否 | 作者名称，最长 64 字符，禁止控制字符。 |
| `version` | string | 否 | 版本号，最长 32 字符，禁止控制字符。 |
| `license` | string | 否 | 开源/授权协议（如 `MIT`），最长 64 字符，禁止控制字符。 |
| `description` | string | 否 | 主题简介，最长 240 字符，禁止控制字符。 |
| `dark` | object | 至少其一 | 深色模式变体配置。若省略，深色模式继承默认配色。 |
| `light` | object | 至少其一 | 浅色模式变体配置。若省略，浅色模式继承默认配色。 |
| `texture` | object | 否 | 可选背景平铺纹理配置。 |

未知的顶层字段、`dark`/`light` 字段、`texture` 字段和颜色令牌名不会阻止导入，而是在预览界面中以提示形式忽略，以便未来向后兼容。

### 变体字段（`dark` / `light`）

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `colors` | object | 否 | 语义颜色令牌映射，所有令牌均为可选；未指定的令牌自动继承默认主题对应值。 |
| `card_shadow` | string | 否 | 卡片阴影预设，可选值：`"none"`、`"subtle"`、`"elevated"`。 |
| `mica_tint` | integer | 否 | Windows 11 Mica 窗口着色浓度（`0..=100`），默认深色 `89`、浅色 `92`。 |

### 颜色格式限制

为防止 CSS 注入，所有颜色值均经过严格解析并重新规范化为小写 `#rrggbb`（不透明）或 `#rrggbbaa`（半透明）：

- 允许：`#RGB`、`#RRGGBB`、`#RRGGBBAA`、`rgb(r, g, b)`、`rgba(r, g, b, a)`
- 禁止：颜色关键字（如 `red`）、`var(...)`、`url(...)`、`!important`、分号或其他任意 CSS 表达式

---

## 完整颜色令牌表（38 个）

### 表面与背景（Surfaces）

| 令牌名 | 对应 CSS 变量 | 用途 |
| :--- | :--- | :--- |
| `shell_bg` | `--custom-shell` / `--shell-bg` | 窗口外壳与侧边栏底色（Mica 下用于着色层，非 Mica 下作为启动背景色） |
| `pane_bg` | `--pane-bg` | 右侧主工作区背景色 |
| `card_bg` | `--card-bg` | 卡片、对话框与列表面板背景 |
| `card_hover` | `--card-hover` | 卡片悬停背景 |
| `input_bg` | `--input-bg` | 输入框与下拉框背景 |
| `icon_badge_bg` | `--icon-badge-bg` | 图标底衬与侧栏计数徽章底色 |
| `nav_active_bg` | `--nav-active-bg` | 侧栏当前导航项背景 |
| `nav_hover_bg` | `--nav-hover-bg` | 侧栏导航项悬停背景 |
| `seg_track_bg` | `--seg-track-bg` | 分段控件轨道底色 |
| `seg_active_bg` | `--seg-active-bg` | 分段控件激活项底色 |
| `toggle_off_bg` | `--toggle-off-bg` | 开关关闭态轨道底色 |
| `tooltip_bg` | `--tooltip-bg` | 悬浮提示框背景 |

### 边框与分隔线（Borders）

| 令牌名 | 对应 CSS 变量 | 用途 |
| :--- | :--- | :--- |
| `border` | `--border` | 标准边框与表格分隔线 |
| `border_strong` | `--border-strong` | 强调/悬停边框 |
| `divider` | `--divider` | 列表行内部分隔线 |
| `toggle_off_border` | `--toggle-off-border` | 开关关闭态边框 |
| `tooltip_border` | `--tooltip-border` | 悬浮提示框边框 |

### 文字与控件前景（Typography）

| 令牌名 | 对应 CSS 变量 | 用途 |
| :--- | :--- | :--- |
| `text` | `--text` | 主文字颜色 |
| `text_secondary` | `--text-secondary` | 次要说明文字 |
| `muted` | `--muted` | 弱化提示文字、占位符与滚动条基色 |
| `toggle_off_knob` | `--toggle-off-knob` | 开关关闭态滑块颜色 |
| `toggle_knob` | `--toggle-knob` | 开关开启态滑块颜色 |
| `tooltip_text` | `--tooltip-text` | 悬浮提示框文字 |

### 品牌与语义色（Brand & Semantic）

| 令牌名 | 对应 CSS 变量 | 用途 |
| :--- | :--- | :--- |
| `accent` | `--accent` | 品牌主强调色（主按钮、激活态） |
| `accent_hover` | `--accent-hover` | 主强调色悬停态 |
| `accent_fg` | `--accent-fg` | 主强调色前景文字/图标 |
| `ok` | `--ok` | 健康/在线状态色（可与品牌强调色分离，例如深金主题配绿色健康点） |
| `info` | `--info` | 信息与直连辅助色 |
| `warn` | `--warn` | 警告状态色 |
| `danger` | `--danger` | 危险/错误/阻断状态色 |
| `lane_proxy` | `--lane-proxy` | 代理通道语义色 |
| `lane_direct` | `--lane-direct` | 直连通道语义色 |
| `lane_block` | `--lane-block` | 阻断通道语义色 |
| `traffic_up` | `--traffic-up` | 上行流量图表色 |
| `traffic_down` | `--traffic-down` | 下行流量图表色 |
| `proto_udp` | `--proto-udp` | UDP 协议标签色 |
| `proto_dns` | `--proto-dns` | DNS 协议标签色 |
| `target_host` | `--target-host` | 目标主机域名高亮色 |

---

## 自动派生令牌

为简化配色编写，Antlane 会在编译主题 CSS 时基于 `color-mix(in srgb, ...)` 自动派生以下令牌（当对应基础令牌被自定义时生效）：

- `accent` → `--accent-soft` (12%)、`--accent-border` (36%)、`--subtab-count-active-fg`，以及未显式指定时的 `--traffic-up`、`--lane-proxy`
- `accent_fg` → 未显式指定时的 `--toggle-knob`
- `info` → `--info-soft` (10%)、`--info-border` (34%)、`--table-stripe-bg` (3%)，以及未显式指定时的 `--traffic-down`、`--lane-direct`
- `warn` → `--warn-soft` (10%)、`--warn-border` (34%)
- `danger` → `--danger-soft` (10%)、`--danger-border` (36%)，以及未显式指定时的 `--lane-block`
- `ok` → `--state-color`，以及未显式指定时的 `--proto-dns`
- `icon_badge_bg` → `--nav-count-bg`
- `border` → `--table-header-sep`
- `muted` → `--scrollbar-thumb` (32%)、`--scrollbar-thumb-hover` (58%)

---

## 平铺纹理（`texture`）

主题包可选内嵌一张无缝平铺纹理图，应用于主工作区与卡片表面（与内置 Atelier 相同的静态背景层，不覆盖文字或图标）：

```json
"texture": {
  "data_url": "data:image/png;base64,iVBORw0KGgo...",
  "tile_size_px": 160
}
```

安全与体积限制：

- 仅允许 `data:image/png;base64,...` 和 `data:image/webp;base64,...`。
- 严格禁止 SVG（`image/svg+xml`）和任何外部 URL（`http://`、`https://`）。
- 解码后最大体积：**256 KB**。
- 最大尺寸：**1024 × 1024** 像素（后端校验 PNG 魔数与 `IHDR`，或 WebP `RIFF...WEBP` 魔数与 `VP8`/`VP8L`/`VP8X` 头部）。
- `tile_size_px` 可选，范围 `32..=512`，默认 `160`。
- 导入时会重新进行 Base64 规范化编码，仅将白名单字段与规范化后的纹理写入磁盘。

---

## 安全、可读性与分享提示

- **零任意 CSS / JS**：主题包仅接受结构化令牌，不执行任何用户脚本或原始 CSS 规则。
- **零启动闪烁**：桌面端会在窗口创建前通过 `serde_json` 安全注入当前主题 CSS 与纹理标识，并与 `localStorage` 缓存协同工作。
- **WCAG 对比度提醒**：导入预览会自动计算以下对比度（缺失一侧时使用默认主题回退值），低于建议值时显示非阻塞警告：
  - `text` vs `pane_bg` / `card_bg`（建议 `>= 4.5:1`）
  - `accent_fg` vs `accent`（建议 `>= 3.0:1`）
- **配置备份兼容**：备份文件会保存 `theme_palette` 字段（包括 `custom:<id>`）。在另一台未安装对应主题包的设备上还原备份时，Antlane 会自动回退到**默认**主题并给出提示。
- **分享主题**：在 **管理主题** 中点击自定义主题右侧的 **导出** 即可得到单个 `.antlane-theme.json` 文件，对方在 **设置 → 外观主题 → 管理主题 → 导入主题** 中一键导入预览。
