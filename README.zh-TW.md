<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>讓每個應用與子程序嚴守專屬代理通道 · Windows 系統核心級分應用透明代理與常駐網路鎖</strong><br />
  Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch — 開箱即用的內建核心、全鏈路子程序繼承與透明防外洩 DNS，無需修改系統代理、無需 TUN 虛擬網卡、無需安裝根憑證
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <strong>繁體中文</strong> · <a href="./README.en.md">English</a> · <a href="./README.ru.md">Русский</a> · <a href="./CHANGELOG.md">更新日誌</a>
</p>

</div>

---

## 為什麼選擇 Antlane？

在 Windows 上執行 AI IDE、Coding Agent（如 Cursor、Claude Desktop、VS Code、各類 CLI 工具）或原生桌面軟體時，傳統代理方案經常遇到三個核心痛點：

1. **繞過系統代理與 DNS 外洩**：許多原生用戶端與執行時期（Node.js / Python / Go / Rust）會忽略 Windows 系統代理設定，或在本地解析 DNS 後直接連線，甚至透過 IPv6 或 QUIC（UDP 443）悄悄旁路。
2. **子程序與衍生工具脫離管控**：僅讓主程式走代理遠遠不夠——AI Agent 會頻繁啟動 `cmd.exe`、`powershell.exe`、MCP Server、Git、curl 等子程序或輔助執行檔，一旦中繼啟動器結束，傳統程序追蹤便容易失去繼承鏈。
3. **異常斷線時發生直連外洩**：當代理用戶端當機、背景服務遭強制中止或系統重新開機恢復的瞬間，目標應用程式仍可能以直連暴露真實 IP 與流量；而全域 TUN/VPN 模式又容易與其他網路工具衝突，且缺乏精細的系統核心級斷網保護。

**Antlane** 透過 **開箱即用的內建核心 + WinDivert 2.2 雙層攔截（TCP/UDP 與透明 DNS）+ Windows 程序樹與巢狀 Job Object 溯源 + WFP 系統核心常駐網路鎖（Kill Switch）**，在系統核心與傳輸層實現嚴格的分應用透明代理與 Fail-Closed（失效即阻斷）防護——**無需修改系統代理、無需虛擬 TUN 網卡、無需安裝任何 MITM 根憑證**。

---

## 介面預覽

> 預覽圖支援自動跟隨 GitHub **淺色 / 深色** 主題切換；下方摺疊區亦可分別檢視雙主題完整截圖。

| 儀表板（運行總覽、模式切換與防護狀態） | 應用規則（透明路由、MSIX 套件與網路鎖） |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/dashboard-light.png" /><img src="docs/screenshots/dashboard.png" alt="Antlane Dashboard" /></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/rules.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/rules-light.png" /><img src="docs/screenshots/rules.png" alt="Antlane App Rules" /></picture> |

| 連線日誌（精簡單行流、子程序追蹤與 SNI 嗅探） | 流量統計（代理出站流量趨勢與多維明細） |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/connections.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/connections-light.png" /><img src="docs/screenshots/connections.png" alt="Antlane Connections" /></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/traffic-stats.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/traffic-stats-light.png" /><img src="docs/screenshots/traffic-stats.png" alt="Antlane Traffic Stats" /></picture> |

<details>
<summary>展開檢視淺色模式與深色模式全部截圖</summary>

#### 淺色模式（Light）

| 儀表板 | 應用規則 |
| :---: | :---: |
| ![Antlane Dashboard Light](docs/screenshots/dashboard-light.png) | ![Antlane App Rules Light](docs/screenshots/rules-light.png) |

| 連線日誌 | 流量統計 |
| :---: | :---: |
| ![Antlane Connections Light](docs/screenshots/connections-light.png) | ![Antlane Traffic Stats Light](docs/screenshots/traffic-stats-light.png) |

#### 深色模式（Dark）

| 儀表板 | 應用規則 |
| :---: | :---: |
| ![Antlane Dashboard Dark](docs/screenshots/dashboard.png) | ![Antlane App Rules Dark](docs/screenshots/rules.png) |

| 連線日誌 | 流量統計 |
| :---: | :---: |
| ![Antlane Connections Dark](docs/screenshots/connections.png) | ![Antlane Traffic Stats Dark](docs/screenshots/traffic-stats.png) |

</details>

---

## 核心亮點

### 1. 零 MITM 分應用透明代理與全鏈路子程序繼承
- **雙層 WinDivert 2.2 攔截**：結合 `SOCKET` 層同步閘控與 `NETWORK` 層封包重新導向，完整涵蓋 TCP 與 UDP 流量，應用程式無感知透明轉發。
- **零 MITM 首封包嗅探**：在不解密 HTTPS、不安裝根憑證的前提下，透過首封包嗅探擷取 TLS `SNI` 與 HTTP `Host` 網域，並搭配透明 DNS 與遠端網域解析徹底避免本地明文外洩。
- **全鏈路子程序與衍生工具繼承**：在 socket `connect()` / `bind()` 發生當下依據 `(PID, CreationTime)` 同步向上追溯；結合 Tombstone 墓碑血緣快取與 Windows 巢狀 Job Objects（`CreateJobObjectW` / `AssignProcessToJobObject` / `IsProcessInJob`），即使 `cmd.exe`、`powershell.exe` 等中繼啟動器已經結束，仍可將規則無損繼承至衍生的 CLI、MCP Server、Git、curl 等輔助程序。
- **彈性比對模式與 MSIX 支援**：支援 **執行檔路徑（`.exe`，建議，支援系統核心常駐網路鎖）**、**資料夾路徑（涵蓋資料夾內所有執行檔）**、**MSIX 應用程式套件（`PackageFamily`，應用自動更新更換 `WindowsApps` 目錄後規則與 WFP 網路鎖持續生效）** 與 **處理程序名稱** 四種比對方式；支援 `Proxy`（代理）/ `Block`（封鎖）/ `Direct`（直連）動作，內建「依程序尋找」選擇器可自動識別 MSIX 應用一鍵切換，並提供獨立的 **Windows 應用更新通道代理（MSIX / AppInstaller）**，解決 Claude Desktop 等 MSIX 應用背景更新繞過子程序規則的問題。

### 2. 開箱即用的內建核心、訂閱管理與分流規則
- **受管內建核心**：由 `antlane-service.exe` 託管執行，具備 Windows Job Object 隔離、異常退避自動重啟與防迴圈自豁免；支援 `Rule`（規則分流）/ `Global`（全域代理）/ `Direct`（直連）模式、預設開啟的 **統一延遲測試（`unified-delay`）** 開關，並可選開啟本地 `Mixed`（HTTP + SOCKS5）連接埠供其他工具明確取用。
- **訂閱與多設定檔管理**：支援匯入遠端訂閱連結並定時自動更新，顯示流量用量與到期資訊；支援多份訂閱設定安全切換並在驗證失敗時自動回滾；支援 **7 種主流協定分享連結**（`vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://`、`tuic://`、`socks5://`）與 Base64 訂閱內容批次解析匯入。
- **應用級策略群組 / 節點綁定與自訂代理**：支援為個別應用直接綁定指定的策略群組或具體節點（TCP/UDP 與子程序統一繼承）；同時支援新增自訂 **SOCKS5**（TCP + UDP ASSOCIATE + 帳密驗證）與 **HTTP CONNECT** 代理伺服器，內建 **TLS 1.2+ 傳輸加密**（採用系統憑證庫嚴格驗證並支援 HTTP 自訂 SNI 與非迴圈明文認證風險提示），統一交由內建核心託管調度，並支援即時延遲測速與背景健康偵測。
- **獨立分流規則與內建 Geo 資料庫**：提供虛擬化渲染的 **分流規則** 頁面（支援十萬級規則流暢檢索）、視覺化的前置自訂規則編輯器（`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`GEOIP`、`GEOSITE` 等）以及內建 Geo 資料庫管理（`geoip.metadb`、`geoip.dat`、`geosite.dat`）。

### 3. 透明 DNS 代理、防外洩分流與三層 IPv6 防護
- **透明 DNS 攔截**：透過 WinDivert 透明接管 UDP/TCP 53 連接埠 DNS 查詢，支援 **受控應用** 與 **全域系統** 兩種攔截範圍，無需修改 Windows 網路卡 DNS 設定即可防污染解析。
- **雙模式與防外洩分流**：支援 `Redir-Host` 與 `Fake-IP` 兩種 DNS 運作模式，內建直連與代理防外洩分流 DNS 策略、自動清除 Windows DNS 快取，並自動封鎖 `DoT / DoQ（853 連接埠）` 加密旁路查詢。
- **嚴格 DNS Fail-Closed 與三層 IPv6 封鎖**：支援啟用嚴格 **DNS Fail-Closed**（解析異常即阻斷直連降級）；提供 **WinDivert 封包層 + DNS `AAAA` 抑制 + WFP 核心規則** 三層聯動 IPv6 防外洩封鎖；停用 UDP 轉發或使用僅支援 TCP 的上游代理時自動阻斷 QUIC（UDP 443），迫使連線安全改用 TCP 代理通道。

### 4. 系統核心級常駐網路鎖（Persistent Kernel Kill Switch）
- **Windows Filtering Platform (WFP) 核心強制執行**：直接呼叫 `fwpuclnt.dll` 為受控應用程式及其同資料夾輔助元件安裝 `Weight = 1` 的常駐封鎖規則（`FWPM_FILTER_FLAG_PERSISTENT`，自動豁免本地 Loopback）。
- **動態放行與失效即阻斷（Fail-Closed）**：背景服務 `antlane-service.exe` 正常運作時持有 `FWPM_SESSION_FLAG_DYNAMIC` 動態工作階段，注入 `Weight = 10` 的放行規則（並為本地中繼保留 `Weight = 15` 自豁免）。一旦服務當機、遭 `taskkill /F` 強制結束、引擎暫停、系統重新開機或上游代理斷線，Windows 核心會立即撤銷動態放行並強制執行常駐 `BLOCK` 規則，徹底杜絕直連外洩。
- **內建核心嚴格防外洩路由**：對綁定內建核心的 Kill Switch 規則套用嚴格 Fail-Closed 策略，在直連（`Direct`）模式、策略群組或全域模式解析至 `DIRECT`、或綁定目標缺失時自動阻斷直連流量；禁止將防外洩規則直接綁定至 `DIRECT`，並於頂部橫幅與規則清單顯示即時阻斷提示與快速恢復入口。
- **單規則即時切換與緊急解除**：可在「應用規則」清單中依個別應用即時切換網路鎖狀態，並支援透過介面與 CLI 一鍵緊急清除所有常駐規則。

### 5. 設定加密儲存與單檔備份還原
- **DPAPI 靜態加密與嚴格權限防護**：設定檔儲存於 `%ProgramData%\Antlane\config.json`，代理密碼、驗證憑證等機密欄位採用 **Windows DPAPI**（`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`）加密保護並設定檔案級 DACL；控制命名管道（`AntlaneControl`）僅對 `SYSTEM` 與系統管理員開放、唯讀狀態管道（`AntlaneStatus`）最小化暴露並拒絕遠端連線；註冊、更新與啟動 `AntlaneService` 前嚴格校驗 NTFS 擁有者、DACL 與重解析點，並自動停用非受保護目錄中的舊版服務以防劫持。
- **單檔加密備份與去識別化匯出**：支援密碼加密的單檔完整備份（`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`，完整保留金鑰、訂閱與設定檔），亦支援去識別化明文 JSON 匯出以供問題排查或範本分享。
- **安全預覽與還原快照**：匯入還原前支援內容預覽與驗證，還原前自動建立快照備份（於 `%ProgramData%\Antlane\backups\` 保留最近 3 份），並支援跨版本設定相容。

### 6. 原生 Windows 桌面體驗、系統匣快控與安全更新
- **輕量高效能架構**：採用 **Rust + Tauri v2 + React 19** 開發，完整涵蓋 **儀表板、應用規則、分流規則、代理節點、訂閱設定、連線日誌、流量統計、系統日誌、設定** 九大檢視頁面，支援**淺色 / 深色 / 依系統設定**外觀主題與**简体中文 / 繁體中文 / English / Русский** 四語自動偵測切換；內建離線彩色國旗字型（Twemoji Country Flags），解決 Windows WebView2 下節點與策略群組國旗僅顯示雙字母縮寫的問題。
- **儀表板、出口偵測、應用圖示與連線/系統日誌**：**儀表板**即時彙整傳輸速率、記憶體佔用、核心/模式/Mixed/防護狀態（點選核心、IPv6 與 DNS 狀態列可直達「設定」對應項目並高亮度定位）及 **代理出口 IP 與歸屬地**（自動/手動多來源回退偵測主出站公網 IPv4/IPv6、國旗歸屬地與 ASN/ISP，支援點擊複製與持久化遮罩）；支援原生 `.exe` 與 **MSIX / Microsoft Store** 應用程式圖示擷取；**連線日誌**以精簡單行流顯示原生應用圖示、父子血緣、`SNI / Host`、包含/排除搜尋、處置篩選、暫停記錄、連續重複摺疊（`×N`）與詳情彈窗；**系統日誌**支援常駐分級檢索與一鍵複製/匯出去識別化診斷報告。
- **代理流量統計與多維明細**：內建背景流量採集器與 **流量統計** 頁面，僅統計經代理對外傳輸的 TCP/UDP 流量（含 Mixed 連接埠外部代理接入與系統應用更新通道，自動排除直連、虛擬出站與遭封鎖連線）；支援本機依小時持久化保留最近 65 天記錄（設 32 MiB 儲存上限並排除於設定備份之外），提供「今天 / 昨天 / 最近 24 小時 / 本月 / 上月 / 最近 30 天」6 個時間範圍、互動式上傳/下載堆疊長條圖、依「規則 / 代理 / 應用」分類的可排序明細表，以及附確認的一鍵清除功能。
- **輕量模式、一般使用者模式、快捷系統匣與服務生命週期**：預設開啟 **輕量模式**，關閉主視窗自動釋放 WebView2 僅駐留低記憶體系統匣、開機自啟延遲建立視窗，並持久化視窗位置（含多螢幕邊界校驗）、主題與語言偏好（可在「設定 → 一般與外觀」隨時切換為隱藏視窗模式）；以一般使用者權限開啟桌面端可進入 **一般使用者模式**（安全管理訂閱、節點、模式、分流與 Mixed 連接埠，修改應用規則或安全設定時可一鍵透過 UAC 提升權限）；擴充系統匣右鍵選單支援引擎總開關、`Rule / Global / Direct` 模式切換、`Mixed` 連接埠開關、一鍵複製本地代理位址、目前啟用設定/節點快捷入口與直達連線日誌，並支援**開機自動啟動**、一鍵 UAC 權限提升或安裝 `AntlaneService` Windows 系統服務以及單一執行個體視窗喚醒。
- **內建安全自動更新**：支援啟動靜默檢查 GitHub Releases（可選 Beta 測試頻道）、跨版本更新日誌彙整、優先透過上游代理檢查下載、嚴格驗證 `SHA256SUMS.txt` 與驅動雜湊、自動維持 WFP 常駐網路鎖不中斷地重啟更新，並自動同步 Windows「已安裝的應用程式」解除安裝版本號。

---

## 運作架構與專案結構

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"Named Pipe IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core 核心引擎"]
        WD["WinDivert 2.2 (TCP/UDP + 透明 DNS 53)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP 透明中繼與透明 DNS 代理"]
        WFP["WFP 核心網路鎖 (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / 內建 DNS"| KERNEL["內建核心 (訂閱 / 分流規則 / 節點群組 / 自訂代理)"]
    KERNEL --> REMOTE["遠端代理節點 / 直連出口"]
```

### 工作區目錄說明

| 路徑 | 說明 |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | 共用設定結構（應用規則、訂閱/分流/DNS/備份模型）、IPC 通訊協定與診斷資料模型 |
| [`crates/antlane-core`](./crates/antlane-core) | 核心引擎：WinDivert FFI 與攔截器、NAT 表、程序樹與 Job Object 溯源、Zero-MITM 嗅探器、透明 DNS 代理、代理流量統計採集與持久化、內建核心託管與訂閱/分享連結解析、WFP 網路鎖管理、DPAPI 持久化與單檔加密備份還原 |
| [`crates/antlane-service`](./crates/antlane-service) | 高權限背景服務與 Windows 服務（`AntlaneService`）、Named Pipe IPC 伺服器、常駐系統日誌儲存、安全原地更新與服務遷移/解除安裝版本號同步、CLI 管理命令 |
| [`src-tauri`](./src-tauri) | Tauri v2 桌面外殼（`antlane.exe`）：輕量模式（關閉釋放 WebView2 與本機介面偏好持久化）、UAC 服務啟動引導、開機自動啟動登錄檔管理、快捷系統匣生命週期、單一執行個體鎖、Windows `.exe` 與 MSIX 應用套件圖示擷取、GitHub Releases 自動更新檢查與下載 |
| [`ui`](./ui) | React 19 + TypeScript + Vite 前端介面（儀表板、應用規則、分流規則、代理節點、訂閱設定、連線日誌、流量統計、系統日誌、設定） |
| [`installer`](./installer) | NSIS 3 x64 四語安裝與安全解除安裝腳本（`antlane.nsi`：系統架構與 WebView2 檢查、`AntlaneService` 註冊與路徑遷移、驅動與 WFP 安全清理） |
| [`scripts`](./scripts) | 輔助腳本：`fetch-windivert.ps1`（下載驗證 WinDivert 2.2.2）、`fetch-mihomo.ps1`（下載驗證內建核心與 GeoIP 資料庫）、`run-dev-elevated.ps1`（一鍵以系統管理員權限啟動）與 `package-release.ps1`（建置攜帶版、NSIS 安裝程式與雜湊清單） |

---

## 下載與快速開始

若您不需要從原始碼建置，可直接前往 [GitHub Releases](https://github.com/lprensoft/antlane/releases) 下載發行版（提供**標準安裝版**與**免安裝攜帶版**，兩者皆支援內建安全自動更新）：

### 方式一：標準安裝版（推薦多數使用者）

1. 下載最新版本的 `Antlane-<version>-windows-x64-setup.exe`（與 `SHA256SUMS.txt`）。
2. 執行四語安裝精靈，將自動部署至 `C:\Program Files\Antlane`、註冊並啟動 `AntlaneService` 系統服務（開機免 UAC，支援安全跨資料夾升級遷移）、建立開始功能表與桌面捷徑，並提供完整解除安裝程式（安全停止服務與驅動、清除 WFP 核心網路鎖並可選清理設定資料）。
3. 啟動 Antlane 後，於 **「訂閱設定」** 匯入訂閱或分享連結（或於 **「代理節點」** 新增自訂代理），再到 **「應用規則」** 加入受控應用程式（可依需求固定策略群組/節點並開啟核心網路鎖）即可。

### 方式二：免安裝攜帶版

1. 下載最新版本的 `Antlane-<version>-windows-x64.zip`（與 `SHA256SUMS.txt`）。
2. 解壓縮至**非系統目錄**的獨立資料夾（例如 `D:\Tools\Antlane\`），確認資料夾內同時包含 `antlane.exe`、`antlane-service.exe`、`mihomo.exe`、`geoip.metadb`、`WinDivert.dll` 與 `WinDivert64.sys`。
3. 執行 `antlane.exe`（依 UAC 提示授權啟動核心服務），在 **「訂閱設定」** / **「代理節點」** 完成節點設定後，於 **「應用規則」** 加入受控應用程式；若希望開機免 UAC 自動執行，可於 **「設定」** 安裝 **Windows 系統服務**。

> [!NOTE]
> **SmartScreen 提示與雜湊校驗說明**：Antlane 目前尚未取得商業程式碼簽章憑證，首次執行未簽章的安裝程式或 `antlane.exe` 時可能會觸發 Windows SmartScreen 警示，可點選「仍要執行」繼續。建議於執行前使用 PowerShell 對照發行頁面提供的 `SHA256SUMS.txt` 驗證檔案雜湊（`Get-FileHash .\Antlane-* -Algorithm SHA256`）。內建驅動程式 `WinDivert64.sys` 來自官方簽章的 WinDivert 2.2.2 發行版，並已於建置流程完成 SHA-256 驗證。

---

## 環境需求與從原始碼建置

### 執行與建置前置需求
- **作業系統**：Windows 10 / 11（x64）
- **執行權限**：系統管理員權限（用於載入 `WinDivert64.sys` 驅動程式與管理 WFP 核心規則）
- **編譯環境**：
  - [Rust 工具鏈](https://www.rust-lang.org/tools/install)（Edition 2021）與 MSVC Build Tools
  - [Node.js](https://nodejs.org/)（v18+，CI 使用 Node 24）與 `npm`
  - Microsoft Edge WebView2 Runtime（Windows 10/11 通常已預先安裝）
  - 選用：[NSIS 3](https://nsis.sourceforge.io/)（若需於本機封裝 `-setup.exe` 安裝程式，可透過 `winget install NSIS.NSIS` 安裝）

### 建置與啟動步驟

在專案根目錄開啟 PowerShell 依序執行：

```powershell
# 1. 下載並驗證 WinDivert 2.2.2 執行階段二進位檔（含 SHA-256 雜湊校驗）
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. 下載並驗證內建核心與 GeoIP 資料庫（含 SHA-256 雜湊校驗）
powershell -ExecutionPolicy Bypass -File scripts\fetch-mihomo.ps1

# 3. 安裝前端相依套件並建置 UI 靜態資源
npm --prefix ui install
npm --prefix ui run build

# 4. 執行自動化單元測試與整合測試
cargo test --workspace

# 5. 編譯 Release 版本背景服務與桌面端程式（產生 antlane-service.exe 與 antlane.exe）
cargo build --workspace --release

# 6. 複製執行階段檔案並以管理員權限啟動背景服務 + GUI
powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1
```

> [!TIP]
> - 開發除錯時，若希望直接註冊並啟動為開機自啟的 Windows 服務可加上 `-InstallService`，若需執行 Debug 建置請加上 `-DebugBuild`：
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1 -InstallService
>   ```
> - 若需於本機建置完整發行產物（攜帶版 ZIP、NSIS `-setup.exe` 安裝程式與 `SHA256SUMS.txt`），可執行：
>   ```powershell
>   powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1
>   ```

---

## 命令列執行（`antlane run`）與背景服務管理

### 1. 使用 `antlane run` 為任意命令列程式透明代理

透過 `antlane.com`（安裝程式可選自動加入系統 `PATH`，`antlane.exe run` 亦相容），無需提前新增永久規則，即可直接以工作階段級透明代理執行任意程式及其子程序樹：

```powershell
antlane run [ANTLANE_OPTIONS...] [--] <COMMAND> [COMMAND_ARGS...]
```

- **參數邊界規則**：僅位於 `<COMMAND>`（或 `--`）之前的參數歸 `antlane run` 解析；遇到目標命令或 `--` 後立即停止解析，其後所有參數（包含 `-h`、`-p`、`-t`、`-v` 等）原樣透傳給 `.exe`/`.com` 程式。若目標為 `.bat`/`.cmd` 批次檔，將透過 `cmd.exe /d /v:off /s /c` 隔離環境變數展開並以批次規則引用，且為防二次解析歧義會拒絕包含 `"`、`%`、`CR`/`LF` 的參數（建議改用 `.exe` 或 `powershell.exe -File`）。
- **權限、子程序與升級說明**：一般使用者與系統管理員皆可直接使用；不會寫入 `config.json` 或常駐 WFP 網路鎖，既有系統管理員應用規則始終優先。預設前景模式返回主程序結束碼，若主程序先行結束，服務會持續保留存活子程序的代理與嚴格策略直到整棵子程序樹結束（需等待子程序樹結束再返回可加上 `--wait-children`）。從 `v0.8.1` 及更早版本首次升級時，建議執行新版 `-setup.exe` 安裝程式以一步釋出 `antlane.com` 並設定系統 `PATH`；若透過舊版應用程式內更新器直接升級後缺少 `antlane.com`，可在 **設定 → 補全 CLI 入口** 中一鍵校驗補全（期間亦可直接使用 `antlane.exe run`）。

| `antlane run` 參數 | 說明 |
| :--- | :--- |
| `-t, --target <GROUP_OR_NODE>` | 暫時綁定內建核心策略組或代理節點（與 `-p` 互斥） |
| `-p, --proxy <NAME_OR_ID>` | 暫時綁定已設定的獨立代理伺服器名稱或 UUID（與 `-t` 互斥） |
| `--no-children` | 僅代理目標主程序，不繼承至衍生子程序 |
| `-d, --detach` | 背景啟動後立即返回（結束碼 `0`），服務將於程序樹結束後自動清理工作階段 |
| `--wait-children` | 等待主程序及其所有子程序全部結束後再返回（與 `-d` / `--no-children` 互斥） |
| `--fail-closed, --strict` | 啟用工作階段級嚴格防洩漏：停用 `DIRECT` 回退並在核心/上游異常時阻斷直連 |
| `--allow-quic` | 允許此工作階段使用 QUIC（UDP 443） |
| `--bypass-tailscale` | 放行 Tailscale 網段直連 |
| `--bypass-lan` | 放行 Antlane 全域區域網路/NAS 直連白名單 |
| `-C, --cwd <DIR>` | 指定目標程式的工作目錄 |
| `-v, --verbose` | 將工作階段、路由與結束診斷資訊輸出至 `stderr` |
| `-q, --quiet` | 靜默模式，抑制非致命警告提示（與 `-v` 互斥） |
| `--dry-run` | 僅解析參數、定位命令並向服務驗證策略，不實際啟動目標程序 |
| `-h, --help` | 顯示 `antlane run` 說明資訊 |

```powershell
# 範例：原樣透傳目標程式自身的 -v / --proxy / -h 參數
antlane run -t Japan curl -v --proxy http://ignored.local https://api.ip.sb

# 範例：嚴格防洩漏模式等待整棵子程序樹結束
antlane run --fail-closed --wait-children cmd /c "git pull && npm install"

# 範例：目標程式名稱以 '-' 開頭時使用 `--` 明確分隔
antlane run -p MyProxy -- -custom-tool.exe --help
```

### 2. `antlane-service.exe` 背景服務與緊急解除

`antlane-service.exe` 提供完整的背景與系統服務管理子命令（涉及核心規則或服務管理時需以系統管理員權限執行）：

| 命令 | 功能說明 |
| :--- | :--- |
| `antlane-service.exe daemon` | 以背景常駐模式執行核心引擎（預設指令） |
| `antlane-service.exe install-service` | 註冊並啟動 `AntlaneService` Windows 服務（`LocalSystem` 權限，開機自動啟動並設定異常自動重啟） |
| `antlane-service.exe start-service` | 啟動已安裝的 `AntlaneService` 服務 |
| `antlane-service.exe uninstall-service` | 停止並移除 `AntlaneService` 服務，同時清除常駐的 WFP 核心封鎖規則 |
| `antlane-service.exe status` | 透過 Named Pipe IPC 查詢即時引擎與診斷狀態（輸出 JSON） |
| `antlane-service.exe stop` | 透過 IPC 正常停止執行中的背景服務 |
| `antlane-service.exe wfp-status` | 查詢目前已生效的 Antlane WFP 核心規則（輸出 JSON） |
| `antlane-service.exe unlock-all` | **緊急解除**所有常駐的 Antlane WFP 核心封鎖規則 |

> [!WARNING]
> **緊急解除網路鎖**：若受控應用程式因開啟了「系統核心網路鎖」且背景服務離線或異常導致無法連線，可透過以下任一方式立即恢復網路：
> 1. 在桌面端開啟 **「設定」** → 點選 **「緊急解除網路鎖」**；
> 2. 於**系統管理員權限**的 PowerShell 執行：
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```

---

## 社群與交流

- **問題回報與建議**：歡迎透過 [GitHub Issues](https://github.com/lprensoft/antlane/issues) 提交錯誤回報或功能需求。
- **友情連結 · 技術社群**：歡迎在 [LINUX DO](https://linux.do) 社群交流討論並分享 Antlane 的使用心得。

---

## 致謝與授權條款

- 本專案網路攔截功能基於 [WinDivert 2.2](https://github.com/basil00/WinDivert) 建置，WinDivert 二進位檔案透過 `scripts\fetch-windivert.ps1` 獨立下載並受其自身授權條款規範。
- 本專案內建的代理核心能力由 [mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo)（依 **GPL-3.0** 授權條款釋出）提供，相關二進位檔案透過 `scripts\fetch-mihomo.ps1` 獨立取得並在執行階段作為獨立外部子程序託管呼叫；GeoIP / GeoSite 規則資料庫來自 [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)。
- 桌面框架採用 [Tauri v2](https://tauri.app/)，核心網路鎖基於 Microsoft Windows Filtering Platform（WFP）。

本專案自身原始碼採用 **MIT License** 釋出，詳細內容請參閱 [LICENSE](./LICENSE)。
