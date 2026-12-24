<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>讓每個應用、子程序與 WSL 2 嚴守專屬代理通道 · Windows 系統核心級分應用透明代理與常駐網路鎖</strong><br />
  Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch — 開箱即用的內建核心、全鏈路子程序繼承、應用內副通道分流、AI 出口風控守護、透明防外洩 DNS、WSL 2 混合代理與出口 IP 純淨度 / AI 偵測，無需修改系統代理、無需 TUN 虛擬網卡、無需安裝根憑證
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red?style=flat-square" alt="License: MITNC-1.0" /></a>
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

**Antlane** 透過 **開箱即用的內建核心 + WinDivert 2.2 雙層攔截（TCP/UDP 與透明 DNS）+ Windows 程序樹與巢狀 Job Object 溯源 + WFP 六級系統核心常駐網路鎖（Kill Switch）+ WSL 2 混合代理通道**，在系統核心與傳輸層實現嚴格的分應用透明代理、按需直連白名單與 Fail-Closed（失效即阻斷）防護——**無需修改系統代理、無需虛擬 TUN 網卡、無需安裝任何 MITM 根憑證**。

---

## 介面預覽

| 儀表板（運行總覽、出口純淨度與 AI 偵測） | 應用規則（透明路由、WSL 2 與直連放行） |
| :---: | :---: |
| ![Antlane Dashboard](docs/screenshots/dashboard.png) | ![Antlane App Rules](docs/screenshots/rules.png) |

| 連線日誌（精簡單行流、子程序追蹤與 SNI 嗅探） | 流量統計（代理出站流量趨勢與多維明細） |
| :---: | :---: |
| ![Antlane Connections](docs/screenshots/connections.png) | ![Antlane Traffic Stats](docs/screenshots/traffic-stats.png) |

---

## 核心亮點

### 1. 零 MITM 分應用透明代理、直連繞過與 WSL 2 支援
- **雙層 WinDivert 2.2 攔截**：結合 `SOCKET` 層同步閘控與 `NETWORK` 層封包重新導向，完整涵蓋 TCP 與 UDP 流量，應用程式無感知透明轉發；支援於「設定」中免重啟服務熱重載 WinDivert 驅動程式，並提供針對常見 Win32 錯誤碼（`1450`、`2`、`5`、`577`/`1275`、`1058`/`1072`、`1753`）的可操作診斷指引。
- **零 MITM 首封包嗅探、ECH 真實網域保留與 SSRF 防護**：在不解密 HTTPS、不安裝根憑證的前提下，透過首封包嗅探擷取 TLS `SNI` 與 HTTP `Host` 網域（嚴格拒絕 IP 字面量、`localhost` 與非法標籤）；當瀏覽器啟用 TLS ECH 擴充功能（例如外層 SNI 為 `cloudflare-ech.com`）時，優先保留 Fake-IP 對應及安全消歧後的 DNS 真實目標網域參與內建核心分流，並於自訂分流規則、範本或核心模式變更後自動關閉舊連線，搭配透明 DNS 與遠端網域解析徹底避免本地明文外洩。
- **全鏈路子程序與衍生工具繼承**：在 socket `connect()` / `bind()` 發生當下依據 `(PID, CreationTime)` 同步向上追溯；結合 Tombstone 墓碑血緣快取、Windows 巢狀 Job Objects 嚴格優先順序裁決，以及雙堆疊 TCP/UDP 四元組 Fail-Closed PID 歸屬校驗，即使 `cmd.exe`、`powershell.exe` 等中繼啟動器已經結束，仍可將規則無損繼承至衍生的 CLI、MCP Server、Git、curl 等輔助程序。
- **彈性比對模式、已安裝應用選擇器與捷徑解析**：支援 **執行檔路徑（`.exe`，建議，支援系統核心常駐網路鎖）**、**資料夾路徑**、**MSIX 應用程式套件（`PackageFamily`，應用自動更新更換 `WindowsApps` 目錄後規則與 WFP 網路鎖持續生效）** 與 **處理程序名稱** 四種比對方式，支援 `Proxy` / `Block` / `Direct` 動作與可搜尋的代理/策略群組選擇器；內建 **已安裝應用**（直接列舉 MSIX 與傳統桌面應用並顯示圖示）與 **執行中程序** 選擇器，瀏覽本機檔案可自動解析 `.lnk` 捷徑（攔截非直接目標的 Shell 啟動器）、`.msix` / `.msixbundle` 安裝包及 `AppExecLink` 執行別名並預填規則名稱；同時提供獨立的 **Windows 應用更新通道代理（MSIX / AppInstaller）**，配合嚴格的一般使用者出站路徑防護。
- **依規則應用內副通道分流（Split-Lane）**：每條代理規則可設定最多 16 條依優先順序比對的副通道分流例外，依衍生子程序名稱、自訂網域模式（精確 / `+.` 尾碼 / `*.` 單層萬用字元）或 4 套可預覽網域的內建大流量預設（開發套件管理員、GitHub 發行與大檔、AI 模型倉庫、IDE 外掛市集與更新）將大流量分流至備用策略群組/節點、跨訂閱靜態節點、獨立代理、跟隨核心預設分流，或經由專用具驗證的本機 `DIRECT` 監聽直連出站（無需為應用開啟 WFP 防火牆放行孔洞），同時嚴守目標連接埠 `53` / `853` 永不副通道直連紅線與 Kill Switch 未命中流量及核心離線 Fail-Closed 防護。
- **依規則 Tailscale 與內網 / NAS 直連白名單**：每條代理規則皆可獨立開啟 **放行 Tailscale IP 直連**（`100.64.0.0/10` 及關閉 IPv6 封鎖時的 `fd7a:115c:a1e0::/48`）與 **放行內網白名單直連**；系統管理員可設定全域共用的 **內網 / NAS 直連白名單**（最多 32 筆私有 IPv4/IPv6 主機、CIDR 與連接埠範圍，自動偵測並排除本機 IPv4 預設閘道），同時嚴守 **目標連接埠 `53` / `853` 永不直連繞過** 與 **IPv6 防外洩優先** 的安全紅線。
- **預設應用策略與系統豁免保護**：支援依組態方案為未命中任何顯式應用規則的程式設定預設網路策略（**直連 / 代理 / 封鎖**），並於「流量統計」單獨歸類為預設策略流量。啟用預設代理或封鎖時，自動豁免 Windows 系統根目錄元件、Windows Defender、核心與自身程序、受保護系統程序以及迴圈、私有區域網路與非公網位址（透明 DNS 查詢仍嚴格遵循 DNS 代理策略）；預設代理於內建核心不可用時自動回退直連，預設封鎖僅於執行時期透明攔截層生效而不安裝常駐 WFP 封鎖規則，避免誤封鎖整機網路。
- **WSL 2 混合代理通道**：於「應用規則」頁提供專屬 **WSL 子系統代理**（並於頁首顯示運行狀態），支援在 `127.0.0.1` 與偵測到的 WSL 宿主机虛擬網卡開放 HTTP / SOCKS5 混合代理連接埠（相容 WSL 2 NAT 與 Mirrored 網路模式），支援指定出站目標與宿主机/區域網路直連、依 WSL 網段自動同步 Windows 防火牆放行規則及一鍵複製 `socks5h://` 環境變數指令，「連線日誌」與「流量統計」同步歸屬為 **WSL 代理**。

### 2. 開箱即用的內建核心、多組態方案、自動化與分流範本
- **受管內建核心、線上更新與自訂改名**：由 `antlane-service.exe` 託管執行，具備 Windows Job Object 隔離、異常退避自動重啟與防迴圈自豁免；支援 `Rule` / `Global` / `Direct` 模式、預設開啟的 **統一延遲測試（`unified-delay`）** 開關與可選開啟本地 `Mixed`（HTTP + SOCKS5）連接埠（支援獨立開啟 **允許區域網路存取**，自動透過 Windows 防火牆介面同步連入規則並偵測規則狀態漂移）；支援系統管理員透過線上更新彈窗依穩定版 / 測試版頻道檢查、下載並安裝託管核心更新（具備 SHA-256 校驗、預檢、自動回滾、異常恢復與一鍵還原內建版本，且與自訂外部核心隔離），並支援自訂執行檔名稱（於資料目錄 `bin` 維護校驗複本並隨更新自動同步）。
- **託管自訂本機代理入口**：支援新增並統一管理最多 16 個自訂本機代理入口（`Mixed` / `SOCKS5` / `HTTP`），可獨立設定僅本機或區域網路監聽、選填帳號密碼驗證、UDP 轉發、區域網路直連繞過、固定出口覆寫與故障阻斷保護，熱重載時校驗協定與設定指紋；開放區域網路監聽時自動同步 Windows 防火牆連入規則（解除安裝時自動清理），並完整整合連線日誌、流量統計、設定備份還原、系統匣 **本機入口** 子選單與命令列 `antlane inbound`。
- **多組態方案、多條件網路自動化與區域網路暴露防護**：支援建立、複製、編輯與切換最多 32 套獨立 **組態方案**（保留不可刪除的 `Default` 方案並從舊版單一設定自動無損遷移），每套方案獨立儲存預設應用策略、應用規則、目前訂閱、分流範本、核心模式與策略群組節點選擇，切換時驗證參照完整性並清理既有連線，預設限制一般使用者切換並支援依方案顯式授權，可透過介面、儀表板快捷卡片、系統匣右鍵子選單及 CLI（`antlane preset list` / `use`）隨時切換；背景服務內建 **多條件網路自動切換**（關閉系統匣後仍持續生效），支援依 **Wi-Fi 名稱 (SSID)、IPv4 預設閘道、本地子網 (CIDR)、網卡 / VPN（包含或精確比對）、DNS 尾碼以及 Windows 網路類別（公用 / 專用 / 網域網路）** 進行優先順序比對與即時網路上下文一鍵填入，支援防抖動、手動覆寫保護及包含 **「還原先前方案」** 在內的未比對回退策略；同時提供獨立於自動切換規則的 **區域網路暴露防護**（支援 **「僅公用網路」** 與 **「僅信任比對網路」** 兩種模式），於觸發防護或啟動初始化階段自動將主混合連接埠與自訂區域網路入站暫時收窄至 `127.0.0.1` 並清理對應的 Windows 防火牆連入規則，且不覆寫使用者已儲存的區域網路開關設定。
- **訂閱與多設定檔管理**：支援匯入遠端 HTTP/HTTPS 訂閱連結（相容 Clash/mihomo YAML（含 YAML 合併鍵）以及回傳 Base64 / 明文分享連結節點列表的訂閱位址，自動拒絕非訂閱 JSON 或異常狀態錯誤頁）並定時自動更新（透過還原紀元校驗防止舊非同步更新覆蓋還原設定），顯示流量用量與到期資訊；支援多份訂閱設定安全切換並在驗證失敗時自動回滾；支援 **7 種主流協定分享連結**（`vless://`、`vmess://`、`ss://`、`trojan://`、`hysteria2://`、`tuic://`、`socks5://`）與 Base64 訂閱內容批次解析匯入。
- **應用級策略群組 / 節點綁定、跨訂閱靜態節點與自訂代理**：支援為個別應用直接綁定目前訂閱的策略群組/具體節點，或跨訂閱直接綁定任意已匯入訂閱中的靜態代理節點（無需手動合併設定，執行時期自動注入並改寫最多 8 跳的靜態 `dialer-proxy` 鏈式前置相依、自動從策略群組隔離，目標缺失時即使未開啟網路鎖也會阻斷以防出口漂移，TCP/UDP 與子程序統一繼承）；同時支援新增自訂 **SOCKS5**（TCP + UDP ASSOCIATE + 帳密驗證）與 **HTTP CONNECT** 代理伺服器，內建 **TLS 1.2+ 傳輸加密**（採用系統憑證庫嚴格驗證並支援 HTTP 自訂 SNI 與非迴圈明文認證風險提示），統一交由內建核心託管調度，並支援即時延遲測速與背景健康偵測。
- **手動更新集合、策略群組摺疊與分流規則範本**：於 **代理節點 → 代理集合** 與 **分流規則 → 規則集合** 支援檢視外部 `proxy-providers` / `rule-providers` 並執行單項或批次手動更新（更新後自動重新對齊內建核心策略群組、透明 DNS 與 Kill Switch 狀態，並依版本序列防護）；「代理節點」支援個別策略群組標題摺疊、工具列「全部摺疊 / 全部展開」、搜尋自動展開及 **設定 → 一般與外觀** 預設摺疊選項；於 **分流規則 → 規則範本** 支援「訂閱自帶分流」主動感知策略群組/規則集/規則統計、預設範本與自訂 YAML 範本匯入編輯，提供十萬級規則虛擬檢索、前置自訂規則編排及內建 Geo 資料庫管理（`geoip.metadb`、`geoip.dat`、`geosite.dat`）。

### 3. 透明 DNS 代理、QUIC 按需放行與三層 IPv6 防護
- **透明 DNS 攔截**：透過 WinDivert 透明接管 UDP/TCP 53 連接埠 DNS 查詢，支援 **受控應用** 與 **全域系統** 兩種攔截範圍，無需修改 Windows 網路卡 DNS 設定即可防污染解析。
- **雙模式與自訂 / NRPT 分流 DNS**：支援 `Redir-Host` 與 `Fake-IP` 兩種 DNS 運作模式，內建直連與代理防外洩分流 DNS 策略，支援 **自訂 DNS 分流策略** 與 **跟隨系統 Windows NRPT 分流 DNS** 自動同步（如 Tailscale MagicDNS、企業 VPN，嚴格遵循「自訂規則 > Windows NRPT > 內建規則」優先順序並即時熱重載），自動清除 Windows DNS 快取並封鎖 `DoT / DoQ（853 連接埠）` 加密旁路查詢。
- **預設阻擋 QUIC 與依規則開啟**：為避免弱網 QUIC 封包遺失或分流範本攔截造成應用卡頓，代理規則預設於透明攔截層直接捨棄 `UDP/443` QUIC 流量以穩定改走代理 TCP（HTTP/2）；支援為啟用 UDP 轉發的上游代理依規則單獨開啟 **允許 QUIC 走代理**，於規則模式下自動配置獨立監聽並精確剝離範本中的通用 `UDP/443` `REJECT` 規則與補充安全 QUIC 嗅探。
- **嚴格 DNS Fail-Closed 與三層 IPv6 封鎖**：支援啟用嚴格 **DNS Fail-Closed**（解析異常即阻斷直連降級）；提供 **WinDivert 封包層 + DNS `AAAA` 抑制 + WFP 核心規則** 三層聯動 IPv6 防外洩封鎖。

### 4. 系統核心級常駐網路鎖（Persistent Kernel Kill Switch）
- **Windows Filtering Platform (WFP) 核心強制執行**：直接呼叫 `fwpuclnt.dll` 為受控應用程式及其同資料夾輔助元件安裝 `Weight = 1` 的常駐封鎖規則（`FWPM_FILTER_FLAG_PERSISTENT`，自動豁免本地 Loopback）。
- **動態放行與失效即阻斷（Fail-Closed）**：背景服務 `antlane-service.exe` 正常運作時持有 `FWPM_SESSION_FLAG_DYNAMIC` 動態工作階段，注入 `Weight = 10` 的放行規則（並為本地中繼保留 `Weight = 15` 自豁免）。一旦服務當機、遭 `taskkill /F` 強制結束、引擎暫停、系統重新開機或上游代理斷線，Windows 核心會立即撤銷動態放行並強制執行常駐 `BLOCK` 規則，徹底杜絕直連外洩。
- **內建核心嚴格防外洩路由**：對綁定內建核心的 Kill Switch 規則套用嚴格 Fail-Closed 策略，在直連（`Direct`）模式、策略群組或全域模式解析至 `DIRECT`、或綁定目標缺失時自動阻斷直連流量；禁止將防外洩規則直接綁定至 `DIRECT`，並於頂部橫幅與規則清單顯示即時阻斷提示與快速恢復入口。
- **WFP 六級權重分層與可選離線直連**：支援依個別應用即時切換網路鎖狀態以及透過介面 / CLI 一鍵緊急清除所有常駐規則；同時提供預設關閉的 **防外洩離線時繼續放行直連** 管理員開關，開啟後透過原子提交的 WFP 六級權重分層於離線期間嚴格依交集放行內網白名單，並保持 `Block` 規則及 `53`/`853`/IPv6 阻斷絕對優先。

### 5. 三層管道權限隔離、加密儲存與三階段恢復備份
- **DPAPI 靜態加密與三管道身分校驗**：設定檔儲存於 `%ProgramData%\Antlane\config.json`，代理憑證採用 **Windows DPAPI** 加密保護並設定檔案級 DACL；服務端劃分為三條權限邊界明確的命名管道——`AntlaneControl`（僅限 `SYSTEM` 與系統管理員，桌面端雙重校驗對端 SID 與程序路徑防偽造）、`AntlaneUser`（一般使用者安全操作白名單，禁止越權修改應用規則、系統更新路由或匯出憑證）與最小化狀態管道 `AntlaneStatus`（拒絕遠端連線）；註冊、更新與啟動 `AntlaneService` 前嚴格校驗命令列格式、NTFS 擁有者、DACL 與重解析點，並自動停用不安全舊版服務。
- **單檔加密備份與去識別化匯出（Schema v3）**：支援密碼加密的單檔完整備份（`PBKDF2-HMAC-SHA256` + `AES-256-GCM` + `Gzip`，完整保留金鑰、多組態方案、預設應用策略、副通道分流例外、依規則 AI 出口風控守護設定、桌面告警通知偏好、網路自動化規則與區域網路暴露防護、訂閱、自訂分流範本、內網直連白名單、預設 Mixed 連接埠區域網路設定、自訂本機代理入口與 WSL 代理設定，向後相容 v1 / v2 備份），亦支援去識別化明文 JSON 匯出以供問題排查或範本分享。
- **三階段同版本恢復日誌與自動快照**：匯入還原前支援內容預覽與驗證，自動於 `%ProgramData%\Antlane\backups\` 保留最近 3 份快照；並透過常駐化三階段恢復日誌與核心全量磁碟基線快照於失敗時原子回滾，防止異常中斷導致主設定與內建核心版本分裂。

### 6. 原生 Windows 桌面體驗、出口純淨度 / AI 偵測與安全更新
- **輕量高效能介面與統一圓角風格**：採用 **Rust + Tauri v2 + React 19** 開發，於 Windows 11 啟用原生 **Mica 視窗材質**（Windows 10 自動回落純色背景），完整涵蓋 **儀表板、應用規則、分流規則、代理節點、訂閱管理、組態方案、自動化、連線日誌、流量統計、系統日誌、設定** 十一大檢視頁面，工作區統一 `1200px` 置中版面，支援**淺色 / 深色 / 依系統設定**圖示分段外觀主題與**简体中文 / 繁體中文 / English / Русский** 四語自動偵測切換；內建離線彩色國旗字型（Twemoji Country Flags）、全域統一圓角矩形徽章視覺風格與跟隨主題權杖的**全域圓角懸浮提示**（支援鍵盤焦點輔助存取、`Escape` 關閉與捲出可視區域自動隱藏）。
- **儀表板、出口 IP 純淨度 / AI 出口風控守護與連線/系統日誌**：**儀表板**頂部配備對稱的「組態方案」與「自動化」快捷卡片、標題列精簡狀態膠囊、出口風控告警橫幅（異常熔斷或自動切備時一鍵直達對應規則）、即時 **活動連線** 與 **活動應用** 計數（輪詢不可用時優雅降級為 `-`），內建 **即時通道圖**（動態呈現目前活躍透明代理應用與 WSL 2 的「應用 → Antlane → 出口」流向、依規則即時出口與風控守護詳情及網路鎖阻斷狀態），並以精簡三欄指標條彙整節點/規則/訂閱與即時傳輸速率、記憶體佔用及核心/模式/Mixed/防護狀態（點選核心、IPv6 與 DNS 狀態列可直達「設定」對應項目並高亮度定位）；核心卡片 **出口與 AI 偵測** 支援多來源偵測出口公網 IP、國旗歸屬地、ASN/ISP、**風險評分與家寬 / 機房 / 行動 / 原生屬性**（IPv6 缺評分時安全切自身 IP 補齊並防跨國拼接），並並發偵測 **ChatGPT、Claude 出口地區政策與 Gemini 網頁可用性**（搭配 SVG 狀態圖示、獨立快取退避與分行懸浮詳情），同時支援依應用規則一鍵手動偵測實際出口並啟用 **AI 出口風控守護（Exit Guard）**（依允許國家、必需 AI 服務可用性、最大風險評分、拒絕機房 IP 與出口漂移鎖定「關閉 / 鎖國家 / 鎖精確 IP」持續巡檢，支援選用的啟動/變更前驗放行阻斷，異常時可執行僅告警、依規則熔斷阻斷或零重啟自動切備）；支援 `.exe` 與主題自適應的 **MSIX** 圖示擷取（依淺色 / 深色主題優先比對對應圖示變體並自適應強化低對比圖示）；**連線日誌**顯示應用圖示、父子血緣、`SNI / Host`、內建核心實際出站/代理鏈與命中分流規則、直連繞過 / QUIC 回退 / 自訂本機入口 / WSL 代理記錄、包含/排除搜尋、處置篩選、連續重複摺疊（`×N`）與詳情彈窗；**系統日誌**支援常駐分級檢索與一鍵複製/匯出去識別化診斷報告。
- **代理流量統計與多維明細**：內建背景流量採集器與 **流量統計** 頁面，僅統計經代理對外傳輸的 TCP/UDP 流量（包含 Mixed 連接埠、自訂本機代理入口、WSL 代理、`antlane run` 命令列啟動、預設策略與系統應用更新通道，自動排除直連、虛擬出站與遭封鎖連線）；支援本機依小時持久化保留最近 65 天記錄（設 32 MiB 儲存上限並排除於設定備份之外），提供「今天 / 昨天 / 最近 24 小時 / 本月 / 上月 / 最近 30 天」6 個時間範圍、互動式上傳/下載堆疊長條圖、依「規則 / 網域 / 代理 / 應用」4 個維度切換的明細表、依「名稱 / 上傳 / 下載 / 連線數」4 欄排序與關鍵字搜尋、規則展開列「應用 / 網域」明細切換，以及系統管理員一鍵 **「加入副通道分流」** 快捷跳轉（一般使用者模式下自動去識別化隱藏網域明細）。
- **輕量模式、雙向分層權限、快捷系統匣與原生通知**：預設開啟 **輕量模式**，關閉主視窗自動釋放 WebView2 僅駐留低記憶體系統匣；內建 **Windows 原生 Toast 桌面告警通知**（當 AI 出口風控守護觸發告警、自動切備、熔斷阻斷或恢復時即時提醒，輕量模式關閉主視窗後同樣生效，同時相容標準安裝版與免安裝攜帶版，並於「設定」提供開關與測試通知按鈕）；支援 **一般使用者模式** 安全管理日常訂閱、節點、模式、分流與 Mixed 連接埠，並支援管理員透過側邊欄左下角狀態觸發器、設定或系統匣 **一鍵返回一般使用者模式**；擴充系統匣右鍵選單支援引擎總開關、**組態方案**快速切換子選單、模式切換、`Mixed` 連接埠開關（開放區域網路時顯示 `LAN` 標記）、一鍵複製本地代理位址、**本機入口**子選單、目前啟用訂閱/節點快捷入口與直達連線日誌，並配備精簡的**多行懸浮狀態提示**（動態依 Windows 127 個 UTF-16 碼元上限保留方案名稱）；同時支援**開機自動啟動**與單一執行個體視窗喚醒。
- **內建安全自動更新**：支援啟動靜默檢查 GitHub Releases（可選 Beta 測試頻道）、跨版本更新日誌彙整、可選「使用代理更新」（預設直連，開啟後優先透過運作中的內建代理核心或已設定的外部代理檢查與下載）、嚴格驗證 `SHA256SUMS.txt` 與驅動雜湊、自動維持 WFP 常駐網路鎖不中斷地重啟更新，並自動同步 Windows「已安裝的應用程式」解除安裝版本號。

---

## 運作架構與專案結構

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"AntlaneControl / AntlaneUser IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core 核心引擎"]
        WD["WinDivert 2.2 (TCP/UDP + 透明 DNS 53)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP 透明中繼、直連繞過與透明 DNS"]
        WSL["WSL 2 Mixed 代理通道"] --> KERNEL
        WFP["WFP 六級核心網路鎖 (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / 內建 DNS"| KERNEL["內建核心 (訂閱 / 分流範本 / 節點群組 / 自訂代理)"]
    KERNEL --> REMOTE["遠端代理節點 / 出口偵測 / 直連出口"]
```

### 工作區目錄說明

| 路徑 | 說明 |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | 共用設定結構（預設應用策略、應用規則、副通道分流、依規則 AI 出口風控守護、桌面告警通知偏好、直連白名單、自訂本機代理入口、WSL 代理、多組態方案、自動化、訂閱/分流/DNS/備份 v3 模型）、IPC 通訊協定與診斷資料模型 |
| [`crates/antlane-core`](./crates/antlane-core) | 核心引擎：WinDivert FFI 與攔截器（含副通道分流與直連流快取）、NAT 表、程序樹與 Job Object 溯源、Zero-MITM 嗅探器、透明 DNS 代理、自訂本機代理入口與 WSL 2 混合代理通道、Windows 防火牆 COM 規則同步、代理流量（含網域歸屬）與即時連線統計、出口 IP 純淨度與 AI 服務偵測、AI 出口風控守護（`exit_guard`）、組態方案註冊與切換日誌、多條件網路監聽與區域網路暴露防護、內建核心託管/線上更新與分流範本解析、WFP 六級網路鎖管理、DPAPI 持久化與三階段加密備份還原 |
| [`crates/antlane-service`](./crates/antlane-service) | 高權限背景服務與 Windows 服務（`AntlaneService`）、三層 Named Pipe IPC 伺服器、自動化協調器、常駐系統日誌儲存、安全原地更新與服務遷移/解除安裝版本號同步、CLI 管理命令 |
| [`crates/antlane-cli`](./crates/antlane-cli) | 輕量級主控台入口（`antlane.com`：`antlane run` 透明代理與嚴格子程序樹防洩漏追蹤、`antlane preset list/use` 快速切換組態方案、`antlane inbound list/url` 查詢本機入口） |
| [`src-tauri`](./src-tauri) | Tauri v2 桌面外殼（`antlane.exe`）：Windows 11 Mica 視窗材質、輕量模式（關閉釋放 WebView2 與本機介面偏好持久化）、Windows 原生 Toast 告警通知（`notifications.rs`）、雙向身分切換與 UAC 服務啟動引導、開機自動啟動登錄檔管理、快捷系統匣（組態方案與本機入口子選單、多行狀態提示）生命週期、單一執行個體鎖、Windows `.exe` 與 MSIX 應用套件圖示擷取、GitHub Releases 自動更新檢查與下載 |
| [`ui`](./ui) | React 19 + TypeScript + Vite 前端介面（儀表板、應用規則、分流規則、代理節點、訂閱管理、組態方案、自動化、連線日誌、流量統計、系統日誌、設定） |
| [`installer`](./installer) | NSIS 3 x64 四語安裝與安全解除安裝腳本（`antlane.nsi`：系統架構與 WebView2 檢查、`AntlaneService` 註冊與路徑遷移、驅動 / WFP / 自訂入口防火牆規則安全清理） |
| [`scripts`](./scripts) | 輔助腳本：`fetch-windivert.ps1`（下載驗證 WinDivert 2.2.2）、`fetch-mihomo.ps1`（下載驗證內建核心與 `geoip.metadb` / `geoip.dat` / `geosite.dat` 資料庫）、`run-dev-elevated.ps1`（一鍵以系統管理員權限啟動）與 `package-release.ps1`（PE 執行時期相依性校驗、建置攜帶版、NSIS 安裝程式與雜湊清單） |

---

## 下載與快速開始

若您不需要從原始碼建置，可直接前往 [GitHub Releases](https://github.com/lprensoft/antlane/releases) 下載發行版（提供**標準安裝版**與**免安裝攜帶版**，兩者皆支援內建安全自動更新；發行版服務執行檔已靜態連結 MSVC 執行時期，未預先安裝 Visual C++ 可轉散發套件的乾淨 Windows 10/11 亦可直接安裝執行）：

### 方式一：標準安裝版（推薦多數使用者）

1. 下載最新版本的 `Antlane-<version>-windows-x64-setup.exe`（與 `SHA256SUMS.txt`）。
2. 執行四語安裝精靈，將自動部署至 `C:\Program Files\Antlane`、註冊並啟動 `AntlaneService` 系統服務（開機免 UAC，支援安全跨資料夾升級遷移）、建立開始功能表與桌面捷徑，並提供完整解除安裝程式（安全停止服務與驅動、清除 WFP 核心網路鎖並可選清理設定資料）。
3. 啟動 Antlane 後，於 **「訂閱管理」** 匯入訂閱或分享連結（或於 **「代理節點」** 新增自訂代理），再到 **「應用規則」** 加入受控應用程式（亦可於 **「組態方案」** 設定預設策略或切換多套出口方案）。

### 方式二：免安裝攜帶版

1. 下載最新版本的 `Antlane-<version>-windows-x64.zip`（與 `SHA256SUMS.txt`）。
2. 解壓縮至**非系統目錄**的獨立資料夾（例如 `D:\Tools\Antlane\`），確認資料夾內同時包含 `antlane.exe`、`antlane.com`、`antlane-service.exe`、`mihomo.exe`、`geoip.metadb`、`geoip.dat`、`geosite.dat`、`WinDivert.dll` 與 `WinDivert64.sys`。
3. 執行 `antlane.exe`（依 UAC 提示授權啟動核心服務），在 **「訂閱管理」** / **「代理節點」** 完成節點設定後，於 **「應用規則」** 加入受控應用程式；若希望開機免 UAC 自動執行，可於 **「設定」** 安裝 **Windows 系統服務**。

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

# 5. 編譯 Release 版本背景服務、桌面端與 CLI 啟動器（產生 antlane-service.exe、antlane.exe 與 antlane-cli.exe）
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
- **權限、子程序、嚴格邊界與本機記錄說明**：一般使用者與系統管理員皆可直接使用；不會寫入 `config.json` 或常駐 WFP 網路鎖，既有系統管理員應用規則始終優先。預設前景模式返回主程序結束碼，若主程序先行結束，服務會持續保留存活子程序的代理與嚴格策略直到整棵子程序樹結束（需等待子程序樹結束再返回可加上 `--wait-children`）。開啟 `--fail-closed` / `--strict` 時會獨立強制阻斷 IPv6 直連洩漏、若被不相容的常駐規則（如 `DIRECT`、包含已啟用可直連副通道分流或直連類切備目標的規則）覆蓋則拒絕啟動，並透過服務持有的 `KILL_ON_JOB_CLOSE` 核心作業綁定目標程序樹（若服務停止、關閉引擎或異常結束，系統將自動中止嚴格工作階段程序樹以防直連洩漏；如需跨重新啟動或離線常駐網路鎖，請在桌面端設定啟用 Kill Switch 的常駐規則）。注意：**暫時工作階段並非無痕執行**，代理流量仍會記錄到本機 `traffic_stats.json`（保留 65 天，含程式名稱、可執行檔路徑、網域統計、上傳/下載流量、連線次數與所用代理；一般使用者查詢時隱藏應用與網域明細，管理員可檢視）及記憶體連線日誌。從 `v0.8.0` 及更早版本首次升級時，建議執行新版 `-setup.exe` 安裝程式以一步釋出 `antlane.com` 並設定系統 `PATH`；若透過舊版應用程式內更新器直接升級後缺少 `antlane.com`，可在 **設定 → 補全 CLI 入口** 中一鍵校驗補全（期間亦可直接使用 `antlane.exe run`）。

| `antlane run` 參數 | 說明 |
| :--- | :--- |
| `-t, --target <GROUP_OR_NODE>` | 暫時綁定內建核心策略組或代理節點（與 `-p` 互斥） |
| `-p, --proxy <NAME_OR_ID>` | 暫時綁定已設定的獨立代理伺服器名稱或 UUID（與 `-t` 互斥） |
| `--no-children` | 僅代理目標主程序，不繼承至衍生子程序 |
| `-d, --detach` | 背景啟動後立即返回（結束碼 `0`），服務將於程序樹結束後自動清理工作階段 |
| `--wait-children` | 等待主程序及其所有子程序全部結束後再返回（與 `-d` / `--no-children` 互斥） |
| `--fail-closed, --strict` | 啟用工作階段級嚴格防洩漏：停用 `DIRECT` 回退、獨立阻斷 IPv6、衝突常駐規則拒絕啟動並綁定服務結束保護作業 |
| `--allow-quic` | 允許此工作階段使用 QUIC（UDP 443） |
| `--bypass-tailscale` | 放行 Tailscale 網段直連 |
| `--bypass-lan` | 放行 Antlane 全域區域網路/NAS 直連白名單 |
| `-C, --cwd <DIR>` | 指定目標程式的工作目錄 |
| `-v, --verbose` | 將工作階段、路由與結束診斷資訊輸出至 `stderr` |
| `-q, --quiet` | 靜默模式，抑制非致命警告提示（與 `-v` 互斥） |
| `--dry-run` | 僅解析參數、定位命令並向服務驗證策略，不實際啟動目標程序（預設隱藏目標命令參數） |
| `--show-args` | 與 `--dry-run` 聯用，明文顯示目標命令參數（可能包含憑證/Token） |
| `-h, --help` | 顯示 `antlane run` 說明資訊 |

```powershell
# 範例：原樣透傳目標程式自身的 -v / --proxy / -h 參數
antlane run -t Japan curl -v --proxy http://ignored.local https://api.ip.sb

# 範例：嚴格防洩漏模式等待整棵子程序樹結束
antlane run --fail-closed --wait-children cmd /c "git pull && npm install"

# 範例：目標程式名稱以 '-' 開頭時使用 `--` 明確分隔
antlane run -p MyProxy -- -custom-tool.exe --help
```

> [!TIP]
> **CLI 工具（如 Claude Code、Codex）使用建議**：
> - 若需設定常駐應用規則 + WFP 離線網路鎖，建議優先使用**原生獨立 `.exe` 安裝**。基於 `LocalSystem` 服務的信任邊界與開機一致性，Antlane 僅對 Windows 預設共用 CLI 目錄（如 `%USERPROFILE%\.local\bin`、`.cargo\bin`、`%LOCALAPPDATA%\Volta\bin`、`scoop\shims` 等）、管理員設定的系統級 `HKLM` 環境變數路徑及可辨識的套件管理器目錄特徵（Cargo / Scoop / Volta / Chocolatey / npm / pnpm / Go / Bun）自動略過同層 `.exe` 掃描；若自訂的多工具混放目錄不在上述範圍內，建議單獨放置、關閉同層目錄掃描，或改用 `antlane run --fail-closed <命令>`。
> - 對於透過 **npm / 指令碼包裝器**（`.cmd` → `node.exe` → `node_modules`）安裝或有多層子程序跳轉的 CLI 工具，建議使用 `antlane run --fail-closed <命令>` 啟動：整棵子程序樹隔離繼承代理並綁定核心 `KILL_ON_JOB_CLOSE` 防洩漏作業，無需鎖定全域共用的 `node.exe`。

### 2. 使用 `antlane preset` 快速檢視與切換組態方案

透過 `antlane.com`（或 `antlane.exe preset`）可於命令列或腳本中檢視並切換組態方案（一般使用者僅可切換管理員已授權允許一般使用者切換的方案）：

| 命令 | 說明 |
| :--- | :--- |
| `antlane preset list` | 列出所有組態方案與目前啟用狀態 |
| `antlane preset use <NAME_OR_ID>` | 依方案名稱或 UUID 切換目前啟用的組態方案 |

### 3. 使用 `antlane inbound` 查詢自訂本機代理入口

透過 `antlane.com`（或 `antlane.exe inbound`）可查詢已設定的本機代理入口與其防火牆同步狀態及連線位址：

| 命令 | 說明 |
| :--- | :--- |
| `antlane inbound list [--json]` | 列出預設 Mixed 連接埠及所有自訂本機代理入口的監聽與防火牆狀態 |
| `antlane inbound url <NAME_OR_ID>` | 依入口名稱或 UUID 輸出對應的代理連線位址 |

### 4. `antlane-service.exe` 背景服務與緊急解除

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

本專案自身原始碼採用 **[MIT + NO CLAUDE License (MITNC-1.0)](https://github.com/the-shop/mitnc)**（面向除 Anthropic, PBC 外所有人的 MIT 風格寬鬆原始碼可用授權條款）釋出，詳細內容請參閱 [LICENSE](./LICENSE)。
