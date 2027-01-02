<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>讓每個應用、子程序與 WSL 2 嚴守專屬代理通道</strong><br />
  Windows 系統核心級分應用透明代理與常駐網路鎖（Kill Switch）— 內建核心、全鏈路子程序繼承、AI 出口風控守護與透明 DNS，無需系統代理、無需 TUN 網卡、無需安裝根憑證
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="#下載與快速開始">📥 立即下載</a> · <a href="#核心特性">✨ 核心特性</a> · <a href="./docs/features.md">📖 完整功能</a> · <a href="./docs/themes.md">🎨 自訂主題</a> · <a href="./docs/cli.md">🖥️ CLI 手冊</a> · <a href="./docs/security.md">🛡️ 安全機制</a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <strong>繁體中文</strong> · <a href="./README.en.md">English</a> · <a href="./README.ru.md">Русский</a> · <a href="./CHANGELOG.md">更新日誌</a>
</p>

</div>

---

## 介面預覽

| 儀表板（運行總覽、出口純淨度與 AI 偵測） | 應用規則（透明路由、WSL 2 與直連放行） |
| :---: | :---: |
| ![Antlane Dashboard](docs/screenshots/dashboard.png) | ![Antlane App Rules](docs/screenshots/rules.png) |

| 連線日誌（精簡單行流、子程序追蹤與 SNI 嗅探） | 流量統計（代理出站流量趨勢與多維明細） |
| :---: | :---: |
| ![Antlane Connections](docs/screenshots/connections.png) | ![Antlane Traffic Stats](docs/screenshots/traffic-stats.png) |

---

## 為什麼選擇 Antlane？

在 Windows 上執行 AI IDE、Coding Agent（Cursor、Claude Desktop、VS Code、各類 CLI）或原生桌面軟體時，傳統代理方案通常面臨三個痛點：

- **繞過系統代理與 DNS 外洩**：原生用戶端與執行時期（Node.js / Python / Go / Rust）經常忽略系統代理，或在本地解析 DNS 後直連，甚至透過 IPv6 / QUIC 悄悄旁路。
- **子程序脫離管控**：Agent 頻繁啟動 `cmd.exe`、`powershell.exe`、MCP Server、Git、curl 等子程序；一旦中繼啟動器結束，傳統追蹤便會失去繼承鏈。
- **異常斷線時直連外洩**：代理當機、服務遭強制中止或系統重新開機期間，應用程式可能退回直連暴露真實 IP；而全域 TUN/VPN 又容易與其他網路工具衝突。

| 能力維度 | Windows 系統代理 | 全域 TUN / VPN | **Antlane** |
| :--- | :---: | :---: | :---: |
| 涵蓋忽略系統代理的原生 / CLI / Agent 應用 | ✗ | ✓ | **✓（WinDivert 核心層透明攔截）** |
| 無需虛擬網卡 / 不衝突其他 VPN | ✓ | ✗ | **✓** |
| 零 MITM（無需根憑證、不解密 HTTPS） | ✓ | ✓ | **✓（首封包 SNI/Host 嗅探）** |
| 全鏈路子程序繼承（啟動器結束後仍生效） | ✗ | 僅全域 | **✓（程序樹 + 巢狀 Job Object）** |
| 異常當機 / 重啟後常駐防外洩（Kill Switch） | ✗ | 少數支援 | **✓（WFP 核心常駐網路鎖）** |
| 依應用副通道分流、WSL 2 代理與 AI 出口風控 | ✗ | 弱 | **✓（原生內建）** |

---

## 核心特性

- **分應用透明代理與零 MITM**：基於 WinDivert 2.2 透明接管指定應用的 TCP/UDP 流量，支援執行檔路徑、資料夾、MSIX 套件、共用執行時期過濾及依網域/IP/連接埠的條件規則與批次新增，不改系統代理、不裝 TUN、不裝根憑證。
- **全鏈路子程序繼承與 CLI 託管**：透過程序樹與巢狀 Job Object 無損繼承至 `cmd` / `powershell` / MCP / Git 等衍生子程序；提供 `antlane run` 工作階段代理與 `antlane shim` 透明命令託管，讓 `claude`、`codex`、`git` 等終端機工具直接走專屬通道。
- **系統核心級常駐網路鎖（Kill Switch）**：基於 Windows WFP 下發常駐阻斷規則，服務當機、遭強制中止或系統重新開機期間嚴格 Fail-Closed，徹底杜絕真實 IP 外洩。
- **透明 DNS、QUIC 與三層 IPv6 防外洩**：無需修改網卡 DNS，內建 `Redir-Host` / `Fake-IP` 與系統 NRPT 分流，攔截 DoT/DoQ，預設阻斷 QUIC 旁路（支援依規則放行）並三層阻斷 IPv6 外洩。
- **內建核心、多組態方案與網路自動化**：託管 mihomo 核心（支援訂閱、7 種分享連結、跨訂閱節點綁定、多協定獨立代理、鏈式前置中轉，以及支援動態跨訂閱篩選與負載平衡的自訂代理群組），支援多套組態方案、依 Wi-Fi / 閘道 / 網卡 / 網路類別自動切換及區域網路暴露防護。
- **應用內副通道分流與 WSL 2 代理**：單條應用規則可依子程序、網域、IP/連接埠或大流量預設將流量分流至備用通道、直連或攔截；內建 WSL 2 混合代理通道與 Tailscale / 區網 NAS 直連白名單。
- **AI 出口風控守護與視覺化診斷**：多來源偵測出口 IP 純淨度與 ChatGPT / Claude / Gemini 可用性，支援依規則自動巡檢、告警、熔斷或無感切換備援；配備即時通道圖、連線診斷一鍵修復、程序血緣樹與 65 天流量統計。
- **原生輕量體驗與安全架構**：Rust + Tauri v2 + Windows 11 Mica 材質，支援內建與自訂主題套件、輕量模式駐留系統匣、三層管線權限隔離、DPAPI 憑證加密、單檔加密備份還原及安全自動更新。

> 完整功能說明、設定邊界與安全設計請參閱 [完整功能參考](./docs/features.md) 與 [安全機制文件](./docs/security.md)（目前詳細文件提供簡體中文與英文版本）。

---

## 下載與快速開始

前往 [GitHub Releases](https://github.com/lprensoft/antlane/releases) 下載最新版本（均內建安全自動更新，靜態連結 MSVC 執行時期，乾淨的 Windows 10/11 可直接執行）：

### 方式一：標準安裝版（建議）

1. 下載 `Antlane-<version>-windows-x64-setup.exe` 與 `SHA256SUMS.txt`。
2. 執行安裝精靈，自動部署至 `C:\Program Files\Antlane` 並註冊開機免 UAC 的 `AntlaneService` 系統服務。
3. 啟動 Antlane，在 **「訂閱管理」** 匯入訂閱或分享連結（或在 **「代理節點」** 新增自訂代理），再前往 **「應用規則」** 新增受控應用。

### 方式二：綠色可攜版

1. 下載 `Antlane-<version>-windows-x64.zip` 與 `SHA256SUMS.txt`。
2. 解壓縮至**非系統目錄**的獨立資料夾（如 `D:\Tools\Antlane\`），保持目錄內所有執行時期檔案與驅動程式位於同一層級。
3. 雙擊執行 `antlane.exe`（依 UAC 提示授權啟動引擎），設定訂閱與規則即可；如需開機免 UAC，可在 **「設定」** 中安裝系統服務。

> [!NOTE]
> **SmartScreen 與校驗說明**：Antlane 暫未購置商業程式碼簽章憑證，首次執行未簽章安裝包或 `antlane.exe` 時若出現 SmartScreen 提示，可點擊「仍要執行」。建議執行前對照 `SHA256SUMS.txt` 執行 `Get-FileHash .\Antlane-* -Algorithm SHA256` 校驗雜湊；內建驅動程式 `WinDivert64.sys` 來自官方簽章發行版並經建置期校驗。

---

## 命令列快速上手

安裝版可將 `antlane.com` 加入系統 `PATH`（`antlane.exe` 同樣相容），無需手動新增永久規則即可透明代理 CLI 工具或快速切換組態方案：

```powershell
# 臨時透明代理任意命令及其子程序樹（嚴格防外洩模式）
antlane run --fail-closed -t Japan curl -v https://api.ip.sb

# 啟用使用者 PATH 並建立透明命令託管（新終端機直接輸入 claude 即走代理）
antlane shim path enable
antlane shim add claude --strict -t Japan

# 檢視並切換組態方案
antlane preset list
antlane preset use Work
```

> 完整的 `antlane run` / `antlane shim` / `antlane preset` / `antlane inbound` / `antlane-service.exe` 參數表與 CLI 使用建議見 [CLI 手冊](./docs/cli.md)。

> [!WARNING]
> **緊急解除網路鎖**：僅當開啟 Kill Switch 的應用在服務離線/異常時無法連線，才需執行緊急解鎖。執行 `antlane-service.exe unlock-all`（或在桌面端點擊 **「設定 → 緊急解除網路鎖」**）除清除所有常駐 WFP 攔截規則外，還會持久化**關閉所有組態方案的 Kill Switch、停用已啟用的 `Block` 規則、將預設阻斷策略重設為直連，並停用網路自動化**（保留區域網路暴露防護）。復原後請在介面中重新開啟相關策略與自動化，或從備份/快照還原；安裝版、可攜版與原始碼建置的準確執行路徑見 [安全機制](./docs/security.md)。

---

## 運作架構與從原始碼建置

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

**建置前置條件**：Windows 10 / 11（x64）、系統管理員權限、[Rust 工具鏈](https://www.rust-lang.org/tools/install)（Edition 2021 + MSVC Build Tools）、[Node.js](https://nodejs.org/)（v18+）與 WebView2 Runtime（選配 NSIS 3 用於打包安裝程式）。

> 工作區 crate 目錄說明、完整編譯步驟與發行版打包指令碼見 [架構與從原始碼建置指南](./docs/building.md)。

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
