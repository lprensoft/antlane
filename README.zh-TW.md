<div align="center">

<img src="src-tauri/icons/icon.png" alt="Antlane Logo" width="128" height="128" />

<h1>Antlane</h1>

<p>
  <strong>讓每個應用與子程序嚴守專屬代理通道 · Windows 系統核心級分應用透明代理與常駐網路鎖</strong><br />
  Windows Per-App Transparent Proxy &amp; Persistent Kernel Kill Switch — 專為 AI Coding Agent、桌面 IDE 與隱私敏感應用程式打造，無需修改系統代理、無需 TUN 虛擬網卡、無需安裝根憑證
</p>

<p>
  <a href="https://github.com/lprensoft/antlane/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lprensoft/antlane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/lprensoft/antlane/releases"><img src="https://img.shields.io/github/v/release/lprensoft/antlane?style=flat-square&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D4?style=flat-square&logo=windows" alt="Platform: Windows 10/11 (x64)" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20WinDivert%202.2-DEA584?style=flat-square&logo=rust" alt="Stack: Rust + Tauri v2 + WinDivert 2.2" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License: MIT" /></a>
</p>

<p>
  <a href="./README.md">简体中文</a> · <strong>繁體中文</strong> · <a href="./README.en.md">English</a> · <a href="./CHANGELOG.md">更新日誌</a>
</p>

</div>

---

## 為什麼選擇 Antlane？

在 Windows 上執行 AI IDE、Coding Agent（如 Cursor、Claude Desktop、VS Code、各類 CLI 工具）或原生桌面軟體時，傳統代理方案經常遇到三個核心痛點：

1. **繞過系統代理與 DNS 外洩**：許多原生用戶端與執行時期（Node.js / Python / Go / Rust）會忽略 Windows 系統代理設定，或在本地解析 DNS 後直接連線，甚至透過 IPv6 或 QUIC（UDP 443）悄悄旁路。
2. **子程序與衍生工具脫離管控**：僅讓主程式走代理遠遠不夠——AI Agent 會頻繁啟動 `cmd.exe`、`powershell.exe`、MCP Server、Git、curl 等子程序或輔助執行檔，一旦中繼啟動器結束，傳統程序追蹤便容易失去繼承鏈。
3. **異常斷線時發生直連外洩**：當代理用戶端當機、背景服務遭強制中止或系統重新開機恢復的瞬間，目標應用程式仍可能以直連暴露真實 IP 與流量；而全域 TUN/VPN 模式又容易與其他網路工具衝突，且缺乏精細的系統核心級斷網保護。

**Antlane** 透過 **WinDivert 2.2 雙層攔截 + Windows 程序樹與巢狀 Job Object 溯源 + WFP 系統核心常駐網路鎖（Kill Switch）**，在系統核心與傳輸層實現嚴格的分應用透明代理與 Fail-Closed（失效即阻斷）防護——**無需修改系統代理、無需虛擬 TUN 網卡、無需安裝任何 MITM 根憑證**。

---

## 介面預覽

| 應用規則（規則設定與 WFP 網路鎖） | 連線日誌（精簡單行流、子程序追蹤與 SNI 嗅探） |
| :---: | :---: |
| ![Antlane App Rules](docs/screenshots/rules.png) | ![Antlane Connections](docs/screenshots/connections.png) |

---

## 核心亮點

### 1. 零 MITM 分應用透明代理與防直連外洩
- **雙層 WinDivert 2.2 攔截**：結合 `SOCKET` 層同步閘控與 `NETWORK` 層封包重新導向，完整涵蓋 TCP 與 UDP 流量，應用程式無感知透明轉發。
- **零 MITM 首封包嗅探與遠端 DNS 解析**：在不解密 HTTPS、不安裝根憑證的前提下，透過首封包嗅探擷取 TLS `SNI` 與 HTTP `Host`，並藉由 `SOCKS5 (ATYP=0x03)` 或 `HTTP CONNECT` 將網域交由上游代理進行遠端 DNS 解析，杜絕本地 DNS 外洩。
- **IPv6 與 QUIC 自動封鎖降級**：在使用僅支援 TCP 的上游代理或停用 UDP 轉發時，自動阻斷 IPv6 與 QUIC（UDP 443）流量，迫使連線安全改用 TCP 代理通道。
- **彈性比對模式與程序尋找**：支援 **執行檔路徑（`.exe`，建議，支援系統核心常駐網路鎖）**、**資料夾路徑（涵蓋資料夾內所有執行檔）** 與 **處理程序名稱** 三種比對方式；支援 `Proxy`（代理）/ `Block`（封鎖）/ `Direct`（直連）動作，並提供「依程序尋找」選擇器即時搜尋執行中程序並一鍵綁定其絕對路徑。

### 2. 全鏈路子程序與衍生工具繼承
- **同步祖先溯源**：在 socket `connect()` / `bind()` 發生當下，依據 `(PID, CreationTime)` 精確驗證程序血緣並向上追溯至規則根程序。
- **墓碑血緣快取 + Windows 巢狀 Job Objects**：即使 `cmd.exe`、`powershell.exe` 等中繼啟動器已經結束，仍可透過 Tombstone 墓碑快取與 `CreateJobObjectW` / `AssignProcessToJobObject` / `IsProcessInJob`，將代理或封鎖原則無損繼承至衍生的 CLI、MCP Server 與各類輔助程序。

### 3. 系統核心級常駐網路鎖（Persistent Kernel Kill Switch）
- **Windows Filtering Platform (WFP) 核心強制執行**：直接呼叫 `fwpuclnt.dll` 為受控應用程式及其同資料夾輔助元件安裝 `Weight = 1` 的常駐封鎖規則（`FWPM_FILTER_FLAG_PERSISTENT`，自動豁免本地 Loopback）。
- **動態放行與失效即阻斷（Fail-Closed）**：背景服務 `antlane-service.exe` 正常運作時持有 `FWPM_SESSION_FLAG_DYNAMIC` 動態工作階段，注入 `Weight = 10` 的放行規則（並為本地中繼保留 `Weight = 15` 自豁免）。一旦服務當機、遭 `taskkill /F` 強制結束、引擎暫停、系統重新開機或上游代理斷線，Windows 核心會立即撤銷動態放行並強制執行常駐 `BLOCK` 規則，徹底杜絕直連外洩。
- **單規則即時切換與緊急解除**：可在「應用規則」清單中依個別應用即時切換網路鎖狀態，並支援透過介面與 CLI 一鍵緊急清除所有常駐規則。

### 4. 上游代理管理與加密儲存
- **完整協定支援**：支援 **SOCKS5**（TCP + UDP ASSOCIATE + 帳密驗證）與 **HTTP CONNECT**（TCP）。
- **相容 mihomo / Clash `IN-USER` 分流**：可為各代理節點設定獨立使用者名稱，方便上游核心依使用者識別進行細粒度路由。
- **連線測試與健康探測**：支援編輯當下即時測試連線，以及背景定期偵測延遲與可用性。
- **DPAPI 靜態加密與嚴格權限防護**：設定檔儲存於 `%ProgramData%\Antlane\config.json`，代理密碼採用 **Windows DPAPI**（`CryptProtectData` / `CRYPTPROTECT_LOCAL_MACHINE`）加密保護，並設定檔案級 DACL 存取控制。

### 5. 原生 Windows 桌面體驗
- **輕量高效能架構**：採用 **Rust + Tauri v2 + React 19** 開發，流暢的分欄式 Windows 桌面介面，支援**淺色 / 深色 / 依系統設定**三種外觀主題與側邊欄版本標籤。
- **內建三語介面**：原生支援**简体中文 / 繁體中文 / English** 切換，首次啟動自動偵測作業系統語言。
- **精簡連線日誌流**：以精簡單行流即時呈現受控連線，顯示原生程序圖示、父子程序繼承關係、SNI/Host 解析網域、TCP/UDP 協定標籤、三語處置結果與符合規則；支援「包含 / 排除」搜尋、處置篩選、暫停記錄、連續重複摺疊（`×N`）與詳情彈窗檢視。
- **內建安全自動更新**：支援啟動時靜默檢查 GitHub Releases（可選是否接收 Beta 測試版）、跨版本更新日誌彙整與下載進度顯示；可優先透過已設定的上游代理檢查與下載，安裝前嚴格驗證 `SHA256SUMS.txt` 與驅動程式雜湊，並在不中斷 WFP 常駐網路鎖的前提下平滑重啟更新。
- **開機自啟與系統匣常駐**：規則清單自動擷取本地 `.exe` 原生圖示；支援於設定中一鍵開啟**開機自動啟動**（靜默常駐系統匣）、一鍵 UAC 權限提升或安裝為開機自啟 Windows 服務（`AntlaneService`，內建異常自動重啟），並支援單一執行個體喚醒。

---

## 運作架構與專案結構

```mermaid
flowchart LR
    GUI["Antlane GUI (Tauri v2 + React 19)"] <-->|"Named Pipe IPC"| SVC["antlane-service (LocalSystem / Admin)"]
    subgraph CORE["antlane-core 背景核心引擎"]
        WD["WinDivert 2.2 (SOCKET + NETWORK)"] --> PT["ProcessTree + Nested Job Objects"]
        PT --> SNF["Zero-MITM Sniffer (TLS SNI / HTTP Host)"]
        SNF --> RELAY["TCP / UDP 透明中繼與 NAT 表"]
        WFP["WFP 核心網路鎖 (Persistent BLOCK / Dynamic PERMIT)"]
    end
    SVC --- CORE
    RELAY -->|"SOCKS5 (ATYP=0x03) / HTTP CONNECT"| UP["上游代理伺服器 (mihomo / Clash / 本機或遠端節點)"]
```

### 工作區目錄說明

| 路徑 | 說明 |
| :--- | :--- |
| [`crates/antlane-common`](./crates/antlane-common) | 共用設定結構（`AppConfig`、`AppRule`、`ProxyServerConfig`）、IPC 通訊協定與診斷資料模型 |
| [`crates/antlane-core`](./crates/antlane-core) | 核心引擎：WinDivert FFI 與攔截器、NAT 表、程序樹與 Job Object 溯源、Zero-MITM SNI/Host 嗅探器、SOCKS5/HTTP 代理用戶端、WFP 網路鎖管理模組、DPAPI 設定持久化 |
| [`crates/antlane-service`](./crates/antlane-service) | 高權限背景服務與 Windows 服務（`AntlaneService`）、Named Pipe IPC 伺服器、受控更新替換與 CLI 管理命令 |
| [`src-tauri`](./src-tauri) | Tauri v2 桌面外殼（`antlane.exe`）：UAC 服務啟動引導、開機自動啟動登錄檔管理、系統匣生命週期、單一執行個體鎖、Windows `.exe` 圖示擷取、GitHub Releases 自動更新檢查與下載 |
| [`ui`](./ui) | React 19 + TypeScript + Vite 前端介面（應用規則、代理節點、連線日誌、設定） |
| [`scripts`](./scripts) | 開發與執行腳本：`fetch-windivert.ps1`（自動下載並驗證 WinDivert 2.2.2）與 `run-dev-elevated.ps1`（一鍵提權啟動） |

---

## 下載與快速開始

若您不需要從原始碼建置，可直接前往 [GitHub Releases](https://github.com/lprensoft/antlane/releases) 下載發行版（提供**標準安裝版**與**免安裝攜帶版**，兩者皆支援內建安全自動更新）：

### 方式一：標準安裝版（推薦多數使用者）

1. 下載最新版本的 `Antlane-<version>-windows-x64-setup.exe`（與 `SHA256SUMS.txt`）。
2. 執行安裝程式，將自動部署至 `C:\Program Files\Antlane`、註冊並啟動 `AntlaneService` 系統服務（開機免 UAC）、建立開始功能表與桌面捷徑，並提供完整解除安裝程式（自動移除服務並解除 WFP 核心網路鎖）。
3. 啟動 Antlane 後，在「代理節點」新增上游代理，再於「應用規則」加入受控應用程式即可。

### 方式二：免安裝攜帶版

1. 下載最新版本的 `Antlane-<version>-windows-x64.zip`（與 `SHA256SUMS.txt`）。
2. 解壓縮至**非系統目錄**的獨立資料夾（例如 `D:\Tools\Antlane\`），確認資料夾內同時包含 `antlane.exe`、`antlane-service.exe`、`WinDivert.dll` 與 `WinDivert64.sys`。
3. 執行 `antlane.exe`（依 UAC 提示授權啟動核心服務），在「代理節點」新增上游代理後，於「應用規則」加入受控應用程式即可；若希望開機免 UAC 自動執行，可於 **「設定」** 安裝 **Windows 系統服務**。

> [!NOTE]
> **SmartScreen 提示與雜湊校驗說明**：Antlane 目前尚未取得商業程式碼簽章憑證，首次執行未簽章的安裝程式或 `antlane.exe` 時可能會觸發 Windows SmartScreen 警示，可點選「仍要執行」繼續。建議於執行前使用 PowerShell 對照發行頁面提供的 `SHA256SUMS.txt` 驗證檔案雜湊（`Get-FileHash .\Antlane-* -Algorithm SHA256`）。內建驅動程式 `WinDivert64.sys` 來自官方簽章的 WinDivert 2.2.2 發行版，並已於建置流程完成 SHA-256 驗證。

---

## 環境需求與從原始碼建置

### 執行與建置前置需求
- **作業系統**：Windows 10 / 11（x64）
- **執行權限**：系統管理員權限（用於載入 `WinDivert64.sys` 驅動程式與管理 WFP 核心規則）
- **編譯環境**：
  - [Rust 工具鏈](https://www.rust-lang.org/tools/install)（Edition 2021）與 MSVC Build Tools
  - [Node.js](https://nodejs.org/)（v18+）與 `npm`
  - Microsoft Edge WebView2 Runtime（Windows 10/11 通常已預先安裝）

### 建置與啟動步驟

在專案根目錄開啟 PowerShell 依序執行：

```powershell
# 1. 下載並驗證 WinDivert 2.2.2 執行階段二進位檔（含 SHA-256 雜湊校驗）
powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1

# 2. 安裝前端相依套件並建置 UI 靜態資源
npm --prefix ui install
npm --prefix ui run build

# 3. 執行自動化單元測試與整合測試
cargo test --workspace --exclude antlane

# 4. 編譯 Release 版本背景服務與桌面端程式（產生 antlane-service.exe 與 antlane.exe）
cargo build --workspace --release

# 5. 複製 WinDivert 驅動並以管理員權限啟動背景服務 + GUI
powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1
```

> [!TIP]
> 若希望直接註冊並啟動為開機自啟的 Windows 服務，可加上 `-InstallService` 參數；若需執行 Debug 建置，請加上 `-DebugBuild` 參數：
> ```powershell
> powershell -ExecutionPolicy Bypass -File scripts\run-dev-elevated.ps1 -InstallService
> ```

---

## 命令列管理與緊急解除

`antlane-service.exe` 提供完整的背景與系統服務管理子命令（涉及核心規則或服務管理時需以系統管理員權限執行）：

| 命令 | 功能說明 |
| :--- | :--- |
| `antlane-service.exe daemon` | 以背景前景守護模式執行核心引擎（預設指令） |
| `antlane-service.exe install-service` | 註冊並啟動 `AntlaneService` Windows 服務（`LocalSystem` 權限，開機自動啟動並設定異常自動重啟） |
| `antlane-service.exe start-service` | 啟動已安裝的 `AntlaneService` 服務 |
| `antlane-service.exe uninstall-service` | 停止並移除 `AntlaneService` 服務 |
| `antlane-service.exe status` | 透過 Named Pipe IPC 查詢即時引擎與診斷狀態（輸出 JSON） |
| `antlane-service.exe stop` | 透過 IPC 正常停止執行中的背景服務 |
| `antlane-service.exe unlock-all` | **緊急解除**所有常駐的 Antlane WFP 核心封鎖規則 |

> [!WARNING]
> **緊急解除網路鎖**：若受控應用程式因開啟了「系統核心網路鎖」且背景服務離線或異常導致無法連線，可透過以下任一方式立即恢復網路：
> 1. 在桌面端開啟 **「設定」** → 點選 **「緊急解除網路鎖」**；
> 2. 於**系統管理員權限**的 PowerShell 執行：
>    ```powershell
>    .\target\release\antlane-service.exe unlock-all
>    ```

---

## 致謝與授權條款

- 本專案網路攔截功能基於 [WinDivert 2.2](https://github.com/basil00/WinDivert) 建置，WinDivert 二進位檔案透過 `scripts\fetch-windivert.ps1` 獨立下載並受其自身授權條款規範。
- 桌面框架採用 [Tauri v2](https://tauri.app/)，核心網路鎖基於 Microsoft Windows Filtering Platform（WFP）。

本專案採用 **MIT License** 釋出，詳細內容請參閱 [LICENSE](./LICENSE)。
