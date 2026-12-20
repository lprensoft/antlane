; Antlane Windows x64 Installer & Uninstaller (NSIS 3 + MUI2)
; Compiled with UTF-8 input charset: makensis /INPUTCHARSET UTF8 /OUTPUTCHARSET UTF8 ...

Unicode True
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!ifndef PRODUCT_VERSION
  !error "PRODUCT_VERSION must be defined"
!endif
!ifndef VI_PRODUCT_VERSION
  !error "VI_PRODUCT_VERSION must be defined"
!endif
!ifndef STAGE_DIR
  !error "STAGE_DIR must be defined"
!endif
!ifndef OUTPUT_FILE
  !error "OUTPUT_FILE must be defined"
!endif
!ifndef ICON_FILE
  !error "ICON_FILE must be defined"
!endif
!ifndef LICENSE_FILE
  !error "LICENSE_FILE must be defined"
!endif

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!insertmacro GetSize
!include "Sections.nsh"

!define PRODUCT_NAME "Antlane"
!define PRODUCT_PUBLISHER "lprensoft"
!define PRODUCT_WEBSITE "https://github.com/lprensoft/antlane"
!define UNINSTALL_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Antlane"
!define AUTOSTART_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define SERVICE_NAME "AntlaneService"
!define FIREWALL_RULE_NAME "Antlane Service Transparent Relay"
!define WSL_MIXED_TCP_FIREWALL_RULE_NAME "Antlane WSL Mixed Proxy (TCP)"
!define WSL_MIXED_UDP_FIREWALL_RULE_NAME "Antlane WSL Mixed Proxy (UDP)"
!define CUSTOM_LISTENERS_LAN_TCP_FIREWALL_RULE_NAME "Antlane Custom Inbound Listeners (TCP)"
!define CUSTOM_LISTENERS_LAN_UDP_FIREWALL_RULE_NAME "Antlane Custom Inbound Listeners (UDP)"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\${PRODUCT_NAME}"
BrandingText "${PRODUCT_NAME} ${PRODUCT_VERSION}"
ShowInstDetails show
ShowUninstDetails show

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!define MUI_ABORTWARNING

!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION "LaunchAntlaneNonElevated"
!define MUI_FINISHPAGE_RUN_TEXT "$(STR_FINISH_LAUNCH)"

; Installer & Uninstaller Pages
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${LICENSE_FILE}"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Languages (English first as default fallback)
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "TradChinese"
!insertmacro MUI_LANGUAGE "Russian"

; Executable Version Info
VIProductVersion "${VI_PRODUCT_VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName" "${PRODUCT_NAME}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "CompanyName" "${PRODUCT_PUBLISHER}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "Antlane Setup"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright" "Copyright (c) 2026 ${PRODUCT_PUBLISHER}"

; Localized Strings - English (Default Fallback)
LangString STR_SEC_CORE_NAME ${LANG_ENGLISH} "Antlane Core & Windows Service (Required)"
LangString STR_SEC_CORE_DESC ${LANG_ENGLISH} "Installs Antlane application, background service, WinDivert driver, mihomo core, and Start Menu shortcuts."
LangString STR_SEC_DESKTOP_NAME ${LANG_ENGLISH} "Create Desktop Shortcut"
LangString STR_SEC_DESKTOP_DESC ${LANG_ENGLISH} "Places an Antlane shortcut on your Desktop."
LangString STR_SEC_AUTOSTART_NAME ${LANG_ENGLISH} "Launch at Windows Startup"
LangString STR_SEC_AUTOSTART_DESC ${LANG_ENGLISH} "Automatically start Antlane silently in the system tray at startup (AntlaneService already starts with Windows)."
LangString STR_SEC_PATH_NAME ${LANG_ENGLISH} "Add Antlane to System PATH"
LangString STR_SEC_PATH_DESC ${LANG_ENGLISH} "Adds the Antlane installation folder to the system PATH so you can run 'antlane run <command>' from any terminal."
LangString STR_FINISH_LAUNCH ${LANG_ENGLISH} "Launch Antlane now"
LangString STR_ERR_X64_ONLY ${LANG_ENGLISH} "Antlane requires a native 64-bit x64 (AMD64) version of Windows. 32-bit and ARM64 Windows are not supported."
LangString STR_INSTALL_SERVICE_WARN ${LANG_ENGLISH} "Antlane files were installed, but registering or starting AntlaneService failed (it may have been blocked by security software).$\r$\n$\r$\nYou can open Antlane and retry installing the Windows Service from Settings."
LangString STR_INSTALL_SERVICE_UNSAFE_DIR ${LANG_ENGLISH} "Antlane files were installed, but AntlaneService (LocalSystem) was NOT registered because the installation folder or its parent directory is writable by standard users.$\r$\n$\r$\nTo enable the Windows Service safely, reinstall Antlane into a protected directory such as C:\Program Files\Antlane."
LangString STR_INSTALL_SERVICE_UNSAFE_START ${LANG_ENGLISH} "Antlane files were installed, but starting AntlaneService was refused because the registered service startup path is unsafe or ambiguous (auto-start has been disabled).$\r$\n$\r$\nPlease inspect and remove the existing service registration ('sc.exe stop AntlaneService' and 'sc.exe delete AntlaneService') in an Administrator terminal, then retry installation."
LangString STR_INSTALL_ABORT_UNSAFE_DIR ${LANG_ENGLISH} "Installation was aborted BEFORE writing files because the selected folder or a parent directory is writable by standard users, contains a symlink/junction, or could not be secured.$\r$\n$\r$\nPlease choose a protected directory such as C:\Program Files\Antlane."
LangString STR_INSTALL_SERVICE_DISABLE_FAILED ${LANG_ENGLISH} "The selected folder or an existing AntlaneService directory is unsafe; additionally, disabling the existing AntlaneService (LocalSystem) failed.$\r$\n$\r$\nPlease run 'sc.exe stop AntlaneService' and 'sc.exe delete AntlaneService' in an Administrator terminal, then reinstall Antlane into C:\Program Files\Antlane."
LangString STR_ERR_DRIVE_ROOT_INSTDIR ${LANG_ENGLISH} "Installing Antlane directly into a drive root (such as C:\ or D:\) is not supported. Please choose a dedicated folder such as C:\Program Files\Antlane."
LangString STR_ERR_REPARSE_INSTDIR ${LANG_ENGLISH} "The selected installation folder is a symbolic link or junction point, which is not allowed for security reasons. Please choose a real local directory."
LangString STR_INSTALL_FILES_FAILED ${LANG_ENGLISH} "Failed to write one or more Antlane files to the installation folder (a file may be locked by a running process or security software).$\r$\n$\r$\nInstallation was aborted. Please close any running Antlane processes and retry."
LangString STR_INSTALL_PREFLIGHT_FAILED ${LANG_ENGLISH} "Failed to run the Antlane installation verification helper (it may have been blocked by security software or failed to start).$\r$\n$\r$\nInstallation was aborted before modifying files. Please check the installation details log, allow Antlane in security software if needed, and retry."
LangString STR_UPDATE_IN_PROGRESS ${LANG_ENGLISH} "Another Antlane installation, uninstallation, or in-app update is currently in progress. To avoid file conflicts or incomplete files, please wait a moment for it to finish and then retry."
LangString STR_PROC_CHECK_FAILED ${LANG_ENGLISH} "Failed to verify whether an Antlane update or target process is currently running (Windows process inspection failed or timed out).$\r$\n$\r$\nOperation was aborted to avoid corrupting active files. Please close Antlane and retry as Administrator."
LangString STR_GUI_STILL_RUNNING ${LANG_ENGLISH} "Antlane GUI (antlane.exe) in this folder is still running and could not be closed.$\r$\n$\r$\nUninstallation was aborted so the uninstaller and Windows Apps entry remain available. Please close Antlane manually and retry."
LangString STR_SERVICE_STILL_RUNNING ${LANG_ENGLISH} "Antlane background service (antlane-service.exe) is still running and could not be stopped.$\r$\n$\r$\nOperation was aborted so existing files and uninstall entries remain intact. Please retry as Administrator or restart Windows."
LangString STR_WINDIVERT_BUSY ${LANG_ENGLISH} "The WinDivert kernel driver is still locked by another process and could not finish unloading.$\r$\n$\r$\nInstallation was aborted before modifying files. Please close any network/VPN/proxy tools using WinDivert (or restart Windows) and retry."
LangString STR_WEBVIEW2_MISSING ${LANG_ENGLISH} "Microsoft Edge WebView2 Runtime was not detected on this system. Antlane requires WebView2 Runtime to display its user interface.$\r$\n$\r$\nOpen the Microsoft WebView2 download page now?"
LangString STR_UNINSTALL_REMOVE_DATA ${LANG_ENGLISH} "Do you also want to remove all Antlane configuration, profiles, logs, and UI cache?$\r$\n$\r$\nChoose No to keep your settings for future reinstallation."
LangString STR_UNINSTALL_UNLOCK_FAILED ${LANG_ENGLISH} "Failed to stop AntlaneService or clear persistent Kill Switch rules. Uninstallation was aborted so antlane-service.exe and the uninstaller remain available.$\r$\n$\r$\nPlease retry uninstalling or run 'antlane-service.exe unlock-all' as Administrator."
LangString STR_UNINSTALL_SERVICE_EXE_MISSING ${LANG_ENGLISH} "antlane-service.exe was not found in the installation folder, so persistent Kill Switch (WFP) rules could not be checked automatically.$\r$\n$\r$\nChoose No to abort uninstallation (recommended if Kill Switch was enabled; download the portable package and run 'antlane-service.exe unlock-all' as Administrator first). Choose Yes only if you are sure Kill Switch is disabled and want to remove the remaining files anyway."
LangString STR_UNINSTALL_SERVICE_STILL_BOUND ${LANG_ENGLISH} "Another Antlane installation is registered in Windows Apps, but AntlaneService is still running from this folder.$\r$\n$\r$\nUninstallation was aborted so active service files are not deleted. Please repair or re-run the new Antlane installer first."
LangString STR_UNINSTALL_SERVICE_QUERY_FAILED ${LANG_ENGLISH} "Failed to query AntlaneService status. Uninstallation was aborted so files potentially used by an active service are not deleted.$\r$\n$\r$\nPlease retry uninstalling as Administrator."
LangString STR_UNINSTALL_STALE_COPY ${LANG_ENGLISH} "Active Antlane installation detected in another folder; preserving global service, shortcuts, and registry entries while cleaning only this folder."
LangString STR_SHORTCUT_UNINSTALL ${LANG_ENGLISH} "Uninstall Antlane"
LangString STR_INSTALLING_SERVICE ${LANG_ENGLISH} "Registering and starting AntlaneService..."
LangString STR_STOPPING_RUNNING ${LANG_ENGLISH} "Stopping running Antlane processes and service..."
LangString STR_UNINSTALLING_SERVICE ${LANG_ENGLISH} "Releasing Kill Switch rules and removing AntlaneService..."

; Localized Strings - Simplified Chinese
LangString STR_SEC_CORE_NAME ${LANG_SIMPCHINESE} "Antlane 核心程序与系统服务（必选）"
LangString STR_SEC_CORE_DESC ${LANG_SIMPCHINESE} "安装 Antlane 主程序、后台服务、WinDivert 驱动、mihomo 内核及开始菜单快捷方式。"
LangString STR_SEC_DESKTOP_NAME ${LANG_SIMPCHINESE} "创建桌面快捷方式"
LangString STR_SEC_DESKTOP_DESC ${LANG_SIMPCHINESE} "在桌面创建 Antlane 快捷方式。"
LangString STR_SEC_AUTOSTART_NAME ${LANG_SIMPCHINESE} "开机自动启动"
LangString STR_SEC_AUTOSTART_DESC ${LANG_SIMPCHINESE} "开机后自动静默启动并驻留系统托盘（后台服务本身已随系统自启）。"
LangString STR_SEC_PATH_NAME ${LANG_SIMPCHINESE} "将 Antlane 添加到系统 PATH 环境变量"
LangString STR_SEC_PATH_DESC ${LANG_SIMPCHINESE} "将 Antlane 安装目录添加到系统 PATH，以便在任意终端中直接执行 'antlane run <命令>'。"
LangString STR_FINISH_LAUNCH ${LANG_SIMPCHINESE} "立即启动 Antlane"
LangString STR_ERR_X64_ONLY ${LANG_SIMPCHINESE} "Antlane 仅支持原生 64 位 x64（AMD64）Windows 系统，不支持 32 位或 ARM64 系统。"
LangString STR_INSTALL_SERVICE_WARN ${LANG_SIMPCHINESE} "Antlane 文件已安装完成，但注册或启动 AntlaneService 系统服务失败（可能被安全软件拦截）。$\r$\n$\r$\n您可以启动 Antlane 后，在「设置」中重试安装系统服务。"
LangString STR_INSTALL_SERVICE_UNSAFE_DIR ${LANG_SIMPCHINESE} "Antlane 文件已安装完成，但未注册 AntlaneService（LocalSystem）系统服务：所选安装目录或其上级目录允许普通用户写入，存在本地提权风险。$\r$\n$\r$\n如需注册系统服务，请重新安装到受管理员保护的目录（推荐 C:\Program Files\Antlane）。"
LangString STR_INSTALL_SERVICE_UNSAFE_START ${LANG_SIMPCHINESE} "Antlane 文件已安装完成，但启动 AntlaneService 被拒绝：已注册的既有服务启动路径不安全或存在歧义（已自动禁用其开机自启）。$\r$\n$\r$\n请以管理员身份运行命令行检查并清理旧服务注册（执行 'sc.exe stop AntlaneService' 与 'sc.exe delete AntlaneService'），然后重新安装。"
LangString STR_INSTALL_ABORT_UNSAFE_DIR ${LANG_SIMPCHINESE} "已在写入安装文件前中止安装：所选目标目录或其上级目录允许普通用户写入、包含符号链接/联接点，或无法完成权限加固（以管理员写入不安全目录存在本地提权或文件覆盖风险）。$\r$\n$\r$\n请选择受管理员保护的目录（推荐 C:\Program Files\Antlane）。"
LangString STR_INSTALL_SERVICE_DISABLE_FAILED ${LANG_SIMPCHINESE} "目标目录或既有服务路径不安全，且自动禁用旧版 AntlaneService（LocalSystem）服务失败！旧服务仍可能存在安全风险。$\r$\n$\r$\n请立即以管理员身份运行命令行执行 'sc.exe stop AntlaneService' 与 'sc.exe delete AntlaneService' 清除旧服务，然后重新安装到 C:\Program Files\Antlane。"
LangString STR_ERR_DRIVE_ROOT_INSTDIR ${LANG_SIMPCHINESE} "不支持将 Antlane 直接安装到磁盘根目录（如 C:\ 或 D:\）。请选择专用安装目录（推荐 C:\Program Files\Antlane）。"
LangString STR_ERR_REPARSE_INSTDIR ${LANG_SIMPCHINESE} "所选安装目录是符号链接或目录联接点（Reparse Point），出于安全原因已禁止安装。请选择真实的本地目录。"
LangString STR_INSTALL_FILES_FAILED ${LANG_SIMPCHINESE} "写入一个或多个 Antlane 文件到安装目录失败（文件可能被运行中的进程或安全软件占用）。$\r$\n$\r$\n已中止安装，请关闭正在运行的 Antlane 进程后重试。"
LangString STR_INSTALL_PREFLIGHT_FAILED ${LANG_SIMPCHINESE} "运行 Antlane 安装预检程序失败（可能被安全软件拦截或缺少系统运行组件导致无法启动）。$\r$\n$\r$\n已在修改文件前中止安装，请查看安装详情日志中的退出码，并在安全软件中放行后重试。"
LangString STR_UPDATE_IN_PROGRESS ${LANG_SIMPCHINESE} "检测到另一个 Antlane 安装、卸载或应用内更新正在进行。为避免文件冲突或留下不完整文件，请稍候片刻待其完成后再重试。"
LangString STR_PROC_CHECK_FAILED ${LANG_SIMPCHINESE} "无法确认当前是否存在正在运行的 Antlane 更新或目标进程（Windows 进程查询失败或超时）。$\r$\n$\r$\n为避免损坏正在使用的文件已中止操作，请关闭 Antlane 后以管理员身份重试。"
LangString STR_GUI_STILL_RUNNING ${LANG_SIMPCHINESE} "当前目录中的 Antlane 界面程序（antlane.exe）仍在运行且未能关闭。$\r$\n$\r$\n已中止卸载并保留卸载程序与系统应用入口，请手动退出 Antlane 后重试。"
LangString STR_SERVICE_STILL_RUNNING ${LANG_SIMPCHINESE} "Antlane 后台服务进程（antlane-service.exe）仍在运行且未能终止。$\r$\n$\r$\n已中止操作并保留现有文件与卸载入口，请以管理员身份重试或重启系统后再试。"
LangString STR_WINDIVERT_BUSY ${LANG_SIMPCHINESE} "WinDivert 内核驱动仍被其他进程占用，未能完成卸载。$\r$\n$\r$\n已在修改文件前中止安装，请关闭可能占用 WinDivert 的网络/代理软件（或重启系统）后重试。"
LangString STR_WEBVIEW2_MISSING ${LANG_SIMPCHINESE} "未在当前系统中检测到 Microsoft Edge WebView2 Runtime，Antlane 需要该运行时来显示界面。$\r$\n$\r$\n是否立即打开微软官方 WebView2 下载页面？"
LangString STR_UNINSTALL_REMOVE_DATA ${LANG_SIMPCHINESE} "是否同时删除所有 Antlane 配置、订阅、日志和界面缓存？$\r$\n$\r$\n选择「否」将保留您的配置以便日后重新安装时继续使用。"
LangString STR_UNINSTALL_UNLOCK_FAILED ${LANG_SIMPCHINESE} "移除 AntlaneService 或清理持久化网络锁失败，已中止卸载并保留 antlane-service.exe 与卸载程序以防网络锁残留。$\r$\n$\r$\n请重试卸载，或以管理员身份运行 'antlane-service.exe unlock-all'。"
LangString STR_UNINSTALL_SERVICE_EXE_MISSING ${LANG_SIMPCHINESE} "安装目录中缺少 antlane-service.exe，无法自动检查并清理持久化网络锁（WFP 规则）。$\r$\n$\r$\n选择「否」将中止卸载并保留卸载入口（推荐：若曾开启持久化网络锁，请先下载便携版以管理员身份运行 'antlane-service.exe unlock-all'）；仅在确认未开启网络锁时选择「是」继续清理。"
LangString STR_UNINSTALL_SERVICE_STILL_BOUND ${LANG_SIMPCHINESE} "检测到 Windows 已登记另一目录的 Antlane 安装，但 AntlaneService 服务当前仍指向本目录。$\r$\n$\r$\n已中止卸载以避免误删服务正在使用的文件，请先重新运行新版安装程序修复服务路径。"
LangString STR_UNINSTALL_SERVICE_QUERY_FAILED ${LANG_SIMPCHINESE} "无法查询 AntlaneService 服务归属状态，已中止卸载以避免误删仍在运行服务所依赖的文件。$\r$\n$\r$\n请以管理员身份重试卸载。"
LangString STR_UNINSTALL_STALE_COPY ${LANG_SIMPCHINESE} "检测到另一目录存在当前生效的 Antlane 安装，将保留全局服务、快捷方式与注册表，仅清理当前旧目录文件。"
LangString STR_SHORTCUT_UNINSTALL ${LANG_SIMPCHINESE} "卸载 Antlane"
LangString STR_INSTALLING_SERVICE ${LANG_SIMPCHINESE} "正在注册并启动 AntlaneService 系统服务..."
LangString STR_STOPPING_RUNNING ${LANG_SIMPCHINESE} "正在停止运行中的 Antlane 进程与服务..."
LangString STR_UNINSTALLING_SERVICE ${LANG_SIMPCHINESE} "正在解除内核网络锁并卸载 AntlaneService..."

; Localized Strings - Traditional Chinese
LangString STR_SEC_CORE_NAME ${LANG_TRADCHINESE} "Antlane 核心程式與系統服務（必選）"
LangString STR_SEC_CORE_DESC ${LANG_TRADCHINESE} "安裝 Antlane 主程式、背景服務、WinDivert 驅動程式、mihomo 核心及開始功能表捷徑。"
LangString STR_SEC_DESKTOP_NAME ${LANG_TRADCHINESE} "建立桌面捷徑"
LangString STR_SEC_DESKTOP_DESC ${LANG_TRADCHINESE} "在桌面建立 Antlane 捷徑。"
LangString STR_SEC_AUTOSTART_NAME ${LANG_TRADCHINESE} "開機自動啟動"
LangString STR_SEC_AUTOSTART_DESC ${LANG_TRADCHINESE} "開機後自動靜默啟動並駐留系統匣（背景服務本身已隨系統自動啟動）。"
LangString STR_SEC_PATH_NAME ${LANG_TRADCHINESE} "將 Antlane 加入系統 PATH 環境變數"
LangString STR_SEC_PATH_DESC ${LANG_TRADCHINESE} "將 Antlane 安裝資料夾加入系統 PATH，以便在任意終端機中直接執行 'antlane run <命令>'。"
LangString STR_FINISH_LAUNCH ${LANG_TRADCHINESE} "立即啟動 Antlane"
LangString STR_ERR_X64_ONLY ${LANG_TRADCHINESE} "Antlane 僅支援原生 64 位元 x64（AMD64）Windows 系統，不支援 32 位元或 ARM64 系統。"
LangString STR_INSTALL_SERVICE_WARN ${LANG_TRADCHINESE} "Antlane 檔案已安裝完成，但註冊或啟動 AntlaneService 系統服務失敗（可能遭安全軟體攔截）。$\r$\n$\r$\n您可開啟 Antlane 後於「設定」中重試安裝系統服務。"
LangString STR_INSTALL_SERVICE_UNSAFE_DIR ${LANG_TRADCHINESE} "Antlane 檔案已安裝完成，但未註冊 AntlaneService（LocalSystem）系統服務：所選安裝資料夾或其上層目錄允許一般使用者寫入，存在本機權限提升風險。$\r$\n$\r$\n如需註冊系統服務，請重新安裝至受系統管理員保護的目錄（建議 C:\Program Files\Antlane）。"
LangString STR_INSTALL_SERVICE_UNSAFE_START ${LANG_TRADCHINESE} "Antlane 檔案已安裝完成，但啟動 AntlaneService 遭拒絕：已註冊的既有服務啟動路徑不安全或存在歧義（已自動停用其開機自啟）。$\r$\n$\r$\n請以系統管理員身分執行命令提示字元，檢查並清理舊服務註冊（執行 'sc.exe stop AntlaneService' 與 'sc.exe delete AntlaneService'），然後重新安裝。"
LangString STR_INSTALL_ABORT_UNSAFE_DIR ${LANG_TRADCHINESE} "已在寫入安裝檔案前中止安裝：所選目標資料夾或其上層目錄允許一般使用者寫入、包含符號連結/目錄連接點，或無法完成權限防護。$\r$\n$\r$\n請選擇受系統管理員保護的目錄（建議 C:\Program Files\Antlane）。"
LangString STR_INSTALL_SERVICE_DISABLE_FAILED ${LANG_TRADCHINESE} "目標目錄或既有服務路徑不安全，且自動停用舊版 AntlaneService（LocalSystem）服務失敗！舊服務仍可能存在安全風險。$\r$\n$\r$\n請立即以系統管理員身分執行命令提示字元，執行 'sc.exe stop AntlaneService' 與 'sc.exe delete AntlaneService' 清除舊服務後，再重新安裝至 C:\Program Files\Antlane。"
LangString STR_ERR_DRIVE_ROOT_INSTDIR ${LANG_TRADCHINESE} "不支援將 Antlane 直接安裝至磁碟機根目錄（例如 C:\ 或 D:\）。請選擇專用安裝資料夾（建議 C:\Program Files\Antlane）。"
LangString STR_ERR_REPARSE_INSTDIR ${LANG_TRADCHINESE} "所選安裝資料夾為符號連結或目錄連接點（Reparse Point），基於安全原因已禁止安裝。請選擇真實的本機資料夾。"
LangString STR_INSTALL_FILES_FAILED ${LANG_TRADCHINESE} "寫入一個或多個 Antlane 檔案至安裝資料夾失敗（檔案可能正被執行中的程序或安全軟體鎖定）。$\r$\n$\r$\n已中止安裝，請關閉正在執行的 Antlane 程序後重試。"
LangString STR_INSTALL_PREFLIGHT_FAILED ${LANG_TRADCHINESE} "執行 Antlane 安裝預檢程式失敗（可能遭安全軟體攔截或缺少系統執行階段元件導致無法啟動）。$\r$\n$\r$\n已在修改檔案前中止安裝，請檢視安裝詳細記錄中的結束代碼，並在安全軟體中允許後重試。"
LangString STR_UPDATE_IN_PROGRESS ${LANG_TRADCHINESE} "偵測到另一個 Antlane 安裝、解除安裝或應用程式內更新正在進行。為避免檔案衝突或留下不完整檔案，請稍候片刻待其完成後再重試。"
LangString STR_PROC_CHECK_FAILED ${LANG_TRADCHINESE} "無法確認目前是否存在正在執行的 Antlane 更新或目標程序（Windows 程序查詢失敗或逾時）。$\r$\n$\r$\n為避免損壞正在使用的檔案已中止操作，請關閉 Antlane 後以系統管理員身分重試。"
LangString STR_GUI_STILL_RUNNING ${LANG_TRADCHINESE} "目前資料夾中的 Antlane 介面程式（antlane.exe）仍在執行且未能關閉。$\r$\n$\r$\n已中止解除安裝並保留解除安裝程式與系統應用程式入口，請手動結束 Antlane 後重試。"
LangString STR_SERVICE_STILL_RUNNING ${LANG_TRADCHINESE} "Antlane 背景服務程序（antlane-service.exe）仍在執行且未能終止。$\r$\n$\r$\n已中止操作並保留現有檔案與解除安裝入口，請以系統管理員身分重試或重新啟動系統後再試。"
LangString STR_WINDIVERT_BUSY ${LANG_TRADCHINESE} "WinDivert 核心驅動程式仍被其他程序佔用，未能完成卸載。$\r$\n$\r$\n已在修改檔案前中止安裝，請關閉可能佔用 WinDivert 的網路/代理軟體（或重新啟動系統）後重試。"
LangString STR_WEBVIEW2_MISSING ${LANG_TRADCHINESE} "未在目前系統中偵測到 Microsoft Edge WebView2 Runtime，Antlane 需要此執行階段以顯示介面。$\r$\n$\r$\n是否立即開啟 Microsoft 官方 WebView2 下載頁面？"
LangString STR_UNINSTALL_REMOVE_DATA ${LANG_TRADCHINESE} "是否同時刪除所有 Antlane 設定、訂閱、記錄與介面快取？$\r$\n$\r$\n選擇「否」將保留您的設定，方便日後重新安裝時繼續使用。"
LangString STR_UNINSTALL_UNLOCK_FAILED ${LANG_TRADCHINESE} "移除 AntlaneService 或清除常駐網路鎖失敗，已中止解除安裝並保留 antlane-service.exe 與解除安裝程式，避免殘留斷網規則。$\r$\n$\r$\n請重試解除安裝，或以系統管理員身分執行 'antlane-service.exe unlock-all'。"
LangString STR_UNINSTALL_SERVICE_EXE_MISSING ${LANG_TRADCHINESE} "安裝資料夾中缺少 antlane-service.exe，無法自動檢查並清除常駐網路鎖（WFP 規則）。$\r$\n$\r$\n選擇「否」將中止解除安裝並保留入口（建議：若曾啟用常駐網路鎖，請先下載攜帶版並以系統管理員身分執行 'antlane-service.exe unlock-all'）；僅在確認未啟用網路鎖時選擇「是」強制繼續。"
LangString STR_UNINSTALL_SERVICE_STILL_BOUND ${LANG_TRADCHINESE} "偵測到 Windows 已登記其他資料夾的 Antlane 安裝，但 AntlaneService 服務目前仍指向此資料夾。$\r$\n$\r$\n已中止解除安裝以避免誤刪服務正在使用的檔案，請先重新執行新版安裝程式修復服務路徑。"
LangString STR_UNINSTALL_SERVICE_QUERY_FAILED ${LANG_TRADCHINESE} "無法查詢 AntlaneService 服務歸屬狀態，已中止解除安裝以避免誤刪仍在執行之服務所依賴的檔案。$\r$\n$\r$\n請以系統管理員身分重試解除安裝。"
LangString STR_UNINSTALL_STALE_COPY ${LANG_TRADCHINESE} "偵測到其他資料夾存在目前生效的 Antlane 安裝，將保留全域服務、捷徑與登錄檔，僅清除此舊資料夾檔案。"
LangString STR_SHORTCUT_UNINSTALL ${LANG_TRADCHINESE} "解除安裝 Antlane"
LangString STR_INSTALLING_SERVICE ${LANG_TRADCHINESE} "正在註冊並啟動 AntlaneService 系統服務..."
LangString STR_STOPPING_RUNNING ${LANG_TRADCHINESE} "正在停止執行中的 Antlane 程序與服務..."
LangString STR_UNINSTALLING_SERVICE ${LANG_TRADCHINESE} "正在解除核心網路鎖並移除 AntlaneService..."

; Localized Strings - Russian
LangString STR_SEC_CORE_NAME ${LANG_RUSSIAN} "Ядро Antlane и служба Windows (обязательно)"
LangString STR_SEC_CORE_DESC ${LANG_RUSSIAN} "Устанавливает приложение Antlane, фоновую службу, драйвер WinDivert, ядро mihomo и ярлыки в меню «Пуск»."
LangString STR_SEC_DESKTOP_NAME ${LANG_RUSSIAN} "Создать ярлык на рабочем столе"
LangString STR_SEC_DESKTOP_DESC ${LANG_RUSSIAN} "Размещает ярлык Antlane на рабочем столе."
LangString STR_SEC_AUTOSTART_NAME ${LANG_RUSSIAN} "Запускать при старте Windows"
LangString STR_SEC_AUTOSTART_DESC ${LANG_RUSSIAN} "Автоматически запускать Antlane в системном трее при входе в систему (служба AntlaneService уже запускается вместе с Windows)."
LangString STR_SEC_PATH_NAME ${LANG_RUSSIAN} "Добавить Antlane в системную переменную PATH"
LangString STR_SEC_PATH_DESC ${LANG_RUSSIAN} "Добавляет папку установки Antlane в системную переменную PATH, чтобы можно было запускать 'antlane run <команда>' из любого терминала."
LangString STR_FINISH_LAUNCH ${LANG_RUSSIAN} "Запустить Antlane сейчас"
LangString STR_ERR_X64_ONLY ${LANG_RUSSIAN} "Antlane требуется 64-разрядная версия Windows x64 (AMD64). 32-разрядные системы и Windows ARM64 не поддерживаются."
LangString STR_INSTALL_SERVICE_WARN ${LANG_RUSSIAN} "Файлы Antlane установлены, но не удалось зарегистрировать или запустить службу AntlaneService (возможно, действие заблокировано антивирусом).$\r$\n$\r$\nВы можете открыть Antlane и повторить установку службы Windows в разделе «Настройки»."
LangString STR_INSTALL_SERVICE_UNSAFE_DIR ${LANG_RUSSIAN} "Файлы Antlane установлены, но служба AntlaneService (LocalSystem) НЕ зарегистрирована, так как папка установки или её родительский каталог доступны для записи обычным пользователям.$\r$\n$\r$\nДля безопасного включения службы переустановите Antlane в защищённый каталог, например C:\Program Files\Antlane."
LangString STR_INSTALL_SERVICE_UNSAFE_START ${LANG_RUSSIAN} "Файлы Antlane установлены, но запуск AntlaneService отклонён, так как зарегистрированный путь запуска службы небезопасен или неоднозначен (автозапуск отключён).$\r$\n$\r$\nПроверьте и удалите существующую регистрацию службы ('sc.exe stop AntlaneService' и 'sc.exe delete AntlaneService') в терминале от имени администратора, затем повторите установку."
LangString STR_INSTALL_ABORT_UNSAFE_DIR ${LANG_RUSSIAN} "Установка прервана ДО записи файлов, так как выбранная папка или родительский каталог доступны для записи обычным пользователям, содержат символическую ссылку/точку соединения или не могут быть защищены.$\r$\n$\r$\nВыберите защищённый каталог, например C:\Program Files\Antlane."
LangString STR_INSTALL_SERVICE_DISABLE_FAILED ${LANG_RUSSIAN} "Выбранная папка или существующий каталог AntlaneService небезопасны, при этом не удалось отключить существующую службу AntlaneService (LocalSystem).$\r$\n$\r$\nВыполните 'sc.exe stop AntlaneService' и 'sc.exe delete AntlaneService' в терминале от имени администратора, затем переустановите Antlane в C:\Program Files\Antlane."
LangString STR_ERR_DRIVE_ROOT_INSTDIR ${LANG_RUSSIAN} "Установка Antlane напрямую в корень диска (например, C:\ или D:\) не поддерживается. Выберите отдельную папку, например C:\Program Files\Antlane."
LangString STR_ERR_REPARSE_INSTDIR ${LANG_RUSSIAN} "Выбранная папка установки является символической ссылкой или точкой соединения, что запрещено по соображениям безопасности. Выберите реальный локальный каталог."
LangString STR_INSTALL_FILES_FAILED ${LANG_RUSSIAN} "Не удалось записать один или несколько файлов Antlane в папку установки (файл может быть заблокирован запущенным процессом или антивирусом).$\r$\n$\r$\nУстановка прервана. Закройте все запущенные процессы Antlane и повторите попытку."
LangString STR_INSTALL_PREFLIGHT_FAILED ${LANG_RUSSIAN} "Не удалось запустить программу проверки установки Antlane (возможно, запуск заблокирован антивирусом или отсутствуют системные компоненты).$\r$\n$\r$\nУстановка прервана до изменения файлов. Проверьте код выхода в журнале установки, при необходимости добавьте Antlane в исключения антивируса и повторите попытку."
LangString STR_UPDATE_IN_PROGRESS ${LANG_RUSSIAN} "Сейчас выполняется другая установка, удаление или обновление Antlane. Чтобы избежать конфликтов или повреждения файлов, дождитесь завершения и повторите попытку."
LangString STR_PROC_CHECK_FAILED ${LANG_RUSSIAN} "Не удалось проверить, запущен ли процесс обновления или целевой процесс Antlane (сбой или тайм-аут проверки процессов Windows).$\r$\n$\r$\nОперация прервана во избежание повреждения активных файлов. Закройте Antlane и повторите от имени администратора."
LangString STR_GUI_STILL_RUNNING ${LANG_RUSSIAN} "Интерфейс Antlane (antlane.exe) в этой папке всё ещё запущен, и его не удалось закрыть.$\r$\n$\r$\nУдаление прервано, чтобы деинсталлятор и запись в приложениях Windows остались доступны. Закройте Antlane вручную и повторите попытку."
LangString STR_SERVICE_STILL_RUNNING ${LANG_RUSSIAN} "Фоновая служба Antlane (antlane-service.exe) всё ещё работает, и её не удалось остановить.$\r$\n$\r$\nОперация прервана, существующие файлы и записи удаления сохранены. Повторите от имени администратора или перезагрузите Windows."
LangString STR_WINDIVERT_BUSY ${LANG_RUSSIAN} "Драйвер ядра WinDivert всё ещё используется другим процессом, и его не удалось выгрузить.$\r$\n$\r$\nУстановка прервана до изменения файлов. Закройте сетевые/VPN/прокси-программы, использующие WinDivert (или перезагрузите Windows), и повторите."
LangString STR_WEBVIEW2_MISSING ${LANG_RUSSIAN} "Среда выполнения Microsoft Edge WebView2 Runtime не обнаружена в системе. Она необходима Antlane для отображения интерфейса.$\r$\n$\r$\nОткрыть страницу загрузки Microsoft WebView2 сейчас?"
LangString STR_UNINSTALL_REMOVE_DATA ${LANG_RUSSIAN} "Удалить также все настройки, профили, логи и кэш интерфейса Antlane?$\r$\n$\r$\nВыберите «Нет», чтобы сохранить настройки для будущей переустановки."
LangString STR_UNINSTALL_UNLOCK_FAILED ${LANG_RUSSIAN} "Не удалось остановить AntlaneService или очистить постоянные правила Kill Switch. Удаление прервано, чтобы antlane-service.exe и деинсталлятор остались доступны.$\r$\n$\r$\nПовторите удаление или выполните 'antlane-service.exe unlock-all' от имени администратора."
LangString STR_UNINSTALL_SERVICE_EXE_MISSING ${LANG_RUSSIAN} "Файл antlane-service.exe не найден в папке установки, поэтому постоянные правила Kill Switch (WFP) нельзя проверить автоматически.$\r$\n$\r$\nВыберите «Нет», чтобы прервать удаление (рекомендуется, если Kill Switch был включён; сначала скачайте портативную версию и выполните 'antlane-service.exe unlock-all' от имени администратора). Выберите «Да», только если уверены, что Kill Switch отключён."
LangString STR_UNINSTALL_SERVICE_STILL_BOUND ${LANG_RUSSIAN} "В приложениях Windows зарегистрирована другая копия Antlane, но служба AntlaneService всё ещё запущена из этой папки.$\r$\n$\r$\nУдаление прервано, чтобы не удалить файлы работающей службы. Сначала выполните восстановление или повторно запустите новый установщик Antlane."
LangString STR_UNINSTALL_SERVICE_QUERY_FAILED ${LANG_RUSSIAN} "Не удалось запросить состояние AntlaneService. Удаление прервано, чтобы не удалить файлы, которые могут использоваться активной службой.$\r$\n$\r$\nПовторите удаление от имени администратора."
LangString STR_UNINSTALL_STALE_COPY ${LANG_RUSSIAN} "Обнаружена активная установка Antlane в другой папке; глобальная служба, ярлыки и записи реестра сохраняются, очищается только эта папка."
LangString STR_SHORTCUT_UNINSTALL ${LANG_RUSSIAN} "Удалить Antlane"
LangString STR_INSTALLING_SERVICE ${LANG_RUSSIAN} "Регистрация и запуск службы AntlaneService..."
LangString STR_STOPPING_RUNNING ${LANG_RUSSIAN} "Остановка запущенных процессов и службы Antlane..."
LangString STR_UNINSTALLING_SERVICE ${LANG_RUSSIAN} "Снятие правил Kill Switch и удаление AntlaneService..."

!macro DetectAndSetUILang
  System::Call "kernel32::GetUserDefaultUILanguage() i .r0"
  IntOp $0 $0 & 0xFFFF
  ${If} $0 == 2052
  ${OrIf} $0 == 4100
    StrCpy $LANGUAGE ${LANG_SIMPCHINESE}
  ${ElseIf} $0 == 1028
  ${OrIf} $0 == 3076
  ${OrIf} $0 == 5124
    StrCpy $LANGUAGE ${LANG_TRADCHINESE}
  ${ElseIf} $0 == 1049
    StrCpy $LANGUAGE ${LANG_RUSSIAN}
  ${Else}
    StrCpy $LANGUAGE ${LANG_ENGLISH}
  ${EndIf}
!macroend

Var STR_HAYSTACK
Var STR_NEEDLE
Var STR_NLEN
Var STR_HLEN
Var STR_IDX
Var STR_SLICE
Var STR_FOUND

!macro StrContainsBody
  Pop $STR_NEEDLE
  Pop $STR_HAYSTACK
  StrLen $STR_NLEN $STR_NEEDLE
  StrLen $STR_HLEN $STR_HAYSTACK
  ${If} $STR_NLEN == 0
    StrCpy $STR_FOUND 1
  ${Else}
    IntOp $STR_HLEN $STR_HLEN - $STR_NLEN
    StrCpy $STR_IDX 0
    StrCpy $STR_FOUND 0
    ${While} $STR_IDX <= $STR_HLEN
      StrCpy $STR_SLICE $STR_HAYSTACK $STR_NLEN $STR_IDX
      ${If} $STR_SLICE == $STR_NEEDLE
        StrCpy $STR_FOUND 1
        ${Break}
      ${EndIf}
      IntOp $STR_IDX $STR_IDX + 1
    ${EndWhile}
  ${EndIf}
  Push $STR_FOUND
!macroend

; Pops needle, then haystack; pushes 1 if found (case-insensitive) else 0
Function StrContains
  !insertmacro StrContainsBody
FunctionEnd

Function un.StrContains
  !insertmacro StrContainsBody
FunctionEnd

!macro WaitServiceStopped SVC_NAME STR_CONTAINS_FN
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop "${SVC_NAME}"'
  Pop $0
  ${If} $0 == 0
  ${OrIf} $0 == 1061
    StrCpy $3 0
    ${While} $3 < 25
      nsExec::ExecToStack '"$SYSDIR\sc.exe" query "${SVC_NAME}"'
      Pop $0
      Pop $1
      ${If} $0 != 0
        ${Break}
      ${EndIf}
      Push $1
      Push "STOPPED"
      Call ${STR_CONTAINS_FN}
      Pop $2
      ${If} $2 == 1
        ${Break}
      ${EndIf}
      Push $1
      Push "RUNNING"
      Call ${STR_CONTAINS_FN}
      Pop $2
      ${If} $2 == 1
        nsExec::ExecToLog '"$SYSDIR\sc.exe" stop "${SVC_NAME}"'
        Pop $0
      ${EndIf}
      Sleep 400
      IntOp $3 $3 + 1
    ${EndWhile}
    Sleep 500
  ${EndIf}
!macroend

!macro StripTrailingSlash OUT_VAR IN_VAL
  StrCpy ${OUT_VAR} "${IN_VAL}"
  StrCpy $4 ${OUT_VAR} 1 -1
  ${If} $4 == "\"
    StrCpy ${OUT_VAR} ${OUT_VAR} -1
  ${EndIf}
!macroend

!macro WaitServiceDeleted SVC_NAME OUT_VAR
  StrCpy ${OUT_VAR} 0
  StrCpy $3 0
  ${While} $3 < 25
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query "${SVC_NAME}"'
    Pop $0
    Pop $1
    ${If} $0 == 1060
      StrCpy ${OUT_VAR} 1
      ${Break}
    ${EndIf}
    Sleep 200
    IntOp $3 $3 + 1
  ${EndWhile}
!macroend

Var MUTATION_MUTEX

!macro AcquireMutationMutex
  StrCpy $MUTATION_MUTEX 0
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Global\AntlaneFileMutationLock") p .r0 ?e'
  Pop $1
  ${If} $0 == 0
    SetErrorLevel 1
    ${IfNot} ${Silent}
      ${If} $1 == 5
        MessageBox MB_OK|MB_ICONEXCLAMATION "$(STR_UPDATE_IN_PROGRESS)"
      ${Else}
        MessageBox MB_OK|MB_ICONSTOP "$(STR_PROC_CHECK_FAILED)"
      ${EndIf}
    ${EndIf}
    Abort
  ${EndIf}
  ${If} $1 == 183
    System::Call 'kernel32::CloseHandle(p r0)'
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(STR_UPDATE_IN_PROGRESS)"
    ${EndIf}
    Abort
  ${EndIf}
  StrCpy $MUTATION_MUTEX $0
!macroend

!macro ReleaseMutationMutex
  ${If} $MUTATION_MUTEX != 0
    System::Call 'kernel32::CloseHandle(p $MUTATION_MUTEX)'
    StrCpy $MUTATION_MUTEX 0
  ${EndIf}
!macroend

!macro WriteProcHelperScript
  FileOpen $0 "$PLUGINSDIR\antlane-proc.ps1" w
  FileWrite $0 `$$ErrorActionPreference = 'SilentlyContinue'$\r$\n`
  FileWrite $0 `$$mode = $$env:ANTLANE_PROC_MODE$\r$\n`
  FileWrite $0 `$$normPath = { param($$p) if ([string]::IsNullOrWhiteSpace($$p)) { return $$null }; try { return [IO.Path]::GetFullPath($$p.Trim().Trim('"')) } catch { return $$p.Trim().Trim('"') } }$\r$\n`
  FileWrite $0 `$$targetNorm = & $$normPath $$env:ANTLANE_TARGET_EXE$\r$\n`
  FileWrite $0 `$$reUpdater = '^\s*(?:"[^"]+"|.+?\.exe|\S+)\s+"?apply-update"?(?:\s|$$)'$\r$\n`
  FileWrite $0 `$$reDaemon = '^\s*(?:"[^"]+"|.+?\.exe|\S+)(?:\s+"?(?:daemon|service)"?(?:\s|$$)|\s*$$)'$\r$\n`
  FileWrite $0 `function Get-GuiMatches($$t) {$\r$\n`
  FileWrite $0 `  $$pids = New-Object 'System.Collections.Generic.HashSet[int]'$\r$\n`
  FileWrite $0 `  $$procs = @()$\r$\n`
  FileWrite $0 `  try { $$cimList = @(Get-CimInstance Win32_Process -Filter "Name='antlane.exe'" -ErrorAction Stop) } catch { exit 43 }$\r$\n`
  FileWrite $0 `  foreach ($$cp in $$cimList) {$\r$\n`
  FileWrite $0 `    $$cNorm = & $$normPath $$cp.ExecutablePath$\r$\n`
  FileWrite $0 `    if ($$cNorm -and $$cNorm -ieq $$t) { [void]$$pids.Add([int]$$cp.ProcessId) }$\r$\n`
  FileWrite $0 `  }$\r$\n`
  FileWrite $0 `  foreach ($$gp in @(Get-Process -Name 'antlane' -ErrorAction SilentlyContinue)) {$\r$\n`
  FileWrite $0 `    $$pNorm = & $$normPath $$gp.Path$\r$\n`
  FileWrite $0 `    if ($$pNorm -and $$pNorm -ieq $$t) { [void]$$pids.Add([int]$$gp.Id); $$procs += $$gp }$\r$\n`
  FileWrite $0 `  }$\r$\n`
  FileWrite $0 `  return [pscustomobject]@{ Pids = @($$pids); Procs = $$procs }$\r$\n`
  FileWrite $0 `}$\r$\n`
  FileWrite $0 `if ($$mode -eq 'check-updater') {$\r$\n`
  FileWrite $0 `  try { $$list = @(Get-CimInstance Win32_Process -Filter "Name='antlane-service.exe'" -ErrorAction Stop) } catch { exit 43 }$\r$\n`
  FileWrite $0 `  foreach ($$cp in $$list) {$\r$\n`
  FileWrite $0 `    if ($$cp.CommandLine -and $$cp.CommandLine -imatch $$reUpdater) { exit 42 }$\r$\n`
  FileWrite $0 `  }$\r$\n`
  FileWrite $0 `  exit 0$\r$\n`
  FileWrite $0 `}$\r$\n`
  FileWrite $0 `if ($$mode -eq 'stop-gui') {$\r$\n`
  FileWrite $0 `  if (-not $$targetNorm) { exit 43 }$\r$\n`
  FileWrite $0 `  $$m = Get-GuiMatches $$targetNorm$\r$\n`
  FileWrite $0 `  if ($$m.Pids.Count -eq 0) { exit 0 }$\r$\n`
  FileWrite $0 `  foreach ($$gp in $$m.Procs) { [void]$$gp.CloseMainWindow() }$\r$\n`
  FileWrite $0 `  Start-Sleep -Milliseconds 600$\r$\n`
  FileWrite $0 `  $$m2 = Get-GuiMatches $$targetNorm$\r$\n`
  FileWrite $0 `  if ($$m2.Pids.Count -eq 0) { exit 0 }$\r$\n`
  FileWrite $0 `  foreach ($$pidVal in $$m2.Pids) { & "$$env:SystemRoot\System32\taskkill.exe" /PID $$pidVal /F /T | Out-Null }$\r$\n`
  FileWrite $0 `  for ($$i = 0; $$i -lt 10; $$i++) {$\r$\n`
  FileWrite $0 `    $$m3 = Get-GuiMatches $$targetNorm$\r$\n`
  FileWrite $0 `    if ($$m3.Pids.Count -eq 0) { exit 0 }$\r$\n`
  FileWrite $0 `    Start-Sleep -Milliseconds 200$\r$\n`
  FileWrite $0 `  }$\r$\n`
  FileWrite $0 `  $$m3 = Get-GuiMatches $$targetNorm$\r$\n`
  FileWrite $0 `  if ($$m3.Pids.Count -eq 0) { exit 0 }$\r$\n`
  FileWrite $0 `  exit 44$\r$\n`
  FileWrite $0 `}$\r$\n`
  FileWrite $0 `if ($$mode -eq 'stop-service') {$\r$\n`
  FileWrite $0 `  $$getSvcTargets = {$\r$\n`
  FileWrite $0 `    try { $$list = @(Get-CimInstance Win32_Process -Filter "Name='antlane-service.exe'" -ErrorAction Stop) } catch { exit 43 }$\r$\n`
  FileWrite $0 `    $$tPids = @()$\r$\n`
  FileWrite $0 `    foreach ($$cp in $$list) {$\r$\n`
  FileWrite $0 `      if ($$cp.CommandLine -and $$cp.CommandLine -imatch $$reUpdater) { return [pscustomobject]@{ HasUpdater = $$true; HasAny = $$true; TargetPids = @() } }$\r$\n`
  FileWrite $0 `      if ($$cp.CommandLine -and $$cp.CommandLine -imatch $$reDaemon) {$\r$\n`
  FileWrite $0 `        $$eNorm = & $$normPath $$cp.ExecutablePath$\r$\n`
  FileWrite $0 `        if ((-not $$targetNorm) -or ($$eNorm -and $$eNorm -ieq $$targetNorm)) { $$tPids += [int]$$cp.ProcessId }$\r$\n`
  FileWrite $0 `      }$\r$\n`
  FileWrite $0 `    }$\r$\n`
  FileWrite $0 `    return [pscustomobject]@{ HasUpdater = $$false; HasAny = ($$tPids.Count -gt 0); TargetPids = $$tPids }$\r$\n`
  FileWrite $0 `  }$\r$\n`
  FileWrite $0 `  for ($$i = 0; $$i -lt 15; $$i++) {$\r$\n`
  FileWrite $0 `    $$r = & $$getSvcTargets$\r$\n`
  FileWrite $0 `    if ($$r.HasUpdater) { exit 42 }$\r$\n`
  FileWrite $0 `    if (-not $$r.HasAny) { exit 0 }$\r$\n`
  FileWrite $0 `    Start-Sleep -Milliseconds 250$\r$\n`
  FileWrite $0 `  }$\r$\n`
  FileWrite $0 `  $$r = & $$getSvcTargets$\r$\n`
  FileWrite $0 `  if ($$r.HasUpdater) { exit 42 }$\r$\n`
  FileWrite $0 `  if ($$r.TargetPids.Count -gt 0) {$\r$\n`
  FileWrite $0 `    foreach ($$pidVal in $$r.TargetPids) { & "$$env:SystemRoot\System32\taskkill.exe" /PID $$pidVal /F /T | Out-Null }$\r$\n`
  FileWrite $0 `    for ($$i = 0; $$i -lt 10; $$i++) {$\r$\n`
  FileWrite $0 `      $$r2 = & $$getSvcTargets$\r$\n`
  FileWrite $0 `      if ($$r2.HasUpdater) { exit 42 }$\r$\n`
  FileWrite $0 `      if (-not $$r2.HasAny) { exit 0 }$\r$\n`
  FileWrite $0 `      Start-Sleep -Milliseconds 200$\r$\n`
  FileWrite $0 `    }$\r$\n`
  FileWrite $0 `    $$r2 = & $$getSvcTargets$\r$\n`
  FileWrite $0 `    if ($$r2.HasUpdater) { exit 42 }$\r$\n`
  FileWrite $0 `    if (-not $$r2.HasAny) { exit 0 }$\r$\n`
  FileWrite $0 `    exit 45$\r$\n`
  FileWrite $0 `  }$\r$\n`
  FileWrite $0 `  exit 0$\r$\n`
  FileWrite $0 `}$\r$\n`
  FileWrite $0 `exit 43$\r$\n`
  FileClose $0
!macroend

!macro RunProcHelper MODE TARGET_EXE TIMEOUT_MS
  StrCpy $0 "${MODE}"
  System::Call 'kernel32::SetEnvironmentVariableW(w "ANTLANE_PROC_MODE", w r0)'
  StrCpy $0 "${TARGET_EXE}"
  System::Call 'kernel32::SetEnvironmentVariableW(w "ANTLANE_TARGET_EXE", w r0)'
  nsExec::ExecToLog /TIMEOUT=${TIMEOUT_MS} '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\antlane-proc.ps1"'
  Pop $1
  System::Call 'kernel32::SetEnvironmentVariableW(w "ANTLANE_PROC_MODE", p 0)'
  System::Call 'kernel32::SetEnvironmentVariableW(w "ANTLANE_TARGET_EXE", p 0)'
  ${If} $1 == 42
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(STR_UPDATE_IN_PROGRESS)"
    ${EndIf}
    Abort
  ${ElseIf} $1 == 44
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_GUI_STILL_RUNNING)"
    ${EndIf}
    Abort
  ${ElseIf} $1 == 45
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_SERVICE_STILL_RUNNING)"
    ${EndIf}
    Abort
  ${ElseIf} $1 != 0
    DetailPrint "Error: process helper failed (mode=${MODE}, result=$1)"
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_PROC_CHECK_FAILED)"
    ${EndIf}
    Abort
  ${EndIf}
!macroend

!macro DeleteKnownStartMenuShortcuts
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall Antlane.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\卸载 Antlane.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\解除安裝 Antlane.lnk"
!macroend

!macro ExcludeInstDirPrefix PREFIX_RAW
  !insertmacro StripTrailingSlash $1 "${PREFIX_RAW}"
  ${If} $1 != ""
    StrLen $2 $1
    StrCpy $3 $R8 $2
    ${If} $3 == $1
      StrCpy $4 $R8 1 $2
      ${If} $4 == ""
      ${OrIf} $4 == "\"
        StrCpy $R3 0
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!macro AbortIfReparsePoint TARGET_PATH
  System::Call 'kernel32::GetFileAttributesW(w "${TARGET_PATH}") i .r0'
  ${If} $0 != -1
    IntOp $1 $0 & 0x400
    ${If} $1 != 0
      SetErrorLevel 1
      ${IfNot} ${Silent}
        MessageBox MB_OK|MB_ICONSTOP "$(STR_ERR_REPARSE_INSTDIR)"
      ${EndIf}
      Abort
    ${EndIf}
  ${EndIf}
!macroend

!macro ResetKnownFileAcl FILE_PATH
  ${If} ${FileExists} "${FILE_PATH}"
    nsExec::ExecToLog '"$SYSDIR\icacls.exe" "${FILE_PATH}" /reset /L /Q'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Warning: icacls /reset failed for ${FILE_PATH} (exit=$0)."
    ${EndIf}
    nsExec::ExecToLog '"$SYSDIR\icacls.exe" "${FILE_PATH}" /setowner "*S-1-5-32-544" /L /Q'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Warning: icacls /setowner failed for ${FILE_PATH} (exit=$0)."
    ${EndIf}
  ${EndIf}
!macroend

!macro AbortUnsafeDirAfterDisarmingLegacy DETAIL_MSG
  DetailPrint "${DETAIL_MSG}"
  nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" disable-unsafe-service'
  Pop $1
  SetErrorLevel 1
  ${If} $1 == 0
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_ABORT_UNSAFE_DIR)"
    ${EndIf}
  ${Else}
    DetailPrint "Error: disabling legacy unsafe AntlaneService did not complete cleanly (exit=$1)."
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_SERVICE_DISABLE_FAILED)"
    ${EndIf}
  ${EndIf}
  Abort
!macroend

!macro VerifyInstallDirStrict STAGE_DESC
  nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" verify-install-dir --target-dir "$R8" --require-exists'
  Pop $0
  ${If} $0 == 21
    DetailPrint "Error: ${STAGE_DESC} failed and disabling legacy AntlaneService failed (exit=21)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_SERVICE_DISABLE_FAILED)"
    ${EndIf}
    Abort
  ${ElseIf} $0 == 20
    DetailPrint "Error: ${STAGE_DESC} failed (exit=20); aborting installation."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_ABORT_UNSAFE_DIR)"
    ${EndIf}
    Abort
  ${ElseIf} $0 != 0
    DetailPrint "Error: ${STAGE_DESC} failed (exit=$0); aborting installation."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_PREFLIGHT_FAILED)$\r$\n$\r$\n(exit=$0)"
    ${EndIf}
    Abort
  ${EndIf}
!macroend

Section "$(STR_SEC_CORE_NAME)" SecCore
  SectionIn RO

  SetRegView 64
  SetShellVarContext all

  !insertmacro StripTrailingSlash $R8 "$INSTDIR"
  StrLen $1 $R8
  ${If} $1 <= 2
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_ERR_DRIVE_ROOT_INSTDIR)"
    ${EndIf}
    Abort
  ${EndIf}
  !insertmacro AbortIfReparsePoint "$R8"

  ; Determine whether $R8 is a dedicated custom ...\Antlane folder outside protected/user trees
  StrCpy $R3 1
  !insertmacro ExcludeInstDirPrefix "$PROGRAMFILES64"
  !insertmacro ExcludeInstDirPrefix "$WINDIR"
  ReadEnvStr $0 "USERPROFILE"
  ${If} $0 != ""
    !insertmacro ExcludeInstDirPrefix "$0"
  ${EndIf}
  ReadEnvStr $0 "SystemDrive"
  ${If} $0 != ""
    !insertmacro ExcludeInstDirPrefix "$0\Users"
  ${EndIf}
  ${If} $R3 == 1
    StrCpy $3 $R8 "" -8
    ${If} $3 != "\Antlane"
      StrCpy $R3 0
    ${EndIf}
  ${EndIf}

  !insertmacro AcquireMutationMutex

  ; Extract trusted service binary & helper script into NSIS private plugins dir before touching $INSTDIR
  InitPluginsDir
  !insertmacro AbortIfReparsePoint "$PLUGINSDIR"
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$PLUGINSDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /L /Q'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Error: failed hardening private installer directory $PLUGINSDIR (icacls exit=$0)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_FILES_FAILED)"
    ${EndIf}
    Abort
  ${EndIf}
  SetOutPath "$PLUGINSDIR"
  File "${STAGE_DIR}\antlane-service.exe"
  !insertmacro WriteProcHelperScript

  !insertmacro RunProcHelper "check-updater" "" 10000

  ; Phase A: Validate, create, harden, and strictly verify target directory BEFORE stopping
  ; existing GUI / AntlaneService / WinDivert so rejecting a bad path keeps healthy installs running.
  ${If} $R3 == 1
    nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" verify-install-dir --target-dir "$R8" --allow-unhardened-leaf'
  ${Else}
    nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" verify-install-dir --target-dir "$R8"'
  ${EndIf}
  Pop $0
  ${If} $0 == 21
    DetailPrint "Error: target directory unsafe and disabling legacy AntlaneService failed (exit=21)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_SERVICE_DISABLE_FAILED)"
    ${EndIf}
    Abort
  ${ElseIf} $0 == 20
    DetailPrint "Error: aborted before stopping existing services or writing files due to unsafe target or ancestor path (exit=20)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_ABORT_UNSAFE_DIR)"
    ${EndIf}
    Abort
  ${ElseIf} $0 != 0
    DetailPrint "Error: pre-write directory verification failed (exit=$0)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_PREFLIGHT_FAILED)$\r$\n$\r$\n(exit=$0)"
    ${EndIf}
    Abort
  ${EndIf}

  ${If} $R3 == 1
    CreateDirectory "$R8"
    !insertmacro AbortIfReparsePoint "$R8"
    nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$R8" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(OI)(CI)RX" /L /Q'
    Pop $0
    ${If} $0 != 0
      !insertmacro AbortUnsafeDirAfterDisarmingLegacy "Error: icacls ACL hardening failed for $R8 (exit=$0); aborting before stopping services."
    ${EndIf}
    nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$R8" /setowner "*S-1-5-32-544" /L /Q'
    Pop $0
    ${If} $0 != 0
      !insertmacro AbortUnsafeDirAfterDisarmingLegacy "Error: icacls /setowner failed for $R8 (exit=$0); aborting before stopping services."
    ${EndIf}
  ${Else}
    CreateDirectory "$R8"
    !insertmacro AbortIfReparsePoint "$R8"
  ${EndIf}

  !insertmacro VerifyInstallDirStrict "pre-stop strict directory verification"

  ; Phase B: Stop running Antlane components and clear stale WinDivert registration
  DetailPrint "$(STR_STOPPING_RUNNING)"
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM antlane.exe'
  Pop $0
  Sleep 600

  ; Stop AntlaneService if registered (supports migrating from portable or upgrading installed builds)
  !insertmacro WaitServiceStopped "${SERVICE_NAME}" StrContains

  ; Stop any standalone elevated daemon (from $INSTDIR or a portable directory) using trusted binary
  nsExec::ExecToLog /TIMEOUT=5000 '"$PLUGINSDIR\antlane-service.exe" stop'
  Pop $0
  !insertmacro RunProcHelper "stop-service" "" 15000

  ; Ensure WinDivert kernel driver service is stopped and cleared from SCM (avoids 1072 delete-pending
  ; races on in-place upgrades and stale ImagePath when migrating from a portable directory).
  !insertmacro WaitServiceStopped "WinDivert" StrContains
  nsExec::ExecToStack '"$SYSDIR\sc.exe" query WinDivert'
  Pop $0
  Pop $1
  ${If} $0 != 1060
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete WinDivert'
    Pop $0
    !insertmacro WaitServiceDeleted "WinDivert" $2
    ${If} $2 != 1
      DetailPrint "Error: WinDivert service did not finish deleting."
      SetErrorLevel 1
      ${IfNot} ${Silent}
        MessageBox MB_OK|MB_ICONSTOP "$(STR_WINDIVERT_BUSY)"
      ${EndIf}
      Abort
    ${EndIf}
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM antlane.exe /F /T'
  Pop $0
  Sleep 300

  ; Phase C: Re-verify hardened directory and target files right before extracting binaries
  !insertmacro VerifyInstallDirStrict "pre-extraction strict directory verification"

  ClearErrors
  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\antlane.exe"
  File "${STAGE_DIR}\antlane.com"
  File "${STAGE_DIR}\antlane-service.exe"
  File "${STAGE_DIR}\WinDivert.dll"
  File "${STAGE_DIR}\WinDivert64.sys"
  File "${STAGE_DIR}\mihomo.exe"
  File "${STAGE_DIR}\geoip.metadb"
  File "${STAGE_DIR}\geoip.dat"
  File "${STAGE_DIR}\geosite.dat"
  File "${STAGE_DIR}\LICENSE"
  File "${STAGE_DIR}\README.md"
  File "${STAGE_DIR}\README.zh-TW.md"
  File "${STAGE_DIR}\README.en.md"
  File "${STAGE_DIR}\README.ru.md"

  WriteUninstaller "$INSTDIR\uninstall.exe"
  ${If} ${Errors}
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_FILES_FAILED)"
    ${EndIf}
    Abort
  ${EndIf}

  ; Reset inherited ACL and owner ONLY on the directory and known Antlane binaries
  ${If} $R3 == 1
    nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$R8" /setowner "*S-1-5-32-544" /L /Q'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Warning: icacls /setowner failed for $R8 after extraction (exit=$0)."
    ${EndIf}
    !insertmacro ResetKnownFileAcl "$R8\antlane.exe"
    !insertmacro ResetKnownFileAcl "$R8\antlane.com"
    !insertmacro ResetKnownFileAcl "$R8\antlane-service.exe"
    !insertmacro ResetKnownFileAcl "$R8\WinDivert.dll"
    !insertmacro ResetKnownFileAcl "$R8\WinDivert64.sys"
    !insertmacro ResetKnownFileAcl "$R8\mihomo.exe"
    !insertmacro ResetKnownFileAcl "$R8\geoip.metadb"
    !insertmacro ResetKnownFileAcl "$R8\geoip.dat"
    !insertmacro ResetKnownFileAcl "$R8\geosite.dat"
    !insertmacro ResetKnownFileAcl "$R8\uninstall.exe"
  ${EndIf}

  DetailPrint "$(STR_INSTALLING_SERVICE)"
  ; Validate target path and binaries using the trusted helper inside private $PLUGINSDIR before
  ; running or registering anything inside $INSTDIR.
  nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" install-service --target-exe "$R8\antlane-service.exe"'
  Pop $0
  ${If} $0 == 21
  ${OrIf} $0 == 23
    DetailPrint "Error: unsafe service path and failed disabling existing AntlaneService (exit=$0)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_INSTALL_SERVICE_DISABLE_FAILED)"
    ${EndIf}
  ${ElseIf} $0 == 20
    DetailPrint "Warning: antlane-service.exe refused service registration due to unsafe installation path (exit=$0)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(STR_INSTALL_SERVICE_UNSAFE_DIR)"
    ${EndIf}
  ${ElseIf} $0 == 22
    DetailPrint "Warning: antlane-service.exe refused service startup due to unsafe or ambiguous registered path (exit=$0)."
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(STR_INSTALL_SERVICE_UNSAFE_START)"
    ${EndIf}
  ${ElseIf} $0 != 0
    DetailPrint "Error: antlane-service.exe install-service exited with code $0"
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(STR_INSTALL_SERVICE_WARN)"
    ${EndIf}
  ${EndIf}

  ; Start Menu shortcuts (clear only installer-created shortcuts across locales to preserve custom user links)
  !insertmacro DeleteKnownStartMenuShortcuts
  CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
  CreateShortcut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk" "$INSTDIR\antlane.exe"
  CreateShortcut "$SMPROGRAMS\${PRODUCT_NAME}\$(STR_SHORTCUT_UNINSTALL).lnk" "$INSTDIR\uninstall.exe"

  ; Windows Add/Remove Programs registration
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "URLInfoAbout" "${PRODUCT_WEBSITE}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayIcon" "$INSTDIR\antlane.exe,0"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "EstimatedSize" $0
  WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoRepair" 1
SectionEnd

Section "$(STR_SEC_DESKTOP_NAME)" SecDesktop
  SetOutPath "$INSTDIR"
  CreateShortcut "$DESKTOP\${PRODUCT_NAME}.lnk" "$INSTDIR\antlane.exe"
SectionEnd

Section /o "$(STR_SEC_AUTOSTART_NAME)" SecAutostart
  WriteRegStr HKCU "${AUTOSTART_REG_KEY}" "${PRODUCT_NAME}" '"$INSTDIR\antlane.exe" --autostart'
SectionEnd

Section "$(STR_SEC_PATH_NAME)" SecAddToPath
  nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" manage-path --add "$R8"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Warning: failed adding $R8 to system PATH (exit=$0)."
  ${Else}
    WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "AddToPath" 1
  ${EndIf}
SectionEnd

Section -Post
  SectionGetFlags ${SecAutostart} $0
  IntOp $0 $0 & ${SF_SELECTED}
  ${If} $0 == 0
    ReadRegStr $1 HKCU "${AUTOSTART_REG_KEY}" "${PRODUCT_NAME}"
    ${If} $1 != ""
      Push $1
      Push "\antlane.exe"
      Call StrContains
      Pop $2
      ${If} $2 == 1
        DeleteRegValue HKCU "${AUTOSTART_REG_KEY}" "${PRODUCT_NAME}"
      ${EndIf}
    ${EndIf}
  ${EndIf}
  SectionGetFlags ${SecAddToPath} $0
  IntOp $0 $0 & ${SF_SELECTED}
  ${If} $0 == 0
    nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" manage-path --remove "$R8"'
    Pop $0
    WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "AddToPath" 0
  ${EndIf}
  !insertmacro ReleaseMutationMutex
SectionEnd

Function .onInstFailed
  !insertmacro ReleaseMutationMutex
FunctionEnd

Function .onInit
  !insertmacro DetectAndSetUILang

  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_OK|MB_ICONSTOP "$(STR_ERR_X64_ONLY)"
    Abort
  ${EndIf}

  SetRegView 64
  SetShellVarContext all

  ; Preserve previous InstallLocation when upgrading unless /D= overrode $INSTDIR
  ${If} $INSTDIR == "$PROGRAMFILES64\${PRODUCT_NAME}"
    ReadRegStr $0 HKLM "${UNINSTALL_REG_KEY}" "InstallLocation"
    ${If} $0 != ""
      StrCpy $INSTDIR $0
    ${EndIf}
  ${EndIf}

  ; Preserve GUI autostart selection when upgrading an already-configured machine (installed or portable)
  ReadRegStr $0 HKCU "${AUTOSTART_REG_KEY}" "${PRODUCT_NAME}"
  ${If} $0 != ""
    Push $0
    Push "\antlane.exe"
    Call StrContains
    Pop $2
    ${If} $2 == 1
      !insertmacro SelectSection ${SecAutostart}
    ${EndIf}
  ${EndIf}

  ; Preserve previous system PATH selection when upgrading an installation that recorded it
  ClearErrors
  ReadRegDWORD $0 HKLM "${UNINSTALL_REG_KEY}" "AddToPath"
  ${IfNot} ${Errors}
    ${If} $0 == 0
      !insertmacro UnselectSection ${SecAddToPath}
    ${Else}
      !insertmacro SelectSection ${SecAddToPath}
    ${EndIf}
  ${EndIf}

  ; Check Microsoft Edge WebView2 Runtime presence (64-bit / WOW6432Node / per-user)
  ${IfNot} ${Silent}
    StrCpy $1 ""
    ReadRegStr $1 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
    ${If} $1 == ""
    ${OrIf} $1 == "0.0.0.0"
      ReadRegStr $1 HKLM "SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
    ${EndIf}
    ${If} $1 == ""
    ${OrIf} $1 == "0.0.0.0"
      ReadRegStr $1 HKCU "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
    ${EndIf}
    ${If} $1 == ""
    ${OrIf} $1 == "0.0.0.0"
      MessageBox MB_YESNO|MB_ICONINFORMATION "$(STR_WEBVIEW2_MISSING)" IDYES open_webview2 IDNO skip_webview2
      open_webview2:
        ExecShell "open" "https://developer.microsoft.com/en-us/microsoft-edge/webview2/"
      skip_webview2:
    ${EndIf}
  ${EndIf}
FunctionEnd

Function un.onInit
  !insertmacro DetectAndSetUILang
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function un.onUninstFailed
  !insertmacro ReleaseMutationMutex
FunctionEnd

Function LaunchAntlaneNonElevated
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\antlane.exe"'
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "$(STR_SEC_CORE_DESC)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "$(STR_SEC_DESKTOP_DESC)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAutostart} "$(STR_SEC_AUTOSTART_DESC)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAddToPath} "$(STR_SEC_PATH_DESC)"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

!macro DeleteManagedFileWithBackups FILE_NAME
  Delete "$INSTDIR\${FILE_NAME}"
  Delete "$INSTDIR\${FILE_NAME}.bak"
  Delete "$INSTDIR\${FILE_NAME}.upd-*.bak"
  Delete "$INSTDIR\${FILE_NAME}.upd-*.bak.KEEP"
!macroend

!macro DeleteInstalledFiles
  SetOutPath "$TEMP"
  !insertmacro DeleteManagedFileWithBackups "antlane.exe"
  !insertmacro DeleteManagedFileWithBackups "antlane.com"
  !insertmacro DeleteManagedFileWithBackups "antlane-service.exe"
  !insertmacro DeleteManagedFileWithBackups "WinDivert.dll"
  !insertmacro DeleteManagedFileWithBackups "WinDivert64.sys"
  !insertmacro DeleteManagedFileWithBackups "mihomo.exe"
  !insertmacro DeleteManagedFileWithBackups "geoip.metadb"
  !insertmacro DeleteManagedFileWithBackups "geoip.dat"
  !insertmacro DeleteManagedFileWithBackups "geosite.dat"
  !insertmacro DeleteManagedFileWithBackups "country.mmdb"
  !insertmacro DeleteManagedFileWithBackups "LICENSE"
  !insertmacro DeleteManagedFileWithBackups "README.md"
  !insertmacro DeleteManagedFileWithBackups "README.zh-TW.md"
  !insertmacro DeleteManagedFileWithBackups "README.en.md"
  !insertmacro DeleteManagedFileWithBackups "README.ru.md"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$INSTDIR\.antlane-upd-*.lock"
  RMDir "$INSTDIR"
!macroend

!macro RemoveAutostartIfOwned DIR_NO_SLASH
  ReadRegStr $0 HKCU "${AUTOSTART_REG_KEY}" "${PRODUCT_NAME}"
  ${If} $0 != ""
    Push $0
    Push "${DIR_NO_SLASH}\antlane.exe"
    Call un.StrContains
    Pop $1
    ${If} $1 == 1
      DeleteRegValue HKCU "${AUTOSTART_REG_KEY}" "${PRODUCT_NAME}"
    ${EndIf}
  ${EndIf}
!macroend

!macro DeleteServiceAndVerify SERVICE_TO_DEL
  !insertmacro WaitServiceStopped "${SERVICE_TO_DEL}" un.StrContains
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete "${SERVICE_TO_DEL}"'
  Pop $0
  ${If} $0 != 0
  ${AndIf} $0 != 1060
  ${AndIf} $0 != 1072
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_UNINSTALL_UNLOCK_FAILED)"
    ${EndIf}
    Abort
  ${EndIf}
!macroend

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all

  !insertmacro AcquireMutationMutex

  InitPluginsDir
  !insertmacro WriteProcHelperScript

  !insertmacro StripTrailingSlash $R8 "$INSTDIR"
  StrCpy $R9 1
  StrCpy $R5 0
  StrCpy $R6 0

  ; 1) Check HKLM Uninstall InstallLocation ownership independently
  ReadRegStr $0 HKLM "${UNINSTALL_REG_KEY}" "InstallLocation"
  ${If} $0 != ""
    !insertmacro StripTrailingSlash $R7 "$0"
    ${If} $R7 != $R8
      StrCpy $R9 0
    ${EndIf}
  ${EndIf}

  ; 2) Check AntlaneService executable ownership independently (only 1060 means service does not exist)
  nsExec::ExecToStack '"$SYSDIR\sc.exe" qc "${SERVICE_NAME}"'
  Pop $0
  Pop $1
  ${If} $0 == 0
    StrCpy $R5 1
    Push $1
    Push "$R8\antlane-service.exe"
    Call un.StrContains
    Pop $2
    ${If} $2 == 1
      StrCpy $R6 1
    ${EndIf}
  ${ElseIf} $0 != 1060
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_UNINSTALL_SERVICE_QUERY_FAILED)"
    ${EndIf}
    Abort
  ${EndIf}

  ; Guard: registry points elsewhere (e.g. failed migration), yet AntlaneService still runs from $R8
  ${If} $R9 == 0
  ${AndIf} $R6 == 1
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONSTOP "$(STR_UNINSTALL_SERVICE_STILL_BOUND)"
    ${EndIf}
    Abort
  ${EndIf}

  !insertmacro RunProcHelper "check-updater" "" 10000

  ${If} $R9 == 1
    DetailPrint "$(STR_STOPPING_RUNNING)"
    !insertmacro RunProcHelper "stop-gui" "$R8\antlane.exe" 10000

    ${If} $R5 == 0
    ${OrIf} $R6 == 1
      DetailPrint "$(STR_UNINSTALLING_SERVICE)"
      StrCpy $R4 0
      ${If} ${FileExists} "$R8\antlane-service.exe"
        nsExec::ExecToLog '"$R8\antlane-service.exe" uninstall-service'
        Pop $0
        ${If} $0 == 0
          StrCpy $R4 1
        ${Else}
          nsExec::ExecToLog '"$R8\antlane-service.exe" unlock-all'
          Pop $0
          ${If} $0 != 0
            SetErrorLevel 1
            ${IfNot} ${Silent}
              MessageBox MB_OK|MB_ICONSTOP "$(STR_UNINSTALL_UNLOCK_FAILED)"
            ${EndIf}
            Abort
          ${EndIf}
          !insertmacro DeleteServiceAndVerify "${SERVICE_NAME}"
        ${EndIf}
        nsExec::ExecToLog /TIMEOUT=5000 '"$R8\antlane-service.exe" stop'
        Pop $0
        !insertmacro RunProcHelper "stop-service" "$R8\antlane-service.exe" 15000
      ${Else}
        ${If} ${Silent}
          SetErrorLevel 1
          Abort
        ${Else}
          MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "$(STR_UNINSTALL_SERVICE_EXE_MISSING)" IDYES continue_missing_svc IDNO abort_missing_svc
          abort_missing_svc:
            SetErrorLevel 1
            Abort
          continue_missing_svc:
        ${EndIf}
        !insertmacro DeleteServiceAndVerify "${SERVICE_NAME}"
      ${EndIf}
      ; Fallback cleanup of Windows Defender Firewall relay rule when uninstall-service did not run/succeed
      ${If} $R4 == 0
        nsExec::ExecToStack /TIMEOUT=5000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="${FIREWALL_RULE_NAME}"'
        Pop $0
        Pop $1
        nsExec::ExecToStack /TIMEOUT=5000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="${WSL_MIXED_TCP_FIREWALL_RULE_NAME}"'
        Pop $0
        Pop $1
        nsExec::ExecToStack /TIMEOUT=5000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="${WSL_MIXED_UDP_FIREWALL_RULE_NAME}"'
        Pop $0
        Pop $1
        nsExec::ExecToStack /TIMEOUT=5000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="${CUSTOM_LISTENERS_LAN_TCP_FIREWALL_RULE_NAME}"'
        Pop $0
        Pop $1
        nsExec::ExecToStack /TIMEOUT=5000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="${CUSTOM_LISTENERS_LAN_UDP_FIREWALL_RULE_NAME}"'
        Pop $0
        Pop $1
      ${EndIf}
      Sleep 500

      ; Stop WinDivert driver so WinDivert64.sys can be deleted, and delete service only if owned by $R8
      !insertmacro WaitServiceStopped "WinDivert" un.StrContains
      nsExec::ExecToStack '"$SYSDIR\sc.exe" qc WinDivert'
      Pop $0
      Pop $1
      ${If} $0 == 0
        Push $1
        Push "$R8\WinDivert64.sys"
        Call un.StrContains
        Pop $2
        ${If} $2 == 1
          nsExec::ExecToLog '"$SYSDIR\sc.exe" delete WinDivert'
          Pop $0
          !insertmacro WaitServiceDeleted "WinDivert" $2
          ${If} $2 != 1
            DetailPrint "Warning: WinDivert service is still marked for deletion."
          ${EndIf}
        ${EndIf}
      ${EndIf}
    ${EndIf}

    !insertmacro RemoveAutostartIfOwned "$R8"

    ; Remove only known installer-created Start Menu shortcuts (and empty folder) + Desktop shortcut
    !insertmacro DeleteKnownStartMenuShortcuts
    RMDir "$SMPROGRAMS\${PRODUCT_NAME}"
    Delete "$DESKTOP\${PRODUCT_NAME}.lnk"

    ${If} ${FileExists} "$R8\antlane-service.exe"
      nsExec::ExecToLog '"$R8\antlane-service.exe" manage-path --remove "$R8"'
      Pop $0
    ${EndIf}

    !insertmacro DeleteInstalledFiles
    DeleteRegKey HKLM "${UNINSTALL_REG_KEY}"

    ; Optionally remove shared user data only if no other folder's active service is using it
    ${If} $R5 == 0
    ${OrIf} $R6 == 1
      ${IfNot} ${Silent}
        MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(STR_UNINSTALL_REMOVE_DATA)" IDYES remove_user_data IDNO keep_user_data
        remove_user_data:
          ReadEnvStr $0 "ProgramData"
          ${If} $0 != ""
            RMDir /r "$0\Antlane"
          ${EndIf}
          SetShellVarContext current
          ${If} $LOCALAPPDATA != ""
            RMDir /r "$LOCALAPPDATA\com.antlane.app"
            RMDir /r "$LOCALAPPDATA\Antlane"
          ${EndIf}
          SetShellVarContext all
        keep_user_data:
      ${EndIf}
    ${EndIf}
  ${Else}
    ; Superseded / stale installation: keep active service, shortcuts, registry, and user data untouched
    DetailPrint "$(STR_UNINSTALL_STALE_COPY)"
    !insertmacro RunProcHelper "stop-gui" "$R8\antlane.exe" 10000
    !insertmacro RemoveAutostartIfOwned "$R8"
    ${If} ${FileExists} "$R8\antlane-service.exe"
      nsExec::ExecToLog '"$R8\antlane-service.exe" manage-path --remove "$R8"'
      Pop $0
    ${EndIf}

    !insertmacro DeleteInstalledFiles
  ${EndIf}
  !insertmacro ReleaseMutationMutex
SectionEnd
