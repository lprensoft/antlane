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
LangString STR_SEC_AUTOSTART_NAME ${LANG_ENGLISH} "Launch GUI at Windows Startup"
LangString STR_SEC_AUTOSTART_DESC ${LANG_ENGLISH} "Automatically starts the Antlane tray UI when you sign in (AntlaneService already starts with Windows)."
LangString STR_FINISH_LAUNCH ${LANG_ENGLISH} "Launch Antlane now"
LangString STR_ERR_X64_ONLY ${LANG_ENGLISH} "Antlane requires a native 64-bit x64 (AMD64) version of Windows. 32-bit and ARM64 Windows are not supported."
LangString STR_INSTALL_SERVICE_WARN ${LANG_ENGLISH} "Antlane files were installed, but registering or starting AntlaneService failed (it may have been blocked by security software).$\r$\n$\r$\nYou can open Antlane and retry installing the Windows Service from Settings."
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
LangString STR_SEC_AUTOSTART_NAME ${LANG_SIMPCHINESE} "开机自动启动托盘界面"
LangString STR_SEC_AUTOSTART_DESC ${LANG_SIMPCHINESE} "登录 Windows 时自动静默启动托盘界面（后台服务本身已随系统开机自启）。"
LangString STR_FINISH_LAUNCH ${LANG_SIMPCHINESE} "立即启动 Antlane"
LangString STR_ERR_X64_ONLY ${LANG_SIMPCHINESE} "Antlane 仅支持原生 64 位 x64（AMD64）Windows 系统，不支持 32 位或 ARM64 系统。"
LangString STR_INSTALL_SERVICE_WARN ${LANG_SIMPCHINESE} "Antlane 文件已安装完成，但注册或启动 AntlaneService 系统服务失败（可能被安全软件拦截）。$\r$\n$\r$\n您可以启动 Antlane 后，在「设置」中重试安装系统服务。"
LangString STR_WEBVIEW2_MISSING ${LANG_SIMPCHINESE} "未在当前系统中检测到 Microsoft Edge WebView2 Runtime，Antlane 需要该运行时来显示界面。$\r$\n$\r$\n是否立即打开微软官方 WebView2 下载页面？"
LangString STR_UNINSTALL_REMOVE_DATA ${LANG_SIMPCHINESE} "是否同时删除所有 Antlane 配置、订阅、日志和界面缓存？$\r$\n$\r$\n选择“否”将保留您的配置以便日后重新安装时继续使用。"
LangString STR_UNINSTALL_UNLOCK_FAILED ${LANG_SIMPCHINESE} "移除 AntlaneService 或清理持久化断网锁失败，已中止卸载并保留 antlane-service.exe 与卸载程序以防断网锁残留。$\r$\n$\r$\n请重试卸载，或以管理员身份运行 'antlane-service.exe unlock-all'。"
LangString STR_UNINSTALL_SERVICE_EXE_MISSING ${LANG_SIMPCHINESE} "安装目录中缺少 antlane-service.exe，无法自动检查并清理持久化断网锁（WFP 规则）。$\r$\n$\r$\n选择“否”将中止卸载并保留卸载入口（推荐：若曾开启持久化断网锁，请先下载便携版以管理员身份运行 'antlane-service.exe unlock-all'）；仅在确认未开启断网锁时选择“是”继续清理。"
LangString STR_UNINSTALL_SERVICE_STILL_BOUND ${LANG_SIMPCHINESE} "检测到 Windows 已登记另一目录的 Antlane 安装，但 AntlaneService 服务当前仍指向本目录。$\r$\n$\r$\n已中止卸载以避免误删服务正在使用的文件，请先重新运行新版安装程序修复服务路径。"
LangString STR_UNINSTALL_SERVICE_QUERY_FAILED ${LANG_SIMPCHINESE} "无法查询 AntlaneService 服务归属状态，已中止卸载以避免误删仍在运行服务所依赖的文件。$\r$\n$\r$\n请以管理员身份重试卸载。"
LangString STR_UNINSTALL_STALE_COPY ${LANG_SIMPCHINESE} "检测到另一目录存在当前生效的 Antlane 安装，将保留全局服务、快捷方式与注册表，仅清理当前旧目录文件。"
LangString STR_SHORTCUT_UNINSTALL ${LANG_SIMPCHINESE} "卸载 Antlane"
LangString STR_INSTALLING_SERVICE ${LANG_SIMPCHINESE} "正在注册并启动 AntlaneService 系统服务..."
LangString STR_STOPPING_RUNNING ${LANG_SIMPCHINESE} "正在停止运行中的 Antlane 进程与服务..."
LangString STR_UNINSTALLING_SERVICE ${LANG_SIMPCHINESE} "正在解除内核断网锁并卸载 AntlaneService..."

; Localized Strings - Traditional Chinese
LangString STR_SEC_CORE_NAME ${LANG_TRADCHINESE} "Antlane 核心程式與系統服務（必選）"
LangString STR_SEC_CORE_DESC ${LANG_TRADCHINESE} "安裝 Antlane 主程式、背景服務、WinDivert 驅動程式、mihomo 核心及開始功能表捷徑。"
LangString STR_SEC_DESKTOP_NAME ${LANG_TRADCHINESE} "建立桌面捷徑"
LangString STR_SEC_DESKTOP_DESC ${LANG_TRADCHINESE} "在桌面建立 Antlane 捷徑。"
LangString STR_SEC_AUTOSTART_NAME ${LANG_TRADCHINESE} "開機自動啟動系統匣介面"
LangString STR_SEC_AUTOSTART_DESC ${LANG_TRADCHINESE} "登入 Windows 時自動靜默啟動系統匣介面（背景服務本身已隨系統開機自動啟動）。"
LangString STR_FINISH_LAUNCH ${LANG_TRADCHINESE} "立即啟動 Antlane"
LangString STR_ERR_X64_ONLY ${LANG_TRADCHINESE} "Antlane 僅支援原生 64 位元 x64（AMD64）Windows 系統，不支援 32 位元或 ARM64 系統。"
LangString STR_INSTALL_SERVICE_WARN ${LANG_TRADCHINESE} "Antlane 檔案已安裝完成，但註冊或啟動 AntlaneService 系統服務失敗（可能遭安全軟體攔截）。$\r$\n$\r$\n您可開啟 Antlane 後於「設定」中重試安裝系統服務。"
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

Section "$(STR_SEC_CORE_NAME)" SecCore
  SectionIn RO

  SetRegView 64
  SetShellVarContext all

  ; Extract trusted service binary into NSIS private plugins dir before touching $INSTDIR
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${STAGE_DIR}\antlane-service.exe"

  DetailPrint "$(STR_STOPPING_RUNNING)"
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM antlane.exe'
  Pop $0
  Sleep 600

  ; Stop AntlaneService if registered (supports migrating from portable or upgrading installed builds)
  !insertmacro WaitServiceStopped "${SERVICE_NAME}" StrContains

  ; Stop any standalone elevated daemon (from $INSTDIR or a portable directory) using trusted binary
  nsExec::ExecToLog '"$PLUGINSDIR\antlane-service.exe" stop'
  Pop $0
  ${If} $0 == 0
    Sleep 1200
  ${EndIf}

  ; Ensure WinDivert kernel driver service is stopped so WinDivert64.sys can be replaced cleanly,
  ; and delete stale WinDivert registration if its ImagePath points to another directory (e.g. portable build).
  !insertmacro WaitServiceStopped "WinDivert" StrContains
  !insertmacro StripTrailingSlash $R0 "$INSTDIR"
  StrCpy $4 0
  nsExec::ExecToStack '"$SYSDIR\sc.exe" qc WinDivert'
  Pop $0
  Pop $1
  ${If} $0 == 0
    Push $1
    Push "$R0\WinDivert64.sys"
    Call StrContains
    Pop $2
    ${If} $2 == 0
      nsExec::ExecToLog '"$SYSDIR\sc.exe" delete WinDivert'
      Pop $0
      StrCpy $4 1
    ${EndIf}
  ${ElseIf} $0 == 1072
    StrCpy $4 1
  ${EndIf}
  ${If} $4 == 1
    StrCpy $3 0
    ${While} $3 < 15
      nsExec::ExecToStack '"$SYSDIR\sc.exe" query WinDivert'
      Pop $0
      Pop $1
      ${If} $0 == 1060
        ${Break}
      ${EndIf}
      Sleep 200
      IntOp $3 $3 + 1
    ${EndWhile}
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM antlane.exe /F /T'
  Pop $0
  Sleep 300

  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\antlane.exe"
  File "${STAGE_DIR}\antlane-service.exe"
  File "${STAGE_DIR}\WinDivert.dll"
  File "${STAGE_DIR}\WinDivert64.sys"
  File "${STAGE_DIR}\mihomo.exe"
  File "${STAGE_DIR}\geoip.metadb"
  File "${STAGE_DIR}\LICENSE"
  File "${STAGE_DIR}\README.md"
  File "${STAGE_DIR}\README.zh-TW.md"
  File "${STAGE_DIR}\README.en.md"

  WriteUninstaller "$INSTDIR\uninstall.exe"

  DetailPrint "$(STR_INSTALLING_SERVICE)"
  nsExec::ExecToLog '"$INSTDIR\antlane-service.exe" install-service'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Error: antlane-service.exe install-service exited with code $0"
    SetErrorLevel 1
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(STR_INSTALL_SERVICE_WARN)"
    ${EndIf}
  ${EndIf}

  ; Start Menu shortcuts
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
SectionEnd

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

Function LaunchAntlaneNonElevated
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\antlane.exe"'
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "$(STR_SEC_CORE_DESC)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "$(STR_SEC_DESKTOP_DESC)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAutostart} "$(STR_SEC_AUTOSTART_DESC)"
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

  ${If} $R9 == 1
    ${If} $R5 == 0
    ${OrIf} $R6 == 1
      DetailPrint "$(STR_STOPPING_RUNNING)"
      nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM antlane.exe'
      Pop $0
      Sleep 600
      nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM antlane.exe /F /T'
      Pop $0

      DetailPrint "$(STR_UNINSTALLING_SERVICE)"
      ${If} ${FileExists} "$R8\antlane-service.exe"
        nsExec::ExecToLog '"$R8\antlane-service.exe" uninstall-service'
        Pop $0
        ${If} $0 != 0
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
        ${EndIf}
      ${EndIf}
    ${EndIf}

    !insertmacro RemoveAutostartIfOwned "$R8"

    ; Remove Start Menu folder (independent of UI language) and Desktop shortcut
    RMDir /r "$SMPROGRAMS\${PRODUCT_NAME}"
    Delete "$DESKTOP\${PRODUCT_NAME}.lnk"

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
    !insertmacro RemoveAutostartIfOwned "$R8"
    !insertmacro DeleteInstalledFiles
  ${EndIf}
SectionEnd
