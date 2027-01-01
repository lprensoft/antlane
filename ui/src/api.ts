import { invoke } from "@tauri-apps/api/core";
import type {
  AiServiceProbeResult,
  AppRule,
  AutomationConfig,
  AutomationStatusSnapshot,
  BackendStartupStatus,
  BackupImportResult,
  BackupPreview,
  BackupUiPrefs,
  CachedExitProbeEntry,
  CliEntrypointStatus,
  ConfigPresetInput,
  ConnectionEvent,
  CustomListenerConfig,
  CustomProxyGroupConfig,
  CustomProxyGroupSource,
  CustomProxyGroupSourcesPreview,
  CustomThemePreview,
  DefaultAppPolicy,
  DeleteCustomThemeResult,
  DirectBypassConfig,
  EngineStatus,
  ExitIpInfo,
  ExtractedRoutingTemplateResult,
  GeoAssetInfo,
  InstalledAppInfo,
  InstalledCustomTheme,
  Locale,
  MihomoConfig,
  MihomoCoreChannel,
  MihomoCoreUpdateCheckResult,
  MihomoCoreUpdateProgress,
  MihomoCoreUpdateTarget,
  MihomoDelayResult,
  MihomoLogLevel,
  MihomoMode,
  MihomoProfile,
  MihomoProfilesResult,
  MihomoProxiesSnapshot,
  MihomoProxyProviderInfo,
  MihomoRuleItem,
  MihomoRuleProviderInfo,
  MinimalEngineStatus,
  ParsedCustomProxyPreview,
  PickedBackupFile,
  PickedYamlFile,
  PresetConcurrencyToken,
  PresetDeleteResult,
  PresetRegistrySnapshot,
  PresetSaveResult,
  PresetSwitchResult,
  ProfileBindableNodesEntry,
  ProcessLineageSnapshot,
  ProxyHealthStatus,
  ProxyServerConfig,
  ResolvedAppIcon,
  ResolvedRuleTarget,
  ResolvedTheme,
  RoutingTemplateDetail,
  RoutingTemplatesResult,
  RuleDeleteResult,
  RuleExitGuardStatus,
  RuleSaveResult,
  RulesBatchSaveResult,
  RunningProcessInfo,
  SavedRoutingTemplateResult,
  ShimCommandCandidate,
  ShimDoctorReport,
  ShimManifest,
  ShimPathStatus,
  ShimSaveInput,
  ShimSnapshot,
  SystemUpdaterProxyConfig,
  ThemeMode,
  ThemePalette,
  TrafficBucketWindow,
  TrafficStatsSnapshot,
  UiPrefsSummary,
  UpdateCheckResult,
  UserMihomoConfigPatch,
  WindowsServiceState,
  WslProxyConfig,
} from "./types";
import type { RelaunchViewState } from "./relaunchViewState";

function withPresetToken(token?: PresetConcurrencyToken): {
  expectedPresetId: string | null;
  expectedRevision: number | null;
} {
  return {
    expectedPresetId: token?.expectedPresetId ?? null,
    expectedRevision: token?.expectedRevision ?? null,
  };
}

export const api = {
  isGuiElevated: () => invoke<boolean>("is_gui_elevated"),
  getMinimalStatus: () => invoke<MinimalEngineStatus>("get_minimal_status"),
  relaunchAsAdmin: (viewState?: RelaunchViewState | null) =>
    invoke<void>("relaunch_as_admin", { viewState: viewState ?? null }),
  relaunchAsStandardUser: (viewState?: RelaunchViewState | null) =>
    invoke<void>("relaunch_as_standard_user", { viewState: viewState ?? null }),
  getStatus: (includeDashboardSockets = false) =>
    invoke<EngineStatus>("get_status", { includeDashboardSockets }),
  getStartupState: () => invoke<BackendStartupStatus>("get_startup_state"),
  getRecentEvents: (sinceId: number, limit = 200) =>
    invoke<ConnectionEvent[]>("get_recent_events", { sinceId, limit }),
  getProcessLineageSnapshot: () =>
    invoke<ProcessLineageSnapshot>("get_process_lineage_snapshot"),
  clearEvents: () => invoke<void>("clear_events"),
  getTrafficStats: (buckets: TrafficBucketWindow[]) =>
    invoke<TrafficStatsSnapshot>("get_traffic_stats", { buckets }),
  clearTrafficStats: () => invoke<void>("clear_traffic_stats"),
  checkExitIp: () => invoke<ExitIpInfo>("check_exit_ip"),
  checkAiExitProbes: () => invoke<AiServiceProbeResult[] | null>("check_ai_exit_probes"),
  getCachedExitProbe: (key: string) =>
    invoke<CachedExitProbeEntry | null>("get_cached_exit_probe", { key }),
  setCachedExitProbe: (key: string, entry: CachedExitProbeEntry) =>
    invoke<void>("set_cached_exit_probe", { key, entry }),
  clearCachedExitProbes: () => invoke<void>("clear_cached_exit_probes"),
  probeRuleExit: (ruleId: string) =>
    invoke<RuleExitGuardStatus>("probe_rule_exit", { ruleId }),
  acceptRuleExitBaseline: (ruleId: string, token?: PresetConcurrencyToken) =>
    invoke<RuleExitGuardStatus>("accept_rule_exit_baseline", {
      ruleId,
      ...withPresetToken(token),
    }),
  pauseRuleExitGuard: (
    ruleId: string,
    durationMinutes: number,
    token?: PresetConcurrencyToken,
  ) =>
    invoke<RuleExitGuardStatus>("pause_rule_exit_guard", {
      ruleId,
      durationMinutes,
      ...withPresetToken(token),
    }),
  setEngineEnabled: (enabled: boolean) =>
    invoke<void>("set_engine_enabled", { enabled }),
  setBlockIpv6OnProxy: (enabled: boolean) =>
    invoke<void>("set_block_ipv6_on_proxy", { enabled }),
  saveSystemUpdaterConfig: (config: SystemUpdaterProxyConfig) =>
    invoke<void>("save_system_updater_config", { config }),
  saveWslProxyConfig: (config: WslProxyConfig) =>
    invoke<void>("save_wsl_proxy_config", { config }),
  saveCustomListeners: (listeners: CustomListenerConfig[]) =>
    invoke<void>("save_custom_listeners", { listeners }),
  refreshWslStatus: () => invoke<void>("refresh_wsl_status"),
  saveDirectBypassConfig: (config: DirectBypassConfig) =>
    invoke<void>("save_direct_bypass_config", { config }),
  saveProxy: (proxy: ProxyServerConfig) => invoke<void>("save_proxy", { proxy }),
  parseCustomProxyNode: (input: string) =>
    invoke<ParsedCustomProxyPreview>("parse_custom_proxy_node", { input }),
  previewCustomProxyGroupSources: (
    members: string[],
    sources: CustomProxyGroupSource[],
  ) =>
    invoke<CustomProxyGroupSourcesPreview>(
      "preview_custom_proxy_group_sources",
      { members, sources },
    ),
  deleteProxy: (proxyId: string) => invoke<void>("delete_proxy", { proxyId }),
  saveCustomProxyGroup: (group: CustomProxyGroupConfig) =>
    invoke<void>("save_custom_proxy_group", { group }),
  deleteCustomProxyGroup: (groupId: string) =>
    invoke<void>("delete_custom_proxy_group", { groupId }),
  testProxy: (proxy: ProxyServerConfig) =>
    invoke<ProxyHealthStatus>("test_proxy", { proxy }),
  saveRule: (rule: AppRule, token?: PresetConcurrencyToken) =>
    invoke<RuleSaveResult>("save_rule", {
      rule,
      ...withPresetToken(token),
    }),
  saveRulesBatch: (rules: AppRule[], token?: PresetConcurrencyToken) =>
    invoke<RulesBatchSaveResult>("save_rules_batch", {
      rules,
      ...withPresetToken(token),
    }),
  deleteRule: (ruleId: string, token?: PresetConcurrencyToken) =>
    invoke<RuleDeleteResult>("delete_rule", {
      ruleId,
      ...withPresetToken(token),
    }),
  emergencyUnlock: () => invoke<void>("emergency_unlock"),
  syncWfp: () => invoke<void>("sync_wfp"),
  reloadWinDivert: () => invoke<void>("reload_windivert"),
  pickExecutable: () => invoke<string | null>("pick_executable"),
  pickRuleTargetFile: () =>
    invoke<ResolvedRuleTarget | null>("pick_rule_target_file"),
  resolveRuleTargetFile: (rawPath: string) =>
    invoke<ResolvedRuleTarget>("resolve_rule_target_file", { rawPath }),
  inspectRuleTargetPath: (rawPath: string) =>
    invoke<ResolvedRuleTarget | null>("inspect_rule_target_path", { rawPath }),
  pickDirectory: () => invoke<string | null>("pick_directory"),
  saveMihomoConfig: (
    config: MihomoConfig,
    applyBundledBinaryName = false,
    token?: PresetConcurrencyToken,
  ) =>
    invoke<void>("save_mihomo_config", {
      config,
      applyBundledBinaryName,
      ...withPresetToken(token),
    }),
  saveUserMihomoConfig: (
    patch: UserMihomoConfigPatch,
    token?: PresetConcurrencyToken,
  ) =>
    invoke<void>("save_user_mihomo_config", {
      patch,
      ...withPresetToken(token),
    }),
  pickAndImportMihomoYaml: (token?: PresetConcurrencyToken) =>
    invoke<MihomoProfile | null>("pick_and_import_mihomo_yaml", {
      ...withPresetToken(token),
    }),
  pickAndSetCustomMihomoBinary: () =>
    invoke<string | null>("pick_and_set_custom_mihomo_binary"),
  reloadMihomo: () => invoke<void>("reload_mihomo"),
  getMihomoLogs: (limit = 1000) => invoke<string[]>("get_mihomo_logs", { limit }),
  clearMihomoLogs: () => invoke<void>("clear_mihomo_logs"),
  setMihomoLogLevel: (logLevel: MihomoLogLevel) =>
    invoke<void>("set_mihomo_log_level", { logLevel }),
  setMihomoBundledBinaryName: (bundledBinaryName: string | null) =>
    invoke<void>("set_mihomo_bundled_binary_name", { bundledBinaryName }),
  getServiceLogs: (limit = 1000) => invoke<string[]>("get_service_logs", { limit }),
  clearServiceLogs: () => invoke<void>("clear_service_logs"),
  getAppLogs: (limit = 500) => invoke<string[]>("get_app_logs", { limit }),
  clearAppLogs: () => invoke<void>("clear_app_logs"),
  exportDiagnosticLogs: (content: string, defaultName: string) =>
    invoke<string | null>("export_diagnostic_logs", { content, defaultName }),
  listMihomoProfiles: () =>
    invoke<MihomoProfilesResult>("list_mihomo_profiles"),
  listProfileBindableNodes: () =>
    invoke<ProfileBindableNodesEntry[]>("list_profile_bindable_nodes"),
  addRemoteMihomoProfile: (params: {
    name: string | null;
    url: string;
    userAgent: string | null;
    updateIntervalMinutes: number;
    useProxyForUpdate: boolean;
    activate: boolean;
    expectedPresetId?: string | null;
    expectedRevision?: number | null;
  }) =>
    invoke<MihomoProfile>("add_remote_mihomo_profile", {
      name: params.name,
      url: params.url,
      userAgent: params.userAgent,
      updateIntervalMinutes: params.updateIntervalMinutes,
      useProxyForUpdate: params.useProxyForUpdate,
      activate: params.activate,
      expectedPresetId: params.expectedPresetId ?? null,
      expectedRevision: params.expectedRevision ?? null,
    }),
  updateMihomoProfileMeta: (params: {
    id: string;
    name: string;
    url: string | null;
    userAgent: string | null;
    updateIntervalMinutes: number;
    useProxyForUpdate: boolean;
  }) => invoke<void>("update_mihomo_profile_meta", params),
  refreshMihomoProfile: (id: string) =>
    invoke<MihomoProfile>("refresh_mihomo_profile", { id }),
  refreshAllMihomoProfiles: (ids: string[]) =>
    invoke<string[]>("refresh_all_mihomo_profiles", { ids }),
  getProfilesRefreshState: () =>
    invoke<{
      in_progress: boolean;
      finished: { batch_id: number; ids: string[]; errors: string[] } | null;
    }>("get_profiles_refresh_state"),
  ackProfilesRefresh: (batchId: number) =>
    invoke<void>("ack_profiles_refresh", { batchId }),
  activateMihomoProfile: (id: string, token?: PresetConcurrencyToken) =>
    invoke<void>("activate_mihomo_profile", {
      id,
      ...withPresetToken(token),
    }),
  deleteMihomoProfile: (id: string) =>
    invoke<void>("delete_mihomo_profile", { id }),
  listRoutingTemplates: () =>
    invoke<RoutingTemplatesResult>("list_routing_templates"),
  getRoutingTemplate: (id: string | null) =>
    invoke<RoutingTemplateDetail>("get_routing_template", { id }),
  previewExtractRoutingTemplate: (yamlContent: string) =>
    invoke<ExtractedRoutingTemplateResult>("preview_extract_routing_template", {
      yamlContent,
    }),
  saveRoutingTemplate: (params: {
    id: string | null;
    name: string;
    description: string;
    yamlContent: string;
    apply: boolean;
  }) => invoke<SavedRoutingTemplateResult>("save_routing_template", params),
  duplicateRoutingTemplate: (params: {
    sourceId: string | null;
    name?: string | null;
  }) =>
    invoke<SavedRoutingTemplateResult>("duplicate_routing_template", {
      sourceId: params.sourceId,
      name: params.name ?? null,
    }),
  applyRoutingTemplate: (id: string | null, token?: PresetConcurrencyToken) =>
    invoke<void>("apply_routing_template", {
      id,
      ...withPresetToken(token),
    }),
  deleteRoutingTemplate: (id: string) =>
    invoke<void>("delete_routing_template", { id }),
  pickRoutingTemplateYamlFile: () =>
    invoke<PickedYamlFile | null>("pick_routing_template_yaml_file"),
  setMihomoMode: (mode: MihomoMode, token?: PresetConcurrencyToken) =>
    invoke<void>("set_mihomo_mode", {
      mode,
      ...withPresetToken(token),
    }),
  getMihomoProxies: () =>
    invoke<MihomoProxiesSnapshot>("get_mihomo_proxies"),
  selectMihomoProxy: (
    group: string,
    proxy: string,
    token?: PresetConcurrencyToken,
  ) =>
    invoke<void>("select_mihomo_proxy", {
      group,
      proxy,
      ...withPresetToken(token),
    }),
  testMihomoProxyDelay: (proxy: string, url?: string | null, timeoutMs?: number | null) =>
    invoke<MihomoDelayResult>("test_mihomo_proxy_delay", { proxy, url: url ?? null, timeoutMs: timeoutMs ?? null }),
  testMihomoGroupDelay: (group: string, url?: string | null, timeoutMs?: number | null) =>
    invoke<Record<string, number>>("test_mihomo_group_delay", { group, url: url ?? null, timeoutMs: timeoutMs ?? null }),
  importMihomoShareLinks: (params: {
    name: string;
    linksText: string;
    activate: boolean;
    expectedPresetId?: string | null;
    expectedRevision?: number | null;
  }) =>
    invoke<MihomoProfile>("import_mihomo_share_links", {
      name: params.name,
      linksText: params.linksText,
      activate: params.activate,
      expectedPresetId: params.expectedPresetId ?? null,
      expectedRevision: params.expectedRevision ?? null,
    }),
  getMihomoRules: () => invoke<MihomoRuleItem[]>("get_mihomo_rules"),
  getMihomoProxyProviders: () =>
    invoke<MihomoProxyProviderInfo[]>("get_mihomo_proxy_providers"),
  updateMihomoProxyProvider: (
    name: string,
    scope?: {
      expectedProfileId?: string | null;
      expectedRuntimeConfigGeneration?: number | null;
    },
  ) =>
    invoke<number>("update_mihomo_proxy_provider", {
      name,
      expectedProfileId: scope?.expectedProfileId ?? null,
      expectedRuntimeConfigGeneration:
        scope?.expectedRuntimeConfigGeneration ?? null,
    }),
  getMihomoRuleProviders: () =>
    invoke<MihomoRuleProviderInfo[]>("get_mihomo_rule_providers"),
  updateMihomoRuleProvider: (
    name: string,
    scope?: {
      expectedProfileId?: string | null;
      expectedRuntimeConfigGeneration?: number | null;
    },
  ) =>
    invoke<number>("update_mihomo_rule_provider", {
      name,
      expectedProfileId: scope?.expectedProfileId ?? null,
      expectedRuntimeConfigGeneration:
        scope?.expectedRuntimeConfigGeneration ?? null,
    }),
  listGeoAssets: () => invoke<GeoAssetInfo[]>("list_geo_assets"),
  updateGeoAsset: (name: string, useProxy: boolean) =>
    invoke<GeoAssetInfo[]>("update_geo_asset", { name, useProxy }),
  checkMihomoCoreUpdate: (channel: MihomoCoreChannel, useProxy: boolean) =>
    invoke<MihomoCoreUpdateCheckResult>("check_mihomo_core_update", {
      channel,
      useProxy,
    }),
  getMihomoCoreUpdateProgress: () =>
    invoke<MihomoCoreUpdateProgress>("get_mihomo_core_update_progress"),
  startMihomoCoreUpdate: (
    channel: MihomoCoreChannel,
    useProxy: boolean,
    expectedTarget?: MihomoCoreUpdateTarget | null,
  ) =>
    invoke<MihomoCoreUpdateProgress>("start_mihomo_core_update", {
      channel,
      useProxy,
      expectedTarget: expectedTarget ?? null,
    }),
  resetMihomoManagedCore: () => invoke<void>("reset_mihomo_managed_core"),
  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),
  getExeIcon: (path: string, theme: ResolvedTheme) =>
    invoke<ResolvedAppIcon | null>("get_exe_icon", { path, theme }),
  getPackageIcon: (packageFamily: string, theme: ResolvedTheme) =>
    invoke<ResolvedAppIcon | null>("get_package_icon", { packageFamily, theme }),
  listInstalledApps: () =>
    invoke<InstalledAppInfo[]>("list_installed_apps"),
  listRunningProcesses: () =>
    invoke<RunningProcessInfo[]>("list_running_processes"),
  startDaemonElevated: () => invoke<void>("start_daemon_elevated"),
  getWindowsServiceState: () =>
    invoke<WindowsServiceState>("get_windows_service_state"),
  installServiceElevated: () =>
    invoke<WindowsServiceState>("install_service_elevated"),
  uninstallServiceElevated: () =>
    invoke<WindowsServiceState>("uninstall_service_elevated"),
  setWindowTheme: (mode: ThemeMode) => invoke<ResolvedTheme>("set_window_theme", { mode }),
  setWindowThemePalette: (palette: ThemePalette) =>
    invoke<ThemePalette>("set_window_theme_palette", { palette }),
  listCustomThemes: () => invoke<InstalledCustomTheme[]>("list_custom_themes"),
  pickAndPreviewCustomTheme: () =>
    invoke<CustomThemePreview | null>("pick_and_preview_custom_theme"),
  importCustomTheme: (rawJson: string, applyImmediately: boolean) =>
    invoke<InstalledCustomTheme>("import_custom_theme", {
      rawJson,
      applyImmediately,
    }),
  deleteCustomTheme: (id: string) =>
    invoke<DeleteCustomThemeResult>("delete_custom_theme", { id }),
  exportThemeTemplate: (base: "default" | "atelier" | "spring" | "eve") =>
    invoke<string | null>("export_theme_template", { base }),
  exportCustomTheme: (id: string) =>
    invoke<string | null>("export_custom_theme", { id }),
  isWindowMicaActive: () => invoke<boolean>("is_window_mica_active"),
  windowStartDragging: () => invoke<void>("window_start_dragging"),
  windowMinimize: () => invoke<void>("window_minimize"),
  windowToggleMaximize: () => invoke<boolean>("window_toggle_maximize"),
  windowClose: () => invoke<void>("window_close"),
  isWindowMaximized: () => invoke<boolean>("is_window_maximized"),
  setAppLocale: (locale: Locale) => invoke<void>("set_app_locale", { locale }),
  setActiveViewState: (viewState: RelaunchViewState) =>
    invoke<void>("set_active_view_state", { viewState }),
  takePendingNavigation: () =>
    invoke<RelaunchViewState | null>("take_pending_navigation"),
  markWindowReady: () => invoke<void>("mark_window_ready"),
  getAppVersion: () => invoke<string>("get_app_version"),
  getAutostartEnabled: () => invoke<boolean>("get_autostart_enabled"),
  setAutostartEnabled: (enabled: boolean) =>
    invoke<boolean>("set_autostart_enabled", { enabled }),
  getLightweightMode: () => invoke<boolean>("get_lightweight_mode"),
  setLightweightMode: (enabled: boolean) =>
    invoke<boolean>("set_lightweight_mode", { enabled }),
  getUiPrefs: () => invoke<UiPrefsSummary>("get_ui_prefs"),
  setUiPrefs: (params: {
    desktopNotificationsEnabled?: boolean | null;
    lightweightMode?: boolean | null;
  }) =>
    invoke<UiPrefsSummary>("set_ui_prefs", {
      desktopNotificationsEnabled: params.desktopNotificationsEnabled ?? null,
      lightweightMode: params.lightweightMode ?? null,
    }),
  sendTestNotification: () => invoke<void>("send_test_notification"),
  checkForUpdates: (
    includePrerelease: boolean,
    useCache = false,
    useProxy = false,
  ) =>
    invoke<UpdateCheckResult>("check_for_updates", {
      includePrerelease,
      useCache,
      useProxy,
    }),
  downloadAndInstallUpdate: (tag: string, useProxy = false) =>
    invoke<void>("download_and_install_update", { tag, useProxy }),
  repairBundledMihomo: (useProxy = false) =>
    invoke<void>("repair_bundled_mihomo", { useProxy }),
  getCliEntrypointStatus: () => invoke<CliEntrypointStatus>("get_cli_entrypoint_status"),
  repairCliLauncher: (useProxy = false) =>
    invoke<void>("repair_cli_launcher", { useProxy }),
  flushDnsCache: () => invoke<void>("flush_dns_cache"),
  takeLastUpdateError: () => invoke<string | null>("take_last_update_error"),
  exportConfigBackup: (params: {
    encrypted: boolean;
    passphrase: string | null;
    uiPrefs: BackupUiPrefs;
    defaultName: string;
  }) => invoke<string | null>("export_config_backup", params),
  pickBackupFile: () => invoke<PickedBackupFile | null>("pick_backup_file"),
  previewConfigBackup: (jsonContent: string, passphrase: string | null) =>
    invoke<BackupPreview>("preview_config_backup", { jsonContent, passphrase }),
  importConfigBackup: (jsonContent: string, passphrase: string | null) =>
    invoke<BackupImportResult>("import_config_backup", { jsonContent, passphrase }),
  listPresets: () => invoke<PresetRegistrySnapshot>("list_presets"),
  switchPreset: (presetId: string) =>
    invoke<PresetSwitchResult>("switch_preset", { presetId }),
  savePreset: (params: {
    preset: ConfigPresetInput;
    cloneFromId?: string | null;
    expectedPresetId?: string | null;
    expectedRevision?: number | null;
  }) =>
    invoke<PresetSaveResult>("save_preset", {
      preset: params.preset,
      cloneFromId: params.cloneFromId ?? null,
      expectedPresetId: params.expectedPresetId ?? null,
      expectedRevision: params.expectedRevision ?? null,
    }),
  duplicatePreset: (sourcePresetId: string, name: string) =>
    invoke<PresetSaveResult>("duplicate_preset", { sourcePresetId, name }),
  deletePreset: (presetId: string) =>
    invoke<PresetDeleteResult>("delete_preset", { presetId }),
  setDefaultAppPolicy: (
    policy: DefaultAppPolicy,
    token?: PresetConcurrencyToken,
  ) =>
    invoke<PresetSaveResult>("set_default_app_policy", {
      policy,
      ...withPresetToken(token),
    }),
  getAutomationStatus: () =>
    invoke<AutomationStatusSnapshot>("get_automation_status"),
  saveAutomationConfig: (config: AutomationConfig) =>
    invoke<AutomationStatusSnapshot>("save_automation_config", { config }),
  refreshWifiStatus: () =>
    invoke<AutomationStatusSnapshot>("refresh_wifi_status"),
  getShimsSnapshot: () => invoke<ShimSnapshot>("get_shims_snapshot"),
  saveShim: (input: ShimSaveInput) => invoke<ShimSnapshot>("save_shim", { input }),
  toggleShim: (name: string, enabled: boolean) =>
    invoke<ShimSnapshot>("toggle_shim", { name, enabled }),
  deleteShim: (name: string) => invoke<ShimSnapshot>("delete_shim", { name }),
  setShimsPathEnabled: (enabled: boolean) =>
    invoke<ShimPathStatus>("set_shims_path_enabled", { enabled }),
  syncShims: () => invoke<[ShimManifest, number]>("sync_shims"),
  runShimsDoctor: () => invoke<ShimDoctorReport>("run_shims_doctor"),
  resolveShimCommandCandidates: (query: string) =>
    invoke<ShimCommandCandidate[]>("resolve_shim_command_candidates", { query }),
};
