import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "./api";
import { AlertIcon, RefreshIcon, ShieldIcon } from "./components/Icons";
import {
  resolveSidebarAutomationState,
  Sidebar,
  type NavPage,
} from "./components/Sidebar";
import { TitleBar } from "./components/TitleBar";
import {
  Badge,
  Banner,
  Button,
  GlobalTooltip,
  requestGlobalTooltipReposition,
} from "./components/ui";
import { UpdateModal } from "./components/UpdateModal";
import { useI18n } from "./i18n";
import { ConnectionsPage } from "./pages/ConnectionsPage";
import { DashboardPage, type TrafficPoint } from "./pages/DashboardPage";
import { AutomationPage } from "./pages/AutomationPage";
import { PresetsPage } from "./pages/PresetsPage";
import { ProfilesPage } from "./pages/ProfilesPage";
import { ProxiesPage, type ProxySubTab } from "./pages/ProxiesPage";
import { RoutingRulesPage, type RoutingSubTab } from "./pages/RoutingRulesPage";
import { RulesPage, type RulesSubTab } from "./pages/RulesPage";
import {
  formatPresetConflictError,
  getStatusPresetToken,
  isPresetChangedConflict,
} from "./presetConflict";
import {
  buildProviderListBaseToken,
  createProviderUpdateQueue,
  EMPTY_PROVIDER_QUEUE_SNAPSHOT,
  isInlineProviderVehicle,
  isProviderListVersionMatching,
  resolveEffectiveProviderList,
  type ProviderListVersion,
  type ProviderQueueSnapshot,
  type ProviderUpdateQueue,
  type ProviderUpdateScope,
} from "./providerHelpers";
import {
  createRuleMutationCoordinator,
  type RuleMutationCoordinator,
} from "./ruleMutationCoordinator";
import {
  SettingsPage,
  type SettingsFocusRequest,
  type SettingsFocusTarget,
} from "./pages/SettingsPage";
import { SystemLogsPage, type SystemLogsTab } from "./pages/SystemLogsPage";
import {
  TrafficStatsPage,
  type TrafficBreakdownTab,
} from "./pages/TrafficStatsPage";
import {
  buildRelaunchViewState,
  sanitizeRelaunchViewState,
  type ConnectionsSubTab,
} from "./relaunchViewState";
import type {
  PendingConnLogFilter,
  PendingLineageFocus,
  PendingRuleCreateJump,
  PendingRuleEditJump,
  PendingSplitLaneJump,
} from "./lineageHelpers";
import { hasActiveFlowTargetScope } from "./splitLaneHelpers";
import {
  buildMihomoSnapContextKey,
  buildMihomoSnapToken,
  canCacheExitProbeForMihomo,
  createProxiesSnapshotLifecycle,
  getSilentFetchRetryDelay,
  isWaitingMihomoSnapForExit,
  resolveMissingPageRecoveryTargets,
  resolveProxiesPanelViewState,
  resolveSidebarRoutingRulesCount,
  shouldFetchMihomoRules,
  shouldFetchProxyProviders,
  shouldFetchRuleProviders,
  shouldSkipDuplicateSilentFetch,
  type ProxiesSnapshotLifecycle,
} from "./reopenFetchHelpers";
import {
  createActiveViewSyncController,
  createScrollRestoreController,
  type ActiveViewSyncController,
  type ScrollRestoreController,
} from "./scrollRestore";
import {
  createPostCompletionPoller,
  createResumeSnapshotTracker,
  createSingleFlightRunner,
  EVENTS_POLL_INTERVAL_MS,
  resolveRecentEventsFetchParams,
  resolveStatusPollIntervalMs,
  shouldPollRecentEvents,
  type PostCompletionPoller,
  type SingleFlightRunner,
} from "./pollingHelpers";
import { resolveBackupRestoredPalette, useTheme } from "./theme";
import {
  SIDEBAR_DEFAULT_WIDTH,
  SIDEBAR_MIN_WIDTH,
  applySidebarWidth,
  clampSidebarWidth,
  readStoredSidebarCollapsed,
  readStoredSidebarWidth,
  resolveMaxSidebarWidth,
  shouldHandleSidebarToggleShortcut,
  writeStoredSidebarCollapsed,
  writeStoredSidebarWidth,
} from "./sidebarState";
import {
  applyWorkspaceWidth,
  readStoredWorkspaceWidth,
  writeStoredWorkspaceWidth,
  type WorkspaceWidthMode,
} from "./workspaceWidth";
import { getWinDivertErrorHintKey } from "./windivertHints";
import {
  hasBuiltinCoreKillSwitchProtection,
  resolveProtectState,
} from "./protectState";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  type AiServiceProbeResult,
  type AppRule,
  type AutomationStatusSnapshot,
  type BackendStartupStatus,
  type BackupImportResult,
  type ConnectionEvent,
  type EngineStatus,
  type ExitIpInfo,
  type MihomoConfig,
  type MihomoDnsConfig,
  type MihomoLogLevel,
  type MihomoMode,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type MihomoProxyProviderInfo,
  type MihomoRuleItem,
  type MihomoRuleProviderInfo,
  type MinimalEngineStatus,
  type PresetConcurrencyToken,
  type PresetRegistrySnapshot,
  type ProfileBindableNodesEntry,
  type RoutingTemplate,
  type SubscriptionRoutingSummary,
  type TrafficRange,
  type UpdateCheckResult,
  type UpdateProgressEvent,
  type UserMihomoConfigPatch,
  type WindowsServiceState,
} from "./types";

const UPDATE_PRERELEASE_STORAGE_KEY = "antlane.update_prerelease";
const UPDATE_AUTO_CHECK_STORAGE_KEY = "antlane.update_auto_check";
const UPDATE_USE_PROXY_STORAGE_KEY = "antlane.update_use_proxy";
const PROXY_GROUPS_DEFAULT_COLLAPSED_STORAGE_KEY =
  "antlane.proxy_groups_default_collapsed";
const EXIT_IP_CACHE_TTL_MS = 180_000;

function readStoredProxyGroupsDefaultCollapsed(): boolean {
  try {
    return (
      localStorage.getItem(PROXY_GROUPS_DEFAULT_COLLAPSED_STORAGE_KEY) === "true"
    );
  } catch {
    // ignore storage access issues
  }
  return false;
}

function readStoredPrereleasePreference(): boolean {
  try {
    return localStorage.getItem(UPDATE_PRERELEASE_STORAGE_KEY) === "true";
  } catch {
    // ignore storage access issues
  }
  return false;
}

function readStoredAutoCheckPreference(): boolean {
  try {
    return localStorage.getItem(UPDATE_AUTO_CHECK_STORAGE_KEY) !== "false";
  } catch {
    // ignore storage access issues
  }
  return true;
}

function readStoredUpdateUseProxyPreference(): boolean {
  try {
    return localStorage.getItem(UPDATE_USE_PROXY_STORAGE_KEY) === "true";
  } catch {
    // ignore storage access issues
  }
  return false;
}

const DEFAULT_MIHOMO_DNS_CONFIG: MihomoDnsConfig = {
  scope: "off",
  enhanced_mode: "redir_host",
  block_dot_853: true,
  default_nameservers: ["223.5.5.5", "119.29.29.29"],
  nameservers: [
    "https://doh.pub/dns-query",
    "https://dns.alidns.com/dns-query",
  ],
  fallback: ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"],
  fake_ip_filter: [
    "*.lan",
    "*.local",
    "*.localhost",
    "*.home.arpa",
    "localhost.ptlogin2.qq.com",
    "dns.msftncsi.com",
    "www.msftncsi.com",
    "www.msftconnecttest.com",
    "time.*.com",
    "time.*.gov",
    "time.*.edu.cn",
    "time.*.apple.com",
    "time1.*.com",
    "ntp.*.com",
    "stun.*.*",
    "stun.*.*.*",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "*.mcdn.bilivideo.cn",
    "WORKGROUP",
  ],
  nameserver_policy: [],
  sync_windows_nrpt: false,
};

const VALID_TRAY_NAV_PAGES = new Set<NavPage>([
  "dashboard",
  "proxies",
  "rules",
  "routing",
  "profiles",
  "presets",
  "automation",
  "connections",
  "traffic",
  "logs",
  "settings",
]);

function resolveSubTabKeyForView(
  targetPage: NavPage,
  opts: {
    proxySubTab: ProxySubTab;
    routingSubTab: RoutingSubTab;
    rulesSubTab: RulesSubTab;
    logsSubTab: SystemLogsTab;
    connectionsSubTab: ConnectionsSubTab;
    trafficTab: TrafficBreakdownTab;
    trafficRange: TrafficRange;
  },
): string {
  switch (targetPage) {
    case "proxies":
      return opts.proxySubTab;
    case "routing":
      return opts.routingSubTab;
    case "rules":
      return opts.rulesSubTab;
    case "logs":
      return opts.logsSubTab;
    case "connections":
      return opts.connectionsSubTab;
    case "traffic":
      return `${opts.trafficTab}:${opts.trafficRange}`;
    default:
      return "";
  }
}

export default function App() {
  const [page, setPage] = useState<NavPage>("dashboard");
  const [isWindowMaximized, setIsWindowMaximized] = useState(false);
  const {
    themeMode,
    setThemeMode,
    themePalette,
    setThemePalette,
    customThemes,
    customThemesLoadState,
    refreshCustomThemes,
    upsertCustomTheme,
    removeCustomTheme,
  } = useTheme();
  const { locale, setLocale, t } = useI18n();

  useEffect(() => {
    let cancelled = false;
    let unlisten: (() => void) | null = null;
    api
      .isWindowMaximized()
      .then((val) => {
        if (!cancelled) setIsWindowMaximized(Boolean(val));
      })
      .catch(() => {});
    listen<boolean>("window-maximized-changed", (ev) => {
      setIsWindowMaximized(Boolean(ev.payload));
    })
      .then((fn) => {
        if (cancelled) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, []);

  const workspaceRef = useRef<HTMLElement | null>(null);
  const workspaceInnerRef = useRef<HTMLDivElement | null>(null);
  const pageScrollContainerRef = useRef<HTMLElement | null>(null);
  const [pageScrollContainer, setPageScrollContainer] =
    useState<HTMLElement | null>(null);
  const handlePageScrollContainerChange = useCallback(
    (el: HTMLElement | null) => {
      pageScrollContainerRef.current = el;
      setPageScrollContainer(el);
    },
    [],
  );
  const pendingRestoreScrollRef = useRef<{
    page: NavPage;
    subTabKey: string;
    scrollTop: number;
  } | null>(null);
  const scrollRestoreControllerRef = useRef<ScrollRestoreController | null>(
    null,
  );
  const viewSyncControllerRef = useRef<ActiveViewSyncController | null>(null);
  const [navHydrated, setNavHydrated] = useState(false);
  const [restoreScrollSeq, setRestoreScrollSeq] = useState(0);
  const wasOfflineRef = useRef(false);
  const statusReqSeqRef = useRef(0);
  const windowsServiceStateInFlightRef = useRef(false);
  const executeRefreshStatusRef = useRef<(force?: boolean) => Promise<void>>(
    async () => {},
  );
  const statusPollerRunnerRef = useRef<SingleFlightRunner | null>(null);
  const statusPollerRef = useRef<PostCompletionPoller | null>(null);
  const isElevatedRef = useRef<boolean | null>(null);
  const mihomoProxiesReqSeqRef = useRef(0);
  const mihomoProfilesReqSeqRef = useRef(0);
  const routingTemplatesReqSeqRef = useRef(0);
  const mihomoRulesReqSeqRef = useRef(0);
  const mihomoProxyProvidersReqSeqRef = useRef(0);
  const mihomoRuleProvidersReqSeqRef = useRef(0);
  const presetsReqSeqRef = useRef(0);
  const automationReqSeqRef = useRef(0);
  const updateCheckSeqRef = useRef(0);
  const startupUpdateTimerRef = useRef<number | null>(null);
  const updateRunningRef = useRef(false);
  const pendingRuleIdsRef = useRef<Set<string>>(new Set());
  const lastEventIdRef = useRef(0);
  const pendingEnrichAttemptsRef = useRef<Map<number, number>>(new Map());
  const lastServiceStartedAtRef = useRef<number | null>(null);
  const initialProfileErrorsCapturedRef = useRef(false);
  const ignoredInitialProfileErrorsRef = useRef<Map<string, string>>(new Map());
  const pendingClearedProfileErrorIdsRef = useRef<Set<string>>(new Set());

  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [isElevated, setIsElevated] = useState<boolean | null>(null);
  const [minimalStatus, setMinimalStatus] = useState<MinimalEngineStatus | null>(null);
  const [relaunchingAdmin, setRelaunchingAdmin] = useState(false);
  const [relaunchingStandard, setRelaunchingStandard] = useState(false);
  const [backupRestoreSeq, setBackupRestoreSeq] = useState(0);
  const [serviceOffline, setServiceOffline] = useState(false);
  const [startupState, setStartupState] = useState<BackendStartupStatus | null>(null);
  const [events, setEvents] = useState<ConnectionEvent[]>([]);
  const [recordingLogs, setRecordingLogs] = useState(true);
  const [errorMsg, setErrorMsgState] = useState<string | null>(null);
  const [errorIsConflict, setErrorIsConflict] = useState(false);
  const [presetsSnapshot, setPresetsSnapshot] =
    useState<PresetRegistrySnapshot | null>(null);
  const [automationSnapshot, setAutomationSnapshot] =
    useState<AutomationStatusSnapshot | null>(null);
  const [pendingRuleOps, setPendingRuleOps] = useState<Record<string, boolean>>({});
  const [lastUpdateError, setLastUpdateError] = useState<string | null>(null);
  const [appVersion, setAppVersion] = useState<string>("");
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [autostartPending, setAutostartPending] = useState(false);
  const [lightweightMode, setLightweightMode] = useState(true);
  const [lightweightPending, setLightweightPending] = useState(false);
  const [desktopNotificationsEnabled, setDesktopNotificationsEnabled] = useState(true);
  const [desktopNotificationsPending, setDesktopNotificationsPending] = useState(false);
  const [pendingSplitLaneJump, setPendingSplitLaneJump] =
    useState<PendingSplitLaneJump | null>(null);
  const [pendingRuleCreateJump, setPendingRuleCreateJump] =
    useState<PendingRuleCreateJump | null>(null);
  const [pendingRuleEditJump, setPendingRuleEditJump] =
    useState<PendingRuleEditJump | null>(null);
  const [pendingLineageFocus, setPendingLineageFocus] =
    useState<PendingLineageFocus | null>(null);
  const [pendingConnLogFilter, setPendingConnLogFilter] =
    useState<PendingConnLogFilter | null>(null);
  const [windowsServiceState, setWindowsServiceState] =
    useState<WindowsServiceState | null>(null);
  const [serviceOpPending, setServiceOpPending] = useState<
    "install" | "uninstall" | null
  >(null);
  const [wfpSyncPending, setWfpSyncPending] = useState(false);
  const [windivertReloadPending, setWindivertReloadPending] = useState(false);

  const [mihomoPending, setMihomoPending] = useState(false);
  const [exitIpInfo, setExitIpInfo] = useState<ExitIpInfo | null>(null);
  const [exitIpLoading, setExitIpLoading] = useState(false);
  const [exitIpError, setExitIpError] = useState<string | null>(null);
  const [aiExitProbes, setAiExitProbes] = useState<AiServiceProbeResult[] | null>(null);
  const [aiProbesLoading, setAiProbesLoading] = useState(false);
  const [exitIpCacheVersion, setExitIpCacheVersion] = useState(0);
  const exitIpReqSeqRef = useRef(0);
  const aiProbesReqSeqRef = useRef(0);
  const exitIpCacheRef = useRef<
    Map<
      string,
      {
        info: ExitIpInfo | null;
        ipFetchedAt: number | null;
        aiProbes: AiServiceProbeResult[] | null;
        aiFetchedAt: number | null;
        aiLegacyUnsupported: boolean;
      }
    >
  >(new Map());
  const exitIpActiveKeyRef = useRef<string | null>(null);
  const exitIpFailedAtRef = useRef<Map<string, number>>(new Map());
  const aiProbesFailedAtRef = useRef<Map<string, number>>(new Map());
  const [mihomoProxiesSnapToken, setMihomoProxiesSnapToken] = useState<string | null>(
    null,
  );
  const [mihomoProxiesSettledToken, setMihomoProxiesSettledToken] = useState<
    string | null
  >(null);
  const [mihomoProxiesSnapContextKey, setMihomoProxiesSnapContextKey] = useState<
    string | null
  >(null);
  const [mihomoProxiesErrorMsg, setMihomoProxiesErrorMsg] = useState<string | null>(
    null,
  );
  const [mihomoProfilesSettled, setMihomoProfilesSettled] = useState(false);
  const [routingTemplatesSettled, setRoutingTemplatesSettled] = useState(false);
  const [eventsSettled, setEventsSettled] = useState(false);
  const [logsDataReady, setLogsDataReady] = useState(false);
  const [trafficDataReady, setTrafficDataReady] = useState(false);
  const [systemLogsTab, setSystemLogsTab] = useState<SystemLogsTab>("antlane");
  const [connectionsSubTab, setConnectionsSubTab] =
    useState<ConnectionsSubTab>("logs");
  const [trafficTab, setTrafficTab] = useState<TrafficBreakdownTab>("rules");
  const [trafficRange, setTrafficRange] = useState<TrafficRange>("last_24h");
  const [trafficHistory, setTrafficHistory] = useState<TrafficPoint[]>(() =>
    Array.from({ length: 30 }, () => ({ up: 0, down: 0 })),
  );
  const [mihomoProfiles, setMihomoProfiles] = useState<MihomoProfile[]>([]);
  const [profileBindableNodes, setProfileBindableNodes] = useState<
    ProfileBindableNodesEntry[]
  >([]);
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const [routingTemplates, setRoutingTemplates] = useState<RoutingTemplate[]>([]);
  const [activeRoutingTemplateId, setActiveRoutingTemplateId] = useState<string | null>(null);
  const [subscriptionRouting, setSubscriptionRouting] =
    useState<SubscriptionRoutingSummary | null>(null);
  const [refreshingAllProfiles, setRefreshingAllProfiles] = useState(false);
  const [mihomoProxiesSnap, setMihomoProxiesSnap] =
    useState<MihomoProxiesSnapshot | null>(null);
  const [mihomoProxiesLoading, setMihomoProxiesLoading] = useState(false);
  const [proxySubTab, setProxySubTab] = useState<ProxySubTab>("mihomo");
  const [routingSubTab, setRoutingSubTab] = useState<RoutingSubTab>("active");
  const [rulesSubTab, setRulesSubTab] = useState<RulesSubTab>("apps");
  const [mihomoRules, setMihomoRules] = useState<MihomoRuleItem[] | null>(null);
  const [mihomoRulesLoading, setMihomoRulesLoading] = useState(false);
  const [mihomoProxyProviders, setMihomoProxyProviders] =
    useState<MihomoProxyProviderInfo[] | null>(null);
  const [mihomoProxyProvidersVersion, setMihomoProxyProvidersVersion] =
    useState<ProviderListVersion | null>(null);
  const [mihomoProxyProvidersLoading, setMihomoProxyProvidersLoading] =
    useState(false);
  const [mihomoRuleProviders, setMihomoRuleProviders] =
    useState<MihomoRuleProviderInfo[] | null>(null);
  const [mihomoRuleProvidersVersion, setMihomoRuleProvidersVersion] =
    useState<ProviderListVersion | null>(null);
  const [mihomoRuleProvidersLoading, setMihomoRuleProvidersLoading] =
    useState(false);
  const [proxyProviderQueueState, setProxyProviderQueueState] =
    useState<ProviderQueueSnapshot>(EMPTY_PROVIDER_QUEUE_SNAPSHOT);
  const [ruleProviderQueueState, setRuleProviderQueueState] =
    useState<ProviderQueueSnapshot>(EMPTY_PROVIDER_QUEUE_SNAPSHOT);
  const anyProviderUpdating =
    proxyProviderQueueState.hasAnyUpdating ||
    ruleProviderQueueState.hasAnyUpdating;
  const [proxyGroupsDefaultCollapsed, setProxyGroupsDefaultCollapsed] =
    useState<boolean>(readStoredProxyGroupsDefaultCollapsed);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() =>
    readStoredSidebarCollapsed(),
  );
  const [sidebarWidth, setSidebarWidth] = useState<number>(() =>
    readStoredSidebarWidth(),
  );
  const [sidebarDraftWidth, setSidebarDraftWidth] = useState<number | null>(
    null,
  );
  const [viewportWidth, setViewportWidth] = useState<number | null>(() =>
    typeof window !== "undefined" ? window.innerWidth : null,
  );
  const [workspaceWidth, setWorkspaceWidth] = useState<WorkspaceWidthMode>(() =>
    readStoredWorkspaceWidth(),
  );
  const maxSidebarWidth = resolveMaxSidebarWidth(viewportWidth);
  const effectiveSidebarWidth = clampSidebarWidth(
    sidebarDraftWidth ?? sidebarWidth,
    viewportWidth,
  );
  const handleSetWorkspaceWidth = useCallback((next: WorkspaceWidthMode) => {
    applyWorkspaceWidth(next);
    writeStoredWorkspaceWidth(next);
    setWorkspaceWidth(next);
    requestGlobalTooltipReposition();
  }, []);

  useEffect(() => {
    const onResize = () => setViewportWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useLayoutEffect(() => {
    applySidebarWidth(effectiveSidebarWidth);
    requestGlobalTooltipReposition();
  }, [effectiveSidebarWidth]);

  useLayoutEffect(() => {
    applyWorkspaceWidth(workspaceWidth);
    requestGlobalTooltipReposition();
  }, [workspaceWidth]);

  useLayoutEffect(() => {
    requestGlobalTooltipReposition();
  }, [sidebarCollapsed]);
  const handleResizeSidebarWidth = useCallback(
    (next: number) => {
      setSidebarDraftWidth(clampSidebarWidth(next, viewportWidth));
    },
    [viewportWidth],
  );
  const handleCommitSidebarWidth = useCallback(
    (next: number) => {
      const clamped = clampSidebarWidth(next, viewportWidth);
      setSidebarDraftWidth(null);
      setSidebarWidth(clamped);
      writeStoredSidebarWidth(clamped);
      requestGlobalTooltipReposition();
    },
    [viewportWidth],
  );
  const handleCancelSidebarResize = useCallback(() => {
    setSidebarDraftWidth(null);
    requestGlobalTooltipReposition();
  }, []);
  const handleResetSidebarWidth = useCallback(() => {
    setSidebarDraftWidth(null);
    setSidebarWidth(SIDEBAR_DEFAULT_WIDTH);
    writeStoredSidebarWidth(SIDEBAR_DEFAULT_WIDTH);
    requestGlobalTooltipReposition();
  }, []);
  const toggleSidebarCollapsed = useCallback(() => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      writeStoredSidebarCollapsed(next);
      return next;
    });
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (shouldHandleSidebarToggleShortcut(e)) {
        e.preventDefault();
        toggleSidebarCollapsed();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [toggleSidebarCollapsed]);
  const [proxyGroupCollapseOverrides, setProxyGroupCollapseOverrides] =
    useState<Record<string, boolean>>({});
  const [openAddProfileSignal, setOpenAddProfileSignal] = useState(0);
  const [openNewRuleSignal, setOpenNewRuleSignal] = useState(0);
  const settingsFocusSeqRef = useRef(0);
  const [settingsFocusRequest, setSettingsFocusRequest] =
    useState<SettingsFocusRequest | null>(null);
  const handleConsumeSettingsFocus = useCallback(
    () => setSettingsFocusRequest(null),
    [],
  );
  const focusSettingsTarget = useCallback((target: SettingsFocusTarget) => {
    settingsFocusSeqRef.current += 1;
    setSettingsFocusRequest({
      target,
      seq: settingsFocusSeqRef.current,
    });
  }, []);

  // Auto-update state
  const [autoCheckUpdate, setAutoCheckUpdate] = useState<boolean>(
    readStoredAutoCheckPreference,
  );
  const [includePrerelease, setIncludePrerelease] = useState<boolean>(
    readStoredPrereleasePreference,
  );
  const [updateUseProxy, setUpdateUseProxy] = useState<boolean>(
    readStoredUpdateUseProxyPreference,
  );
  const autoCheckUpdateRef = useRef(autoCheckUpdate);
  autoCheckUpdateRef.current = autoCheckUpdate;
  const includePrereleaseRef = useRef(includePrerelease);
  includePrereleaseRef.current = includePrerelease;
  const updateUseProxyRef = useRef(updateUseProxy);
  updateUseProxyRef.current = updateUseProxy;
  const hasStartedUpdateCheckRef = useRef(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [updateChecking, setUpdateChecking] = useState(false);
  const [updateCheckError, setUpdateCheckError] = useState<string | null>(null);
  const [showUpdateModal, setShowUpdateModal] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [updateRunning, setUpdateRunning] = useState(false);
  const [updateInstallError, setUpdateInstallError] = useState<string | null>(null);

  const adminUnavailable = serviceOffline || isElevated !== true;
  const userUnavailable = serviceOffline || !status;

  const statusRef = useRef(status);
  statusRef.current = status;
  const serviceOfflineRef = useRef(serviceOffline);
  serviceOfflineRef.current = serviceOffline;
  const pageRef = useRef(page);
  pageRef.current = page;
  const mihomoProxiesLifecycleRef =
    useRef<ProxiesSnapshotLifecycle<MihomoProxiesSnapshot> | null>(null);
  const mihomoRulesRetryCountRef = useRef(0);
  const mihomoRulesRetryTimerRef = useRef<number | null>(null);
  const mihomoRulesInFlightKeyRef = useRef<string | null>(null);
  const mihomoRulesLoadedKeyRef = useRef<string | null>(null);
  const mihomoProfilesLoadedOkRef = useRef(false);
  const mihomoProfilesInFlightRef = useRef(false);
  const routingTemplatesLoadedOkRef = useRef(false);
  const routingTemplatesInFlightRef = useRef(false);
  const presetsLoadedOkRef = useRef(false);
  const presetsInFlightRef = useRef(false);
  const automationLoadedOkRef = useRef(false);
  const automationInFlightRef = useRef(false);
  const profileBindableNodesLoadedKeyRef = useRef<string | null>(null);
  const profileBindableNodesReqSeqRef = useRef(0);
  const [mihomoProxiesWaitingRetry, setMihomoProxiesWaitingRetry] = useState(false);
  const presetsSnapshotRef = useRef(presetsSnapshot);
  presetsSnapshotRef.current = presetsSnapshot;

  const getCurrentPresetToken = useCallback(():
    | PresetConcurrencyToken
    | undefined => {
    const fromStatus = getStatusPresetToken(statusRef.current);
    if (fromStatus) return fromStatus;
    const snap = presetsSnapshotRef.current;
    if (!snap) return undefined;
    return {
      expectedPresetId: snap.active_preset_id,
      expectedRevision: snap.revision,
    };
  }, []);

  const refreshPresetsSnapshot = async () => {
    const seq = ++presetsReqSeqRef.current;
    presetsInFlightRef.current = true;
    try {
      const snap = await api.listPresets();
      if (seq === presetsReqSeqRef.current) {
        presetsLoadedOkRef.current = true;
        setPresetsSnapshot(snap);
      }
    } catch {
      if (seq === presetsReqSeqRef.current) {
        presetsLoadedOkRef.current = false;
      }
      // ignore if service offline or unsupported; page-entry recovery retries
    } finally {
      if (seq === presetsReqSeqRef.current) {
        presetsInFlightRef.current = false;
      }
    }
  };

  const refreshAutomationSnapshot = async () => {
    const seq = ++automationReqSeqRef.current;
    automationInFlightRef.current = true;
    try {
      const snap = await api.getAutomationStatus();
      if (seq === automationReqSeqRef.current) {
        automationLoadedOkRef.current = true;
        setAutomationSnapshot(snap);
      }
    } catch {
      if (seq === automationReqSeqRef.current) {
        automationLoadedOkRef.current = false;
      }
      // ignore if service offline or unsupported; page-entry recovery retries
    } finally {
      if (seq === automationReqSeqRef.current) {
        automationInFlightRef.current = false;
      }
    }
  };

  const setErrorMsg = useCallback(
    (next: string | null) => {
      if (!next) {
        setErrorIsConflict(false);
        setErrorMsgState(null);
        return;
      }
      const conflictBannerText = t("presetConflict.bannerGeneric");
      const conflictPrefix = conflictBannerText.slice(0, 6);
      const isConflict =
        isPresetChangedConflict(next) ||
        next.startsWith(conflictPrefix) ||
        next.includes("请刷新页面") ||
        next.includes("請重新整理頁面") ||
        next.includes("refresh the page") ||
        next.includes("Обновите страницу");
      setErrorIsConflict(isConflict);
      setErrorMsgState(
        isPresetChangedConflict(next) ? formatPresetConflictError(next, t) : next,
      );
    },
    [t],
  );

  const handleMutationError = useCallback(
    (err: unknown) => {
      if (isPresetChangedConflict(err)) {
        setErrorIsConflict(true);
        setErrorMsgState(formatPresetConflictError(err, t));
        void refreshStatusRef.current(true);
        void refreshPresetsSnapshot();
        void refreshMihomoProfilesRef.current();
        void refreshRoutingTemplatesRef.current();
      } else {
        setErrorIsConflict(false);
        setErrorMsgState(String(err));
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [t],
  );
  const handleMutationErrorRef = useRef(handleMutationError);
  handleMutationErrorRef.current = handleMutationError;

  const scrollWorkspaceTop = () => {
    workspaceRef.current?.scrollTo({ top: 0, behavior: "smooth" });
  };

  const refreshMihomoProfiles = async (clearIgnoredIds?: string[]) => {
    const seq = ++mihomoProfilesReqSeqRef.current;
    mihomoProfilesInFlightRef.current = true;
    if (clearIgnoredIds) {
      for (const id of clearIgnoredIds) {
        ignoredInitialProfileErrorsRef.current.delete(id);
        pendingClearedProfileErrorIdsRef.current.add(id);
      }
    }
    try {
      const res = await api.listMihomoProfiles();
      if (seq !== mihomoProfilesReqSeqRef.current) {
        return;
      }
      const clearedSet = new Set(pendingClearedProfileErrorIdsRef.current);
      pendingClearedProfileErrorIdsRef.current.clear();
      for (const id of clearedSet) {
        ignoredInitialProfileErrorsRef.current.delete(id);
      }
      if (!initialProfileErrorsCapturedRef.current) {
        initialProfileErrorsCapturedRef.current = true;
        for (const p of res.items) {
          if (p.last_error && !clearedSet.has(p.id)) {
            ignoredInitialProfileErrorsRef.current.set(p.id, p.last_error);
          }
        }
      }
      const items = res.items.map((p) => {
        if (
          p.last_error &&
          ignoredInitialProfileErrorsRef.current.get(p.id) === p.last_error
        ) {
          return { ...p, last_error: null };
        }
        ignoredInitialProfileErrorsRef.current.delete(p.id);
        return p;
      });
      mihomoProfilesLoadedOkRef.current = true;
      setMihomoProfiles(items);
      setActiveProfileId(res.active_profile_id ?? null);
    } catch {
      if (seq === mihomoProfilesReqSeqRef.current) {
        mihomoProfilesLoadedOkRef.current = false;
      }
      // ignore if service offline; page-entry recovery retries
    } finally {
      if (seq === mihomoProfilesReqSeqRef.current) {
        mihomoProfilesInFlightRef.current = false;
        setMihomoProfilesSettled(true);
      }
    }
  };

  const refreshProfileBindableNodes = async (expectedKey?: string) => {
    const seq = ++profileBindableNodesReqSeqRef.current;
    try {
      const bindableNodesRes = await api.listProfileBindableNodes();
      if (seq !== profileBindableNodesReqSeqRef.current) {
        return;
      }
      setProfileBindableNodes(bindableNodesRes);
      if (expectedKey !== undefined) {
        profileBindableNodesLoadedKeyRef.current = expectedKey;
      }
    } catch {
      // ignore if service offline; next rules-page visit will retry
    }
  };

  const refreshRoutingTemplates = async () => {
    const seq = ++routingTemplatesReqSeqRef.current;
    routingTemplatesInFlightRef.current = true;
    try {
      const res = await api.listRoutingTemplates();
      if (seq !== routingTemplatesReqSeqRef.current) {
        return;
      }
      routingTemplatesLoadedOkRef.current = true;
      setRoutingTemplates(res.items);
      setActiveRoutingTemplateId(res.active_template_id ?? null);
      setSubscriptionRouting(res.subscription_routing ?? null);
      setRoutingTemplatesSettled(true);
    } catch {
      if (seq === routingTemplatesReqSeqRef.current) {
        routingTemplatesLoadedOkRef.current = false;
      }
      // ignore if service offline; page-entry recovery retries
    } finally {
      if (seq === routingTemplatesReqSeqRef.current) {
        routingTemplatesInFlightRef.current = false;
      }
    }
  };

  const currentMihomoSnapToken = buildMihomoSnapToken({
    activePresetId: status?.active_preset_id,
    presetsRevision: status?.presets_revision,
    activeProfileId: status?.mihomo?.active_profile_id,
    activeRoutingTemplateId: status?.mihomo?.active_routing_template_id,
    runtimeConfigGeneration: status?.mihomo?.runtime_config_generation,
    mode: status?.mihomo?.config.mode,
    delayTestUrl: status?.mihomo?.config.delay_test_url ?? "",
  });
  const currentMihomoSnapTokenRef = useRef(currentMihomoSnapToken);
  currentMihomoSnapTokenRef.current = currentMihomoSnapToken;
  const currentMihomoSnapContextKey = buildMihomoSnapContextKey({
    activePresetId: status?.active_preset_id,
    activeProfileId: status?.mihomo?.active_profile_id,
    activeRoutingTemplateId: status?.mihomo?.active_routing_template_id,
    runtimeConfigGeneration: status?.mihomo?.runtime_config_generation,
    mode: status?.mihomo?.config.mode,
    delayTestUrl: status?.mihomo?.config.delay_test_url ?? "",
  });
  const currentMihomoSnapContextKeyRef = useRef(currentMihomoSnapContextKey);
  currentMihomoSnapContextKeyRef.current = currentMihomoSnapContextKey;

  const clearMihomoRulesRetryTimer = () => {
    if (mihomoRulesRetryTimerRef.current !== null) {
      window.clearTimeout(mihomoRulesRetryTimerRef.current);
      mihomoRulesRetryTimerRef.current = null;
    }
  };

  if (!mihomoProxiesLifecycleRef.current) {
    mihomoProxiesLifecycleRef.current =
      createProxiesSnapshotLifecycle<MihomoProxiesSnapshot>({
        fetchProxies: () => api.getMihomoProxies(),
        scheduleTimer: (fn, delayMs) => window.setTimeout(fn, delayMs),
        clearTimer: (id) => window.clearTimeout(id),
        getState: () => ({
          page: pageRef.current,
          serviceOffline: serviceOfflineRef.current,
          mihomoRunning: Boolean(statusRef.current?.mihomo?.running),
          currentSnapToken: currentMihomoSnapTokenRef.current,
          currentContextKey: currentMihomoSnapContextKeyRef.current,
        }),
        onSnap: setMihomoProxiesSnap,
        onSnapToken: setMihomoProxiesSnapToken,
        onSettledToken: setMihomoProxiesSettledToken,
        onSnapContextKey: setMihomoProxiesSnapContextKey,
        onLoading: setMihomoProxiesLoading,
        onWaitingRetry: setMihomoProxiesWaitingRetry,
        onError: (err) => setMihomoProxiesErrorMsg(String(err)),
        onClearError: () => setMihomoProxiesErrorMsg(null),
      });
  }

  useEffect(() => {
    return () => {
      mihomoProxiesLifecycleRef.current?.dispose();
      mihomoProxiesLifecycleRef.current = null;
      clearMihomoRulesRetryTimer();
    };
  }, []);

  const refreshMihomoProxies = async (
    silent = false,
    explicitSnapToken?: string,
    force = false,
  ) => {
    await mihomoProxiesLifecycleRef.current?.refresh(
      silent,
      explicitSnapToken,
      force,
    );
  };

  const refreshMihomoRules = async (silent = false, explicitRulesKey?: string) => {
    clearMihomoRulesRetryTimer();
    if (serviceOfflineRef.current || !statusRef.current?.mihomo?.running) {
      mihomoRulesReqSeqRef.current += 1;
      mihomoRulesInFlightKeyRef.current = null;
      mihomoRulesLoadedKeyRef.current = null;
      mihomoRulesRetryCountRef.current = 0;
      setMihomoRules(null);
      setMihomoRulesLoading(false);
      return;
    }
    const targetRulesKey = explicitRulesKey ?? mihomoRulesFetchKeyRef.current;
    if (
      shouldSkipDuplicateSilentFetch({
        silent,
        inFlightKey: mihomoRulesInFlightKeyRef.current,
        targetKey: targetRulesKey,
      })
    ) {
      return;
    }
    const seq = ++mihomoRulesReqSeqRef.current;
    mihomoRulesInFlightKeyRef.current = targetRulesKey;
    if (!silent) {
      mihomoRulesRetryCountRef.current = 0;
      setMihomoRulesLoading(true);
      setErrorMsg(null);
    }
    try {
      const items = await api.getMihomoRules();
      if (
        seq === mihomoRulesReqSeqRef.current &&
        targetRulesKey === mihomoRulesFetchKeyRef.current
      ) {
        mihomoRulesRetryCountRef.current = 0;
        mihomoRulesLoadedKeyRef.current = targetRulesKey;
        setMihomoRules(items);
      }
    } catch (e) {
      if (seq === mihomoRulesReqSeqRef.current) {
        if (!silent) {
          setErrorMsg(String(e));
        } else if (
          shouldFetchMihomoRules({
            page: pageRef.current,
            serviceOffline: serviceOfflineRef.current,
            mihomoRunning: Boolean(statusRef.current?.mihomo?.running),
          }) &&
          targetRulesKey === mihomoRulesFetchKeyRef.current
        ) {
          const delay = getSilentFetchRetryDelay(mihomoRulesRetryCountRef.current);
          if (delay !== null) {
            mihomoRulesRetryCountRef.current += 1;
            mihomoRulesRetryTimerRef.current = window.setTimeout(() => {
              mihomoRulesRetryTimerRef.current = null;
              if (
                shouldFetchMihomoRules({
                  page: pageRef.current,
                  serviceOffline: serviceOfflineRef.current,
                  mihomoRunning: Boolean(statusRef.current?.mihomo?.running),
                }) &&
                targetRulesKey === mihomoRulesFetchKeyRef.current
              ) {
                void refreshMihomoRulesRef.current(true, targetRulesKey);
              }
            }, delay);
          }
        }
      }
    } finally {
      if (seq === mihomoRulesReqSeqRef.current) {
        mihomoRulesInFlightKeyRef.current = null;
        setMihomoRulesLoading(false);
      }
    }
  };

  const currentProviderListBaseToken = buildProviderListBaseToken({
    running: Boolean(!userUnavailable && status?.mihomo?.running),
    serviceStartedAtMs: status?.started_at_ms ?? null,
    profileId: status?.mihomo?.active_profile_id ?? null,
    profileUpdatedAtMs: status?.mihomo?.active_profile_updated_at_ms ?? null,
    templateId: status?.mihomo?.active_routing_template_id ?? null,
    backupRestoreSeq,
  });
  const currentProviderListGen =
    status?.mihomo?.runtime_config_generation ?? null;
  const currentProviderListBaseTokenRef = useRef(currentProviderListBaseToken);
  currentProviderListBaseTokenRef.current = currentProviderListBaseToken;
  const currentProviderListGenRef = useRef(currentProviderListGen);
  currentProviderListGenRef.current = currentProviderListGen;

  const effectiveProxyProviders = resolveEffectiveProviderList({
    items: mihomoProxyProviders,
    loadedVersion: mihomoProxyProvidersVersion,
    currentBaseToken: currentProviderListBaseToken,
    currentGeneration: currentProviderListGen,
    hasAnyUpdating: anyProviderUpdating,
  });
  const effectiveRuleProviders = resolveEffectiveProviderList({
    items: mihomoRuleProviders,
    loadedVersion: mihomoRuleProvidersVersion,
    currentBaseToken: currentProviderListBaseToken,
    currentGeneration: currentProviderListGen,
    hasAnyUpdating: anyProviderUpdating,
  });
  const effectiveProxyProvidersRef = useRef(effectiveProxyProviders);
  effectiveProxyProvidersRef.current = effectiveProxyProviders;
  const effectiveRuleProvidersRef = useRef(effectiveRuleProviders);
  effectiveRuleProvidersRef.current = effectiveRuleProviders;

  const refreshMihomoProxyProviders = async (silent = false) => {
    const targetBaseToken = currentProviderListBaseTokenRef.current;
    const targetGen = currentProviderListGenRef.current;
    if (!targetBaseToken) {
      mihomoProxyProvidersReqSeqRef.current += 1;
      setMihomoProxyProviders(null);
      setMihomoProxyProvidersVersion(null);
      setMihomoProxyProvidersLoading(false);
      return;
    }
    const seq = ++mihomoProxyProvidersReqSeqRef.current;
    if (!silent) {
      setMihomoProxyProvidersLoading(true);
      setErrorMsg(null);
    }
    try {
      const items = await api.getMihomoProxyProviders();
      if (
        seq === mihomoProxyProvidersReqSeqRef.current &&
        targetBaseToken === currentProviderListBaseTokenRef.current &&
        targetGen === currentProviderListGenRef.current
      ) {
        setMihomoProxyProviders(items);
        setMihomoProxyProvidersVersion((prev) => {
          const nextGen = targetGen ?? 0;
          if (
            prev &&
            prev.baseToken === targetBaseToken &&
            nextGen >= (prev.minGeneration ?? prev.generation) &&
            nextGen < prev.generation
          ) {
            return prev;
          }
          return {
            baseToken: targetBaseToken,
            generation: nextGen,
          };
        });
      }
    } catch (e) {
      if (
        seq === mihomoProxyProvidersReqSeqRef.current &&
        targetBaseToken === currentProviderListBaseTokenRef.current &&
        targetGen === currentProviderListGenRef.current &&
        !silent
      ) {
        setErrorMsg(String(e));
      }
    } finally {
      if (seq === mihomoProxyProvidersReqSeqRef.current) {
        setMihomoProxyProvidersLoading(false);
      }
    }
  };

  const refreshMihomoRuleProviders = async (silent = false) => {
    const targetBaseToken = currentProviderListBaseTokenRef.current;
    const targetGen = currentProviderListGenRef.current;
    if (!targetBaseToken) {
      mihomoRuleProvidersReqSeqRef.current += 1;
      setMihomoRuleProviders(null);
      setMihomoRuleProvidersVersion(null);
      setMihomoRuleProvidersLoading(false);
      return;
    }
    const seq = ++mihomoRuleProvidersReqSeqRef.current;
    if (!silent) {
      setMihomoRuleProvidersLoading(true);
      setErrorMsg(null);
    }
    try {
      const items = await api.getMihomoRuleProviders();
      if (
        seq === mihomoRuleProvidersReqSeqRef.current &&
        targetBaseToken === currentProviderListBaseTokenRef.current &&
        targetGen === currentProviderListGenRef.current
      ) {
        setMihomoRuleProviders(items);
        setMihomoRuleProvidersVersion((prev) => {
          const nextGen = targetGen ?? 0;
          if (
            prev &&
            prev.baseToken === targetBaseToken &&
            nextGen >= (prev.minGeneration ?? prev.generation) &&
            nextGen < prev.generation
          ) {
            return prev;
          }
          return {
            baseToken: targetBaseToken,
            generation: nextGen,
          };
        });
      }
    } catch (e) {
      if (
        seq === mihomoRuleProvidersReqSeqRef.current &&
        targetBaseToken === currentProviderListBaseTokenRef.current &&
        targetGen === currentProviderListGenRef.current &&
        !silent
      ) {
        setErrorMsg(String(e));
      }
    } finally {
      if (seq === mihomoRuleProvidersReqSeqRef.current) {
        setMihomoRuleProvidersLoading(false);
      }
    }
  };

  const executeRefreshStatus = async (force = false) => {
    if (!windowsServiceStateInFlightRef.current) {
      windowsServiceStateInFlightRef.current = true;
      void api
        .getWindowsServiceState()
        .then(setWindowsServiceState)
        .catch(() => {})
        .finally(() => {
          windowsServiceStateInFlightRef.current = false;
        });
    }
    if (!force && pendingRuleIdsRef.current.size > 0) {
      return;
    }
    const seq = ++statusReqSeqRef.current;
    try {
      let elevated = isElevatedRef.current;
      if (elevated === null) {
        elevated = await api.isGuiElevated().catch(() => false);
        if (seq !== statusReqSeqRef.current) {
          return;
        }
        isElevatedRef.current = elevated;
        setIsElevated(elevated);
      }

      try {
        const s = await api.getStatus(
          elevated && pageRef.current === "dashboard" && !document.hidden,
        );
        if (seq !== statusReqSeqRef.current) {
          return;
        }
        setStatus(s);
        setMinimalStatus(null);
        setServiceOffline(false);
        const nextUp = s.mihomo?.running
          ? (s.mihomo.telemetry?.up_bytes_per_sec ?? 0)
          : 0;
        const nextDown = s.mihomo?.running
          ? (s.mihomo.telemetry?.down_bytes_per_sec ?? 0)
          : 0;
        setTrafficHistory((prev) => [...prev.slice(-29), { up: nextUp, down: nextDown }]);
        const nextStartedAt = s.started_at_ms ?? null;
        const serviceRestarted =
          nextStartedAt !== null &&
          lastServiceStartedAtRef.current !== null &&
          nextStartedAt !== lastServiceStartedAtRef.current;
        if (nextStartedAt !== null) {
          lastServiceStartedAtRef.current = nextStartedAt;
        }
        if (wasOfflineRef.current || serviceRestarted) {
          wasOfflineRef.current = false;
          setErrorMsg(null);
          lastEventIdRef.current = 0;
          pendingEnrichAttemptsRef.current.clear();
        }
        setStartupState((prev) =>
          prev?.phase === "running"
            ? prev
            : { seq: prev?.seq ?? 0, phase: "running", message: null },
        );
        return;
      } catch (statusErr) {
        if (seq !== statusReqSeqRef.current) {
          return;
        }
        if (!elevated) {
          // Compatibility fallback for older background service without AntlaneUser pipe.
          const ms = await api.getMinimalStatus();
          if (seq !== statusReqSeqRef.current) {
            return;
          }
          setStatus(null);
          setMinimalStatus(ms);
          setServiceOffline(false);
          setTrafficHistory((prev) => [...prev.slice(-29), { up: 0, down: 0 }]);
          if (wasOfflineRef.current) {
            wasOfflineRef.current = false;
            setErrorMsg(null);
          }
          setStartupState((prev) =>
            prev?.phase === "running"
              ? prev
              : { seq: prev?.seq ?? 0, phase: "running", message: null },
          );
          return;
        }
        throw statusErr;
      }
    } catch {
      if (seq !== statusReqSeqRef.current) {
        return;
      }
      wasOfflineRef.current = true;
      setServiceOffline(true);
      setTrafficHistory((prev) => [...prev.slice(-29), { up: 0, down: 0 }]);
    }
  };
  executeRefreshStatusRef.current = executeRefreshStatus;

  const refreshStatus = useCallback((force = false): Promise<void> => {
    if (!statusPollerRunnerRef.current) {
      statusPollerRunnerRef.current = createSingleFlightRunner((nextForce) =>
        executeRefreshStatusRef.current(nextForce),
      );
    }
    return statusPollerRunnerRef.current.run(force);
  }, []);

  const mihomoCustomRulesKey = (status?.mihomo?.config.custom_rules ?? []).join("\n");
  const appRuleBindingsKey = (status?.config.rules ?? [])
    .filter((r) => r.enabled && r.mihomo_target)
    .map((r) => `${r.id}:${r.mihomo_target}`)
    .join("\n");
  const mihomoRulesFetchKey = `${status?.mihomo?.active_profile_id ?? ""}:${status?.mihomo?.active_profile_updated_at_ms ?? 0}:${status?.mihomo?.active_routing_template_id ?? ""}:${status?.mihomo?.runtime_config_generation ?? 0}:${status?.mihomo?.config.mode ?? "rule"}:${mihomoCustomRulesKey}:${appRuleBindingsKey}:${backupRestoreSeq}`;
  const mihomoRulesFetchKeyRef = useRef(mihomoRulesFetchKey);
  mihomoRulesFetchKeyRef.current = mihomoRulesFetchKey;
  const profileBindableNodesKey = `${mihomoProfiles.map((p) => `${p.id}:${p.updated_at_ms}:${p.name}`).join("|")}:${status?.mihomo?.profiles_count ?? 0}`;

  useEffect(() => {
    if (serviceOffline || !status) {
      mihomoProxiesLifecycleRef.current?.reset();
      mihomoProfilesReqSeqRef.current += 1;
      mihomoProfilesLoadedOkRef.current = false;
      mihomoProfilesInFlightRef.current = false;
      profileBindableNodesReqSeqRef.current += 1;
      profileBindableNodesLoadedKeyRef.current = null;
      routingTemplatesReqSeqRef.current += 1;
      routingTemplatesLoadedOkRef.current = false;
      routingTemplatesInFlightRef.current = false;
      presetsReqSeqRef.current += 1;
      presetsLoadedOkRef.current = false;
      presetsInFlightRef.current = false;
      automationReqSeqRef.current += 1;
      automationLoadedOkRef.current = false;
      automationInFlightRef.current = false;
      setMihomoProfilesSettled(false);
      setProfileBindableNodes([]);
      setRoutingTemplatesSettled(false);
      setSubscriptionRouting(null);
      setPresetsSnapshot(null);
      setAutomationSnapshot(null);
      return;
    }
    void refreshMihomoProfiles();
    void refreshRoutingTemplates();
    void refreshPresetsSnapshot();
    void refreshAutomationSnapshot();
    if (status.mihomo?.running) {
      void refreshMihomoProxies(true, currentMihomoSnapToken);
    } else {
      mihomoProxiesLifecycleRef.current?.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    Boolean(status),
    serviceOffline,
    status?.active_preset_id,
    status?.presets_revision,
    status?.presets_count,
    status?.automation?.enabled,
    status?.mihomo?.running,
    status?.mihomo?.active_profile_id,
    status?.mihomo?.active_profile_updated_at_ms,
    status?.mihomo?.active_routing_template_id,
    status?.mihomo?.runtime_config_generation,
    status?.mihomo?.profiles_count,
    status?.mihomo?.config.mode,
    status?.mihomo?.config.unified_delay,
    status?.mihomo?.config.delay_test_url,
  ]);

  useEffect(() => {
    const recovery = resolveMissingPageRecoveryTargets({
      page,
      serviceOffline,
      hasStatus: Boolean(status),
      profilesLoadedOk: mihomoProfilesLoadedOkRef.current,
      profilesInFlight: mihomoProfilesInFlightRef.current,
      routingTemplatesLoadedOk: routingTemplatesLoadedOkRef.current,
      routingTemplatesInFlight: routingTemplatesInFlightRef.current,
      presetsLoadedOk: presetsLoadedOkRef.current,
      presetsInFlight: presetsInFlightRef.current,
      automationLoadedOk: automationLoadedOkRef.current,
      automationInFlight: automationInFlightRef.current,
    });
    if (recovery.profiles) {
      void refreshMihomoProfiles();
    }
    if (recovery.routingTemplates) {
      void refreshRoutingTemplates();
    }
    if (recovery.presets) {
      void refreshPresetsSnapshot();
    }
    if (recovery.automation) {
      void refreshAutomationSnapshot();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, Boolean(status), serviceOffline]);

  useEffect(() => {
    if (serviceOffline || !status || (page !== "rules" && page !== "proxies")) {
      return;
    }
    if (profileBindableNodesLoadedKeyRef.current === profileBindableNodesKey) {
      return;
    }
    void refreshProfileBindableNodes(profileBindableNodesKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [Boolean(status), serviceOffline, page, profileBindableNodesKey]);

  useEffect(() => {
    mihomoProxiesLifecycleRef.current?.ensureOnProxiesPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, serviceOffline, status?.mihomo?.running, currentMihomoSnapToken]);

  const automationRuntimeKey = status?.automation
    ? JSON.stringify({
        enabled: status.automation.enabled,
        wlan_state: status.automation.wlan_state ?? null,
        current_ssids: status.automation.current_ssids,
        last_triggered_rule: status.automation.last_triggered_rule ?? null,
        last_error: status.automation.last_error ?? null,
        lan_guard_enabled: status.automation.lan_guard_enabled ?? false,
        lan_guard_active: status.automation.lan_guard_active ?? false,
        lan_guard_reason: status.automation.lan_guard_reason ?? null,
        lan_guard_apply_error: status.automation.lan_guard_apply_error ?? null,
        has_enabled_wifi_rules: status.automation.has_enabled_wifi_rules ?? false,
        network_categories: status.automation.network_categories ?? [],
        network_context_revision: status.automation.network_context_revision ?? 0,
      })
    : "";
  const prevAutomationRuntimeKeyRef = useRef<string>("");

  useEffect(() => {
    if (serviceOffline || !status || page !== "automation") {
      prevAutomationRuntimeKeyRef.current = automationRuntimeKey;
      return;
    }
    if (prevAutomationRuntimeKeyRef.current === automationRuntimeKey) {
      return;
    }
    prevAutomationRuntimeKeyRef.current = automationRuntimeKey;
    void refreshAutomationSnapshot();
  }, [Boolean(status), serviceOffline, page, automationRuntimeKey]);

  useEffect(() => {
    clearMihomoRulesRetryTimer();
    mihomoRulesReqSeqRef.current += 1;
    mihomoRulesInFlightKeyRef.current = null;
    mihomoRulesLoadedKeyRef.current = null;
    mihomoRulesRetryCountRef.current = 0;
    setMihomoRules(null);
    setMihomoRulesLoading(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serviceOffline, status?.mihomo?.running, mihomoRulesFetchKey]);

  useEffect(() => {
    if (
      !shouldFetchMihomoRules({
        page,
        serviceOffline,
        mihomoRunning: Boolean(status?.mihomo?.running),
      })
    ) {
      return;
    }
    if (
      mihomoRulesLoadedKeyRef.current === mihomoRulesFetchKey &&
      mihomoRules !== null
    ) {
      return;
    }
    mihomoRulesRetryCountRef.current = 0;
    void refreshMihomoRules(true, mihomoRulesFetchKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, serviceOffline, status?.mihomo?.running, mihomoRulesFetchKey]);

  useEffect(() => {
    if (!currentProviderListBaseToken) {
      mihomoProxyProvidersReqSeqRef.current += 1;
      mihomoRuleProvidersReqSeqRef.current += 1;
      setMihomoProxyProviders(null);
      setMihomoProxyProvidersVersion(null);
      setMihomoProxyProvidersLoading(false);
      setMihomoRuleProviders(null);
      setMihomoRuleProvidersVersion(null);
      setMihomoRuleProvidersLoading(false);
      return;
    }
    const proxyBaseMismatch =
      mihomoProxyProvidersVersion?.baseToken !== currentProviderListBaseToken;
    const proxyGenMismatch =
      !anyProviderUpdating &&
      !isProviderListVersionMatching(
        mihomoProxyProvidersVersion,
        currentProviderListBaseToken,
        currentProviderListGen,
      );
    if (proxyBaseMismatch || proxyGenMismatch) {
      setMihomoProxyProviders(null);
      setMihomoProxyProvidersVersion(null);
    }
    const ruleBaseMismatch =
      mihomoRuleProvidersVersion?.baseToken !== currentProviderListBaseToken;
    const ruleGenMismatch =
      !anyProviderUpdating &&
      !isProviderListVersionMatching(
        mihomoRuleProvidersVersion,
        currentProviderListBaseToken,
        currentProviderListGen,
      );
    if (ruleBaseMismatch || ruleGenMismatch) {
      setMihomoRuleProviders(null);
      setMihomoRuleProvidersVersion(null);
    }
    if (
      shouldFetchProxyProviders({
        page,
        baseToken: currentProviderListBaseToken,
      }) &&
      (proxyBaseMismatch || proxyGenMismatch || mihomoProxyProviders === null)
    ) {
      void refreshMihomoProxyProviders(true);
    }
    if (
      shouldFetchRuleProviders({
        page,
        baseToken: currentProviderListBaseToken,
      }) &&
      (ruleBaseMismatch || ruleGenMismatch || mihomoRuleProviders === null)
    ) {
      void refreshMihomoRuleProviders(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, currentProviderListBaseToken, currentProviderListGen]);

  useEffect(() => {
    setProxyGroupCollapseOverrides({});
  }, [
    status?.mihomo?.active_profile_id,
    status?.mihomo?.active_routing_template_id,
  ]);

  const mihomoModeForExit: MihomoMode = status?.mihomo?.config.mode ?? "rule";
  const mihomoSnapMatchesCurrent =
    mihomoProxiesSnapToken !== null &&
    mihomoProxiesSnapToken === currentMihomoSnapToken;
  const mihomoGroupsKey = mihomoSnapMatchesCurrent
    ? (mihomoProxiesSnap?.groups ?? []).map((g) => `${g.name}=${g.now}`).join("|")
    : `stale:${currentMihomoSnapToken}`;
  const waitingMihomoSnap = isWaitingMihomoSnapForExit({
    serviceOffline,
    mihomoEnabled: Boolean(status?.mihomo?.config.enabled),
    mihomoRunning: Boolean(status?.mihomo?.running),
    mihomoMode: mihomoModeForExit,
    snapToken: mihomoProxiesSnapToken,
    settledToken: mihomoProxiesSettledToken,
    currentSnapToken: currentMihomoSnapToken,
    waitingRetry: mihomoProxiesWaitingRetry,
    runtimeConfigGeneration: status?.mihomo?.runtime_config_generation,
    profilesSettled: mihomoProfilesSettled,
  });
  const canCacheExitIp = canCacheExitProbeForMihomo({
    mihomoEnabled: Boolean(status?.mihomo?.config.enabled),
    mihomoMode: mihomoModeForExit,
    hasSnapshot: mihomoProxiesSnap !== null,
    snapToken: mihomoProxiesSnapToken,
    currentSnapToken: currentMihomoSnapToken,
  });

  let exitIpTriggerKey: string | null = null;
  if (!serviceOffline && status) {
    if (status.mihomo?.config.enabled) {
      if (status.mihomo.running) {
        if (mihomoModeForExit === "direct") {
          exitIpTriggerKey = "mihomo:direct";
        } else if (!waitingMihomoSnap) {
          const activeProfileIdForExit = status.mihomo.active_profile_id ?? "";
          const activeTemplateIdForExit = status.mihomo.active_routing_template_id ?? "";
          const runtimeConfigGen =
            status.mihomo.runtime_config_generation ??
            mihomoProfiles.find((p) => p.id === activeProfileIdForExit)
              ?.updated_at_ms ??
            0;
          exitIpTriggerKey = `mihomo:${mihomoModeForExit}:${activeProfileIdForExit}:${activeTemplateIdForExit}:${runtimeConfigGen}:${mihomoGroupsKey}:${mihomoCustomRulesKey}`;
        }
      }
    } else {
      const targetProxy =
        status.config.proxies.find(
          (p) => p.id === status.config.default_proxy_id,
        ) ?? status.config.proxies[0];
      if (targetProxy) {
        exitIpTriggerKey = `proxy:${targetProxy.id}:${targetProxy.protocol}:${targetProxy.mihomo_type ?? ""}:${targetProxy.host}:${targetProxy.port}:${targetProxy.username ?? ""}:${targetProxy.tls}:${targetProxy.tls_server_name ?? ""}:${targetProxy.dialer_proxy ?? ""}:${targetProxy.mihomo_node_summary ?? ""}`;
      }
    }
  }

  const invalidateExitIpCache = useCallback(() => {
    exitIpCacheRef.current.clear();
    exitIpFailedAtRef.current.clear();
    aiProbesFailedAtRef.current.clear();
    exitIpReqSeqRef.current += 1;
    aiProbesReqSeqRef.current += 1;
    setExitIpLoading(false);
    setAiProbesLoading(false);
    setExitIpInfo(null);
    setAiExitProbes(null);
    setExitIpError(null);
    void api.clearCachedExitProbes().catch(() => {});
    setExitIpCacheVersion((v) => v + 1);
  }, []);

  const fetchExitIp = useCallback(
    async (
      targetKey: string | null,
      cacheable = true,
      opts?: { fetchIp?: boolean; fetchAi?: boolean },
    ) => {
      if (!targetKey) {
        return;
      }
      const runIp = opts?.fetchIp ?? true;
      const runAi = opts?.fetchAi ?? true;
      if (!runIp && !runAi) {
        return;
      }
      const cachedEntry = cacheable ? exitIpCacheRef.current.get(targetKey) : undefined;

      const upsertCache = (patch: {
        info?: ExitIpInfo | null;
        ipFetchedAt?: number | null;
        aiProbes?: AiServiceProbeResult[] | null;
        aiFetchedAt?: number | null;
        aiLegacyUnsupported?: boolean;
      }) => {
        if (!cacheable) return;
        const cache = exitIpCacheRef.current;
        const prev = cache.get(targetKey);
        const nextEntry = {
          info: patch.info !== undefined ? patch.info : (prev?.info ?? null),
          ipFetchedAt:
            patch.ipFetchedAt !== undefined
              ? patch.ipFetchedAt
              : (prev?.ipFetchedAt ?? null),
          aiProbes:
            patch.aiProbes !== undefined ? patch.aiProbes : (prev?.aiProbes ?? null),
          aiFetchedAt:
            patch.aiFetchedAt !== undefined
              ? patch.aiFetchedAt
              : (prev?.aiFetchedAt ?? null),
          aiLegacyUnsupported:
            patch.aiLegacyUnsupported !== undefined
              ? patch.aiLegacyUnsupported
              : (prev?.aiLegacyUnsupported ?? false),
        };
        cache.delete(targetKey);
        if (nextEntry.ipFetchedAt !== null || nextEntry.aiFetchedAt !== null) {
          cache.set(targetKey, nextEntry);
          void api
            .setCachedExitProbe(targetKey, {
              info: nextEntry.info,
              ip_fetched_at_ms: nextEntry.ipFetchedAt,
              ai_probes: nextEntry.aiProbes,
              ai_fetched_at_ms: nextEntry.aiFetchedAt,
              ai_legacy_unsupported: nextEntry.aiLegacyUnsupported,
            })
            .catch(() => {});
        }
        while (cache.size > 8) {
          const oldestKey = cache.keys().next().value;
          if (oldestKey === undefined) break;
          cache.delete(oldestKey);
        }
      };

      const recordFailureBackoff = (map: Map<string, number>, key: string) => {
        map.delete(key);
        map.set(key, Date.now());
        while (map.size > 16) {
          const oldestKey = map.keys().next().value;
          if (oldestKey === undefined) break;
          map.delete(oldestKey);
        }
      };

      const tasks: Promise<void>[] = [];

      if (runIp) {
        const ipSeq = ++exitIpReqSeqRef.current;
        if (!cacheable || !cachedEntry?.info) {
          setExitIpInfo(null);
        }
        setExitIpLoading(true);
        setExitIpError(null);
        tasks.push(
          (async () => {
            try {
              const info = await api.checkExitIp();
              if (ipSeq !== exitIpReqSeqRef.current) {
                return;
              }
              upsertCache({ info, ipFetchedAt: Date.now() });
              setExitIpInfo(info);
              exitIpFailedAtRef.current.delete(targetKey);
            } catch (e) {
              if (ipSeq !== exitIpReqSeqRef.current) {
                return;
              }
              upsertCache({ info: null, ipFetchedAt: null });
              setExitIpInfo(null);
              if (cacheable) {
                recordFailureBackoff(exitIpFailedAtRef.current, targetKey);
              }
              setExitIpError(String(e));
            } finally {
              if (ipSeq === exitIpReqSeqRef.current) {
                setExitIpLoading(false);
              }
            }
          })(),
        );
      }

      if (runAi) {
        const aiSeq = ++aiProbesReqSeqRef.current;
        if (!cacheable || !cachedEntry?.aiProbes) {
          setAiExitProbes(null);
        }
        setAiProbesLoading(true);
        tasks.push(
          (async () => {
            try {
              const probes = await api.checkAiExitProbes();
              if (aiSeq !== aiProbesReqSeqRef.current) {
                return;
              }
              if (probes === null) {
                upsertCache({
                  aiProbes: null,
                  aiFetchedAt: Date.now(),
                  aiLegacyUnsupported: true,
                });
                setAiExitProbes(null);
                aiProbesFailedAtRef.current.delete(targetKey);
              } else {
                const allNetworkFailed =
                  probes.length > 0 && probes.every((p) => p.status === "error");
                if (allNetworkFailed) {
                  upsertCache({
                    aiProbes: null,
                    aiFetchedAt: null,
                    aiLegacyUnsupported: false,
                  });
                  setAiExitProbes(probes);
                  if (cacheable) {
                    recordFailureBackoff(aiProbesFailedAtRef.current, targetKey);
                  }
                } else {
                  upsertCache({
                    aiProbes: probes,
                    aiFetchedAt: Date.now(),
                    aiLegacyUnsupported: false,
                  });
                  setAiExitProbes(probes);
                  aiProbesFailedAtRef.current.delete(targetKey);
                }
              }
            } catch {
              if (aiSeq !== aiProbesReqSeqRef.current) {
                return;
              }
              upsertCache({
                aiProbes: null,
                aiFetchedAt: null,
                aiLegacyUnsupported: false,
              });
              setAiExitProbes([]);
              if (cacheable) {
                recordFailureBackoff(aiProbesFailedAtRef.current, targetKey);
              }
            } finally {
              if (aiSeq === aiProbesReqSeqRef.current) {
                setAiProbesLoading(false);
              }
            }
          })(),
        );
      }

      await Promise.all(tasks);
    },
    [],
  );

  useEffect(() => {
    if (waitingMihomoSnap) {
      exitIpReqSeqRef.current += 1;
      aiProbesReqSeqRef.current += 1;
      exitIpActiveKeyRef.current = null;
      setExitIpLoading(false);
      setAiProbesLoading(false);
      setExitIpInfo(null);
      setAiExitProbes(null);
      setExitIpError(null);
      return;
    }
    if (exitIpTriggerKey === null) {
      exitIpReqSeqRef.current += 1;
      aiProbesReqSeqRef.current += 1;
      exitIpActiveKeyRef.current = null;
      exitIpCacheRef.current.clear();
      exitIpFailedAtRef.current.clear();
      aiProbesFailedAtRef.current.clear();
      setExitIpLoading(false);
      setAiProbesLoading(false);
      setExitIpError(null);
      setExitIpInfo(null);
      setAiExitProbes(null);
      return;
    }
    const now = Date.now();
    const cached = canCacheExitIp
      ? exitIpCacheRef.current.get(exitIpTriggerKey)
      : undefined;
    const ipFresh = Boolean(
      cached?.info &&
        cached.ipFetchedAt !== null &&
        now - cached.ipFetchedAt < EXIT_IP_CACHE_TTL_MS,
    );
    const aiFresh = Boolean(
      cached &&
        cached.aiFetchedAt !== null &&
        (cached.aiProbes !== null || cached.aiLegacyUnsupported) &&
        now - cached.aiFetchedAt < EXIT_IP_CACHE_TTL_MS,
    );

    if (exitIpActiveKeyRef.current !== exitIpTriggerKey) {
      exitIpReqSeqRef.current += 1;
      aiProbesReqSeqRef.current += 1;
      exitIpActiveKeyRef.current = exitIpTriggerKey;
      setExitIpLoading(false);
      setAiProbesLoading(false);
      setExitIpInfo(ipFresh ? (cached?.info ?? null) : null);
      setAiExitProbes(aiFresh ? (cached?.aiProbes ?? null) : null);
      setExitIpError(null);
    }
    if (page !== "dashboard") {
      return;
    }
    if (ipFresh) {
      setExitIpInfo(cached?.info ?? null);
      setExitIpError(null);
    }
    if (aiFresh) {
      setAiExitProbes(cached?.aiProbes ?? null);
    }
    const ipFailedAt = exitIpFailedAtRef.current.get(exitIpTriggerKey) ?? 0;
    const aiFailedAt = aiProbesFailedAtRef.current.get(exitIpTriggerKey) ?? 0;
    const ipBackedOff =
      canCacheExitIp && ipFailedAt > 0 && now - ipFailedAt < 10_000;
    const aiBackedOff =
      canCacheExitIp && aiFailedAt > 0 && now - aiFailedAt < 10_000;
    const needIp = !ipFresh && !ipBackedOff;
    const needAi = !aiFresh && !aiBackedOff;
    if (!needIp && !needAi) {
      return;
    }
    let cancelled = false;
    let timer: number | null = null;
    const scheduleFetch = (fetchIp: boolean, fetchAi: boolean) => {
      if (cancelled || (!fetchIp && !fetchAi)) return;
      timer = window.setTimeout(() => {
        timer = null;
        if (!cancelled) {
          void fetchExitIp(exitIpTriggerKey, canCacheExitIp, {
            fetchIp,
            fetchAi,
          });
        }
      }, 350);
    };

    if (canCacheExitIp) {
      void api
        .getCachedExitProbe(exitIpTriggerKey)
        .then((hostEntry) => {
          if (cancelled) return;
          if (!hostEntry) {
            scheduleFetch(needIp, needAi);
            return;
          }
          const checkNow = Date.now();
          const prev = exitIpCacheRef.current.get(exitIpTriggerKey);
          const mergedIpFetchedAt =
            ipFresh
              ? (prev?.ipFetchedAt ?? null)
              : hostEntry.ip_fetched_at_ms !== null &&
                  checkNow - hostEntry.ip_fetched_at_ms < EXIT_IP_CACHE_TTL_MS
                ? hostEntry.ip_fetched_at_ms
                : null;
          const mergedInfo = ipFresh
            ? (prev?.info ?? null)
            : mergedIpFetchedAt !== null
              ? hostEntry.info
              : null;
          const mergedAiFetchedAt =
            aiFresh
              ? (prev?.aiFetchedAt ?? null)
              : hostEntry.ai_fetched_at_ms !== null &&
                  checkNow - hostEntry.ai_fetched_at_ms < EXIT_IP_CACHE_TTL_MS
                ? hostEntry.ai_fetched_at_ms
                : null;
          const mergedAiProbes = aiFresh
            ? (prev?.aiProbes ?? null)
            : mergedAiFetchedAt !== null
              ? hostEntry.ai_probes
              : null;
          const mergedAiLegacy = aiFresh
            ? (prev?.aiLegacyUnsupported ?? false)
            : mergedAiFetchedAt !== null
              ? hostEntry.ai_legacy_unsupported
              : false;
          if (mergedIpFetchedAt !== null || mergedAiFetchedAt !== null) {
            exitIpCacheRef.current.set(exitIpTriggerKey, {
              info: mergedInfo,
              ipFetchedAt: mergedIpFetchedAt,
              aiProbes: mergedAiProbes,
              aiFetchedAt: mergedAiFetchedAt,
              aiLegacyUnsupported: mergedAiLegacy,
            });
          }
          const resolvedIpFresh = Boolean(mergedInfo && mergedIpFetchedAt !== null);
          const resolvedAiFresh = Boolean(
            mergedAiFetchedAt !== null &&
              (mergedAiProbes !== null || mergedAiLegacy),
          );
          if (resolvedIpFresh) {
            setExitIpInfo(mergedInfo);
            setExitIpError(null);
          }
          if (resolvedAiFresh) {
            setAiExitProbes(mergedAiProbes);
          }
          scheduleFetch(
            !resolvedIpFresh && !ipBackedOff,
            !resolvedAiFresh && !aiBackedOff,
          );
        })
        .catch(() => {
          scheduleFetch(needIp, needAi);
        });
    } else {
      scheduleFetch(needIp, needAi);
    }

    return () => {
      cancelled = true;
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    };
  }, [
    page,
    exitIpTriggerKey,
    waitingMihomoSnap,
    canCacheExitIp,
    exitIpCacheVersion,
    fetchExitIp,
  ]);

  useEffect(() => {
    api.getAppVersion().then(setAppVersion).catch(() => {});
    api.getAutostartEnabled().then(setAutostartEnabled).catch(() => {});
    api.getLightweightMode().then(setLightweightMode).catch(() => {});
    api
      .getUiPrefs()
      .then((prefs) => {
        setDesktopNotificationsEnabled(Boolean(prefs.desktop_notifications_enabled));
      })
      .catch(() => {});
    api
      .takeLastUpdateError()
      .then((msg) => {
        if (msg) setLastUpdateError(msg);
      })
      .catch(() => {});
    void refreshStatus();
  }, []);

  useEffect(() => {
    const isHidden = () =>
      typeof document !== "undefined" && document.visibilityState === "hidden";
    const poller = createPostCompletionPoller({
      run: () => refreshStatusRef.current(false),
      getDelayMs: () => resolveStatusPollIntervalMs(pageRef.current, isHidden()),
    });
    statusPollerRef.current = poller;
    poller.start(false);

    const onVisibilityChange = () => {
      if (!isHidden()) {
        poller.triggerNow();
      } else {
        poller.reschedule();
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    return () => {
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
      poller.stop();
      if (statusPollerRef.current === poller) {
        statusPollerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    statusPollerRef.current?.reschedule();
  }, [page]);

  const refreshStatusRef = useRef(refreshStatus);
  refreshStatusRef.current = refreshStatus;
  const refreshMihomoProfilesRef = useRef(refreshMihomoProfiles);
  refreshMihomoProfilesRef.current = refreshMihomoProfiles;
  const refreshRoutingTemplatesRef = useRef(refreshRoutingTemplates);
  refreshRoutingTemplatesRef.current = refreshRoutingTemplates;

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    const applyStartupState = (next: BackendStartupStatus) => {
      setStartupState((prev) => (prev && next.seq < prev.seq ? prev : next));
      if (next.phase === "running") {
        void refreshStatus(true);
      }
    };

    listen<BackendStartupStatus>("service-startup-state", (ev) => {
      if (!active) return;
      applyStartupState(ev.payload);
    })
      .then((fn) => {
        if (active) {
          unlisten = fn;
          api
            .getStartupState()
            .then((snap) => {
              if (active) applyStartupState(snap);
            })
            .catch(() => {});
        } else {
          fn();
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    if (userUnavailable) {
      setEventsSettled(false);
      return;
    }
    if (!recordingLogs || page !== "connections") {
      return;
    }
    let active = true;
    const resumeTracker = createResumeSnapshotTracker();
    const isHidden = () =>
      typeof document !== "undefined" && document.visibilityState === "hidden";
    const canPollNow = () =>
      active &&
      shouldPollRecentEvents({
        page,
        userUnavailable,
        recordingLogs,
        hidden: isHidden(),
      });
    const poll = async () => {
      if (!canPollNow()) return;
      try {
        const pendingMap = pendingEnrichAttemptsRef.current;
        let minPendingId: number | null = null;
        for (const id of pendingMap.keys()) {
          if (minPendingId === null || id < minPendingId) {
            minPendingId = id;
          }
        }
        const { version, needsResumeSnapshot } = resumeTracker.beginFetch();
        const { sinceId: fetchSinceId, limit } = resolveRecentEventsFetchParams({
          lastEventId: lastEventIdRef.current,
          minPendingId,
          needsResumeSnapshot,
        });
        const items = await api.getRecentEvents(fetchSinceId, limit);
        if (!active || !resumeTracker.isCurrent(version)) return;
        resumeTracker.completeFetch(version);
        const nowMs = Date.now();
        if (items.length > 0) {
          setEvents((prev) => {
            if (prev.length === 0) return items.slice(-400);
            const lastPrevId = prev[prev.length - 1].id;
            if (items[0].id <= lastPrevId) {
              const byId = new Map<number, ConnectionEvent>();
              for (const ev of prev) byId.set(ev.id, ev);
              for (const ev of items) byId.set(ev.id, ev);
              return Array.from(byId.values())
                .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id - b.id)
                .slice(-400);
            }
            return [...prev, ...items].slice(-400);
          });
          const fetchedById = new Map<number, ConnectionEvent>();
          for (const ev of items) {
            fetchedById.set(ev.id, ev);
          }
          for (const [pendingId, attempts] of Array.from(pendingMap.entries())) {
            const ev = fetchedById.get(pendingId);
            if (!ev || ev.mihomo_outbound || attempts >= 3 || nowMs - ev.timestamp_ms > 15_000) {
              pendingMap.delete(pendingId);
            } else {
              pendingMap.set(pendingId, attempts + 1);
            }
          }
          for (const ev of items) {
            if (
              ev.decision.trim().toLowerCase() === "proxy" &&
              !ev.mihomo_outbound &&
              ev.id > lastEventIdRef.current &&
              nowMs - ev.timestamp_ms <= 15_000
            ) {
              pendingMap.set(ev.id, 1);
            }
          }
          if (pendingMap.size > 64) {
            const ids = Array.from(pendingMap.keys()).sort((a, b) => a - b);
            for (const staleId of ids.slice(0, ids.length - 64)) {
              pendingMap.delete(staleId);
            }
          }
          lastEventIdRef.current = Math.max(
            lastEventIdRef.current,
            items[items.length - 1].id,
          );
        } else {
          pendingMap.clear();
        }
        setEventsSettled(true);
      } catch {
        // ignore transient errors
      }
    };
    const poller = createPostCompletionPoller({
      run: poll,
      getDelayMs: () => (canPollNow() ? EVENTS_POLL_INTERVAL_MS : null),
    });
    poller.start(!isHidden());
    const onVisibilityChange = () => {
      if (isHidden()) {
        resumeTracker.markNeedsResume();
        poller.reschedule();
      } else if (canPollNow()) {
        poller.triggerNow();
      } else {
        poller.reschedule();
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    return () => {
      active = false;
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
      poller.stop();
    };
  }, [page, userUnavailable, isElevated, recordingLogs, status?.started_at_ms]);

  const invalidateUpdateCheckState = () => {
    updateCheckSeqRef.current += 1;
    setUpdateChecking(false);
    setUpdateInfo(null);
    setUpdateCheckError(null);
  };

  const runUpdateCheck = async (
    includePre: boolean,
    silent: boolean,
    useProxyOverride?: boolean,
  ) => {
    hasStartedUpdateCheckRef.current = true;
    if (startupUpdateTimerRef.current !== null) {
      window.clearTimeout(startupUpdateTimerRef.current);
      startupUpdateTimerRef.current = null;
    }
    const seq = ++updateCheckSeqRef.current;
    setUpdateChecking(true);
    if (!silent) {
      setUpdateCheckError(null);
    }
    try {
      const res = await api.checkForUpdates(
        includePre,
        silent,
        useProxyOverride ?? updateUseProxyRef.current,
      );
      if (seq !== updateCheckSeqRef.current) return;
      setUpdateInfo(res);
      setUpdateCheckError(null);
    } catch (err) {
      if (seq !== updateCheckSeqRef.current) return;
      if (!silent) {
        setUpdateCheckError(String(err));
      }
    } finally {
      if (seq === updateCheckSeqRef.current) {
        setUpdateChecking(false);
      }
    }
  };

  useEffect(() => {
    if (!autoCheckUpdateRef.current || !appVersion || hasStartedUpdateCheckRef.current) {
      return;
    }
    const timer = window.setTimeout(() => {
      startupUpdateTimerRef.current = null;
      if (!autoCheckUpdateRef.current || hasStartedUpdateCheckRef.current) return;
      void runUpdateCheck(
        includePrereleaseRef.current,
        true,
        updateUseProxyRef.current,
      );
    }, 2000);
    startupUpdateTimerRef.current = timer;
    return () => {
      window.clearTimeout(timer);
      if (startupUpdateTimerRef.current === timer) {
        startupUpdateTimerRef.current = null;
      }
    };
    // Intentionally only run automatic check once appVersion is resolved on startup
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [appVersion]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;
    listen<UpdateProgressEvent>("update-progress", (ev) => {
      if (!active || !updateRunningRef.current) return;
      setUpdateProgress(ev.payload);
    })
      .then((fn) => {
        if (active) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});
    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    let active = true;
    let sawRefreshEvent = false;
    let lastAppliedBatchId = 0;
    let raf1 = 0;
    let raf2 = 0;
    const unlisteners: Array<() => void> = [];

    const applyFinishedPayload = (payload: {
      batch_id: number;
      ids: string[];
      errors: string[];
    }) => {
      if (payload.batch_id <= lastAppliedBatchId) return;
      lastAppliedBatchId = payload.batch_id;
      if (payload.errors.length > 0) {
        setErrorMsg(payload.errors[payload.errors.length - 1]);
      }
      void refreshMihomoProfilesRef.current(payload.ids);
      void refreshRoutingTemplatesRef.current();
      void refreshStatusRef.current(true);
      void api.ackProfilesRefresh(payload.batch_id).catch(() => {});
    };

    const navPromise = listen<string>("tray-navigate", (ev) => {
      if (!active) return;
      if (ev.payload === "rules:inbounds") {
        setRulesSubTab("inbounds");
        setPage("rules");
        return;
      }
      if (VALID_TRAY_NAV_PAGES.has(ev.payload as NavPage)) {
        setPage(ev.payload as NavPage);
      }
    })
      .then((fn) => {
        if (active) unlisteners.push(fn);
        else fn();
      })
      .catch(() => {});

    const statePromise = listen("tray-state-changed", () => {
      if (!active) return;
      void refreshStatusRef.current(true);
      void refreshPresetsSnapshot();
      void refreshAutomationSnapshot();
    })
      .then((fn) => {
        if (active) unlisteners.push(fn);
        else fn();
      })
      .catch(() => {});

    const actionErrorPromise = listen<
      | {
          action?: string;
          preset_id?: string | null;
          message?: string;
        }
      | string
    >("tray-action-error", (ev) => {
      if (!active) return;
      const raw =
        typeof ev.payload === "string" ? ev.payload : ev.payload?.message;
      const msg = raw?.trim();
      if (msg) {
        handleMutationErrorRef.current(msg);
      }
    })
      .then((fn) => {
        if (active) unlisteners.push(fn);
        else fn();
      })
      .catch(() => {});

    const refreshStatePromise = listen<boolean>("profiles-refresh-state", (ev) => {
      if (!active) return;
      sawRefreshEvent = true;
      setRefreshingAllProfiles(Boolean(ev.payload));
    })
      .then((fn) => {
        if (active) unlisteners.push(fn);
        else fn();
      })
      .catch(() => {});

    const refreshFinishedPromise = listen<{
      batch_id: number;
      ids: string[];
      errors: string[];
    }>("profiles-refresh-finished", (ev) => {
      if (!active) return;
      sawRefreshEvent = true;
      applyFinishedPayload(ev.payload);
    })
      .then((fn) => {
        if (active) unlisteners.push(fn);
        else fn();
      })
      .catch(() => {});

    Promise.all([
      navPromise,
      statePromise,
      actionErrorPromise,
      refreshStatePromise,
      refreshFinishedPromise,
    ]).finally(() => {
      if (!active) return;
      api
        .getProfilesRefreshState()
        .then((snap) => {
          if (!active) return;
          if (!sawRefreshEvent) {
            setRefreshingAllProfiles(snap.in_progress);
          }
          if (snap.finished) {
            applyFinishedPayload(snap.finished);
          }
        })
        .catch(() => {});
      api
        .takePendingNavigation()
        .then((target) => {
          if (!active) return;
          if ((target as unknown) === "rules:inbounds") {
            setRulesSubTab("inbounds");
            setPage("rules");
            return;
          }
          const restored = sanitizeRelaunchViewState(target);
          if (!restored) return;
          const nextProxySubTab = restored.proxy_sub_tab ?? "mihomo";
          const nextRoutingSubTab = restored.routing_sub_tab ?? "active";
          const nextRulesSubTab = restored.rules_sub_tab ?? "apps";
          const nextLogsSubTab = restored.logs_sub_tab ?? "antlane";
          const nextConnectionsSubTab = restored.connections_sub_tab ?? "logs";
          const nextTrafficTab = restored.traffic_tab ?? "rules";
          const nextTrafficRange = restored.traffic_range ?? "last_24h";

          setPage(restored.page);
          if (restored.proxy_sub_tab) {
            setProxySubTab(restored.proxy_sub_tab);
          }
          if (restored.routing_sub_tab) {
            setRoutingSubTab(restored.routing_sub_tab);
          }
          if (restored.rules_sub_tab) {
            setRulesSubTab(restored.rules_sub_tab);
          }
          if (restored.logs_sub_tab) {
            setSystemLogsTab(restored.logs_sub_tab);
          }
          if (restored.connections_sub_tab) {
            setConnectionsSubTab(restored.connections_sub_tab);
          }
          if (restored.traffic_tab) {
            setTrafficTab(restored.traffic_tab);
          }
          if (restored.traffic_range) {
            setTrafficRange(restored.traffic_range);
          }
          if (restored.scroll_top && restored.scroll_top > 0) {
            pendingRestoreScrollRef.current = {
              page: restored.page,
              subTabKey: resolveSubTabKeyForView(restored.page, {
                proxySubTab: nextProxySubTab,
                routingSubTab: nextRoutingSubTab,
                rulesSubTab: nextRulesSubTab,
                logsSubTab: nextLogsSubTab,
                connectionsSubTab: nextConnectionsSubTab,
                trafficTab: nextTrafficTab,
                trafficRange: nextTrafficRange,
              }),
              scrollTop: restored.scroll_top,
            };
            setRestoreScrollSeq((prev) => prev + 1);
          }
        })
        .catch(() => {})
        .finally(() => {
          if (!active) return;
          setNavHydrated(true);
          raf1 = window.requestAnimationFrame(() => {
            raf2 = window.requestAnimationFrame(() => {
              if (active) {
                void api.markWindowReady().catch(() => {});
              }
            });
          });
        });
    });

    return () => {
      active = false;
      window.cancelAnimationFrame(raf1);
      window.cancelAnimationFrame(raf2);
      for (const fn of unlisteners) {
        fn();
      }
    };
  }, []);

  const handleSetProxyGroupsDefaultCollapsed = (next: boolean) => {
    setProxyGroupsDefaultCollapsed(next);
    setProxyGroupCollapseOverrides({});
    try {
      localStorage.setItem(
        PROXY_GROUPS_DEFAULT_COLLAPSED_STORAGE_KEY,
        String(next),
      );
    } catch {
      // ignore storage access issues
    }
  };

  const handleToggleAutoCheckUpdate = (next: boolean) => {
    autoCheckUpdateRef.current = next;
    setAutoCheckUpdate(next);
    try {
      localStorage.setItem(UPDATE_AUTO_CHECK_STORAGE_KEY, String(next));
    } catch {
      // ignore storage access issues
    }
    if (!next && startupUpdateTimerRef.current !== null) {
      window.clearTimeout(startupUpdateTimerRef.current);
      startupUpdateTimerRef.current = null;
    }
  };

  const handleTogglePrerelease = (next: boolean) => {
    includePrereleaseRef.current = next;
    setIncludePrerelease(next);
    setUpdateInfo(null);
    setUpdateCheckError(null);
    try {
      localStorage.setItem(UPDATE_PRERELEASE_STORAGE_KEY, String(next));
    } catch {
      // ignore storage access issues
    }
    void runUpdateCheck(next, false);
  };

  const handleToggleUpdateUseProxy = (next: boolean) => {
    updateUseProxyRef.current = next;
    setUpdateUseProxy(next);
    invalidateUpdateCheckState();
    try {
      localStorage.setItem(UPDATE_USE_PROXY_STORAGE_KEY, String(next));
    } catch {
      // ignore storage access issues
    }
  };

  const handleBackupRestored = async (
    result: BackupImportResult,
  ): Promise<string | null> => {
    let restoreWarn: string | null = null;
    const prefs = result.ui_prefs;
    if (prefs) {
      if (
        prefs.locale === "zh-CN" ||
        prefs.locale === "zh-TW" ||
        prefs.locale === "en" ||
        prefs.locale === "ru"
      ) {
        setLocale(prefs.locale);
      }
      if (
        prefs.theme_mode === "system" ||
        prefs.theme_mode === "light" ||
        prefs.theme_mode === "dark"
      ) {
        setThemeMode(prefs.theme_mode);
      }
      const paletteDecision = await resolveBackupRestoredPalette(
        prefs.theme_palette,
        refreshCustomThemes,
      );
      if (paletteDecision.kind === "apply") {
        setThemePalette(paletteDecision.palette);
      } else if (paletteDecision.kind === "fallback_missing") {
        setThemePalette(paletteDecision.palette);
        const missingMsg = t("themeManager.backupMissingFallback", {
          id: paletteDecision.requestedId,
        });
        restoreWarn = restoreWarn ? `${restoreWarn}; ${missingMsg}` : missingMsg;
      } else if (paletteDecision.kind === "keep_current_unverified") {
        const unverifiedMsg = t("themeManager.backupVerifyFailed", {
          id: paletteDecision.requestedId,
        });
        restoreWarn = restoreWarn
          ? `${restoreWarn}; ${unverifiedMsg}`
          : unverifiedMsg;
      }
      if (typeof prefs.auto_check_update === "boolean") {
        handleToggleAutoCheckUpdate(prefs.auto_check_update);
      }
      if (typeof prefs.include_prerelease === "boolean") {
        includePrereleaseRef.current = prefs.include_prerelease;
        setIncludePrerelease(prefs.include_prerelease);
        invalidateUpdateCheckState();
        try {
          localStorage.setItem(
            UPDATE_PRERELEASE_STORAGE_KEY,
            String(prefs.include_prerelease),
          );
        } catch {
          // ignore storage access issues
        }
      }
      if (typeof prefs.update_use_proxy === "boolean") {
        handleToggleUpdateUseProxy(prefs.update_use_proxy);
      }
      if (typeof prefs.lightweight_mode === "boolean") {
        try {
          const next = await api.setLightweightMode(prefs.lightweight_mode);
          setLightweightMode(next);
        } catch (err) {
          restoreWarn = restoreWarn ? `${restoreWarn}; ${String(err)}` : String(err);
          await api
            .getLightweightMode()
            .then(setLightweightMode)
            .catch(() => {});
        }
      }
      if (typeof prefs.desktop_notifications_enabled === "boolean") {
        try {
          const next = await api.setUiPrefs({
            desktopNotificationsEnabled: prefs.desktop_notifications_enabled,
          });
          setDesktopNotificationsEnabled(next.desktop_notifications_enabled);
        } catch (err) {
          restoreWarn = restoreWarn ? `${restoreWarn}; ${String(err)}` : String(err);
        }
      }
      if (typeof prefs.proxy_groups_default_collapsed === "boolean") {
        handleSetProxyGroupsDefaultCollapsed(
          prefs.proxy_groups_default_collapsed,
        );
      }
    }
    setMihomoRules(null);
    setMihomoProxyProviders(null);
    setMihomoProxyProvidersVersion(null);
    setMihomoRuleProviders(null);
    setMihomoRuleProvidersVersion(null);
    invalidateExitIpCache();
    await Promise.all([
      refreshStatus(true),
      refreshMihomoProfiles(),
      refreshRoutingTemplates(),
      refreshPresetsSnapshot(),
      refreshAutomationSnapshot(),
      refreshMihomoProxies(true, undefined, true),
    ]);
    setBackupRestoreSeq((prev) => prev + 1);
    return restoreWarn;
  };

  const handleOpenUpdateModal = () => {
    setUpdateInstallError(null);
    setUpdateProgress(null);
    setShowUpdateModal(true);
  };

  const handleStartUpdateInstall = async () => {
    const tag = updateInfo?.latest_tag;
    if (!tag || updateRunningRef.current || updateRunning) return;
    updateRunningRef.current = true;
    setUpdateInstallError(null);
    setUpdateRunning(true);
    setUpdateProgress({
      phase: "downloading",
      downloaded_bytes: 0,
      total_bytes: updateInfo.asset_size ?? null,
      percent: 0,
    });
    try {
      await api.downloadAndInstallUpdate(tag, updateUseProxyRef.current);
    } catch (err) {
      updateRunningRef.current = false;
      setUpdateProgress(null);
      setUpdateInstallError(String(err));
      setUpdateRunning(false);
    }
  };

  const currentMihomoConfig = (): MihomoConfig =>
    status?.mihomo?.config ?? {
      enabled: false,
      custom_binary_path: null,
      bundled_binary_name: null,
      mode: "rule",
      log_level: "info",
      mixed_port_enabled: false,
      mixed_port: 7897,
      mixed_allow_lan: false,
      mixed_default_policy: "rule",
      active_profile_id: null,
      active_profile_name: null,
      delay_test_url: "https://www.gstatic.com/generate_204",
      delay_test_timeout_ms: 5000,
      unified_delay: true,
      dns: DEFAULT_MIHOMO_DNS_CONFIG,
      custom_rules: [],
    };

  const saveMihomoConfigPatch = async (
    patch: Partial<MihomoConfig>,
    tokenOverride?: PresetConcurrencyToken,
  ): Promise<boolean> => {
    if (mihomoPending) return false;
    setErrorMsg(null);
    setMihomoPending(true);
    const token = tokenOverride ?? getCurrentPresetToken();
    try {
      const currentCfg = currentMihomoConfig();
      const touchesAdminField =
        "enabled" in patch ||
        "custom_binary_path" in patch ||
        "bundled_binary_name" in patch ||
        "mixed_allow_lan" in patch ||
        "dns" in patch ||
        "log_level" in patch;
      if (touchesAdminField) {
        const touchesBundledAlias = "bundled_binary_name" in patch;
        await api.saveMihomoConfig(
          {
            ...currentCfg,
            ...patch,
          },
          touchesBundledAlias,
          token,
        );
      } else {
        const userPatch: UserMihomoConfigPatch = {
          ...(patch.mode !== undefined ? { mode: patch.mode } : {}),
          ...(patch.mixed_port_enabled !== undefined
            ? { mixed_port_enabled: patch.mixed_port_enabled }
            : {}),
          ...(patch.mixed_port !== undefined ? { mixed_port: patch.mixed_port } : {}),
          ...(patch.mixed_default_policy !== undefined
            ? { mixed_default_policy: patch.mixed_default_policy }
            : {}),
          ...(patch.delay_test_url !== undefined
            ? { delay_test_url: patch.delay_test_url }
            : {}),
          ...(patch.delay_test_timeout_ms !== undefined
            ? { delay_test_timeout_ms: patch.delay_test_timeout_ms }
            : {}),
          ...(patch.unified_delay !== undefined
            ? { unified_delay: patch.unified_delay }
            : {}),
          ...(patch.custom_rules !== undefined ? { custom_rules: patch.custom_rules } : {}),
        };
        await api.saveUserMihomoConfig(userPatch, token);
      }
      invalidateExitIpCache();
      await Promise.all([refreshStatus(true), refreshPresetsSnapshot()]);
      return true;
    } catch (e) {
      handleMutationError(e);
      return false;
    } finally {
      setMihomoPending(false);
    }
  };

  const handleSetMihomoMode = async (mode: MihomoMode) => {
    if (mihomoPending) return;
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      await api.setMihomoMode(mode, getCurrentPresetToken());
      await Promise.all([refreshStatus(true), refreshPresetsSnapshot()]);
    } catch (e) {
      handleMutationError(e);
    } finally {
      setMihomoPending(false);
    }
  };

  const handleRefreshAllPresetDomain = async () => {
    invalidateExitIpCache();
    mihomoRulesLoadedKeyRef.current = null;
    setMihomoRules(null);
    setMihomoProxyProviders(null);
    setMihomoProxyProvidersVersion(null);
    setMihomoRuleProviders(null);
    setMihomoRuleProvidersVersion(null);
    await Promise.all([
      refreshStatus(true),
      refreshPresetsSnapshot(),
      refreshAutomationSnapshot(),
      refreshMihomoProfiles(),
      refreshRoutingTemplates(),
    ]);
    const tasks: Promise<void>[] = [refreshMihomoProxies(true, undefined, true)];
    if (pageRef.current === "routing") {
      tasks.push(refreshMihomoRules(true));
      tasks.push(refreshMihomoRuleProviders(true));
    }
    if (pageRef.current === "proxies") {
      tasks.push(refreshMihomoProxyProviders(true));
    }
    await Promise.all(tasks);
  };

  const handleReloadMihomo = async () => {
    if (mihomoPending) return;
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      await api.reloadMihomo();
      mihomoRulesLoadedKeyRef.current = null;
      setMihomoRules(null);
      await refreshStatus(true);
      if (pageRef.current === "routing") {
        await refreshMihomoRules(true);
      }
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handleChangeMihomoLogLevel = async (logLevel: MihomoLogLevel) => {
    if (mihomoPending) return;
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      await api.setMihomoLogLevel(logLevel);
      await refreshStatus(true);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handleToggleEngine = async () => {
    if (!status) return;
    setErrorMsg(null);
    try {
      await api.setEngineEnabled(!status.config.engine_enabled);
      await refreshStatus(true);
    } catch (e) {
      setErrorMsg(String(e));
      await refreshStatus(true);
    }
  };

  const handleToggleAutostart = async () => {
    if (autostartPending) return;
    setErrorMsg(null);
    setAutostartPending(true);
    try {
      const next = await api.setAutostartEnabled(!autostartEnabled);
      setAutostartEnabled(next);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setAutostartPending(false);
    }
  };

  const handleSetLightweightMode = async (enabled: boolean) => {
    if (lightweightPending) return;
    setErrorMsg(null);
    setLightweightPending(true);
    try {
      const next = await api.setLightweightMode(enabled);
      setLightweightMode(next);
    } catch (e) {
      setErrorMsg(String(e));
      await api
        .getLightweightMode()
        .then(setLightweightMode)
        .catch(() => {});
    } finally {
      setLightweightPending(false);
    }
  };

  const handleSetDesktopNotificationsEnabled = async (enabled: boolean) => {
    if (desktopNotificationsPending) return;
    setErrorMsg(null);
    setDesktopNotificationsPending(true);
    try {
      const next = await api.setUiPrefs({ desktopNotificationsEnabled: enabled });
      setDesktopNotificationsEnabled(next.desktop_notifications_enabled);
    } catch (e) {
      setErrorMsg(String(e));
      await api
        .getUiPrefs()
        .then((p) => setDesktopNotificationsEnabled(Boolean(p.desktop_notifications_enabled)))
        .catch(() => {});
    } finally {
      setDesktopNotificationsPending(false);
    }
  };

  const handleSendTestNotification = async () => {
    setErrorMsg(null);
    try {
      await api.sendTestNotification();
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const handleProbeRuleExit = async (targetRuleId: string) => {
    await api.probeRuleExit(targetRuleId);
    await refreshStatus(true);
  };

  const handleAcceptRuleExitBaseline = async (targetRuleId: string) => {
    await api.acceptRuleExitBaseline(targetRuleId, getCurrentPresetToken());
    await refreshStatus(true);
  };

  const handlePauseRuleExitGuard = async (
    targetRuleId: string,
    durationMinutes: number,
  ) => {
    await api.pauseRuleExitGuard(
      targetRuleId,
      durationMinutes,
      getCurrentPresetToken(),
    );
    await refreshStatus(true);
  };

  const handleAddTrafficDomainToSplitLane = (targetRuleId: string, domain: string) => {
    setPendingSplitLaneJump({
      ruleId: targetRuleId,
      domain,
      seq: Date.now(),
    });
    setRulesSubTab("apps");
    setPage("rules");
  };

  const verifyActivePresetRule = (
    targetRuleId: string,
    sourcePresetId?: string | null,
  ): AppRule | null => {
    const activeId = status?.active_preset_id ?? null;
    if (!activeId || (sourcePresetId !== undefined && sourcePresetId !== activeId)) {
      return null;
    }
    return (status?.config?.rules ?? []).find((r) => r.id === targetRuleId) ?? null;
  };

  const handleAddChildToSplitLane = (
    targetRuleId: string,
    childProcess: string,
    sourcePresetId?: string | null,
  ) => {
    const rule = verifyActivePresetRule(targetRuleId, sourcePresetId);
    if (!rule || rule.action.type !== "proxy" || hasActiveFlowTargetScope(rule.target_scope)) {
      return;
    }
    setPendingSplitLaneJump({
      ruleId: targetRuleId,
      childProcess,
      seq: Date.now(),
    });
    setRulesSubTab("apps");
    setPage("rules");
  };

  const handleAddTargetToSplitLane = (
    jump: PendingSplitLaneJump,
    sourcePresetId?: string | null,
  ) => {
    const rule = verifyActivePresetRule(jump.ruleId, sourcePresetId);
    if (!rule || rule.action.type !== "proxy" || hasActiveFlowTargetScope(rule.target_scope)) {
      return;
    }
    setPendingSplitLaneJump(jump);
    setRulesSubTab("apps");
    setPage("rules");
  };

  const handleCreateRuleFromJump = (prefill: PendingRuleCreateJump) => {
    setPendingRuleCreateJump(prefill);
    setRulesSubTab("apps");
    setPage("rules");
  };

  const handleEditRuleFromJump = (
    jump: PendingRuleEditJump,
    sourcePresetId?: string | null,
  ) => {
    if (!verifyActivePresetRule(jump.ruleId, sourcePresetId)) return;
    setPendingRuleEditJump(jump);
    setRulesSubTab("apps");
    setPage("rules");
  };

  const handleQuickAllowQuic = async (
    targetRuleId: string,
    sourcePresetId: string,
  ) => {
    const targetRule = verifyActivePresetRule(targetRuleId, sourcePresetId);
    if (!targetRule) {
      throw new Error(t("conn.diag.crossPresetReadOnly"));
    }
    const updated: AppRule = { ...targetRule, allow_quic: true };
    const token = getCurrentPresetToken();
    const res = await api.saveRule(updated, token);
    if (res.apply_error) {
      throw new Error(res.apply_error);
    }
    await refreshStatus(true);
  };

  const handleQuickAcceptExitBaseline = async (
    targetRuleId: string,
    sourcePresetId: string,
  ) => {
    if (!verifyActivePresetRule(targetRuleId, sourcePresetId)) {
      throw new Error(t("conn.diag.crossPresetReadOnly"));
    }
    await handleAcceptRuleExitBaseline(targetRuleId);
  };

  const handleQuickPauseExitGuard = async (
    targetRuleId: string,
    durationMinutes: number,
    sourcePresetId: string,
  ) => {
    if (!verifyActivePresetRule(targetRuleId, sourcePresetId)) {
      throw new Error(t("conn.diag.crossPresetReadOnly"));
    }
    await handlePauseRuleExitGuard(targetRuleId, durationMinutes);
  };

  const handleQuickDisableBlockIpv6 = async () => {
    await api.setBlockIpv6OnProxy(false);
    await refreshStatus(true);
  };

  const handleQuickStartMihomo = async () => {
    await saveMihomoConfigPatch({ enabled: true });
    await refreshStatus(true);
  };

  const handleOptimisticRulePatch = (updated: AppRule) => {
    statusReqSeqRef.current += 1;
    setStatus((prev) =>
      prev
        ? {
            ...prev,
            config: {
              ...prev.config,
              rules: prev.config.rules.map((item) =>
                item.id === updated.id ? updated : item,
              ),
            },
          }
        : prev,
    );
  };

  const optimisticRulePatchRef = useRef(handleOptimisticRulePatch);
  optimisticRulePatchRef.current = handleOptimisticRulePatch;

  const handleLocalRuleSaved = (saved: AppRule) => {
    statusReqSeqRef.current += 1;
    setStatus((prev) => {
      if (!prev) return prev;
      const exists = prev.config.rules.some((item) => item.id === saved.id);
      const nextRules = exists
        ? prev.config.rules.map((item) => (item.id === saved.id ? saved : item))
        : [...prev.config.rules, saved];
      return {
        ...prev,
        config: {
          ...prev.config,
          rules: nextRules,
        },
      };
    });
  };

  const localRuleSavedRef = useRef(handleLocalRuleSaved);
  localRuleSavedRef.current = handleLocalRuleSaved;

  const handleLocalRuleDeleted = (ruleId: string) => {
    statusReqSeqRef.current += 1;
    setStatus((prev) =>
      prev
        ? {
            ...prev,
            config: {
              ...prev.config,
              rules: prev.config.rules.filter((item) => item.id !== ruleId),
            },
          }
        : prev,
    );
  };

  const localRuleDeletedRef = useRef(handleLocalRuleDeleted);
  localRuleDeletedRef.current = handleLocalRuleDeleted;

  const ruleCoordinatorRef = useRef<RuleMutationCoordinator | null>(null);
  if (!ruleCoordinatorRef.current) {
    ruleCoordinatorRef.current = createRuleMutationCoordinator({
      api,
      getPresetToken: () => getCurrentPresetToken(),
      onRefreshStatus: (force) => refreshStatusRef.current(force),
      onOptimisticRulePatch: (updated) => optimisticRulePatchRef.current(updated),
      onRuleSavedLocal: (saved) => localRuleSavedRef.current(saved),
      onRuleDeletedLocal: (ruleId) => localRuleDeletedRef.current(ruleId),
      onError: (err) => handleMutationErrorRef.current(err),
      onPendingChange: (ruleId, pending, pendingMap) => {
        if (pending) {
          pendingRuleIdsRef.current.add(ruleId);
        } else {
          pendingRuleIdsRef.current.delete(ruleId);
        }
        setPendingRuleOps(pendingMap);
      },
    });
  }

  const providerUpdateScope: ProviderUpdateScope = {
    serviceStartedAtMs: status?.started_at_ms ?? null,
    profileId: status?.mihomo?.active_profile_id ?? null,
    templateId: status?.mihomo?.active_routing_template_id ?? null,
    profileUpdatedAtMs: status?.mihomo?.active_profile_updated_at_ms ?? null,
    generation: status?.mihomo?.runtime_config_generation ?? null,
    running: Boolean(!userUnavailable && status?.mihomo?.running),
  };
  const providerUpdateScopeRef = useRef(providerUpdateScope);
  providerUpdateScopeRef.current = providerUpdateScope;

  const refreshMihomoProxyProvidersRef = useRef(refreshMihomoProxyProviders);
  refreshMihomoProxyProvidersRef.current = refreshMihomoProxyProviders;
  const refreshMihomoRuleProvidersRef = useRef(refreshMihomoRuleProviders);
  refreshMihomoRuleProvidersRef.current = refreshMihomoRuleProviders;
  const refreshMihomoProxiesRef = useRef(refreshMihomoProxies);
  refreshMihomoProxiesRef.current = refreshMihomoProxies;
  const refreshMihomoRulesRef = useRef(refreshMihomoRules);
  refreshMihomoRulesRef.current = refreshMihomoRules;
  const invalidateExitIpCacheRef = useRef(invalidateExitIpCache);
  invalidateExitIpCacheRef.current = invalidateExitIpCache;

  const promoteSelfProviderListGeneration = (nextGen: number) => {
    const expectedBase = currentProviderListBaseTokenRef.current;
    if (!expectedBase) return;
    setMihomoProxyProvidersVersion((prev) =>
      prev && prev.baseToken === expectedBase && nextGen > prev.generation
        ? {
            baseToken: prev.baseToken,
            generation: nextGen,
            minGeneration: prev.minGeneration ?? prev.generation,
          }
        : prev,
    );
    setMihomoRuleProvidersVersion((prev) =>
      prev && prev.baseToken === expectedBase && nextGen > prev.generation
        ? {
            baseToken: prev.baseToken,
            generation: nextGen,
            minGeneration: prev.minGeneration ?? prev.generation,
          }
        : prev,
    );
  };
  const promoteSelfProviderListGenerationRef = useRef(
    promoteSelfProviderListGeneration,
  );
  promoteSelfProviderListGenerationRef.current =
    promoteSelfProviderListGeneration;

  const probeLatestProviderScope =
    async (): Promise<ProviderUpdateScope | null> => {
      const seq = ++statusReqSeqRef.current;
      try {
        const s = await api.getStatus();
        if (seq === statusReqSeqRef.current) {
          setStatus(s);
          setMinimalStatus(null);
          setServiceOffline(false);
        }
        return {
          serviceStartedAtMs: s.started_at_ms ?? null,
          profileId: s.mihomo?.active_profile_id ?? null,
          templateId: s.mihomo?.active_routing_template_id ?? null,
          profileUpdatedAtMs: s.mihomo?.active_profile_updated_at_ms ?? null,
          generation: s.mihomo?.runtime_config_generation ?? null,
          running: Boolean(s.mihomo?.running),
        };
      } catch {
        return null;
      }
    };
  const probeLatestProviderScopeRef = useRef(probeLatestProviderScope);
  probeLatestProviderScopeRef.current = probeLatestProviderScope;

  const proxyProviderQueueRef = useRef<ProviderUpdateQueue | null>(null);
  if (!proxyProviderQueueRef.current) {
    proxyProviderQueueRef.current = createProviderUpdateQueue({
      initialScope: providerUpdateScope,
      updateProvider: (name, scope) =>
        api.updateMihomoProxyProvider(name, scope),
      onStateChange: setProxyProviderQueueState,
      onSelfGenerationAdvanced: (nextGen, advancedScope) => {
        promoteSelfProviderListGenerationRef.current(nextGen);
        ruleProviderQueueRef.current?.adoptSiblingGeneration(advancedScope);
      },
      refreshScopeOnError: () => probeLatestProviderScopeRef.current(),
      isExternallyBusy: () =>
        Boolean(ruleProviderQueueRef.current?.getSnapshot().hasAnyUpdating),
      onSettled: async () => {
        invalidateExitIpCacheRef.current();
        await refreshStatusRef.current(true);
        await Promise.all([
          refreshMihomoProxyProvidersRef.current(true),
          refreshMihomoProxiesRef.current(true, undefined, true),
        ]);
      },
    });
  }

  const ruleProviderQueueRef = useRef<ProviderUpdateQueue | null>(null);
  if (!ruleProviderQueueRef.current) {
    ruleProviderQueueRef.current = createProviderUpdateQueue({
      initialScope: providerUpdateScope,
      updateProvider: (name, scope) =>
        api.updateMihomoRuleProvider(name, scope),
      onStateChange: setRuleProviderQueueState,
      onSelfGenerationAdvanced: (nextGen, advancedScope) => {
        promoteSelfProviderListGenerationRef.current(nextGen);
        proxyProviderQueueRef.current?.adoptSiblingGeneration(advancedScope);
      },
      refreshScopeOnError: () => probeLatestProviderScopeRef.current(),
      isExternallyBusy: () =>
        Boolean(proxyProviderQueueRef.current?.getSnapshot().hasAnyUpdating),
      onSettled: async () => {
        await refreshStatusRef.current(true);
        await Promise.all([
          refreshMihomoRuleProvidersRef.current(true),
          refreshMihomoRulesRef.current(true),
        ]);
      },
    });
  }

  useEffect(() => {
    proxyProviderQueueRef.current?.syncScope(providerUpdateScope);
    ruleProviderQueueRef.current?.syncScope(providerUpdateScope);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    providerUpdateScope.serviceStartedAtMs,
    providerUpdateScope.profileId,
    providerUpdateScope.templateId,
    providerUpdateScope.profileUpdatedAtMs,
    providerUpdateScope.generation,
    providerUpdateScope.running,
  ]);

  const handleUpdateProxyProvider = async (name: string) => {
    if (ruleProviderQueueRef.current?.getSnapshot().hasAnyUpdating) return;
    const items = effectiveProxyProvidersRef.current;
    const target = items?.find((p) => p.name === name);
    if (!target || isInlineProviderVehicle(target.vehicle_type)) return;
    setErrorMsg(null);
    proxyProviderQueueRef.current?.syncScope(providerUpdateScopeRef.current);
    await proxyProviderQueueRef.current?.runSingle(name);
  };

  const handleUpdateAllProxyProviders = async () => {
    if (ruleProviderQueueRef.current?.getSnapshot().hasAnyUpdating) return;
    const items = effectiveProxyProvidersRef.current;
    if (!items) return;
    const names = items
      .filter((p) => !isInlineProviderVehicle(p.vehicle_type))
      .map((p) => p.name);
    if (names.length === 0) return;
    setErrorMsg(null);
    proxyProviderQueueRef.current?.syncScope(providerUpdateScopeRef.current);
    await proxyProviderQueueRef.current?.runAll(names);
  };

  const handleUpdateRuleProvider = async (name: string) => {
    if (proxyProviderQueueRef.current?.getSnapshot().hasAnyUpdating) return;
    const items = effectiveRuleProvidersRef.current;
    const target = items?.find((p) => p.name === name);
    if (!target || isInlineProviderVehicle(target.vehicle_type)) return;
    setErrorMsg(null);
    ruleProviderQueueRef.current?.syncScope(providerUpdateScopeRef.current);
    await ruleProviderQueueRef.current?.runSingle(name);
  };

  const handleUpdateAllRuleProviders = async () => {
    if (proxyProviderQueueRef.current?.getSnapshot().hasAnyUpdating) return;
    const items = effectiveRuleProvidersRef.current;
    if (!items) return;
    const names = items
      .filter((p) => !isInlineProviderVehicle(p.vehicle_type))
      .map((p) => p.name);
    if (names.length === 0) return;
    setErrorMsg(null);
    ruleProviderQueueRef.current?.syncScope(providerUpdateScopeRef.current);
    await ruleProviderQueueRef.current?.runAll(names);
  };

  const handleRetryWfpSync = async () => {
    if (wfpSyncPending) return;
    setErrorMsg(null);
    setWfpSyncPending(true);
    try {
      await api.syncWfp();
      await refreshStatus(true);
    } catch (err) {
      setErrorMsg(String(err));
      await refreshStatus(true);
    } finally {
      setWfpSyncPending(false);
    }
  };

  const handleReloadWinDivert = async () => {
    if (windivertReloadPending) return;
    setErrorMsg(null);
    setWindivertReloadPending(true);
    try {
      await api.reloadWinDivert();
      await refreshStatus(true);
    } catch (err) {
      setErrorMsg(String(err));
      await refreshStatus(true);
    } finally {
      setWindivertReloadPending(false);
    }
  };

  const handleStartDaemon = async () => {
    setErrorMsg(null);
    try {
      await api.startDaemonElevated();
      await refreshStatus(true);
    } catch (err) {
      if (!serviceOffline) {
        setErrorMsg(String(err));
      }
    }
  };

  const handleInstallService = async () => {
    if (serviceOpPending) return;
    setErrorMsg(null);
    setServiceOpPending("install");
    try {
      const nextState = await api.installServiceElevated();
      setWindowsServiceState(nextState);
      await refreshStatus(true);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setServiceOpPending(null);
    }
  };

  const isStartingService =
    startupState?.phase === "checking" || startupState?.phase === "starting";
  const isWindowsServiceInstalled =
    windowsServiceState !== null && windowsServiceState !== "not_installed";

  const hasKillSwitchProtection = hasBuiltinCoreKillSwitchProtection(
    status,
    minimalStatus,
  );

  const protectState = resolveProtectState({
    serviceOffline,
    isStartingService,
    engineEnabled: status
      ? status.config.engine_enabled
      : Boolean(minimalStatus?.engine_enabled),
    driverLoaded: status
      ? status.windivert_loaded
      : (minimalStatus?.windivert_loaded ?? true),
    coreEnabled: status?.mihomo?.enabled ?? minimalStatus?.mihomo_enabled ?? false,
    coreRunning: status?.mihomo?.running ?? minimalStatus?.mihomo_running ?? false,
    coreHealthy: status?.upstream_health?.[BUILTIN_MIHOMO_PROXY_ID]?.healthy,
    hasKillSwitchProtection,
  });

  const isFillHeightPage =
    page === "logs" ||
    page === "connections" ||
    (page === "routing" && routingSubTab === "active");

  const activeSubTabKey = resolveSubTabKeyForView(page, {
    proxySubTab,
    routingSubTab,
    rulesSubTab,
    logsSubTab: systemLogsTab,
    connectionsSubTab,
    trafficTab,
    trafficRange,
  });

  const getActiveScrollContainer = useCallback(
    () => (isFillHeightPage ? pageScrollContainerRef.current : workspaceRef.current),
    [isFillHeightPage],
  );

  const captureCurrentViewState = useCallback(
    () =>
      buildRelaunchViewState({
        page,
        proxySubTab,
        routingSubTab,
        rulesSubTab,
        logsSubTab: systemLogsTab,
        connectionsSubTab,
        trafficTab,
        trafficRange,
        scrollTop: getActiveScrollContainer()?.scrollTop ?? 0,
      }),
    [
      page,
      proxySubTab,
      routingSubTab,
      rulesSubTab,
      systemLogsTab,
      connectionsSubTab,
      trafficTab,
      trafficRange,
      getActiveScrollContainer,
    ],
  );

  const captureCurrentViewStateRef = useRef(captureCurrentViewState);
  captureCurrentViewStateRef.current = captureCurrentViewState;

  useEffect(() => {
    const controller = createActiveViewSyncController({
      debounceMs: 100,
      capture: () => captureCurrentViewStateRef.current(),
      send: (viewState) => {
        void api.setActiveViewState(viewState).catch(() => {});
      },
    });
    viewSyncControllerRef.current = controller;
    return () => {
      controller.dispose();
      viewSyncControllerRef.current = null;
    };
  }, []);

  const activeScrollContainer = isFillHeightPage
    ? pageScrollContainer
    : workspaceRef.current;

  useEffect(() => {
    if (!navHydrated) return;
    const controller = viewSyncControllerRef.current;
    if (!controller) return;
    controller.syncNow();
    return controller.attach(activeScrollContainer, window, document);
  }, [navHydrated, activeScrollContainer, captureCurrentViewState]);

  const handleRelaunchAsAdmin = async () => {
    if (relaunchingAdmin) return;
    setErrorMsg(null);
    setRelaunchingAdmin(true);
    try {
      await api.relaunchAsAdmin(captureCurrentViewState());
    } catch (err) {
      setErrorMsg(String(err));
      setRelaunchingAdmin(false);
    }
  };

  const handleRelaunchAsStandardUser = async () => {
    if (relaunchingStandard) return;
    setErrorMsg(null);
    setRelaunchingStandard(true);
    try {
      await api.relaunchAsStandardUser(captureCurrentViewState());
    } catch (err) {
      setErrorMsg(String(err));
      setRelaunchingStandard(false);
    }
  };

  const handleUninstallService = async () => {
    if (serviceOpPending) return;
    setErrorMsg(null);
    setServiceOpPending("uninstall");
    try {
      const nextState = await api.uninstallServiceElevated();
      setWindowsServiceState(nextState);
      await refreshStatus(true);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setServiceOpPending(null);
    }
  };

  const rules = status?.config.rules ?? [];
  const proxies = status?.config.proxies ?? [];

  const formatStartupFailureReason = (st: BackendStartupStatus | null): string => {
    if (!st) return "";
    switch (st.error_code) {
      case "uac_cancelled":
        return t("startupErr.uac_cancelled");
      case "uac_failed":
        return t("startupErr.uac_failed");
      case "service_exe_missing":
        return t("startupErr.service_exe_missing");
      case "service_ipc_unresponsive":
        return t("startupErr.service_ipc_unresponsive");
      case "startup_ipc_timeout":
        return t("startupErr.startup_ipc_timeout");
      default:
        return st.message ?? "";
    }
  };

  useEffect(() => {
    if (page !== "logs") {
      setLogsDataReady(false);
    }
    if (page !== "traffic") {
      setTrafficDataReady(false);
    }
  }, [page]);

  const coreReady =
    !isStartingService &&
    (serviceOffline ||
      (isElevated !== null && (status !== null || minimalStatus !== null)));

  const proxiesPanelView = resolveProxiesPanelViewState({
    serviceOffline,
    mihomoRunning: Boolean(status?.mihomo?.running),
    snap: mihomoProxiesSnap,
    snapToken: mihomoProxiesSnapToken,
    settledToken: mihomoProxiesSettledToken,
    snapContextKey: mihomoProxiesSnapContextKey,
    currentSnapToken: currentMihomoSnapToken,
    currentContextKey: currentMihomoSnapContextKey,
    loading: mihomoProxiesLoading,
    waitingRetry: mihomoProxiesWaitingRetry,
  });

  const isActivePageDataReady = (() => {
    if (!coreReady) return false;
    switch (page) {
      case "profiles":
        return userUnavailable || mihomoProfilesSettled;
      case "presets":
        return userUnavailable || presetsSnapshot !== null;
      case "automation":
        return userUnavailable || automationSnapshot !== null;
      case "proxies":
        if (proxySubTab === "mihomo") {
          return (
            userUnavailable ||
            !status?.mihomo?.running ||
            (!proxiesPanelView.loading && proxiesPanelView.snapshot !== null)
          );
        }
        if (proxySubTab === "providers") {
          return (
            userUnavailable ||
            !status?.mihomo?.running ||
            (!mihomoProxyProvidersLoading && mihomoProxyProviders !== null)
          );
        }
        return true;
      case "routing":
        if (routingSubTab === "active") {
          return (
            userUnavailable ||
            !status?.mihomo?.running ||
            (!mihomoRulesLoading && mihomoRules !== null)
          );
        }
        if (routingSubTab === "providers") {
          return (
            userUnavailable ||
            !status?.mihomo?.running ||
            (!mihomoRuleProvidersLoading && mihomoRuleProviders !== null)
          );
        }
        if (routingSubTab === "templates") {
          return userUnavailable || routingTemplatesSettled;
        }
        return true;
      case "connections":
        return userUnavailable || !recordingLogs || eventsSettled;
      case "traffic":
        return userUnavailable || trafficDataReady;
      case "logs":
        return logsDataReady;
      default:
        return true;
    }
  })();

  useLayoutEffect(() => {
    const pending = pendingRestoreScrollRef.current;
    if (pending && pending.page === page && !isFillHeightPage) {
      return;
    }
    if (pending && pending.page !== page) {
      scrollRestoreControllerRef.current?.dispose();
      scrollRestoreControllerRef.current = null;
      pendingRestoreScrollRef.current = null;
    }
    if (workspaceRef.current) {
      workspaceRef.current.scrollTop = 0;
    }
  }, [page, isFillHeightPage]);

  useEffect(() => {
    const pending = pendingRestoreScrollRef.current;
    if (
      !pending ||
      pending.page !== page ||
      pending.subTabKey !== activeSubTabKey
    ) {
      scrollRestoreControllerRef.current?.dispose();
      scrollRestoreControllerRef.current = null;
      if (pending) {
        pendingRestoreScrollRef.current = null;
      }
      return;
    }

    if (!scrollRestoreControllerRef.current?.isActive()) {
      scrollRestoreControllerRef.current = createScrollRestoreController({
        targetScrollTop: pending.scrollTop,
        onDone: () => {
          scrollRestoreControllerRef.current = null;
          pendingRestoreScrollRef.current = null;
        },
      });
    }
  }, [page, activeSubTabKey, restoreScrollSeq]);

  useEffect(() => {
    const controller = scrollRestoreControllerRef.current;
    if (!controller?.isActive()) return;

    const targetContainer = isFillHeightPage
      ? pageScrollContainer
      : workspaceRef.current;
    const extraObserveTargets = isFillHeightPage
      ? []
      : [workspaceInnerRef.current];

    controller.attach(targetContainer, extraObserveTargets, [
      workspaceRef.current,
    ]);
    controller.setDataReady(isActivePageDataReady);
  }, [
    page,
    activeSubTabKey,
    isFillHeightPage,
    pageScrollContainer,
    isActivePageDataReady,
    restoreScrollSeq,
  ]);

  useEffect(() => {
    return () => {
      scrollRestoreControllerRef.current?.dispose();
      scrollRestoreControllerRef.current = null;
    };
  }, []);

  return (
    <div className="app-layout" data-protect={protectState}>
      <TitleBar
        appVersion={appVersion}
        isMaximized={isWindowMaximized}
        sidebarCollapsed={sidebarCollapsed}
        onToggleSidebar={toggleSidebarCollapsed}
        onStartDragging={() => void api.windowStartDragging().catch(() => {})}
        onMinimize={() => void api.windowMinimize().catch(() => {})}
        onToggleMaximize={() =>
          void api
            .windowToggleMaximize()
            .then((next) => setIsWindowMaximized(Boolean(next)))
            .catch(() => {})
        }
        onClose={() => void api.windowClose().catch(() => {})}
        t={t}
      />
      <div className="app-body">
        <Sidebar
          page={page}
          onSelectPage={setPage}
          collapsed={sidebarCollapsed}
          width={effectiveSidebarWidth}
          minWidth={SIDEBAR_MIN_WIDTH}
          maxWidth={maxSidebarWidth}
          onResizeWidth={handleResizeSidebarWidth}
          onCommitWidth={handleCommitSidebarWidth}
          onCancelResize={handleCancelSidebarResize}
          onResetWidth={handleResetSidebarWidth}
          protectState={protectState}
          automationState={resolveSidebarAutomationState(
            status?.automation,
            automationSnapshot,
            serviceOffline,
          )}
          isElevated={isElevated}
          proxiesCount={proxies.length}
        rulesCount={status?.rules_count ?? rules.length}
        routingRulesCount={resolveSidebarRoutingRulesCount({
          loadedRulesCount: mihomoRules ? mihomoRules.length : null,
          statusRulesCount: status?.mihomo?.active_rules_count ?? null,
          mihomoRunning: Boolean(!serviceOffline && status?.mihomo?.running),
        })}
        customRulesCount={status?.mihomo?.config.custom_rules?.length ?? 0}
        profilesCount={mihomoProfiles.length}
        presetsCount={
          status?.presets_count ??
          presetsSnapshot?.presets.length ??
          minimalStatus?.presets?.length ??
          1
        }
        mihomoProxiesSnap={mihomoProxiesSnap}
        proxiesCountLoading={Boolean(
          !serviceOffline &&
            status?.mihomo?.running &&
            mihomoProxiesSnap === null &&
            (mihomoProxiesLoading ||
              mihomoProxiesWaitingRetry ||
              mihomoProxiesSettledToken !== currentMihomoSnapToken),
        )}
        hasUpdate={Boolean(updateInfo?.has_update)}
        relaunchingAdmin={relaunchingAdmin}
        relaunchingStandard={relaunchingStandard}
        onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
        onRelaunchAsStandardUser={() => void handleRelaunchAsStandardUser()}
        t={t}
      />

      {/* Right Inset Functional Workspace */}
      <main
        className={`workspace ${isFillHeightPage ? "is-locked-scroll" : ""}`}
        ref={workspaceRef}
      >
        <div
          className={`workspace-inner ${page === "dashboard" ? "is-dashboard" : ""} ${
            isFillHeightPage ? "is-fill-height" : ""
          }`}
          ref={workspaceInnerRef}
        >
          {isElevated === false &&
            !serviceOffline &&
            status === null &&
            minimalStatus !== null && (
            <Banner
              tone="info"
              icon={<ShieldIcon />}
              title={t("banner.readOnlyTitle")}
              description={t("banner.readOnlyDesc")}
              actions={
                <Button
                  variant="primary"
                  size="sm"
                  disabled={relaunchingAdmin}
                  onClick={() => void handleRelaunchAsAdmin()}
                >
                  {relaunchingAdmin
                    ? t("banner.relaunchingAdminBtn")
                    : t("banner.relaunchAdminBtn")}
                </Button>
              }
            />
          )}

          {serviceOffline && (
            <Banner
              tone={isStartingService ? "info" : "warn"}
              icon={isStartingService ? <RefreshIcon /> : <AlertIcon />}
              title={
                isStartingService ? t("banner.startingTitle") : t("banner.offlineTitle")
              }
              description={
                isStartingService
                  ? t("banner.startingDesc")
                  : startupState?.phase === "failed" &&
                      (startupState.error_code || startupState.message)
                    ? t("banner.autoStartFailedDesc", {
                        reason: formatStartupFailureReason(startupState),
                      })
                    : t("banner.offlineDesc")
              }
              actions={
                <>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={isStartingService}
                    onClick={() => void handleStartDaemon()}
                  >
                    {isStartingService ? t("banner.startingBtn") : t("banner.startNow")}
                  </Button>
                  {(!isWindowsServiceInstalled ||
                    windowsServiceState === "disabled") && (
                    <Button
                      size="sm"
                      disabled={serviceOpPending !== null}
                      onClick={() => void handleInstallService()}
                    >
                      {serviceOpPending === "install"
                        ? t("settings.installingServiceBtn")
                        : t("banner.installService")}
                    </Button>
                  )}
                </>
              }
            />
          )}

          {status?.windivert_error && (() => {
            const wdHintKey = getWinDivertErrorHintKey(status.windivert_error);
            return (
              <Banner
                tone="warn"
                icon={<AlertIcon />}
                title={t("banner.windivertWarnTitle")}
                description={
                  <div className="banner-desc-stack">
                    {wdHintKey && <span>{t(wdHintKey)}</span>}
                    <span className="mono banner-desc-raw selectable">
                      {status.windivert_error}
                    </span>
                  </div>
                }
                actions={
                  adminUnavailable ? (
                    isElevated === false ? (
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={relaunchingAdmin}
                        onClick={() => void handleRelaunchAsAdmin()}
                      >
                        {relaunchingAdmin
                          ? t("banner.relaunchingAdminBtn")
                          : t("banner.relaunchAdminBtn")}
                      </Button>
                    ) : undefined
                  ) : (
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={windivertReloadPending}
                      onClick={() => void handleReloadWinDivert()}
                    >
                      {windivertReloadPending
                        ? t("banner.windivertRetryingBtn")
                        : t("banner.windivertRetryBtn")}
                    </Button>
                  )
                }
              />
            );
          })()}

          {status?.config_error && (
            <Banner
              tone="danger"
              icon={<AlertIcon />}
              title={t("banner.configErrTitle")}
              description={<span className="mono">{status.config_error}</span>}
            />
          )}

          {status?.wfp_error && (
            <Banner
              tone="danger"
              icon={<AlertIcon />}
              title={t("banner.wfpErrTitle")}
              description={<span className="mono">{status.wfp_error}</span>}
              actions={
                adminUnavailable ? (
                  isElevated === false ? (
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={relaunchingAdmin}
                      onClick={() => void handleRelaunchAsAdmin()}
                    >
                      {relaunchingAdmin
                        ? t("banner.relaunchingAdminBtn")
                        : t("banner.relaunchAdminBtn")}
                    </Button>
                  ) : undefined
                ) : (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={wfpSyncPending}
                    onClick={() => void handleRetryWfpSync()}
                  >
                    {t("banner.wfpRetryBtn")}
                  </Button>
                )
              }
            />
          )}

          {(status?.mihomo?.direct_blocked_rules?.length ?? 0) > 0 && status && (
            <Banner
              tone="warn"
              icon={<AlertIcon />}
              title={t("banner.directBlockTitle")}
              description={(() => {
                const blocked = status.mihomo?.direct_blocked_rules ?? [];
                const ruleNameById = new Map(
                  status.config.rules.map((rule) => [rule.id, rule.name]),
                );
                const names = blocked
                  .map((item) => ruleNameById.get(item.rule_id) ?? item.rule_id)
                  .join("、");
                const detail = blocked[0]?.detail ?? "";
                return status.mihomo?.config.mode === "direct"
                  ? t("banner.directBlockDescDirectMode", { rules: names })
                  : t("banner.directBlockDescSelection", {
                      rules: names,
                      detail,
                    });
              })()}
              actions={
                status.mihomo?.config.mode === "direct" ? (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => void handleSetMihomoMode("rule")}
                  >
                    {t("banner.directBlockSwitchToRule")}
                  </Button>
                ) : (
                  <>
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => {
                        setProxySubTab("mihomo");
                        setPage("proxies");
                      }}
                    >
                      {t("banner.directBlockOpenProxies")}
                    </Button>
                    <Button size="sm" onClick={() => setPage("rules")}>
                      {t("banner.directBlockOpenRules")}
                    </Button>
                  </>
                )
              }
            />
          )}

          {lastUpdateError && (
            <Banner
              tone="danger"
              icon={<AlertIcon />}
              title={t("banner.errorTitle")}
              description={<span className="mono">{lastUpdateError}</span>}
              actions={
                <Button size="sm" onClick={() => setLastUpdateError(null)}>
                  {t("common.close")}
                </Button>
              }
            />
          )}

          {mihomoProxiesErrorMsg && (
            <Banner
              tone="danger"
              icon={<AlertIcon />}
              title={t("banner.errorTitle")}
              description={<span className="mono">{mihomoProxiesErrorMsg}</span>}
              actions={
                <Button size="sm" onClick={() => setMihomoProxiesErrorMsg(null)}>
                  {t("common.close")}
                </Button>
              }
            />
          )}

          {errorMsg && (
            <Banner
              tone={errorIsConflict ? "warn" : "danger"}
              icon={<AlertIcon />}
              title={t("banner.errorTitle")}
              description={<span className="mono">{errorMsg}</span>}
              actions={
                <>
                  {errorIsConflict && (
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => {
                        setErrorMsg(null);
                        void handleRefreshAllPresetDomain();
                      }}
                    >
                      <RefreshIcon />
                      <span>{t("presetConflict.refreshBtn")}</span>
                    </Button>
                  )}
                  <Button size="sm" onClick={() => setErrorMsg(null)}>
                    {t("common.close")}
                  </Button>
                </>
              }
            />
          )}

          {page === "dashboard" &&
            (isElevated === false && !serviceOffline && status === null && minimalStatus ? (
              <section className="dash-card" aria-label={t("readOnly.cardTitle")}>
                <div className="dash-card-head">
                  <div className="dash-card-title-wrap">
                    <span className="dash-card-title">{t("readOnly.cardTitle")}</span>
                  </div>
                </div>
                <div className="dash-kv-list">
                  <div className="dash-kv-row">
                    <span className="dash-kv-key">{t("readOnly.serviceLabel")}</span>
                    <Badge tone={minimalStatus.service_running ? "accent" : "danger"}>
                      {minimalStatus.service_running
                        ? t("readOnly.stateRunning")
                        : t("readOnly.statePaused")}
                    </Badge>
                  </div>
                  <div className="dash-kv-row">
                    <span className="dash-kv-key">{t("readOnly.engineLabel")}</span>
                    <Badge tone={minimalStatus.engine_enabled ? "accent" : "warn"}>
                      {minimalStatus.engine_enabled
                        ? t("readOnly.stateRunning")
                        : t("readOnly.statePaused")}
                    </Badge>
                  </div>
                  <div className="dash-kv-row">
                    <span className="dash-kv-key">{t("readOnly.driverLabel")}</span>
                    <Badge tone={minimalStatus.windivert_loaded ? "accent" : "neutral"}>
                      {minimalStatus.windivert_loaded
                        ? t("readOnly.stateLoaded")
                        : t("readOnly.stateUnloaded")}
                    </Badge>
                  </div>
                  <div className="dash-kv-row">
                    <span className="dash-kv-key">{t("readOnly.wfpLabel")}</span>
                    <Badge tone={minimalStatus.wfp_active ? "accent" : "neutral"} mono>
                      {minimalStatus.persistent_kill_switch_rules}
                    </Badge>
                  </div>
                  <div className="dash-kv-row">
                    <span className="dash-kv-key">{t("readOnly.coreLabel")}</span>
                    <Badge tone={minimalStatus.mihomo_running ? "accent" : "neutral"}>
                      {minimalStatus.mihomo_enabled
                        ? `${minimalStatus.mihomo_running ? t("readOnly.stateRunning") : t("readOnly.statePaused")} (${
                            minimalStatus.mihomo_mode === "rule"
                              ? t("mihomo.modeRuleShort")
                              : minimalStatus.mihomo_mode === "global"
                                ? t("mihomo.modeGlobalShort")
                                : t("mihomo.modeDirectShort")
                          })`
                        : t("readOnly.stateDisabled")}
                    </Badge>
                  </div>
                  <div className="dash-kv-row">
                    <span className="dash-kv-key">{t("readOnly.mixedPortLabel")}</span>
                    <Badge
                      tone={
                        minimalStatus.mihomo_enabled && minimalStatus.mixed_port_enabled
                          ? "info"
                          : "neutral"
                      }
                      mono
                    >
                      {minimalStatus.mihomo_enabled &&
                      minimalStatus.mixed_port_enabled &&
                      minimalStatus.mixed_port
                        ? `${minimalStatus.mixed_allow_lan ? "0.0.0.0" : "127.0.0.1"}:${minimalStatus.mixed_port}`
                        : t("readOnly.stateDisabled")}
                    </Badge>
                  </div>
                </div>
              </section>
            ) : (
              <DashboardPage
                status={status}
                serviceOffline={serviceOffline}
                adminUnavailable={adminUnavailable}
                isStartingService={isStartingService}
                isElevated={isElevated}
                relaunchingAdmin={relaunchingAdmin}
                onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
                protectState={protectState}
                profiles={mihomoProfiles}
                proxiesSnapshot={
                  mihomoSnapMatchesCurrent ? mihomoProxiesSnap : null
                }
                trafficHistory={trafficHistory}
                mihomoPending={mihomoPending}
                locale={locale}
                exitIpInfo={exitIpInfo}
                exitIpLoading={exitIpLoading || waitingMihomoSnap}
                exitIpError={exitIpError}
                aiExitProbes={aiExitProbes}
                aiProbesLoading={aiProbesLoading || waitingMihomoSnap}
                onRefreshExitIp={() => void fetchExitIp(exitIpTriggerKey, canCacheExitIp)}
                t={t}
                onToggleEngine={() => void handleToggleEngine()}
                onStartDaemon={() => void handleStartDaemon()}
                onSaveMihomoPatch={(patch) =>
                  void saveMihomoConfigPatch(patch)
                }
                onSetMihomoMode={(mode) => void handleSetMihomoMode(mode)}
                onProbeRuleExit={handleProbeRuleExit}
                onNavigate={(targetPage, opts) => {
                  setPage(targetPage);
                  if (opts?.openNewRule) {
                    setOpenNewRuleSignal((prev) => prev + 1);
                  }
                  if (opts?.openAddSub) {
                    setOpenAddProfileSignal((prev) => prev + 1);
                  }
                  if (opts?.settingsTarget) {
                    focusSettingsTarget(opts.settingsTarget);
                  }
                }}
              />
            ))}

          {page === "rules" && (
            <RulesPage
              status={status}
              rulesSubTab={rulesSubTab}
              onSubTabChange={setRulesSubTab}
              serviceOffline={userUnavailable}
              adminUnavailable={adminUnavailable}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              mihomoProxiesSnap={mihomoProxiesSnap}
              profiles={mihomoProfiles}
              profileBindableNodes={profileBindableNodes}
              openNewRuleSignal={openNewRuleSignal}
              onConsumeOpenNewRule={() => setOpenNewRuleSignal(0)}
              pendingSplitLaneJump={pendingSplitLaneJump}
              onConsumePendingSplitLaneJump={() => setPendingSplitLaneJump(null)}
              pendingRuleCreateJump={pendingRuleCreateJump}
              onConsumePendingRuleCreateJump={() => setPendingRuleCreateJump(null)}
              pendingRuleEditJump={pendingRuleEditJump}
              onConsumePendingRuleEditJump={() => setPendingRuleEditJump(null)}
              onProbeRuleExit={handleProbeRuleExit}
              onAcceptRuleExitBaseline={handleAcceptRuleExitBaseline}
              onPauseRuleExitGuard={handlePauseRuleExitGuard}
              locale={locale}
              t={t}
              onRefreshStatus={refreshStatus}
              onSaveMihomoPatch={saveMihomoConfigPatch}
              mihomoPending={mihomoPending}
              ruleCoordinator={ruleCoordinatorRef.current}
              pendingRuleOps={pendingRuleOps}
              onScrollTop={scrollWorkspaceTop}
              onError={setErrorMsg}
            />
          )}

          {page === "routing" && (
            <RoutingRulesPage
              activeSubTab={routingSubTab}
              onSubTabChange={setRoutingSubTab}
              status={status}
              serviceOffline={userUnavailable}
              adminUnavailable={adminUnavailable}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              mihomoProxiesSnap={mihomoProxiesSnap}
              mihomoPending={mihomoPending}
              activeRules={mihomoRules ?? []}
              activeRulesLoading={mihomoRulesLoading}
              ruleProviders={effectiveRuleProviders}
              ruleProvidersLoading={mihomoRuleProvidersLoading}
              ruleProviderQueueState={{
                ...ruleProviderQueueState,
                hasAnyUpdating: anyProviderUpdating,
              }}
              routingTemplates={routingTemplates}
              activeRoutingTemplateId={activeRoutingTemplateId}
              presetToken={getCurrentPresetToken()}
              subscriptionRouting={subscriptionRouting}
              locale={locale}
              t={t}
              onRefreshActiveRules={refreshMihomoRules}
              onRefreshRuleProviders={refreshMihomoRuleProviders}
              onUpdateRuleProvider={handleUpdateRuleProvider}
              onUpdateAllRuleProviders={handleUpdateAllRuleProviders}
              onSaveMihomoPatch={saveMihomoConfigPatch}
              onTemplatesChanged={async () => {
                invalidateExitIpCache();
                mihomoRulesLoadedKeyRef.current = null;
                setMihomoRules(null);
                setMihomoProxyProviders(null);
                setMihomoProxyProvidersVersion(null);
                setMihomoRuleProviders(null);
                setMihomoRuleProvidersVersion(null);
                await Promise.all([refreshRoutingTemplates(), refreshStatus(true)]);
                const tasks: Promise<void>[] = [
                  refreshMihomoProxies(true, undefined, true),
                ];
                if (pageRef.current === "routing") {
                  tasks.push(refreshMihomoRules(true));
                  tasks.push(refreshMihomoRuleProviders(true));
                }
                if (pageRef.current === "proxies") {
                  tasks.push(refreshMihomoProxyProviders(true));
                }
                await Promise.all(tasks);
              }}
              onGoProfiles={() => setPage("profiles")}
              onError={setErrorMsg}
              onScrollContainerChange={handlePageScrollContainerChange}
            />
          )}

          {page === "proxies" && (
            <ProxiesPage
              status={status}
              serviceOffline={userUnavailable}
              adminUnavailable={adminUnavailable}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              proxySubTab={proxySubTab}
              onSubTabChange={setProxySubTab}
              mihomoProxiesSnap={proxiesPanelView.snapshot}
              mihomoProxiesLoading={proxiesPanelView.loading}
              proxyProviders={effectiveProxyProviders}
              proxyProvidersLoading={mihomoProxyProvidersLoading}
              proxyProviderQueueState={{
                ...proxyProviderQueueState,
                hasAnyUpdating: anyProviderUpdating,
              }}
              proxyGroupsDefaultCollapsed={proxyGroupsDefaultCollapsed}
              proxyGroupCollapseOverrides={proxyGroupCollapseOverrides}
              onChangeProxyGroupCollapseOverrides={setProxyGroupCollapseOverrides}
              locale={locale}
              t={t}
              onRefreshMihomoProxies={refreshMihomoProxies}
              onRefreshProxyProviders={refreshMihomoProxyProviders}
              onUpdateProxyProvider={handleUpdateProxyProvider}
              onUpdateAllProxyProviders={handleUpdateAllProxyProviders}
              onSaveMihomoPatch={saveMihomoConfigPatch}
              onSetMihomoMode={handleSetMihomoMode}
              onRefreshStatus={refreshStatus}
              onProxyMutated={invalidateExitIpCache}
              onGoProfiles={() => setPage("profiles")}
              onScrollTop={scrollWorkspaceTop}
              onError={setErrorMsg}
              mihomoProfiles={mihomoProfiles}
              profileBindableNodes={profileBindableNodes}
            />
          )}

          {page === "profiles" && (
            <ProfilesPage
              profiles={mihomoProfiles}
              activeProfileId={activeProfileId ?? status?.mihomo?.active_profile_id ?? null}
              presetToken={getCurrentPresetToken()}
              refreshingAll={refreshingAllProfiles}
              serviceOffline={userUnavailable}
              locale={locale}
              openAddSignal={openAddProfileSignal}
              onConsumeOpenAdd={() => setOpenAddProfileSignal(0)}
              t={t}
              onRefreshProfiles={refreshMihomoProfiles}
              onStatusRefresh={async () => {
                await Promise.all([refreshStatus(true), refreshPresetsSnapshot()]);
              }}
              onError={setErrorMsg}
            />
          )}

          {page === "presets" && (
            <PresetsPage
              status={status}
              snapshot={presetsSnapshot}
              automationConfig={automationSnapshot?.config ?? null}
              profiles={mihomoProfiles}
              routingTemplates={routingTemplates}
              mihomoProxiesSnap={mihomoProxiesSnap}
              serviceOffline={userUnavailable}
              adminUnavailable={adminUnavailable}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              t={t}
              onRefreshAll={handleRefreshAllPresetDomain}
              onError={setErrorMsg}
            />
          )}

          {page === "automation" && (
            <AutomationPage
              snapshot={automationSnapshot}
              presets={presetsSnapshot?.presets ?? []}
              locale={locale}
              serviceOffline={userUnavailable}
              adminUnavailable={adminUnavailable}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              t={t}
              onRefreshAutomation={refreshAutomationSnapshot}
              onSnapshotUpdated={setAutomationSnapshot}
              onRefreshStatus={refreshStatus}
              onError={setErrorMsg}
            />
          )}

          {page === "connections" && (
            <ConnectionsPage
              status={status}
              events={events}
              recordingLogs={recordingLogs}
              serviceOffline={userUnavailable}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              locale={locale}
              t={t}
              subTab={connectionsSubTab}
              onSubTabChange={setConnectionsSubTab}
              pendingLogFilter={pendingConnLogFilter}
              onConsumePendingLogFilter={() => setPendingConnLogFilter(null)}
              pendingLineageFocus={pendingLineageFocus}
              onConsumePendingLineageFocus={() => setPendingLineageFocus(null)}
              onCreateRuleFromJump={handleCreateRuleFromJump}
              onEditRuleFromJump={handleEditRuleFromJump}
              onAddChildToSplitLane={handleAddChildToSplitLane}
              onAddTargetToSplitLane={handleAddTargetToSplitLane}
              onAddDomainToSplitLane={handleAddTrafficDomainToSplitLane}
              onQuickAllowQuic={handleQuickAllowQuic}
              onQuickDisableBlockIpv6={handleQuickDisableBlockIpv6}
              onQuickStartMihomo={handleQuickStartMihomo}
              onQuickAcceptExitBaseline={handleQuickAcceptExitBaseline}
              onQuickPauseExitGuard={handleQuickPauseExitGuard}
              onOpenSettings={() => setPage("settings")}
              onToggleRecordingLogs={setRecordingLogs}
              onClearEvents={() => {
                pendingEnrichAttemptsRef.current.clear();
                setEvents([]);
              }}
              onError={setErrorMsg}
              onScrollContainerChange={handlePageScrollContainerChange}
            />
          )}

          {page === "traffic" && (
            <TrafficStatsPage
              status={status}
              serviceOffline={userUnavailable}
              serviceActuallyOffline={serviceOffline}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              range={trafficRange}
              onRangeChange={setTrafficRange}
              activeTab={trafficTab}
              onTabChange={setTrafficTab}
              onAddDomainToSplitLane={handleAddTrafficDomainToSplitLane}
              locale={locale}
              t={t}
              onError={setErrorMsg}
              onDataReadyChange={setTrafficDataReady}
            />
          )}

          {page === "logs" && (
            <SystemLogsPage
              activeSubTab={systemLogsTab}
              onSubTabChange={setSystemLogsTab}
              status={status}
              serviceOffline={adminUnavailable}
              serviceActuallyOffline={serviceOffline}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              windowsServiceState={windowsServiceState}
              appVersion={appVersion}
              locale={locale}
              t={t}
              onOpenSettings={() => {
                setPage("settings");
                focusSettingsTarget("mihomo-log-level");
              }}
              onError={setErrorMsg}
              onScrollContainerChange={handlePageScrollContainerChange}
              onDataReadyChange={setLogsDataReady}
            />
          )}

          {page === "settings" && (
            <SettingsPage
              status={status}
              mihomoProxiesSnap={mihomoProxiesSnap}
              serviceOffline={serviceOffline}
              userUnavailable={userUnavailable}
              controlUnavailable={adminUnavailable}
              isElevated={isElevated}
              relaunchingAdmin={relaunchingAdmin}
              relaunchingStandard={relaunchingStandard}
              onRelaunchAsAdmin={() => void handleRelaunchAsAdmin()}
              onRelaunchAsStandardUser={() => void handleRelaunchAsStandardUser()}
              isStartingService={isStartingService}
              windowsServiceState={windowsServiceState}
              serviceOpPending={serviceOpPending}
              windivertReloadPending={windivertReloadPending}
              onReloadWinDivert={() => void handleReloadWinDivert()}
              autostartEnabled={autostartEnabled}
              autostartPending={autostartPending}
              lightweightMode={lightweightMode}
              lightweightPending={lightweightPending}
              desktopNotificationsEnabled={desktopNotificationsEnabled}
              desktopNotificationsPending={desktopNotificationsPending}
              appVersion={appVersion}
              locale={locale}
              setLocale={setLocale}
              themeMode={themeMode}
              setThemeMode={setThemeMode}
              themePalette={themePalette}
              setThemePalette={setThemePalette}
              customThemes={customThemes}
              customThemesLoadState={customThemesLoadState}
              onRefreshCustomThemes={refreshCustomThemes}
              onUpsertCustomTheme={upsertCustomTheme}
              onRemoveCustomTheme={removeCustomTheme}
              workspaceWidth={workspaceWidth}
              onSetWorkspaceWidth={handleSetWorkspaceWidth}
              mihomoPending={mihomoPending}
              setMihomoPending={setMihomoPending}
              autoCheckUpdate={autoCheckUpdate}
              includePrerelease={includePrerelease}
              updateUseProxy={updateUseProxy}
              updateInfo={updateInfo}
              updateChecking={updateChecking}
              updateCheckError={updateCheckError}
              updateRunning={updateRunning}
              t={t}
              onRefreshStatus={refreshStatus}
              onSaveMihomoPatch={saveMihomoConfigPatch}
              onSetMihomoMode={handleSetMihomoMode}
              onReloadMihomo={handleReloadMihomo}
              onChangeMihomoLogLevel={handleChangeMihomoLogLevel}
              onToggleEngine={handleToggleEngine}
              onStartDaemon={handleStartDaemon}
              onInstallService={handleInstallService}
              onUninstallService={handleUninstallService}
              onToggleAutostart={handleToggleAutostart}
              onSetLightweightMode={handleSetLightweightMode}
              onSetDesktopNotificationsEnabled={handleSetDesktopNotificationsEnabled}
              onSendTestNotification={handleSendTestNotification}
              proxyGroupsDefaultCollapsed={proxyGroupsDefaultCollapsed}
              onSetProxyGroupsDefaultCollapsed={
                handleSetProxyGroupsDefaultCollapsed
              }
              onCheckForUpdates={runUpdateCheck}
              onOpenUpdateModal={handleOpenUpdateModal}
              onToggleAutoCheckUpdate={handleToggleAutoCheckUpdate}
              onTogglePrerelease={handleTogglePrerelease}
              onToggleUpdateUseProxy={handleToggleUpdateUseProxy}
              onBackupRestored={handleBackupRestored}
              onError={setErrorMsg}
              focusRequest={settingsFocusRequest}
              onConsumeFocusRequest={handleConsumeSettingsFocus}
              onGoInbounds={() => {
                setRulesSubTab("inbounds");
                setPage("rules");
              }}
            />
          )}
        </div>
      </main>
      </div>

      <UpdateModal
        open={showUpdateModal}
        onClose={() => setShowUpdateModal(false)}
        updateInfo={updateInfo}
        appVersion={appVersion}
        locale={locale}
        updateRunning={updateRunning}
        updateProgress={updateProgress}
        updateInstallError={updateInstallError}
        t={t}
        onStartInstall={handleStartUpdateInstall}
      />

      <GlobalTooltip />
    </div>
  );
}
