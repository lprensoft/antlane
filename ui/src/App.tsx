import { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "./api";
import { ChangelogMarkdown } from "./components/ChangelogMarkdown";
import { SettingGroup, SettingRow, ToggleSwitch, CustomSelect, type SelectOption } from "./components/Controls";
import {
  DashboardPage,
  countRealMihomoNodes,
  type TrafficPoint,
} from "./components/DashboardPage";
import { MihomoProxiesPanel } from "./components/MihomoProxiesPanel";
import { ProfilesPage } from "./components/ProfilesPage";
import { CompactProcessIcon, RuleAppIcon } from "./components/RuleAppIcon";
import { SystemLogsPage, type SystemLogsTab } from "./components/SystemLogsPage";
import {
  ActivityIcon,
  AlertIcon,
  CheckCircleIcon,
  CpuIcon,
  DashboardIcon,
  DownloadIcon,
  EditIcon,
  FileIcon,
  FolderIcon,
  GlobeIcon,
  InfoIcon,
  LayersIcon,
  MonitorIcon,
  MoonIcon,
  PlusIcon,
  PowerIcon,
  RefreshIcon,
  RulesIcon,
  SearchIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  SunIcon,
  TerminalIcon,
  TrashIcon,
  UnlockIcon,
} from "./components/Icons";
import { useI18n, type TranslationKey } from "./i18n";
import { useTheme } from "./theme";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  type AppRule,
  type BackendStartupStatus,
  type ConnectionEvent,
  type DnsEnhancedMode,
  type DnsProxyScope,
  type EngineStatus,
  type GeoAssetInfo,
  type Locale,
  type MatchMode,
  type MihomoConfig,
  type MihomoDnsConfig,
  type MihomoLogLevel,
  type MihomoMode,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type MihomoRuleItem,
  type ProxyHealthStatus,
  type ProxyProtocol,
  type ProxyServerConfig,
  type ReleaseNoteEntry,
  type RuleAction,
  type RunningProcessInfo,
  type ThemeMode,
  type UpdateCheckResult,
  type UpdateProgressEvent,
  type WindowsServiceState,
} from "./types";

const UPDATE_PRERELEASE_STORAGE_KEY = "antlane.update_prerelease";
const UPDATE_AUTO_CHECK_STORAGE_KEY = "antlane.update_auto_check";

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

function pickReleaseNotes(entry: ReleaseNoteEntry, locale: Locale): string {
  if (locale === "zh-CN" || locale === "zh-TW") {
    return entry.notes_zh ?? entry.notes_raw;
  }
  return entry.notes_en ?? entry.notes_raw;
}

function formatBytesMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

type NavPage =
  | "dashboard"
  | "proxies"
  | "rules"
  | "profiles"
  | "connections"
  | "logs"
  | "settings";
type DecisionFilter = "all" | "proxy" | "block" | "direct";
type SearchMatchMode = "include" | "exclude";

interface CompactConnectionRow {
  event: ConnectionEvent;
  count: number;
}

function formatLogTime(timestampMs: number, locale: Locale): string {
  return new Date(timestampMs).toLocaleTimeString(locale, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
}

interface DecisionMeta {
  labelKey: TranslationKey;
  tipKey: TranslationKey;
  badgeClass: string;
  noteTone: "danger" | "warn";
  filterGroup: "proxy" | "direct" | "block";
}

const KNOWN_DECISIONS = new Map<string, DecisionMeta>([
  [
    "proxy",
    {
      labelKey: "conn.decision.proxy",
      tipKey: "conn.decisionTip.proxy",
      badgeClass: "proxy",
      noteTone: "danger",
      filterGroup: "proxy",
    },
  ],
  [
    "direct",
    {
      labelKey: "conn.decision.direct",
      tipKey: "conn.decisionTip.direct",
      badgeClass: "direct",
      noteTone: "danger",
      filterGroup: "direct",
    },
  ],
  [
    "block",
    {
      labelKey: "conn.decision.block",
      tipKey: "conn.decisionTip.block",
      badgeClass: "block",
      noteTone: "danger",
      filterGroup: "block",
    },
  ],
  [
    "dns_proxy",
    {
      labelKey: "conn.decision.dns_proxy",
      tipKey: "conn.decisionTip.dns_proxy",
      badgeClass: "dns_proxy",
      noteTone: "warn",
      filterGroup: "proxy",
    },
  ],
  [
    "dot_block",
    {
      labelKey: "conn.decision.dot_block",
      tipKey: "conn.decisionTip.dot_block",
      badgeClass: "dot_block",
      noteTone: "warn",
      filterGroup: "block",
    },
  ],
  [
    "kill_switch_drop",
    {
      labelKey: "conn.decision.kill_switch_drop",
      tipKey: "conn.decisionTip.kill_switch_drop",
      badgeClass: "kill_switch_drop",
      noteTone: "danger",
      filterGroup: "block",
    },
  ],
  [
    "proxy_error",
    {
      labelKey: "conn.decision.proxy_error",
      tipKey: "conn.decisionTip.proxy_error",
      badgeClass: "proxy_error",
      noteTone: "danger",
      filterGroup: "block",
    },
  ],
  [
    "quic_fallback_drop",
    {
      labelKey: "conn.decision.quic_fallback_drop",
      tipKey: "conn.decisionTip.quic_fallback_drop",
      badgeClass: "quic_fallback_drop",
      noteTone: "warn",
      filterGroup: "block",
    },
  ],
  [
    "reset_stale_direct",
    {
      labelKey: "conn.decision.reset_stale_direct",
      tipKey: "conn.decisionTip.reset_stale_direct",
      badgeClass: "reset_stale_direct",
      noteTone: "warn",
      filterGroup: "block",
    },
  ],
  [
    "ipv6_block",
    {
      labelKey: "conn.decision.ipv6_block",
      tipKey: "conn.decisionTip.ipv6_block",
      badgeClass: "ipv6_block",
      noteTone: "warn",
      filterGroup: "block",
    },
  ],
]);

const KNOWN_EVENT_REASONS = new Map<string, TranslationKey>([
  ["Reset pre-existing direct connection to enforce rule", "conn.reason.resetStaleDirect"],
  ["Configured upstream proxy not found", "conn.reason.proxyNotFound"],
  ["Upstream proxy unhealthy with Kill Switch enabled", "conn.reason.proxyUnhealthyKillSwitch"],
  ["UDP blocked to enforce TCP fallback over proxy", "conn.reason.udpFallbackTcp"],
  ["IPv6 blocked to force IPv4 proxy fallback", "conn.reason.ipv6FallbackBlock"],
]);

const DECISION_ACRONYMS = new Set([
  "QUIC",
  "TCP",
  "UDP",
  "IP",
  "IPV4",
  "IPV6",
  "TLS",
  "RST",
  "DNS",
  "SNI",
  "WFP",
  "HTTP",
  "HTTPS",
  "SOCKS5",
]);

function formatFallbackDecision(raw: string): string {
  const words = raw
    .trim()
    .split(/[_\s]+/)
    .filter(Boolean);
  if (words.length === 0) return raw;
  return words
    .map((word) => {
      const upper = word.toUpperCase();
      if (DECISION_ACRONYMS.has(upper)) return upper;
      return upper[0] + word.slice(1).toLowerCase();
    })
    .join(" ");
}

function resolveDecisionDisplay(raw: string, t: (key: TranslationKey) => string) {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      label: t("common.unknown"),
      tooltip: undefined as string | undefined,
      badgeClass: "neutral",
      noteTone: "danger" as const,
      filterGroup: null as "proxy" | "direct" | "block" | null,
    };
  }
  const meta = KNOWN_DECISIONS.get(trimmed.toLowerCase());
  if (meta) {
    return {
      label: t(meta.labelKey),
      tooltip: `${t(meta.tipKey)}\n[${trimmed}]`,
      badgeClass: meta.badgeClass,
      noteTone: meta.noteTone,
      filterGroup: meta.filterGroup,
    };
  }
  return {
    label: formatFallbackDecision(trimmed),
    tooltip: `[${trimmed}]`,
    badgeClass: "neutral",
    noteTone: "danger" as const,
    filterGroup: null as "proxy" | "direct" | "block" | null,
  };
}

function formatEventNote(raw: string, t: (key: TranslationKey) => string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const key = KNOWN_EVENT_REASONS.get(trimmed);
  return key ? t(key) : trimmed;
}

export default function App() {
  const [page, setPage] = useState<NavPage>("dashboard");
  const { themeMode, setThemeMode } = useTheme();
  const { locale, setLocale, t } = useI18n();

  const workspaceRef = useRef<HTMLElement | null>(null);
  const wasOfflineRef = useRef(false);
  const statusReqSeqRef = useRef(0);
  const processReqSeqRef = useRef(0);
  const updateCheckSeqRef = useRef(0);
  const startupUpdateTimerRef = useRef<number | null>(null);
  const updateRunningRef = useRef(false);
  const pendingRuleIdsRef = useRef<Set<string>>(new Set());
  const lastEventIdRef = useRef(0);

  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [serviceOffline, setServiceOffline] = useState(false);
  const [startupState, setStartupState] = useState<BackendStartupStatus | null>(null);
  const [events, setEvents] = useState<ConnectionEvent[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastUpdateError, setLastUpdateError] = useState<string | null>(null);
  const [appVersion, setAppVersion] = useState<string>("");
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [autostartPending, setAutostartPending] = useState(false);
  const [windowsServiceState, setWindowsServiceState] =
    useState<WindowsServiceState | null>(null);
  const [serviceOpPending, setServiceOpPending] = useState<
    "install" | "uninstall" | null
  >(null);
  const [wfpSyncPending, setWfpSyncPending] = useState(false);

  // Rule form state
  const [showRuleForm, setShowRuleForm] = useState(false);
  const [ruleId, setRuleId] = useState<string>(() => crypto.randomUUID());
  const [editingRule, setEditingRule] = useState(false);
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleName, setRuleName] = useState("");
  const [matchMode, setMatchMode] = useState<MatchMode>("executable_path");
  const [pattern, setPattern] = useState("");
  const [actionType, setActionType] = useState<"proxy" | "direct" | "block">("proxy");
  const [selectedProxyId, setSelectedProxyId] = useState("");
  const [ruleMihomoTarget, setRuleMihomoTarget] = useState("");
  const [includeChildren, setIncludeChildren] = useState(true);
  const [killSwitch, setKillSwitch] = useState(false);

  // Proxy form state
  const [showProxyForm, setShowProxyForm] = useState(false);
  const [proxyId, setProxyId] = useState<string>(() => crypto.randomUUID());
  const [editingProxy, setEditingProxy] = useState(false);
  const [proxyName, setProxyName] = useState(() => t("proxies.defaultName"));
  const [proxyProto, setProxyProto] = useState<ProxyProtocol>("socks5");
  const [proxyHost, setProxyHost] = useState("127.0.0.1");
  const [proxyPort, setProxyPort] = useState("7890");
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [proxyUdp, setProxyUdp] = useState(true);
  const [proxyProbeTarget, setProxyProbeTarget] = useState("");
  const [probeResult, setProbeResult] = useState<ProxyHealthStatus | null>(null);

  // Connections filter state
  const [eventSearch, setEventSearch] = useState("");
  const [eventMatchMode, setEventMatchMode] = useState<SearchMatchMode>("include");
  const [decisionFilter, setDecisionFilter] = useState<DecisionFilter>("all");
  const [recordingLogs, setRecordingLogs] = useState(true);
  const [selectedLogRow, setSelectedLogRow] = useState<CompactConnectionRow | null>(null);
  const [pendingRuleOps, setPendingRuleOps] = useState<Record<string, boolean>>({});
  const [showWfpDetails, setShowWfpDetails] = useState(false);

  // Built-in mihomo UI state
  const mihomoPortDirtyRef = useRef(false);
  const [mihomoMixedPortInput, setMihomoMixedPortInput] = useState("7897");
  const [mihomoPending, setMihomoPending] = useState(false);
  const [ipv6Pending, setIpv6Pending] = useState(false);
  const [systemLogsTab, setSystemLogsTab] = useState<SystemLogsTab>("antlane");
  const [trafficHistory, setTrafficHistory] = useState<TrafficPoint[]>(() =>
    Array.from({ length: 30 }, () => ({ up: 0, down: 0 })),
  );
  const [showDnsAdvanced, setShowDnsAdvanced] = useState(false);
  const [dnsFlushPending, setDnsFlushPending] = useState(false);
  const [dnsActionNotice, setDnsActionNotice] = useState<string | null>(null);
  const [dnsDefaultNsInput, setDnsDefaultNsInput] = useState("223.5.5.5\n119.29.29.29");
  const [dnsNsInput, setDnsNsInput] = useState(
    "https://doh.pub/dns-query\nhttps://dns.alidns.com/dns-query",
  );
  const [dnsFallbackInput, setDnsFallbackInput] = useState(
    "https://1.1.1.1/dns-query\nhttps://dns.google/dns-query",
  );
  const [dnsFakeIpFilterInput, setDnsFakeIpFilterInput] = useState(
    [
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
    ].join("\n"),
  );
  const [customRulesDraft, setCustomRulesDraft] = useState<string[]>([]);
  const [customRulesDirty, setCustomRulesDirty] = useState(false);
  const [newCustomRuleType, setNewCustomRuleType] = useState("DOMAIN-SUFFIX");
  const [newCustomRulePayload, setNewCustomRulePayload] = useState("");
  const [newCustomRuleTarget, setNewCustomRuleTarget] = useState("Proxy");
  const [customRulesNotice, setCustomRulesNotice] = useState<string | null>(null);
  const [showActiveRules, setShowActiveRules] = useState(false);
  const [activeRules, setActiveRules] = useState<MihomoRuleItem[]>([]);
  const [activeRulesLoading, setActiveRulesLoading] = useState(false);
  const [activeRulesFilter, setActiveRulesFilter] = useState("");
  const [geoAssets, setGeoAssets] = useState<GeoAssetInfo[]>([]);
  const [geoUseProxy, setGeoUseProxy] = useState(true);
  const [updatingGeoName, setUpdatingGeoName] = useState<string | null>(null);
  const [geoNotice, setGeoNotice] = useState<string | null>(null);
  const [mihomoProfiles, setMihomoProfiles] = useState<MihomoProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const initialProfileErrorsCapturedRef = useRef(false);
  const ignoredInitialProfileErrorsRef = useRef<Map<string, string>>(new Map());
  const [mihomoProxiesSnap, setMihomoProxiesSnap] =
    useState<MihomoProxiesSnapshot | null>(null);
  const [mihomoProxiesLoading, setMihomoProxiesLoading] = useState(false);
  const [proxySubTab, setProxySubTab] = useState<"mihomo" | "external">("mihomo");
  const [openAddProfileSignal, setOpenAddProfileSignal] = useState(0);

  // Process picker modal state
  const [showProcessPicker, setShowProcessPicker] = useState(false);
  const [processList, setProcessList] = useState<RunningProcessInfo[]>([]);
  const [processPickerLoading, setProcessPickerLoading] = useState(false);
  const [processPickerError, setProcessPickerError] = useState<string | null>(null);
  const [processSearch, setProcessSearch] = useState("");

  // Emergency unlock confirmation modal state
  const [showUnlockConfirm, setShowUnlockConfirm] = useState(false);
  const [unlockPending, setUnlockPending] = useState(false);

  // Auto-update state
  const [autoCheckUpdate, setAutoCheckUpdate] = useState<boolean>(
    readStoredAutoCheckPreference,
  );
  const [includePrerelease, setIncludePrerelease] = useState<boolean>(
    readStoredPrereleasePreference,
  );
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [updateChecking, setUpdateChecking] = useState(false);
  const [updateCheckError, setUpdateCheckError] = useState<string | null>(null);
  const [showUpdateModal, setShowUpdateModal] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [updateRunning, setUpdateRunning] = useState(false);
  const [updateInstallError, setUpdateInstallError] = useState<string | null>(null);

  const resetRuleForm = () => {
    setRuleId(crypto.randomUUID());
    setEditingRule(false);
    setRuleEnabled(true);
    setRuleName("");
    setMatchMode("executable_path");
    setPattern("");
    setActionType("proxy");
    setRuleMihomoTarget("");
    setIncludeChildren(true);
    setKillSwitch(false);
    processReqSeqRef.current += 1;
    setShowProcessPicker(false);
  };

  const scrollWorkspaceTop = () => {
    workspaceRef.current?.scrollTo({ top: 0, behavior: "smooth" });
  };

  const resetProxyForm = () => {
    setProxyId(crypto.randomUUID());
    setEditingProxy(false);
    setProxyName(t("proxies.defaultName"));
    setProxyProto("socks5");
    setProxyHost("127.0.0.1");
    setProxyPort("7890");
    setProxyUser("");
    setProxyPass("");
    setProxyUdp(true);
    setProxyProbeTarget("");
    setProbeResult(null);
  };

  const refreshMihomoProfiles = async (clearIgnoredIds?: string[]) => {
    try {
      const res = await api.listMihomoProfiles();
      const clearedSet = new Set(clearIgnoredIds ?? []);
      if (clearIgnoredIds) {
        for (const id of clearIgnoredIds) {
          ignoredInitialProfileErrorsRef.current.delete(id);
        }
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
      setMihomoProfiles(items);
      setActiveProfileId(res.active_profile_id ?? null);
    } catch {
      // ignore if service offline
    }
  };

  const refreshMihomoProxies = async (silent = false) => {
    if (!silent) {
      setMihomoProxiesLoading(true);
    }
    try {
      const snap = await api.getMihomoProxies();
      setMihomoProxiesSnap(snap);
    } catch {
      setMihomoProxiesSnap(null);
    } finally {
      if (!silent) {
        setMihomoProxiesLoading(false);
      }
    }
  };

  const refreshStatus = async (force = false) => {
    void api
      .getWindowsServiceState()
      .then(setWindowsServiceState)
      .catch(() => {});
    if (!force && pendingRuleIdsRef.current.size > 0) {
      return;
    }
    const seq = ++statusReqSeqRef.current;
    try {
      const s = await api.getStatus();
      if (seq !== statusReqSeqRef.current) {
        return;
      }
      setStatus(s);
      setServiceOffline(false);
      const nextUp = s.mihomo?.running ? (s.mihomo.telemetry?.up_bytes_per_sec ?? 0) : 0;
      const nextDown = s.mihomo?.running ? (s.mihomo.telemetry?.down_bytes_per_sec ?? 0) : 0;
      setTrafficHistory((prev) => [...prev.slice(-29), { up: nextUp, down: nextDown }]);
      if (wasOfflineRef.current) {
        wasOfflineRef.current = false;
        setErrorMsg(null);
        lastEventIdRef.current = 0;
      }
      setStartupState((prev) =>
        prev?.phase === "running"
          ? prev
          : { seq: prev?.seq ?? 0, phase: "running", message: null },
      );
      setSelectedProxyId((prev) => {
        if (
          prev === BUILTIN_MIHOMO_PROXY_ID ||
          (prev && s.config.proxies.some((p) => p.id === prev))
        ) {
          return prev;
        }
        return (
          s.config.default_proxy_id ||
          s.config.proxies[0]?.id ||
          BUILTIN_MIHOMO_PROXY_ID
        );
      });
      if (!mihomoPortDirtyRef.current && s.mihomo?.config.mixed_port) {
        setMihomoMixedPortInput(String(s.mihomo.config.mixed_port));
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

  useEffect(() => {
    if (serviceOffline || !status) {
      if (serviceOffline) {
        setMihomoProxiesSnap(null);
      }
      return;
    }
    void refreshMihomoProfiles();
    if (status.mihomo?.running) {
      void refreshMihomoProxies(true);
    } else {
      setMihomoProxiesSnap(null);
    }
  }, [
    serviceOffline,
    page,
    status?.mihomo?.running,
    status?.mihomo?.active_profile_id,
    status?.mihomo?.profiles_count,
    status?.mihomo?.config.mode,
  ]);

  useEffect(() => {
    api.getAppVersion().then(setAppVersion).catch(() => {});
    api.getAutostartEnabled().then(setAutostartEnabled).catch(() => {});
    api
      .takeLastUpdateError()
      .then((msg) => {
        if (msg) setLastUpdateError(msg);
      })
      .catch(() => {});
    void refreshStatus();
  }, []);

  useEffect(() => {
    const intervalMs = page === "dashboard" ? 1000 : 2000;
    const timer = setInterval(() => {
      void refreshStatus();
    }, intervalMs);
    return () => clearInterval(timer);
  }, [page]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    const applyStartupState = (next: BackendStartupStatus) => {
      setStartupState((prev) => (prev && next.seq < prev.seq ? prev : next));
      if (next.phase === "running") {
        refreshStatus();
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
    if (serviceOffline || !recordingLogs) return;
    let active = true;
    let inFlight = false;
    const poll = async () => {
      if (!active || inFlight) return;
      inFlight = true;
      try {
        const items = await api.getRecentEvents(lastEventIdRef.current, 200);
        if (active && items.length > 0) {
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
          lastEventIdRef.current = items[items.length - 1].id;
        }
      } catch {
        // ignore transient errors
      } finally {
        inFlight = false;
      }
    };
    void poll();
    const tmr = setInterval(() => {
      void poll();
    }, 1000);
    return () => {
      active = false;
      clearInterval(tmr);
    };
  }, [serviceOffline, recordingLogs]);

  useEffect(() => {
    if (!selectedLogRow) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        setSelectedLogRow(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedLogRow]);

  useEffect(() => {
    if (!showProcessPicker) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        setShowProcessPicker(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showProcessPicker]);

  useEffect(() => {
    if (!showUnlockConfirm) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !unlockPending) {
        setShowUnlockConfirm(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showUnlockConfirm, unlockPending]);

  const runUpdateCheck = async (includePre: boolean, silent: boolean) => {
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
      const res = await api.checkForUpdates(includePre);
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
    if (!autoCheckUpdate || !appVersion || updateCheckSeqRef.current > 0) return;
    const timer = window.setTimeout(() => {
      startupUpdateTimerRef.current = null;
      if (updateCheckSeqRef.current > 0) return;
      void runUpdateCheck(includePrerelease, true);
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
    if (!showUpdateModal) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !updateRunning) {
        setShowUpdateModal(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showUpdateModal, updateRunning]);

  const handleToggleAutoCheckUpdate = (next: boolean) => {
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
      await api.downloadAndInstallUpdate(tag);
    } catch (err) {
      updateRunningRef.current = false;
      setUpdateProgress(null);
      setUpdateInstallError(String(err));
      setUpdateRunning(false);
    }
  };

  const filteredProcesses = useMemo(() => {
    const q = processSearch.trim().toLowerCase();
    if (!q) return processList;
    return processList.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.exe_path.toLowerCase().includes(q) ||
        (p.pids && p.pids.length > 0
          ? p.pids.some((id) => String(id).includes(q))
          : String(p.pid).includes(q)),
    );
  }, [processList, processSearch]);

  const proxiesMap = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of status?.config.proxies ?? []) {
      map.set(p.id, p);
    }
    return map;
  }, [status]);

  const ruleExePathByName = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of status?.config.rules ?? []) {
      if (r.match_mode === "executable_path" && !map.has(r.name)) {
        map.set(r.name, r.pattern);
      }
    }
    return map;
  }, [status]);

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    return [...events].reverse().filter((ev) => {
      const dec = ev.decision.trim().toLowerCase();
      const meta = KNOWN_DECISIONS.get(dec);
      if (decisionFilter !== "all" && meta?.filterGroup !== decisionFilter) {
        return false;
      }
      if (!q) return true;
      const decisionLabel = resolveDecisionDisplay(ev.decision, t).label.toLowerCase();
      const rawNote = ev.error?.trim() ?? "";
      const localizedNote = rawNote ? (formatEventNote(rawNote, t) ?? "") : "";
      const noteMatch = rawNote
        ? rawNote.toLowerCase().includes(q) || localizedNote.toLowerCase().includes(q)
        : false;
      const matched =
        ev.process_name.toLowerCase().includes(q) ||
        ev.process_path.toLowerCase().includes(q) ||
        String(ev.pid).includes(q) ||
        (ev.root_process_name?.toLowerCase().includes(q) ?? false) ||
        (ev.domain_sni
          ? `${ev.domain_sni}:${ev.dst_port}`.toLowerCase().includes(q)
          : false) ||
        `${ev.dst_ip}:${ev.dst_port}`.toLowerCase().includes(q) ||
        ev.protocol.toLowerCase().includes(q) ||
        (ev.rule_name?.toLowerCase().includes(q) ?? false) ||
        dec.includes(q) ||
        dec.replace(/_/g, " ").includes(q) ||
        decisionLabel.includes(q) ||
        noteMatch;
      return eventMatchMode === "include" ? matched : !matched;
    });
  }, [events, eventSearch, eventMatchMode, decisionFilter, t]);

  const compactEvents = useMemo(() => {
    const rows: CompactConnectionRow[] = [];
    let prevKey = "";
    for (const ev of filteredEvents) {
      const key = [
        ev.process_name,
        ev.process_path,
        ev.root_process_name ?? "",
        ev.protocol,
        ev.domain_sni ?? "",
        ev.dst_ip,
        ev.dst_port,
        ev.decision,
        ev.rule_name ?? "",
        ev.error ?? "",
      ].join("\0");
      if (rows.length > 0 && key === prevKey) {
        rows[rows.length - 1].count += 1;
      } else {
        rows.push({ event: ev, count: 1 });
        prevKey = key;
      }
    }
    return rows;
  }, [filteredEvents]);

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
  };

  const currentDnsConfig = (): MihomoDnsConfig =>
    status?.mihomo?.config.dns ?? DEFAULT_MIHOMO_DNS_CONFIG;

  useEffect(() => {
    if (showDnsAdvanced) return;
    const d = status?.mihomo?.config.dns;
    if (!d) return;
    setDnsDefaultNsInput(d.default_nameservers.join("\n"));
    setDnsNsInput(d.nameservers.join("\n"));
    setDnsFallbackInput(d.fallback.join("\n"));
    setDnsFakeIpFilterInput(d.fake_ip_filter.join("\n"));
  }, [status?.mihomo?.config.dns, showDnsAdvanced]);

  const currentMihomoConfig = (): MihomoConfig =>
    status?.mihomo?.config ?? {
      enabled: false,
      custom_binary_path: null,
      mode: "rule",
      log_level: "info",
      mixed_port_enabled: false,
      mixed_port: 7897,
      mixed_default_policy: "rule",
      active_profile_id: null,
      active_profile_name: null,
      delay_test_url: "https://www.gstatic.com/generate_204",
      delay_test_timeout_ms: 5000,
      dns: DEFAULT_MIHOMO_DNS_CONFIG,
      custom_rules: [],
    };

  useEffect(() => {
    if (customRulesDirty) return;
    setCustomRulesDraft(status?.mihomo?.config.custom_rules ?? []);
  }, [status?.mihomo?.config.custom_rules, customRulesDirty]);

  const refreshGeoAssets = async () => {
    if (serviceOffline) return;
    try {
      const list = await api.listGeoAssets();
      setGeoAssets(list);
    } catch {
      // ignore background refresh error when service offline
    }
  };

  useEffect(() => {
    if (page === "settings" && !serviceOffline) {
      void refreshGeoAssets();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, serviceOffline]);

  const handleAddCustomRule = () => {
    const rawPayload = newCustomRulePayload.trim();
    const target = newCustomRuleTarget.trim().replace(/,/g, "") || "Proxy";
    if (!rawPayload) return;

    let payload = rawPayload;
    let hasNoResolve = false;
    if (
      newCustomRuleType === "IP-CIDR" ||
      newCustomRuleType === "IP-CIDR6" ||
      newCustomRuleType === "GEOIP"
    ) {
      const m = rawPayload.match(/^(.*?)\s*,\s*no-resolve$/i);
      if (m) {
        payload = m[1].trim();
        hasNoResolve = true;
      }
    }
    if (!payload) return;

    const line = hasNoResolve
      ? `${newCustomRuleType},${payload},${target},no-resolve`
      : `${newCustomRuleType},${payload},${target}`;
    setCustomRulesNotice(null);
    setCustomRulesDirty(true);
    setCustomRulesDraft((prev) => [...prev, line]);
    setNewCustomRulePayload("");
  };

  const handleSaveCustomRules = async () => {
    setCustomRulesNotice(null);
    const ok = await saveMihomoConfigPatch({
      custom_rules: customRulesDraft,
    });
    if (ok) {
      setCustomRulesDirty(false);
      setCustomRulesNotice(t("settings.rulesSavedNotice"));
      if (showActiveRules) {
        void handleRefreshActiveRules();
      }
    }
  };

  const handleRefreshActiveRules = async () => {
    if (serviceOffline || activeRulesLoading) return;
    setErrorMsg(null);
    setActiveRulesLoading(true);
    try {
      const items = await api.getMihomoRules();
      setActiveRules(items);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setActiveRulesLoading(false);
    }
  };

  const handleUpdateGeoAsset = async (name: string) => {
    if (serviceOffline || updatingGeoName) return;
    setErrorMsg(null);
    setGeoNotice(null);
    setUpdatingGeoName(name);
    try {
      const updated = await api.updateGeoAsset(name, geoUseProxy);
      setGeoAssets(updated);
      setGeoNotice(t("settings.geoUpdatedNotice"));
      await refreshStatus(true);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setUpdatingGeoName(null);
    }
  };

  const saveDnsConfigPatch = async (patch: Partial<MihomoDnsConfig>) => {
    setDnsActionNotice(null);
    await saveMihomoConfigPatch({
      dns: {
        ...currentDnsConfig(),
        ...patch,
      },
    });
  };

  const handleSaveDnsLists = async () => {
    const parseLines = (text: string): string[] =>
      text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
    setDnsActionNotice(null);
    const ok = await saveMihomoConfigPatch({
      dns: {
        ...currentDnsConfig(),
        default_nameservers: parseLines(dnsDefaultNsInput),
        nameservers: parseLines(dnsNsInput),
        fallback: parseLines(dnsFallbackInput),
        fake_ip_filter: parseLines(dnsFakeIpFilterInput),
      },
    });
    if (ok) {
      setDnsActionNotice(t("settings.dnsSaveSuccess"));
    }
  };

  const handleFlushDnsCache = async () => {
    if (dnsFlushPending) return;
    setErrorMsg(null);
    setDnsActionNotice(null);
    setDnsFlushPending(true);
    try {
      await api.flushDnsCache();
      setDnsActionNotice(t("settings.dnsFlushSuccess"));
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setDnsFlushPending(false);
    }
  };

  const saveMihomoConfigPatch = async (patch: Partial<MihomoConfig>): Promise<boolean> => {
    if (mihomoPending) return false;
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      await api.saveMihomoConfig({
        ...currentMihomoConfig(),
        ...patch,
      });
      await refreshStatus(true);
      return true;
    } catch (e) {
      setErrorMsg(String(e));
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
      await api.setMihomoMode(mode);
      await refreshStatus(true);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handleImportMihomoYaml = async () => {
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      const imported = await api.pickAndImportMihomoYaml();
      if (imported) {
        await refreshStatus(true);
      }
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handlePickCustomMihomoBinary = async () => {
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      const chosen = await api.pickAndSetCustomMihomoBinary();
      if (chosen) {
        await refreshStatus(true);
      }
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handleApplyMihomoMixedPort = async () => {
    const parsed = Number(mihomoMixedPortInput.trim());
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
      setErrorMsg(t("settings.mihomoErrInvalidMixedPort"));
      return;
    }
    mihomoPortDirtyRef.current = false;
    await saveMihomoConfigPatch({ mixed_port: parsed });
  };

  const handleReloadMihomo = async () => {
    if (mihomoPending) return;
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      await api.reloadMihomo();
      await refreshStatus(true);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handleRepairBundledMihomo = async () => {
    if (mihomoPending) return;
    setErrorMsg(null);
    setMihomoPending(true);
    try {
      await api.repairBundledMihomo();
    } catch (e) {
      setErrorMsg(String(e));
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

  const handlePickExe = async () => {
    const path = await api.pickExecutable();
    if (path) {
      setMatchMode("executable_path");
      setPattern(path);
      if (!ruleName) {
        const file = path.split(/[/\\]/).pop() || "";
        setRuleName(file.replace(/\.exe$/i, ""));
      }
    }
  };

  const handlePickDir = async () => {
    const dir = await api.pickDirectory();
    if (dir) {
      setMatchMode("directory_prefix");
      setPattern(dir);
      if (!ruleName) {
        setRuleName(dir.split(/[/\\]/).filter(Boolean).pop() || "AppDir");
      }
    }
  };

  const closeProcessPicker = () => {
    processReqSeqRef.current += 1;
    setShowProcessPicker(false);
  };

  const refreshProcessList = async () => {
    const seq = ++processReqSeqRef.current;
    setProcessPickerLoading(true);
    setProcessPickerError(null);
    try {
      const items = await api.listRunningProcesses();
      if (seq !== processReqSeqRef.current) return;
      setProcessList(items);
    } catch (err) {
      if (seq !== processReqSeqRef.current) return;
      setProcessPickerError(String(err));
    } finally {
      if (seq === processReqSeqRef.current) {
        setProcessPickerLoading(false);
      }
    }
  };

  const handleOpenProcessPicker = () => {
    setProcessSearch("");
    setShowProcessPicker(true);
    void refreshProcessList();
  };

  const handleSelectProcess = (proc: RunningProcessInfo) => {
    const prevBase =
      pattern
        .trim()
        .split(/[/\\]/)
        .pop()
        ?.replace(/\.exe$/i, "") ?? "";
    setMatchMode("executable_path");
    setPattern(proc.exe_path);
    if (
      !ruleName.trim() ||
      (prevBase && ruleName.trim().toLowerCase() === prevBase.toLowerCase())
    ) {
      setRuleName(proc.name.replace(/\.exe$/i, ""));
    }
    closeProcessPicker();
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!pattern.trim()) {
      setErrorMsg(t("rules.errMissingTarget"));
      return;
    }
    let action: RuleAction;
    if (actionType === "proxy") {
      const pid = selectedProxyId || BUILTIN_MIHOMO_PROXY_ID;
      action = { type: "proxy", proxy_id: pid };
    } else if (actionType === "direct") {
      action = { type: "direct" };
    } else {
      action = { type: "block" };
    }

    const mihomoTarget =
      action.type === "proxy" && action.proxy_id === BUILTIN_MIHOMO_PROXY_ID
        ? ruleMihomoTarget.trim() || null
        : null;

    const rule: AppRule = {
      id: ruleId,
      name: ruleName.trim() || pattern.trim(),
      enabled: editingRule ? ruleEnabled : true,
      match_mode: matchMode,
      pattern: pattern.trim(),
      include_children: includeChildren,
      kill_switch:
        actionType === "direct" ? false : actionType === "block" ? true : killSwitch,
      action,
      mihomo_target: mihomoTarget,
    };
    try {
      await api.saveRule(rule);
      resetRuleForm();
      setShowRuleForm(false);
      await refreshStatus(true);
    } catch (err) {
      setErrorMsg(String(err));
      await refreshStatus(true);
    }
  };

  const handleEditRule = (rule: AppRule) => {
    setRuleId(rule.id);
    setEditingRule(true);
    setShowRuleForm(true);
    setRuleEnabled(rule.enabled);
    setRuleName(rule.name);
    setMatchMode(rule.match_mode);
    setPattern(rule.pattern);
    setIncludeChildren(rule.include_children);
    setKillSwitch(rule.kill_switch);
    if (rule.action.type === "proxy") {
      setActionType("proxy");
      setSelectedProxyId(rule.action.proxy_id);
      setRuleMihomoTarget(rule.mihomo_target ?? "");
    } else {
      setActionType(rule.action.type);
      setRuleMihomoTarget("");
    }
    scrollWorkspaceTop();
  };

  const updateRuleRealtime = async (rule: AppRule, patch: Partial<AppRule>) => {
    if (pendingRuleIdsRef.current.has(rule.id)) return;
    pendingRuleIdsRef.current.add(rule.id);
    setErrorMsg(null);
    setPendingRuleOps((prev) => ({ ...prev, [rule.id]: true }));
    const updated: AppRule = { ...rule, ...patch };
    statusReqSeqRef.current += 1;
    setStatus((prev) =>
      prev
        ? {
            ...prev,
            config: {
              ...prev.config,
              rules: prev.config.rules.map((item) =>
                item.id === rule.id ? updated : item,
              ),
            },
          }
        : prev,
    );
    if (editingRule && ruleId === rule.id) {
      setRuleEnabled(updated.enabled);
      setKillSwitch(updated.kill_switch);
    }
    try {
      await api.saveRule(updated);
      pendingRuleIdsRef.current.delete(rule.id);
      await refreshStatus(true);
    } catch (err) {
      setErrorMsg(String(err));
      pendingRuleIdsRef.current.delete(rule.id);
      await refreshStatus(true);
    } finally {
      pendingRuleIdsRef.current.delete(rule.id);
      setPendingRuleOps((prev) => {
        const next = { ...prev };
        delete next[rule.id];
        return next;
      });
    }
  };

  const handleToggleRule = (rule: AppRule) => {
    void updateRuleRealtime(rule, { enabled: !rule.enabled });
  };

  const handleToggleKillSwitch = (rule: AppRule) => {
    if (rule.action.type !== "proxy") return;
    void updateRuleRealtime(rule, { kill_switch: !rule.kill_switch });
  };

  const handleDeleteRule = async (id: string) => {
    setErrorMsg(null);
    try {
      await api.deleteRule(id);
      if (editingRule && ruleId === id) {
        resetRuleForm();
        setShowRuleForm(false);
      }
      await refreshStatus(true);
    } catch (err) {
      setErrorMsg(String(err));
      await refreshStatus(true);
    }
  };

  const handleSaveProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const portNum = Number(proxyPort.trim());
    if (!proxyHost.trim()) {
      setErrorMsg(t("proxies.errMissingHost"));
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setErrorMsg(t("proxies.errInvalidPort"));
      return;
    }
    const proxy: ProxyServerConfig = {
      id: proxyId,
      name: proxyName.trim() || `${proxyHost}:${portNum}`,
      protocol: proxyProto,
      host: proxyHost.trim(),
      port: portNum,
      username: proxyUser.trim() || null,
      password: proxyPass || null,
      udp_enabled: proxyProto === "socks5" ? proxyUdp : false,
      probe_target: proxyProto === "http" ? (proxyProbeTarget.trim() || null) : null,
    };
    try {
      await api.saveProxy(proxy);
      resetProxyForm();
      setShowProxyForm(false);
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleEditProxy = (proxy: ProxyServerConfig) => {
    setProxyId(proxy.id);
    setEditingProxy(true);
    setShowProxyForm(true);
    setProxyName(proxy.name);
    setProxyProto(proxy.protocol);
    setProxyHost(proxy.host);
    setProxyPort(String(proxy.port));
    setProxyUser(proxy.username ?? "");
    setProxyPass(proxy.password ?? "");
    setProxyUdp(proxy.udp_enabled);
    setProxyProbeTarget(proxy.probe_target ?? "");
    setProbeResult(null);
    scrollWorkspaceTop();
  };

  const handleTestProxy = async () => {
    setErrorMsg(null);
    const portNum = Number(proxyPort.trim());
    if (!proxyHost.trim()) {
      setErrorMsg(t("proxies.errMissingHost"));
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setErrorMsg(t("proxies.errInvalidPort"));
      return;
    }
    const proxy: ProxyServerConfig = {
      id: proxyId,
      name: proxyName,
      protocol: proxyProto,
      host: proxyHost.trim(),
      port: portNum,
      username: proxyUser.trim() || null,
      password: proxyPass || null,
      udp_enabled: proxyUdp,
      probe_target: proxyProto === "http" ? (proxyProbeTarget.trim() || null) : null,
    };
    try {
      const res = await api.testProxy(proxy);
      setProbeResult(res);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const clearMaskedPasswordOnIdentityChange = () => {
    if (editingProxy && proxyPass === "********") {
      setProxyPass("");
    }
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

  const handleEmergencyUnlock = () => {
    setShowUnlockConfirm(true);
  };

  const handleConfirmEmergencyUnlock = async () => {
    if (unlockPending) return;
    setErrorMsg(null);
    setUnlockPending(true);
    try {
      await api.emergencyUnlock();
      setShowUnlockConfirm(false);
      await refreshStatus(true);
    } catch (err) {
      setShowUnlockConfirm(false);
      setErrorMsg(String(err));
    } finally {
      setUnlockPending(false);
    }
  };

  const handleStartDaemon = async () => {
    setErrorMsg(null);
    try {
      await api.startDaemonElevated();
      await refreshStatus();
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

  const isStartingService =
    startupState?.phase === "checking" || startupState?.phase === "starting";
  const isWindowsServiceInstalled =
    windowsServiceState !== null && windowsServiceState !== "not_installed";
  const isWindowsServiceRunning =
    windowsServiceState === "running" || windowsServiceState === "start_pending";

  const rules = status?.config.rules ?? [];
  const proxies = status?.config.proxies ?? [];
  const ruleEditorOpen = showRuleForm || editingRule;
  const proxyEditorOpen = showProxyForm || editingProxy;

  const statusDotClass = serviceOffline
    ? isStartingService
      ? "warn"
      : "err"
    : status?.config.engine_enabled
      ? "ok"
      : "warn";

  const statusSummaryText = serviceOffline
    ? isStartingService
      ? t("sidebar.statusStarting")
      : t("sidebar.statusOffline")
    : status?.config.engine_enabled
      ? t("sidebar.statusRunning")
      : t("sidebar.statusPaused");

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

  return (
    <div className="app-layout">
      {/* Left Navigation Sidebar */}
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-badge">
            <img
              src="/app-icon.png"
              alt="Antlane"
              className="brand-badge-img"
              draggable={false}
            />
          </div>
          <div className="brand-meta">
            <div className="brand-title-row">
              <div className="brand-title">Antlane</div>
              {appVersion && <span className="brand-version">v{appVersion}</span>}
            </div>
            <div className="brand-subtitle">
              <span className={`status-dot ${statusDotClass}`} />
              <span>{statusSummaryText}</span>
            </div>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label={t("sidebar.navAria")}>
          <div>
            <div className="nav-list">
              <button
                type="button"
                className={`nav-item ${page === "dashboard" ? "active" : ""}`}
                onClick={() => setPage("dashboard")}
              >
                <span className="nav-item-icon">
                  <DashboardIcon />
                </span>
                <span className="nav-item-label">{t("sidebar.navDashboard")}</span>
              </button>
            </div>
          </div>

          <div>
            <div className="nav-section-label">{t("sidebar.groupConfig")}</div>
            <div className="nav-list">
              <button
                type="button"
                className={`nav-item ${page === "proxies" ? "active" : ""}`}
                onClick={() => setPage("proxies")}
              >
                <span className="nav-item-icon">
                  <ServerIcon />
                </span>
                <span className="nav-item-label">{t("sidebar.navProxies")}</span>
                <span className="nav-count">
                  {mihomoProxiesSnap
                    ? countRealMihomoNodes(mihomoProxiesSnap)
                    : proxies.length}
                </span>
              </button>
              <button
                type="button"
                className={`nav-item ${page === "rules" ? "active" : ""}`}
                onClick={() => setPage("rules")}
              >
                <span className="nav-item-icon">
                  <RulesIcon />
                </span>
                <span className="nav-item-label">{t("sidebar.navRules")}</span>
                <span className="nav-count">{rules.length}</span>
              </button>
              <button
                type="button"
                className={`nav-item ${page === "profiles" ? "active" : ""}`}
                onClick={() => setPage("profiles")}
              >
                <span className="nav-item-icon">
                  <LayersIcon />
                </span>
                <span className="nav-item-label">{t("sidebar.navProfiles")}</span>
                <span className="nav-count">{mihomoProfiles.length}</span>
              </button>
            </div>
          </div>

          <div>
            <div className="nav-section-label">{t("sidebar.groupMonitor")}</div>
            <div className="nav-list">
              <button
                type="button"
                className={`nav-item ${page === "connections" ? "active" : ""}`}
                onClick={() => setPage("connections")}
              >
                <span className="nav-item-icon">
                  <ActivityIcon />
                </span>
                <span className="nav-item-label">{t("sidebar.navConnections")}</span>
              </button>
              <button
                type="button"
                className={`nav-item ${page === "logs" ? "active" : ""}`}
                onClick={() => setPage("logs")}
              >
                <span className="nav-item-icon">
                  <TerminalIcon />
                </span>
                <span className="nav-item-label">{t("sidebar.navSystemLogs")}</span>
              </button>
            </div>
          </div>

          <div>
            <div className="nav-section-label">{t("sidebar.groupSystem")}</div>
            <div className="nav-list">
              <button
                type="button"
                className={`nav-item ${page === "settings" ? "active" : ""}`}
                onClick={() => setPage("settings")}
              >
                <span className="nav-item-icon">
                  <SettingsIcon />
                </span>
                <span className="nav-item-label">{t("sidebar.navSettings")}</span>
                {updateInfo?.has_update && (
                  <span className="nav-update-dot" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>
        </nav>
      </aside>

      {/* Right Inset Functional Workspace */}
      <main
        className={`workspace ${page === "logs" ? "is-locked-scroll" : ""}`}
        ref={workspaceRef}
      >
        <div
          className={`workspace-inner ${
            page === "connections" || page === "rules" || page === "logs" ? "is-wide" : ""
          } ${page === "logs" ? "is-fill-height" : ""}`}
        >
          {serviceOffline && (
            <div className={`banner ${isStartingService ? "is-info" : ""}`}>
              <div className="banner-body">
                <span className="banner-icon">
                  {isStartingService ? <RefreshIcon /> : <AlertIcon />}
                </span>
                <div>
                  <div className="banner-title">
                    {isStartingService
                      ? t("banner.startingTitle")
                      : t("banner.offlineTitle")}
                  </div>
                  <div className="banner-desc">
                    {isStartingService
                      ? t("banner.startingDesc")
                      : startupState?.phase === "failed" &&
                          (startupState.error_code || startupState.message)
                        ? t("banner.autoStartFailedDesc", {
                            reason: formatStartupFailureReason(startupState),
                          })
                        : t("banner.offlineDesc")}
                  </div>
                </div>
              </div>
              <div className="banner-actions">
                <button
                  type="button"
                  className="btn is-primary is-sm"
                  disabled={isStartingService}
                  onClick={handleStartDaemon}
                >
                  {isStartingService ? t("banner.startingBtn") : t("banner.startNow")}
                </button>
                {!isWindowsServiceInstalled && (
                  <button
                    type="button"
                    className="btn is-sm"
                    disabled={serviceOpPending !== null}
                    onClick={handleInstallService}
                  >
                    {serviceOpPending === "install"
                      ? t("settings.installingServiceBtn")
                      : t("banner.installService")}
                  </button>
                )}
              </div>
            </div>
          )}

          {status?.windivert_error && (
            <div className="banner">
              <div className="banner-body">
                <span className="banner-icon">
                  <AlertIcon />
                </span>
                <div>
                  <div className="banner-title">{t("banner.windivertWarnTitle")}</div>
                  <div className="banner-desc mono">{status.windivert_error}</div>
                </div>
              </div>
            </div>
          )}

          {status?.config_error && (
            <div className="banner is-danger">
              <div className="banner-body">
                <span className="banner-icon">
                  <AlertIcon />
                </span>
                <div>
                  <div className="banner-title">{t("banner.configErrTitle")}</div>
                  <div className="banner-desc mono">{status.config_error}</div>
                </div>
              </div>
            </div>
          )}

          {status?.wfp_error && (
            <div className="banner is-danger">
              <div className="banner-body">
                <span className="banner-icon">
                  <AlertIcon />
                </span>
                <div>
                  <div className="banner-title">{t("banner.wfpErrTitle")}</div>
                  <div className="banner-desc mono">{status.wfp_error}</div>
                </div>
              </div>
              <div className="banner-actions">
                <button
                  type="button"
                  className="btn is-sm is-primary"
                  disabled={wfpSyncPending}
                  onClick={handleRetryWfpSync}
                >
                  {t("banner.wfpRetryBtn")}
                </button>
              </div>
            </div>
          )}

          {lastUpdateError && (
            <div className="banner is-danger">
              <div className="banner-body">
                <span className="banner-icon">
                  <AlertIcon />
                </span>
                <div>
                  <div className="banner-title">{t("banner.errorTitle")}</div>
                  <div className="banner-desc mono">{lastUpdateError}</div>
                </div>
              </div>
              <div className="banner-actions">
                <button
                  type="button"
                  className="btn is-sm"
                  onClick={() => setLastUpdateError(null)}
                >
                  {t("common.close")}
                </button>
              </div>
            </div>
          )}

          {errorMsg && (
            <div className="banner is-danger">
              <div className="banner-body">
                <span className="banner-icon">
                  <AlertIcon />
                </span>
                <div>
                  <div className="banner-title">{t("banner.errorTitle")}</div>
                  <div className="banner-desc mono">{errorMsg}</div>
                </div>
              </div>
              <div className="banner-actions">
                <button
                  type="button"
                  className="btn is-sm"
                  onClick={() => setErrorMsg(null)}
                >
                  {t("common.close")}
                </button>
              </div>
            </div>
          )}

          {/* PAGE 0: DASHBOARD */}
          {page === "dashboard" && (
            <DashboardPage
              status={status}
              serviceOffline={serviceOffline}
              isStartingService={isStartingService}
              profiles={mihomoProfiles}
              proxiesSnapshot={mihomoProxiesSnap}
              trafficHistory={trafficHistory}
              mihomoPending={mihomoPending}
              t={t}
              onToggleEngine={() => void handleToggleEngine()}
              onStartDaemon={() => void handleStartDaemon()}
              onSaveMihomoPatch={(patch) => void saveMihomoConfigPatch(patch)}
              onSetMihomoMode={(mode) => void handleSetMihomoMode(mode)}
              onNavigate={(targetPage, opts) => {
                setPage(targetPage);
                if (opts?.openNewRule) {
                  resetRuleForm();
                  setShowRuleForm(true);
                  scrollWorkspaceTop();
                }
                if (opts?.openAddSub) {
                  setOpenAddProfileSignal((prev) => prev + 1);
                }
              }}
            />
          )}

          {/* PAGE 1: APP RULES */}
          {page === "rules" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">{t("rules.title")}</h1>
                  <p className="page-subtitle">{t("rules.subtitle")}</p>
                </div>
                <div className="page-actions">
                  <button
                    type="button"
                    className="btn is-primary"
                    onClick={() => {
                      if (ruleEditorOpen && !editingRule) {
                        setShowRuleForm(false);
                      } else {
                        resetRuleForm();
                        setShowRuleForm(true);
                        scrollWorkspaceTop();
                      }
                    }}
                  >
                    <PlusIcon />
                    <span>
                      {ruleEditorOpen && !editingRule
                        ? t("rules.collapseForm")
                        : t("rules.newRule")}
                    </span>
                  </button>
                </div>
              </div>

              {ruleEditorOpen && (
                <form className="form-card" onSubmit={handleSaveRule}>
                  <div className="form-card-header">
                    <h2 className="form-card-title">
                      {editingRule ? t("rules.formEditTitle") : t("rules.formCreateTitle")}
                    </h2>
                    <button
                      type="button"
                      className="btn is-sm"
                      onClick={() => {
                        resetRuleForm();
                        setShowRuleForm(false);
                      }}
                    >
                      {t("common.cancel")}
                    </button>
                  </div>

                  <div className="form-grid">
                    <div className="field">
                      <label>{t("rules.nameLabel")}</label>
                      <input
                        className="input"
                        type="text"
                        value={ruleName}
                        onChange={(e) => setRuleName(e.target.value)}
                        placeholder={t("rules.namePlaceholder")}
                      />
                    </div>

                    <div className="field">
                      <label>{t("rules.matchModeLabel")}</label>
                      <CustomSelect<MatchMode>
                        fullWidth
                        value={matchMode}
                        onChange={setMatchMode}
                        options={[
                          { value: "executable_path", label: t("rules.matchModeExe") },
                          { value: "directory_prefix", label: t("rules.matchModeDir") },
                          { value: "process_name", label: t("rules.matchModeProc") },
                        ]}
                      />
                    </div>

                    <div className="field span-2">
                      <label>{t("rules.targetLabel")}</label>
                      <div className="input-row">
                        <input
                          className="input mono"
                          type="text"
                          value={pattern}
                          onChange={(e) => setPattern(e.target.value)}
                          placeholder={t("rules.targetPlaceholder")}
                        />
                        <button type="button" className="btn" onClick={handlePickExe}>
                          <FileIcon />
                          <span>{t("rules.pickExe")}</span>
                        </button>
                        <button type="button" className="btn" onClick={handlePickDir}>
                          <FolderIcon />
                          <span>{t("rules.pickDir")}</span>
                        </button>
                        <button type="button" className="btn" onClick={handleOpenProcessPicker}>
                          <CpuIcon />
                          <span>{t("rules.pickProcess")}</span>
                        </button>
                      </div>
                    </div>

                    <div className="field">
                      <label>{t("rules.actionLabel")}</label>
                      <CustomSelect<"proxy" | "direct" | "block">
                        fullWidth
                        value={actionType}
                        onChange={setActionType}
                        options={[
                          { value: "proxy", label: t("rules.actionProxyOpt") },
                          { value: "block", label: t("rules.actionBlockOpt") },
                          { value: "direct", label: t("rules.actionDirectOpt") },
                        ]}
                      />
                    </div>

                    {actionType === "proxy" && (
                      <div className="field">
                        <label>{t("rules.upstreamProxyLabel")}</label>
                        <CustomSelect
                          fullWidth
                          value={selectedProxyId || BUILTIN_MIHOMO_PROXY_ID}
                          onChange={setSelectedProxyId}
                          options={[
                            {
                              value: BUILTIN_MIHOMO_PROXY_ID,
                              label: `${t("rules.builtinMihomoName")} (${
                                status?.mihomo?.running
                                  ? t("settings.mihomoStatusRunning")
                                  : !status?.mihomo?.binary_exists
                                    ? t("settings.mihomoStatusMissing")
                                    : status?.mihomo?.enabled
                                      ? t("settings.mihomoStatusStopped")
                                      : t("settings.mihomoStatusDisabled")
                              })`,
                            },
                            ...proxies.map((p) => ({
                              value: p.id,
                              label: `${p.name} (${p.protocol.toUpperCase()} ${p.host}:${p.port})`,
                            })),
                          ]}
                        />
                      </div>
                    )}

                    {actionType === "proxy" &&
                      (selectedProxyId || BUILTIN_MIHOMO_PROXY_ID) ===
                        BUILTIN_MIHOMO_PROXY_ID && (() => {
                        const groups = (mihomoProxiesSnap?.groups ?? []).filter(
                          (g) => !g.hidden && g.name !== "GLOBAL",
                        );
                        const bindableNodes = mihomoProxiesSnap?.bindable_nodes ?? [];
                        const knownNames = new Set<string>([
                          ...groups.map((g) => g.name),
                          ...bindableNodes,
                          "GLOBAL",
                          "DIRECT",
                          "REJECT",
                        ]);
                        const savedTarget = ruleMihomoTarget.trim();
                        const hasMissingSaved =
                          savedTarget.length > 0 && !knownNames.has(savedTarget);

                        const targetOptions: SelectOption[] = [
                          { value: "", label: t("rules.mihomoTargetAuto") },
                          ...groups.map((g) => ({
                            value: g.name,
                            group: t("rules.mihomoGroupOptGroup"),
                            label: `${g.name} (${g.now || g.group_type})`,
                          })),
                          {
                            value: "GLOBAL",
                            group: t("rules.mihomoGroupOptGroup"),
                            label: "GLOBAL",
                          },
                          {
                            value: "DIRECT",
                            group: t("rules.mihomoGroupOptGroup"),
                            label: "DIRECT",
                          },
                          {
                            value: "REJECT",
                            group: t("rules.mihomoGroupOptGroup"),
                            label: "REJECT",
                          },
                          ...bindableNodes.map((nodeName) => {
                            const node = mihomoProxiesSnap?.nodes[nodeName];
                            const suffix = node
                              ? ` (${node.proxy_type}${
                                  typeof node.delay_ms === "number" && node.delay_ms > 0
                                    ? ` · ${node.delay_ms}ms`
                                    : ""
                                })`
                              : "";
                            return {
                              value: nodeName,
                              group: t("rules.mihomoNodeOptGroup"),
                              label: `${nodeName}${suffix}`,
                            };
                          }),
                          ...(hasMissingSaved
                            ? [
                                {
                                  value: savedTarget,
                                  label:
                                    mihomoProxiesSnap !== null ||
                                    status?.mihomo?.stale_rule_bindings?.includes(ruleId)
                                      ? t("rules.mihomoTargetStaleOpt", {
                                          name: savedTarget,
                                        })
                                      : savedTarget,
                                },
                              ]
                            : []),
                        ];

                        return (
                          <div className="field span-2">
                            <label>{t("rules.mihomoTargetLabel")}</label>
                            <CustomSelect
                              fullWidth
                              value={ruleMihomoTarget}
                              onChange={setRuleMihomoTarget}
                              options={targetOptions}
                            />
                          </div>
                        );
                      })()}
                  </div>

                  <div className="form-toggles">
                    <SettingRow
                      icon={<CpuIcon />}
                      iconTone="info"
                      title={t("rules.includeChildrenTitle")}
                      description={t("rules.includeChildrenDesc")}
                      control={
                        <ToggleSwitch
                          checked={includeChildren}
                          onChange={setIncludeChildren}
                          ariaLabel={t("rules.includeChildrenAria")}
                        />
                      }
                    />
                    {actionType !== "direct" && (
                      <SettingRow
                        icon={<ShieldIcon />}
                        iconTone="accent"
                        title={t("rules.killSwitchTitle")}
                        description={
                          actionType === "block"
                            ? t("rules.killSwitchBlockAlwaysTip")
                            : t("rules.killSwitchDesc")
                        }
                        control={
                          <ToggleSwitch
                            checked={actionType === "block" ? true : killSwitch}
                            disabled={actionType === "block"}
                            onChange={setKillSwitch}
                            ariaLabel={t("rules.killSwitchAria")}
                          />
                        }
                      />
                    )}
                  </div>

                  {actionType !== "direct" && killSwitch && matchMode === "process_name" && (
                    <div className="inline-hint warn">{t("rules.processNameHint")}</div>
                  )}

                  <div className="form-footer">
                    <button type="submit" className="btn is-primary">
                      {t("rules.saveAndApply")}
                    </button>
                  </div>
                </form>
              )}

              <SettingGroup
                title={t("rules.listTitle", { count: rules.length })}
                action={
                  status && (
                    <span className="badge neutral">
                      {t("rules.trackedPids", { count: status.active_tracked_pids })}
                    </span>
                  )
                }
              >
                {rules.length === 0 ? (
                  <div className="empty-state">
                    <div>{t("rules.emptyText")}</div>
                    {!ruleEditorOpen && (
                      <div className="empty-state-action">
                        <button
                          type="button"
                          className="btn is-primary is-sm"
                          onClick={() => {
                            resetRuleForm();
                            setShowRuleForm(true);
                            scrollWorkspaceTop();
                          }}
                        >
                          <PlusIcon />
                          <span>{t("rules.createFirst")}</span>
                        </button>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="rules-table-wrap">
                    <table className="rules-table">
                      <thead>
                        <tr>
                          <th className="col-enabled">{t("rules.colEnabled")}</th>
                          <th className="col-app">{t("rules.colApp")}</th>
                          <th className="col-type">{t("rules.colType")}</th>
                          <th className="col-action">{t("rules.colAction")}</th>
                          <th className="col-proxy">{t("rules.colProxy")}</th>
                          <th className="col-kill-switch">{t("rules.colKillSwitch")}</th>
                          <th className="col-actions">{t("rules.colActions")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {rules.map((r) => {
                          const isPending = Boolean(pendingRuleOps[r.id]);
                          const iconTone =
                            r.action.type === "proxy"
                              ? "info"
                              : r.action.type === "block"
                                ? "danger"
                                : "accent";
                          const actionShortLabel =
                            r.action.type === "proxy"
                              ? t("rules.actionProxyShort")
                              : r.action.type === "block"
                                ? t("rules.actionBlockShort")
                                : t("rules.actionDirectShort");
                          const proxyLabel =
                            r.action.type === "proxy"
                              ? r.action.proxy_id === BUILTIN_MIHOMO_PROXY_ID
                                ? t("rules.builtinMihomoName")
                                : (proxiesMap.get(r.action.proxy_id)?.name ??
                                  t("rules.unknownProxy"))
                              : "—";

                          const killSwitchChecked =
                            r.action.type === "block"
                              ? true
                              : r.action.type === "direct"
                                ? false
                                : r.kill_switch;
                          const killSwitchDisabled =
                            serviceOffline ||
                            isPending ||
                            r.action.type !== "proxy";
                          const killSwitchTitle =
                            r.action.type === "block"
                              ? r.enabled
                                ? t("rules.killSwitchBlockAlwaysTip")
                                : t("rules.killSwitchRuleDisabledTip")
                              : r.action.type === "direct"
                                ? t("rules.killSwitchDirectNA")
                                : !r.enabled
                                  ? t("rules.killSwitchRuleDisabledTip")
                                  : r.kill_switch
                                    ? r.match_mode === "process_name"
                                      ? t("rules.killSwitchDynamicTip")
                                      : t("rules.killSwitchPersistentTip")
                                    : t("rules.killSwitchOffTip");

                          return (
                            <tr
                              key={r.id}
                              className={`rule-row ${r.enabled ? "" : "is-disabled"}`}
                            >
                              <td className="col-enabled">
                                <div className="rule-switch-cell">
                                  <ToggleSwitch
                                    size="sm"
                                    checked={r.enabled}
                                    disabled={serviceOffline || isPending}
                                    onChange={() => handleToggleRule(r)}
                                    ariaLabel={t("rules.enableAria", { name: r.name })}
                                  />
                                </div>
                              </td>
                              <td className="col-app">
                                <div className="rule-app-cell">
                                  <RuleAppIcon
                                    matchMode={r.match_mode}
                                    pattern={r.pattern}
                                    iconTone={iconTone}
                                  />
                                  <div className="rule-app-info">
                                    <div className="rule-app-name" title={r.name}>
                                      {r.name}
                                    </div>
                                    <div
                                      className="rule-app-pattern mono"
                                      title={r.pattern}
                                    >
                                      {r.pattern}
                                    </div>
                                  </div>
                                </div>
                              </td>
                              <td className="col-type">
                                <div className="rule-type-cell">
                                  <span className="badge info rule-type-badge">
                                    {t(`mode.${r.match_mode}`)}
                                  </span>
                                  <span className="rule-type-sub">
                                    {r.include_children
                                      ? t("rules.withChildren")
                                      : t("rules.selfOnly")}
                                  </span>
                                </div>
                              </td>
                              <td className="col-action">
                                <div className="rule-action-cell">
                                  <span className={`rule-action-dot ${r.action.type}`} />
                                  <span>{actionShortLabel}</span>
                                </div>
                              </td>
                              <td className="col-proxy">
                                {(() => {
                                  const isBuiltinMihomo =
                                    r.action.type === "proxy" &&
                                    r.action.proxy_id === BUILTIN_MIHOMO_PROXY_ID;
                                  const targetText =
                                    isBuiltinMihomo && r.mihomo_target
                                      ? `${proxyLabel} · ${r.mihomo_target}`
                                      : proxyLabel;
                                  const isStaleBinding = Boolean(
                                    isBuiltinMihomo &&
                                      r.mihomo_target &&
                                      status?.mihomo?.stale_rule_bindings?.includes(r.id),
                                  );
                                  return (
                                    <div className="rule-proxy-cell-wrap">
                                      <span
                                        className={`rule-proxy-cell ${r.action.type === "proxy" ? "" : "is-muted"}`}
                                        title={targetText}
                                      >
                                        {targetText}
                                      </span>
                                      {isStaleBinding && (
                                        <span
                                          className="badge warn rule-stale-badge"
                                          title={t("rules.mihomoTargetStaleTip")}
                                        >
                                          {t("rules.mihomoTargetStaleBadge")}
                                        </span>
                                      )}
                                    </div>
                                  );
                                })()}
                              </td>
                              <td className="col-kill-switch">
                                <div className="rule-switch-cell">
                                  <ToggleSwitch
                                    size="sm"
                                    checked={killSwitchChecked}
                                    disabled={killSwitchDisabled}
                                    onChange={() => handleToggleKillSwitch(r)}
                                    ariaLabel={t("rules.killSwitchToggleAria", {
                                      name: r.name,
                                    })}
                                    title={killSwitchTitle}
                                  />
                                  {status?.wfp_error &&
                                    r.enabled &&
                                    r.match_mode !== "process_name" &&
                                    (r.kill_switch || r.action.type === "block") && (
                                      <span
                                        className="badge err"
                                        title={status.wfp_error}
                                      >
                                        {t("rules.wfpUnsynced")}
                                      </span>
                                    )}
                                </div>
                              </td>
                              <td className="col-actions">
                                <div className="rule-actions-cell">
                                  <button
                                    type="button"
                                    className="rule-icon-btn"
                                    title={t("rules.editTitle")}
                                    aria-label={t("rules.editTitle")}
                                    onClick={() => handleEditRule(r)}
                                  >
                                    <SettingsIcon />
                                  </button>
                                  <button
                                    type="button"
                                    className="rule-icon-btn is-danger"
                                    title={t("rules.deleteTitle")}
                                    aria-label={t("rules.deleteTitle")}
                                    onClick={() => handleDeleteRule(r.id)}
                                  >
                                    <TrashIcon />
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </SettingGroup>
            </>
          )}

          {/* PAGE 2: PROXIES */}
          {page === "proxies" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">{t("proxies.title")}</h1>
                  <p className="page-subtitle">{t("proxies.subtitle")}</p>
                </div>
                {proxySubTab === "external" && (
                  <div className="page-actions">
                    <button
                      type="button"
                      className="btn is-primary"
                      onClick={() => {
                        if (proxyEditorOpen && !editingProxy) {
                          setShowProxyForm(false);
                        } else {
                          resetProxyForm();
                          setShowProxyForm(true);
                          scrollWorkspaceTop();
                        }
                      }}
                    >
                      <PlusIcon />
                      <span>
                        {proxyEditorOpen && !editingProxy
                          ? t("proxies.collapseForm")
                          : t("proxies.addProxy")}
                      </span>
                    </button>
                  </div>
                )}
              </div>

              <div className="subtab-bar" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={proxySubTab === "mihomo"}
                  className={`subtab-btn ${proxySubTab === "mihomo" ? "active" : ""}`}
                  onClick={() => setProxySubTab("mihomo")}
                >
                  {t("proxies.tabMihomo")}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={proxySubTab === "external"}
                  className={`subtab-btn ${proxySubTab === "external" ? "active" : ""}`}
                  onClick={() => setProxySubTab("external")}
                >
                  {t("proxies.tabExternal", { count: proxies.length })}
                </button>
              </div>

              {proxySubTab === "mihomo" && (
                <MihomoProxiesPanel
                  mihomoStatus={status?.mihomo}
                  snapshot={mihomoProxiesSnap}
                  loading={mihomoProxiesLoading}
                  serviceOffline={serviceOffline}
                  t={t}
                  onRefreshSnapshot={refreshMihomoProxies}
                  onEnableMihomo={async (patch) => {
                    await saveMihomoConfigPatch(patch);
                  }}
                  onSetMode={handleSetMihomoMode}
                  onGoProfiles={() => setPage("profiles")}
                  onError={setErrorMsg}
                />
              )}

              {proxySubTab === "external" && (
                <>
                  {proxyEditorOpen && (
                <form className="form-card" onSubmit={handleSaveProxy}>
                  <div className="form-card-header">
                    <h2 className="form-card-title">
                      {editingProxy
                        ? t("proxies.formEditTitle")
                        : t("proxies.formCreateTitle")}
                    </h2>
                    <button
                      type="button"
                      className="btn is-sm"
                      onClick={() => {
                        resetProxyForm();
                        setShowProxyForm(false);
                      }}
                    >
                      {t("common.cancel")}
                    </button>
                  </div>

                  <div className="form-grid">
                    <div className="field">
                      <label>{t("proxies.nameLabel")}</label>
                      <input
                        className="input"
                        type="text"
                        value={proxyName}
                        onChange={(e) => setProxyName(e.target.value)}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.protoLabel")}</label>
                      <CustomSelect<ProxyProtocol>
                        fullWidth
                        value={proxyProto}
                        onChange={(next) => {
                          clearMaskedPasswordOnIdentityChange();
                          setProxyProto(next);
                        }}
                        options={[
                          { value: "socks5", label: t("proxies.protoSocks5") },
                          { value: "http", label: t("proxies.protoHttp") },
                        ]}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.hostLabel")}</label>
                      <input
                        className="input mono"
                        type="text"
                        value={proxyHost}
                        onChange={(e) => {
                          clearMaskedPasswordOnIdentityChange();
                          setProxyHost(e.target.value);
                        }}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.portLabel")}</label>
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={65535}
                        value={proxyPort}
                        onChange={(e) => {
                          clearMaskedPasswordOnIdentityChange();
                          setProxyPort(e.target.value);
                        }}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.userLabel")}</label>
                      <input
                        className="input"
                        type="text"
                        value={proxyUser}
                        onChange={(e) => {
                          clearMaskedPasswordOnIdentityChange();
                          setProxyUser(e.target.value);
                        }}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.passLabel")}</label>
                      <input
                        className="input"
                        type="password"
                        value={proxyPass}
                        onChange={(e) => setProxyPass(e.target.value)}
                      />
                    </div>
                  </div>

                  {proxyProto === "socks5" && (
                    <div className="form-toggles">
                      <SettingRow
                        icon={<ServerIcon />}
                        iconTone="info"
                        title={t("proxies.udpTitle")}
                        description={t("proxies.udpDesc")}
                        control={
                          <ToggleSwitch
                            checked={proxyUdp}
                            onChange={setProxyUdp}
                            ariaLabel={t("proxies.udpAria")}
                          />
                        }
                      />
                    </div>
                  )}

                  {proxyProto === "http" && (
                    <div className="field">
                      <label>{t("proxies.probeTargetLabel")}</label>
                      <input
                        className="input mono"
                        type="text"
                        placeholder="cp.cloudflare.com:443"
                        value={proxyProbeTarget}
                        onChange={(e) => setProxyProbeTarget(e.target.value)}
                      />
                      <div className="inline-hint">{t("proxies.probeTargetHint")}</div>
                    </div>
                  )}

                  {probeResult && (
                    <div
                      className={`inline-hint ${probeResult.healthy ? "" : "warn"} mono`}
                    >
                      {probeResult.healthy
                        ? t("proxies.probeOk", { ms: probeResult.latency_ms ?? 0 })
                        : t("proxies.probeFail", {
                            err: probeResult.last_error ?? t("proxies.unreachable"),
                          })}
                    </div>
                  )}

                  <div className="form-footer">
                    <button type="button" className="btn" onClick={handleTestProxy}>
                      {t("proxies.testBtn")}
                    </button>
                    <button type="submit" className="btn is-primary">
                      {t("proxies.saveBtn")}
                    </button>
                  </div>
                </form>
              )}

              <SettingGroup title={t("proxies.listTitle", { count: proxies.length })}>
                {proxies.length === 0 ? (
                  <div className="empty-state">
                    <div>{t("proxies.emptyText")}</div>
                    {!proxyEditorOpen && (
                      <div className="empty-state-action">
                        <button
                          type="button"
                          className="btn is-primary is-sm"
                          onClick={() => {
                            resetProxyForm();
                            setShowProxyForm(true);
                            scrollWorkspaceTop();
                          }}
                        >
                          <PlusIcon />
                          <span>{t("proxies.addFirst")}</span>
                        </button>
                      </div>
                    )}
                  </div>
                ) : (
                  proxies.map((p) => {
                    const h = status?.upstream_health[p.id];
                    return (
                      <SettingRow
                        key={p.id}
                        icon={<ServerIcon />}
                        iconTone={h ? (h.healthy ? "accent" : "danger") : "neutral"}
                        title={
                          <>
                            <span>{p.name}</span>
                            <span className="badge info">{p.protocol.toUpperCase()}</span>
                            {p.protocol === "socks5" && (
                              <span className="badge neutral">
                                {p.udp_enabled ? t("proxies.udpOn") : t("proxies.tcpOnly")}
                              </span>
                            )}
                          </>
                        }
                        description={
                          <span className="mono">
                            {p.host}:{p.port}
                            {p.username ? ` · user: ${p.username}` : ""}
                          </span>
                        }
                        control={
                          <>
                            {h ? (
                              <span
                                className={`badge ${h.healthy ? "ok" : "err selectable"}`}
                              >
                                {h.healthy
                                  ? t("proxies.online", { ms: h.latency_ms ?? 0 })
                                  : t("proxies.offline", {
                                      err: h.last_error ?? t("proxies.unreachable"),
                                    })}
                              </span>
                            ) : (
                              <span className="badge neutral">
                                {t("proxies.pendingProbe")}
                              </span>
                            )}
                            <button
                              type="button"
                              className="btn is-sm is-icon"
                              title={t("proxies.editTitle")}
                              onClick={() => handleEditProxy(p)}
                            >
                              <EditIcon />
                            </button>
                            <button
                              type="button"
                              className="btn is-sm is-icon is-danger"
                              title={t("proxies.deleteTitle")}
                              onClick={async () => {
                                setErrorMsg(null);
                                try {
                                  await api.deleteProxy(p.id);
                                  if (editingProxy && proxyId === p.id) {
                                    resetProxyForm();
                                    setShowProxyForm(false);
                                  }
                                  await refreshStatus();
                                } catch (err) {
                                  setErrorMsg(String(err));
                                }
                              }}
                            >
                              <TrashIcon />
                            </button>
                          </>
                        }
                      />
                    );
                  })
                )}
              </SettingGroup>
                </>
              )}
            </>
          )}

          {/* PAGE 2.5: PROFILES */}
          {page === "profiles" && (
            <ProfilesPage
              profiles={mihomoProfiles}
              activeProfileId={activeProfileId}
              serviceOffline={serviceOffline}
              locale={locale}
              openAddSignal={openAddProfileSignal}
              t={t}
              onRefreshProfiles={refreshMihomoProfiles}
              onStatusRefresh={() => refreshStatus(true)}
              onError={setErrorMsg}
            />
          )}

          {/* PAGE 3: CONNECTIONS */}
          {page === "connections" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">{t("conn.title")}</h1>
                  <p className="page-subtitle">{t("conn.subtitle")}</p>
                </div>
                <div className="page-actions">
                  <button
                    type="button"
                    className="btn"
                    onClick={async () => {
                      setErrorMsg(null);
                      try {
                        await api.clearEvents();
                        setEvents([]);
                        setSelectedLogRow(null);
                      } catch (err) {
                        setErrorMsg(String(err));
                      }
                    }}
                  >
                    <TrashIcon />
                    <span>{t("conn.clearLogs")}</span>
                  </button>
                </div>
              </div>

              {status?.diagnostics && (
                <div className="diag-strip">
                  <span className="badge neutral mono">
                    Relay :{status.diagnostics.relay_port}
                  </span>
                  <span className="badge neutral mono">
                    NAT={status.diagnostics.nat_entries}
                  </span>
                  <span className="badge neutral mono">
                    Jobs={status.diagnostics.active_jobs}
                  </span>
                  <span className="badge info mono">
                    Proxied={status.diagnostics.total_proxied}
                  </span>
                  <span className="badge err mono">
                    Blocked={status.diagnostics.total_blocked}
                  </span>
                </div>
              )}

              <div className="toolbar">
                <div className="conn-search-group">
                  <CustomSelect<SearchMatchMode>
                    size="sm"
                    className="conn-match-select-box"
                    ariaLabel={t("conn.matchModeAria")}
                    value={eventMatchMode}
                    onChange={setEventMatchMode}
                    options={[
                      { value: "include", label: t("conn.matchInclude") },
                      { value: "exclude", label: t("conn.matchExclude") },
                    ]}
                  />
                  <div className="search-box">
                    <span className="search-box-icon">
                      <SearchIcon />
                    </span>
                    <input
                      className="search-input"
                      type="text"
                      value={eventSearch}
                      onChange={(e) => setEventSearch(e.target.value)}
                      placeholder={t("conn.searchPlaceholder")}
                    />
                  </div>
                </div>

                <div className="conn-toolbar-right">
                  <div className="filter-pills" role="group" aria-label={t("conn.filterAria")}>
                    {(
                      [
                        ["all", t("conn.filterAll")],
                        ["proxy", t("conn.filterProxy")],
                        ["block", t("conn.filterBlock")],
                        ["direct", t("conn.filterDirect")],
                      ] as [DecisionFilter, string][]
                    ).map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={`filter-pill ${decisionFilter === val ? "active" : ""}`}
                        onClick={() => setDecisionFilter(val)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  <div className="conn-recording-toggle">
                    <span className={`status-dot ${recordingLogs ? "ok" : "warn"}`} />
                    <span className="conn-recording-label">
                      {recordingLogs ? t("conn.recording") : t("conn.paused")}
                    </span>
                    <ToggleSwitch
                      size="sm"
                      checked={recordingLogs}
                      onChange={setRecordingLogs}
                      ariaLabel={t("conn.recordingAria")}
                    />
                  </div>
                </div>
              </div>

              <div className="conn-log-card">
                {compactEvents.length === 0 ? (
                  <div className="empty-state">{t("conn.emptyText")}</div>
                ) : (
                  <div className="conn-log-list" role="list">
                    {compactEvents.map((row) => {
                      const ev = row.event;
                      const decision = resolveDecisionDisplay(ev.decision, t);
                      const rawError = ev.error?.trim() ?? "";
                      const note = rawError ? formatEventNote(rawError, t) : null;
                      const protoUpper = ev.protocol.toUpperCase();
                      const protoClass =
                        protoUpper === "TCP"
                          ? "is-tcp"
                          : protoUpper === "UDP"
                            ? "is-udp"
                            : "is-other";
                      const hasDistinctRoot = Boolean(
                        ev.root_process_name &&
                          ev.root_process_name.toLowerCase() !==
                            ev.process_name.toLowerCase(),
                      );
                      const iconExePath =
                        (hasDistinctRoot && ev.rule_name
                          ? ruleExePathByName.get(ev.rule_name)
                          : undefined) ?? ev.process_path;
                      const targetDisplay = ev.domain_sni
                        ? `${ev.domain_sni}:${ev.dst_port}`
                        : `${ev.dst_ip}:${ev.dst_port}`;
                      const targetTitle = ev.domain_sni
                        ? `${ev.domain_sni}:${ev.dst_port} (${ev.dst_ip})`
                        : `${ev.dst_ip}:${ev.dst_port}`;
                      const processTitle = hasDistinctRoot
                        ? `${ev.root_process_name} · ${ev.process_name} (PID ${ev.pid})\n${ev.process_path}`
                        : `${ev.process_name} (PID ${ev.pid})\n${ev.process_path}`;

                      return (
                        <div
                          key={ev.id}
                          role="listitem"
                          className="conn-log-row"
                          onDoubleClick={(e) => {
                            if (
                              (e.target as HTMLElement).closest(
                                "button, .conn-log-target, .conn-log-app",
                              ) ||
                              Boolean(window.getSelection()?.toString().trim())
                            ) {
                              return;
                            }
                            setSelectedLogRow(row);
                          }}
                        >
                          <span className="conn-log-time mono">
                            {formatLogTime(ev.timestamp_ms, locale)}
                          </span>
                          <span className={`conn-proto-pill mono ${protoClass}`}>
                            {protoUpper}
                          </span>
                          <span className="conn-log-app" title={processTitle}>
                            <CompactProcessIcon exePath={iconExePath} />
                            {hasDistinctRoot ? (
                              <>
                                <span className="conn-app-primary">
                                  {ev.root_process_name}
                                </span>
                                <span className="conn-app-sep">·</span>
                                <span className="conn-app-child">{ev.process_name}</span>
                              </>
                            ) : (
                              <span className="conn-app-primary">{ev.process_name}</span>
                            )}
                          </span>
                          <span className="conn-log-arrow" aria-hidden="true">
                            →
                          </span>
                          <span className="conn-log-target mono" title={targetTitle}>
                            <span
                              className={`conn-target-host ${ev.domain_sni ? "" : "is-ip"}`}
                            >
                              {targetDisplay}
                            </span>
                            {row.count > 1 && (
                              <span className="conn-repeat-badge mono">×{row.count}</span>
                            )}
                          </span>
                          <span className="conn-log-meta">
                            <span
                              className={`badge decision-badge conn-decision-pill ${decision.badgeClass}`}
                              title={decision.tooltip}
                            >
                              {decision.label}
                            </span>
                            {ev.rule_name && (
                              <span className="conn-rule-pill" title={ev.rule_name}>
                                {ev.rule_name}
                              </span>
                            )}
                            <button
                              type="button"
                              className={`conn-info-btn ${
                                note
                                  ? decision.noteTone === "warn"
                                    ? "has-warn"
                                    : "has-note"
                                  : ""
                              }`}
                              title={
                                note
                                  ? `${t("conn.detailBtnTitle")}\n${note}`
                                  : t("conn.detailBtnTitle")
                              }
                              aria-label={t("conn.detailBtnTitle")}
                              onClick={() => setSelectedLogRow(row)}
                            >
                              <InfoIcon width={14} height={14} />
                            </button>
                          </span>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </>
          )}

          {/* PAGE 3B: SYSTEM LOGS */}
          {page === "logs" && (
            <SystemLogsPage
              activeSubTab={systemLogsTab}
              onSubTabChange={setSystemLogsTab}
              status={status}
              serviceOffline={serviceOffline}
              windowsServiceState={windowsServiceState}
              appVersion={appVersion}
              locale={locale}
              t={t}
              onOpenSettings={() => setPage("settings")}
              onError={setErrorMsg}
            />
          )}

          {/* PAGE 4: ENGINE & SETTINGS */}
          {page === "settings" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">{t("settings.title")}</h1>
                  <p className="page-subtitle">{t("settings.subtitle")}</p>
                </div>
              </div>

              <SettingGroup title={t("settings.appearance")}>
                <SettingRow
                  icon={
                    themeMode === "system" ? (
                      <MonitorIcon />
                    ) : themeMode === "dark" ? (
                      <MoonIcon />
                    ) : (
                      <SunIcon />
                    )
                  }
                  iconTone="accent"
                  title={t("settings.themeTitle")}
                  description={t("settings.themeDesc")}
                  control={
                    <CustomSelect<ThemeMode>
                      ariaLabel={t("settings.themeAria")}
                      value={themeMode}
                      onChange={setThemeMode}
                      options={[
                        { value: "system", label: t("theme.systemDefault") },
                        { value: "light", label: t("theme.lightMode") },
                        { value: "dark", label: t("theme.darkMode") },
                      ]}
                    />
                  }
                />
                <SettingRow
                  icon={<GlobeIcon />}
                  iconTone="info"
                  title={t("settings.languageTitle")}
                  description={t("settings.languageDesc")}
                  control={
                    <CustomSelect<Locale>
                      ariaLabel={t("settings.languageAria")}
                      value={locale}
                      onChange={setLocale}
                      options={[
                        { value: "zh-CN", label: "简体中文" },
                        { value: "zh-TW", label: "繁體中文" },
                        { value: "en", label: "English" },
                      ]}
                    />
                  }
                />
              </SettingGroup>

              <SettingGroup title={t("settings.coreGroup")}>
                <SettingRow
                  icon={<PowerIcon />}
                  iconTone={status?.config.engine_enabled ? "accent" : "warn"}
                  title={t("settings.masterSwitchTitle")}
                  description={t("settings.masterSwitchDesc")}
                  control={
                    <ToggleSwitch
                      checked={Boolean(status?.config.engine_enabled)}
                      disabled={serviceOffline || !status}
                      onChange={() => handleToggleEngine()}
                      ariaLabel={t("settings.masterSwitchAria")}
                    />
                  }
                />
                <SettingRow
                  icon={<ShieldIcon />}
                  iconTone={status?.config.block_ipv6_on_proxy ? "accent" : "neutral"}
                  title={t("settings.blockIpv6Title")}
                  description={t("settings.blockIpv6Desc")}
                  control={
                    <ToggleSwitch
                      checked={Boolean(status?.config.block_ipv6_on_proxy)}
                      disabled={serviceOffline || !status || ipv6Pending}
                      onChange={(next) => {
                        if (ipv6Pending) return;
                        setErrorMsg(null);
                        setIpv6Pending(true);
                        void api
                          .setBlockIpv6OnProxy(next)
                          .then(() => refreshStatus(true))
                          .catch((err) => {
                            setErrorMsg(String(err));
                            return refreshStatus(true);
                          })
                          .finally(() => setIpv6Pending(false));
                      }}
                      ariaLabel={t("settings.blockIpv6Aria")}
                    />
                  }
                />
                <SettingRow
                  icon={<MonitorIcon />}
                  iconTone={autostartEnabled ? "accent" : "neutral"}
                  title={t("settings.autostartTitle")}
                  description={
                    <>
                      <div>{t("settings.autostartDesc")}</div>
                      {autostartEnabled && windowsServiceState === "not_installed" && (
                        <div className="setting-hint-warn">
                          {t("settings.autostartNoServiceHint")}
                        </div>
                      )}
                    </>
                  }
                  control={
                    <ToggleSwitch
                      checked={autostartEnabled}
                      disabled={autostartPending}
                      onChange={() => handleToggleAutostart()}
                      ariaLabel={t("settings.autostartAria")}
                    />
                  }
                />
                <SettingRow
                  icon={<ShieldIcon />}
                  iconTone={
                    isWindowsServiceRunning
                      ? "accent"
                      : isWindowsServiceInstalled || !serviceOffline
                        ? "info"
                        : "warn"
                  }
                  title={t("settings.daemonTitle")}
                  description={
                    isWindowsServiceRunning
                      ? t("settings.serviceInstalledRunningDesc")
                      : isWindowsServiceInstalled
                        ? t("settings.serviceInstalledStoppedDesc")
                        : !serviceOffline
                          ? t("settings.serviceTempDaemonDesc")
                          : t("settings.serviceNotInstalledOfflineDesc")
                  }
                  control={
                    <>
                      <span
                        className={`badge ${
                          isWindowsServiceRunning
                            ? "ok"
                            : isWindowsServiceInstalled
                              ? "warn"
                              : !serviceOffline
                                ? "proxy"
                                : "neutral"
                        }`}
                      >
                        {isWindowsServiceRunning
                          ? t("settings.serviceBadgeRunning")
                          : isWindowsServiceInstalled
                            ? t("settings.serviceBadgeStopped")
                            : !serviceOffline
                              ? t("settings.serviceBadgeTempDaemon")
                              : t("settings.serviceBadgeNotInstalled")}
                      </span>
                      {serviceOffline && (
                        <button
                          type="button"
                          className="btn is-primary is-sm"
                          disabled={isStartingService || serviceOpPending !== null}
                          onClick={handleStartDaemon}
                        >
                          {isStartingService
                            ? t("settings.startingBtn")
                            : isWindowsServiceInstalled
                              ? t("settings.startServiceBtn")
                              : t("settings.startDaemonBtn")}
                        </button>
                      )}
                      {isWindowsServiceInstalled ? (
                        <button
                          type="button"
                          className="btn is-sm"
                          disabled={serviceOpPending !== null}
                          onClick={handleUninstallService}
                        >
                          {serviceOpPending === "uninstall"
                            ? t("settings.uninstallingServiceBtn")
                            : t("settings.uninstallServiceBtn")}
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn is-sm"
                          disabled={serviceOpPending !== null}
                          onClick={handleInstallService}
                        >
                          {serviceOpPending === "install"
                            ? t("settings.installingServiceBtn")
                            : t("settings.installServiceBtn")}
                        </button>
                      )}
                    </>
                  }
                />
                <SettingRow
                  icon={<UnlockIcon />}
                  iconTone="danger"
                  title={t("settings.unlockTitle")}
                  description={t("settings.unlockDesc")}
                  control={
                    <button
                      type="button"
                      className="btn is-danger is-sm"
                      disabled={unlockPending}
                      onClick={handleEmergencyUnlock}
                    >
                      {t("settings.unlockBtn")}
                    </button>
                  }
                />
              </SettingGroup>

              <SettingGroup title={t("settings.mihomoGroup")}>
                <SettingRow
                  icon={<ServerIcon />}
                  iconTone={
                    status?.mihomo?.running
                      ? "accent"
                      : status?.mihomo?.last_error
                        ? "danger"
                        : "neutral"
                  }
                  title={
                    <>
                      <span>{t("settings.mihomoEnableTitle")}</span>
                      {status?.mihomo && (
                        <span
                          className={`badge ${
                            status.mihomo.running
                              ? "ok"
                              : !status.mihomo.binary_exists
                                ? "err"
                                : "neutral"
                          }`}
                        >
                          {status.mihomo.running
                            ? `${t("settings.mihomoStatusRunning")}${
                                status.mihomo.version ? ` · ${status.mihomo.version}` : ""
                              }`
                            : !status.mihomo.binary_exists
                              ? t("settings.mihomoStatusMissing")
                              : t("settings.mihomoStatusStopped")}
                        </span>
                      )}
                    </>
                  }
                  description={
                    <>
                      <div>{t("settings.mihomoEnableDesc")}</div>
                      {status?.mihomo?.last_error && (
                        <div className="setting-hint-warn selectable mono">
                          {status.mihomo.last_error}
                        </div>
                      )}
                    </>
                  }
                  control={
                    <>
                      {status?.mihomo?.enabled && (
                        <button
                          type="button"
                          className="btn is-sm"
                          disabled={serviceOffline || mihomoPending}
                          onClick={() => void handleReloadMihomo()}
                        >
                          <RefreshIcon />
                          <span>{t("settings.mihomoReloadBtn")}</span>
                        </button>
                      )}
                      <ToggleSwitch
                        checked={Boolean(status?.mihomo?.enabled)}
                        disabled={serviceOffline || !status || mihomoPending}
                        onChange={(next) => void saveMihomoConfigPatch({ enabled: next })}
                        ariaLabel={t("settings.mihomoEnableAria")}
                      />
                    </>
                  }
                />
                <SettingRow
                  icon={<RulesIcon />}
                  iconTone="info"
                  title={t("settings.mihomoModeTitle")}
                  description={t("settings.mihomoModeDesc")}
                  control={
                    <CustomSelect<MihomoMode>
                      ariaLabel={t("settings.mihomoModeAria")}
                      disabled={serviceOffline || !status || mihomoPending}
                      value={status?.mihomo?.config.mode ?? "rule"}
                      onChange={(mode) => void handleSetMihomoMode(mode)}
                      options={[
                        { value: "rule", label: t("settings.mihomoModeRule") },
                        { value: "global", label: t("settings.mihomoModeGlobal") },
                        { value: "direct", label: t("settings.mihomoModeDirect") },
                      ]}
                    />
                  }
                />
                <SettingRow
                  icon={<FileIcon />}
                  iconTone={status?.mihomo?.has_profile ? "accent" : "neutral"}
                  title={t("settings.mihomoProfileTitle")}
                  description={
                    status?.mihomo?.active_profile_name
                      ? t("settings.mihomoProfileActive", {
                          name: status.mihomo.active_profile_name,
                        })
                      : t("settings.mihomoProfileNone")
                  }
                  control={
                    <button
                      type="button"
                      className="btn is-sm"
                      disabled={serviceOffline || mihomoPending}
                      onClick={() => void handleImportMihomoYaml()}
                    >
                      <span>{t("settings.mihomoImportYamlBtn")}</span>
                    </button>
                  }
                />
                <SettingRow
                  icon={<CpuIcon />}
                  iconTone={status?.mihomo?.binary_exists ? "info" : "warn"}
                  title={t("settings.mihomoBinaryTitle")}
                  description={
                    <>
                      <span className="mono selectable">
                        {status?.mihomo?.config.custom_binary_path
                          ? t("settings.mihomoBinaryCustom", {
                              path: status.mihomo.config.custom_binary_path,
                            })
                          : t("settings.mihomoBinaryBundled", {
                              path: status?.mihomo?.binary_path ?? "mihomo.exe",
                            })}
                      </span>
                      {status?.mihomo &&
                        !status.mihomo.binary_exists &&
                        !status.mihomo.config.custom_binary_path && (
                          <div className="setting-hint-warn">
                            {t("settings.mihomoMissingUpgradeHint")}
                          </div>
                        )}
                    </>
                  }
                  control={
                    <>
                      {status?.mihomo &&
                        !status.mihomo.binary_exists &&
                        !status.mihomo.config.custom_binary_path && (
                          <button
                            type="button"
                            className="btn is-primary is-sm"
                            disabled={mihomoPending || updateRunning}
                            onClick={() => void handleRepairBundledMihomo()}
                          >
                            <DownloadIcon />
                            <span>{t("settings.mihomoRepairBtn")}</span>
                          </button>
                        )}
                      {status?.mihomo?.config.custom_binary_path && (
                        <button
                          type="button"
                          className="btn is-sm"
                          disabled={serviceOffline || mihomoPending}
                          onClick={() =>
                            void saveMihomoConfigPatch({ custom_binary_path: null })
                          }
                        >
                          <span>{t("settings.mihomoResetBinaryBtn")}</span>
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn is-sm"
                        disabled={serviceOffline || mihomoPending}
                        onClick={() => void handlePickCustomMihomoBinary()}
                      >
                        <span>{t("settings.mihomoPickBinaryBtn")}</span>
                      </button>
                    </>
                  }
                />
                <SettingRow
                  icon={<GlobeIcon />}
                  iconTone={status?.mihomo?.config.mixed_port_enabled ? "accent" : "neutral"}
                  title={t("settings.mihomoMixedTitle")}
                  description={t("settings.mihomoMixedDesc")}
                  control={
                    <div className="mihomo-mixed-controls">
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        className="input mono mihomo-port-input"
                        disabled={serviceOffline || mihomoPending}
                        value={mihomoMixedPortInput}
                        onChange={(e) => {
                          mihomoPortDirtyRef.current = true;
                          setMihomoMixedPortInput(e.target.value);
                        }}
                      />
                      <button
                        type="button"
                        className="btn is-sm"
                        disabled={serviceOffline || mihomoPending}
                        onClick={() => void handleApplyMihomoMixedPort()}
                      >
                        <span>{t("settings.mihomoMixedSaveBtn")}</span>
                      </button>
                      <ToggleSwitch
                        checked={Boolean(status?.mihomo?.config.mixed_port_enabled)}
                        disabled={serviceOffline || !status || mihomoPending}
                        onChange={(next) => {
                          const parsed = Number(mihomoMixedPortInput.trim());
                          const port =
                            Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535
                              ? parsed
                              : 7897;
                          mihomoPortDirtyRef.current = false;
                          void saveMihomoConfigPatch({
                            mixed_port_enabled: next,
                            mixed_port: port,
                          });
                        }}
                        ariaLabel={t("settings.mihomoMixedAria")}
                      />
                    </div>
                  }
                />
                <SettingRow
                  icon={<TerminalIcon />}
                  iconTone="neutral"
                  title={t("settings.mihomoLogLevelTitle")}
                  description={t("settings.mihomoLogLevelDesc")}
                  control={
                    <CustomSelect<MihomoLogLevel>
                      ariaLabel={t("settings.mihomoLogLevelAria")}
                      disabled={serviceOffline || mihomoPending}
                      value={status?.mihomo?.config.log_level ?? "info"}
                      onChange={(level) => void handleChangeMihomoLogLevel(level)}
                      options={[
                        { value: "silent", label: t("settings.mihomoLogLevelSilent") },
                        { value: "error", label: t("settings.mihomoLogLevelError") },
                        { value: "warning", label: t("settings.mihomoLogLevelWarning") },
                        { value: "info", label: t("settings.mihomoLogLevelInfo") },
                        { value: "debug", label: t("settings.mihomoLogLevelDebug") },
                      ]}
                    />
                  }
                />
              </SettingGroup>

              <SettingGroup title={t("settings.dnsGroup")}>
                {status?.mihomo && !status.mihomo.config.enabled && (
                  <div className="hint-line" style={{ padding: "8px 16px 0" }}>
                    <InfoIcon width={14} height={14} />
                    <span>{t("settings.dnsNeedMihomoHint")}</span>
                  </div>
                )}
                {dnsActionNotice && (
                  <div
                    className="hint-line"
                    style={{ padding: "8px 16px 0", color: "var(--accent)" }}
                  >
                    <CheckCircleIcon width={14} height={14} />
                    <span>{dnsActionNotice}</span>
                  </div>
                )}
                <SettingRow
                  icon={<GlobeIcon />}
                  iconTone={
                    (status?.mihomo?.config.dns?.scope ?? "off") !== "off"
                      ? "accent"
                      : "neutral"
                  }
                  title={t("settings.dnsScopeTitle")}
                  description={t("settings.dnsScopeDesc")}
                  control={
                    <div className="seg-control">
                      {(
                        [
                          ["off", t("settings.dnsScopeOff")],
                          ["controlled_apps", t("settings.dnsScopeControlled")],
                          ["system_transparent", t("settings.dnsScopeSystem")],
                        ] as [DnsProxyScope, string][]
                      ).map(([val, label]) => (
                        <button
                          key={val}
                          type="button"
                          className={`seg-btn ${
                            (status?.mihomo?.config.dns?.scope ?? "off") === val
                              ? "active"
                              : ""
                          }`}
                          disabled={serviceOffline || !status || mihomoPending}
                          onClick={() => void saveDnsConfigPatch({ scope: val })}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  }
                />
                <SettingRow
                  icon={<CpuIcon />}
                  iconTone={
                    (status?.mihomo?.config.dns?.enhanced_mode ?? "redir_host") === "fake_ip"
                      ? "accent"
                      : "neutral"
                  }
                  title={t("settings.dnsModeTitle")}
                  description={t("settings.dnsModeDesc")}
                  control={
                    <div className="seg-control">
                      {(
                        [
                          ["redir_host", t("settings.dnsModeRedirHost")],
                          ["fake_ip", t("settings.dnsModeFakeIp")],
                        ] as [DnsEnhancedMode, string][]
                      ).map(([val, label]) => (
                        <button
                          key={val}
                          type="button"
                          className={`seg-btn ${
                            (status?.mihomo?.config.dns?.enhanced_mode ?? "redir_host") === val
                              ? "active"
                              : ""
                          }`}
                          disabled={serviceOffline || !status || mihomoPending}
                          onClick={() => void saveDnsConfigPatch({ enhanced_mode: val })}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  }
                />
                <SettingRow
                  icon={<ShieldIcon />}
                  iconTone={
                    (status?.mihomo?.config.dns?.block_dot_853 ?? true) ? "accent" : "neutral"
                  }
                  title={t("settings.dnsBlockDotTitle")}
                  description={t("settings.dnsBlockDotDesc")}
                  control={
                    <ToggleSwitch
                      checked={Boolean(status?.mihomo?.config.dns?.block_dot_853 ?? true)}
                      disabled={serviceOffline || !status || mihomoPending}
                      onChange={(next) => void saveDnsConfigPatch({ block_dot_853: next })}
                      ariaLabel={t("settings.dnsBlockDotAria")}
                    />
                  }
                />
                <SettingRow
                  icon={<RefreshIcon />}
                  iconTone="neutral"
                  title={t("settings.dnsFlushTitle")}
                  description={t("settings.dnsFlushDesc")}
                  control={
                    <button
                      type="button"
                      className="btn is-sm"
                      disabled={serviceOffline || dnsFlushPending}
                      onClick={() => void handleFlushDnsCache()}
                    >
                      <RefreshIcon />
                      <span>{t("settings.dnsFlushBtn")}</span>
                    </button>
                  }
                />
                <SettingRow
                  icon={<EditIcon />}
                  iconTone="neutral"
                  title={t("settings.dnsAdvancedTitle")}
                  description={t("settings.dnsAdvancedDesc")}
                  control={
                    <button
                      type="button"
                      className="btn is-sm"
                      disabled={serviceOffline || !status}
                      onClick={() => {
                        const d = currentDnsConfig();
                        if (!showDnsAdvanced) {
                          setDnsDefaultNsInput(d.default_nameservers.join("\n"));
                          setDnsNsInput(d.nameservers.join("\n"));
                          setDnsFallbackInput(d.fallback.join("\n"));
                          setDnsFakeIpFilterInput(d.fake_ip_filter.join("\n"));
                        }
                        setShowDnsAdvanced((v) => !v);
                      }}
                    >
                      {showDnsAdvanced
                        ? t("settings.dnsAdvancedHide")
                        : t("settings.dnsAdvancedShow")}
                    </button>
                  }
                />
                {showDnsAdvanced && (
                  <div className="dns-advanced-panel">
                    <div className="dns-advanced-grid">
                      <label className="dns-advanced-field">
                        <span className="dns-advanced-label">
                          {t("settings.dnsDefaultNsLabel")}
                        </span>
                        <textarea
                          className="input mono dns-advanced-textarea"
                          value={dnsDefaultNsInput}
                          disabled={serviceOffline || mihomoPending}
                          onChange={(e) => setDnsDefaultNsInput(e.target.value)}
                        />
                      </label>
                      <label className="dns-advanced-field">
                        <span className="dns-advanced-label">{t("settings.dnsNsLabel")}</span>
                        <textarea
                          className="input mono dns-advanced-textarea"
                          value={dnsNsInput}
                          disabled={serviceOffline || mihomoPending}
                          onChange={(e) => setDnsNsInput(e.target.value)}
                        />
                      </label>
                      <label className="dns-advanced-field">
                        <span className="dns-advanced-label">
                          {t("settings.dnsFallbackLabel")}
                        </span>
                        <textarea
                          className="input mono dns-advanced-textarea"
                          value={dnsFallbackInput}
                          disabled={serviceOffline || mihomoPending}
                          onChange={(e) => setDnsFallbackInput(e.target.value)}
                        />
                      </label>
                      <label className="dns-advanced-field">
                        <span className="dns-advanced-label">
                          {t("settings.dnsFakeIpFilterLabel")}
                        </span>
                        <textarea
                          className="input mono dns-advanced-textarea"
                          value={dnsFakeIpFilterInput}
                          disabled={serviceOffline || mihomoPending}
                          onChange={(e) => setDnsFakeIpFilterInput(e.target.value)}
                        />
                      </label>
                    </div>
                    <div className="dns-advanced-actions">
                      <span className="muted mono">
                        {status?.mihomo?.internal_dns_port
                          ? `127.0.0.1:${status.mihomo.internal_dns_port}`
                          : "198.18.0.1/16"}
                      </span>
                      <button
                        type="button"
                        className="btn btn-primary is-sm"
                        disabled={serviceOffline || mihomoPending}
                        onClick={() => void handleSaveDnsLists()}
                      >
                        {t("settings.dnsSaveUpstreamsBtn")}
                      </button>
                    </div>
                  </div>
                )}
              </SettingGroup>

              <SettingGroup title={t("settings.rulesGroup")}>
                {customRulesNotice && (
                  <div
                    className="hint-line"
                    style={{ padding: "8px 16px 0", color: "var(--accent)" }}
                  >
                    <CheckCircleIcon width={14} height={14} />
                    <span>{customRulesNotice}</span>
                  </div>
                )}
                <SettingRow
                  icon={<RulesIcon />}
                  iconTone={customRulesDraft.length > 0 ? "accent" : "neutral"}
                  title={t("settings.rulesCustomTitle")}
                  description={t("settings.rulesCustomDesc")}
                  control={
                    <>
                      {customRulesDirty && (
                        <span className="badge warn">{t("settings.rulesUnsavedHint")}</span>
                      )}
                      <button
                        type="button"
                        className="btn is-primary is-sm"
                        disabled={serviceOffline || mihomoPending}
                        onClick={() => void handleSaveCustomRules()}
                      >
                        {t("settings.rulesSaveBtn")}
                      </button>
                    </>
                  }
                />
                <div className="stage5-rules-panel">
                  <div className="stage5-rule-add-row">
                    <CustomSelect
                      fullWidth
                      value={newCustomRuleType}
                      disabled={serviceOffline || mihomoPending}
                      onChange={setNewCustomRuleType}
                      options={[
                        { value: "DOMAIN-SUFFIX", label: "DOMAIN-SUFFIX" },
                        { value: "DOMAIN", label: "DOMAIN" },
                        { value: "DOMAIN-KEYWORD", label: "DOMAIN-KEYWORD" },
                        { value: "IP-CIDR", label: "IP-CIDR" },
                        { value: "IP-CIDR6", label: "IP-CIDR6" },
                        { value: "GEOSITE", label: "GEOSITE" },
                        { value: "GEOIP", label: "GEOIP" },
                      ]}
                    />
                    <input
                      className="input mono"
                      type="text"
                      value={newCustomRulePayload}
                      disabled={serviceOffline || mihomoPending}
                      placeholder={t("settings.rulesPayloadPlaceholder")}
                      onChange={(e) => setNewCustomRulePayload(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          handleAddCustomRule();
                        }
                      }}
                    />
                    <input
                      className="input mono"
                      type="text"
                      value={newCustomRuleTarget}
                      disabled={serviceOffline || mihomoPending}
                      placeholder={t("settings.rulesTargetPlaceholder")}
                      onChange={(e) => setNewCustomRuleTarget(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          handleAddCustomRule();
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="btn is-sm"
                      disabled={
                        serviceOffline || mihomoPending || !newCustomRulePayload.trim()
                      }
                      onClick={handleAddCustomRule}
                    >
                      <PlusIcon />
                      <span>{t("settings.rulesAddBtn")}</span>
                    </button>
                  </div>
                  {customRulesDraft.length === 0 ? (
                    <div className="muted" style={{ fontSize: 12 }}>
                      {t("settings.rulesEmpty")}
                    </div>
                  ) : (
                    <div className="stage5-rule-list">
                      {customRulesDraft.map((ruleLine, idx) => (
                        <div key={`${ruleLine}-${idx}`} className="stage5-rule-item mono">
                          <span className="selectable">{ruleLine}</span>
                          <button
                            type="button"
                            className="btn is-sm is-ghost"
                            disabled={serviceOffline || mihomoPending}
                            onClick={() => {
                              setCustomRulesNotice(null);
                              setCustomRulesDirty(true);
                              setCustomRulesDraft((prev) =>
                                prev.filter((_, itemIdx) => itemIdx !== idx),
                              );
                            }}
                          >
                            <TrashIcon width={14} height={14} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                <SettingRow
                  icon={<SearchIcon />}
                  iconTone="neutral"
                  title={t("settings.rulesActiveTitle")}
                  description={t("settings.rulesActiveDesc")}
                  control={
                    <>
                      {showActiveRules && (
                        <button
                          type="button"
                          className="btn is-sm"
                          disabled={serviceOffline || activeRulesLoading}
                          onClick={() => void handleRefreshActiveRules()}
                        >
                          <RefreshIcon />
                          <span>{t("settings.rulesActiveRefresh")}</span>
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn is-sm"
                        disabled={serviceOffline}
                        onClick={() => {
                          const next = !showActiveRules;
                          setShowActiveRules(next);
                          if (next) {
                            void handleRefreshActiveRules();
                          }
                        }}
                      >
                        {showActiveRules
                          ? t("settings.rulesActiveHide")
                          : t("settings.rulesActiveShow")}
                      </button>
                    </>
                  }
                />
                {showActiveRules && (() => {
                  const q = activeRulesFilter.trim().toLowerCase();
                  const filteredActiveRules = q
                    ? activeRules.filter(
                        (r) =>
                          r.type.toLowerCase().includes(q) ||
                          r.payload.toLowerCase().includes(q) ||
                          r.proxy.toLowerCase().includes(q),
                      )
                    : activeRules;
                  return (
                    <div className="stage5-rules-panel">
                      <input
                        className="input"
                        type="text"
                        value={activeRulesFilter}
                        placeholder={t("settings.rulesFilterPlaceholder")}
                        onChange={(e) => setActiveRulesFilter(e.target.value)}
                      />
                      {activeRules.length === 0 ? (
                        <div className="muted" style={{ fontSize: 12 }}>
                          {t("settings.rulesActiveEmpty")}
                        </div>
                      ) : filteredActiveRules.length === 0 ? (
                        <div className="muted" style={{ fontSize: 12 }}>
                          {t("settings.rulesFilterEmpty")}
                        </div>
                      ) : (
                        <>
                          <div className="stage5-active-rules-box mono">
                            {filteredActiveRules.slice(0, 300).map((r, i) => (
                              <div key={`${r.type}-${r.payload}-${i}`} className="stage5-active-rule-row">
                                <span className="muted">{r.type}</span>
                                <span className="selectable">{r.payload || "*"}</span>
                                <span>{r.proxy}</span>
                              </div>
                            ))}
                          </div>
                          {filteredActiveRules.length > 300 && (
                            <div className="muted" style={{ fontSize: 12 }}>
                              {t("settings.rulesTruncatedHint", {
                                total: filteredActiveRules.length,
                              })}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  );
                })()}
              </SettingGroup>

              <SettingGroup title={t("settings.geoGroup")}>
                {geoNotice && (
                  <div
                    className="hint-line"
                    style={{ padding: "8px 16px 0", color: "var(--accent)" }}
                  >
                    <CheckCircleIcon width={14} height={14} />
                    <span>{geoNotice}</span>
                  </div>
                )}
                <SettingRow
                  icon={<GlobeIcon />}
                  iconTone={geoUseProxy ? "accent" : "neutral"}
                  title={t("settings.geoUseProxyTitle")}
                  description={t("settings.geoUseProxyDesc")}
                  control={
                    <ToggleSwitch
                      checked={geoUseProxy}
                      disabled={serviceOffline || Boolean(updatingGeoName)}
                      onChange={setGeoUseProxy}
                      ariaLabel={t("settings.geoUseProxyTitle")}
                    />
                  }
                />
                {(geoAssets.length > 0
                  ? geoAssets
                  : [
                      { name: "geoip.metadb", exists: false, size_bytes: 0, modified_ms: null },
                      { name: "geoip.dat", exists: false, size_bytes: 0, modified_ms: null },
                      { name: "geosite.dat", exists: false, size_bytes: 0, modified_ms: null },
                    ]
                ).map((asset) => {
                  const sizeLabel = asset.exists
                    ? `${(asset.size_bytes / (1024 * 1024)).toFixed(2)} MB`
                    : t("settings.geoMissing");
                  const dateLabel =
                    asset.exists && asset.modified_ms
                      ? new Date(asset.modified_ms).toLocaleDateString(locale)
                      : "";
                  const busy = updatingGeoName === asset.name;
                  return (
                    <SettingRow
                      key={asset.name}
                      icon={<FileIcon />}
                      iconTone={asset.exists ? "accent" : "neutral"}
                      title={asset.name}
                      description={
                        dateLabel ? `${sizeLabel} · ${dateLabel}` : sizeLabel
                      }
                      control={
                        <button
                          type="button"
                          className="btn is-sm"
                          disabled={serviceOffline || Boolean(updatingGeoName)}
                          onClick={() => void handleUpdateGeoAsset(asset.name)}
                        >
                          <DownloadIcon />
                          <span>
                            {busy
                              ? t("settings.geoUpdatingBtn")
                              : asset.exists
                                ? t("settings.geoUpdateBtn")
                                : t("settings.geoDownloadBtn")}
                          </span>
                        </button>
                      }
                    />
                  );
                })}
              </SettingGroup>

              <SettingGroup title={t("settings.diagGroup")}>
                <SettingRow
                  icon={<CheckCircleIcon />}
                  iconTone={status?.windivert_loaded ? "accent" : "warn"}
                  title={t("settings.windivertTitle")}
                  description={
                    status?.windivert_error ? (
                      <span className="selectable">{status.windivert_error}</span>
                    ) : (
                      t("settings.windivertDesc")
                    )
                  }
                  control={
                    <span
                      className={`badge ${status?.windivert_loaded ? "ok" : "warn"}`}
                    >
                      {status
                        ? status.windivert_loaded
                          ? t("sidebar.driverLoaded")
                          : t("sidebar.driverUnloaded")
                        : t("common.unknown")}
                    </span>
                  }
                />
                <SettingRow
                  icon={<ShieldIcon />}
                  iconTone={status?.wfp_active ? "accent" : "neutral"}
                  title={t("settings.wfpTitle")}
                  description={t("settings.wfpDesc")}
                  control={
                    <>
                      <span className={`badge ${status?.wfp_active ? "ok" : "neutral"}`}>
                        {status
                          ? t("settings.wfpRulesCount", {
                              count: status.persistent_kill_switch_rules,
                            })
                          : t("settings.wfpOffline")}
                      </span>
                      {(status?.wfp_filters?.length ?? 0) > 0 && (
                        <button
                          type="button"
                          className="btn is-sm"
                          onClick={() => setShowWfpDetails((prev) => !prev)}
                        >
                          {showWfpDetails
                            ? t("settings.wfpHideDetails")
                            : t("settings.wfpShowDetails")}
                        </button>
                      )}
                    </>
                  }
                />
                {showWfpDetails && status?.wfp_filters && status.wfp_filters.length > 0 && (
                  <div className="wfp-filter-list">
                    {status.wfp_filters.map((f) => (
                      <div key={`${f.filter_id}-${f.layer}`} className="wfp-filter-item">
                        <div className="wfp-filter-main">
                          <span className="wfp-filter-name mono" title={f.name}>
                            {f.name || `#${f.filter_id}`}
                          </span>
                          <div className="wfp-filter-meta mono">
                            <span>{f.layer}</span>
                            <span>#{f.filter_id}</span>
                          </div>
                        </div>
                        <div className="wfp-filter-badges">
                          <span
                            className={`badge ${
                              f.action === "block"
                                ? "err"
                                : f.action === "permit"
                                  ? "ok"
                                  : "neutral"
                            }`}
                          >
                            {f.action.toUpperCase()}
                          </span>
                          <span
                            className={`badge ${
                              f.persistent || f.boottime ? "warn" : "info"
                            }`}
                          >
                            {f.persistent || f.boottime
                              ? t("settings.wfpFilterPersistent")
                              : t("settings.wfpFilterDynamic")}
                          </span>
                          {f.legacy && (
                            <span className="badge err">
                              {t("settings.wfpFilterLegacy")}
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
                <SettingRow
                  icon={<CpuIcon />}
                  iconTone="info"
                  title={t("settings.statsTitle")}
                  description={
                    status?.diagnostics
                      ? t("settings.statsDesc", {
                          pids: status.active_tracked_pids,
                          jobs: status.diagnostics.active_jobs,
                          nat: status.diagnostics.nat_entries,
                          proxied: status.diagnostics.total_proxied,
                          blocked: status.diagnostics.total_blocked,
                        })
                      : t("settings.statsOffline")
                  }
                  control={
                    <span className="badge neutral mono selectable">
                      {status?.diagnostics ? `Port ${status.diagnostics.relay_port}` : "-"}
                    </span>
                  }
                />
              </SettingGroup>

              <SettingGroup title={t("settings.versionGroup")}>
                <SettingRow
                  icon={<DownloadIcon />}
                  iconTone={updateInfo?.has_update ? "accent" : "info"}
                  title={
                    <>
                      <span>{t("settings.versionTitle")}</span>
                      {appVersion && (
                        <span className="badge neutral mono">v{appVersion}</span>
                      )}
                      {updateInfo?.has_update && updateInfo.latest_version && (
                        <span className="badge ok mono version-arrow-badge">
                          → v{updateInfo.latest_version}
                        </span>
                      )}
                    </>
                  }
                  description={
                    updateCheckError ? (
                      <span className="text-danger selectable">{updateCheckError}</span>
                    ) : updateChecking ? (
                      t("settings.versionChecking")
                    ) : updateInfo?.has_update && updateInfo.latest_version ? (
                      <>
                        {updateInfo.releases.length > 1
                          ? t("settings.versionNewMulti", {
                              version: updateInfo.latest_version,
                              count: updateInfo.releases.length,
                            })
                          : t("settings.versionNewAvailable", {
                              version: updateInfo.latest_version,
                            })}
                        {updateInfo.used_proxy_name &&
                          t("settings.versionViaProxy", {
                            proxy: updateInfo.used_proxy_name,
                          })}
                      </>
                    ) : updateInfo ? (
                      <>
                        {t("settings.versionUpToDate")}
                        {updateInfo.used_proxy_name &&
                          t("settings.versionViaProxy", {
                            proxy: updateInfo.used_proxy_name,
                          })}
                      </>
                    ) : (
                      t("settings.versionIdle")
                    )
                  }
                  control={
                    <>
                      <button
                        type="button"
                        className="btn is-sm"
                        disabled={updateChecking || updateRunning}
                        onClick={() => void runUpdateCheck(includePrerelease, false)}
                      >
                        <RefreshIcon />
                        <span>
                          {updateChecking
                            ? t("settings.versionCheckingBtn")
                            : t("settings.versionCheckBtn")}
                        </span>
                      </button>
                      {updateInfo?.has_update && (
                        <button
                          type="button"
                          className="btn is-primary is-sm"
                          disabled={updateChecking || updateRunning}
                          onClick={handleOpenUpdateModal}
                        >
                          <DownloadIcon />
                          <span>{t("settings.versionUpdateBtn")}</span>
                        </button>
                      )}
                    </>
                  }
                />
                <SettingRow
                  icon={<CheckCircleIcon />}
                  iconTone={autoCheckUpdate ? "accent" : "neutral"}
                  title={t("settings.autoCheckUpdateTitle")}
                  description={t("settings.autoCheckUpdateDesc")}
                  control={
                    <ToggleSwitch
                      checked={autoCheckUpdate}
                      disabled={updateRunning}
                      onChange={handleToggleAutoCheckUpdate}
                      ariaLabel={t("settings.autoCheckUpdateAria")}
                    />
                  }
                />
                <SettingRow
                  icon={<RefreshIcon />}
                  iconTone={includePrerelease ? "warn" : "neutral"}
                  title={t("settings.prereleaseTitle")}
                  description={t("settings.prereleaseDesc")}
                  control={
                    <ToggleSwitch
                      checked={includePrerelease}
                      disabled={updateChecking || updateRunning}
                      onChange={handleTogglePrerelease}
                      ariaLabel={t("settings.prereleaseAria")}
                    />
                  }
                />
              </SettingGroup>
            </>
          )}
        </div>
      </main>

      {showProcessPicker && (
        <div
          className="modal-backdrop"
          onClick={closeProcessPicker}
          role="dialog"
          aria-modal="true"
          aria-label={t("rules.procPickerTitle")}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h2 className="modal-title">{t("rules.procPickerTitle")}</h2>
                <p className="modal-subtitle">{t("rules.procPickerSubtitle")}</p>
              </div>
              <div className="modal-header-actions">
                <button
                  type="button"
                  className="btn is-sm"
                  disabled={processPickerLoading}
                  onClick={() => void refreshProcessList()}
                >
                  <RefreshIcon />
                  <span>{t("rules.procPickerRefresh")}</span>
                </button>
                <button
                  type="button"
                  className="btn is-sm"
                  onClick={closeProcessPicker}
                >
                  {t("common.close")}
                </button>
              </div>
            </div>

            <div className="modal-toolbar">
              <div className="search-box modal-search-box">
                <span className="search-box-icon">
                  <SearchIcon />
                </span>
                <input
                  className="search-input"
                  type="text"
                  autoFocus
                  value={processSearch}
                  onChange={(e) => setProcessSearch(e.target.value)}
                  placeholder={t("rules.procPickerSearch")}
                />
              </div>
            </div>

            {processPickerError && (
              <div className="inline-hint warn selectable" style={{ margin: "0 18px 10px" }}>
                {processPickerError}
              </div>
            )}

            <div className="process-picker-list">
              {processPickerLoading ? (
                <div className="empty-state">{t("rules.procPickerLoading")}</div>
              ) : filteredProcesses.length === 0 ? (
                <div className="empty-state">{t("rules.procPickerEmpty")}</div>
              ) : (
                filteredProcesses.map((proc) => {
                  const trimmedSearch = processSearch.trim();
                  const isNumericSearch = /^\d+$/.test(trimmedSearch);
                  const matchedPid = isNumericSearch
                    ? proc.pids?.find((id) => String(id).includes(trimmedSearch))
                    : undefined;
                  const displayPid = matchedPid ?? proc.pid;
                  return (
                    <button
                      key={proc.exe_path}
                      type="button"
                      className="process-picker-item"
                      onClick={() => handleSelectProcess(proc)}
                    >
                      <RuleAppIcon
                        matchMode="executable_path"
                        pattern={proc.exe_path}
                        iconTone="info"
                      />
                      <div className="process-picker-main">
                        <div className="process-picker-head">
                          <span className="process-picker-name">{proc.name}</span>
                          <span className="badge neutral mono">PID {displayPid}</span>
                          {proc.instance_count > 1 && (
                            <span className="badge info">
                              {t("rules.procPickerInstances", { count: proc.instance_count })}
                            </span>
                          )}
                        </div>
                        <div className="process-picker-path mono" title={proc.exe_path}>
                          {proc.exe_path}
                        </div>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {showUnlockConfirm && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!unlockPending) setShowUnlockConfirm(false);
          }}
          role="dialog"
          aria-modal="true"
          aria-label={t("settings.unlockConfirmTitle")}
        >
          <div className="modal-card is-compact" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-header-lead">
                <div className="row-icon tone-danger">
                  <AlertIcon />
                </div>
                <h2 className="modal-title">{t("settings.unlockConfirmTitle")}</h2>
              </div>
            </div>

            <div className="modal-body">
              <div>{t("settings.unlockConfirmBody")}</div>
              {status && status.persistent_kill_switch_rules > 0 && (
                <div>
                  <span className="badge warn">
                    {t("settings.wfpRulesCount", {
                      count: status.persistent_kill_switch_rules,
                    })}
                  </span>
                </div>
              )}
              <div className="inline-hint danger">{t("settings.unlockConfirmRisk")}</div>
            </div>

            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                autoFocus
                disabled={unlockPending}
                onClick={() => setShowUnlockConfirm(false)}
              >
                {t("common.cancel")}
              </button>
              <button
                type="button"
                className="btn is-danger"
                disabled={unlockPending}
                onClick={() => void handleConfirmEmergencyUnlock()}
              >
                {unlockPending
                  ? t("settings.unlockingBtn")
                  : t("settings.unlockConfirmBtn")}
              </button>
            </div>
          </div>
        </div>
      )}

      {showUpdateModal && updateInfo?.has_update && updateInfo.latest_version && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!updateRunning) setShowUpdateModal(false);
          }}
          role="dialog"
          aria-modal="true"
          aria-label={t("update.modalTitle", { version: updateInfo.latest_version })}
        >
          <div
            className="modal-card update-modal-card"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div className="modal-header-lead">
                <div className="row-icon tone-accent">
                  <DownloadIcon />
                </div>
                <div>
                  <h2 className="modal-title">
                    {t("update.modalTitle", { version: updateInfo.latest_version })}
                  </h2>
                  <p className="modal-subtitle">
                    {t("update.modalSubtitle", {
                      current: appVersion || updateInfo.current_version,
                      count: updateInfo.releases.length,
                    })}
                  </p>
                </div>
              </div>
              <div className="modal-header-actions">
                <button
                  type="button"
                  className="btn is-sm"
                  disabled={updateRunning}
                  onClick={() => setShowUpdateModal(false)}
                >
                  {t("common.close")}
                </button>
              </div>
            </div>

            <div className="update-changelog-list selectable">
              {updateInfo.releases.map((rel) => {
                const notes = pickReleaseNotes(rel, locale).trim();
                const dateStr = rel.published_at
                  ? rel.published_at.slice(0, 10)
                  : null;
                return (
                  <div key={rel.tag} className="update-release-card">
                    <div className="update-release-header">
                      <div className="update-release-badges">
                        <span className="badge info mono">v{rel.version}</span>
                        {rel.prerelease && (
                          <span className="badge warn">
                            {t("update.prereleaseBadge")}
                          </span>
                        )}
                      </div>
                      {dateStr && (
                        <span className="update-release-date mono">{dateStr}</span>
                      )}
                    </div>
                    {notes ? (
                      <ChangelogMarkdown markdown={notes} />
                    ) : (
                      <div className="muted" style={{ fontSize: 12 }}>
                        {t("update.noNotes")}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {updateRunning && updateProgress && (
              <div className="update-progress-box">
                <div className="update-progress-row">
                  <span className="update-progress-label">
                    {updateProgress.phase === "verifying"
                      ? t("update.phaseVerifying")
                      : updateProgress.phase === "extracting"
                        ? t("update.phaseExtracting")
                        : updateProgress.phase === "launching_updater"
                          ? t("update.phaseLaunching")
                          : t("update.phaseDownloading")}
                  </span>
                  <span className="update-progress-meta mono">
                    {updateProgress.downloaded_bytes > 0
                      ? updateProgress.total_bytes
                        ? `${formatBytesMb(updateProgress.downloaded_bytes)} / ${formatBytesMb(updateProgress.total_bytes)}${
                            updateProgress.percent != null
                              ? ` (${Math.round(updateProgress.percent)}%)`
                              : ""
                          }`
                        : formatBytesMb(updateProgress.downloaded_bytes)
                      : updateProgress.percent != null
                        ? `${Math.round(updateProgress.percent)}%`
                        : ""}
                  </span>
                </div>
                <div
                  className="update-progress-track"
                  role="progressbar"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={
                    updateProgress.phase === "downloading" && updateProgress.percent != null
                      ? Math.round(updateProgress.percent)
                      : undefined
                  }
                >
                  <div
                    className={`update-progress-bar ${
                      updateProgress.phase !== "downloading" ||
                      updateProgress.percent == null
                        ? "is-indeterminate"
                        : ""
                    }`}
                    style={
                      updateProgress.phase === "downloading" &&
                      updateProgress.percent != null
                        ? { width: `${Math.min(100, Math.max(0, updateProgress.percent))}%` }
                        : undefined
                    }
                  />
                </div>
              </div>
            )}

            {updateInstallError && (
              <div
                className="inline-hint danger selectable"
                style={{ margin: "10px 18px 12px" }}
              >
                {updateInstallError}
              </div>
            )}

            <div className="modal-footer update-modal-footer">
              <div className="update-footer-hint">{t("update.serviceHint")}</div>
              <div className="modal-header-actions">
                <button
                  type="button"
                  className="btn"
                  autoFocus
                  disabled={updateRunning}
                  onClick={() => setShowUpdateModal(false)}
                >
                  {t("update.laterBtn")}
                </button>
                <button
                  type="button"
                  className="btn is-primary"
                  disabled={updateRunning}
                  onClick={() => void handleStartUpdateInstall()}
                >
                  <DownloadIcon />
                  <span>
                    {updateRunning
                      ? t("update.updatingBtn")
                      : updateInstallError
                        ? t("update.retryBtn")
                        : t("update.updateAndRestartBtn")}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
      {selectedLogRow && (() => {
        const ev = selectedLogRow.event;
        const decision = resolveDecisionDisplay(ev.decision, t);
        const rawError = ev.error?.trim() ?? "";
        const note = rawError ? formatEventNote(rawError, t) : null;
        return (
          <div
            className="modal-backdrop"
            onClick={() => setSelectedLogRow(null)}
            role="dialog"
            aria-modal="true"
            aria-label={t("conn.detailTitle")}
          >
            <div className="modal-card is-compact" onClick={(e) => e.stopPropagation()}>
              <div className="modal-header">
                <div className="modal-header-lead">
                  <RuleAppIcon
                    matchMode="executable_path"
                    pattern={ev.process_path}
                    iconTone="info"
                  />
                  <div>
                    <h2 className="modal-title">{t("conn.detailTitle")}</h2>
                    <p className="modal-subtitle mono">
                      {ev.process_name} (PID {ev.pid})
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn is-sm"
                  onClick={() => setSelectedLogRow(null)}
                >
                  {t("common.close")}
                </button>
              </div>

              <div className="modal-body conn-detail-body">
                <div className="conn-detail-grid">
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailTime")}</span>
                    <span className="conn-detail-value mono">
                      {new Date(ev.timestamp_ms).toLocaleString(locale, {
                        hourCycle: "h23",
                      })}
                    </span>
                  </div>
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailProto")}</span>
                    <span className="conn-detail-value mono">{ev.protocol.toUpperCase()}</span>
                  </div>
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailProcess")}</span>
                    <span className="conn-detail-value mono">
                      {ev.process_name} (PID {ev.pid})
                    </span>
                  </div>
                  {ev.root_process_name && (
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("conn.detailInherited")}</span>
                      <span className="conn-detail-value mono">{ev.root_process_name}</span>
                    </div>
                  )}
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailPath")}</span>
                    <span className="conn-detail-value mono">{ev.process_path}</span>
                  </div>
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailTarget")}</span>
                    <span className="conn-detail-value mono">
                      {ev.domain_sni
                        ? `${ev.domain_sni}:${ev.dst_port}`
                        : `${ev.dst_ip}:${ev.dst_port}`}
                    </span>
                  </div>
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailIp")}</span>
                    <span className="conn-detail-value mono">
                      {ev.dst_ip}:{ev.dst_port}
                    </span>
                  </div>
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailDecision")}</span>
                    <div className="conn-detail-value">
                      <span
                        className={`badge decision-badge ${decision.badgeClass}`}
                        title={decision.tooltip}
                      >
                        {decision.label}
                      </span>
                      {decision.tooltip && (
                        <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>
                          {decision.tooltip}
                        </div>
                      )}
                    </div>
                  </div>
                  <div className="conn-detail-row">
                    <span className="conn-detail-label">{t("conn.detailRule")}</span>
                    <span className="conn-detail-value">{ev.rule_name ?? "-"}</span>
                  </div>
                  {selectedLogRow.count > 1 && (
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("conn.detailCount")}</span>
                      <span className="conn-detail-value mono">×{selectedLogRow.count}</span>
                    </div>
                  )}
                  {note && (
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("conn.detailNote")}</span>
                      <div className="conn-detail-value">
                        <div
                          className={
                            decision.noteTone === "warn" ? "text-warn" : "text-danger"
                          }
                          title={note !== rawError ? rawError : undefined}
                        >
                          {note}
                        </div>
                        {note !== rawError && (
                          <div
                            className="muted mono"
                            style={{ fontSize: 11, marginTop: 3 }}
                          >
                            {rawError}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
