import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import type {
  EngineStatus,
  Locale,
  WindowsServiceState,
} from "../types";
import {
  AlertIcon,
  CheckCircleIcon,
  CopyIcon,
  InfoIcon,
  RefreshIcon,
  ShieldIcon,
  TrashIcon,
  UploadIcon,
} from "../components/Icons";
import {
  Badge,
  Banner,
  Button,
  EmptyState,
  PageHeader,
  SearchInput,
  SegmentedControl,
  SubTabBar,
  ToggleSwitch,
} from "../components/ui";

export type SystemLogsTab = "antlane" | "mihomo";
type LogLevelFilter = "all" | "error" | "warn" | "info" | "debug";
type LogSource = "service" | "app" | "mihomo";
type ParsedLevel = "error" | "warn" | "info" | "debug";

interface ParsedLogEntry {
  key: string;
  source: LogSource;
  level: ParsedLevel;
  timestampMs: number | null;
  timeDisplay: string;
  message: string;
  raw: string;
  seq: number;
}

interface SystemLogsPageProps {
  activeSubTab: SystemLogsTab;
  onSubTabChange: (tab: SystemLogsTab) => void;
  status: EngineStatus | null;
  serviceOffline: boolean;
  serviceActuallyOffline: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  windowsServiceState: WindowsServiceState | null;
  appVersion: string;
  locale: Locale;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onOpenSettings: () => void;
  onError: (msg: string | null) => void;
  onScrollContainerChange?: (el: HTMLElement | null) => void;
  onDataReadyChange?: (ready: boolean) => void;
}

function stripAnsi(text: string): string {
  return text.replace(/\u001b\[[0-9;]*[a-zA-Z]/g, "");
}

function normalizeLevel(raw: string): ParsedLevel {
  const lower = raw.trim().toLowerCase();
  if (lower === "error" || lower === "err" || lower === "fatal" || lower === "panic") {
    return "error";
  }
  if (lower === "warn" || lower === "warning") {
    return "warn";
  }
  if (lower === "debug" || lower === "trace") {
    return "debug";
  }
  return "info";
}

function formatClock(timestampMs: number | null, locale: Locale): string {
  if (timestampMs === null || Number.isNaN(timestampMs)) return "";
  return new Date(timestampMs).toLocaleTimeString(locale, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function unquoteCoreMsg(rawMsg: string): string {
  const trimmed = rawMsg.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      return JSON.parse(trimmed) as string;
    } catch {
      return trimmed.slice(1, -1).replace(/\\"/g, '"');
    }
  }
  return trimmed;
}

function parseLogLines(
  rawLines: string[],
  source: LogSource,
  locale: Locale,
): ParsedLogEntry[] {
  let prevTimestampMs: number | null = null;
  return rawLines.map((rawOriginal, idx) => {
    const raw = stripAnsi(rawOriginal);
    let timestampMs: number | null = prevTimestampMs;
    let level: ParsedLevel = "info";
    let message = raw;

    if (source === "service" || source === "app") {
      const m = raw.match(
        /^(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2}))\s+(ERROR|WARN|INFO|DEBUG|TRACE)\s+(.*)$/i,
      );
      if (m) {
        const parsedMs = Date.parse(m[1]);
        timestampMs = Number.isNaN(parsedMs) ? prevTimestampMs : parsedMs;
        prevTimestampMs = timestampMs;
        level = normalizeLevel(m[2]);
        message = source === "app" ? m[3].replace(/^\[app\]\s*/i, "") : m[3];
      }
    } else {
      let work = raw;
      if (work.startsWith("[stderr]")) {
        level = "error";
        work = work.slice("[stderr]".length).trim();
        message = work;
      }
      const m = work.match(/^time=(?:"([^"]+)"|(\S+))\s+level=(\w+)\s+msg=(.*)$/i);
      if (m) {
        const timeStr = m[1] ?? m[2] ?? "";
        const parsedMs = Date.parse(timeStr);
        timestampMs = Number.isNaN(parsedMs) ? prevTimestampMs : parsedMs;
        prevTimestampMs = timestampMs;
        level = normalizeLevel(m[3]);
        message = unquoteCoreMsg(m[4]);
      } else {
        const mNoTime = work.match(/^level=(\w+)\s+msg=(.*)$/i);
        if (mNoTime) {
          level = normalizeLevel(mNoTime[1]);
          message = unquoteCoreMsg(mNoTime[2]);
        }
      }
    }

    return {
      key: `${source}-${idx}-${raw.slice(0, 24)}`,
      source,
      level,
      timestampMs,
      timeDisplay: formatClock(timestampMs, locale),
      message,
      raw,
      seq: idx,
    };
  });
}

function sanitizeLogForIssue(text: string): string {
  return stripAnsi(text)
    .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^@\s/]+)@/g, "$1***@")
    .replace(
      /([?&](?:token|key|api_?key|secret|password|passwd|pwd|auth|pass|access_token|sub|uuid|sig|signature)=)[^&\s"']+/gi,
      "$1***",
    )
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, "$1***")
    .replace(
      /((?:password|passwd|secret|token)\s*[:=]\s*"?)([^"\s,&}]+)/gi,
      "$1***",
    )
    .replace(
      /([A-Za-z]:(?:\\\\|\\|\/)Users(?:\\\\|\\|\/))[^\\/\s"']+/gi,
      "$1<user>",
    );
}

function formatServiceModeLabel(
  serviceOffline: boolean,
  windowsServiceState: WindowsServiceState | null,
): string {
  if (serviceOffline) {
    return windowsServiceState && windowsServiceState !== "not_installed"
      ? `Offline (Windows Service: ${windowsServiceState})`
      : "Offline";
  }
  if (windowsServiceState === "running" || windowsServiceState === "start_pending") {
    return "Windows System Service (AntlaneService)";
  }
  return "Temporary Elevated Daemon (antlane-service.exe)";
}

function buildDiagnosticHeader(
  appVersion: string,
  status: EngineStatus | null,
  serviceOffline: boolean,
  windowsServiceState: WindowsServiceState | null,
): string {
  const mihomo = status?.mihomo;
  const lines = [
    "=== Antlane Diagnostic Report ===",
    `Version: v${appVersion || "unknown"}`,
    `Exported (UTC): ${new Date().toISOString()}`,
    `Service Mode: ${formatServiceModeLabel(serviceOffline, windowsServiceState)}`,
    `Engine Enabled: ${status ? String(status.engine_enabled) : "unknown"} | WinDivert: ${
      status ? String(status.windivert_loaded) : "unknown"
    } | WFP Active: ${status ? String(status.wfp_active) : "unknown"}`,
    `Built-in Core: enabled=${mihomo ? String(mihomo.config.enabled) : "unknown"}, running=${
      mihomo ? String(mihomo.running) : "unknown"
    }, version=${mihomo?.version ?? "n/a"}, mode=${mihomo?.config.mode ?? "n/a"}, log_level=${
      mihomo?.config.log_level ?? "info"
    }`,
  ];
  if (status?.windivert_error) {
    lines.push(`WinDivert Error: ${sanitizeLogForIssue(status.windivert_error)}`);
  }
  if (status?.wfp_error) {
    lines.push(`WFP Error: ${sanitizeLogForIssue(status.wfp_error)}`);
  }
  if (mihomo?.last_error) {
    lines.push(`Built-in Core Error: ${sanitizeLogForIssue(mihomo.last_error)}`);
  }
  return lines.join("\n");
}

function formatExportFilename(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `antlane-diagnostic-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(
    d.getDate(),
  )}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}.log`;
}

async function copyTextToClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fallback to execCommand below
    }
  }
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.style.position = "fixed";
  textarea.style.left = "-9999px";
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  const ok = document.execCommand("copy");
  document.body.removeChild(textarea);
  if (!ok) {
    throw new Error("Clipboard copy failed");
  }
}

export function SystemLogsPage({
  activeSubTab,
  onSubTabChange,
  status,
  serviceOffline,
  serviceActuallyOffline,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  windowsServiceState,
  appVersion,
  locale,
  t,
  onOpenSettings,
  onError,
  onScrollContainerChange,
  onDataReadyChange,
}: SystemLogsPageProps) {
  const adminLocked = isStandardUserAdminLocked(
    serviceActuallyOffline,
    isElevated,
  );
  const [serviceLines, setServiceLines] = useState<string[]>([]);
  const [appLines, setAppLines] = useState<string[]>([]);
  const [mihomoLines, setMihomoLines] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [levelFilter, setLevelFilter] = useState<LogLevelFilter>("all");
  const [liveUpdates, setLiveUpdates] = useState(true);
  const [copiedNotice, setCopiedNotice] = useState(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [atTop, setAtTop] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const viewportRef = useRef<HTMLDivElement | null>(null);
  const setViewportEl = useCallback(
    (el: HTMLDivElement | null) => {
      viewportRef.current = el;
      onScrollContainerChange?.(el);
    },
    [onScrollContainerChange],
  );
  const prevSubTabRef = useRef<SystemLogsTab>(activeSubTab);
  const copiedTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const requestEpochRef = useRef(0);
  const inFlightRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const fetchLogs = useCallback(
    async (force = false) => {
      if (!force && inFlightRef.current) return;
      inFlightRef.current = true;
      const epoch = requestEpochRef.current;
      const tab = activeSubTab;
      const canMarkReady = isElevated !== null || serviceActuallyOffline;
      try {
        if (tab === "antlane") {
          const [appResult, svcResult] = await Promise.allSettled([
            api.getAppLogs(1000),
            serviceOffline ? Promise.resolve(null) : api.getServiceLogs(1500),
          ]);
          if (!mountedRef.current || epoch !== requestEpochRef.current) return;
          if (appResult.status === "fulfilled") {
            setAppLines(appResult.value);
          }
          if (svcResult.status === "fulfilled" && svcResult.value !== null) {
            setServiceLines(svcResult.value);
          }
          const appOk = appResult.status === "fulfilled";
          const svcOk =
            serviceOffline ||
            (svcResult.status === "fulfilled" && svcResult.value !== null);
          if (appOk && svcOk && canMarkReady) {
            onDataReadyChange?.(true);
          }
        } else if (!serviceOffline) {
          const mihomoRes = await api.getMihomoLogs(1500);
          if (!mountedRef.current || epoch !== requestEpochRef.current) return;
          setMihomoLines(mihomoRes);
          if (canMarkReady) {
            onDataReadyChange?.(true);
          }
        } else if (canMarkReady) {
          onDataReadyChange?.(true);
        }
      } catch (err) {
        if (!mountedRef.current || epoch !== requestEpochRef.current) return;
        if (!serviceOffline) {
          onError(String(err));
        }
      } finally {
        inFlightRef.current = false;
      }
    },
    [activeSubTab, isElevated, onDataReadyChange, onError, serviceActuallyOffline, serviceOffline],
  );

  useEffect(() => {
    requestEpochRef.current += 1;
    setExportNotice(null);
    onDataReadyChange?.(false);
    if (prevSubTabRef.current !== activeSubTab) {
      prevSubTabRef.current = activeSubTab;
      setAtTop(true);
      if (viewportRef.current) {
        viewportRef.current.scrollTop = 0;
      }
    }
    void fetchLogs(true);
  }, [activeSubTab, fetchLogs, onDataReadyChange]);

  useEffect(() => {
    if (!liveUpdates) return;
    const timer = window.setInterval(() => {
      void fetchLogs(false);
    }, 1500);
    return () => window.clearInterval(timer);
  }, [fetchLogs, liveUpdates]);

  const antlaneEntries = useMemo(() => {
    const svc = parseLogLines(serviceLines, "service", locale);
    const app = parseLogLines(appLines, "app", locale);
    const merged = [...svc, ...app];
    merged.sort((a, b) => {
      if (a.timestampMs !== null && b.timestampMs !== null) {
        if (a.timestampMs !== b.timestampMs) return a.timestampMs - b.timestampMs;
      } else if (a.timestampMs !== null) {
        return -1;
      } else if (b.timestampMs !== null) {
        return 1;
      }
      if (a.source !== b.source) {
        return a.source === "service" ? -1 : 1;
      }
      return a.seq - b.seq;
    });
    return merged;
  }, [appLines, locale, serviceLines]);

  const mihomoEntries = useMemo(
    () => parseLogLines(mihomoLines, "mihomo", locale),
    [locale, mihomoLines],
  );

  const activeEntries = activeSubTab === "antlane" ? antlaneEntries : mihomoEntries;

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return activeEntries.filter((entry) => {
      if (levelFilter !== "all" && entry.level !== levelFilter) {
        return false;
      }
      if (q && !entry.raw.toLowerCase().includes(q) && !entry.message.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [activeEntries, levelFilter, search]);

  const displayEntries = useMemo(
    () => [...filteredEntries].reverse(),
    [filteredEntries],
  );

  useEffect(() => {
    const el = viewportRef.current;
    if (el && el.scrollTop < 48) {
      setAtTop(true);
    }
  }, [displayEntries.length, activeSubTab]);

  const handleScrollViewport = () => {
    const el = viewportRef.current;
    if (!el) return;
    setAtTop(el.scrollTop < 48);
  };

  const jumpToTop = () => {
    const el = viewportRef.current;
    if (!el) return;
    setAtTop(true);
    el.scrollTop = 0;
  };

  const handleManualRefresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await fetchLogs(true);
    } finally {
      if (mountedRef.current) {
        setRefreshing(false);
      }
    }
  };

  const handleCopyForIssue = async () => {
    onError(null);
    try {
      const header = buildDiagnosticHeader(
        appVersion,
        status,
        serviceOffline,
        windowsServiceState,
      );
      const sectionLabel =
        activeSubTab === "antlane"
          ? "=== Antlane Engine & Desktop Logs ==="
          : "=== Built-in Core Logs ===";
      const bodyLines = filteredEntries.map((entry) => {
        const prefix =
          activeSubTab === "antlane"
            ? entry.source === "service"
              ? "[service] "
              : "[desktop] "
            : "";
        return `${prefix}${sanitizeLogForIssue(entry.raw)}`;
      });
      const payload = `${header}\n\n${sectionLabel}\n${
        bodyLines.length > 0 ? bodyLines.join("\n") : "(empty)"
      }\n`;
      await copyTextToClipboard(payload);
      if (!mountedRef.current) return;
      setCopiedNotice(true);
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
      copiedTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) {
          setCopiedNotice(false);
        }
      }, 2000);
    } catch (err) {
      if (mountedRef.current) {
        onError(String(err));
      }
    }
  };

  const handleExportLogs = async () => {
    onError(null);
    setExportNotice(null);
    try {
      const [latestApp, latestSvc, latestMihomo] = await Promise.all([
        api.getAppLogs(1000).catch(() => appLines),
        serviceOffline
          ? Promise.resolve(serviceLines)
          : api.getServiceLogs(1500).catch(() => serviceLines),
        serviceOffline
          ? Promise.resolve(mihomoLines)
          : api.getMihomoLogs(1500).catch(() => mihomoLines),
      ]);

      const header = buildDiagnosticHeader(
        appVersion,
        status,
        serviceOffline,
        windowsServiceState,
      );
      const svcBlock =
        latestSvc.length > 0
          ? latestSvc.map((l) => sanitizeLogForIssue(l)).join("\n")
          : "(empty)";
      const appBlock =
        latestApp.length > 0
          ? latestApp.map((l) => sanitizeLogForIssue(l)).join("\n")
          : "(empty)";
      const mihomoBlock =
        latestMihomo.length > 0
          ? latestMihomo.map((l) => sanitizeLogForIssue(l)).join("\n")
          : "(empty)";

      const bundle = [
        header,
        "",
        "=== Antlane Service Logs ===",
        svcBlock,
        "",
        "=== Antlane Desktop Logs ===",
        appBlock,
        "",
        "=== Built-in Core Logs ===",
        mihomoBlock,
        "",
      ].join("\n");

      const savedPath = await api.exportDiagnosticLogs(bundle, formatExportFilename());
      if (!mountedRef.current) return;
      if (savedPath) {
        setExportNotice(t("logs.exportedNotice", { path: savedPath }));
      }
    } catch (err) {
      if (mountedRef.current) {
        onError(String(err));
      }
    }
  };

  const handleClearView = async () => {
    onError(null);
    setExportNotice(null);
    requestEpochRef.current += 1;
    try {
      if (activeSubTab === "antlane") {
        await api.clearAppLogs();
        if (!mountedRef.current) return;
        setAppLines([]);
        if (!serviceOffline) {
          await api.clearServiceLogs();
          if (!mountedRef.current) return;
          setServiceLines([]);
        }
      } else if (!serviceOffline) {
        await api.clearMihomoLogs();
        if (!mountedRef.current) return;
        setMihomoLines([]);
      }
    } catch (err) {
      if (mountedRef.current) {
        onError(String(err));
      }
    }
  };

  const mihomoLogLevel = status?.mihomo?.config.log_level ?? "info";

  return (
    <>
      <PageHeader
        title={t("logs.title")}
        actions={
          <>
            <Button
              size="sm"
              disabled={refreshing}
              onClick={() => void handleManualRefresh()}
            >
              <RefreshIcon className={refreshing ? "spin" : ""} />
              <span>{t("logs.refreshBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant={copiedNotice ? "primary" : "default"}
              onClick={() => void handleCopyForIssue()}
            >
              {copiedNotice ? <CheckCircleIcon /> : <CopyIcon />}
              <span>{copiedNotice ? t("logs.copiedBtn") : t("logs.copyBtn")}</span>
            </Button>
            <Button size="sm" onClick={() => void handleExportLogs()}>
              <UploadIcon />
              <span>{t("logs.exportBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="warn"
              disabled={activeSubTab === "mihomo" && serviceOffline}
              title={
                activeSubTab === "mihomo"
                  ? getAdminRequiredTooltip(t, adminLocked)
                  : undefined
              }
              onClick={() => void handleClearView()}
            >
              <TrashIcon />
              <span>{t("logs.clearBtn")}</span>
            </Button>
          </>
        }
      />

      <SubTabBar<SystemLogsTab>
        compact
        value={activeSubTab}
        onChange={onSubTabChange}
        tabs={[
          {
            value: "antlane",
            label:
              activeSubTab === "antlane"
                ? `${t("logs.tabAntlane")} (${antlaneEntries.length})`
                : t("logs.tabAntlane"),
          },
          {
            value: "mihomo",
            label:
              activeSubTab === "mihomo"
                ? `${t("logs.tabMihomo")} (${mihomoEntries.length})`
                : t("logs.tabMihomo"),
          },
        ]}
        extra={
          activeSubTab === "mihomo" ? (
            <div className="syslog-subtab-meta">
              <Badge tone="neutral" mono>
                log-level: {mihomoLogLevel}
              </Badge>
              <Button size="sm" onClick={onOpenSettings}>
                <span>{t("logs.openSettingsBtn")}</span>
              </Button>
            </div>
          ) : undefined
        }
      />

      {exportNotice && (
        <Banner
          compact
          tone="accent"
          icon={<CheckCircleIcon width={14} height={14} />}
          description={<span className="selectable">{exportNotice}</span>}
        />
      )}

      {serviceActuallyOffline && (
        <Banner
          compact
          tone="warn"
          icon={<AlertIcon width={14} height={14} />}
          description={t("logs.serviceOfflineHint")}
        />
      )}

      {!serviceActuallyOffline && isElevated === false && (
        <Banner
          compact
          tone="info"
          icon={<ShieldIcon width={14} height={14} />}
          title={t("banner.adminMonitorTitle")}
          description={t("banner.adminMonitorDesc")}
          actions={
            <Button
              variant="primary"
              size="sm"
              disabled={relaunchingAdmin}
              onClick={onRelaunchAsAdmin}
            >
              {relaunchingAdmin
                ? t("banner.relaunchingAdminBtn")
                : t("banner.relaunchAdminBtn")}
            </Button>
          }
        />
      )}

      {activeSubTab === "mihomo" && !serviceOffline && !status?.mihomo?.config.enabled && (
        <Banner
          compact
          tone="warn"
          icon={<InfoIcon width={14} height={14} />}
          description={t("logs.mihomoDisabledHint")}
        />
      )}

      {activeSubTab === "mihomo" &&
        !serviceOffline &&
        status?.mihomo?.config.enabled &&
        mihomoLogLevel === "silent" && (
          <Banner
            compact
            tone="warn"
            icon={<InfoIcon width={14} height={14} />}
            description={t("logs.mihomoSilentHint")}
          />
        )}

      <div className="toolbar">
        <SearchInput
          size="sm"
          value={search}
          onChange={setSearch}
          placeholder={t("logs.searchPlaceholder")}
        />

        <div className="conn-toolbar-right">
          <SegmentedControl<LogLevelFilter>
            tone="surface"
            size="sm"
            value={levelFilter}
            onChange={setLevelFilter}
            ariaLabel={t("logs.filterAria")}
            options={[
              { value: "all", label: t("logs.filterAll") },
              { value: "error", label: t("logs.filterError") },
              { value: "warn", label: t("logs.filterWarn") },
              { value: "info", label: t("logs.filterInfo") },
              { value: "debug", label: t("logs.filterDebug") },
            ]}
          />

          {!atTop && displayEntries.length > 0 && (
            <Button size="sm" onClick={jumpToTop}>
              <span>{t("logs.jumpToLatest")}</span>
            </Button>
          )}

          <div className={`conn-recording-toggle ${liveUpdates ? "is-recording" : ""}`}>
            <span className="conn-recording-dot is-live-accent" />
            <span className="conn-recording-label">
              {liveUpdates ? t("logs.liveOn") : t("logs.livePaused")}
            </span>
            <ToggleSwitch
              size="sm"
              checked={liveUpdates}
              onChange={setLiveUpdates}
              ariaLabel={t("logs.liveAria")}
            />
          </div>
        </div>
      </div>

      <div className="syslog-card">
        <div
          className="syslog-viewport"
          ref={setViewportEl}
          onScroll={handleScrollViewport}
          role="log"
          aria-live="polite"
        >
          {displayEntries.length === 0 ? (
            <EmptyState
              description={
                activeEntries.length === 0
                  ? activeSubTab === "antlane"
                    ? t("logs.emptyAntlane")
                    : t("logs.emptyMihomo")
                  : t("logs.emptyFiltered")
              }
            />
          ) : (
            displayEntries.map((entry) => (
              <div key={entry.key} className={`syslog-row is-level-${entry.level}`}>
                <span className="syslog-time mono">
                  {entry.timeDisplay || "--:--:--"}
                </span>
                {activeSubTab === "antlane" && (
                  <span
                    className={`syslog-source mono ${
                      entry.source === "service" ? "is-svc" : "is-app"
                    }`}
                  >
                    {entry.source === "service"
                      ? t("logs.sourceService")
                      : t("logs.sourceApp")}
                  </span>
                )}
                <span className={`syslog-level mono is-${entry.level}`}>
                  {entry.level.toUpperCase()}
                </span>
                <span className="syslog-msg mono">{entry.message}</span>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="syslog-footer">
        <InfoIcon width={13} height={13} />
        <span>{t("logs.footerHint")}</span>
      </div>
    </>
  );
}
