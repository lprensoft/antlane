import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  TRAFFIC_APP_RULES_SUMMARY_KEY,
  TRAFFIC_DEFAULT_POLICY_KEY,
  TRAFFIC_MIXED_PORT_KEY,
  TRAFFIC_OTHER_DOMAINS_KEY,
  TRAFFIC_RUN_SESSION_KEY,
  TRAFFIC_SYSTEM_UPDATER_KEY,
  TRAFFIC_UNRESOLVED_DOMAIN_KEY,
  TRAFFIC_WSL_PROXY_KEY,
  parseTrafficCustomListenerKey,
  type EngineStatus,
  type Locale,
  type TrafficAppStat,
  type TrafficBucketPoint,
  type TrafficBucketWindow,
  type TrafficDomainStat,
  type TrafficProxyStat,
  type TrafficRange,
  type TrafficRuleStat,
  type TrafficStatsSnapshot,
} from "../types";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  ChevronRightIcon,
  GlobeIcon,
  LayersIcon,
  ServerIcon,
  ShieldIcon,
  TrashIcon,
} from "../components/Icons";
import { CompactProcessIcon } from "../components/RuleAppIcon";
import {
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  HelpTooltip,
  Modal,
  PageHeader,
  SearchInput,
  SegmentedControl,
  type SelectOption,
} from "../components/ui";

import type { TrafficBreakdownTab } from "../relaunchViewState";
import {
  filterAndSortTrafficApps,
  filterAndSortTrafficDomains,
  filterAndSortTrafficProxies,
  filterAndSortTrafficRules,
  getNextTrafficSort,
  isTrafficDomainSentinel,
  normalizeTrafficTabForPrivilege,
  type TrafficRuleChildMode,
  type TrafficSortColumn,
  type TrafficSortDir,
} from "../trafficStatsHelpers";
import { canAddTrafficDomainToSplitLane } from "../exitGuardHelpers";

export type { TrafficBreakdownTab };

type BreakdownTab = TrafficBreakdownTab;
type SortColumn = TrafficSortColumn;
type SortDir = TrafficSortDir;

interface BucketSpec extends TrafficBucketWindow {
  startMs: number;
  endMs: number;
  granularity: "hour" | "day";
}

interface TrafficStatsPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  serviceActuallyOffline: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  range: TrafficRange;
  onRangeChange: (next: TrafficRange) => void;
  activeTab: TrafficBreakdownTab;
  onTabChange: (next: TrafficBreakdownTab) => void;
  onAddDomainToSplitLane?: (ruleId: string, domain: string) => void;
  locale: Locale;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onError: (msg: string | null) => void;
  onDataReadyChange?: (ready: boolean) => void;
}

const POLL_INTERVAL_MS = 3000;

function toHourEpoch(ms: number): number {
  return Math.floor(ms / 3_600_000);
}

function buildBucketSpecs(range: TrafficRange, now: Date): BucketSpec[] {
  const year = now.getFullYear();
  const month = now.getMonth();
  const date = now.getDate();
  const hour = now.getHours();
  const specs: BucketSpec[] = [];

  if (range === "today" || range === "yesterday") {
    const dayOffset = range === "yesterday" ? -1 : 0;
    for (let h = 0; h < 24; h += 1) {
      const start = new Date(year, month, date + dayOffset, h, 0, 0, 0);
      const end = new Date(year, month, date + dayOffset, h + 1, 0, 0, 0);
      const startMs = start.getTime();
      const endMs = end.getTime();
      specs.push({
        start_hour_epoch: toHourEpoch(startMs),
        end_hour_epoch: toHourEpoch(endMs),
        startMs,
        endMs,
        granularity: "hour",
      });
    }
    return specs;
  }

  if (range === "last_24h") {
    const currentHourStart = new Date(year, month, date, hour, 0, 0, 0);
    for (let i = 0; i < 24; i += 1) {
      const startMs = currentHourStart.getTime() + (i - 23) * 3_600_000;
      const endMs = startMs + 3_600_000;
      specs.push({
        start_hour_epoch: toHourEpoch(startMs),
        end_hour_epoch: toHourEpoch(endMs),
        startMs,
        endMs,
        granularity: "hour",
      });
    }
    return specs;
  }

  if (range === "this_month" || range === "last_month") {
    const targetMonth = range === "last_month" ? month - 1 : month;
    const firstDay = new Date(year, targetMonth, 1, 0, 0, 0, 0);
    const daysCount = new Date(
      firstDay.getFullYear(),
      firstDay.getMonth() + 1,
      0,
    ).getDate();
    for (let d = 1; d <= daysCount; d += 1) {
      const start = new Date(firstDay.getFullYear(), firstDay.getMonth(), d, 0, 0, 0, 0);
      const end = new Date(firstDay.getFullYear(), firstDay.getMonth(), d + 1, 0, 0, 0, 0);
      const startMs = start.getTime();
      const endMs = end.getTime();
      specs.push({
        start_hour_epoch: toHourEpoch(startMs),
        end_hour_epoch: toHourEpoch(endMs),
        startMs,
        endMs,
        granularity: "day",
      });
    }
    return specs;
  }

  // last_30d: rolling 30 local calendar days ending today
  for (let i = 0; i < 30; i += 1) {
    const offset = i - 29;
    const start = new Date(year, month, date + offset, 0, 0, 0, 0);
    const end = new Date(year, month, date + offset + 1, 0, 0, 0, 0);
    const startMs = start.getTime();
    const endMs = end.getTime();
    specs.push({
      start_hour_epoch: toHourEpoch(startMs),
      end_hour_epoch: toHourEpoch(endMs),
      startMs,
      endMs,
      granularity: "day",
    });
  }
  return specs;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 100 ? 0 : 1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB`;
  const gb = mb / 1024;
  if (gb < 1024) return `${gb.toFixed(gb >= 100 ? 0 : gb >= 10 ? 1 : 2)} GB`;
  const tb = gb / 1024;
  return `${tb.toFixed(tb >= 100 ? 0 : 2)} TB`;
}

function computeNiceScaleMax(maxTotal: number): number {
  if (maxTotal <= 0) return 1024;
  const padded = maxTotal * 1.08;
  const pow = Math.pow(1024, Math.floor(Math.log(padded) / Math.log(1024)));
  const unit = Math.max(1, pow);
  const ratio = padded / unit;
  const niceSteps = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10, 12, 16, 20, 25, 32, 40, 50, 64, 80, 100, 128, 160, 200, 256, 320, 400, 512, 640, 800, 1024];
  const step = niceSteps.find((s) => s >= ratio) ?? Math.ceil(ratio);
  return step * unit;
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function formatXAxisLabel(
  spec: BucketSpec,
  range: TrafficRange,
  locale: Locale,
): string {
  const d = new Date(spec.startMs);
  if (spec.granularity === "hour") {
    const h = d.getHours();
    if (locale === "zh-CN") return `${h}时`;
    if (locale === "zh-TW") return `${h}時`;
    return `${pad2(h)}:00`;
  }
  const day = d.getDate();
  if (range === "this_month" || range === "last_month") {
    if (locale === "en" || locale === "ru") return String(day);
    return `${day}日`;
  }
  const month = d.getMonth() + 1;
  if (locale === "ru") return `${pad2(day)}.${pad2(month)}`;
  if (locale === "en") return `${month}/${day}`;
  return `${month}月${day}日`;
}

function formatTooltipTitle(spec: BucketSpec, locale: Locale): string {
  const start = new Date(spec.startMs);
  const end = new Date(spec.endMs);
  const m = start.getMonth() + 1;
  const d = start.getDate();

  if (spec.granularity === "hour") {
    const startClock = `${pad2(start.getHours())}:00`;
    const endHour = end.getHours() === 0 && end.getDate() !== start.getDate() ? 24 : end.getHours();
    const endClock = `${pad2(endHour)}:00`;
    if (locale === "en" || locale === "ru") {
      const dayLabel = start.toLocaleDateString(locale, { month: "short", day: "numeric" });
      return `${dayLabel} ${startClock} – ${endClock}`;
    }
    return `${m}月${d}日 ${startClock} – ${endClock}`;
  }

  if (locale === "en" || locale === "ru") {
    return start.toLocaleDateString(locale, { month: "short", day: "numeric" });
  }
  return `${m}月${d}日`;
}

export function TrafficStatsPage({
  status,
  serviceOffline,
  serviceActuallyOffline,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  range,
  onRangeChange,
  activeTab,
  onTabChange,
  onAddDomainToSplitLane,
  locale,
  t,
  onError,
  onDataReadyChange,
}: TrafficStatsPageProps) {
  const adminLocked = isStandardUserAdminLocked(
    serviceActuallyOffline,
    isElevated,
  );
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const [sortCol, setSortCol] = useState<SortColumn>("download");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [searchQuery, setSearchQuery] = useState("");
  const [snapshot, setSnapshot] = useState<TrafficStatsSnapshot | null>(null);
  const [expandedRules, setExpandedRules] = useState<Set<string>>(() => new Set());
  const [ruleChildModes, setRuleChildModes] = useState<
    Record<string, TrafficRuleChildMode>
  >({});
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [showClearModal, setShowClearModal] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [hourTick, setHourTick] = useState(() => toHourEpoch(Date.now()));
  const [chartWidth, setChartWidth] = useState(720);
  const clipUid = useId().replace(/:/g, "");

  const reqSeqRef = useRef(0);
  const inFlightRangeKeyRef = useRef<string | null>(null);
  const fetchErrorActiveRef = useRef(false);
  const chartContainerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = chartContainerRef.current;
    if (!el) return;
    const syncWidth = () => {
      const w = Math.round(el.getBoundingClientRect().width);
      if (w > 0) {
        setChartWidth(Math.max(360, w));
      }
    };
    syncWidth();
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", syncWidth);
      return () => window.removeEventListener("resize", syncWidth);
    }
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.round(entry.contentRect.width);
        if (w > 0) {
          setChartWidth(Math.max(360, w));
        }
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const next = normalizeTrafficTabForPrivilege(activeTab, isElevated);
    if (next !== activeTab) {
      onTabChange(next);
    }
  }, [activeTab, isElevated, onTabChange]);

  useEffect(() => {
    const id = window.setInterval(() => {
      const nextHour = toHourEpoch(Date.now());
      setHourTick((prev) => (prev === nextHour ? prev : nextHour));
    }, 30_000);
    return () => window.clearInterval(id);
  }, []);

  const bucketSpecs = useMemo(
    () => buildBucketSpecs(range, new Date()),
    [range, hourTick],
  );

  const bucketWindows: TrafficBucketWindow[] = useMemo(
    () =>
      bucketSpecs.map((b) => ({
        start_hour_epoch: b.start_hour_epoch,
        end_hour_epoch: b.end_hour_epoch,
      })),
    [bucketSpecs],
  );

  const rangeKey = useMemo(
    () =>
      bucketWindows
        .map((w) => `${w.start_hour_epoch}:${w.end_hour_epoch}`)
        .join(","),
    [bucketWindows],
  );

  const fetchStats = useCallback(
    async (silent = true) => {
      if (serviceOffline) return;
      if (silent && inFlightRangeKeyRef.current === rangeKey) {
        return;
      }
      const seq = ++reqSeqRef.current;
      inFlightRangeKeyRef.current = rangeKey;
      try {
        const res = await api.getTrafficStats(bucketWindows);
        if (seq === reqSeqRef.current) {
          setSnapshot(res);
          if (fetchErrorActiveRef.current) {
            fetchErrorActiveRef.current = false;
            onError(null);
          }
          onDataReadyChange?.(true);
        }
      } catch (e) {
        if (seq === reqSeqRef.current && !silent) {
          fetchErrorActiveRef.current = true;
          onError(String(e));
        }
      } finally {
        if (seq === reqSeqRef.current) {
          inFlightRangeKeyRef.current = null;
        }
      }
    },
    [bucketWindows, onDataReadyChange, onError, rangeKey, serviceOffline],
  );

  useEffect(() => {
    setHoveredIdx(null);
    if (serviceOffline) {
      onDataReadyChange?.(true);
      return;
    }
    onDataReadyChange?.(false);
    fetchStats(false);
    const id = window.setInterval(() => {
      if (!document.hidden) {
        fetchStats(true);
      }
    }, POLL_INTERVAL_MS);
    const onVisibilityChange = () => {
      if (!document.hidden) {
        fetchStats(true);
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [fetchStats, serviceOffline]);

  const rangeOptions: SelectOption<TrafficRange>[] = useMemo(
    () => [
      { value: "today", label: t("traffic.rangeToday") },
      { value: "yesterday", label: t("traffic.rangeYesterday") },
      { value: "last_24h", label: t("traffic.rangeLast24h") },
      { value: "this_month", label: t("traffic.rangeThisMonth") },
      { value: "last_month", label: t("traffic.rangeLastMonth") },
      { value: "last_30d", label: t("traffic.rangeLast30d") },
    ],
    [t],
  );

  const currentRangeLabel = useMemo(
    () => rangeOptions.find((o) => o.value === range)?.label ?? "",
    [range, rangeOptions],
  );

  const ruleMetaById = useMemo(() => {
    const map = new Map<string, { exePath?: string; packageFamily?: string }>();
    for (const r of status?.config.rules ?? []) {
      if (r.match_mode === "executable_path") {
        map.set(r.id, { exePath: r.pattern });
      } else if (r.match_mode === "package_family") {
        map.set(r.id, { packageFamily: r.pattern });
      } else {
        map.set(r.id, {});
      }
    }
    return map;
  }, [status]);

  const customListenerNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of status?.config.custom_listeners ?? []) {
      map.set(item.id.toLowerCase(), item.name);
    }
    return map;
  }, [status?.config.custom_listeners]);

  const resolveRuleLabel = useCallback(
    (rule: TrafficRuleStat): string => {
      if (rule.rule_key === TRAFFIC_MIXED_PORT_KEY) {
        return t("traffic.mixedPortLabel");
      }
      if (rule.rule_key === TRAFFIC_SYSTEM_UPDATER_KEY) {
        return t("traffic.systemUpdaterLabel");
      }
      if (rule.rule_key === TRAFFIC_WSL_PROXY_KEY) {
        return t("traffic.wslProxyLabel");
      }
      const inboundId = parseTrafficCustomListenerKey(rule.rule_key);
      if (inboundId) {
        return (
          customListenerNameById.get(inboundId.toLowerCase()) ||
          rule.rule_name?.trim() ||
          t("traffic.customInboundLabel")
        );
      }
      if (rule.rule_key === TRAFFIC_APP_RULES_SUMMARY_KEY) {
        return t("traffic.appRulesSummaryLabel");
      }
      if (rule.rule_key === TRAFFIC_RUN_SESSION_KEY) {
        return t("traffic.cliRunLabel");
      }
      if (rule.rule_key === TRAFFIC_DEFAULT_POLICY_KEY) {
        return t("traffic.defaultPolicyLabel");
      }
      return rule.rule_name;
    },
    [customListenerNameById, t],
  );

  const resolveAppLabel = useCallback(
    (app: TrafficAppStat): string => {
      if (app.app_key === TRAFFIC_MIXED_PORT_KEY) {
        return t("traffic.mixedPortLabel");
      }
      if (app.app_key === TRAFFIC_WSL_PROXY_KEY) {
        return t("traffic.wslProxyLabel");
      }
      const inboundId = parseTrafficCustomListenerKey(app.app_key);
      if (inboundId) {
        return (
          customListenerNameById.get(inboundId.toLowerCase()) ||
          app.app_name?.trim() ||
          t("traffic.customInboundLabel")
        );
      }
      return app.app_name || app.app_key;
    },
    [customListenerNameById, t],
  );

  const resolveDomainLabel = useCallback(
    (domain: string): string => {
      if (domain === TRAFFIC_OTHER_DOMAINS_KEY) {
        return t("traffic.otherDomainsLabel");
      }
      if (domain === TRAFFIC_UNRESOLVED_DOMAIN_KEY) {
        return t("traffic.unresolvedDomainLabel");
      }
      return domain;
    },
    [t],
  );

  const handleSort = (col: SortColumn) => {
    const next = getNextTrafficSort(sortCol, sortDir, col);
    setSortCol(next.col);
    setSortDir(next.dir);
  };

  const toggleRuleExpand = (ruleKey: string) => {
    setExpandedRules((prev) => {
      const next = new Set(prev);
      if (next.has(ruleKey)) {
        next.delete(ruleKey);
      } else {
        next.add(ruleKey);
      }
      return next;
    });
  };

  const handleClearConfirm = async () => {
    setClearing(true);
    try {
      await api.clearTrafficStats();
      fetchErrorActiveRef.current = false;
      onError(null);
      setShowClearModal(false);
      setExpandedRules(new Set());
      await fetchStats(false);
    } catch (e) {
      fetchErrorActiveRef.current = false;
      onError(String(e));
    } finally {
      setClearing(false);
    }
  };

  const activeSnapshot = useMemo(() => {
    if (!snapshot || snapshot.buckets.length !== bucketSpecs.length) return null;
    if (bucketSpecs.length === 0) return snapshot;
    const firstMatch =
      snapshot.buckets[0]?.start_hour_epoch === bucketSpecs[0].start_hour_epoch;
    const lastMatch =
      snapshot.buckets[snapshot.buckets.length - 1]?.end_hour_epoch ===
      bucketSpecs[bucketSpecs.length - 1].end_hour_epoch;
    return firstMatch && lastMatch ? snapshot : null;
  }, [snapshot, bucketSpecs]);

  const chartBuckets: TrafficBucketPoint[] = useMemo(() => {
    const incoming = activeSnapshot?.buckets ?? [];
    if (incoming.length === bucketSpecs.length) {
      return incoming;
    }
    return bucketSpecs.map((b) => ({
      start_hour_epoch: b.start_hour_epoch,
      end_hour_epoch: b.end_hour_epoch,
      upload_bytes: 0,
      download_bytes: 0,
      connections: 0,
    }));
  }, [activeSnapshot, bucketSpecs]);

  const sortedRules = useMemo(
    () =>
      filterAndSortTrafficRules({
        rules: activeSnapshot?.rules ?? [],
        sortCol,
        sortDir,
        locale,
        searchQuery,
        isElevated,
        resolveRuleLabel,
        resolveAppLabel,
        resolveDomainLabel,
      }),
    [
      activeSnapshot,
      sortCol,
      sortDir,
      locale,
      searchQuery,
      isElevated,
      resolveRuleLabel,
      resolveAppLabel,
      resolveDomainLabel,
    ],
  );

  const sortedDomains: TrafficDomainStat[] = useMemo(
    () =>
      isElevated === false
        ? []
        : filterAndSortTrafficDomains({
            domains: activeSnapshot?.domains ?? [],
            sortCol,
            sortDir,
            locale,
            searchQuery,
            resolveDomainLabel,
          }),
    [activeSnapshot, isElevated, sortCol, sortDir, locale, searchQuery, resolveDomainLabel],
  );

  const sortedProxies = useMemo(
    () =>
      filterAndSortTrafficProxies({
        proxies: activeSnapshot?.proxies ?? [],
        sortCol,
        sortDir,
        locale,
        searchQuery,
      }),
    [activeSnapshot, sortCol, sortDir, locale, searchQuery],
  );

  const sortedApps = useMemo(
    () =>
      filterAndSortTrafficApps({
        apps: activeSnapshot?.apps ?? [],
        sortCol,
        sortDir,
        locale,
        searchQuery,
        resolveAppLabel,
      }),
    [activeSnapshot, sortCol, sortDir, locale, searchQuery, resolveAppLabel],
  );

  // SVG chart geometry
  const svgW = chartWidth;
  const svgH = 196;
  const padL = 62;
  const padR = 22;
  const padT = 12;
  const padB = 26;
  const plotW = svgW - padL - padR;
  const plotH = svgH - padT - padB;
  const baselineY = padT + plotH;

  const maxBucketTotal = useMemo(() => {
    let m = 0;
    for (const b of chartBuckets) {
      const sum = b.upload_bytes + b.download_bytes;
      if (sum > m) m = sum;
    }
    return m;
  }, [chartBuckets]);

  const scaleMax = useMemo(
    () => computeNiceScaleMax(maxBucketTotal),
    [maxBucketTotal],
  );

  const yTicks = useMemo(
    () => [1, 0.75, 0.5, 0.25, 0].map((frac) => ({
      frac,
      y: baselineY - frac * plotH,
      label: formatBytes(scaleMax * frac),
    })),
    [baselineY, plotH, scaleMax],
  );

  const xTickIndices = useMemo(() => {
    const n = bucketSpecs.length;
    if (n === 0) return [];
    if (range === "this_month" || range === "last_month") {
      return [0, 7, 14, 21, 28].filter((idx) => idx < n);
    }
    if (range === "last_30d") {
      return [0, 7, 14, 21, 28].filter((idx) => idx < n);
    }
    return [0, 6, 12, 18, 23].filter((idx) => idx < n);
  }, [bucketSpecs.length, range]);

  const colCount = Math.max(1, chartBuckets.length);
  const slotW = plotW / colCount;
  const barW = Math.max(6, Math.min(18, slotW * 0.54));

  const hoveredSpec =
    hoveredIdx !== null && hoveredIdx >= 0 && hoveredIdx < bucketSpecs.length
      ? bucketSpecs[hoveredIdx]
      : null;
  const hoveredPoint =
    hoveredIdx !== null && hoveredIdx >= 0 && hoveredIdx < chartBuckets.length
      ? chartBuckets[hoveredIdx]
      : null;
  const hoveredAnchorX =
    hoveredIdx !== null ? padL + hoveredIdx * slotW + slotW / 2 : 0;
  const alignTooltipRight = hoveredAnchorX + 190 > svgW;

  const totalUp = activeSnapshot?.total_upload_bytes ?? 0;
  const totalDown = activeSnapshot?.total_download_bytes ?? 0;

  const hasSearchQuery = searchQuery.trim().length > 0;

  const activeRowCount =
    activeTab === "rules"
      ? sortedRules.length
      : activeTab === "domains"
        ? sortedDomains.length
        : activeTab === "proxies"
          ? sortedProxies.length
          : sortedApps.length;

  return (
    <>
      <PageHeader title={t("traffic.title")} />

      {!serviceActuallyOffline && isElevated === false && (
        <Banner
          tone="info"
          compact
          icon={<ShieldIcon />}
          title={t("traffic.userScopedTitle")}
          description={t("traffic.userScopedDesc")}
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

      {/* Top Toolbar */}
      <div className="traffic-toolbar">
        <div className="traffic-toolbar-left">
          <CustomSelect<TrafficRange>
            value={range}
            options={rangeOptions}
            onChange={onRangeChange}
            ariaLabel={t("traffic.rangeAria")}
            size="sm"
          />
        </div>

        <div className="traffic-toolbar-right">
          <span className="traffic-notice-text">{t("traffic.proxyOnlyNotice")}</span>
          <HelpTooltip
            description={t("traffic.proxyOnlyTip")}
            ariaLabel={t("traffic.proxyOnlyNotice")}
          />
          <Button
            variant="warn"
            size="sm"
            iconOnly
            disabled={serviceOffline || isElevated !== true}
            title={getAdminRequiredTooltip(t, adminLocked, {
              actionLabel: t("traffic.clearBtnTitle"),
              fallbackTitle: t("traffic.clearBtnTitle"),
            })}
            aria-label={t("traffic.clearBtnTitle")}
            onClick={() => setShowClearModal(true)}
          >
            <TrashIcon width={14} height={14} />
          </Button>
        </div>
      </div>

      {/* Summary + Stacked Bar Chart Card */}
      <section className="traffic-chart-card">
        <div className="traffic-summary-block">
          <div className="traffic-summary-label">{t("traffic.summaryProxied")}</div>
          <div className="traffic-summary-values mono">
            <span className="traffic-summary-metric">
              <span className="traffic-summary-arrow is-up">↑</span>
              <span>{formatBytes(totalUp)}</span>
            </span>
            <span className="traffic-summary-metric">
              <span className="traffic-summary-arrow is-down">↓</span>
              <span>{formatBytes(totalDown)}</span>
            </span>
          </div>
        </div>

        <div className="traffic-chart-header">
          <span className="traffic-chart-title">{currentRangeLabel}</span>
          <div className="traffic-chart-legend">
            <span className="traffic-legend-item">
              <span className="traffic-legend-dot is-down" />
              <span>{t("traffic.legendDownload")}</span>
            </span>
            <span className="traffic-legend-item">
              <span className="traffic-legend-dot is-up" />
              <span>{t("traffic.legendUpload")}</span>
            </span>
          </div>
        </div>

        <div
          className="traffic-chart-wrap"
          ref={chartContainerRef}
          onMouseLeave={() => setHoveredIdx(null)}
        >
          <svg
            className="traffic-chart-svg"
            viewBox={`0 0 ${svgW} ${svgH}`}
            role="img"
            aria-label={currentRangeLabel}
          >
            <defs>
              {chartBuckets.map((_, idx) => {
                const bx = padL + idx * slotW + (slotW - barW) / 2;
                const d = chartBuckets[idx].download_bytes;
                const u = chartBuckets[idx].upload_bytes;
                const total = d + u;
                const totalH =
                  total > 0 ? Math.max(3, (total / scaleMax) * plotH) : 0;
                const topY = baselineY - totalH;
                return (
                  <clipPath key={`clip-${idx}`} id={`${clipUid}-bar-${idx}`}>
                    <rect
                      x={bx}
                      y={topY}
                      width={barW}
                      height={totalH}
                      rx={3}
                      ry={3}
                    />
                  </clipPath>
                );
              })}
            </defs>

            {/* Horizontal gridlines + Y labels */}
            {yTicks.map((tick) => (
              <g key={`y-${tick.frac}`}>
                <line
                  x1={padL}
                  y1={tick.y}
                  x2={svgW - padR}
                  y2={tick.y}
                  stroke="var(--divider)"
                  strokeDasharray={tick.frac === 0 ? undefined : "3 3"}
                  strokeWidth="1"
                />
                <text
                  x={padL - 8}
                  y={tick.y + 3.5}
                  textAnchor="end"
                  className="traffic-axis-text mono"
                >
                  {tick.label}
                </text>
              </g>
            ))}

            {/* Vertical subtle gridlines at X ticks */}
            {xTickIndices.map((idx) => {
              const cx = padL + idx * slotW + slotW / 2;
              return (
                <g key={`x-${idx}`}>
                  <line
                    x1={cx}
                    y1={padT}
                    x2={cx}
                    y2={baselineY}
                    stroke="var(--divider)"
                    strokeDasharray="3 3"
                    strokeWidth="1"
                  />
                  <text
                    x={cx}
                    y={baselineY + 17}
                    textAnchor="middle"
                    className="traffic-axis-text"
                  >
                    {formatXAxisLabel(bucketSpecs[idx], range, locale)}
                  </text>
                </g>
              );
            })}

            {/* Stacked bars */}
            {chartBuckets.map((point, idx) => {
              const total = point.download_bytes + point.upload_bytes;
              const bx = padL + idx * slotW + (slotW - barW) / 2;
              const isDimmed = hoveredIdx !== null && hoveredIdx !== idx;
              const isHovered = hoveredIdx === idx;

              if (total <= 0) {
                return (
                  <g key={`bar-${idx}`}>
                    {isHovered && (
                      <rect
                        x={padL + idx * slotW}
                        y={padT}
                        width={slotW}
                        height={plotH}
                        fill="var(--table-stripe-bg)"
                        rx={3}
                      />
                    )}
                    <rect
                      x={padL + idx * slotW}
                      y={padT}
                      width={slotW}
                      height={plotH + padB}
                      fill="transparent"
                      onMouseEnter={() => setHoveredIdx(idx)}
                    />
                  </g>
                );
              }

              const totalH = Math.max(3, (total / scaleMax) * plotH);
              const downRatio = point.download_bytes / total;
              let downH = point.download_bytes > 0 ? totalH * downRatio : 0;
              let upH = point.upload_bytes > 0 ? totalH - downH : 0;
              if (point.download_bytes > 0 && downH < 1.5) {
                downH = Math.min(totalH, 1.5);
                upH = Math.max(0, totalH - downH);
              }
              if (point.upload_bytes > 0 && upH < 1.5) {
                upH = Math.min(totalH, 1.5);
                downH = Math.max(0, totalH - upH);
              }

              return (
                <g key={`bar-${idx}`}>
                  {isHovered && (
                    <rect
                      x={padL + idx * slotW}
                      y={padT}
                      width={slotW}
                      height={plotH}
                      fill="var(--table-stripe-bg)"
                      rx={3}
                    />
                  )}
                  <g
                    clipPath={`url(#${clipUid}-bar-${idx})`}
                    style={{
                      opacity: isDimmed ? 0.34 : 1,
                      transition: "opacity 120ms ease",
                    }}
                  >
                    {downH > 0 && (
                      <rect
                        x={bx}
                        y={baselineY - downH}
                        width={barW}
                        height={downH}
                        fill="var(--traffic-down)"
                      />
                    )}
                    {upH > 0 && (
                      <rect
                        x={bx}
                        y={baselineY - downH - upH}
                        width={barW}
                        height={upH}
                        fill="var(--traffic-up)"
                      />
                    )}
                  </g>
                  <rect
                    x={padL + idx * slotW}
                    y={padT}
                    width={slotW}
                    height={plotH + padB}
                    fill="transparent"
                    onMouseEnter={() => setHoveredIdx(idx)}
                  />
                </g>
              );
            })}
          </svg>

          {hoveredIdx !== null && hoveredSpec && hoveredPoint && (
            <div
              className={`traffic-tooltip ${alignTooltipRight ? "align-right" : ""}`}
              style={{
                left: `${(hoveredAnchorX / svgW) * 100}%`,
              }}
              role="status"
            >
              <div className="traffic-tooltip-title">
                {formatTooltipTitle(hoveredSpec, locale)}
              </div>
              <div className="traffic-tooltip-row">
                <span className="traffic-tooltip-label">
                  <span className="traffic-legend-dot is-down" />
                  <span>{t("traffic.legendDownload")}</span>
                </span>
                <span className="traffic-tooltip-val mono">
                  {formatBytes(hoveredPoint.download_bytes)}
                </span>
              </div>
              <div className="traffic-tooltip-row">
                <span className="traffic-tooltip-label">
                  <span className="traffic-legend-dot is-up" />
                  <span>{t("traffic.legendUpload")}</span>
                </span>
                <span className="traffic-tooltip-val mono">
                  {formatBytes(hoveredPoint.upload_bytes)}
                </span>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Bottom Breakdown Table Card */}
      <section className="traffic-table-card">
        <div className="traffic-table-toolbar">
          <div className="traffic-table-tabs">
            <SegmentedControl<BreakdownTab>
              size="sm"
              value={activeTab}
              onChange={onTabChange}
              ariaLabel={t("traffic.tabsAria")}
              options={[
                { value: "rules", label: t("traffic.tabRules") },
                {
                  value: "domains",
                  label: t("traffic.tabDomains"),
                  disabled: isElevated === false,
                  title: adminTip,
                },
                { value: "proxies", label: t("traffic.tabProxies") },
                {
                  value: "apps",
                  label: t("traffic.tabApps"),
                  disabled: isElevated === false,
                  title: adminTip,
                },
              ]}
            />
          </div>

          <div className="traffic-table-search">
            <SearchInput
              size="sm"
              value={searchQuery}
              onChange={setSearchQuery}
              placeholder={t("traffic.searchPlaceholder")}
              ariaLabel={t("traffic.searchAria")}
            />
          </div>
        </div>

        <div className="traffic-table-header">
          <button
            type="button"
            className={`traffic-sort-btn is-name ${sortCol === "name" ? "is-active" : ""}`}
            onClick={() => handleSort("name")}
          >
            <span>{t("traffic.colName")}</span>
            {sortCol === "name" && (
              <span className="traffic-sort-arrow">
                {sortDir === "desc" ? (
                  <ArrowDownIcon width={11} height={11} />
                ) : (
                  <ArrowUpIcon width={11} height={11} />
                )}
              </span>
            )}
          </button>

          <button
            type="button"
            className={`traffic-sort-btn ${sortCol === "upload" ? "is-active" : ""}`}
            onClick={() => handleSort("upload")}
          >
            <span>{t("traffic.colUpload")}</span>
            {sortCol === "upload" && (
              <span className="traffic-sort-arrow">
                {sortDir === "desc" ? (
                  <ArrowDownIcon width={11} height={11} />
                ) : (
                  <ArrowUpIcon width={11} height={11} />
                )}
              </span>
            )}
          </button>

          <button
            type="button"
            className={`traffic-sort-btn ${sortCol === "download" ? "is-active" : ""}`}
            onClick={() => handleSort("download")}
          >
            <span>{t("traffic.colDownload")}</span>
            {sortCol === "download" && (
              <span className="traffic-sort-arrow">
                {sortDir === "desc" ? (
                  <ArrowDownIcon width={11} height={11} />
                ) : (
                  <ArrowUpIcon width={11} height={11} />
                )}
              </span>
            )}
          </button>

          <button
            type="button"
            className={`traffic-sort-btn ${sortCol === "connections" ? "is-active" : ""}`}
            onClick={() => handleSort("connections")}
          >
            <span>{t("traffic.colConnections")}</span>
            {sortCol === "connections" && (
              <span className="traffic-sort-arrow">
                {sortDir === "desc" ? (
                  <ArrowDownIcon width={11} height={11} />
                ) : (
                  <ArrowUpIcon width={11} height={11} />
                )}
              </span>
            )}
          </button>
        </div>

        {activeRowCount === 0 ? (
          <EmptyState
            title={
              hasSearchQuery && !serviceOffline
                ? t("traffic.searchEmptyTitle")
                : t("traffic.emptyTitle")
            }
            description={
              serviceOffline
                ? t("traffic.offlineDesc")
                : hasSearchQuery
                  ? t("traffic.searchEmptyDesc", { query: searchQuery.trim() })
                  : t("traffic.emptyDesc")
            }
          />
        ) : (
          <div className="traffic-table-body" role="list">
            {activeTab === "rules" &&
              sortedRules.map((rule) => {
                const isExpanded = expandedRules.has(rule.rule_key);
                const hasRealApps =
                  rule.apps.length > 0 &&
                  !(
                    rule.rule_key === TRAFFIC_MIXED_PORT_KEY &&
                    rule.apps.length === 1 &&
                    rule.apps[0].app_key === TRAFFIC_MIXED_PORT_KEY
                  );
                const hasDomains = isElevated !== false && rule.domains.length > 0;
                const hasChildren = hasRealApps || hasDomains;
                const defaultChildMode: TrafficRuleChildMode =
                  rule.autoPreferDomains || (!hasRealApps && hasDomains)
                    ? "domains"
                    : "apps";
                const explicitChildMode = ruleChildModes[rule.rule_key];
                let childMode: TrafficRuleChildMode =
                  isElevated === false
                    ? "apps"
                    : (explicitChildMode ?? defaultChildMode);
                if (childMode === "apps" && !hasRealApps && hasDomains) {
                  childMode = "domains";
                } else if (childMode === "domains" && !hasDomains && hasRealApps) {
                  childMode = "apps";
                }
                const meta = ruleMetaById.get(rule.rule_key);
                const iconExePath =
                  meta?.exePath ?? rule.apps[0]?.exe_path ?? undefined;
                const isMixed = rule.rule_key === TRAFFIC_MIXED_PORT_KEY;
                const isUpdater = rule.rule_key === TRAFFIC_SYSTEM_UPDATER_KEY;
                const isWsl = rule.rule_key === TRAFFIC_WSL_PROXY_KEY;
                const isCustomInbound = Boolean(
                  parseTrafficCustomListenerKey(rule.rule_key),
                );
                const isAppRulesSummary =
                  rule.rule_key === TRAFFIC_APP_RULES_SUMMARY_KEY;
                const isCliRun = rule.rule_key === TRAFFIC_RUN_SESSION_KEY;

                return (
                  <div key={rule.rule_key} className="traffic-rule-group">
                    <div
                      role="listitem"
                      tabIndex={hasChildren ? 0 : undefined}
                      aria-expanded={hasChildren ? isExpanded : undefined}
                      className={`traffic-table-row ${hasChildren ? "is-expandable" : ""}`}
                      onClick={() => {
                        if (hasChildren) toggleRuleExpand(rule.rule_key);
                      }}
                      onKeyDown={(e) => {
                        if (hasChildren && (e.key === "Enter" || e.key === " ")) {
                          e.preventDefault();
                          toggleRuleExpand(rule.rule_key);
                        }
                      }}
                    >
                      <div className="traffic-row-name">
                        <span
                          className={`traffic-chevron ${isExpanded ? "is-open" : ""} ${
                            hasChildren ? "" : "is-hidden"
                          }`}
                        >
                          <ChevronRightIcon width={13} height={13} />
                        </span>
                        {isMixed ? (
                          <span className="conn-app-icon is-fallback">
                            <GlobeIcon width={12} height={12} />
                          </span>
                        ) : isUpdater || isCliRun ? (
                          <span className="conn-app-icon is-fallback">
                            <LayersIcon width={12} height={12} />
                          </span>
                        ) : isWsl ? (
                          <span className="conn-app-icon is-fallback">
                            <LayersIcon width={12} height={12} />
                          </span>
                        ) : isCustomInbound ? (
                          <span className="conn-app-icon is-fallback is-inbound">
                            <ServerIcon width={12} height={12} />
                          </span>
                        ) : isAppRulesSummary ? (
                          <span className="conn-app-icon is-fallback">
                            <ShieldIcon width={12} height={12} />
                          </span>
                        ) : (
                          <CompactProcessIcon
                            exePath={iconExePath}
                            packageFamily={meta?.packageFamily}
                          />
                        )}
                        <span className="traffic-row-label" title={resolveRuleLabel(rule)}>
                          {resolveRuleLabel(rule)}
                        </span>
                      </div>
                      <div className="traffic-row-num mono">
                        {formatBytes(rule.upload_bytes)}
                      </div>
                      <div className="traffic-row-num mono">
                        {formatBytes(rule.download_bytes)}
                      </div>
                      <div className="traffic-row-num mono">
                        {rule.connections.toLocaleString(locale)}
                      </div>
                    </div>

                    {isExpanded && hasChildren && (
                      <>
                        {isElevated !== false && (
                          <div className="traffic-child-toolbar">
                            <SegmentedControl<TrafficRuleChildMode>
                              size="sm"
                              value={childMode}
                              onChange={(nextMode) =>
                                setRuleChildModes((prev) => ({
                                  ...prev,
                                  [rule.rule_key]: nextMode,
                                }))
                              }
                              ariaLabel={t("traffic.childViewAria")}
                              options={[
                                {
                                  value: "apps",
                                  label: t("traffic.childViewApps"),
                                  disabled: !hasRealApps,
                                },
                                {
                                  value: "domains",
                                  label: t("traffic.childViewDomains"),
                                  disabled: !hasDomains,
                                },
                              ]}
                            />
                          </div>
                        )}

                        {childMode === "apps" &&
                          rule.apps.map((app) => {
                            const childMixed = app.app_key === TRAFFIC_MIXED_PORT_KEY;
                            const childWsl = app.app_key === TRAFFIC_WSL_PROXY_KEY;
                            const childInbound = Boolean(
                              parseTrafficCustomListenerKey(app.app_key),
                            );
                            return (
                              <div
                                key={`${rule.rule_key}:app:${app.app_key}`}
                                className="traffic-table-row is-child"
                                role="listitem"
                              >
                                <div className="traffic-row-name is-child-indent">
                                  {childMixed || childWsl ? (
                                    <span className="conn-app-icon is-fallback">
                                      <GlobeIcon width={12} height={12} />
                                    </span>
                                  ) : childInbound ? (
                                    <span className="conn-app-icon is-fallback is-inbound">
                                      <ServerIcon width={12} height={12} />
                                    </span>
                                  ) : (
                                    <CompactProcessIcon exePath={app.exe_path} />
                                  )}
                                  <span
                                    className="traffic-row-label"
                                    title={app.exe_path || resolveAppLabel(app)}
                                  >
                                    {resolveAppLabel(app)}
                                  </span>
                                </div>
                                <div className="traffic-row-num mono">
                                  {formatBytes(app.upload_bytes)}
                                </div>
                                <div className="traffic-row-num mono">
                                  {formatBytes(app.download_bytes)}
                                </div>
                                <div className="traffic-row-num mono">
                                  {app.connections.toLocaleString(locale)}
                                </div>
                              </div>
                            );
                          })}

                        {childMode === "domains" &&
                          rule.domains.map((dom) => {
                            const isSentinel = isTrafficDomainSentinel(dom.domain);
                            const domLabel = resolveDomainLabel(dom.domain);
                            const splitLaneTargetRule = onAddDomainToSplitLane
                              ? canAddTrafficDomainToSplitLane({
                                  isElevated,
                                  ruleKey: rule.rule_key,
                                  domain: dom.domain,
                                  rules: status?.config?.rules,
                                })
                              : null;
                            return (
                              <div
                                key={`${rule.rule_key}:domain:${dom.domain}`}
                                className="traffic-table-row is-child"
                                role="listitem"
                              >
                                <div className="traffic-row-name is-child-indent">
                                  <span className="conn-app-icon is-fallback">
                                    <GlobeIcon width={12} height={12} />
                                  </span>
                                  <span
                                    className={`traffic-row-label ${isSentinel ? "is-sentinel" : "mono"}`}
                                    title={domLabel}
                                  >
                                    {domLabel}
                                  </span>
                                  {splitLaneTargetRule && onAddDomainToSplitLane && (
                                    <button
                                      type="button"
                                      className="traffic-domain-split-btn"
                                      title={t("traffic.addToSplitLaneTitle")}
                                      onClick={(ev) => {
                                        ev.stopPropagation();
                                        onAddDomainToSplitLane(
                                          splitLaneTargetRule.id,
                                          dom.domain,
                                        );
                                      }}
                                    >
                                      {t("traffic.addToSplitLane")}
                                    </button>
                                  )}
                                </div>
                                <div className="traffic-row-num mono">
                                  {formatBytes(dom.upload_bytes)}
                                </div>
                                <div className="traffic-row-num mono">
                                  {formatBytes(dom.download_bytes)}
                                </div>
                                <div className="traffic-row-num mono">
                                  {dom.connections.toLocaleString(locale)}
                                </div>
                              </div>
                            );
                          })}
                      </>
                    )}
                  </div>
                );
              })}

            {activeTab === "domains" &&
              sortedDomains.map((dom) => {
                const isSentinel = isTrafficDomainSentinel(dom.domain);
                const domLabel = resolveDomainLabel(dom.domain);
                return (
                  <div
                    key={dom.domain}
                    className="traffic-table-row"
                    role="listitem"
                  >
                    <div className="traffic-row-name">
                      <span className="conn-app-icon is-fallback">
                        <GlobeIcon width={12} height={12} />
                      </span>
                      <span
                        className={`traffic-row-label ${isSentinel ? "is-sentinel" : "mono"}`}
                        title={domLabel}
                      >
                        {domLabel}
                      </span>
                    </div>
                    <div className="traffic-row-num mono">
                      {formatBytes(dom.upload_bytes)}
                    </div>
                    <div className="traffic-row-num mono">
                      {formatBytes(dom.download_bytes)}
                    </div>
                    <div className="traffic-row-num mono">
                      {dom.connections.toLocaleString(locale)}
                    </div>
                  </div>
                );
              })}

            {activeTab === "proxies" &&
              sortedProxies.map((proxy) => (
                <div
                  key={proxy.proxy_name}
                  className="traffic-table-row"
                  role="listitem"
                >
                  <div className="traffic-row-name">
                    <span className="conn-app-icon is-fallback">
                      <ServerIcon width={12} height={12} />
                    </span>
                    <span className="traffic-row-label" title={proxy.proxy_name}>
                      {proxy.proxy_name}
                    </span>
                  </div>
                  <div className="traffic-row-num mono">
                    {formatBytes(proxy.upload_bytes)}
                  </div>
                  <div className="traffic-row-num mono">
                    {formatBytes(proxy.download_bytes)}
                  </div>
                  <div className="traffic-row-num mono">
                    {proxy.connections.toLocaleString(locale)}
                  </div>
                </div>
              ))}

            {activeTab === "apps" &&
              sortedApps.map((app) => {
                const isMixed = app.app_key === TRAFFIC_MIXED_PORT_KEY;
                const isCustomInbound = Boolean(
                  parseTrafficCustomListenerKey(app.app_key),
                );
                return (
                  <div
                    key={app.app_key}
                    className="traffic-table-row"
                    role="listitem"
                  >
                    <div className="traffic-row-name">
                      {isMixed ? (
                        <span className="conn-app-icon is-fallback">
                          <GlobeIcon width={12} height={12} />
                        </span>
                      ) : isCustomInbound ? (
                        <span className="conn-app-icon is-fallback is-inbound">
                          <ServerIcon width={12} height={12} />
                        </span>
                      ) : (
                        <CompactProcessIcon exePath={app.exe_path} />
                      )}
                      <span
                        className="traffic-row-label"
                        title={app.exe_path || resolveAppLabel(app)}
                      >
                        {resolveAppLabel(app)}
                      </span>
                    </div>
                    <div className="traffic-row-num mono">
                      {formatBytes(app.upload_bytes)}
                    </div>
                    <div className="traffic-row-num mono">
                      {formatBytes(app.download_bytes)}
                    </div>
                    <div className="traffic-row-num mono">
                      {app.connections.toLocaleString(locale)}
                    </div>
                  </div>
                );
              })}
          </div>
        )}
      </section>

      {/* Clear Confirmation Modal */}
      <Modal
        open={showClearModal}
        onClose={() => !clearing && setShowClearModal(false)}
        preventClose={clearing}
        size="sm"
        title={t("traffic.clearModalTitle")}
        footer={
          <>
            <Button
              disabled={clearing}
              onClick={() => setShowClearModal(false)}
            >
              {t("traffic.clearModalCancel")}
            </Button>
            <Button
              variant="danger"
              disabled={clearing}
              onClick={handleClearConfirm}
            >
              {clearing
                ? t("traffic.clearingBtn")
                : t("traffic.clearModalConfirm")}
            </Button>
          </>
        }
      >
        <p className="traffic-modal-desc">{t("traffic.clearModalDesc")}</p>
      </Modal>
    </>
  );
}
