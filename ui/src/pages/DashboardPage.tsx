import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import type { SettingsFocusTarget } from "./SettingsPage";
import type { ProtectState } from "../protectState";
import {
  LaneMap,
  type LaneApp,
  type LaneAppDetail,
  type LaneKind,
  type LaneOutput,
} from "../components/LaneMap";
import { RuleAppIcon } from "../components/RuleAppIcon";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  TRAFFIC_DEFAULT_POLICY_KEY,
  TRAFFIC_RUN_SESSION_KEY,
  TRAFFIC_SYSTEM_UPDATER_KEY,
  TRAFFIC_WSL_PROXY_KEY,
  formatCrossProfileTargetDisplay,
  parseCustomProxyMihomoName,
  type AiServiceProbeResult,
  type AppRule,
  type DefaultAppPolicy,
  type DnsProxyScope,
  type EngineStatus,
  type ExitIpInfo,
  type ExitIpNetworkType,
  type LiveAppLane,
  type Locale,
  type MihomoConfig,
  type MihomoMode,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type MihomoProxyGroup,
  type ProxyServerConfig,
} from "../types";
import {
  CheckIcon,
  CopyIcon,
  CpuIcon,
  EyeIcon,
  EyeOffIcon,
  PlayIcon,
  PlusIcon,
  RefreshIcon,
  ShieldIcon,
  StopIcon,
  XIcon,
} from "../components/Icons";
import {
  Badge,
  Banner,
  Button,
  SegmentedControl,
  ToggleSwitch,
} from "../components/ui";
import {
  collectDashboardExitGuardAlerts,
  countryCodeToFlagEmoji,
  getExitGuardPhaseBadgeMeta,
} from "../exitGuardHelpers";

export interface TrafficPoint {
  up: number;
  down: number;
}

interface DashboardPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isStartingService: boolean;
  isElevated?: boolean | null;
  relaunchingAdmin?: boolean;
  onRelaunchAsAdmin?: () => void;
  protectState: ProtectState;
  profiles: MihomoProfile[];
  proxiesSnapshot: MihomoProxiesSnapshot | null;
  trafficHistory: TrafficPoint[];
  mihomoPending: boolean;
  locale: Locale;
  exitIpInfo: ExitIpInfo | null;
  exitIpLoading: boolean;
  exitIpError: string | null;
  aiExitProbes: AiServiceProbeResult[] | null;
  aiProbesLoading: boolean;
  onRefreshExitIp: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onToggleEngine: () => void;
  onStartDaemon: () => void;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => void;
  onSetMihomoMode: (mode: MihomoMode) => void;
  onProbeRuleExit?: (ruleId: string) => Promise<void>;
  onNavigate: (
    page: "proxies" | "rules" | "profiles" | "presets" | "automation" | "settings",
    opts?: {
      openNewRule?: boolean;
      openAddSub?: boolean;
      settingsTarget?: SettingsFocusTarget;
    },
  ) => void;
}

const BUILTIN_VIRTUAL_TYPES = new Set([
  "direct",
  "reject",
  "rejectdrop",
  "pass",
  "compatible",
]);
const BUILTIN_VIRTUAL_NAMES = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "PASS",
  "COMPATIBLE",
  "GLOBAL",
]);

function formatRateParts(bytesPerSec: number): { value: string; unit: string } {
  if (bytesPerSec < 1024) return { value: bytesPerSec.toFixed(1), unit: "B/s" };
  const kb = bytesPerSec / 1024;
  if (kb < 1024) return { value: kb.toFixed(1), unit: "KB/s" };
  const mb = kb / 1024;
  if (mb < 1024) return { value: mb.toFixed(1), unit: "MB/s" };
  return { value: (mb / 1024).toFixed(1), unit: "GB/s" };
}

/**
 * Renders a metric string with numeric runs in the large mono face and the
 * remaining text (units such as "MB", "小时", "h") as smaller muted labels, so
 * values stay typographically consistent across locales.
 */
function MetricValue({ text }: { text: string }) {
  if (text === "-" || !/\d/.test(text)) {
    return (
      <span className="dash-metric-value">
        <span className={text === "-" ? "dash-metric-num" : "dash-metric-text"}>{text}</span>
      </span>
    );
  }
  const parts = text.split(/(\d+(?:[.,]\d+)?)/).filter((p) => p.trim().length > 0);
  return (
    <span className="dash-metric-value">
      {parts.map((part, idx) =>
        /^\d/.test(part) ? (
          <span key={idx} className="dash-metric-num">
            {part}
          </span>
        ) : (
          <span key={idx} className="dash-metric-unit">
            {part.trim()}
          </span>
        ),
      )}
    </span>
  );
}

function RateValue({ direction, bytesPerSec }: { direction: "up" | "down"; bytesPerSec: number }) {
  const { value, unit } = formatRateParts(bytesPerSec);
  return (
    <span className={`dash-rate-item is-${direction}`}>
      <span className="dash-rate-arrow">{direction === "up" ? "↑" : "↓"}</span>
      <span className="dash-rate-num">{value}</span>
      <span className="dash-rate-unit">{unit}</span>
    </span>
  );
}

function formatMemMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function countryCodeToFlag(code?: string | null): string {
  if (!code) return "";
  const upper = code.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(upper)) return "";
  return String.fromCodePoint(
    0x1f1e6 + upper.charCodeAt(0) - 65,
    0x1f1e6 + upper.charCodeAt(1) - 65,
  );
}

function formatExitLocation(
  info: ExitIpInfo,
  locale: Locale,
  unknownFallback: string,
): string {
  const code = info.country_code?.trim().toUpperCase();
  let countryLabel = info.country?.trim() ?? "";
  if (code) {
    try {
      const displayNames = new Intl.DisplayNames([locale], { type: "region" });
      const localized = displayNames.of(code);
      if (localized && localized !== code) {
        countryLabel = localized;
      }
    } catch {
      // ignore Intl errors on unsupported platforms
    }
    if (!countryLabel) {
      countryLabel = code;
    }
  }
  const city = info.city?.trim() ?? "";
  const region = info.region?.trim() ?? "";
  const sub =
    city && city.toLowerCase() !== countryLabel.toLowerCase()
      ? city
      : region && region.toLowerCase() !== countryLabel.toLowerCase()
        ? region
        : "";
  if (countryLabel && sub) {
    return `${countryLabel} · ${sub}`;
  }
  return countryLabel || sub || unknownFallback;
}

function maskIpAddress(ip: string): string {
  const trimmed = ip.trim();
  if (trimmed.includes(".")) {
    const parts = trimmed.split(".");
    if (parts.length === 4) {
      return `${parts[0]}.${parts[1]}.*.*`;
    }
  }
  if (trimmed.includes(":")) {
    const segs = trimmed.split(":");
    if (segs.length >= 2) {
      return `${segs[0] || "0"}:${segs[1] || "0"}:****`;
    }
  }
  return "***.***.***";
}

function formatExitOrg(info: ExitIpInfo): string {
  const orgRaw = info.organization?.trim() || info.isp?.trim() || "";
  if (info.asn && orgRaw) {
    return `AS${info.asn} ${orgRaw}`;
  }
  if (info.asn) {
    return `AS${info.asn}`;
  }
  return orgRaw;
}

const AI_PROBE_SERVICES: ReadonlyArray<{ id: string; label: string }> = [
  { id: "chatgpt", label: "ChatGPT" },
  { id: "claude", label: "Claude" },
  { id: "gemini", label: "Gemini" },
];

function getLocalizedCountryName(code: string | null | undefined, locale: Locale): string {
  if (!code) return "";
  const upper = code.trim().toUpperCase();
  if (!upper) return "";
  try {
    const displayNames = new Intl.DisplayNames([locale], { type: "region" });
    const localized = displayNames.of(upper);
    if (localized && localized !== upper) {
      return `${localized} (${upper})`;
    }
  } catch {
    // ignore Intl errors on unsupported platforms
  }
  return upper;
}

function getRiskBadgeMeta(
  score: number,
  provider: string | null | undefined,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): { toneClass: string; label: string; title?: string } {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const toneClass =
    clamped <= 25 ? "is-low" : clamped <= 60 ? "is-mid" : "is-high";
  const key =
    clamped <= 25
      ? "dash.exitRiskLow"
      : clamped <= 60
        ? "dash.exitRiskMid"
        : "dash.exitRiskHigh";
  return {
    toneClass,
    label: t(key, { score: clamped }),
    title: provider ? t("dash.exitRiskTip", { provider }) : undefined,
  };
}

function getNetworkTypeTag(
  networkType: ExitIpNetworkType | null | undefined,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): { cls: string; label: string } | null {
  switch (networkType) {
    case "residential":
      return { cls: "is-residential", label: t("dash.exitTypeResidential") };
    case "datacenter":
      return { cls: "is-datacenter", label: t("dash.exitTypeDatacenter") };
    case "mobile":
      return { cls: "is-mobile", label: t("dash.exitTypeMobile") };
    default:
      return null;
  }
}

function formatAiProbePill(
  serviceLabel: string,
  probe: AiServiceProbeResult | undefined,
  mainIp: string | null,
  maskExitIp: boolean,
  loading: boolean,
  locale: Locale,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): {
  toneClass: string;
  icon: "check" | "cross" | null;
  badgeText: string;
  title: string;
} {
  if (!probe) {
    if (loading) {
      return {
        toneClass: "is-loading",
        icon: null,
        badgeText: "…",
        title: `${serviceLabel} · ${t("dash.aiProbeChecking")}`,
      };
    }
    return {
      toneClass: "is-err",
      icon: null,
      badgeText: "—",
      title: `${serviceLabel} · ${t("dash.aiProbeError")}`,
    };
  }

  const cc = probe.country_code?.trim().toUpperCase() || "";
  let toneClass = "is-err";
  let icon: "check" | "cross" | null = null;
  let badgeText = "—";
  let statusText = t("dash.aiProbeError");

  if (probe.status === "available") {
    toneClass = "is-ok";
    icon = "check";
    badgeText = cc;
    statusText = probe.region_inferred
      ? t("dash.aiProbeRegionSupported")
      : t("dash.aiProbeAvailable");
  } else if (probe.status === "restricted") {
    toneClass = "is-restricted";
    icon = "cross";
    badgeText = cc;
    statusText = probe.region_inferred
      ? t("dash.aiProbeRegionRestricted")
      : t("dash.aiProbeRestricted");
  } else if (probe.status === "unknown") {
    toneClass = "is-unknown";
    icon = null;
    badgeText = cc ? `? ${cc}` : "?";
    statusText =
      probe.detail === "region_unverified"
        ? t("dash.aiProbeRegionUnverified")
        : t("dash.aiProbeUnknown");
  }

  const lines: string[] = [`${serviceLabel} · ${statusText}`];
  const locText = getLocalizedCountryName(cc, locale);
  const metaParts = [
    locText,
    probe.latency_ms > 0 ? `${probe.latency_ms} ms` : "",
  ].filter(Boolean);
  if (metaParts.length > 0) {
    lines.push(metaParts.join(" · "));
  }
  if (probe.exit_ip) {
    const shownIp = maskExitIp ? maskIpAddress(probe.exit_ip) : probe.exit_ip;
    const isSplit = Boolean(mainIp && probe.exit_ip !== mainIp);
    lines.push(
      isSplit
        ? `IP: ${shownIp} (${t("dash.aiProbeSplitExit")})`
        : `IP: ${shownIp}`,
    );
  }
  if (probe.detail && probe.status === "error") {
    lines.push(probe.detail);
  }

  return {
    toneClass,
    icon,
    badgeText,
    title: lines.join("\n"),
  };
}

export function countRealMihomoNodes(snapshot: MihomoProxiesSnapshot | null): number {
  if (!snapshot) return 0;
  const groupNames = new Set(snapshot.groups.map((g) => g.name));
  return Object.values(snapshot.nodes).filter((n) => {
    if (groupNames.has(n.name)) return false;
    if (BUILTIN_VIRTUAL_NAMES.has(n.name.toUpperCase())) return false;
    if (BUILTIN_VIRTUAL_TYPES.has(n.proxy_type.toLowerCase())) return false;
    return true;
  }).length;
}

export function resolveActiveNodeKey(
  snapshot: MihomoProxiesSnapshot | null,
  mode: MihomoMode,
): string | null {
  if (mode === "direct") {
    return "__direct__";
  }
  if (!snapshot) {
    return null;
  }

  const groupsByName = new Map<string, MihomoProxyGroup>();
  for (const g of snapshot.groups) {
    groupsByName.set(g.name, g);
  }

  let entryGroup: MihomoProxyGroup | undefined;
  if (mode === "global") {
    entryGroup = snapshot.groups.find((g) => g.name.toUpperCase() === "GLOBAL");
  } else {
    const visibleGroups = snapshot.groups.filter(
      (g) => !g.hidden && g.name.toUpperCase() !== "GLOBAL",
    );
    entryGroup =
      visibleGroups.find((g) => {
        const gt = g.group_type.toLowerCase();
        return gt === "selector" || gt === "select";
      }) ?? visibleGroups[0];
  }

  let current = entryGroup?.now?.trim() ?? "";
  if (!current) {
    return null;
  }

  const visited = new Set<string>();
  for (let hop = 0; hop < 8; hop += 1) {
    if (visited.has(current)) break;
    visited.add(current);
    const nextRaw =
      groupsByName.get(current)?.now ?? snapshot.nodes[current]?.now ?? "";
    const next = nextRaw.trim();
    if (!next || next === current) break;
    current = next;
  }

  return current || null;
}

export function resolveActiveNodeName(
  snapshot: MihomoProxiesSnapshot | null,
  mode: MihomoMode,
  customProxies: ProxyServerConfig[] | undefined,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): string | null {
  const key = resolveActiveNodeKey(snapshot, mode);
  if (!key) return null;
  if (key === "__direct__") {
    return t("mihomo.modeDirectShort");
  }
  const customId = parseCustomProxyMihomoName(key);
  if (customId && customProxies) {
    const found = customProxies.find((p) => p.id.toLowerCase() === customId);
    if (found) return found.name;
  }
  return key;
}

function formatUptime(
  startedAtMs: number | undefined,
  nowMs: number,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): string {
  if (!startedAtMs || startedAtMs <= 0) {
    return t("dash.uptimeOffline");
  }
  const totalMinutes = Math.max(0, Math.floor((nowMs - startedAtMs) / 60000));
  const days = Math.floor(totalMinutes / 1440);
  const hours = Math.floor((totalMinutes % 1440) / 60);
  const mins = totalMinutes % 60;
  if (days > 0) {
    return t("dash.uptimeDays", { d: days, h: hours });
  }
  if (hours > 0) {
    return t("dash.uptimeHoursMins", { h: hours, m: mins });
  }
  return t("dash.uptimeMins", { m: mins });
}

function clampVal(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

function buildSmoothTrafficPaths(
  values: number[],
  width: number,
  height: number,
  padTop: number,
  padBottom: number,
  scaleMax: number,
): { line: string; area: string } {
  const n = values.length;
  const baselineY = height - padBottom;
  const plotHeight = Math.max(1, baselineY - padTop);
  if (n === 0) {
    return { line: "", area: "" };
  }
  const coords = values.map((val, idx) => {
    const x = n === 1 ? width : (idx / (n - 1)) * width;
    const ratio = clampVal(val / scaleMax, 0, 1);
    const y = baselineY - ratio * plotHeight;
    return { x, y };
  });

  let line = `M ${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)}`;
  for (let i = 0; i < coords.length - 1; i += 1) {
    const p0 = coords[Math.max(0, i - 1)];
    const p1 = coords[i];
    const p2 = coords[i + 1];
    const p3 = coords[Math.min(coords.length - 1, i + 2)];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = clampVal(p1.y + (p2.y - p0.y) / 6, padTop, baselineY);
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = clampVal(p2.y - (p3.y - p1.y) / 6, padTop, baselineY);
    line += ` C ${cp1x.toFixed(2)} ${cp1y.toFixed(2)}, ${cp2x.toFixed(2)} ${cp2y.toFixed(2)}, ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
  }

  const first = coords[0];
  const last = coords[coords.length - 1];
  const area = `${line} L ${last.x.toFixed(2)} ${baselineY.toFixed(2)} L ${first.x.toFixed(2)} ${baselineY.toFixed(2)} Z`;
  return { line, area };
}

function formatCompactBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

const MASK_EXIT_IP_STORAGE_KEY = "antlane.mask_exit_ip";
const MAX_LANE_APPS = 5;
const LANE_HOLD_MS = 8000;

/**
 * Place active lanes ahead of idle held lanes before applying the display cap,
 * so newly active apps are never evicted into overflow by recently closed ones.
 */
export function orderLanesForDisplay<T extends { idle?: boolean }>(
  lanes: T[],
  maxItems: number,
  requestedPage = 0,
): { visible: T[]; overflow: number; page: number; pages: number } {
  const active: T[] = [];
  const idle: T[] = [];
  for (const lane of lanes) {
    if (lane.idle) {
      idle.push(lane);
    } else {
      active.push(lane);
    }
  }
  if (maxItems < 2) {
    const visible = [...active, ...idle].slice(0, Math.max(0, maxItems));
    return { visible, overflow: Math.max(0, active.length - visible.length), page: 0, pages: 1 };
  }
  if (active.length > maxItems) {
    // Reserve the existing overflow row for navigation without growing the card.
    const size = maxItems - 1;
    const pages = Math.ceil(active.length / size);
    const page = requestedPage >= pages || requestedPage < 0 ? 0 : requestedPage;
    const visible = active.slice(page * size, (page + 1) * size);
    return { visible, overflow: active.length - visible.length, page, pages };
  }
  const remaining = maxItems - active.length;
  const visible =
    remaining > 0 ? [...active, ...idle.slice(0, remaining)] : active;
  return { visible, overflow: 0, page: 0, pages: 1 };
}

export interface LiveLaneConnectionSplit {
  total: number;
  proxied: number;
  direct: number;
  blocked: number;
  unknown: number;
}

export function resolveLiveLaneConnectionSplit(input: {
  lane: LiveAppLane;
  active: boolean;
  target: LaneKind;
  forceBlocked?: boolean;
  forceDirect?: boolean;
  forceProxied?: boolean;
}): LiveLaneConnectionSplit {
  const {
    lane,
    active,
    target,
    forceBlocked = false,
    forceDirect = false,
    forceProxied = false,
  } = input;
  if (!active || lane.active_connections <= 0) {
    return { total: 0, proxied: 0, direct: 0, blocked: 0, unknown: 0 };
  }
  if (forceBlocked) {
    return {
      total: lane.active_connections,
      proxied: 0,
      direct: 0,
      blocked: lane.active_connections,
      unknown: 0,
    };
  }
  if (forceDirect) {
    return {
      total: lane.active_connections,
      proxied: 0,
      direct: lane.active_connections,
      blocked: 0,
      unknown: 0,
    };
  }
  if (forceProxied) {
    return {
      total: lane.active_connections,
      proxied: lane.active_connections,
      direct: 0,
      blocked: 0,
      unknown: 0,
    };
  }
  const hasSplitFields =
    lane.proxied_connections != null ||
    lane.direct_connections != null ||
    lane.blocked_connections != null;
  if (!hasSplitFields) {
    if (target === "block") {
      return {
        total: lane.active_connections,
        proxied: 0,
        direct: 0,
        blocked: lane.active_connections,
        unknown: 0,
      };
    }
    if (target === "direct") {
      return {
        total: lane.active_connections,
        proxied: 0,
        direct: lane.active_connections,
        blocked: 0,
        unknown: 0,
      };
    }
    return {
      total: lane.active_connections,
      proxied: lane.active_connections,
      direct: 0,
      blocked: 0,
      unknown: 0,
    };
  }
  const proxied = Math.max(0, lane.proxied_connections ?? 0);
  const direct = Math.max(0, lane.direct_connections ?? 0);
  const blocked = Math.max(0, lane.blocked_connections ?? 0);
  const known = proxied + direct + blocked;
  const total = Math.max(lane.active_connections, known);
  const unknown = Math.max(0, total - known);
  return { total, proxied, direct, blocked, unknown };
}

export type DirectLaneSubKey =
  | "dash.laneDirectSub"
  | "dash.laneDirectSubDefault"
  | "dash.laneDirectSubDefaultLocalDns"
  | "dash.laneDirectSubAllowLocalDns";

export interface DirectLaneSubInput {
  serviceOffline: boolean;
  engineEnabled: boolean;
  windivertLoaded: boolean;
  mihomoEnabled: boolean;
  defaultPolicyType: DefaultAppPolicy["type"];
  dnsScope?: DnsProxyScope | null;
  dnsFailClosed?: boolean;
  dnsIntercepting: boolean;
}

export function resolveDirectLaneSubKey(
  input: DirectLaneSubInput,
): DirectLaneSubKey {
  if (input.serviceOffline || !input.engineEnabled) {
    return "dash.laneDirectSub";
  }

  const effectiveDnsScope: DnsProxyScope = input.mihomoEnabled
    ? (input.dnsScope ?? "off")
    : "off";
  const systemDnsHandled =
    effectiveDnsScope === "system_transparent" &&
    (input.dnsIntercepting ||
      Boolean(input.windivertLoaded && input.dnsFailClosed));
  const dnsOnDirect = !systemDnsHandled;

  if (input.defaultPolicyType === "direct") {
    return dnsOnDirect
      ? "dash.laneDirectSubDefaultLocalDns"
      : "dash.laneDirectSubDefault";
  }
  return dnsOnDirect
    ? "dash.laneDirectSubAllowLocalDns"
    : "dash.laneDirectSub";
}

function readStoredMaskExitIp(): boolean {
  try {
    return localStorage.getItem(MASK_EXIT_IP_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

export function DashboardPage({
  status,
  serviceOffline,
  adminUnavailable,
  isStartingService,
  isElevated,
  relaunchingAdmin = false,
  onRelaunchAsAdmin,
  protectState,
  profiles,
  proxiesSnapshot,
  trafficHistory,
  mihomoPending,
  locale,
  exitIpInfo,
  exitIpLoading,
  exitIpError,
  aiExitProbes,
  aiProbesLoading,
  onRefreshExitIp,
  t,
  onToggleEngine,
  onStartDaemon,
  onSaveMihomoPatch,
  onSetMihomoMode,
  onProbeRuleExit,
  onNavigate,
}: DashboardPageProps) {
  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [maskExitIp, setMaskExitIp] = useState(readStoredMaskExitIp);
  const [copiedExitIp, setCopiedExitIp] = useState(false);
  const [recheckingGuard, setRecheckingGuard] = useState(false);

  const exitGuardByRuleId = useMemo(() => {
    const map = new Map<string, NonNullable<EngineStatus["exit_guard_statuses"]>[number]>();
    for (const st of status?.exit_guard_statuses ?? []) {
      map.set(st.rule_id, st);
    }
    return map;
  }, [status?.exit_guard_statuses]);

  const exitGuardBannerAlerts = useMemo(
    () =>
      collectDashboardExitGuardAlerts(
        status?.exit_guard_statuses,
        status?.config?.rules,
      ),
    [status?.exit_guard_statuses, status?.config?.rules],
  );
  const [heldLanes, setHeldLanes] = useState<
    Array<{ lane: LiveAppLane; lastSeenAt: number; active: boolean }>
  >([]);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 30000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const engineEnabled = Boolean(status?.config.engine_enabled);
  const windivertLoaded = Boolean(status?.windivert_loaded);
  const mihomo = status?.mihomo;
  const mihomoCfg = mihomo?.config;
  const mihomoHealth = status?.upstream_health?.[BUILTIN_MIHOMO_PROXY_ID];
  const mihomoHealthy = Boolean(
    mihomo?.running && (mihomoHealth ? mihomoHealth.healthy : false),
  );
  const mixedEnabled = Boolean(mihomoCfg?.mixed_port_enabled);
  const mixedAllowLan = Boolean(mihomoCfg?.mixed_allow_lan);
  const mixedPort = mihomoCfg?.mixed_port ?? 7897;
  const mixedToggleLocked = mixedAllowLan && !mixedEnabled && adminUnavailable;
  const mihomoMode: MihomoMode = mihomoCfg?.mode ?? "rule";
  const activeProfileName = mihomo?.active_profile_name ?? null;
  const activeNodeName =
    !serviceOffline && mihomo?.running && activeProfileName
      ? resolveActiveNodeName(proxiesSnapshot, mihomoMode, status?.config.proxies, t)
      : null;
  const activeProfileTitle = activeProfileName
    ? activeNodeName
      ? `${activeProfileName} · ${activeNodeName}`
      : activeProfileName
    : undefined;

  const rulesCount = status?.rules_count ?? status?.config.rules.length ?? 0;
  const enabledRulesCount =
    status?.enabled_rules_count ??
    (status?.config.rules.length
      ? status.config.rules.filter((r) => r.enabled).length
      : rulesCount);
  const activeConnectionsCount =
    !serviceOffline && typeof status?.active_connections === "number"
      ? status.active_connections
      : null;
  const activeAppsCount =
    !serviceOffline && typeof status?.active_apps === "number"
      ? status.active_apps
      : null;
  const externalProxyCount = status?.config.proxies.length ?? 0;
  const hasDefaultCustomProxy = Boolean(
    !mihomoCfg?.enabled &&
      (status?.config.proxies.some((p) => p.id === status.config.default_proxy_id) ||
        externalProxyCount > 0),
  );
  const exitProbeAvailable = Boolean(
    !serviceOffline && (mihomoCfg?.enabled ? mihomo?.running : hasDefaultCustomProxy),
  );
  const exitUnavailableReason = serviceOffline
    ? t("dash.exitIpOffline")
    : mihomoCfg?.enabled
      ? t("dash.exitIpCoreStopped")
      : t("dash.exitIpNoOutbound");

  const handleCopyExitIp = () => {
    if (!exitIpInfo?.ip) return;
    void navigator.clipboard?.writeText(exitIpInfo.ip).then(() => {
      setCopiedExitIp(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedExitIp(false);
        copyTimerRef.current = null;
      }, 1500);
    });
  };

  const driverDegraded = Boolean(
    !serviceOffline && engineEnabled && status && !status.windivert_loaded,
  );

  const activePresetName = status?.active_preset_name?.trim() || "Default";
  const activeDefaultPolicy: DefaultAppPolicy =
    status?.active_default_policy ??
    status?.config.default_app_policy ?? { type: "direct" };
  const defaultPolicyBadge =
    activeDefaultPolicy.type === "proxy"
      ? { tone: "info" as const, label: t("dash.defaultPolicyProxyBadge") }
      : activeDefaultPolicy.type === "block"
        ? { tone: "danger" as const, label: t("dash.defaultPolicyBlockBadge") }
        : { tone: "accent" as const, label: t("dash.defaultPolicyDirectBadge") };

  const mixedLanGuardActive = Boolean(
    !serviceOffline &&
      (mihomo?.lan_guard_active || status?.automation?.lan_guard_active),
  );
  const mixedLanGuardReason =
    mihomo?.lan_guard_reason ?? status?.automation?.lan_guard_reason ?? null;
  const mixedLanGuardReasonText = mixedLanGuardReason
    ? t(
        mixedLanGuardReason === "public_network"
          ? "automation.lanGuardReasonShortPublic"
          : mixedLanGuardReason === "category_unavailable"
            ? "automation.lanGuardReasonShortUnavailable"
            : mixedLanGuardReason === "untrusted_network"
              ? "automation.lanGuardReasonShortUntrusted"
              : "automation.lanGuardReasonShortInitializing",
      )
    : t("automation.lanGuardReasonShortInitializing");
  const mixedRuntimeReported = mihomo?.mixed_port !== undefined;
  const mixedRuntimeActivePort =
    !serviceOffline && mihomo?.running && (mihomo.mixed_port ?? 0) > 0
      ? (mihomo.mixed_port ?? null)
      : null;
  const mixedRuntimeAddr = mixedRuntimeActivePort
    ? mihomo?.mixed_listen_addr?.trim() ||
      `${mixedAllowLan && !mixedLanGuardActive ? "0.0.0.0" : "127.0.0.1"}:${mixedRuntimeActivePort}`
    : null;
  const mixedRuntimeIsLan = Boolean(mixedRuntimeAddr?.startsWith("0.0.0.0:"));
  const mixedExpectedAddr = mixedEnabled
    ? `${mixedAllowLan && !mixedLanGuardActive ? "0.0.0.0" : "127.0.0.1"}:${mixedPort}`
    : null;
  const mixedDrift = Boolean(
    mixedRuntimeActivePort &&
      (!mixedEnabled || mixedRuntimeAddr !== mixedExpectedAddr),
  );
  const mixedNotListening = Boolean(
    !serviceOffline &&
      mihomo?.running &&
      mixedEnabled &&
      mixedRuntimeReported &&
      !mixedRuntimeActivePort,
  );
  const mixedSuffix =
    !serviceOffline &&
    mihomo?.running &&
    mixedEnabled &&
    !mixedNotListening &&
    !mixedDrift
      ? t("dash.heroMixedSuffix", { port: mihomo.mixed_port ?? mixedPort })
      : "";
  const mixedHintText =
    mixedDrift && mixedRuntimeAddr
      ? t("dash.mixedDriftHint", { addr: mixedRuntimeAddr })
      : mixedNotListening
        ? t("dash.mixedNotListeningHint", { port: mixedPort })
        : !mixedEnabled
          ? t(mixedAllowLan ? "dash.mixedOffLanHint" : "dash.mixedOffHint", {
              port: mixedPort,
            })
          : mihomo?.running
            ? mixedAllowLan && mixedLanGuardActive
              ? `${t("dash.mixedOnLanClampedHint", {
                  port: mihomo.mixed_port ?? mixedPort,
                })} (${mixedLanGuardReasonText})`
              : t(mixedAllowLan ? "dash.mixedOnLanHint" : "dash.mixedOnHint", {
                  port: mihomo.mixed_port ?? mixedPort,
                })
            : t(
                mixedAllowLan
                  ? "dash.mixedPendingLanHint"
                  : "dash.mixedPendingHint",
                {
                  port: mixedPort,
                },
              );

  const heroTitle = serviceOffline
    ? t("dash.heroOfflineTitle")
    : driverDegraded
      ? t("dash.heroDriverDegradedTitle")
      : engineEnabled
        ? t("dash.heroActiveTitle")
        : t("dash.heroPausedTitle");

  const upBps = mihomo?.running ? (mihomo.telemetry?.up_bytes_per_sec ?? 0) : 0;
  const downBps = mihomo?.running ? (mihomo.telemetry?.down_bytes_per_sec ?? 0) : 0;

  const chartPaths = useMemo(() => {
    const points =
      trafficHistory.length >= 2
        ? trafficHistory
        : [
            { up: 0, down: 0 },
            { up: 0, down: 0 },
          ];
    let peak = 0;
    for (const p of points) {
      if (p.up > peak) peak = p.up;
      if (p.down > peak) peak = p.down;
    }
    const scaleMax = Math.max(1024, peak * 1.15);
    const W = 160;
    const H = 30;
    const up = buildSmoothTrafficPaths(
      points.map((p) => p.up),
      W,
      H,
      3,
      2,
      scaleMax,
    );
    const down = buildSmoothTrafficPaths(
      points.map((p) => p.down),
      W,
      H,
      3,
      2,
      scaleMax,
    );
    return { up, down };
  }, [trafficHistory]);

  const isStandardUserScope =
    !serviceOffline && (isElevated === false || Boolean(status?.user_scoped));
  const lanesSuppressed =
    serviceOffline ||
    isStandardUserScope ||
    (!engineEnabled && protectState !== "locked" && protectState !== "core_down");

  // Keep recently active lanes visible (as idle) for LANE_HOLD_MS so short-lived
  // connections do not make the lane map jitter on every poll.
  useEffect(() => {
    if (lanesSuppressed) {
      setHeldLanes((prev) => (prev.length === 0 ? prev : []));
      return;
    }

    const incoming = status?.live_apps ?? [];
    const now = Date.now();

    setHeldLanes((prev) => {
      // Follow the service's activity ranking on every poll, including after page changes.
      const next = incoming.map((lane) => ({ lane, lastSeenAt: now, active: true }));
      const liveIds = new Set(incoming.map((lane) => lane.id));
      for (const entry of prev) {
        if (!liveIds.has(entry.lane.id) && now - entry.lastSeenAt < LANE_HOLD_MS) {
          next.push({ ...entry, active: false });
        }
      }

      if (next.length === 0 && prev.length === 0) {
        return prev;
      }
      return next;
    });
  }, [status?.live_apps, lanesSuppressed]);

  useEffect(() => {
    let earliestExpiry = Infinity;
    for (const entry of heldLanes) {
      if (!entry.active) {
        const exp = entry.lastSeenAt + LANE_HOLD_MS;
        if (exp < earliestExpiry) earliestExpiry = exp;
      }
    }
    if (!Number.isFinite(earliestExpiry)) return;
    const delay = Math.max(50, earliestExpiry - Date.now());
    const id = window.setTimeout(() => {
      const tickNow = Date.now();
      setHeldLanes((cur) => {
        const filtered = cur.filter(
          (e) => e.active || tickNow - e.lastSeenAt < LANE_HOLD_MS,
        );
        return filtered.length === cur.length ? cur : filtered;
      });
    }, delay);
    return () => window.clearTimeout(id);
  }, [heldLanes]);

  /* ---------------- Protection state & hero ---------------- */
  const coreDown = protectState === "locked" || protectState === "core_down";
  const heroTitleText = coreDown
    ? t("dash.heroCoreDownTitle")
    : protectState === "ok" && (activeAppsCount ?? 0) > 0
      ? t("dash.heroActiveAppsTitle", { count: activeAppsCount! })
      : heroTitle;
  const heroDescText: string | null =
    protectState === "ok"
      ? null
      : protectState === "locked"
        ? t("dash.heroCoreDownDesc")
        : protectState === "core_down"
          ? t("dash.heroCoreDownNoKsDesc")
          : serviceOffline
            ? t("dash.heroOfflineDesc")
            : driverDegraded
              ? t("dash.heroDriverDegradedDesc", { mixed: mixedSuffix })
              : !engineEnabled
                ? t("dash.heroPausedDesc")
                : null;
  const hubSubText =
    protectState === "ok"
      ? t("dash.hubOk")
      : protectState === "locked"
        ? t("dash.hubLocked")
        : protectState === "core_down"
          ? t("dash.statusCoreDownPill")
          : protectState === "degraded"
            ? t("dash.statusDriverDegradedPill")
            : protectState === "paused"
              ? t("dash.statusPausedPill")
              : protectState === "starting"
                ? t("sidebar.statusStarting")
                : t("dash.statusOfflinePill");

  /* ---------------- Lane map model ---------------- */
  const [lanePage, setLanePage] = useState(0);
  const laneModel = useMemo(() => {
    if (isStandardUserScope) {
      const targets = new Set<LaneKind>();
      if (enabledRulesCount > 0 || (activeAppsCount ?? 0) > 0) {
        targets.add(mihomoMode === "direct" ? "direct" : "proxy");
      }
      if (protectState === "locked") {
        targets.add("block");
      }
      return { visible: [] as LaneApp[], overflow: 0, page: 0, pages: 1, targets };
    }

    const rules = status?.config.rules ?? [];
    const rulesById = new Map<string, AppRule>();
    for (const r of rules) {
      rulesById.set(r.id, r);
    }
    const directBlockedRuleIds = new Set(
      (status?.mihomo?.direct_blocked_rules ?? []).map((item) => item.rule_id),
    );
    const staleRuleIds = new Set(status?.mihomo?.stale_rule_bindings ?? []);
    const proxies = status?.config.proxies ?? [];

    const resolveRuleTarget = (rule: AppRule, lane?: LiveAppLane): LaneKind => {
      if (rule.action.type === "direct") return "direct";
      if (rule.action.type === "block") return "block";
      const builtin = rule.action.proxy_id === BUILTIN_MIHOMO_PROXY_ID;
      // Priority 1: Kill Switch / backend direct-block overrides.
      if (builtin && directBlockedRuleIds.has(rule.id)) return "block";
      if (
        builtin &&
        rule.kill_switch &&
        (coreDown || mihomoMode === "direct" || staleRuleIds.has(rule.id))
      ) {
        return "block";
      }
      // Priority 2: Real outbound kind reported by Mihomo /connections.
      if (lane?.outbound_kind === "block") return "block";
      if (lane?.outbound_kind === "direct") return "direct";
      if (lane?.outbound_kind === "proxy") return "proxy";
      // Priority 3: Fallback to configured mode when live outbound is unknown.
      if (builtin && mihomoMode === "direct") return "direct";
      return "proxy";
    };

    const actionLabel = (kind: LaneKind): string =>
      kind === "proxy"
        ? t("rules.actionProxyShort")
        : kind === "direct"
          ? t("rules.actionDirectShort")
          : t("rules.actionBlockShort");

    const proxyTargetOfRule = (rule: AppRule): string | null => {
      if (rule.action.type !== "proxy") return null;
      const proxyId = rule.action.proxy_id;
      return proxyId === BUILTIN_MIHOMO_PROXY_ID
        ? formatCrossProfileTargetDisplay(rule.mihomo_target, profiles) ||
            rule.mihomo_target?.trim() ||
            t("rules.mihomoTargetAutoShort")
        : (proxies.find((p) => p.id === proxyId)?.name ?? proxyId);
    };

    const specialRuleLabel = (ruleKey: string): string | null => {
      if (ruleKey === TRAFFIC_WSL_PROXY_KEY) return t("dash.wslRowLabel");
      if (ruleKey === TRAFFIC_DEFAULT_POLICY_KEY) return t("dash.laneRuleDefault");
      if (ruleKey === TRAFFIC_RUN_SESSION_KEY) return t("dash.laneRuleCliRun");
      if (ruleKey === TRAFFIC_SYSTEM_UPDATER_KEY) return t("dash.laneRuleSystemUpdater");
      return null;
    };

    // Fallback to raw status.live_apps when heldLanes has not yet populated (e.g., first paint / SSR).
    const sourceEntries: Array<{ lane: LiveAppLane; active: boolean }> = lanesSuppressed
      ? []
      : heldLanes.length > 0
        ? heldLanes.map((e) => ({ lane: e.lane, active: e.active }))
        : (status?.live_apps ?? []).map((lane) => ({ lane, active: true }));

    const all: LaneApp[] = sourceEntries.map(({ lane, active }) => {
      const matchedRule = rulesById.get(lane.rule_key);
      const observed = lane.rule_key === "__observed__";
      const isWsl = lane.rule_key === TRAFFIC_WSL_PROXY_KEY;
      const specialLabel = specialRuleLabel(lane.rule_key);

      let target: LaneKind;
      let killSwitch: boolean;
      let name: string;
      let icon: ReactNode;
      let proxyTargetLabel: string | null;
      let forceBlocked = false;
      let forceDirect = false;
      let forceProxied = false;

      if (matchedRule) {
        const builtin =
          matchedRule.action.type === "proxy" &&
          matchedRule.action.proxy_id === BUILTIN_MIHOMO_PROXY_ID;
        forceDirect = matchedRule.action.type === "direct";
        forceProxied = matchedRule.action.type === "proxy" && !builtin;
        forceBlocked =
          matchedRule.action.type === "block" ||
          (builtin && directBlockedRuleIds.has(matchedRule.id)) ||
          (builtin &&
            matchedRule.kill_switch &&
            (coreDown || mihomoMode === "direct" || staleRuleIds.has(matchedRule.id)));
        target = resolveRuleTarget(matchedRule, lane);
        killSwitch = matchedRule.kill_switch || lane.kill_switch;
        name = matchedRule.name;
        proxyTargetLabel = proxyTargetOfRule(matchedRule);
        icon = (
          <RuleAppIcon
            matchMode={matchedRule.match_mode}
            pattern={matchedRule.pattern}
            iconTone="info"
          />
        );
      } else if (isWsl) {
        target =
          lane.outbound_kind === "block"
            ? "block"
            : lane.outbound_kind === "direct"
              ? "direct"
              : lane.outbound_kind === "proxy"
                ? "proxy"
                : mihomoMode === "direct"
                  ? "direct"
                  : "proxy";
        killSwitch = false;
        name = t("dash.wslRowLabel");
        proxyTargetLabel = t("rules.wslFollowRules");
        icon = (
          <span className="lane-node-glyph">
            <CpuIcon width={15} height={15} />
          </span>
        );
      } else {
        killSwitch = lane.kill_switch;
        forceBlocked = Boolean(coreDown && killSwitch);
        target =
          forceBlocked
            ? "block"
            : lane.outbound_kind === "block"
              ? "block"
              : lane.outbound_kind === "direct"
                ? "direct"
                : lane.outbound_kind === "proxy"
                  ? "proxy"
                  : mihomoMode === "direct"
                    ? "direct"
                    : "proxy";
        name =
          lane.rule_key === TRAFFIC_SYSTEM_UPDATER_KEY
            ? t("dash.laneRuleSystemUpdater")
            : lane.app_name || specialLabel || lane.rule_name;
        proxyTargetLabel =
          formatCrossProfileTargetDisplay(lane.mihomo_target, profiles) ||
          lane.mihomo_target?.trim() ||
          null;
        icon = lane.exe_path ? (
          <RuleAppIcon
            matchMode="executable_path"
            pattern={lane.exe_path}
            iconTone="info"
          />
        ) : (
          <span className="lane-node-glyph">
            <CpuIcon width={15} height={15} />
          </span>
        );
      }

      const split = resolveLiveLaneConnectionSplit({
        lane,
        active,
        target,
        forceBlocked,
        forceDirect,
        forceProxied,
      });

      const pending =
        observed && lane.outbound_kind === "unknown" && (!active || split.unknown === split.total);
      const activeTargets: LaneKind[] = [];
      if (active) {
        if (split.proxied > 0) activeTargets.push("proxy");
        if (split.direct > 0) activeTargets.push("direct");
        if (split.blocked > 0) activeTargets.push("block");
      }
      if (!pending && activeTargets.length === 0) {
        activeTargets.push(target);
      }

      let sub: string;
      let subContent: ReactNode | undefined;
      if (!active) {
        sub = t("dash.laneIdleSub");
      } else if (pending) {
        sub = `${t("dash.lanePending")} · ${t("dash.laneActiveConns", { count: split.total })}`;
      } else if (split.proxied > 0 || split.direct > 0) {
        const trailingLabel =
          split.proxied > 0
            ? lane.outbound || proxyTargetLabel || t("dash.laneProxy")
            : t("dash.laneDirect");
        const countParts: string[] = [];
        if (split.proxied > 0) {
          countParts.push(`${t("dash.laneProxy")} ${split.proxied}`);
        }
        if (split.direct > 0) {
          countParts.push(`${t("dash.laneDirect")} ${split.direct}`);
        }
        sub = [...countParts, trailingLabel].filter(Boolean).join(" · ");
        subContent = (
          <span className="lane-sub-inline">
            <span className="lane-sub-counts">
              {split.proxied > 0 && (
                <span className="lane-sub-count is-proxy">
                  <span className="lane-sub-dot is-proxy" aria-hidden="true" />
                  <span className="mono">{split.proxied}</span>
                </span>
              )}
              {split.direct > 0 && (
                <span className="lane-sub-count is-direct">
                  <span className="lane-sub-dot is-direct" aria-hidden="true" />
                  <span className="mono">{split.direct}</span>
                </span>
              )}
            </span>
            {trailingLabel && (
              <>
                <span className="lane-sub-sep" aria-hidden="true">·</span>
                <span className="lane-sub-target">{trailingLabel}</span>
              </>
            )}
          </span>
        );
      } else if (split.blocked > 0 && split.unknown === 0) {
        sub = [
          t("dash.laneActiveConns", { count: split.total }),
          t("dash.laneBlock"),
        ].join(" · ");
      } else {
        sub = [
          t("dash.laneActiveConns", { count: split.total }),
          lane.outbound || proxyTargetLabel,
        ]
          .filter(Boolean)
          .join(" · ");
      }

      const configuredKind: LaneKind = matchedRule
        ? matchedRule.action.type === "proxy"
          ? "proxy"
          : matchedRule.action.type
        : "proxy";

      const details: LaneAppDetail[] = [];
      if (observed) {
        details.push({ label: t("dash.laneDetailRule"), value: t("dash.laneObserved") });
      } else {
        details.push({
          label: t("rules.colAction"),
          value:
            target === configuredKind
              ? actionLabel(configuredKind)
              : `${actionLabel(configuredKind)} → ${actionLabel(target)}`,
          tone: "lane",
        });
      }
      if (!matchedRule && (specialLabel || lane.rule_name)) {
        details.push({
          label: t("dash.laneDetailRule"),
          value: specialLabel || lane.rule_name,
        });
      }
      if (lane.outbound || proxyTargetLabel) {
        details.push({
          label: t("rules.colProxy"),
          value: lane.outbound || proxyTargetLabel!,
        });
      }
      if (!active || split.total === 0) {
        details.push({
          label: t("dash.laneDetailConns"),
          value: "0",
          tone: "muted",
        });
      } else {
        details.push({
          label: t("dash.laneDetailConns"),
          wrap: true,
          value: (
            <span className="lane-card-split">
              {split.proxied > 0 && (
                <span className="lane-card-split-item is-proxy">
                  <span className="lane-sub-dot is-proxy" aria-hidden="true" />
                  <span>{`${t("dash.laneProxy")} ${split.proxied}`}</span>
                </span>
              )}
              {split.direct > 0 && (
                <span className="lane-card-split-item is-direct">
                  <span className="lane-sub-dot is-direct" aria-hidden="true" />
                  <span>{`${t("dash.laneDirect")} ${split.direct}`}</span>
                </span>
              )}
              {split.blocked > 0 && (
                <span className="lane-card-split-item is-block">
                  <span className="lane-sub-dot is-block" aria-hidden="true" />
                  <span>{`${t("dash.laneBlock")} ${split.blocked}`}</span>
                </span>
              )}
              {split.unknown > 0 && (
                <span className="lane-card-split-item is-unknown">
                  <span>{`${t(observed ? "dash.lanePending" : "common.unknown")} ${split.unknown}`}</span>
                </span>
              )}
            </span>
          ),
        });
      }
      if (!observed) {
        details.push({
          label: t("dash.laneDetailTraffic"),
          value: `↑ ${formatCompactBytes(lane.upload_bytes)} · ↓ ${formatCompactBytes(lane.download_bytes)}`,
        });
      }
      const egStatus = exitGuardByRuleId.get(lane.rule_key);
      if (egStatus?.last_probe?.ip) {
        const flag = countryCodeToFlagEmoji(egStatus.last_probe.country_code);
        const cc = egStatus.last_probe.country_code?.toUpperCase() || "";
        const ipText = maskExitIp
          ? maskIpAddress(egStatus.last_probe.ip)
          : egStatus.last_probe.ip;
        details.push({
          label: t("exitGuard.liveLaneExitLabel"),
          value: [flag, cc, ipText].filter(Boolean).join(" "),
        });
      }
      if (egStatus && egStatus.phase !== "idle") {
        const meta = getExitGuardPhaseBadgeMeta(egStatus.phase);
        const phaseText = t(meta.labelKey as TranslationKey);
        details.push({
          label: t("exitGuard.liveLaneGuardLabel"),
          value: egStatus.reason ? `${phaseText} · ${egStatus.reason}` : phaseText,
        });
      }
      if (matchedRule) {
        details.push({
          label: t("rules.colType"),
          value: matchedRule.include_children
            ? t("rules.withChildren")
            : t("rules.selfOnly"),
        });
        details.push({
          label: t("rules.colKillSwitch"),
          value: killSwitch
            ? t("rules.summaryStateEnabled")
            : t("rules.summaryStateDisabled"),
          tone: killSwitch ? "accent" : "muted",
        });
      }

      return {
        id: lane.id,
        name,
        sub,
        subContent,
        target,
        activeTargets,
        pending,
        readOnly: observed,
        killSwitch,
        details,
        icon,
        idle: !active,
      };
    });

    // When the core is down and no active blocked lane is reported yet, keep
    // enabled Kill Switch rules visible on the block lane (without duplicating
    // any rule already represented in `all`).
    const representedRuleIds = new Set(sourceEntries.map((e) => e.lane.rule_key));
    if (protectState === "locked" && !all.some((a) => a.target === "block")) {
      for (const rule of rules) {
        if (
          !representedRuleIds.has(rule.id) &&
          rule.enabled &&
          rule.kill_switch &&
          rule.action.type === "proxy" &&
          rule.action.proxy_id === BUILTIN_MIHOMO_PROXY_ID
        ) {
          all.push({
            id: `ks:${rule.id}`,
            name: rule.name,
            sub: t("dash.hubLocked"),
            target: "block",
            killSwitch: true,
            details: [
              {
                label: t("rules.colAction"),
                value: `${actionLabel("proxy")} → ${actionLabel("block")}`,
                tone: "lane",
              },
              {
                label: t("rules.colKillSwitch"),
                value: t("rules.summaryStateEnabled"),
                tone: "accent",
              },
            ],
            icon: (
              <RuleAppIcon
                matchMode={rule.match_mode}
                pattern={rule.pattern}
                iconTone="info"
              />
            ),
          });
        }
      }
    }

    const display = orderLanesForDisplay(all, MAX_LANE_APPS, lanePage);
    const targets = new Set<LaneKind>();
    for (const a of all) {
      if (a.idle) continue;
      for (const k of a.activeTargets ?? [a.target]) {
        targets.add(k);
      }
    }
    return { ...display, targets };
  }, [
    lanePage,
    status,
    heldLanes,
    lanesSuppressed,
    isStandardUserScope,
    enabledRulesCount,
    activeAppsCount,
    coreDown,
    mihomoMode,
    protectState,
    t,
  ]);

  const formatCount = (v: number | null | undefined) =>
    typeof v === "number" && !serviceOffline ? v.toLocaleString("en-US") : null;

  const exitSummary = exitIpInfo
    ? [
        maskExitIp ? maskIpAddress(exitIpInfo.ip) : exitIpInfo.ip,
        formatExitLocation(exitIpInfo, locale, "").split(" · ")[0],
      ]
        .filter(Boolean)
        .join(" · ")
    : null;

  const mihomoEnabled = Boolean(mihomoCfg?.enabled);
  const dnsCfg = mihomoCfg?.dns;
  const dnsPortReady = Boolean(
    mihomo?.internal_dns_ready ?? mihomo?.internal_dns_port,
  );
  const dnsIntercepting = Boolean(
    !serviceOffline &&
      engineEnabled &&
      windivertLoaded &&
      mihomoEnabled &&
      mihomoHealthy &&
      dnsPortReady &&
      dnsCfg &&
      dnsCfg.scope !== "off",
  );
  const directLaneSubKey = resolveDirectLaneSubKey({
    serviceOffline,
    engineEnabled,
    windivertLoaded,
    mihomoEnabled,
    defaultPolicyType: activeDefaultPolicy.type,
    dnsScope: dnsCfg?.scope,
    dnsFailClosed: dnsCfg?.fail_closed,
    dnsIntercepting,
  });

  const laneOutputs: LaneOutput[] = [
    {
      kind: "proxy",
      title: activeNodeName
        ? `${t("dash.laneProxy")} · ${activeNodeName}`
        : t("dash.laneProxy"),
      sub: exitSummary ?? activeProfileName ?? t("dash.noProfileShort"),
      count: formatCount(status?.total_proxied),
      active: laneModel.targets.has("proxy") || mihomoMode === "global",
    },
    {
      kind: "direct",
      title: t("dash.laneDirect"),
      sub: t(directLaneSubKey),
      count: null,
      active: laneModel.targets.has("direct") || mihomoMode === "direct",
    },
    {
      kind: "block",
      title: t("dash.laneBlock"),
      sub: t("dash.laneBlockSub", { count: status?.persistent_kill_switch_rules ?? 0 }),
      count: formatCount(status?.total_blocked),
      active: laneModel.targets.has("block") || protectState === "locked",
    },
  ];

  const totalBps = upBps + downBps;
  const laneSpeed =
    totalBps > 1024 * 1024 ? 0.55 : totalBps > 100 * 1024 ? 0.8 : totalBps > 1024 ? 1.1 : 1.6;

  const openNewRule = () =>
    onNavigate("rules", adminUnavailable ? undefined : { openNewRule: true });

  const memText = mihomo?.running ? formatMemMb(mihomo.telemetry?.memory_bytes ?? 0) : "-";
  const uptimeValue = serviceOffline
    ? t("dash.uptimeOffline")
    : formatUptime(status?.started_at_ms, nowMs, t);

  const activateOnKey = (fn: () => void) => (e: KeyboardEvent<HTMLElement>) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fn();
    }
  };

  return (
    <>
      {!isStandardUserScope && exitGuardBannerAlerts.length > 0 && (() => {
        const blockedItems = exitGuardBannerAlerts.filter((a) => a.phase === "tripped_block");
        const failoverItems = exitGuardBannerAlerts.filter((a) => a.phase === "failover_active");
        const isDanger = blockedItems.length > 0;
        const primaryNames = exitGuardBannerAlerts
          .slice(0, 3)
          .map((a) => a.ruleName)
          .join("、");
        const headline = isDanger
          ? t("exitGuard.dashboardBannerBlocked", { count: blockedItems.length })
          : t("exitGuard.dashboardBannerFailover", { count: failoverItems.length });
        const detail = exitGuardBannerAlerts[0]?.reason || "";
        return (
          <Banner
            tone={isDanger ? "danger" : "warn"}
            className="dash-exit-guard-banner"
            icon={<ShieldIcon width={15} height={15} />}
            title={headline}
            description={`${primaryNames}${detail ? ` — ${detail}` : ""}`}
            actions={
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                {onProbeRuleExit && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={
                      recheckingGuard ||
                      (adminLocked && onRelaunchAsAdmin
                        ? relaunchingAdmin
                        : adminUnavailable)
                    }
                    uacLocked={
                      adminLocked &&
                      !recheckingGuard &&
                      Boolean(onRelaunchAsAdmin)
                    }
                    onUacElevate={onRelaunchAsAdmin}
                    title={adminTip}
                    onClick={async () => {
                      setRecheckingGuard(true);
                      try {
                        for (const item of exitGuardBannerAlerts.slice(0, 3)) {
                          await onProbeRuleExit(item.ruleId);
                        }
                      } finally {
                        setRecheckingGuard(false);
                      }
                    }}
                  >
                    <RefreshIcon
                      width={13}
                      height={13}
                      className={recheckingGuard ? "dash-spin" : undefined}
                    />
                    <span>{t("exitGuard.recheckNow")}</span>
                  </Button>
                )}
                <Button size="sm" variant="primary" onClick={() => onNavigate("rules")}>
                  {t("exitGuard.dashboardBannerGoRules")}
                </Button>
              </div>
            }
          />
        );
      })()}

      {/* Hero: protection posture + primary controls */}
      <section className={`dash-hero is-${protectState}`}>
        <div className="dash-hero-copy">
          <h1 className="dash-hero-title">{heroTitleText}</h1>
          {heroDescText && <p className="dash-hero-desc">{heroDescText}</p>}
        </div>
        <div className="dash-hero-actions">
          <SegmentedControl<MihomoMode>
            size="sm"
            tone="accent"
            value={mihomoMode}
            disabled={serviceOffline || !mihomoCfg || mihomoPending}
            ariaLabel={t("settings.mihomoModeAria")}
            onChange={onSetMihomoMode}
            options={[
              { value: "rule", label: t("mihomo.modeRuleShort") },
              { value: "global", label: t("mihomo.modeGlobalShort") },
              { value: "direct", label: t("mihomo.modeDirectShort") },
            ]}
          />
          {serviceOffline ? (
            <Button size="sm" variant="primary" disabled={isStartingService} onClick={onStartDaemon}>
              <PlayIcon />
              <span>{isStartingService ? t("banner.startingBtn") : t("dash.startBtn")}</span>
            </Button>
          ) : (
            <Button
              size="sm"
              variant={engineEnabled ? "warn" : "primary"}
              disabled={
                adminLocked && onRelaunchAsAdmin
                  ? relaunchingAdmin
                  : adminUnavailable
              }
              uacLocked={adminLocked && Boolean(onRelaunchAsAdmin)}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={onToggleEngine}
            >
              {engineEnabled ? <StopIcon /> : <PlayIcon />}
              <span>{engineEnabled ? t("dash.stopBtn") : t("dash.startBtn")}</span>
            </Button>
          )}
        </div>
      </section>

      {/* Lane map: app → Antlane → outcome */}
      <section className="dash-card dash-lane-card">
        <div className="dash-card-head">
          <div className="dash-card-title-wrap">
            <span className="dash-card-title">{t("dash.laneTitle")}</span>
            <span className="dash-card-hint">{t("dash.laneHint")}</span>
          </div>
          <div className="dash-lane-legend">
            <span className="is-proxy">{t("dash.laneProxy")}</span>
            <span className="is-direct">{t("dash.laneDirect")}</span>
            <span className="is-block">{t("dash.laneBlock")}</span>
            {!isStandardUserScope && (
              <Button
                size="sm"
                variant="ghost"
                onClick={openNewRule}
              >
                <PlusIcon width={14} height={14} />
                <span>{t("rules.newRule")}</span>
              </Button>
            )}
          </div>
        </div>
        <LaneMap
          apps={laneModel.visible}
          overflowLabel={
            laneModel.overflow > 0
              ? `${t("dash.laneMore", { count: laneModel.overflow })} · ${laneModel.page + 1}/${laneModel.pages} →`
              : null
          }
          onNextPage={() => setLanePage((laneModel.page + 1) % laneModel.pages)}
          pageSize={MAX_LANE_APPS}
          outputs={laneOutputs}
          state={protectState}
          hubLabel="Antlane"
          hubSub={hubSubText}
          speed={laneSpeed}
          killSwitchLabel={t("dash.wfpLocksLabel")}
          onAppClick={() => onNavigate("rules")}
          emptyContent={
            isStandardUserScope ? (
              <div className="lane-empty-card is-elevate">
                <div className="lane-empty-card-head">
                  <span className="lane-node-glyph is-accent">
                    <ShieldIcon width={15} height={15} />
                  </span>
                  <span className="lane-empty-card-title">
                    {t("dash.laneAdminRequiredTitle")}
                  </span>
                </div>
                <div className="lane-empty-card-desc">
                  {t("dash.laneAdminRequiredDesc", {
                    rules: enabledRulesCount,
                    apps: activeAppsCount ?? 0,
                  })}
                </div>
                {onRelaunchAsAdmin && (
                  <Button
                    size="sm"
                    showUacShield
                    disabled={relaunchingAdmin}
                    onClick={onRelaunchAsAdmin}
                    className="lane-empty-card-action"
                  >
                    {relaunchingAdmin
                      ? t("banner.relaunchingAdminBtn")
                      : t("banner.relaunchAdminBtn")}
                  </Button>
                )}
              </div>
            ) : enabledRulesCount > 0 ||
              Boolean(status?.config.wsl_proxy?.enabled) ||
              activeDefaultPolicy.type === "proxy" ? (
              <div className="lane-empty-card is-idle">
                <div className="lane-empty-card-title">
                  {t("dash.laneNoActiveTitle")}
                </div>
                <div className="lane-empty-card-desc">
                  {enabledRulesCount > 0
                    ? t("dash.laneNoActiveDesc", { rules: enabledRulesCount })
                    : t("dash.laneNoActiveDescNoRules")}
                </div>
              </div>
            ) : (
              <button type="button" className="lane-node is-empty" onClick={openNewRule}>
                <span className="lane-node-glyph">
                  <PlusIcon width={15} height={15} />
                </span>
                <span className="lane-node-text">
                  <span className="lane-node-name">{t("dash.laneEmpty")}</span>
                  <span className="lane-node-sub">{t("rules.newRule")}</span>
                </span>
              </button>
            )
          }
        />
      </section>

      {/* Borderless live metrics strip */}
      <div className="dash-metrics-wrap">
        <section className="dash-metrics">
          <div className="dash-metric">
            <span className="dash-metric-label">{t("dash.liveConnections")}</span>
            <MetricValue
              text={activeConnectionsCount !== null ? String(activeConnectionsCount) : "-"}
            />
          </div>
          <div className="dash-metric">
            <span className="dash-metric-label">{t("dash.liveApps")}</span>
            <MetricValue text={activeAppsCount !== null ? String(activeAppsCount) : "-"} />
          </div>
          <div className="dash-metric is-wide">
            <span className="dash-metric-label">{t("dash.liveRate")}</span>
            <div className="dash-rate">
              <RateValue direction="up" bytesPerSec={upBps} />
              <RateValue direction="down" bytesPerSec={downBps} />
              <svg
                className="dash-spark"
                viewBox="0 0 160 30"
                preserveAspectRatio="none"
                aria-hidden="true"
              >
                {chartPaths.up.line && (
                  <path
                    d={chartPaths.up.line}
                    fill="none"
                    stroke="var(--traffic-up)"
                    strokeWidth="1.6"
                    strokeLinecap="round"
                    vectorEffect="non-scaling-stroke"
                  />
                )}
                {chartPaths.down.line && (
                  <path
                    d={chartPaths.down.line}
                    fill="none"
                    stroke="var(--traffic-down)"
                    strokeWidth="1.6"
                    strokeLinecap="round"
                    vectorEffect="non-scaling-stroke"
                  />
                )}
              </svg>
            </div>
          </div>
          <div className="dash-metric">
            <span className="dash-metric-label">{t("dash.coreMemLabel")}</span>
            <MetricValue text={memText} />
          </div>
          <div className="dash-metric">
            <span className="dash-metric-label">{t("dash.uptimeLabel")}</span>
            <MetricValue text={uptimeValue} />
          </div>
        </section>
      </div>

      <section className="dash-grid">
        {/* Routing & entry */}
        <div className="dash-card">
          <div className="dash-card-head">
            <span className="dash-card-title">{t("dash.generalTitle")}</span>
            {status?.config.wsl_proxy?.enabled &&
              (() => {
                const wsl = status.wsl_status;
                const wslCoreStopped = Boolean(
                  serviceOffline || (status.mihomo && !status.mihomo.running),
                );
                const wslActivePort = !wslCoreStopped ? (wsl?.active_port ?? null) : null;
                const wslChipReady = Boolean(wslActivePort);
                const listenIps =
                  wsl?.active_listen_ips && wsl.active_listen_ips.length > 0
                    ? ` (${wsl.active_listen_ips.join(", ")})`
                    : "";
                const chipTitle = wslChipReady
                  ? `${t("dash.wslRowLabel")} · ${t("rules.wslStatePortOnly", { port: wslActivePort! })}${listenIps}`
                  : wslCoreStopped
                    ? `${t("dash.wslRowLabel")} · ${t("rules.wslStateCoreStopped")}`
                    : `${t("dash.wslRowLabel")} · ${t("rules.wslStateWaiting")}`;
                return (
                  <button
                    type="button"
                    className={`dash-chip ${wslChipReady ? "is-on" : ""}`}
                    aria-label={chipTitle}
                    title={chipTitle}
                    onClick={() => onNavigate("rules")}
                  >
                    <span
                      className={`status-dot ${
                        serviceOffline ? "neutral" : wslChipReady ? "ok" : "warn"
                      }`}
                    />
                    {wslChipReady ? (
                      <span className="mono">{`WSL :${wslActivePort}`}</span>
                    ) : (
                      <span>
                        {wslCoreStopped ? t("dash.wslChipStopped") : t("dash.wslChipPending")}
                      </span>
                    )}
                  </button>
                );
              })()}
          </div>

          <div className="dash-kv-list">
            <div
              className="dash-kv-row is-clickable"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate("presets")}
              onKeyDown={activateOnKey(() => onNavigate("presets"))}
            >
              <span className="dash-kv-key">{t("dash.presetsCardTitle")}</span>
              <span className="dash-kv-val">
                <span className="dash-kv-text" title={activePresetName}>
                  {activePresetName}
                </span>
                <Badge tone={defaultPolicyBadge.tone}>{defaultPolicyBadge.label}</Badge>
              </span>
            </div>

            <div
              className="dash-kv-row is-clickable"
              role="button"
              tabIndex={0}
              title={activeProfileTitle}
              onClick={() => onNavigate("profiles")}
              onKeyDown={activateOnKey(() => onNavigate("profiles"))}
            >
              <span className="dash-kv-key">{t("dash.activeProfileLabel")}</span>
              <span className="dash-kv-val">
                {activeProfileName ? (
                  <>
                    <span className="dash-kv-text">{activeProfileName}</span>
                    {activeNodeName && (
                      <>
                        <span className="dash-kv-sep" aria-hidden="true">
                          ·
                        </span>
                        <span
                          className={`dash-kv-text is-node ${
                            mihomoMode === "direct" ? "is-direct" : ""
                          }`}
                        >
                          {activeNodeName}
                        </span>
                      </>
                    )}
                  </>
                ) : (
                  <span className="dash-kv-text is-muted">{t("dash.noProfileShort")}</span>
                )}
              </span>
            </div>

            {(status?.automation?.enabled ||
              status?.automation?.lan_guard_enabled ||
              mixedLanGuardActive) && (
              <div
                className="dash-kv-row is-clickable"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate("automation")}
                onKeyDown={activateOnKey(() => onNavigate("automation"))}
              >
                <span className="dash-kv-key">
                  {t("dash.automationCardTitle")}
                </span>
                <span className="dash-kv-val">
                  <span className="dash-kv-text">
                    {status?.automation?.last_triggered_rule ||
                      t("dash.automationNoMatchedRule")}
                  </span>
                  {mixedLanGuardActive ? (
                    <Badge tone="warn" title={mixedLanGuardReasonText}>
                      {t("dash.automationLanGuardBadge")}
                    </Badge>
                  ) : status?.automation?.lan_guard_enabled ? (
                    <Badge tone="neutral">
                      {t("dash.automationLanGuardStandby")}
                    </Badge>
                  ) : null}
                </span>
              </div>
            )}

            <div className="dash-kv-row" title={mixedHintText}>
              <span className="dash-kv-key">
                {t("dash.mixedPortSwitchLabel", { port: mixedPort })}
                {mixedAllowLan || mixedRuntimeIsLan ? " · LAN" : ""}
                {mixedAllowLan && mixedLanGuardActive ? (
                  <>
                    {" "}
                    <Badge tone="warn" title={mixedHintText}>
                      {t("automation.lanGuardBadge")}
                    </Badge>
                  </>
                ) : null}
              </span>
              <span className="dash-kv-val">
                <ToggleSwitch
                  size="sm"
                  checked={mixedEnabled}
                  disabled={
                    serviceOffline ||
                    !mihomoCfg ||
                    mihomoPending ||
                    (mixedToggleLocked && !(adminLocked && !relaunchingAdmin && Boolean(onRelaunchAsAdmin)))
                  }
                  uacLocked={adminLocked && mixedToggleLocked && !serviceOffline && Boolean(mihomoCfg) && !mihomoPending && Boolean(onRelaunchAsAdmin)}
                  onUacElevate={onRelaunchAsAdmin}
                  onChange={(next) => onSaveMihomoPatch({ mixed_port_enabled: next })}
                  ariaLabel={t("settings.mihomoMixedAria")}
                  title={
                    adminLocked && mixedToggleLocked
                      ? t("settings.mihomoMixedPortLanAdminTip")
                      : mixedHintText
                  }
                />
              </span>
            </div>
          </div>
        </div>

        {/* Core & kernel kill switch */}
        <div className="dash-card">
          <div className="dash-card-head">
            <span className="dash-card-title">{t("dash.coreTitle")}</span>
            <button
              type="button"
              className={`dash-chip ${!serviceOffline && mihomoHealthy ? "is-on" : ""}`}
              title={
                !serviceOffline && mihomo?.running && mihomoHealth && !mihomoHealth.healthy
                  ? mihomoHealth.last_error
                    ? t("dash.coreUnhealthyTipDetail", { error: mihomoHealth.last_error })
                    : t("dash.coreUnhealthyTip")
                  : mihomo?.running && mihomo.version
                    ? `${t("settings.mihomoStatusRunning")} (${mihomo.version})`
                    : undefined
              }
              onClick={() => onNavigate("settings", { settingsTarget: "mihomo-enable" })}
            >
              <span
                className={`status-dot ${
                  !serviceOffline && mihomo?.running
                    ? mihomoHealthy
                      ? "ok"
                      : "warn"
                    : !serviceOffline && mihomo?.enabled
                      ? "warn"
                      : "neutral"
                }`}
              />
              <span>
                {!serviceOffline && mihomo?.running
                  ? t("settings.mihomoStatusRunning")
                  : !serviceOffline && mihomo?.enabled
                    ? t("settings.mihomoStatusStopped")
                    : t("settings.mihomoStatusDisabled")}
              </span>
            </button>
          </div>

          <div className="dash-kv-list">
            <div className="dash-kv-row">
              <span className="dash-kv-key">{t("dash.wfpLocksLabel")}</span>
              <Badge tone={status?.wfp_active ? "accent" : "neutral"} mono>
                {status ? status.persistent_kill_switch_rules : "-"}
              </Badge>
            </div>
            <div
              className="dash-kv-row is-clickable"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate("settings", { settingsTarget: "block-ipv6" })}
              onKeyDown={activateOnKey(() =>
                onNavigate("settings", { settingsTarget: "block-ipv6" }),
              )}
            >
              <span className="dash-kv-key">{t("dash.ipv6GuardLabel")}</span>
              <Badge tone={status?.config.block_ipv6_on_proxy ? "accent" : "neutral"}>
                {status
                  ? status.config.block_ipv6_on_proxy
                    ? t("dash.ipv6GuardOn")
                    : t("dash.ipv6GuardOff")
                  : "-"}
              </Badge>
            </div>
            <div
              className="dash-kv-row is-clickable"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate("settings", { settingsTarget: "dns-scope" })}
              onKeyDown={activateOnKey(() =>
                onNavigate("settings", { settingsTarget: "dns-scope" }),
              )}
            >
              <span className="dash-kv-key">{t("dash.dnsGuardLabel")}</span>
              {(() => {
                if (!status) {
                  return <Badge tone="neutral">-</Badge>;
                }
                if (!dnsCfg || dnsCfg.scope === "off") {
                  return <Badge tone="neutral">{t("dash.dnsOff")}</Badge>;
                }
                const scopeLabel =
                  dnsCfg.scope === "system_transparent"
                    ? t("dash.dnsSystem")
                    : t("dash.dnsControlled");
                const modeLabel =
                  dnsCfg.enhanced_mode === "fake_ip"
                    ? t("dash.dnsFakeIp")
                    : t("dash.dnsRedirHost");
                if (dnsIntercepting) {
                  const portSuffix = mihomo?.internal_dns_port
                    ? ` :${mihomo.internal_dns_port}`
                    : "";
                  return (
                    <Badge
                      tone="accent"
                      mono
                      title={
                        mihomo?.internal_dns_port
                          ? `127.0.0.1:${mihomo.internal_dns_port}`
                          : undefined
                      }
                    >
                      {`${scopeLabel} · ${modeLabel}${portSuffix}`}
                    </Badge>
                  );
                }
                const dnsFailClosedActive =
                  dnsCfg.scope === "system_transparent" && Boolean(dnsCfg.fail_closed);
                const inactiveReason = serviceOffline
                  ? t("dash.dnsWarnServiceOffline")
                  : !windivertLoaded
                    ? t("dash.dnsWarnNoWinDivert")
                    : !engineEnabled
                      ? t("dash.dnsWarnEnginePaused")
                      : !mihomo?.running
                        ? t("dash.dnsWarnCoreStopped")
                        : !mihomoHealthy
                          ? dnsFailClosedActive
                            ? mihomoHealth?.last_error
                              ? t("dash.dnsWarnCoreUnhealthyFailClosedDetail", {
                                  error: mihomoHealth.last_error,
                                })
                              : t("dash.dnsWarnCoreUnhealthyFailClosed")
                            : mihomoHealth?.last_error
                              ? t("dash.dnsWarnCoreUnhealthyDetail", {
                                  error: mihomoHealth.last_error,
                                })
                              : t("dash.dnsWarnCoreUnhealthy")
                          : t("dash.dnsWarnPortMissing");
                const inactiveTone =
                  !serviceOffline && (!windivertLoaded || (mihomo?.running && !mihomoHealthy))
                    ? "danger"
                    : "warn";
                return (
                  <Badge tone={inactiveTone} mono title={inactiveReason}>
                    {`${scopeLabel} · ${modeLabel} (${t("dash.dnsInactiveTag")})`}
                  </Badge>
                );
              })()}
            </div>
          </div>
        </div>

        {/* Exit IP & AI probes */}
        <div className="dash-card dash-exit-card">
          <div className="dash-card-head">
            <span className="dash-card-title">{t("dash.exitIpTitle")}</span>
            <div className="dash-exit-actions">
              {exitIpInfo &&
                (() => {
                  const isDirectMode =
                    exitIpInfo.via_kind === "mihomo" && exitIpInfo.mihomo_mode === "direct";
                  const showBadge = exitIpInfo.via_kind !== "mihomo" || isDirectMode;
                  if (!showBadge) {
                    return null;
                  }
                  const badgeText = isDirectMode
                    ? t("mihomo.modeDirectShort")
                    : exitIpInfo.via_label;
                  return (
                    <span
                      className={`dash-exit-via ${isDirectMode ? "is-warn" : ""}`}
                      title={isDirectMode ? t("dash.exitIpViaDirectHint") : badgeText}
                    >
                      {badgeText}
                    </span>
                  );
                })()}
              {exitIpInfo && (
                <button
                  type="button"
                  className="dash-icon-btn"
                  aria-label={
                    maskExitIp ? t("dash.exitIpUnmaskAria") : t("dash.exitIpMaskAria")
                  }
                  title={maskExitIp ? t("dash.exitIpUnmaskAria") : t("dash.exitIpMaskAria")}
                  onClick={() =>
                    setMaskExitIp((v) => {
                      const next = !v;
                      try {
                        localStorage.setItem(MASK_EXIT_IP_STORAGE_KEY, String(next));
                      } catch {
                        // ignore storage errors
                      }
                      return next;
                    })
                  }
                >
                  {maskExitIp ? (
                    <EyeOffIcon width={14} height={14} />
                  ) : (
                    <EyeIcon width={14} height={14} />
                  )}
                </button>
              )}
              <button
                type="button"
                className="dash-icon-btn"
                disabled={!exitProbeAvailable || exitIpLoading || aiProbesLoading}
                aria-label={t("dash.exitIpRefreshAria")}
                title={t("dash.exitIpRefreshAria")}
                onClick={onRefreshExitIp}
              >
                <RefreshIcon
                  width={14}
                  height={14}
                  className={exitIpLoading || aiProbesLoading ? "dash-spin" : undefined}
                />
              </button>
            </div>
          </div>

          <div className="dash-exit-layout">
            {exitIpInfo ? (
              <div className="dash-exit-body">
                <div className="dash-exit-main">
                  <button
                    type="button"
                    className="dash-exit-ip-btn mono"
                    aria-label={t("dash.exitIpCopyAria")}
                    title={
                      maskExitIp
                        ? t("dash.exitIpCopyAria")
                        : `${exitIpInfo.ip} · ${t("dash.exitIpCopyAria")}`
                    }
                    onClick={handleCopyExitIp}
                  >
                    <span className="dash-exit-ip-text">
                      {maskExitIp ? maskIpAddress(exitIpInfo.ip) : exitIpInfo.ip}
                    </span>
                    <span className="dash-exit-copy-ind">
                      {copiedExitIp ? (
                        <>
                          <CheckIcon width={12} height={12} />
                          <span>{t("dash.exitIpCopied")}</span>
                        </>
                      ) : (
                        <CopyIcon width={12} height={12} />
                      )}
                    </span>
                  </button>
                  {typeof exitIpInfo.risk_score === "number" &&
                    (() => {
                      const risk = getRiskBadgeMeta(
                        exitIpInfo.risk_score,
                        exitIpInfo.risk_provider,
                        t,
                      );
                      return (
                        <span className={`dash-exit-risk ${risk.toneClass}`} title={risk.title}>
                          <span className="dash-exit-risk-dot" aria-hidden="true" />
                          <span>{risk.label}</span>
                        </span>
                      );
                    })()}
                </div>

                <div className="dash-exit-meta-row">
                  <span
                    className="dash-exit-loc"
                    title={formatExitLocation(exitIpInfo, locale, t("dash.exitIpUnknownLoc"))}
                  >
                    {countryCodeToFlag(exitIpInfo.country_code) ? (
                      <span className="dash-exit-flag">
                        {countryCodeToFlag(exitIpInfo.country_code)}
                      </span>
                    ) : null}
                    <span className="dash-exit-loc-text">
                      {formatExitLocation(exitIpInfo, locale, t("dash.exitIpUnknownLoc"))}
                    </span>
                  </span>
                  {(() => {
                    const netTag = getNetworkTypeTag(exitIpInfo.network_type, t);
                    const nativeTag =
                      typeof exitIpInfo.is_native === "boolean"
                        ? exitIpInfo.is_native
                          ? { cls: "is-native", label: t("dash.exitNative") }
                          : { cls: "is-broadcast", label: t("dash.exitBroadcast") }
                        : null;
                    if (!netTag && !nativeTag) return null;
                    return (
                      <span className="dash-exit-tags">
                        {netTag && (
                          <span className={`dash-exit-tag ${netTag.cls}`}>{netTag.label}</span>
                        )}
                        {nativeTag && (
                          <span className={`dash-exit-tag ${nativeTag.cls}`}>
                            {nativeTag.label}
                          </span>
                        )}
                      </span>
                    );
                  })()}
                </div>

                <div className="dash-exit-meta">
                  <span
                    className="dash-exit-org"
                    title={formatExitOrg(exitIpInfo) || exitIpInfo.provider}
                  >
                    {formatExitOrg(exitIpInfo) || exitIpInfo.provider}
                  </span>
                  {exitIpError && (
                    <span className="dash-exit-err-inline" title={exitIpError}>
                      {exitIpError}
                    </span>
                  )}
                </div>
              </div>
            ) : (
              <div className="dash-exit-empty">
                {!exitProbeAvailable ? (
                  <span className="dash-exit-placeholder">{exitUnavailableReason}</span>
                ) : exitIpLoading ? (
                  <span className="dash-exit-placeholder">{t("dash.exitIpChecking")}</span>
                ) : exitIpError ? (
                  <span className="dash-exit-placeholder is-err" title={exitIpError}>
                    {exitIpError}
                  </span>
                ) : (
                  <span className="dash-exit-placeholder">{t("dash.exitIpIdle")}</span>
                )}
              </div>
            )}

            <div className="dash-ai-probes">
              {AI_PROBE_SERVICES.map(({ id, label }) => {
                const usingLegacyEmbeddedProbes =
                  !aiExitProbes?.length && Boolean(exitIpInfo?.ai_probes?.length);
                const activeProbes = aiExitProbes?.length
                  ? aiExitProbes
                  : (exitIpInfo?.ai_probes ?? []);
                const rawProbe = activeProbes.find((p) => p.service === id);
                const probe =
                  rawProbe &&
                  usingLegacyEmbeddedProbes &&
                  (id === "chatgpt" || id === "claude")
                    ? { ...rawProbe, region_inferred: true }
                    : rawProbe;
                const pill = formatAiProbePill(
                  label,
                  probe,
                  exitIpInfo?.ip ?? null,
                  maskExitIp,
                  aiProbesLoading,
                  locale,
                  t,
                );
                return (
                  <div key={id} className={`dash-ai-pill ${pill.toneClass}`} title={pill.title}>
                    <span className="dash-ai-name">{label}</span>
                    <span className="dash-ai-status mono">
                      {pill.icon === "check" && (
                        <CheckIcon
                          width={12}
                          height={12}
                          bold
                          className="dash-ai-status-icon"
                        />
                      )}
                      {pill.icon === "cross" && (
                        <XIcon
                          width={12}
                          height={12}
                          bold
                          className="dash-ai-status-icon"
                        />
                      )}
                      {pill.badgeText ? <span>{pill.badgeText}</span> : null}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
