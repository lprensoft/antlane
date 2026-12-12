import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { TranslationKey } from "../i18n";
import type { SettingsFocusTarget } from "./SettingsPage";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  parseCustomProxyMihomoName,
  type EngineStatus,
  type ExitIpInfo,
  type Locale,
  type MihomoConfig,
  type MihomoMode,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type MihomoProxyGroup,
  type ProxyServerConfig,
} from "../types";
import {
  ActivityIcon,
  AlertCircleIcon,
  CheckCircleIcon,
  CheckIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  GlobeIcon,
  LayersIcon,
  PlayIcon,
  PlusIcon,
  PowerIcon,
  RefreshIcon,
  RulesIcon,
  ServerIcon,
  ShieldIcon,
  StopIcon,
} from "../components/Icons";
import {
  Badge,
  Button,
  PageHeader,
  SegmentedControl,
  ToggleSwitch,
} from "../components/ui";

export interface TrafficPoint {
  up: number;
  down: number;
}

interface DashboardPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isStartingService: boolean;
  profiles: MihomoProfile[];
  proxiesSnapshot: MihomoProxiesSnapshot | null;
  trafficHistory: TrafficPoint[];
  mihomoPending: boolean;
  locale: Locale;
  exitIpInfo: ExitIpInfo | null;
  exitIpLoading: boolean;
  exitIpError: string | null;
  onRefreshExitIp: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onToggleEngine: () => void;
  onStartDaemon: () => void;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => void;
  onSetMihomoMode: (mode: MihomoMode) => void;
  onNavigate: (
    page: "proxies" | "rules" | "profiles" | "settings",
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

function formatRate(bytesPerSec: number): string {
  if (bytesPerSec < 1024) return `${bytesPerSec} B/s`;
  const kb = bytesPerSec / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 100 ? 0 : 1)} KB/s`;
  const mb = kb / 1024;
  return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB/s`;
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

const MASK_EXIT_IP_STORAGE_KEY = "antlane.mask_exit_ip";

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
  profiles,
  proxiesSnapshot,
  trafficHistory,
  mihomoPending,
  locale,
  exitIpInfo,
  exitIpLoading,
  exitIpError,
  onRefreshExitIp,
  t,
  onToggleEngine,
  onStartDaemon,
  onSaveMihomoPatch,
  onSetMihomoMode,
  onNavigate,
}: DashboardPageProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [maskExitIp, setMaskExitIp] = useState(readStoredMaskExitIp);
  const [copiedExitIp, setCopiedExitIp] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const gradUid = useId().replace(/:/g, "");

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
  const mixedPort = mihomoCfg?.mixed_port ?? 7897;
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
  const totalProxiedCount =
    status?.diagnostics?.total_proxied ?? status?.total_proxied ?? null;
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
  const mihomoNodeCount = countRealMihomoNodes(proxiesSnapshot);
  const totalProxiesMetric =
    mihomoNodeCount > 0 ? mihomoNodeCount : externalProxyCount;

  const driverDegraded = Boolean(
    !serviceOffline && engineEnabled && status && !status.windivert_loaded,
  );
  const heroTone = serviceOffline
    ? "err"
    : !engineEnabled || driverDegraded
      ? "warn"
      : "ok";
  const mixedSuffix =
    !serviceOffline && mihomo?.running && mixedEnabled
      ? t("dash.heroMixedSuffix", { port: mihomo.mixed_port ?? mixedPort })
      : "";
  const mixedHintText = !mixedEnabled
    ? t("dash.mixedOffHint", { port: mixedPort })
    : mihomo?.running
      ? t("dash.mixedOnHint", { port: mihomo.mixed_port ?? mixedPort })
      : t("dash.mixedPendingHint", { port: mixedPort });

  const heroTitle = serviceOffline
    ? t("dash.heroOfflineTitle")
    : driverDegraded
      ? t("dash.heroDriverDegradedTitle")
      : engineEnabled
        ? t("dash.heroActiveTitle")
        : t("dash.heroPausedTitle");

  const heroDesc = serviceOffline
    ? t("dash.heroOfflineDesc")
    : driverDegraded
      ? t("dash.heroDriverDegradedDesc", { mixed: mixedSuffix })
      : engineEnabled
        ? t("dash.heroActiveDesc", { rules: enabledRulesCount, mixed: mixedSuffix })
        : t("dash.heroPausedDesc");

  const uptimeText = serviceOffline
    ? t("dash.uptimeOffline")
    : t("dash.uptimeRunning", {
        time: formatUptime(status?.started_at_ms, nowMs, t),
      });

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
    const W = 300;
    const H = 72;
    const up = buildSmoothTrafficPaths(
      points.map((p) => p.up),
      W,
      H,
      6,
      4,
      scaleMax,
    );
    const down = buildSmoothTrafficPaths(
      points.map((p) => p.down),
      W,
      H,
      6,
      4,
      scaleMax,
    );
    return { up, down };
  }, [trafficHistory]);

  return (
    <>
      <PageHeader title={t("dash.title")} />

      {/* Hero Status Banner */}
      <section className={`dash-hero is-${heroTone}`}>
        <div className="dash-hero-left">
          <div className={`dash-hero-icon is-${heroTone}`}>
            {serviceOffline ? (
              <PowerIcon width={22} height={22} />
            ) : engineEnabled && !driverDegraded ? (
              <CheckCircleIcon width={22} height={22} />
            ) : (
              <AlertCircleIcon width={22} height={22} />
            )}
          </div>
          <div className="dash-hero-copy">
            <div className="dash-hero-title">{heroTitle}</div>
            <div className="dash-hero-desc">{heroDesc}</div>
          </div>
        </div>
        <div className="dash-hero-actions">
          {serviceOffline ? (
            <Button
              variant="primary"
              disabled={isStartingService}
              onClick={onStartDaemon}
            >
              {isStartingService ? t("banner.startingBtn") : t("dash.startBtn")}
            </Button>
          ) : (
            <Button
              variant={engineEnabled ? "warn" : "primary"}
              disabled={adminUnavailable}
              title={adminUnavailable ? t("dash.engineToggleAdminTip") : undefined}
              onClick={onToggleEngine}
            >
              {engineEnabled ? <StopIcon /> : <PlayIcon />}
              <span>{engineEnabled ? t("dash.stopBtn") : t("dash.startBtn")}</span>
            </Button>
          )}
        </div>
      </section>

      {/* Row 1 + Row 2 (2 Columns) */}
      <section className="dash-bento-grid">
        {/* Card 1: Routing & Mixed Port */}
        <div className="dash-card">
          <div className="dash-card-head">
            <div className="dash-card-title-wrap">
              <span className="dash-tile-icon is-blue">
                <GlobeIcon width={16} height={16} />
              </span>
              <span className="dash-card-title">{t("dash.generalTitle")}</span>
            </div>
          </div>

          <div className="dash-kv-list">
            <div className="dash-pill-row">
              <span className="dash-pill-label">{t("dash.coreModeLabel")}</span>
              <SegmentedControl<MihomoMode>
                size="xs"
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
            </div>

            <div
              className="dash-pill-row is-clickable"
              role="button"
              tabIndex={0}
              title={activeProfileTitle}
              onClick={() => onNavigate("profiles")}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onNavigate("profiles");
                }
              }}
            >
              <span className="dash-pill-label">
                {t("dash.activeProfileLabel")}
              </span>
              <span className="dash-profile-summary">
                {activeProfileName ? (
                  <>
                    <span className="dash-profile-name">
                      {activeProfileName}
                    </span>
                    {activeNodeName && (
                      <>
                        <span className="dash-profile-sep" aria-hidden="true">
                          ·
                        </span>
                        <span
                          className={`dash-profile-node ${
                            mihomoMode === "direct" ? "is-direct" : ""
                          }`}
                        >
                          {activeNodeName}
                        </span>
                      </>
                    )}
                  </>
                ) : (
                  <span className="dash-profile-empty">
                    {t("dash.noProfileShort")}
                  </span>
                )}
              </span>
            </div>

            <div className="dash-pill-row" title={mixedHintText}>
              <span className="dash-pill-label">
                {t("dash.mixedPortSwitchLabel", { port: mixedPort })}
              </span>
              <ToggleSwitch
                size="sm"
                checked={mixedEnabled}
                disabled={serviceOffline || !mihomoCfg || mihomoPending}
                onChange={(next) =>
                  onSaveMihomoPatch({ mixed_port_enabled: next })
                }
                ariaLabel={t("settings.mihomoMixedAria")}
                title={mixedHintText}
              />
            </div>
          </div>
        </div>

        {/* Card 2: Built-in Core & Kernel Kill Switch */}
        <div className="dash-card">
          <div className="dash-card-head">
            <div className="dash-card-title-wrap">
              <span className="dash-tile-icon is-teal">
                <ShieldIcon width={16} height={16} />
              </span>
              <span className="dash-card-title">{t("dash.coreTitle")}</span>
            </div>
            <button
              type="button"
              className={`dash-chip-toggle ${
                !serviceOffline && mihomoHealthy ? "is-on" : ""
              }`}
              title={
                !serviceOffline && mihomo?.running && mihomoHealth && !mihomoHealth.healthy
                  ? mihomoHealth.last_error
                    ? t("dash.coreUnhealthyTipDetail", { error: mihomoHealth.last_error })
                    : t("dash.coreUnhealthyTip")
                  : mihomo?.running && mihomo.version
                    ? `${t("settings.mihomoStatusRunning")} (${mihomo.version})`
                    : undefined
              }
              onClick={() =>
                onNavigate("settings", { settingsTarget: "mihomo-enable" })
              }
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
              onClick={() =>
                onNavigate("settings", { settingsTarget: "block-ipv6" })
              }
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onNavigate("settings", { settingsTarget: "block-ipv6" });
                }
              }}
            >
              <span className="dash-kv-key">{t("dash.ipv6GuardLabel")}</span>
              <Badge
                tone={status?.config.block_ipv6_on_proxy ? "accent" : "neutral"}
              >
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
              onClick={() =>
                onNavigate("settings", { settingsTarget: "dns-scope" })
              }
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onNavigate("settings", { settingsTarget: "dns-scope" });
                }
              }}
            >
              <span className="dash-kv-key">{t("dash.dnsGuardLabel")}</span>
              {(() => {
                const dnsCfg = mihomoCfg?.dns;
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
                const dnsPortReady = Boolean(
                  mihomo?.internal_dns_ready ?? mihomo?.internal_dns_port,
                );
                const dnsIntercepting = Boolean(
                  !serviceOffline &&
                    engineEnabled &&
                    windivertLoaded &&
                    mihomoHealthy &&
                    dnsPortReady,
                );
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
            {status?.config.wsl_proxy?.enabled && (
              <div
                className="dash-kv-row is-clickable"
                role="button"
                tabIndex={0}
                onClick={() => onNavigate("rules")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onNavigate("rules");
                  }
                }}
              >
                <span className="dash-kv-key">{t("dash.wslRowLabel")}</span>
                {(() => {
                  const wsl = status?.wsl_status;
                  const port = wsl?.active_port ?? status?.config.wsl_proxy?.port ?? 7898;
                  switch (wsl?.effective_mode) {
                    case "transparent_nat":
                      return wsl.transparent_active ? (
                        <Badge tone="accent">{t("rules.wslStateTransparentNat")}</Badge>
                      ) : (
                        <Badge tone="warn">{t("rules.wslStateTransparentDegraded")}</Badge>
                      );
                    case "transparent_and_port":
                      if (wsl.transparent_active) {
                        return (
                          <Badge tone="accent" mono>
                            {t("rules.wslStateTransparentAndPort", { port })}
                          </Badge>
                        );
                      }
                      return wsl.active_port ? (
                        <Badge tone="info" mono>
                          {t("rules.wslStatePortOnly", { port })}
                        </Badge>
                      ) : (
                        <Badge tone="warn">{t("rules.wslStateTransparentDegraded")}</Badge>
                      );
                    case "port_only":
                      return (
                        <Badge tone="info" mono>
                          {t("rules.wslStatePortOnly", { port })}
                        </Badge>
                      );
                    case "waiting_for_wsl":
                      return <Badge tone="warn">{t("rules.wslStateWaiting")}</Badge>;
                    default:
                      return <Badge tone="neutral">{t("rules.wslStateDisabled")}</Badge>;
                  }
                })()}
              </div>
            )}
          </div>
        </div>

        {/* Row 2 Left: Live Stats, Traffic Chart & Telemetry */}
        <div className="dash-card">
          <div className="dash-card-head">
            <div className="dash-card-title-wrap">
              <span className="dash-tile-icon is-purple">
                <ActivityIcon width={16} height={16} />
              </span>
              <span className="dash-card-title">{t("dash.liveTitle")}</span>
            </div>
            <span className={`dash-uptime-pill ${serviceOffline ? "is-off" : "is-on"}`}>
              {uptimeText}
            </span>
          </div>

          <div className="dash-live-subgrid">
            <div className="dash-live-subtile">
              <div className="dash-live-sublabel">{t("dash.liveConnections")}</div>
              <div className="dash-live-num is-blue mono">
                {totalProxiedCount !== null ? totalProxiedCount : "-"}
              </div>
            </div>
            <div className="dash-live-subtile">
              <div className="dash-live-sublabel">{t("dash.liveApps")}</div>
              <div className="dash-live-num is-purple mono">
                {!serviceOffline && status && (status.diagnostics || status.user_scoped)
                  ? status.active_tracked_pids
                  : "-"}
              </div>
            </div>
          </div>

          <div className="dash-traffic-chart" aria-hidden="true">
            <svg
              className="dash-traffic-svg"
              viewBox="0 0 300 72"
              preserveAspectRatio="none"
            >
              <defs>
                <linearGradient id={`${gradUid}-up`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--traffic-up)" stopOpacity="0.24" />
                  <stop offset="100%" stopColor="var(--traffic-up)" stopOpacity="0.02" />
                </linearGradient>
                <linearGradient id={`${gradUid}-down`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--traffic-down)" stopOpacity="0.26" />
                  <stop offset="100%" stopColor="var(--traffic-down)" stopOpacity="0.02" />
                </linearGradient>
              </defs>
              <line
                x1="0"
                y1="6"
                x2="300"
                y2="6"
                stroke="var(--divider)"
                strokeWidth="1"
                vectorEffect="non-scaling-stroke"
              />
              <line
                x1="0"
                y1="37"
                x2="300"
                y2="37"
                stroke="var(--divider)"
                strokeWidth="1"
                vectorEffect="non-scaling-stroke"
              />
              <line
                x1="0"
                y1="68"
                x2="300"
                y2="68"
                stroke="var(--divider)"
                strokeWidth="1"
                vectorEffect="non-scaling-stroke"
              />
              {chartPaths.up.area && (
                <path d={chartPaths.up.area} fill={`url(#${gradUid}-up)`} />
              )}
              {chartPaths.down.area && (
                <path d={chartPaths.down.area} fill={`url(#${gradUid}-down)`} />
              )}
              {chartPaths.up.line && (
                <path
                  d={chartPaths.up.line}
                  fill="none"
                  stroke="var(--traffic-up)"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  vectorEffect="non-scaling-stroke"
                />
              )}
              {chartPaths.down.line && (
                <path
                  d={chartPaths.down.line}
                  fill="none"
                  stroke="var(--traffic-down)"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  vectorEffect="non-scaling-stroke"
                />
              )}
            </svg>
          </div>

          <div className="dash-telemetry-row mono">
            <span>
              <span className="dash-speed-up">{`↑ ${formatRate(upBps)}`}</span>
              <span className="dash-speed-sep">·</span>
              <span className="dash-speed-down">{`↓ ${formatRate(downBps)}`}</span>
            </span>
            <span className="dash-mem-val">
              {`${t("dash.coreMemLabel")} ${
                mihomo?.running ? formatMemMb(mihomo.telemetry?.memory_bytes ?? 0) : "-"
              }`}
            </span>
          </div>
        </div>

        {/* Row 2 Right: Exit IP Card + 3 Stacked Metric Cards */}
        <div className="dash-metrics-stack">
          <div className="dash-exit-card">
            <div className="dash-exit-head">
              <div className="dash-card-title-wrap">
                <span className="dash-tile-icon is-teal is-sm">
                  <GlobeIcon width={15} height={15} />
                </span>
                <span className="dash-card-title">{t("dash.exitIpTitle")}</span>
              </div>
              <div className="dash-exit-actions">
                {exitIpInfo &&
                  (() => {
                    const isDirectMode =
                      exitIpInfo.via_kind === "mihomo" &&
                      exitIpInfo.mihomo_mode === "direct";
                    const showBadge =
                      exitIpInfo.via_kind !== "mihomo" || isDirectMode;
                    if (!showBadge) {
                      return null;
                    }
                    const badgeText = isDirectMode
                      ? t("mihomo.modeDirectShort")
                      : exitIpInfo.via_label;
                    return (
                      <span
                        className={`dash-exit-via ${isDirectMode ? "is-warn" : ""}`}
                        title={
                          isDirectMode
                            ? t("dash.exitIpViaDirectHint")
                            : badgeText
                        }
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
                      maskExitIp
                        ? t("dash.exitIpUnmaskAria")
                        : t("dash.exitIpMaskAria")
                    }
                    title={
                      maskExitIp
                        ? t("dash.exitIpUnmaskAria")
                        : t("dash.exitIpMaskAria")
                    }
                    onClick={() =>
                      setMaskExitIp((v) => {
                        const next = !v;
                        try {
                          localStorage.setItem(
                            MASK_EXIT_IP_STORAGE_KEY,
                            String(next),
                          );
                        } catch {
                          // ignore storage errors
                        }
                        return next;
                      })
                    }
                  >
                    {maskExitIp ? (
                      <EyeOffIcon width={13} height={13} />
                    ) : (
                      <EyeIcon width={13} height={13} />
                    )}
                  </button>
                )}
                <button
                  type="button"
                  className="dash-icon-btn"
                  disabled={!exitProbeAvailable || exitIpLoading}
                  aria-label={t("dash.exitIpRefreshAria")}
                  title={t("dash.exitIpRefreshAria")}
                  onClick={onRefreshExitIp}
                >
                  <RefreshIcon
                    width={13}
                    height={13}
                    className={exitIpLoading ? "dash-spin" : undefined}
                  />
                </button>
              </div>
            </div>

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
                </div>
                <div className="dash-exit-meta">
                  <span
                    className="dash-exit-org"
                    title={formatExitOrg(exitIpInfo) || exitIpInfo.provider}
                  >
                    {formatExitOrg(exitIpInfo) || exitIpInfo.provider}
                  </span>
                  {exitIpError ? (
                    <span className="dash-exit-err-inline" title={exitIpError}>
                      {exitIpError}
                    </span>
                  ) : (
                    <span
                      className="dash-exit-loc"
                      title={formatExitLocation(
                        exitIpInfo,
                        locale,
                        t("dash.exitIpUnknownLoc"),
                      )}
                    >
                      {countryCodeToFlag(exitIpInfo.country_code) ? (
                        <span className="dash-exit-flag">
                          {countryCodeToFlag(exitIpInfo.country_code)}
                        </span>
                      ) : null}
                      <span className="dash-exit-loc-text">
                        {formatExitLocation(
                          exitIpInfo,
                          locale,
                          t("dash.exitIpUnknownLoc"),
                        )}
                      </span>
                    </span>
                  )}
                </div>
              </div>
            ) : (
              <div className="dash-exit-empty">
                {!exitProbeAvailable ? (
                  <span className="dash-exit-placeholder">
                    {exitUnavailableReason}
                  </span>
                ) : exitIpLoading ? (
                  <span className="dash-exit-placeholder">
                    {t("dash.exitIpChecking")}
                  </span>
                ) : exitIpError ? (
                  <span
                    className="dash-exit-placeholder is-err"
                    title={exitIpError}
                  >
                    {exitIpError}
                  </span>
                ) : (
                  <span className="dash-exit-placeholder">
                    {t("dash.exitIpIdle")}
                  </span>
                )}
              </div>
            )}
          </div>

          <div
            className="dash-metric-card is-stacked"
            onClick={() => onNavigate("proxies")}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") onNavigate("proxies");
            }}
          >
            <div className="dash-metric-left">
              <span className="dash-tile-icon is-blue">
                <ServerIcon width={16} height={16} />
              </span>
              <span className="dash-metric-label">{t("dash.metricProxies")}</span>
            </div>
            <div className="dash-metric-right">
              <span className="dash-metric-value mono">{totalProxiesMetric}</span>
              <button
                type="button"
                className="dash-plus-btn"
                aria-label={t("dash.metricProxies")}
                onClick={(e) => {
                  e.stopPropagation();
                  onNavigate("proxies");
                }}
              >
                <PlusIcon width={14} height={14} />
              </button>
            </div>
          </div>

          <div
            className="dash-metric-card is-stacked"
            onClick={() => onNavigate("rules")}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") onNavigate("rules");
            }}
          >
            <div className="dash-metric-left">
              <span className="dash-tile-icon is-magenta">
                <RulesIcon width={16} height={16} />
              </span>
              <span className="dash-metric-label">{t("dash.metricRules")}</span>
            </div>
            <div className="dash-metric-right">
              <span className="dash-metric-value mono">{rulesCount}</span>
              <button
                type="button"
                className="dash-plus-btn"
                aria-label={t("rules.newRule")}
                onClick={(e) => {
                  e.stopPropagation();
                  onNavigate("rules", adminUnavailable ? undefined : { openNewRule: true });
                }}
              >
                <PlusIcon width={14} height={14} />
              </button>
            </div>
          </div>

          <div
            className="dash-metric-card is-stacked"
            onClick={() => onNavigate("profiles")}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") onNavigate("profiles");
            }}
          >
            <div className="dash-metric-left">
              <span className="dash-tile-icon is-amber">
                <LayersIcon width={16} height={16} />
              </span>
              <span className="dash-metric-label">{t("dash.metricProfiles")}</span>
            </div>
            <div className="dash-metric-right">
              <span className="dash-metric-value mono">{profiles.length}</span>
              <button
                type="button"
                className="dash-plus-btn"
                aria-label={t("profiles.addRemoteBtn")}
                onClick={(e) => {
                  e.stopPropagation();
                  onNavigate("profiles", { openAddSub: true });
                }}
              >
                <PlusIcon width={14} height={14} />
              </button>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
