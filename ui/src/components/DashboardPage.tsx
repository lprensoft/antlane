import { useEffect, useState } from "react";
import type { TranslationKey } from "../i18n";
import type {
  EngineStatus,
  MihomoConfig,
  MihomoMode,
  MihomoProfile,
  MihomoProxiesSnapshot,
  MixedDefaultPolicy,
} from "../types";
import {
  ActivityIcon,
  CheckCircleIcon,
  GlobeIcon,
  LayersIcon,
  PlayIcon,
  PlusIcon,
  PowerIcon,
  RulesIcon,
  ServerIcon,
  ShieldIcon,
  StopIcon,
} from "./Icons";

interface DashboardPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  isStartingService: boolean;
  profiles: MihomoProfile[];
  proxiesSnapshot: MihomoProxiesSnapshot | null;
  mihomoPending: boolean;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onToggleEngine: () => void;
  onStartDaemon: () => void;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => void;
  onSetMihomoMode: (mode: MihomoMode) => void;
  onNavigate: (
    page: "proxies" | "rules" | "profiles" | "settings",
    opts?: { openNewRule?: boolean; openAddSub?: boolean },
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

export function DashboardPage({
  status,
  serviceOffline,
  isStartingService,
  profiles,
  proxiesSnapshot,
  mihomoPending,
  t,
  onToggleEngine,
  onStartDaemon,
  onSaveMihomoPatch,
  onSetMihomoMode,
  onNavigate,
}: DashboardPageProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 30000);
    return () => window.clearInterval(id);
  }, []);

  const engineEnabled = Boolean(status?.config.engine_enabled);
  const mihomo = status?.mihomo;
  const mihomoCfg = mihomo?.config;
  const mixedEnabled = Boolean(mihomoCfg?.mixed_port_enabled);
  const mixedPort = mihomoCfg?.mixed_port ?? 7897;
  const mixedPolicy: MixedDefaultPolicy = mihomoCfg?.mixed_default_policy ?? "rule";
  const mihomoMode: MihomoMode = mihomoCfg?.mode ?? "rule";

  const rulesCount = status?.config.rules.length ?? 0;
  const externalProxyCount = status?.config.proxies.length ?? 0;
  const mihomoNodeCount = countRealMihomoNodes(proxiesSnapshot);
  const totalProxiesMetric =
    mihomoNodeCount > 0 ? mihomoNodeCount : externalProxyCount;

  const heroTone = serviceOffline ? "err" : engineEnabled ? "ok" : "warn";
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
    : engineEnabled
      ? t("dash.heroActiveTitle")
      : t("dash.heroPausedTitle");

  const heroDesc = serviceOffline
    ? t("dash.heroOfflineDesc")
    : engineEnabled
      ? t("dash.heroActiveDesc", { rules: rulesCount, mixed: mixedSuffix })
      : t("dash.heroPausedDesc");

  const uptimeText = serviceOffline
    ? t("dash.uptimeOffline")
    : t("dash.uptimeRunning", {
        time: formatUptime(status?.started_at_ms, nowMs, t),
      });

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("dash.title")}</h1>
        </div>
      </div>

      {/* Hero Status Banner */}
      <section className={`dash-hero is-${heroTone}`}>
        <div className="dash-hero-left">
          <div className={`dash-hero-icon is-${heroTone}`}>
            {serviceOffline ? (
              <PowerIcon width={22} height={22} />
            ) : engineEnabled ? (
              <CheckCircleIcon width={22} height={22} />
            ) : (
              <ShieldIcon width={22} height={22} />
            )}
          </div>
          <div className="dash-hero-copy">
            <div className="dash-hero-title">{heroTitle}</div>
            <div className="dash-hero-desc">{heroDesc}</div>
          </div>
        </div>
        <div className="dash-hero-actions">
          {serviceOffline ? (
            <button
              type="button"
              className="btn is-primary"
              disabled={isStartingService}
              onClick={onStartDaemon}
            >
              {isStartingService ? t("banner.startingBtn") : t("dash.startBtn")}
            </button>
          ) : (
            <button
              type="button"
              className={`btn ${engineEnabled ? "dash-stop-btn" : "is-primary"}`}
              onClick={onToggleEngine}
            >
              {engineEnabled ? (
                <StopIcon width={12} height={12} />
              ) : (
                <PlayIcon width={12} height={12} />
              )}
              <span>{engineEnabled ? t("dash.stopBtn") : t("dash.startBtn")}</span>
            </button>
          )}
        </div>
      </section>

      {/* Middle 3-Card Bento Grid */}
      <section className="dash-bento-grid">
        {/* Card 1: Mixed Port & Default Routing Policy */}
        <div className="dash-card">
          <div className="dash-card-head">
            <div className="dash-card-title-wrap">
              <span className="dash-tile-icon is-blue">
                <GlobeIcon width={16} height={16} />
              </span>
              <span className="dash-card-title">{t("dash.generalTitle")}</span>
            </div>
            <button
              type="button"
              className={`dash-chip-toggle ${mixedEnabled ? "is-on" : ""}`}
              disabled={serviceOffline || !mihomoCfg || mihomoPending}
              onClick={() =>
                onSaveMihomoPatch({ mixed_port_enabled: !mixedEnabled })
              }
              title={mixedHintText}
            >
              <span className="mono">:{mixedPort}</span>
            </button>
          </div>

          <div className="dash-pill-row">
            <span className="dash-pill-label">{t("dash.coreModeLabel")}</span>
            <div className="dash-seg-group">
              {(
                [
                  ["rule", t("mihomo.modeRuleShort")],
                  ["global", t("mihomo.modeGlobalShort")],
                  ["direct", t("mihomo.modeDirectShort")],
                ] as [MihomoMode, string][]
              ).map(([m, label]) => (
                <button
                  key={m}
                  type="button"
                  disabled={serviceOffline || !mihomoCfg || mihomoPending}
                  className={`dash-seg-btn ${mihomoMode === m ? "active" : ""}`}
                  onClick={() => onSetMihomoMode(m)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div
            className={`dash-pill-row ${
              !mixedEnabled || mihomoMode !== "rule" ? "is-muted" : ""
            }`}
          >
            <span className="dash-pill-label">{t("dash.mixedDefaultLabel")}</span>
            <div className="dash-seg-group">
              {(
                [
                  ["direct", t("dash.policyDirect")],
                  ["proxy", t("dash.policyProxy")],
                  ["rule", t("dash.policyRule")],
                ] as [MixedDefaultPolicy, string][]
              ).map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  disabled={
                    serviceOffline ||
                    !mihomoCfg ||
                    mihomoPending ||
                    !mixedEnabled ||
                    mihomoMode !== "rule"
                  }
                  className={`dash-seg-btn ${mixedPolicy === val ? "active" : ""}`}
                  onClick={() => onSaveMihomoPatch({ mixed_default_policy: val })}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="dash-sub-hint mono">
            {mixedEnabled && mihomoMode !== "rule"
              ? t("dash.mixedRuleOnlyHint")
              : mixedHintText}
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
              className={`dash-chip-toggle ${mihomo?.enabled ? "is-on" : ""}`}
              disabled={serviceOffline || !mihomoCfg || mihomoPending}
              onClick={() =>
                onSaveMihomoPatch({ enabled: !mihomoCfg?.enabled })
              }
            >
              <span
                className={`status-dot ${
                  mihomo?.running
                    ? "ok"
                    : mihomo?.enabled
                      ? "warn"
                      : "neutral"
                }`}
              />
              <span>
                {mihomo?.running
                  ? mihomo.version ?? t("settings.mihomoStatusRunning")
                  : mihomo?.enabled
                    ? t("settings.mihomoStatusStopped")
                    : t("settings.mihomoStatusDisabled")}
              </span>
            </button>
          </div>

          <div className="dash-kv-list">
            <div className="dash-kv-row">
              <span className="dash-kv-key">{t("dash.wfpLocksLabel")}</span>
              <span className={`badge ${status?.wfp_active ? "ok" : "neutral"} mono`}>
                {status ? status.persistent_kill_switch_rules : "-"}
              </span>
            </div>
            <div className="dash-kv-row">
              <span className="dash-kv-key">{t("dash.ipv6GuardLabel")}</span>
              <span
                className={`badge ${
                  status?.config.block_ipv6_on_proxy ? "ok" : "neutral"
                }`}
              >
                {status
                  ? status.config.block_ipv6_on_proxy
                    ? t("dash.ipv6GuardOn")
                    : t("dash.ipv6GuardOff")
                  : "-"}
              </span>
            </div>
            <div
              className="dash-kv-row is-clickable"
              onClick={() => onNavigate("settings")}
            >
              <span className="dash-kv-key">{t("dash.dnsGuardLabel")}</span>
              {(() => {
                const dnsCfg = mihomoCfg?.dns;
                const active = Boolean(mihomo?.running && dnsCfg && dnsCfg.scope !== "off");
                if (!status) {
                  return <span className="badge neutral">-</span>;
                }
                if (!dnsCfg || dnsCfg.scope === "off") {
                  return <span className="badge neutral">{t("dash.dnsOff")}</span>;
                }
                const scopeLabel =
                  dnsCfg.scope === "system_transparent"
                    ? t("dash.dnsSystem")
                    : t("dash.dnsControlled");
                const modeLabel =
                  dnsCfg.enhanced_mode === "fake_ip"
                    ? t("dash.dnsFakeIp")
                    : t("dash.dnsRedirHost");
                const portSuffix = mihomo?.internal_dns_port
                  ? ` :${mihomo.internal_dns_port}`
                  : "";
                return (
                  <span
                    className={`badge ${active ? "ok" : "warn"} mono`}
                    title={
                      mihomo?.internal_dns_port
                        ? `127.0.0.1:${mihomo.internal_dns_port}`
                        : undefined
                    }
                  >
                    {`${scopeLabel} · ${modeLabel}${portSuffix}`}
                  </span>
                );
              })()}
            </div>
            <div
              className="dash-kv-row is-clickable"
              onClick={() => onNavigate("profiles")}
            >
              <span className="dash-kv-key">{t("dash.activeProfileLabel")}</span>
              <span
                className="dash-kv-val"
                title={mihomo?.active_profile_name ?? undefined}
              >
                {mihomo?.active_profile_name ?? t("dash.noProfileShort")}
              </span>
            </div>
          </div>
        </div>

        {/* Card 3: Live Stats & Uptime */}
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
                {status?.diagnostics?.total_proxied ?? 0}
              </div>
            </div>
            <div className="dash-live-subtile">
              <div className="dash-live-sublabel">{t("dash.liveApps")}</div>
              <div className="dash-live-num is-purple mono">
                {status?.active_tracked_pids ?? 0}
              </div>
            </div>
          </div>
          {mihomo?.running && (
            <div className="dash-telemetry-row mono">
              <span>
                {`↑ ${formatRate(mihomo.telemetry?.up_bytes_per_sec ?? 0)} · ↓ ${formatRate(mihomo.telemetry?.down_bytes_per_sec ?? 0)}`}
              </span>
              <span>
                {`${t("dash.coreMemLabel")} ${formatMemMb(mihomo.telemetry?.memory_bytes ?? 0)}`}
              </span>
            </div>
          )}
        </div>
      </section>

      {/* Bottom 3 Quick-Jump Metric Cards */}
      <section className="dash-metrics-grid">
        <div
          className="dash-metric-card"
          onClick={() => onNavigate("proxies")}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") onNavigate("proxies");
          }}
        >
          <div className="dash-metric-top">
            <span className="dash-tile-icon is-blue">
              <ServerIcon width={16} height={16} />
            </span>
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
          <div className="dash-metric-value mono">{totalProxiesMetric}</div>
          <div className="dash-metric-label">{t("dash.metricProxies")}</div>
        </div>

        <div
          className="dash-metric-card"
          onClick={() => onNavigate("rules")}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") onNavigate("rules");
          }}
        >
          <div className="dash-metric-top">
            <span className="dash-tile-icon is-magenta">
              <RulesIcon width={16} height={16} />
            </span>
            <button
              type="button"
              className="dash-plus-btn"
              aria-label={t("rules.newRule")}
              onClick={(e) => {
                e.stopPropagation();
                onNavigate("rules", { openNewRule: true });
              }}
            >
              <PlusIcon width={14} height={14} />
            </button>
          </div>
          <div className="dash-metric-value mono">{rulesCount}</div>
          <div className="dash-metric-label">{t("dash.metricRules")}</div>
        </div>

        <div
          className="dash-metric-card"
          onClick={() => onNavigate("profiles")}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") onNavigate("profiles");
          }}
        >
          <div className="dash-metric-top">
            <span className="dash-tile-icon is-amber">
              <LayersIcon width={16} height={16} />
            </span>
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
          <div className="dash-metric-value mono">{profiles.length}</div>
          <div className="dash-metric-label">{t("dash.metricProfiles")}</div>
        </div>
      </section>
    </>
  );
}
