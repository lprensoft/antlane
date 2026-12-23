import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  TRAFFIC_MIXED_PORT_KEY,
  parseTrafficCustomListenerKey,
  type ConnectionEvent,
  type EngineStatus,
  type Locale,
} from "../types";
import { GlobeIcon, InfoIcon, ServerIcon, ShieldIcon, TrashIcon } from "../components/Icons";
import { CompactProcessIcon, RuleAppIcon } from "../components/RuleAppIcon";
import {
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  Modal,
  PageHeader,
  SearchInput,
  SegmentedControl,
  ToggleSwitch,
} from "../components/ui";

type DecisionFilter = "all" | "proxy" | "block" | "direct";
type SearchMatchMode = "include" | "exclude";

interface CompactConnectionRow {
  event: ConnectionEvent;
  count: number;
}

interface DecisionMeta {
  labelKey: TranslationKey;
  tipKey: TranslationKey;
  badgeClass: string;
  noteTone: "danger" | "warn" | "accent";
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
    "direct_bypass",
    {
      labelKey: "conn.decision.direct_bypass",
      tipKey: "conn.decisionTip.direct_bypass",
      badgeClass: "direct_bypass",
      noteTone: "accent",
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
  "LAN",
  "HTTP",
  "HTTPS",
  "SOCKS5",
]);

function formatLogTime(timestampMs: number, locale: Locale): string {
  return new Date(timestampMs).toLocaleTimeString(locale, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
}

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

type TranslateFn = (
  key: TranslationKey,
  vars?: Record<string, string | number>,
) => string;

function resolveEffectiveDecision(ev: ConnectionEvent, t: TranslateFn) {
  const baseDec = ev.decision.trim().toLowerCase();
  const outbound = ev.mihomo_outbound?.trim() ?? "";
  if (baseDec === "proxy" && outbound) {
    const upperOut = outbound.toUpperCase();
    const ruleLabel = ev.mihomo_rule?.trim() || "-";
    if (upperOut === "DIRECT") {
      return {
        label: t("conn.decision.mihomoDirect"),
        tooltip: `${t("conn.decisionTip.mihomoDirect", { rule: ruleLabel })}\n[${ev.decision} → DIRECT]`,
        badgeClass: "direct",
        noteTone: "danger" as const,
        filterGroup: "direct" as "proxy" | "direct" | "block" | null,
      };
    }
    if (upperOut === "REJECT" || upperOut === "REJECT-DROP") {
      return {
        label: t("conn.decision.mihomoReject"),
        tooltip: `${t("conn.decisionTip.mihomoReject", { rule: ruleLabel })}\n[${ev.decision} → ${upperOut}]`,
        badgeClass: "block",
        noteTone: "danger" as const,
        filterGroup: "block" as "proxy" | "direct" | "block" | null,
      };
    }
    return {
      label: t("conn.decision.proxy"),
      tooltip: `${t("conn.decisionTip.mihomoProxy", { outbound, rule: ruleLabel })}\n[${ev.decision} → ${outbound}]`,
      badgeClass: "proxy",
      noteTone: "danger" as const,
      filterGroup: "proxy" as "proxy" | "direct" | "block" | null,
    };
  }
  return resolveDecisionDisplay(ev.decision, t);
}

function formatEventNote(raw: string, t: (key: TranslationKey) => string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const key = KNOWN_EVENT_REASONS.get(trimmed);
  return key ? t(key) : trimmed;
}

interface ConnectionsPageProps {
  status: EngineStatus | null;
  events: ConnectionEvent[];
  recordingLogs: boolean;
  serviceOffline: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  locale: Locale;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onToggleRecordingLogs: (next: boolean) => void;
  onClearEvents: () => void;
  onError: (msg: string | null) => void;
  onScrollContainerChange?: (el: HTMLElement | null) => void;
}

export function ConnectionsPage({
  status,
  events,
  recordingLogs,
  serviceOffline,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  locale,
  t,
  onToggleRecordingLogs,
  onClearEvents,
  onError,
  onScrollContainerChange,
}: ConnectionsPageProps) {
  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const [eventSearch, setEventSearch] = useState("");
  const [eventMatchMode, setEventMatchMode] = useState<SearchMatchMode>("include");
  const [decisionFilter, setDecisionFilter] = useState<DecisionFilter>("all");
  const [selectedLogRow, setSelectedLogRow] = useState<CompactConnectionRow | null>(null);
  const seenIdsRef = useRef<Set<number> | null>(null);
  const [freshUntil, setFreshUntil] = useState<Map<number, number>>(() => new Map());

  useEffect(() => {
    if (events.length === 0) return;
    if (seenIdsRef.current === null) {
      seenIdsRef.current = new Set(events.map((ev) => ev.id));
      return;
    }
    const added: number[] = [];
    for (const ev of events) {
      if (!seenIdsRef.current.has(ev.id)) {
        seenIdsRef.current.add(ev.id);
        added.push(ev.id);
      }
    }
    if (seenIdsRef.current.size > 2000) {
      seenIdsRef.current = new Set(events.map((ev) => ev.id));
    }
    if (added.length === 0) return;
    const now = Date.now();
    const expiry = now + 1500;
    setFreshUntil((prev) => {
      const next = new Map<number, number>();
      for (const [id, exp] of prev) {
        if (exp > now) next.set(id, exp);
      }
      for (const id of added) {
        next.set(id, expiry);
      }
      return next;
    });
  }, [events]);

  useEffect(() => {
    if (freshUntil.size === 0) return;
    let earliest = Infinity;
    for (const exp of freshUntil.values()) {
      if (exp < earliest) earliest = exp;
    }
    if (!Number.isFinite(earliest)) return;
    const delay = Math.max(50, earliest - Date.now());
    const timer = window.setTimeout(() => {
      const now = Date.now();
      setFreshUntil((prev) => {
        let changed = false;
        const next = new Map<number, number>();
        for (const [id, exp] of prev) {
          if (exp > now) {
            next.set(id, exp);
          } else {
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    }, delay);
    return () => window.clearTimeout(timer);
  }, [freshUntil]);

  const setListEl = useCallback(
    (el: HTMLDivElement | null) => {
      onScrollContainerChange?.(el);
    },
    [onScrollContainerChange],
  );

  const customListenerNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of status?.config.custom_listeners ?? []) {
      map.set(item.id.toLowerCase(), item.name);
    }
    return map;
  }, [status?.config.custom_listeners]);

  const resolveCustomInboundLabel = useCallback(
    (rawKey?: string | null, fallbackName?: string | null): string | null => {
      const id = parseTrafficCustomListenerKey(rawKey);
      if (!id) return null;
      return (
        customListenerNameById.get(id.toLowerCase()) ||
        fallbackName?.trim() ||
        t("conn.customInboundLabel")
      );
    },
    [customListenerNameById, t],
  );

  const ruleIconByName = useMemo(() => {
    const map = new Map<
      string,
      { exePath?: string; packageFamily?: string } | null
    >();
    for (const r of status?.config.rules ?? []) {
      const icon =
        r.match_mode === "executable_path"
          ? { exePath: r.pattern }
          : r.match_mode === "package_family"
            ? { packageFamily: r.pattern }
            : null;
      if (!map.has(r.name)) {
        map.set(r.name, icon);
        continue;
      }
      const prev = map.get(r.name);
      if (
        !prev ||
        !icon ||
        prev.exePath !== icon.exePath ||
        prev.packageFamily !== icon.packageFamily
      ) {
        map.set(r.name, null);
      }
    }
    return map;
  }, [status]);

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    return [...events].reverse().filter((ev) => {
      const dec = ev.decision.trim().toLowerCase();
      const effectiveDecision = resolveEffectiveDecision(ev, t);
      if (
        decisionFilter !== "all" &&
        effectiveDecision.filterGroup !== decisionFilter
      ) {
        return false;
      }
      if (!q) return true;
      const decisionLabel = effectiveDecision.label.toLowerCase();
      const rawNote = ev.error?.trim() ?? "";
      const localizedNote = rawNote ? (formatEventNote(rawNote, t) ?? "") : "";
      const noteMatch = rawNote
        ? rawNote.toLowerCase().includes(q) || localizedNote.toLowerCase().includes(q)
        : false;
      const customInboundLabel = resolveCustomInboundLabel(
        ev.process_name,
        ev.rule_name,
      );
      const localizedAppLabel =
        ev.process_name === TRAFFIC_MIXED_PORT_KEY
          ? t("conn.mixedPortLabel").toLowerCase()
          : customInboundLabel
            ? customInboundLabel.toLowerCase()
            : ev.process_name.toLowerCase();
      const targetEndpoint = ev.dst_ip ? `${ev.dst_ip}:${ev.dst_port}` : "";
      const matched =
        localizedAppLabel.includes(q) ||
        ev.process_name.toLowerCase().includes(q) ||
        ev.process_path.toLowerCase().includes(q) ||
        (ev.pid > 0 && String(ev.pid).includes(q)) ||
        (ev.root_process_name?.toLowerCase().includes(q) ?? false) ||
        (ev.domain_sni
          ? `${ev.domain_sni}:${ev.dst_port}`.toLowerCase().includes(q)
          : false) ||
        targetEndpoint.toLowerCase().includes(q) ||
        ev.protocol.toLowerCase().includes(q) ||
        (ev.rule_name?.toLowerCase().includes(q) ?? false) ||
        (ev.mihomo_outbound?.toLowerCase().includes(q) ?? false) ||
        (ev.mihomo_rule?.toLowerCase().includes(q) ?? false) ||
        (ev.mihomo_chains?.some((c) => c.toLowerCase().includes(q)) ?? false) ||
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
        ev.mihomo_outbound ?? "",
        ev.mihomo_rule ?? "",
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

  const activeSelectedRow = selectedLogRow
    ? (compactEvents.find((r) => r.event.id === selectedLogRow.event.id) ??
        selectedLogRow)
    : null;

  const detail = activeSelectedRow
    ? (() => {
        const ev = activeSelectedRow.event;
        const decision = resolveEffectiveDecision(ev, t);
        const rawError = ev.error?.trim() ?? "";
        const note = rawError ? formatEventNote(rawError, t) : null;
        const isDnsProxy = ev.decision.trim().toLowerCase() === "dns_proxy";
        return {
          ev,
          decision,
          rawError,
          note,
          isDnsProxy,
          count: activeSelectedRow.count,
        };
      })()
    : null;

  const headerSubtitle = status?.diagnostics
    ? t("conn.diagSummary", {
        relay: status.diagnostics.relay_port,
        nat: status.diagnostics.nat_entries.toLocaleString("en-US"),
        jobs: status.diagnostics.active_jobs.toLocaleString("en-US"),
        proxied: status.diagnostics.total_proxied.toLocaleString("en-US"),
        blocked: status.diagnostics.total_blocked.toLocaleString("en-US"),
      })
    : status?.user_scoped && status.total_connections != null
      ? t("conn.userDiagSummary", {
          total: status.total_connections.toLocaleString("en-US"),
          proxied: (status.total_proxied ?? 0).toLocaleString("en-US"),
          blocked: (status.total_blocked ?? 0).toLocaleString("en-US"),
        })
      : undefined;

  return (
    <>
      <PageHeader
        title={t("conn.title")}
        subtitle={
          headerSubtitle ? (
            <span className="conn-stat-line">{headerSubtitle}</span>
          ) : undefined
        }
        actions={
          <Button
            size="sm"
            disabled={serviceOffline || isElevated !== true}
            title={adminTip}
            onClick={async () => {
              onError(null);
              try {
                await api.clearEvents();
                seenIdsRef.current = new Set();
                setFreshUntil(new Map());
                onClearEvents();
                setSelectedLogRow(null);
              } catch (err) {
                onError(String(err));
              }
            }}
          >
            <TrashIcon />
            <span>{t("conn.clearLogs")}</span>
          </Button>
        }
      />

      {!serviceOffline && isElevated === false && (
        <Banner
          tone="info"
          compact
          icon={<ShieldIcon />}
          title={t("conn.userScopedTitle")}
          description={t("conn.userScopedDesc")}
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
          <SearchInput
            size="sm"
            value={eventSearch}
            onChange={setEventSearch}
            placeholder={t("conn.searchPlaceholder")}
          />
        </div>

        <div className="conn-toolbar-right">
          <SegmentedControl<DecisionFilter>
            tone="surface"
            size="sm"
            value={decisionFilter}
            onChange={setDecisionFilter}
            ariaLabel={t("conn.filterAria")}
            options={[
              { value: "all", label: t("conn.filterAll") },
              { value: "proxy", label: t("conn.filterProxy") },
              { value: "direct", label: t("conn.filterDirect") },
              { value: "block", label: t("conn.filterBlock") },
            ]}
          />

          <div className={`conn-recording-toggle ${recordingLogs ? "is-recording" : ""}`}>
            <span className="conn-recording-dot" aria-hidden="true" />
            <span className="conn-recording-label">
              {recordingLogs ? t("conn.recording") : t("conn.paused")}
            </span>
            <ToggleSwitch
              size="sm"
              checked={recordingLogs}
              disabled={serviceOffline}
              onChange={onToggleRecordingLogs}
              ariaLabel={t("conn.recordingAria")}
            />
          </div>
        </div>
      </div>

      <div className="conn-log-card">
        {compactEvents.length === 0 ? (
          <EmptyState
            description={
              !serviceOffline && isElevated === false
                ? t("conn.userScopedEmptyText")
                : t("conn.emptyText")
            }
          />
        ) : (
          <div className="conn-log-list" role="list" ref={setListEl}>
            {compactEvents.map((row) => {
              const ev = row.event;
              const isMixedEvent = ev.process_name === TRAFFIC_MIXED_PORT_KEY;
              const isWslEvent = ev.process_name === "WSL 2";
              const customInboundLabel = resolveCustomInboundLabel(
                ev.process_name,
                ev.rule_name,
              );
              const isCustomInboundEvent = customInboundLabel !== null;
              const isVirtualEvent =
                isMixedEvent || isWslEvent || isCustomInboundEvent;
              const decision = resolveEffectiveDecision(ev, t);
              const rawError = ev.error?.trim() ?? "";
              const note = rawError ? formatEventNote(rawError, t) : null;
              const isDnsProxy = ev.decision.trim().toLowerCase() === "dns_proxy";
              const protoDisplay = isDnsProxy ? "DNS" : ev.protocol.toUpperCase();
              const hasDistinctRoot = Boolean(
                !isVirtualEvent &&
                  ev.root_process_name &&
                  ev.root_process_name.toLowerCase() !==
                    ev.process_name.toLowerCase(),
              );
              const ruleIcon =
                !isVirtualEvent && ev.rule_name
                  ? (ruleIconByName.get(ev.rule_name) ?? undefined)
                  : undefined;
              const iconExePath =
                (hasDistinctRoot ? ruleIcon?.exePath : undefined) ??
                ev.process_path;
              const iconPackageFamily = ruleIcon?.packageFamily;
              const showPort = ev.dst_port > 0 && !(isDnsProxy && ev.dst_port === 53);
              const portLabel = showPort ? `:${ev.dst_port}` : "";
              const targetHostText = ev.domain_sni
                ? ev.domain_sni
                : ev.dst_ip || "-";
              const targetDisplay = ev.domain_sni
                ? `${ev.domain_sni}${portLabel}`
                : ev.dst_ip
                  ? `${ev.dst_ip}${portLabel}`
                  : "-";
              const targetTitle = isDnsProxy
                ? ev.domain_sni
                  ? t("conn.dnsProxyTargetTip", {
                      domain: ev.domain_sni,
                      origIp: ev.dst_ip,
                      port: ev.dst_port,
                    })
                  : t("conn.dnsProxyRawTip", {
                      origIp: ev.dst_ip,
                      port: ev.dst_port,
                    })
                : ev.domain_sni && ev.dst_ip
                  ? `${ev.domain_sni}${portLabel} (${ev.dst_ip})`
                  : targetDisplay;
              const processTitle = isMixedEvent
                ? t("conn.mixedPortLabel")
                : isWslEvent
                  ? t("conn.wslProxyLabel")
                  : customInboundLabel
                    ? `${customInboundLabel} (${t("conn.customInboundLabel")})`
                    : hasDistinctRoot
                  ? `${ev.root_process_name} · ${ev.process_name} (PID ${ev.pid})\n${ev.process_path}`
                  : `${ev.process_name} (PID ${ev.pid})\n${ev.process_path}`;
              const lane = decision.filterGroup ?? "neutral";

              return (
                <div
                  key={ev.id}
                  role="listitem"
                  data-lane={lane}
                  className={`conn-log-row ${freshUntil.has(ev.id) ? "is-new" : ""}`}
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
                  <span className="conn-proto mono">{protoDisplay}</span>
                  <span className="conn-log-app" title={processTitle}>
                    {isMixedEvent ? (
                      <>
                        <span className="conn-app-icon is-fallback">
                          <GlobeIcon width={12} height={12} />
                        </span>
                        <span className="conn-app-primary">
                          {t("conn.mixedPortLabel")}
                        </span>
                      </>
                    ) : isWslEvent ? (
                      <>
                        <span className="conn-app-icon is-fallback">
                          <GlobeIcon width={12} height={12} />
                        </span>
                        <span className="conn-app-primary">
                          {t("conn.wslProxyLabel")}
                        </span>
                      </>
                    ) : customInboundLabel ? (
                      <>
                        <span className="conn-app-icon is-fallback is-inbound">
                          <ServerIcon width={12} height={12} />
                        </span>
                        <span className="conn-app-primary">
                          {customInboundLabel}
                        </span>
                      </>
                    ) : (
                      <>
                        <CompactProcessIcon
                          exePath={iconExePath}
                          packageFamily={iconPackageFamily}
                        />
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
                      </>
                    )}
                  </span>
                  <span className="conn-log-arrow" aria-hidden="true">
                    →
                  </span>
                  <span className="conn-log-target mono" title={targetTitle}>
                    <span
                      className={`conn-target-host ${ev.domain_sni ? "" : "is-ip"}`}
                    >
                      {targetHostText}
                      {showPort && (
                        <span className="conn-target-port">:{ev.dst_port}</span>
                      )}
                    </span>
                    {row.count > 1 && (
                      <span className="conn-repeat-count mono">×{row.count}</span>
                    )}
                  </span>
                  <span className="conn-log-meta">
                    {ev.rule_name && (
                      <span className="conn-rule-text" title={ev.rule_name}>
                        {ev.rule_name}
                      </span>
                    )}
                    {ev.mihomo_outbound &&
                      !["DIRECT", "REJECT", "REJECT-DROP"].includes(
                        ev.mihomo_outbound.toUpperCase(),
                      ) &&
                      ev.mihomo_outbound !== ev.rule_name && (
                        <span
                          className="conn-outbound-text"
                          title={[
                            ev.mihomo_chains && ev.mihomo_chains.length > 0
                              ? [...ev.mihomo_chains].reverse().join(" → ")
                              : ev.mihomo_outbound,
                            ev.mihomo_rule,
                          ]
                            .filter(Boolean)
                            .join("\n")}
                        >
                          {ev.mihomo_outbound}
                        </span>
                      )}
                    <span
                      className={`conn-action-cell is-${lane}`}
                      title={decision.tooltip}
                    >
                      <span className="conn-action-dot" aria-hidden="true" />
                      <span>{decision.label}</span>
                    </span>
                    <button
                      type="button"
                      className={`conn-info-btn ${
                        note
                          ? decision.noteTone === "warn"
                            ? "has-warn"
                            : decision.noteTone === "accent"
                              ? "has-accent"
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

      <Modal
        open={Boolean(detail)}
        onClose={() => setSelectedLogRow(null)}
        cardClassName="is-compact"
        ariaLabel={t("conn.detailTitle")}
        headerLead={
          detail ? (
            detail.ev.process_name === TRAFFIC_MIXED_PORT_KEY ||
            detail.ev.process_name === "WSL 2" ? (
              <span className="conn-app-icon is-fallback">
                <GlobeIcon width={16} height={16} />
              </span>
            ) : parseTrafficCustomListenerKey(detail.ev.process_name) ? (
              <span className="conn-app-icon is-fallback is-inbound">
                <ServerIcon width={16} height={16} />
              </span>
            ) : (
              <RuleAppIcon
                matchMode="executable_path"
                pattern={detail.ev.process_path}
                iconTone="info"
                fallbackPackageFamily={
                  detail.ev.rule_name
                    ? (ruleIconByName.get(detail.ev.rule_name)?.packageFamily ??
                      undefined)
                    : undefined
                }
              />
            )
          ) : undefined
        }
        title={t("conn.detailTitle")}
        subtitle={
          detail ? (
            detail.ev.process_name === TRAFFIC_MIXED_PORT_KEY ? (
              <span className="mono">{t("conn.mixedPortLabel")}</span>
            ) : detail.ev.process_name === "WSL 2" ? (
              <span className="mono">{t("conn.wslProxyLabel")}</span>
            ) : resolveCustomInboundLabel(
                detail.ev.process_name,
                detail.ev.rule_name,
              ) ? (
              <span className="mono">
                {resolveCustomInboundLabel(
                  detail.ev.process_name,
                  detail.ev.rule_name,
                )}
              </span>
            ) : (
              <span className="mono">
                {detail.ev.process_name} (PID {detail.ev.pid})
              </span>
            )
          ) : undefined
        }
        headerActions={
          <Button size="sm" onClick={() => setSelectedLogRow(null)}>
            {t("common.close")}
          </Button>
        }
        bodyClassName="modal-body conn-detail-body"
      >
        {detail && (
          <div className="conn-detail-grid">
            <div className="conn-detail-row">
              <span className="conn-detail-label">{t("conn.detailTime")}</span>
              <span className="conn-detail-value mono">
                {new Date(detail.ev.timestamp_ms).toLocaleString(locale, {
                  hourCycle: "h23",
                })}
              </span>
            </div>
            <div className="conn-detail-row">
              <span className="conn-detail-label">{t("conn.detailProto")}</span>
              <span className="conn-detail-value mono">
                {detail.ev.protocol.toUpperCase()}
              </span>
            </div>
            <div className="conn-detail-row">
              <span className="conn-detail-label">{t("conn.detailProcess")}</span>
              <span className="conn-detail-value mono">
                {detail.ev.process_name === TRAFFIC_MIXED_PORT_KEY
                  ? t("conn.mixedPortLabel")
                  : detail.ev.process_name === "WSL 2"
                    ? t("conn.wslProxyLabel")
                    : resolveCustomInboundLabel(
                        detail.ev.process_name,
                        detail.ev.rule_name,
                      ) ?? `${detail.ev.process_name} (PID ${detail.ev.pid})`}
              </span>
            </div>
            {detail.ev.root_process_name && (
              <div className="conn-detail-row">
                <span className="conn-detail-label">{t("conn.detailInherited")}</span>
                <span className="conn-detail-value mono">
                  {detail.ev.root_process_name}
                </span>
              </div>
            )}
            {detail.ev.process_path && (
              <div className="conn-detail-row">
                <span className="conn-detail-label">{t("conn.detailPath")}</span>
                <span className="conn-detail-value mono">{detail.ev.process_path}</span>
              </div>
            )}
            <div className="conn-detail-row">
              <span className="conn-detail-label">{t("conn.detailTarget")}</span>
              <span className="conn-detail-value mono">
                {detail.ev.domain_sni
                  ? `${detail.ev.domain_sni}${detail.ev.dst_port > 0 ? `:${detail.ev.dst_port}` : ""}`
                  : detail.ev.dst_ip
                    ? `${detail.ev.dst_ip}${detail.ev.dst_port > 0 ? `:${detail.ev.dst_port}` : ""}`
                    : "-"}
              </span>
            </div>
            <div className="conn-detail-row">
              <span className="conn-detail-label">
                {detail.isDnsProxy ? t("conn.detailOrigDnsIp") : t("conn.detailIp")}
              </span>
              <div className="conn-detail-value">
                <span className="mono">
                  {detail.ev.dst_ip
                    ? `${detail.ev.dst_ip}${detail.ev.dst_port > 0 ? `:${detail.ev.dst_port}` : ""}`
                    : "-"}
                </span>
                {detail.isDnsProxy && (
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                    {t("conn.detailOrigDnsRedirectNote")}
                  </div>
                )}
              </div>
            </div>
            <div className="conn-detail-row">
              <span className="conn-detail-label">{t("conn.detailDecision")}</span>
              <div className="conn-detail-value">
                <span
                  className={`badge decision-badge ${detail.decision.badgeClass}`}
                  title={detail.decision.tooltip}
                >
                  {detail.decision.label}
                </span>
                {detail.decision.tooltip && (
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>
                    {detail.decision.tooltip}
                  </div>
                )}
              </div>
            </div>
            <div className="conn-detail-row">
              <span className="conn-detail-label">{t("conn.detailRule")}</span>
              <span className="conn-detail-value">{detail.ev.rule_name ?? "-"}</span>
            </div>
            {detail.ev.mihomo_outbound && (
              <div className="conn-detail-row">
                <span className="conn-detail-label">
                  {t("conn.detailMihomoOutbound")}
                </span>
                <div className="conn-detail-value">
                  <span className="mono">{detail.ev.mihomo_outbound}</span>
                  {detail.ev.mihomo_chains &&
                    detail.ev.mihomo_chains.length > 1 && (
                      <div
                        className="muted mono"
                        style={{ fontSize: 11, marginTop: 3 }}
                      >
                        {[...detail.ev.mihomo_chains].reverse().join(" → ")}
                      </div>
                    )}
                </div>
              </div>
            )}
            {detail.ev.mihomo_rule && (
              <div className="conn-detail-row">
                <span className="conn-detail-label">
                  {t("conn.detailMihomoRule")}
                </span>
                <span className="conn-detail-value mono">
                  {detail.ev.mihomo_rule}
                </span>
              </div>
            )}
            {detail.count > 1 && (
              <div className="conn-detail-row">
                <span className="conn-detail-label">{t("conn.detailCount")}</span>
                <span className="conn-detail-value mono">×{detail.count}</span>
              </div>
            )}
            {detail.note && (
              <div className="conn-detail-row">
                <span className="conn-detail-label">{t("conn.detailNote")}</span>
                <div className="conn-detail-value">
                  <div
                    className={
                      detail.decision.noteTone === "warn"
                        ? "text-warn"
                        : detail.decision.noteTone === "accent"
                          ? "text-accent"
                          : "text-danger"
                    }
                    title={detail.note !== detail.rawError ? detail.rawError : undefined}
                  >
                    {detail.note}
                  </div>
                  {detail.note !== detail.rawError && (
                    <div
                      className="muted mono"
                      style={{ fontSize: 11, marginTop: 3 }}
                    >
                      {detail.rawError}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </Modal>
    </>
  );
}
