import type { TranslationKey } from "./i18n";
import {
  parseCustomProxyMihomoName,
  type AppRule,
  type ConnectionDiagnosticCode,
  type ConnectionEvent,
  type EngineStatus,
  type ProxyServerConfig,
} from "./types";

export type ConnectionQuickAction =
  | { kind: "allow_quic"; labelKey: TranslationKey; ruleId: string; presetId: string }
  | { kind: "disable_block_ipv6"; labelKey: TranslationKey }
  | { kind: "start_mihomo"; labelKey: TranslationKey }
  | {
      kind: "edit_rule";
      labelKey: TranslationKey;
      ruleId: string;
      presetId: string;
      section?: "split_lanes" | "exit_guard" | "process_filter" | "target";
    }
  | {
      kind: "accept_exit_baseline";
      labelKey: TranslationKey;
      ruleId: string;
      presetId: string;
    }
  | {
      kind: "pause_exit_guard";
      labelKey: TranslationKey;
      ruleId: string;
      presetId: string;
      durationMinutes: number;
    }
  | {
      kind: "create_rule";
      labelKey: TranslationKey;
      exePath: string;
      processName: string;
    }
  | { kind: "open_settings"; labelKey: TranslationKey };

export interface ConnectionDiagnosis {
  code: ConnectionDiagnosticCode;
  tone: "danger" | "warn" | "info";
  titleKey: TranslationKey;
  descKey: TranslationKey;
  descParams?: Record<string, string | number>;
  readOnlyHintKey?: TranslationKey;
  actions: ConnectionQuickAction[];
}

export type RuleQuicUnsupportedReason = "http" | "udp_disabled" | null;

/**
 * Checks whether a single proxy target (main rule `mihomo_target` or split-lane
 * `target.mihomo_target`) forbids UDP/QUIC (`http` protocol or `udp_enabled === false`).
 */
export function getTargetQuicUnsupportedReason(
  mihomoTarget: string | null | undefined,
  proxies: readonly Pick<ProxyServerConfig, "id" | "protocol" | "udp_enabled">[] | undefined,
): RuleQuicUnsupportedReason {
  if (!proxies?.length) {
    return null;
  }
  const customId = parseCustomProxyMihomoName(mihomoTarget);
  if (!customId) return null;
  const proxy = proxies.find((p) => p.id.toLowerCase() === customId.toLowerCase());
  if (!proxy) return null;
  if (proxy.protocol === "http") return "http";
  if (!proxy.udp_enabled) return "udp_disabled";
  return null;
}

/**
 * Shared helper matching RulesPage.tsx: checks whether a proxy rule supports QUIC/UDP.
 * Checks the main target first; if unsupported, allows QUIC if at least one ENABLED split
 * lane uses `builtin_auto` or a UDP-capable proxy target.
 */
export function getRuleQuicUnsupportedReason(
  rule: Pick<AppRule, "action" | "mihomo_target" | "split_lanes"> | null | undefined,
  proxies: readonly Pick<ProxyServerConfig, "id" | "protocol" | "udp_enabled">[] | undefined,
): RuleQuicUnsupportedReason {
  if (!rule || rule.action.type !== "proxy" || !proxies?.length) {
    return null;
  }
  const mainReason = getTargetQuicUnsupportedReason(rule.mihomo_target, proxies);
  if (mainReason === null) {
    return null;
  }
  const hasUdpCapableEnabledLane = (rule.split_lanes ?? []).some(
    (lane) =>
      lane.enabled &&
      (lane.target.type === "builtin_auto" ||
        (lane.target.type === "proxy" &&
          getTargetQuicUnsupportedReason(lane.target.mihomo_target, proxies) === null)),
  );
  return hasUdpCapableEnabledLane ? null : mainReason;
}

export function resolveFinalAllowQuicForRuleSave(params: {
  actionType: "proxy" | "direct" | "block";
  allowQuic: boolean;
  mihomoTarget?: string | null;
  splitLanes: AppRule["split_lanes"];
  proxies: readonly Pick<ProxyServerConfig, "id" | "protocol" | "udp_enabled">[] | undefined;
}): boolean {
  if (params.actionType !== "proxy" || !params.allowQuic) {
    return false;
  }
  return (
    getRuleQuicUnsupportedReason(
      {
        action: { type: "proxy", proxy_id: "" },
        mihomo_target: params.mihomoTarget,
        split_lanes: params.splitLanes,
      },
      params.proxies,
    ) === null
  );
}

export function inferDiagnosticCodeFromLegacyEvent(
  ev: Pick<
    ConnectionEvent,
    | "decision"
    | "error"
    | "diagnostic_code"
    | "dst_port"
    | "rule_name"
    | "shim_name"
    | "inheritance_source"
  >,
): ConnectionDiagnosticCode | null {
  if (ev.diagnostic_code) return ev.diagnostic_code;
  const dec = (ev.decision ?? "").trim().toUpperCase();
  // Never diagnose allow/success decisions (especially DNS_PROXY) as failures.
  if (
    dec === "DNS_PROXY" ||
    dec === "PROXY" ||
    dec === "DIRECT" ||
    dec === "DEFAULT_PROXY" ||
    dec === "LOCAL_BYPASS" ||
    dec === "LAN_DIRECT" ||
    dec === "DIRECT_BYPASS" ||
    dec === "MIHOMO_BYPASS" ||
    dec === "UNKNOWN_PID_BYPASS"
  ) {
    return null;
  }

  const rawErr = ev.error ?? "";
  const errLc = rawErr.toLowerCase();
  const isSystemDns = (ev.rule_name ?? "").trim().toLowerCase() === "system dns";
  const isDnsFailClosed =
    isSystemDns ||
    (errLc.includes("dns") &&
      (errLc.includes("fail-closed") ||
        errLc.includes("fail closed") ||
        errLc.includes("dns kill switch") ||
        errLc.includes("tcp/53") ||
        errLc.includes("udp/53") ||
        errLc.includes("dot/doq") ||
        errLc.includes("dot (853)") ||
        errLc.includes("ipv6 dns") ||
        errLc.includes("unavailable") ||
        errLc.includes("offline") ||
        rawErr.includes("失败封闭") ||
        rawErr.includes("不可用") ||
        rawErr.includes("未运行")));

  if (dec === "QUIC_FALLBACK_DROP") {
    if (
      errLc.includes("udp blocked to enforce tcp fallback") ||
      (typeof ev.dst_port === "number" && ev.dst_port > 0 && ev.dst_port !== 443)
    ) {
      return "upstream_udp_unsupported";
    }
    return "quic_fallback_drop";
  }
  if (dec === "IPV6_BLOCK") {
    if (
      ev.dst_port === 53 ||
      errLc.includes("transparent dns") ||
      errLc.includes("ipv6 dns (53)") ||
      errLc.includes("managed dns") ||
      errLc.includes("dot (853)")
    ) {
      return "ipv6_dns_redirect_drop";
    }
    if (
      errLc.includes("strict cli session") ||
      errLc.includes("strict session")
    ) {
      return "ipv6_strict_session_drop";
    }
    return "ipv6_anti_leak_drop";
  }
  if (dec === "EXIT_GUARD_BLOCK") return "exit_guard_tripped";
  if (dec === "KILL_SWITCH_DROP") {
    if (errLc.includes("exit guard") || rawErr.includes("出口守卫")) {
      return "exit_guard_tripped";
    }
    if (isDnsFailClosed) {
      return "dns_fail_closed_drop";
    }
    if (
      errLc.includes("stale") ||
      errLc.includes("cross-profile") ||
      rawErr.includes("跨订阅") ||
      rawErr.includes("目标已失效") ||
      rawErr.includes("绑定失效")
    ) {
      return "stale_cross_profile_target";
    }
    if (
      errLc.includes("direct") ||
      errLc.includes("direct_mode") ||
      rawErr.includes("直连")
    ) {
      return "kill_switch_direct_blocked";
    }
    return "kill_switch_core_offline";
  }
  if (dec === "PROXY_ERROR") {
    if (
      errLc.includes("stale") ||
      errLc.includes("cross-profile") ||
      rawErr.includes("跨订阅") ||
      rawErr.includes("目标已失效")
    ) {
      return "stale_cross_profile_target";
    }
    return "upstream_proxy_error";
  }
  if (dec === "BLOCK") {
    if (isDnsFailClosed) {
      return "dns_fail_closed_drop";
    }
    return null;
  }
  if (
    dec === "DNS_BLOCK" ||
    dec === "DNS_FAIL_CLOSED" ||
    dec === "DNS_DROP" ||
    dec === "DNS_ERROR"
  ) {
    return "dns_fail_closed_drop";
  }
  if (dec === "DEFAULT_DIRECT" || dec === "UNMATCHED_DIRECT") {
    return "unmatched_direct";
  }
  return null;
}

/**
 * Returns the matched rule ONLY when the event belongs to the active preset
 * AND matches by exact `rule_id` (never falls back to `rule_name`).
 */
export function resolveVerifiedEventRule(
  ev: Pick<ConnectionEvent, "preset_id" | "rule_id">,
  status: EngineStatus | null,
  activePresetId?: string | null,
): AppRule | null {
  const effectiveActive = activePresetId ?? status?.active_preset_id ?? null;
  if (!effectiveActive || !ev.preset_id || ev.preset_id !== effectiveActive) {
    return null;
  }
  if (!ev.rule_id || !status?.config?.rules) {
    return null;
  }
  return status.config.rules.find((r) => r.id === ev.rule_id) ?? null;
}

export function diagnoseConnectionEvent(
  ev: ConnectionEvent,
  status: EngineStatus | null,
  activePresetId?: string | null,
): ConnectionDiagnosis | null {
  const code = inferDiagnosticCodeFromLegacyEvent(ev);
  if (!code) return null;

  const effectiveActive = activePresetId ?? status?.active_preset_id ?? null;
  const isCrossPreset = Boolean(
    ev.preset_id && effectiveActive && ev.preset_id !== effectiveActive,
  );
  const matchedRule = resolveVerifiedEventRule(ev, status, effectiveActive);
  const isRuleMutable = Boolean(matchedRule && ev.preset_id && effectiveActive);
  const readOnlyHintKey: TranslationKey | undefined = isCrossPreset
    ? "conn.diag.crossPresetReadOnly"
    : !ev.preset_id && ev.rule_id
      ? "conn.diag.legacyReadOnly"
      : undefined;

  const actions: ConnectionQuickAction[] = [];

  switch (code) {
    case "quic_fallback_drop": {
      const hasSplitLaneRef = Boolean(ev.split_lane_id || ev.split_lane_name);
      // Match split lane by UUID first; for legacy events without `split_lane_id`,
      // fall back to matching ENABLED lanes by name.
      const effectiveLane = ev.split_lane_id
        ? matchedRule?.split_lanes?.find((l) => l.id === ev.split_lane_id) ?? null
        : ev.split_lane_name
          ? matchedRule?.split_lanes?.find((l) => l.enabled && l.name === ev.split_lane_name) ?? null
          : null;
      let quicUnsupported: RuleQuicUnsupportedReason = null;
      let isDirectLane = false;
      let staleOrDisabledLane = false;
      if (hasSplitLaneRef) {
        if (!effectiveLane || !effectiveLane.enabled) {
          staleOrDisabledLane = true;
        } else if (effectiveLane.target.type === "builtin_auto") {
          quicUnsupported = null;
        } else if (effectiveLane.target.type === "proxy") {
          quicUnsupported = getTargetQuicUnsupportedReason(
            effectiveLane.target.mihomo_target,
            status?.config?.proxies,
          );
        } else if (effectiveLane.target.type === "direct") {
          isDirectLane = true;
        }
      } else {
        quicUnsupported =
          matchedRule?.action.type === "proxy"
            ? getTargetQuicUnsupportedReason(
                matchedRule.mihomo_target,
                status?.config?.proxies,
              )
            : null;
      }
      const isUdp443 =
        ev.protocol.toUpperCase() === "UDP" && ev.dst_port === 443;
      const ruleCanAllowQuic = Boolean(
        matchedRule && matchedRule.enabled && matchedRule.action.type === "proxy",
      );
      if (
        isRuleMutable &&
        ruleCanAllowQuic &&
        matchedRule &&
        isUdp443 &&
        !staleOrDisabledLane &&
        !isDirectLane &&
        !matchedRule.allow_quic &&
        quicUnsupported === null
      ) {
        actions.push({
          kind: "allow_quic",
          labelKey: "conn.diag.action.allowQuic",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
        });
      }
      if (isRuleMutable && matchedRule && actions.length < 2) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.editRule",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
        });
      }
      return {
        code,
        tone: "info",
        titleKey: "conn.diag.quic.title",
        descKey:
          !staleOrDisabledLane && !isDirectLane && quicUnsupported !== null
            ? "conn.diag.upstreamUdp.desc"
            : "conn.diag.quic.desc",
        readOnlyHintKey,
        actions,
      };
    }

    case "upstream_udp_unsupported": {
      if (isRuleMutable && matchedRule) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.editRule",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
        });
      }
      return {
        code,
        tone: "warn",
        titleKey: "conn.diag.upstreamUdp.title",
        descKey: "conn.diag.upstreamUdp.desc",
        readOnlyHintKey,
        actions,
      };
    }

    case "ipv6_anti_leak_drop": {
      if (status?.config?.block_ipv6_on_proxy === true && ev.dst_port !== 53) {
        actions.push({
          kind: "disable_block_ipv6",
          labelKey: "conn.diag.action.disableIpv6Block",
        });
      }
      actions.push({
        kind: "open_settings",
        labelKey: "conn.diag.action.openSettings",
      });
      return {
        code,
        tone: "warn",
        titleKey: "conn.diag.ipv6.title",
        descKey: "conn.diag.ipv6.desc",
        actions: actions.slice(0, 2),
      };
    }

    case "ipv6_dns_redirect_drop":
      return {
        code,
        tone: "info",
        titleKey: "conn.diag.ipv6DnsRedirect.title",
        descKey: "conn.diag.ipv6DnsRedirect.desc",
        actions: [
          {
            kind: "open_settings",
            labelKey: "conn.diag.action.openSettings",
          },
        ],
      };

    case "ipv6_strict_session_drop":
      return {
        code,
        tone: "warn",
        titleKey: "conn.diag.ipv6StrictSession.title",
        descKey: "conn.diag.ipv6StrictSession.desc",
        actions: [],
      };

    case "kill_switch_core_offline":
      if (status && !status.mihomo?.running) {
        actions.push({
          kind: "start_mihomo",
          labelKey: "conn.diag.action.startMihomo",
        });
      }
      if (isRuleMutable && matchedRule) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.editRule",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
        });
      }
      return {
        code,
        tone: "danger",
        titleKey: "conn.diag.ksCoreOffline.title",
        descKey: "conn.diag.ksCoreOffline.desc",
        readOnlyHintKey,
        actions: actions.slice(0, 2),
      };

    case "kill_switch_direct_blocked":
      if (isRuleMutable && matchedRule) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.rebindTarget",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
          section: "target",
        });
      }
      actions.push({
        kind: "open_settings",
        labelKey: "conn.diag.action.openSettings",
      });
      return {
        code,
        tone: "danger",
        titleKey: "conn.diag.ksDirectBlocked.title",
        descKey: "conn.diag.ksDirectBlocked.desc",
        readOnlyHintKey,
        actions: actions.slice(0, 2),
      };

    case "stale_cross_profile_target":
      if (isRuleMutable && matchedRule) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.rebindTarget",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
          section: "target",
        });
      }
      return {
        code,
        tone: "warn",
        titleKey: "conn.diag.staleTarget.title",
        descKey: "conn.diag.staleTarget.desc",
        readOnlyHintKey,
        actions,
      };

    case "exit_guard_tripped":
      if (isRuleMutable && matchedRule) {
        actions.push({
          kind: "accept_exit_baseline",
          labelKey: "conn.diag.action.acceptBaseline",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
        });
        actions.push({
          kind: "pause_exit_guard",
          labelKey: "conn.diag.action.pauseGuard30m",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
          durationMinutes: 30,
        });
      }
      return {
        code,
        tone: "danger",
        titleKey: "conn.diag.exitGuard.title",
        descKey: "conn.diag.exitGuard.desc",
        readOnlyHintKey,
        actions,
      };

    case "upstream_proxy_error":
      if (isRuleMutable && matchedRule) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.rebindTarget",
          ruleId: matchedRule.id,
          presetId: ev.preset_id!,
          section: "target",
        });
      }
      if (status && !status.mihomo?.running && actions.length < 2) {
        actions.push({
          kind: "start_mihomo",
          labelKey: "conn.diag.action.startMihomo",
        });
      }
      return {
        code,
        tone: "danger",
        titleKey: "conn.diag.upstreamError.title",
        descKey: "conn.diag.upstreamError.desc",
        descParams: ev.error ? { detail: ev.error } : undefined,
        readOnlyHintKey,
        actions,
      };

    case "dns_fail_closed_drop":
      if (status && !status.mihomo?.running) {
        actions.push({
          kind: "start_mihomo",
          labelKey: "conn.diag.action.startMihomo",
        });
      }
      actions.push({
        kind: "open_settings",
        labelKey: "conn.diag.action.openSettings",
      });
      return {
        code,
        tone: "danger",
        titleKey: "conn.diag.dnsFailClosed.title",
        descKey: "conn.diag.dnsFailClosed.desc",
        actions: actions.slice(0, 2),
      };

    case "unmatched_direct":
      if (ev.process_path) {
        actions.push({
          kind: "create_rule",
          labelKey: "conn.diag.action.createRule",
          exePath: ev.process_path,
          processName: ev.process_name,
        });
      }
      return {
        code,
        tone: "info",
        titleKey: "conn.diag.unmatchedDirect.title",
        descKey: "conn.diag.unmatchedDirect.desc",
        actions,
      };
  }
}
