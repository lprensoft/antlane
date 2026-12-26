import type { TranslationKey } from "./i18n";
import type {
  ConnectionDiagnosticCode,
  ConnectionEvent,
  EngineStatus,
} from "./types";

export type ConnectionQuickAction =
  | { kind: "allow_quic"; labelKey: TranslationKey; ruleId: string }
  | { kind: "disable_block_ipv6"; labelKey: TranslationKey }
  | { kind: "start_mihomo"; labelKey: TranslationKey }
  | {
      kind: "edit_rule";
      labelKey: TranslationKey;
      ruleId: string;
      section?: "split_lanes" | "exit_guard" | "process_filter" | "target";
    }
  | { kind: "accept_exit_baseline"; labelKey: TranslationKey; ruleId: string }
  | {
      kind: "pause_exit_guard";
      labelKey: TranslationKey;
      ruleId: string;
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
  actions: ConnectionQuickAction[];
}

export function inferDiagnosticCodeFromLegacyEvent(
  ev: Pick<ConnectionEvent, "decision" | "error" | "diagnostic_code">,
): ConnectionDiagnosticCode | null {
  if (ev.diagnostic_code) return ev.diagnostic_code;
  const dec = (ev.decision ?? "").trim().toUpperCase();
  const rawErr = ev.error ?? "";
  const errLc = rawErr.toLowerCase();

  if (dec === "QUIC_FALLBACK_DROP") return "quic_fallback_drop";
  if (dec === "IPV6_BLOCK") return "ipv6_anti_leak_drop";
  if (dec === "EXIT_GUARD_BLOCK") return "exit_guard_tripped";
  if (dec === "KILL_SWITCH_DROP") {
    if (errLc.includes("exit guard") || rawErr.includes("出口守卫")) {
      return "exit_guard_tripped";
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
    if (
      errLc.includes("dns") &&
      (errLc.includes("fail-closed") ||
        errLc.includes("unavailable") ||
        rawErr.includes("失败封闭") ||
        rawErr.includes("不可用"))
    ) {
      return "dns_fail_closed_drop";
    }
    return null;
  }
  if (dec === "DEFAULT_DIRECT" || dec === "UNMATCHED_DIRECT") {
    return "unmatched_direct";
  }
  if (
    dec.startsWith("DNS_") &&
    (errLc.includes("fail-closed") ||
      errLc.includes("unavailable") ||
      errLc.includes("offline") ||
      rawErr.includes("不可用") ||
      rawErr.includes("未运行"))
  ) {
    return "dns_fail_closed_drop";
  }
  return null;
}

function findEventRuleId(
  ev: ConnectionEvent,
  status: EngineStatus | null,
): string | null {
  if (ev.rule_id) return ev.rule_id;
  if (!ev.rule_name || !status?.config?.rules) return null;
  const hit = status.config.rules.find((r) => r.name === ev.rule_name);
  return hit?.id ?? null;
}

export function diagnoseConnectionEvent(
  ev: ConnectionEvent,
  status: EngineStatus | null,
): ConnectionDiagnosis | null {
  const code = inferDiagnosticCodeFromLegacyEvent(ev);
  if (!code) return null;

  const ruleId = findEventRuleId(ev, status);
  const matchedRule = ruleId
    ? status?.config?.rules?.find((r) => r.id === ruleId) ?? null
    : null;
  const actions: ConnectionQuickAction[] = [];

  switch (code) {
    case "quic_fallback_drop":
      if (matchedRule && !matchedRule.allow_quic) {
        actions.push({
          kind: "allow_quic",
          labelKey: "conn.diag.action.allowQuic",
          ruleId: matchedRule.id,
        });
      }
      if (ruleId && actions.length < 2) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.editRule",
          ruleId,
        });
      }
      return {
        code,
        tone: "info",
        titleKey: "conn.diag.quic.title",
        descKey: "conn.diag.quic.desc",
        actions,
      };

    case "ipv6_anti_leak_drop":
      if (status?.config?.block_ipv6_on_proxy) {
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

    case "kill_switch_core_offline":
      if (status && !status.mihomo?.running) {
        actions.push({
          kind: "start_mihomo",
          labelKey: "conn.diag.action.startMihomo",
        });
      }
      if (ruleId) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.editRule",
          ruleId,
        });
      }
      return {
        code,
        tone: "danger",
        titleKey: "conn.diag.ksCoreOffline.title",
        descKey: "conn.diag.ksCoreOffline.desc",
        actions: actions.slice(0, 2),
      };

    case "kill_switch_direct_blocked":
      if (ruleId) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.rebindTarget",
          ruleId,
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
        actions: actions.slice(0, 2),
      };

    case "stale_cross_profile_target":
      if (ruleId) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.rebindTarget",
          ruleId,
          section: "target",
        });
      }
      return {
        code,
        tone: "warn",
        titleKey: "conn.diag.staleTarget.title",
        descKey: "conn.diag.staleTarget.desc",
        actions,
      };

    case "exit_guard_tripped":
      if (ruleId) {
        actions.push({
          kind: "accept_exit_baseline",
          labelKey: "conn.diag.action.acceptBaseline",
          ruleId,
        });
        actions.push({
          kind: "pause_exit_guard",
          labelKey: "conn.diag.action.pauseGuard30m",
          ruleId,
          durationMinutes: 30,
        });
      }
      return {
        code,
        tone: "danger",
        titleKey: "conn.diag.exitGuard.title",
        descKey: "conn.diag.exitGuard.desc",
        actions,
      };

    case "upstream_proxy_error":
      if (ruleId) {
        actions.push({
          kind: "edit_rule",
          labelKey: "conn.diag.action.rebindTarget",
          ruleId,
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
