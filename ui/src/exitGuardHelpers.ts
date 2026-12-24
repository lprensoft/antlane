import {
  TRAFFIC_OTHER_DOMAINS_KEY,
  TRAFFIC_UNRESOLVED_DOMAIN_KEY,
  type AppRule,
  type ExitDriftMode,
  type ExitGuardAction,
  type RuleExitGuardConfig,
  type RuleExitGuardPhase,
  type RuleExitGuardStatus,
} from "./types";

export const EXIT_GUARD_ALLOWED_INTERVALS = [5, 10, 15, 30] as const;
export const EXIT_GUARD_AI_SERVICES = ["chatgpt", "claude", "gemini"] as const;
export const EXIT_GUARD_COMMON_COUNTRIES = ["US", "JP", "SG", "GB", "DE", "TW", "KR"] as const;
export const EXIT_GUARD_MAX_COUNTRIES = 64;

export interface ExitGuardDraft {
  enabled: boolean;
  allowedCountriesText: string;
  requiredAiServices: string[];
  maxRiskScoreText: string;
  rejectDatacenter: boolean;
  driftMode: ExitDriftMode;
  pinnedIp: string | null;
  pinnedCountryCode: string | null;
  checkIntervalMinutes: number;
  probeErrorThreshold: number;
  blockUntilVerified: boolean;
  actionType: ExitGuardAction["type"];
  fallbackTarget: string;
  blockIfFallbackFails: boolean;
}

export function createDefaultExitGuardDraft(
  existing?: RuleExitGuardConfig | null,
): ExitGuardDraft {
  if (!existing) {
    return {
      enabled: false,
      allowedCountriesText: "",
      requiredAiServices: [],
      maxRiskScoreText: "",
      rejectDatacenter: false,
      driftMode: "off",
      pinnedIp: null,
      pinnedCountryCode: null,
      checkIntervalMinutes: 10,
      probeErrorThreshold: 2,
      blockUntilVerified: false,
      actionType: "alert_only",
      fallbackTarget: "",
      blockIfFallbackFails: true,
    };
  }
  const action = existing.action ?? { type: "alert_only" };
  return {
    enabled: Boolean(existing.enabled),
    allowedCountriesText: (existing.allowed_countries ?? []).join(", "),
    requiredAiServices: [...(existing.required_ai_services ?? [])],
    maxRiskScoreText:
      existing.max_risk_score !== null && existing.max_risk_score !== undefined
        ? String(existing.max_risk_score)
        : "",
    rejectDatacenter: Boolean(existing.reject_datacenter),
    driftMode: existing.drift_mode ?? "off",
    pinnedIp: existing.pinned_ip ?? null,
    pinnedCountryCode: existing.pinned_country_code ?? null,
    checkIntervalMinutes: EXIT_GUARD_ALLOWED_INTERVALS.includes(
      (existing.check_interval_minutes ?? 10) as (typeof EXIT_GUARD_ALLOWED_INTERVALS)[number],
    )
      ? (existing.check_interval_minutes ?? 10)
      : 10,
    probeErrorThreshold: Math.min(
      5,
      Math.max(1, Number(existing.probe_error_threshold ?? 2)),
    ),
    blockUntilVerified: Boolean(existing.block_until_verified),
    actionType: action.type,
    fallbackTarget: action.type === "failover" ? action.fallback_target : "",
    blockIfFallbackFails:
      action.type === "failover" ? action.block_if_fallback_fails !== false : true,
  };
}

export function parseAllowedCountriesInput(raw: string): {
  valid: string[];
  invalid: string[];
} {
  const tokens = raw
    .split(/[\s,，;；]+/)
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  const valid: string[] = [];
  const invalid: string[] = [];
  const seen = new Set<string>();
  for (const tok of tokens) {
    if (/^[A-Z]{2}$/.test(tok)) {
      if (!seen.has(tok)) {
        seen.add(tok);
        valid.push(tok);
      }
    } else {
      invalid.push(tok);
    }
  }
  return { valid, invalid };
}

export function isDirectLikeExitGuardTarget(target: string): boolean {
  const norm = target.trim().toUpperCase();
  return norm === "DIRECT" || norm === "PASS" || norm === "COMPATIBLE";
}

export function isExitGuardDraftConfigured(draft: ExitGuardDraft): boolean {
  return (
    draft.enabled ||
    draft.allowedCountriesText.trim().length > 0 ||
    draft.requiredAiServices.length > 0 ||
    draft.maxRiskScoreText.trim().length > 0 ||
    draft.rejectDatacenter ||
    draft.driftMode !== "off" ||
    Boolean(draft.pinnedIp) ||
    Boolean(draft.pinnedCountryCode) ||
    draft.blockUntilVerified ||
    draft.actionType !== "alert_only"
  );
}

export function buildAndValidateExitGuardConfig(
  draft: ExitGuardDraft,
  ruleKillSwitch: boolean,
): { config: RuleExitGuardConfig | null; errorKey?: string; errorDetail?: string } {
  if (!isExitGuardDraftConfigured(draft)) {
    return { config: null };
  }
  const { valid: countries, invalid } = parseAllowedCountriesInput(
    draft.allowedCountriesText,
  );
  if (invalid.length > 0) {
    return {
      config: null,
      errorKey: "exitGuard.errInvalidCountry",
      errorDetail: invalid.join(", "),
    };
  }
  if (countries.length > EXIT_GUARD_MAX_COUNTRIES) {
    return {
      config: null,
      errorKey: "exitGuard.errTooManyCountries",
    };
  }

  let maxRiskScore: number | null = null;
  const riskRaw = draft.maxRiskScoreText.trim();
  if (riskRaw.length > 0) {
    if (!/^\d+$/.test(riskRaw)) {
      return { config: null, errorKey: "exitGuard.errInvalidRisk" };
    }
    const parsed = Number(riskRaw);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 100) {
      return { config: null, errorKey: "exitGuard.errInvalidRisk" };
    }
    maxRiskScore = parsed;
  }

  let action: ExitGuardAction;
  if (draft.actionType === "block") {
    action = { type: "block" };
  } else if (draft.actionType === "failover") {
    const fb = draft.fallbackTarget.trim();
    if (draft.enabled && !fb) {
      return { config: null, errorKey: "exitGuard.errMissingFallback" };
    }
    if (fb && ruleKillSwitch && isDirectLikeExitGuardTarget(fb)) {
      return { config: null, errorKey: "exitGuard.errKsDirectFallback" };
    }
    action = {
      type: "failover",
      fallback_target: fb,
      block_if_fallback_fails: draft.blockIfFallbackFails,
    };
  } else {
    action = { type: "alert_only" };
  }

  return {
    config: {
      enabled: draft.enabled,
      allowed_countries: countries,
      required_ai_services: [...new Set(draft.requiredAiServices)],
      max_risk_score: maxRiskScore,
      reject_datacenter: draft.rejectDatacenter,
      drift_mode: draft.driftMode,
      pinned_ip: draft.pinnedIp?.trim() || null,
      pinned_country_code: draft.pinnedCountryCode?.trim().toUpperCase() || null,
      check_interval_minutes: draft.checkIntervalMinutes,
      probe_error_threshold: Math.min(5, Math.max(1, draft.probeErrorThreshold)),
      block_until_verified: draft.blockUntilVerified,
      action,
    },
  };
}

export function countryCodeToFlagEmoji(cc?: string | null): string {
  const code = (cc ?? "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return "";
  return String.fromCodePoint(
    0x1f1e6 + code.charCodeAt(0) - 65,
    0x1f1e6 + code.charCodeAt(1) - 65,
  );
}

export function getExitGuardPhaseBadgeMeta(phase: RuleExitGuardPhase): {
  tone: "info" | "warn" | "danger" | "accent" | "neutral";
  labelKey: string;
} {
  switch (phase) {
    case "healthy":
      return { tone: "accent", labelKey: "exitGuard.phaseHealthy" };
    case "checking":
      return { tone: "info", labelKey: "exitGuard.phaseChecking" };
    case "alert":
      return { tone: "warn", labelKey: "exitGuard.phaseAlert" };
    case "failover_active":
      return { tone: "warn", labelKey: "exitGuard.phaseFailover" };
    case "tripped_block":
      return { tone: "danger", labelKey: "exitGuard.phaseBlocked" };
    case "paused":
      return { tone: "neutral", labelKey: "exitGuard.phasePaused" };
    default:
      return { tone: "neutral", labelKey: "exitGuard.phaseIdle" };
  }
}

export function isExitGuardDriftTriggered(
  rule: AppRule,
  status?: RuleExitGuardStatus | null,
): boolean {
  const eg = rule.exit_guard;
  if (!eg || !eg.enabled || !eg.drift_mode || eg.drift_mode === "off") {
    return false;
  }
  if (!status?.last_probe?.ip) {
    return false;
  }
  const reason = (status.reason ?? "").toLowerCase();
  if (reason.includes("漂移") || reason.includes("drift")) {
    return true;
  }
  if (eg.drift_mode === "exact_ip" && eg.pinned_ip) {
    return status.last_probe.ip.trim() !== eg.pinned_ip.trim();
  }
  if (eg.drift_mode === "country" && eg.pinned_country_code && status.last_probe.country_code) {
    return (
      status.last_probe.country_code.trim().toUpperCase() !==
      eg.pinned_country_code.trim().toUpperCase()
    );
  }
  return false;
}

export function collectDashboardExitGuardAlerts(
  statuses: RuleExitGuardStatus[] | undefined,
  rules: AppRule[] | undefined,
): Array<{
  ruleId: string;
  ruleName: string;
  phase: "tripped_block" | "failover_active";
  reason: string;
  activeTarget: string | null;
}> {
  if (!statuses?.length) return [];
  const ruleById = new Map((rules ?? []).map((r) => [r.id, r]));
  const items: Array<{
    ruleId: string;
    ruleName: string;
    phase: "tripped_block" | "failover_active";
    reason: string;
    activeTarget: string | null;
  }> = [];
  for (const st of statuses) {
    if (st.phase !== "tripped_block" && st.phase !== "failover_active") {
      continue;
    }
    const rule = ruleById.get(st.rule_id);
    items.push({
      ruleId: st.rule_id,
      ruleName: rule?.name || st.rule_id,
      phase: st.phase,
      reason: st.reason || "",
      activeTarget: st.active_target ?? null,
    });
  }
  return items;
}

export function canAddTrafficDomainToSplitLane(opts: {
  isElevated: boolean | null;
  ruleKey: string;
  domain: string;
  rules: AppRule[] | undefined;
}): AppRule | null {
  if (opts.isElevated !== true) {
    return null;
  }
  const dom = opts.domain.trim().toLowerCase();
  if (
    !dom ||
    dom === TRAFFIC_OTHER_DOMAINS_KEY ||
    dom === TRAFFIC_UNRESOLVED_DOMAIN_KEY ||
    dom.startsWith("__")
  ) {
    return null;
  }
  const rule = (opts.rules ?? []).find((r) => r.id === opts.ruleKey);
  if (!rule || rule.action.type !== "proxy") {
    return null;
  }
  return rule;
}

export function buildSplitLaneDraftNameForDomain(domain: string): string {
  const cleaned = domain.trim().replace(/^\+\./, "").replace(/^\*\./, "");
  return cleaned.length > 48 ? cleaned.slice(0, 48) : cleaned;
}
