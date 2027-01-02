import type { TranslationKey } from "./i18n";
import { canRuleUseSplitLanes } from "./splitLaneHelpers";
import {
  TRAFFIC_OTHER_DOMAINS_KEY,
  TRAFFIC_UNRESOLVED_DOMAIN_KEY,
  type AppRule,
  type ExitDriftMode,
  type ExitGuardAction,
  type ExitIpInfo,
  type Locale,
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
  if (!canRuleUseSplitLanes(rule)) {
    return null;
  }
  return rule!;
}

export function buildSplitLaneDraftNameForDomain(domain: string): string {
  const cleaned = domain.trim().replace(/^\+\./, "").replace(/^\*\./, "");
  return cleaned.length > 48 ? cleaned.slice(0, 48) : cleaned;
}

export const EXIT_PROBE_AI_SERVICE_LABELS: Record<string, string> = {
  chatgpt: "ChatGPT",
  claude: "Claude",
  gemini: "Gemini",
};

export interface RuleExitProbeCardRow {
  key: string;
  label: string;
  value: string;
  tone?: "ok" | "warn" | "bad" | "muted";
  mono?: boolean;
}

export interface RuleExitProbeCardModel {
  flag: string;
  title: string;
  dotTone: "ok" | "warn" | "bad";
  rows: RuleExitProbeCardRow[];
}

export function formatLocalizedCountryName(
  countryCode: string | null | undefined,
  locale: Locale,
  fallbackCountry?: string | null,
): string {
  const upper = (countryCode ?? "").trim().toUpperCase();
  if (upper) {
    try {
      const displayNames = new Intl.DisplayNames([locale], { type: "region" });
      const localized = displayNames.of(upper);
      if (localized && localized !== upper) {
        return `${localized} (${upper})`;
      }
    } catch {
      // ignore Intl errors on unsupported platforms
    }
    const fallback = (fallbackCountry ?? "").trim();
    if (fallback && fallback.toUpperCase() !== upper) {
      return `${fallback} (${upper})`;
    }
    return upper;
  }
  return (fallbackCountry ?? "").trim();
}

function formatAiServiceLabel(service: string): string {
  const key = service.trim().toLowerCase();
  if (EXIT_PROBE_AI_SERVICE_LABELS[key]) {
    return EXIT_PROBE_AI_SERVICE_LABELS[key];
  }
  if (!key) return service;
  return key.charAt(0).toUpperCase() + key.slice(1);
}

export function buildRuleExitProbeCardModel(
  probe: ExitIpInfo,
  locale: Locale,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): RuleExitProbeCardModel {
  const flag = countryCodeToFlagEmoji(probe.country_code);
  const rows: RuleExitProbeCardRow[] = [];

  if (probe.ip) {
    rows.push({
      key: "ip",
      label: t("exitGuard.probeRowIp"),
      value: probe.ip,
      mono: true,
    });
  }

  const countryName = formatLocalizedCountryName(
    probe.country_code,
    locale,
    probe.country,
  );
  const city = (probe.city ?? "").trim();
  const includeCity =
    Boolean(city) &&
    city.toLowerCase() !== (probe.country ?? "").trim().toLowerCase() &&
    !countryName.toLowerCase().includes(city.toLowerCase());
  const countryWithFlag = [flag, countryName].filter(Boolean).join(" ");
  const locationValue = [countryWithFlag, includeCity ? city : ""]
    .filter(Boolean)
    .join(" · ");
  if (locationValue) {
    rows.push({
      key: "location",
      label: t("exitGuard.probeRowLocation"),
      value: locationValue,
    });
  }

  let hasBad = false;
  let hasWarn = false;

  if (typeof probe.risk_score === "number" && Number.isFinite(probe.risk_score)) {
    const clamped = Math.max(0, Math.min(100, Math.round(probe.risk_score)));
    const riskKey: TranslationKey =
      clamped <= 25
        ? "dash.exitRiskLow"
        : clamped <= 60
          ? "dash.exitRiskMid"
          : "dash.exitRiskHigh";
    const tone: "ok" | "warn" | "bad" =
      clamped <= 25 ? "ok" : clamped <= 60 ? "warn" : "bad";
    if (tone === "bad") hasBad = true;
    else if (tone === "warn") hasWarn = true;
    rows.push({
      key: "risk",
      label: t("exitGuard.probeRowRisk"),
      value: t(riskKey, { score: clamped }),
      tone,
    });
  }

  if (probe.network_type) {
    let netLabel: string | null = null;
    let netTone: "ok" | "warn" | undefined;
    if (probe.network_type === "residential") {
      netLabel = t("dash.exitTypeResidential");
      netTone = "ok";
    } else if (probe.network_type === "mobile") {
      netLabel = t("dash.exitTypeMobile");
      netTone = "ok";
    } else if (probe.network_type === "datacenter") {
      netLabel = t("dash.exitTypeDatacenter");
      netTone = "warn";
    }
    if (netLabel) {
      rows.push({
        key: "network",
        label: t("exitGuard.probeRowNetType"),
        value: netLabel,
        tone: netTone,
      });
    }
  }

  const ispBase = (probe.isp || probe.organization || "").trim();
  if (ispBase) {
    const asnText =
      typeof probe.asn === "number" &&
      probe.asn > 0 &&
      !ispBase.toUpperCase().includes(`AS${probe.asn}`)
        ? `AS${probe.asn}`
        : "";
    rows.push({
      key: "isp",
      label: t("exitGuard.probeRowIsp"),
      value: asnText ? `${ispBase} · ${asnText}` : ispBase,
    });
  }

  const aiProbes = probe.ai_probes ?? [];
  if (aiProbes.length > 0) {
    const seen = new Set<string>();
    const ordered: typeof aiProbes = [];
    for (const svc of EXIT_GUARD_AI_SERVICES) {
      const found = aiProbes.find((p) => p.service.toLowerCase() === svc);
      if (found) {
        seen.add(svc);
        ordered.push(found);
      }
    }
    for (const item of aiProbes) {
      const k = item.service.toLowerCase();
      if (!seen.has(k)) {
        seen.add(k);
        ordered.push(item);
      }
    }
    for (const item of ordered) {
      let statusText: string;
      let tone: "ok" | "warn" | "bad" | "muted";
      if (item.status === "available") {
        statusText = t("dash.aiProbeAvailable");
        tone = "ok";
      } else if (item.status === "restricted") {
        statusText = t("dash.aiProbeRestricted");
        tone = "bad";
        hasBad = true;
      } else if (item.status === "error") {
        statusText = t("dash.aiProbeError");
        tone = "warn";
        hasWarn = true;
      } else {
        statusText = t("dash.aiProbeUnknown");
        tone = "muted";
        hasWarn = true;
      }
      if (item.region_inferred) {
        statusText = `${statusText}${t("exitGuard.probeStatusInferredSuffix")}`;
      }
      rows.push({
        key: `ai-${item.service.toLowerCase()}`,
        label: formatAiServiceLabel(item.service),
        value: statusText,
        tone,
      });
    }
  }

  if (typeof probe.latency_ms === "number" && probe.latency_ms > 0) {
    rows.push({
      key: "latency",
      label: t("exitGuard.probeRowLatency"),
      value: `${Math.round(probe.latency_ms)} ms`,
      tone: "muted",
      mono: true,
    });
  }

  const dotTone: "ok" | "warn" | "bad" = hasBad
    ? "bad"
    : hasWarn
      ? "warn"
      : "ok";

  return {
    flag,
    title: t("exitGuard.probeCardTitle"),
    dotTone,
    rows,
  };
}

export interface ProbeCardPositionInput {
  anchorRect: {
    left: number;
    top: number;
    bottom: number;
    width: number;
    height: number;
  };
  cardWidth: number;
  cardHeight: number;
  viewportWidth: number;
  viewportHeight: number;
  safeTop: number;
  gap?: number;
  margin?: number;
}

export interface ProbeCardPosition {
  left: number;
  top: number;
  width: number;
  placement: "bottom" | "top";
}

function clampProbeCoord(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

export function computeProbeCardPosition(
  input: ProbeCardPositionInput,
): ProbeCardPosition {
  const { anchorRect, cardWidth, cardHeight, viewportWidth, viewportHeight, safeTop } =
    input;
  const gap = input.gap ?? 6;
  const margin = input.margin ?? 8;
  const maxAllowed = Math.max(0, viewportWidth - margin * 2);
  const desired = Math.min(Math.max(cardWidth || 260, 232), 340);
  const width = Math.round(Math.min(desired, maxAllowed));
  const maxBottom = viewportHeight - margin;
  const spaceBelow = maxBottom - (anchorRect.bottom + gap);
  const spaceAbove = anchorRect.top - gap - safeTop;

  const placement: "bottom" | "top" =
    spaceBelow >= cardHeight || spaceBelow >= spaceAbove ? "bottom" : "top";
  const rawTop =
    placement === "bottom"
      ? anchorRect.bottom + gap
      : anchorRect.top - gap - cardHeight;
  const top = Math.round(
    clampProbeCoord(rawTop, safeTop, Math.max(safeTop, maxBottom - cardHeight)),
  );
  const left = Math.round(
    clampProbeCoord(
      anchorRect.left,
      margin,
      Math.max(margin, viewportWidth - width - margin),
    ),
  );

  return { left, top, width, placement };
}
