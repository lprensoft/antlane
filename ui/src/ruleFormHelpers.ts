import type { AppRule, AppSplitLaneRule, MatchMode } from "./types";

export const MAX_BATCH_RULES = 64;

export interface FilterableSelectOption<T extends string = string> {
  value: T;
  label: string;
  group?: string;
  disabled?: boolean;
}

/**
 * Filters select options by case-insensitive substring match against label, value, or group
 * while preserving the original option order.
 */
export function filterSelectOptions<
  T extends string = string,
  O extends FilterableSelectOption<T> = FilterableSelectOption<T>,
>(options: readonly O[], query: string): O[] {
  const q = query.trim().toLowerCase();
  if (!q) {
    return [...options];
  }
  return options.filter(
    (opt) =>
      opt.label.toLowerCase().includes(q) ||
      opt.value.toLowerCase().includes(q) ||
      (opt.group ? opt.group.toLowerCase().includes(q) : false),
  );
}

/**
 * Derives a user-friendly display title for the rule target preview card from an explicit rule name
 * or falls back to a human-readable segment extracted from the target pattern.
 */
export function deriveTargetDisplayName(
  ruleName: string,
  matchMode: MatchMode,
  pattern: string,
): string {
  const explicit = ruleName.trim();
  if (explicit) {
    return explicit;
  }
  const trimmed = pattern.trim();
  if (!trimmed) {
    return "";
  }
  if (matchMode === "package_family") {
    return trimmed.replace(/_[a-z0-9]{13}$/i, "") || trimmed;
  }
  if (matchMode === "directory_prefix") {
    return trimmed.split(/[/\\]/).filter(Boolean).pop() || trimmed;
  }
  return trimmed.split(/[/\\]/).pop()?.replace(/\.exe$/i, "") || trimmed;
}

/**
 * Resolves the highlighted option value for CustomSelect, keeping the existing
 * highlighted option across options array refreshes when it remains available.
 */
export function resolveHighlightedValue<
  T extends string = string,
  O extends FilterableSelectOption<T> = FilterableSelectOption<T>,
>(
  filteredOptions: readonly O[],
  currentHighlightedValue: T | null,
  selectedValue: T,
  forceReset: boolean,
): T | null {
  if (
    !forceReset &&
    currentHighlightedValue !== null &&
    filteredOptions.some((o) => o.value === currentHighlightedValue && !o.disabled)
  ) {
    return currentHighlightedValue;
  }
  const selectedMatch = filteredOptions.find(
    (o) => o.value === selectedValue && !o.disabled,
  );
  if (selectedMatch) {
    return selectedMatch.value;
  }
  const firstEnabled = filteredOptions.find((o) => !o.disabled);
  return firstEnabled ? firstEnabled.value : null;
}

/**
 * Returns true while an IME composition session is active so dropdown shortcuts
 * (Enter, ArrowUp/Down, Escape) do not commit or close prematurely.
 */
export function shouldIgnoreImeKeyEvent(
  evt: { isComposing?: boolean; key?: string; keyCode?: number },
  composingFlag = false,
): boolean {
  return Boolean(
    composingFlag ||
      evt.isComposing ||
      evt.key === "Process" ||
      evt.keyCode === 229,
  );
}

export interface TargetPickToken {
  epoch: number;
  seq: number;
}

export interface TargetPickTracker {
  isPicking: () => boolean;
  begin: (epoch: number) => TargetPickToken | null;
  isCurrent: (token: TargetPickToken, currentEpoch: number) => boolean;
  finish: (token: TargetPickToken) => void;
  invalidate: () => void;
}

/**
 * Coordinates async file/directory picking for the rule form so in-flight
 * resolution locks saving and stale results cannot overwrite newer edits or rules.
 */
export function createTargetPickTracker(
  onPickingChange?: (picking: boolean) => void,
): TargetPickTracker {
  let currentSeq = 0;
  let picking = false;

  const setPicking = (next: boolean) => {
    if (picking === next) return;
    picking = next;
    onPickingChange?.(next);
  };

  return {
    isPicking: () => picking,
    begin: (epoch: number) => {
      if (picking) return null;
      currentSeq += 1;
      setPicking(true);
      return { epoch, seq: currentSeq };
    },
    isCurrent: (token: TargetPickToken, currentEpoch: number) =>
      token.epoch === currentEpoch && token.seq === currentSeq,
    finish: (token: TargetPickToken) => {
      if (token.seq === currentSeq) {
        setPicking(false);
      }
    },
    invalidate: () => {
      currentSeq += 1;
      setPicking(false);
    },
  };
}

export interface AutofillRuleNameAppEntry {
  display_name: string;
  aliases?: string[];
  package_family_name?: string | null;
  exe_path?: string | null;
}

/**
 * Determines whether the rule name should be auto-filled after picking a target,
 * preserving custom user-entered names while replacing empty or prior auto-derived names.
 */
export function shouldAutofillRuleName(params: {
  currentRuleName: string;
  previousPattern: string;
  installedApps: readonly AutofillRuleNameAppEntry[];
  manuallyEdited?: boolean;
}): boolean {
  if (params.manuallyEdited) {
    return false;
  }
  const curName = params.currentRuleName.trim();
  if (!curName) {
    return true;
  }
  const prevTrimmed = params.previousPattern.trim();
  const prevBase =
    prevTrimmed
      .split(/[/\\]/)
      .pop()
      ?.replace(/\.exe$/i, "") ?? "";
  const prevPkgPrefix = prevTrimmed.includes("_")
    ? prevTrimmed.split("_").slice(0, -1).join("_")
    : "";
  const matchedPrevApp = params.installedApps.some(
    (a) =>
      (a.display_name.trim().toLowerCase() === curName.toLowerCase() ||
        (a.aliases?.some(
          (alias) => alias.trim().toLowerCase() === curName.toLowerCase(),
        ) ??
          false)) &&
      ((a.package_family_name &&
        a.package_family_name.toLowerCase() === prevTrimmed.toLowerCase()) ||
        (a.exe_path && a.exe_path.toLowerCase() === prevTrimmed.toLowerCase())),
  );
  return Boolean(
    matchedPrevApp ||
      (prevBase && curName.toLowerCase() === prevBase.toLowerCase()) ||
      (prevPkgPrefix && curName.toLowerCase() === prevPkgPrefix.toLowerCase()),
  );
}

export type CliTargetHintKind =
  | "script_wrapper"
  | "shared_runtime"
  | "npm_package_target";

const SHARED_RUNTIME_EXE_NAMES = new Set([
  "node.exe",
  "bun.exe",
  "deno.exe",
  "uv.exe",
  "python.exe",
  "pythonw.exe",
  "py.exe",
  "cmd.exe",
  "powershell.exe",
  "pwsh.exe",
  "java.exe",
]);

/**
 * Detects CLI targets where persistent WFP rules are ineffective, overly broad,
 * or fragile (script wrappers, shared runtimes/shells, or npm/node_modules paths).
 */
export function detectCliTargetHint(
  matchMode: MatchMode,
  pattern: string,
): CliTargetHintKind | null {
  if (matchMode === "package_family") {
    return null;
  }
  let norm = pattern.trim();
  if (
    norm.length >= 2 &&
    ((norm.startsWith('"') && norm.endsWith('"')) ||
      (norm.startsWith("'") && norm.endsWith("'")))
  ) {
    norm = norm.slice(1, -1).trim();
  }
  norm = norm.replace(/\//g, "\\").toLowerCase().replace(/\\+$/, "");
  if (!norm) {
    return null;
  }

  const base = norm.split("\\").pop() ?? "";
  if (matchMode === "executable_path" || matchMode === "process_name") {
    if (/\.(?:cmd|bat|ps1|js|mjs|cjs|vbs|wsf)$/.test(base)) {
      return "script_wrapper";
    }
    if (SHARED_RUNTIME_EXE_NAMES.has(base)) {
      return "shared_runtime";
    }
  }

  if (matchMode === "executable_path" || matchMode === "directory_prefix") {
    if (
      norm.includes("\\node_modules\\") ||
      norm.endsWith("\\node_modules") ||
      norm.includes("\\appdata\\roaming\\npm\\") ||
      norm.endsWith("\\appdata\\roaming\\npm") ||
      norm.includes("\\pnpm\\global\\") ||
      norm.endsWith("\\pnpm\\global") ||
      norm.includes("\\.pnpm\\") ||
      norm.includes("\\yarn\\global\\") ||
      norm.endsWith("\\yarn\\global")
    ) {
      return "npm_package_target";
    }
  }

  return null;
}

/**
 * Resolves custom inbound listener auth payload before saving, preserving an existing
 * stored password via `mask` when the password field is left blank on edit.
 */
export function resolveInboundAuthPayload(
  username: string,
  password: string,
  preservingExistingAuth: boolean,
  mask: string,
): { username: string | null; password: string | null } {
  const userVal = username.trim();
  const hasUser = userVal.length > 0;
  const hasPass = password.length > 0;
  return {
    username: hasUser ? userVal : null,
    password: hasPass
      ? password
      : hasUser && preservingExistingAuth
        ? mask
        : null,
  };
}

export interface BatchRuleTarget {
  key: string;
  name: string;
  matchMode: MatchMode;
  pattern: string;
  fallbackPackageFamily?: string | null;
}

function stripOuterQuotesForBatch(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

/**
 * Builds a canonical case-insensitive deduplication key for a rule target.
 */
export function normalizeTargetKey(matchMode: MatchMode, pattern: string): string {
  let norm = pattern.trim();
  if (matchMode === "executable_path" || matchMode === "directory_prefix") {
    norm = stripOuterQuotesForBatch(norm).replace(/\//g, "\\");
    if (matchMode === "directory_prefix") {
      norm = norm.replace(/\\+$/, "");
    }
  }
  return `${matchMode}:${norm.toLowerCase()}`;
}

/**
 * Collects canonical target keys for all existing rules so pickers and batch lists
 * can mark duplicates consistently.
 */
export function buildExistingRuleTargetKeySet(
  rules: readonly Pick<AppRule, "match_mode" | "pattern">[],
): Set<string> {
  const set = new Set<string>();
  for (const r of rules) {
    if (!r.pattern.trim()) continue;
    set.add(normalizeTargetKey(r.match_mode, r.pattern));
  }
  return set;
}

/**
 * Parses one or more manually entered rule targets separated by newlines or semicolons
 * (and commas when `matchMode === "process_name"`), deduplicating by canonical key.
 */
export function parseBatchManualTargets(
  raw: string,
  matchMode: MatchMode,
): BatchRuleTarget[] {
  const sep =
    matchMode === "process_name" ? /[\r\n;；,，]+/ : /[\r\n;；]+/;
  const seen = new Set<string>();
  const out: BatchRuleTarget[] = [];
  for (const part of raw.split(sep)) {
    const cleaned =
      matchMode === "executable_path" || matchMode === "directory_prefix"
        ? stripOuterQuotesForBatch(part)
        : part.trim();
    if (!cleaned) continue;
    const key = normalizeTargetKey(matchMode, cleaned);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      key,
      name: deriveTargetDisplayName("", matchMode, cleaned) || cleaned,
      matchMode,
      pattern: cleaned,
    });
  }
  return out;
}

/**
 * Deep-clones split-lane rules with fresh IDs so batch-created rules never collide
 * on cross-rule split-lane UUID uniqueness checks.
 */
export function cloneSplitLanesWithFreshIds(
  lanes: readonly AppSplitLaneRule[],
  nextId: () => string,
): AppSplitLaneRule[] {
  return lanes.map((lane) => ({
    ...lane,
    id: nextId(),
    criteria: {
      ...(lane.criteria.child_processes
        ? { child_processes: [...lane.criteria.child_processes] }
        : {}),
      ...(lane.criteria.domains ? { domains: [...lane.criteria.domains] } : {}),
      ...(lane.criteria.domain_presets
        ? { domain_presets: [...lane.criteria.domain_presets] }
        : {}),
      ...(lane.criteria.ip_targets
        ? { ip_targets: [...lane.criteria.ip_targets] }
        : {}),
      ...(lane.criteria.ports ? { ports: [...lane.criteria.ports] } : {}),
      combine_mode: lane.criteria.combine_mode,
    },
    target: { ...lane.target },
  }));
}

/**
 * Splits a shared rule draft into independent per-target `AppRule` entries,
 * assigning fresh rule and split-lane UUIDs and clearing incompatible per-target fields.
 */
export function buildBatchRulesFromDraft(params: {
  targets: readonly BatchRuleTarget[];
  templateRule: Omit<AppRule, "id" | "name" | "match_mode" | "pattern">;
  nextId: () => string;
}): AppRule[] {
  const { targets, templateRule, nextId } = params;
  return targets.map((target) => {
    const clonedSplitLanes =
      templateRule.split_lanes && templateRule.split_lanes.length > 0
        ? cloneSplitLanesWithFreshIds(templateRule.split_lanes, nextId)
        : undefined;
    const clonedExitGuard = templateRule.exit_guard
      ? {
          ...templateRule.exit_guard,
          ...(templateRule.exit_guard.allowed_countries
            ? { allowed_countries: [...templateRule.exit_guard.allowed_countries] }
            : {}),
          ...(templateRule.exit_guard.required_ai_services
            ? {
                required_ai_services: [
                  ...templateRule.exit_guard.required_ai_services,
                ],
              }
            : {}),
          ...(templateRule.exit_guard.action
            ? { action: { ...templateRule.exit_guard.action } }
            : {}),
          pinned_ip: null,
          pinned_country_code: null,
        }
      : undefined;
    const clonedTargetScope = templateRule.target_scope
      ? {
          ...(templateRule.target_scope.domains
            ? { domains: [...templateRule.target_scope.domains] }
            : {}),
          ...(templateRule.target_scope.domain_presets
            ? { domain_presets: [...templateRule.target_scope.domain_presets] }
            : {}),
          ...(templateRule.target_scope.ip_targets
            ? { ip_targets: [...templateRule.target_scope.ip_targets] }
            : {}),
          ...(templateRule.target_scope.ports
            ? { ports: [...templateRule.target_scope.ports] }
            : {}),
        }
      : undefined;
    const rule: AppRule = {
      ...templateRule,
      id: nextId(),
      name:
        target.name.trim() ||
        deriveTargetDisplayName("", target.matchMode, target.pattern) ||
        target.pattern,
      match_mode: target.matchMode,
      pattern: target.pattern.trim(),
    };
    if (clonedSplitLanes) {
      rule.split_lanes = clonedSplitLanes;
    } else {
      delete rule.split_lanes;
    }
    if (clonedExitGuard) {
      rule.exit_guard = clonedExitGuard;
    } else {
      delete rule.exit_guard;
    }
    if (clonedTargetScope) {
      rule.target_scope = clonedTargetScope;
    } else {
      delete rule.target_scope;
    }
    if (target.matchMode === "package_family") {
      delete rule.process_filter;
    }
    return rule;
  });
}

/**
 * Counts how many distinct advanced options are currently enabled on the rule editor
 * so the Advanced tab badge stays concise and accurate.
 */
export function countActiveAdvancedRuleOptions(params: {
  actionType: "proxy" | "block" | "direct";
  allowQuic: boolean;
  bypassTailscale: boolean;
  bypassLanDirect: boolean;
  splitLanesCount: number;
  exitGuardEnabled: boolean;
  processFilterActiveCount: number;
  isBatchMode: boolean;
  matchMode: MatchMode;
}): number {
  let count = 0;
  if (params.actionType === "proxy") {
    if (params.allowQuic) count += 1;
    if (params.bypassTailscale) count += 1;
    if (params.bypassLanDirect) count += 1;
    if (params.splitLanesCount > 0) count += 1;
    if (params.exitGuardEnabled) count += 1;
  }
  if (
    !params.isBatchMode &&
    params.matchMode !== "package_family" &&
    params.processFilterActiveCount > 0
  ) {
    count += 1;
  }
  return count;
}

export interface ResolvedRuleFormTargets {
  targets: BatchRuleTarget[];
  isBatch: boolean;
  normalizedSingleFromDelimited: boolean;
  exceedsMaxBatch: boolean;
}

/**
 * Single source of truth resolving the effective target list for both UI state
 * and form submission (handles edit mode, multi-pick batch cards, and delimited
 * manual `process_name` input including deduplicating e.g. `foo.exe;FOO.EXE`).
 */
export function resolveRuleFormTargets(params: {
  editingRule: boolean;
  batchTargets: readonly BatchRuleTarget[];
  matchMode: MatchMode;
  pattern: string;
  ruleName: string;
}): ResolvedRuleFormTargets {
  const { editingRule, batchTargets, matchMode, pattern, ruleName } = params;
  const trimmed = pattern.trim();

  if (editingRule) {
    if (!trimmed) {
      return {
        targets: [],
        isBatch: false,
        normalizedSingleFromDelimited: false,
        exceedsMaxBatch: false,
      };
    }
    return {
      targets: [
        {
          key: normalizeTargetKey(matchMode, trimmed),
          name: deriveTargetDisplayName(ruleName, matchMode, trimmed) || trimmed,
          matchMode,
          pattern: trimmed,
          fallbackPackageFamily: matchMode === "package_family" ? trimmed : null,
        },
      ],
      isBatch: false,
      normalizedSingleFromDelimited: false,
      exceedsMaxBatch: false,
    };
  }

  if (batchTargets.length > 1) {
    return {
      targets: [...batchTargets],
      isBatch: true,
      normalizedSingleFromDelimited: false,
      exceedsMaxBatch: batchTargets.length > MAX_BATCH_RULES,
    };
  }

  if (matchMode === "process_name" && /[\r\n;；,，]/.test(pattern)) {
    const parsed = parseBatchManualTargets(pattern, "process_name");
    return {
      targets: parsed,
      isBatch: parsed.length > 1,
      normalizedSingleFromDelimited: parsed.length === 1,
      exceedsMaxBatch: parsed.length > MAX_BATCH_RULES,
    };
  }

  if (trimmed.length > 0) {
    return {
      targets: [
        {
          key: normalizeTargetKey(matchMode, trimmed),
          name: deriveTargetDisplayName(ruleName, matchMode, trimmed) || trimmed,
          matchMode,
          pattern: trimmed,
          fallbackPackageFamily: matchMode === "package_family" ? trimmed : null,
        },
      ],
      isBatch: false,
      normalizedSingleFromDelimited: false,
      exceedsMaxBatch: false,
    };
  }

  return {
    targets: [],
    isBatch: false,
    normalizedSingleFromDelimited: false,
    exceedsMaxBatch: false,
  };
}

/**
 * Returns whether an item in the multi-select picker may be toggled on without
 * exceeding `MAX_BATCH_RULES`.
 */
export function canAddMorePickerTargets(
  selectedCount: number,
  isAlreadySelected: boolean,
): boolean {
  return isAlreadySelected || selectedCount < MAX_BATCH_RULES;
}

/**
 * Replaces the active input selection with a multiline `process_name` paste
 * normalized to `; `-delimited tokens, preserving surrounding text and delimiters.
 * Returns `null` when `pastedText` contains no line breaks.
 */
export function insertMultilineProcessPaste(
  currentValue: string,
  pastedText: string,
  selectionStart: number | null,
  selectionEnd: number | null,
): string | null {
  if (!/[\r\n]/.test(pastedText)) {
    return null;
  }
  const start = selectionStart ?? currentValue.length;
  const end = selectionEnd ?? start;
  const before = currentValue.slice(0, start);
  const after = currentValue.slice(end);
  const normalized = pastedText
    .split(/[\r\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .join("; ");
  if (!normalized) {
    return before + after;
  }
  let leftSep = "";
  if (before.trim().length > 0) {
    if (/[;；,，]$/.test(before.trimEnd())) {
      leftSep = /\s$/.test(before) ? "" : " ";
    } else {
      leftSep = "; ";
    }
  }
  let rightSep = "";
  if (after.trim().length > 0) {
    if (/^[;；,，]/.test(after.trimStart())) {
      rightSep = "";
    } else {
      rightSep = "; ";
    }
  }
  return `${before}${leftSep}${normalized}${rightSep}${after}`;
}
