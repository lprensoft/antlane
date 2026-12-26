import type { MatchMode } from "./types";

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
