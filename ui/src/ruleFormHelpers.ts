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
