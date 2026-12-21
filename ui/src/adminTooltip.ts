import type { TranslationKey } from "./i18n";

export type TranslateFn = (
  key: TranslationKey,
  params?: Record<string, string | number>,
) => string;

export interface AdminTooltipOptions {
  /** Action name to prefix on icon-only buttons (e.g. Edit / Delete / Clear). */
  actionLabel?: string;
  /** Tooltip to display when the control is not locked by standard-user mode. */
  fallbackTitle?: string;
}

/**
 * True only when the backend service is online and the GUI is running without
 * Administrator elevation. Returns false while offline or while elevation is
 * still unknown so users never see misleading "elevate" prompts.
 */
export function isStandardUserAdminLocked(
  serviceOffline: boolean,
  isElevated: boolean | null | undefined,
): boolean {
  return !serviceOffline && isElevated === false;
}

/**
 * Resolve a unified tooltip explaining that Administrator mode is required.
 */
export function getAdminRequiredTooltip(
  t: TranslateFn,
  locked: boolean,
  options?: AdminTooltipOptions,
): string | undefined {
  if (!locked) {
    return options?.fallbackTitle;
  }
  const tip = t("common.adminRequiredTip");
  const actionLabel = options?.actionLabel?.trim();
  return actionLabel ? `${actionLabel} — ${tip}` : tip;
}
