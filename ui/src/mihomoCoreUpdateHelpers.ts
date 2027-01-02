import type { TranslationKey } from "./i18n";
import {
  DOWNLOAD_PROXY_UNAVAILABLE,
  type EngineStatus,
  type MihomoCoreChannel,
  type MihomoCoreSource,
  type MihomoCoreUpdateCheckResult,
  type MihomoCoreUpdateTarget,
  type MihomoManagedCoreInfo,
} from "./types";

export const MAX_CONSECUTIVE_POLL_ERRORS = 10;

export function formatDownloadProxyError(
  err: unknown,
  t: (key: TranslationKey) => string,
): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes(DOWNLOAD_PROXY_UNAVAILABLE)) {
    return t("settings.downloadProxyUnavailableError");
  }
  return raw;
}

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

export function isValidSha256Hex(raw?: string | null): boolean {
  return Boolean(raw && SHA256_HEX_RE.test(raw.trim()));
}

/**
 * Returns `result` only if it matches `currentChannel`, preventing stale results
 * from an earlier channel check from leaking into UI display or update submission.
 */
export function getActiveCheckResult(
  result: MihomoCoreUpdateCheckResult | null,
  currentChannel: MihomoCoreChannel,
): MihomoCoreUpdateCheckResult | null {
  if (!result || result.channel !== currentChannel) {
    return null;
  }
  return result;
}

/**
 * Builds an exact pinned target payload (`tag`, `version`, `asset_name`, `sha256`).
 * Returns `null` if the release lacks a valid SHA-256 digest (fail-closed).
 */
export function buildCoreUpdateTarget(
  result: MihomoCoreUpdateCheckResult | null,
): MihomoCoreUpdateTarget | null {
  if (!result || !isValidSha256Hex(result.asset_sha256)) {
    return null;
  }
  const tag = result.latest_tag.trim();
  const version = result.latest_version.trim();
  const assetName = result.asset_name.trim();
  const sha256 = result.asset_sha256!.trim().toLowerCase();
  if (!tag || !version || !assetName) {
    return null;
  }
  return {
    tag,
    version,
    asset_name: assetName,
    sha256,
  };
}

export function canSubmitCoreUpdate(params: {
  activeResult: MihomoCoreUpdateCheckResult | null;
  busy: boolean;
  controlUnavailable: boolean;
  checking: boolean;
}): boolean {
  return (
    !params.busy &&
    !params.controlUnavailable &&
    !params.checking &&
    buildCoreUpdateTarget(params.activeResult) !== null
  );
}

export function advancePollFailureCount(
  prevCount: number,
  threshold = MAX_CONSECUTIVE_POLL_ERRORS,
): { nextCount: number; disconnected: boolean } {
  const nextCount = prevCount + 1;
  return {
    nextCount,
    disconnected: nextCount >= threshold,
  };
}

export interface CoreMissingStates {
  isUsingCustomBinary: boolean;
  managedCore: MihomoManagedCoreInfo | null;
  coreSource: MihomoCoreSource;
  renamedBundledName: string | null;
  activeCoreMissing: boolean;
  bundledSourceMissing: boolean;
  managedWorkingWithoutBundledSource: boolean;
  renamedCopyWorkingWithoutSource: boolean;
  showRepairButton: boolean;
}

export function computeCoreMissingStates(
  status: EngineStatus | null,
): CoreMissingStates {
  const mihomo = status?.mihomo;
  const isUsingCustomBinary = Boolean(
    mihomo?.config.custom_binary_path || mihomo?.has_custom_binary,
  );
  const managedCore = !isUsingCustomBinary ? (mihomo?.managed_core ?? null) : null;
  const coreSource: MihomoCoreSource = isUsingCustomBinary
    ? "custom"
    : managedCore
      ? "managed"
      : (mihomo?.core_source ?? "bundled");
  const renamedBundledName = !isUsingCustomBinary
    ? mihomo?.config.bundled_binary_name?.trim() || null
    : null;

  const hasMihomo = Boolean(mihomo);
  const activeCoreMissing =
    hasMihomo && !isUsingCustomBinary && !mihomo?.binary_exists;
  const bundledSourceMissing =
    hasMihomo &&
    (!isUsingCustomBinary || Boolean(mihomo?.core_recovery_pending)) &&
    mihomo?.bundled_binary_exists === false;
  const managedWorkingWithoutBundledSource =
    coreSource === "managed" &&
    Boolean(mihomo?.binary_exists) &&
    mihomo?.bundled_binary_exists === false;
  const renamedCopyWorkingWithoutSource =
    coreSource === "bundled" &&
    Boolean(mihomo?.binary_exists) &&
    mihomo?.bundled_binary_exists === false &&
    Boolean(renamedBundledName);

  return {
    isUsingCustomBinary,
    managedCore,
    coreSource,
    renamedBundledName,
    activeCoreMissing,
    bundledSourceMissing,
    managedWorkingWithoutBundledSource,
    renamedCopyWorkingWithoutSource,
    showRepairButton: activeCoreMissing || bundledSourceMissing,
  };
}

export interface ModalCurrentCoreState {
  isUsingCustomBinary: boolean;
  managedCore: MihomoManagedCoreInfo | null;
  coreRecoveryPending: boolean;
  currentSource: MihomoCoreSource;
  currentVersion: string | null;
  bundledVersion: string | null;
  bundledBinaryMissing: boolean;
  aliasName: string | null;
  canResetManaged: boolean;
}

/**
 * Computes current core display state, strictly preferring live `status.mihomo`
 * over cached `activeCheckResult` whenever live daemon status is available.
 */
export function resolveModalCurrentCoreState(
  status: EngineStatus | null,
  activeCheckResult: MihomoCoreUpdateCheckResult | null,
): ModalCurrentCoreState {
  const mihomoStatus = status?.mihomo;
  const isUsingCustomBinary = Boolean(
    mihomoStatus?.config.custom_binary_path || mihomoStatus?.has_custom_binary,
  );
  const coreRecoveryPending = Boolean(mihomoStatus?.core_recovery_pending);
  const managedCore = mihomoStatus
    ? isUsingCustomBinary
      ? null
      : (mihomoStatus.managed_core ?? null)
    : (activeCheckResult?.managed_core ?? null);
  const currentSource: MihomoCoreSource = isUsingCustomBinary
    ? "custom"
    : managedCore
      ? "managed"
      : mihomoStatus
        ? (mihomoStatus.core_source ?? "bundled")
        : (activeCheckResult?.current_source ?? "bundled");
  const bundledVersion =
    mihomoStatus?.bundled_version ?? activeCheckResult?.bundled_version ?? null;
  const currentVersion = mihomoStatus
    ? (mihomoStatus.version ??
      managedCore?.version ??
      (currentSource === "bundled" ? bundledVersion : null) ??
      (activeCheckResult?.current_source === currentSource
        ? activeCheckResult.current_version
        : null) ??
      null)
    : (activeCheckResult?.current_version ?? null);
  const bundledBinaryMissing = mihomoStatus?.bundled_binary_exists === false;
  const aliasName = !isUsingCustomBinary
    ? mihomoStatus?.config.bundled_binary_name?.trim() || null
    : null;
  const canResetManaged =
    (Boolean(managedCore) && !isUsingCustomBinary) || coreRecoveryPending;

  return {
    isUsingCustomBinary,
    managedCore,
    coreRecoveryPending,
    currentSource,
    currentVersion,
    bundledVersion,
    bundledBinaryMissing,
    aliasName,
    canResetManaged,
  };
}
