import {
  PENDING_RECOVERY_REQUIRED,
  PRESET_CHANGED_CONFLICT,
  WIFI_PERMISSION_REQUIRED,
  type EngineStatus,
  type PresetConcurrencyToken,
} from "./types";

export function errorToString(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export function isPresetChangedConflict(err: unknown): boolean {
  return errorToString(err).includes(PRESET_CHANGED_CONFLICT);
}

export function isPendingRecoveryRequired(err: unknown): boolean {
  return errorToString(err).includes(PENDING_RECOVERY_REQUIRED);
}

export function isWifiPermissionRequired(reason?: string | null): boolean {
  return Boolean(reason && reason.includes(WIFI_PERMISSION_REQUIRED));
}

export function extractConflictPresetName(err: unknown): string | null {
  const msg = errorToString(err);
  const cnMatch = /「([^」]+)」/.exec(msg);
  if (cnMatch?.[1]) return cnMatch[1];
  const enMatch = /preset\s+"([^"]+)"/i.exec(msg);
  if (enMatch?.[1]) return enMatch[1];
  return null;
}

export function formatPresetConflictError(
  err: unknown,
  t: (key: never, params?: Record<string, string | number>) => string,
): string {
  const msg = errorToString(err);
  if (!isPresetChangedConflict(msg)) {
    return msg;
  }
  const activeName = extractConflictPresetName(msg);
  if (activeName) {
    return t("presetConflict.bannerWithName" as never, { name: activeName });
  }
  return t("presetConflict.bannerGeneric" as never);
}

export function getStatusPresetToken(
  status: EngineStatus | null | undefined,
): PresetConcurrencyToken | undefined {
  if (!status?.active_preset_id) {
    return undefined;
  }
  return {
    expectedPresetId: status.active_preset_id,
    expectedRevision: status.presets_revision ?? null,
  };
}
