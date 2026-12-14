import type { Locale } from "./types";

export function isInlineProviderVehicle(vehicleType: string): boolean {
  return vehicleType.trim().toLowerCase() === "inline";
}

export function formatProviderUpdatedAt(
  updatedAt: string | null | undefined,
  locale: Locale,
  neverUpdatedLabel: string,
): string {
  if (!updatedAt) return neverUpdatedLabel;
  const parsed = Date.parse(updatedAt);
  if (Number.isNaN(parsed)) return updatedAt;
  return new Date(parsed).toLocaleString(locale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

export function formatTrafficBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function formatExpireDate(expireSecs: number, locale: Locale): string {
  return new Date(expireSecs * 1000).toLocaleDateString(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
}

export async function runBoundedProviderUpdates(
  names: string[],
  updater: (name: string) => Promise<void>,
  concurrency = 3,
): Promise<{ succeeded: string[]; errors: Record<string, string> }> {
  const succeeded: string[] = [];
  const errors: Record<string, string> = {};
  if (names.length === 0) {
    return { succeeded, errors };
  }
  let cursor = 0;
  const workerCount = Math.min(Math.max(1, concurrency), names.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= names.length) break;
      const name = names[idx];
      try {
        await updater(name);
        succeeded.push(name);
      } catch (err) {
        errors[name] = String(err);
      }
    }
  });
  await Promise.all(workers);
  return { succeeded, errors };
}
