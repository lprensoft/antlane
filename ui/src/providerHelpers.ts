import type { Locale } from "./types";

export interface ProviderUpdateScope {
  serviceStartedAtMs: number | null;
  profileId: string | null;
  templateId: string | null;
  profileUpdatedAtMs: number | null;
  generation: number | null;
  running: boolean;
}

export interface ProviderUpdateScopeParams {
  expectedProfileId: string | null;
  expectedRuntimeConfigGeneration: number | null;
}

export interface ProviderQueueSnapshot {
  updatingNames: Record<string, boolean>;
  updatingAll: boolean;
  hasAnyUpdating: boolean;
  errors: Record<string, string>;
}

export const EMPTY_PROVIDER_QUEUE_SNAPSHOT: ProviderQueueSnapshot = {
  updatingNames: {},
  updatingAll: false,
  hasAnyUpdating: false,
  errors: {},
};

export interface ProviderUpdateQueue {
  syncScope: (nextScope: ProviderUpdateScope) => void;
  runSingle: (name: string) => Promise<void>;
  runAll: (names: string[]) => Promise<void>;
  getSnapshot: () => ProviderQueueSnapshot;
}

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
  shouldContinue?: () => boolean,
): Promise<{ succeeded: string[]; errors: Record<string, string> }> {
  const succeeded: string[] = [];
  const errors: Record<string, string> = {};
  const uniqueNames = Array.from(new Set(names));
  if (uniqueNames.length === 0) {
    return { succeeded, errors };
  }
  let cursor = 0;
  const workerCount = Math.min(Math.max(1, concurrency), uniqueNames.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      if (shouldContinue && !shouldContinue()) break;
      const idx = cursor++;
      if (idx >= uniqueNames.length) break;
      const name = uniqueNames[idx];
      try {
        await updater(name);
        if (shouldContinue && !shouldContinue()) break;
        succeeded.push(name);
      } catch (err) {
        if (shouldContinue && !shouldContinue()) break;
        errors[name] = String(err);
      }
    }
  });
  await Promise.all(workers);
  return { succeeded, errors };
}

export function createProviderUpdateQueue(deps: {
  initialScope: ProviderUpdateScope;
  updateProvider: (
    name: string,
    scope: ProviderUpdateScopeParams,
  ) => Promise<number | void>;
  onStateChange: (snapshot: ProviderQueueSnapshot) => void;
  onSettled?: (succeededCount: number) => void | Promise<void>;
}): ProviderUpdateQueue {
  let epoch = 0;
  let trackedScope: ProviderUpdateScope = { ...deps.initialScope };
  let selfAdvancedGeneration: number | null = null;
  let pendingObservedGeneration: number | null = null;
  let batchActive = false;
  const inFlightNames = new Set<string>();
  const queuedNames = new Set<string>();
  let errors: Record<string, string> = {};

  const buildSnapshot = (): ProviderQueueSnapshot => {
    const updatingNames: Record<string, boolean> = {};
    for (const name of queuedNames) {
      updatingNames[name] = true;
    }
    for (const name of inFlightNames) {
      updatingNames[name] = true;
    }
    return {
      updatingNames,
      updatingAll: batchActive,
      hasAnyUpdating: batchActive || inFlightNames.size > 0 || queuedNames.size > 0,
      errors: { ...errors },
    };
  };

  const emit = () => {
    deps.onStateChange(buildSnapshot());
  };

  const resetForScope = (nextScope: ProviderUpdateScope, keepErrors = false) => {
    epoch += 1;
    trackedScope = { ...nextScope };
    selfAdvancedGeneration = null;
    pendingObservedGeneration = null;
    batchActive = false;
    inFlightNames.clear();
    queuedNames.clear();
    if (!keepErrors) {
      errors = {};
    }
    emit();
  };

  const recordSelfGeneration = (nextGen: number | void) => {
    if (
      typeof nextGen === "number" &&
      Number.isFinite(nextGen) &&
      trackedScope.generation !== null &&
      nextGen >= trackedScope.generation
    ) {
      trackedScope = { ...trackedScope, generation: nextGen };
      selfAdvancedGeneration = nextGen;
    }
  };

  const reconcilePendingGeneration = (
    confirmedGen: number | void,
    keepErrorsOnDrift = false,
  ): boolean => {
    if (pendingObservedGeneration === null) {
      return false;
    }
    const observed = pendingObservedGeneration;
    pendingObservedGeneration = null;
    if (
      typeof confirmedGen === "number" &&
      Number.isFinite(confirmedGen) &&
      observed <= confirmedGen
    ) {
      return false;
    }
    // Generation advanced externally (beyond what our own in-flight request reported),
    // so reset queue state and adopt the newer observed generation.
    resetForScope({ ...trackedScope, generation: observed }, keepErrorsOnDrift);
    return true;
  };

  const syncScope = (nextScope: ProviderUpdateScope) => {
    const baseMatched =
      nextScope.running === trackedScope.running &&
      nextScope.serviceStartedAtMs === trackedScope.serviceStartedAtMs &&
      nextScope.profileId === trackedScope.profileId &&
      nextScope.templateId === trackedScope.templateId &&
      nextScope.profileUpdatedAtMs === trackedScope.profileUpdatedAtMs;

    if (baseMatched) {
      if (nextScope.generation === trackedScope.generation) {
        return;
      }
      // Ignore stale status polls carrying an older generation than our own sequential advancement
      if (
        selfAdvancedGeneration !== null &&
        nextScope.generation !== null &&
        trackedScope.generation !== null &&
        nextScope.generation < trackedScope.generation
      ) {
        return;
      }
      // Defer higher generation polls while an update request is in flight: status polling can
      // observe our own runtime reload before the update HTTP response returns.
      if (
        inFlightNames.size > 0 &&
        nextScope.generation !== null &&
        (trackedScope.generation === null || nextScope.generation > trackedScope.generation)
      ) {
        if (
          pendingObservedGeneration === null ||
          nextScope.generation > pendingObservedGeneration
        ) {
          pendingObservedGeneration = nextScope.generation;
        }
        return;
      }
    }

    resetForScope(nextScope);
  };

  const runSingle = async (name: string) => {
    if (
      !trackedScope.running ||
      batchActive ||
      inFlightNames.size > 0 ||
      queuedNames.size > 0
    ) {
      return;
    }
    const callEpoch = epoch;
    const expectedProfileId = trackedScope.profileId;
    const expectedRuntimeConfigGeneration = trackedScope.generation;

    inFlightNames.add(name);
    pendingObservedGeneration = null;
    if (Object.prototype.hasOwnProperty.call(errors, name)) {
      const nextErrors = { ...errors };
      delete nextErrors[name];
      errors = nextErrors;
    }
    emit();

    let succeeded = false;
    try {
      const nextGen = await deps.updateProvider(name, {
        expectedProfileId,
        expectedRuntimeConfigGeneration,
      });
      if (epoch !== callEpoch) return;
      recordSelfGeneration(nextGen);
      inFlightNames.delete(name);
      if (reconcilePendingGeneration(nextGen)) return;
      succeeded = true;
    } catch (err) {
      if (epoch !== callEpoch) return;
      errors = { ...errors, [name]: String(err) };
      inFlightNames.delete(name);
      if (reconcilePendingGeneration(undefined, true)) return;
    } finally {
      if (epoch === callEpoch) {
        inFlightNames.delete(name);
        emit();
      }
    }

    if (succeeded && epoch === callEpoch) {
      await deps.onSettled?.(1);
    }
  };

  const runAll = async (names: string[]) => {
    const uniqueNames = Array.from(new Set(names));
    if (
      !trackedScope.running ||
      batchActive ||
      inFlightNames.size > 0 ||
      queuedNames.size > 0 ||
      uniqueNames.length === 0
    ) {
      return;
    }

    const callEpoch = epoch;
    batchActive = true;
    for (const name of uniqueNames) {
      queuedNames.add(name);
    }
    if (Object.keys(errors).length > 0) {
      const nextErrors = { ...errors };
      for (const name of uniqueNames) {
        delete nextErrors[name];
      }
      errors = nextErrors;
    }
    emit();

    let succeededCount = 0;
    try {
      for (const name of uniqueNames) {
        if (epoch !== callEpoch) break;
        queuedNames.delete(name);
        inFlightNames.add(name);
        pendingObservedGeneration = null;
        emit();

        try {
          const nextGen = await deps.updateProvider(name, {
            expectedProfileId: trackedScope.profileId,
            expectedRuntimeConfigGeneration: trackedScope.generation,
          });
          if (epoch !== callEpoch) break;
          recordSelfGeneration(nextGen);
          inFlightNames.delete(name);
          if (reconcilePendingGeneration(nextGen)) {
            succeededCount += 1;
            break;
          }
          succeededCount += 1;
        } catch (err) {
          if (epoch !== callEpoch) break;
          errors = { ...errors, [name]: String(err) };
          inFlightNames.delete(name);
          if (reconcilePendingGeneration(undefined, true)) break;
        } finally {
          if (epoch === callEpoch) {
            inFlightNames.delete(name);
            emit();
          }
        }
      }
    } finally {
      if (epoch === callEpoch) {
        batchActive = false;
        queuedNames.clear();
        inFlightNames.clear();
        pendingObservedGeneration = null;
        emit();
      }
    }

    if (succeededCount > 0 && epoch === callEpoch) {
      await deps.onSettled?.(succeededCount);
    }
  };

  return {
    syncScope,
    runSingle,
    runAll,
    getSnapshot: buildSnapshot,
  };
}
