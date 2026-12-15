import type { Locale } from "./types";

export interface ProviderUpdateScope {
  serviceStartedAtMs: number | null;
  profileId: string | null;
  templateId: string | null;
  profileUpdatedAtMs: number | null;
  generation: number | null;
  running: boolean;
}

export interface ProviderListVersion {
  baseToken: string;
  generation: number;
  minGeneration?: number;
}

export function isProviderListVersionMatching(
  version: ProviderListVersion | null,
  baseToken: string,
  generation: number | null,
): boolean {
  if (!version || !baseToken || version.baseToken !== baseToken) {
    return false;
  }
  if (generation === null) {
    return true;
  }
  const minGen = version.minGeneration ?? version.generation;
  return generation >= minGen && generation <= version.generation;
}

export function buildProviderListBaseToken(params: {
  running: boolean;
  serviceStartedAtMs: number | null;
  profileId: string | null;
  profileUpdatedAtMs: number | null;
  templateId: string | null;
  backupRestoreSeq: number;
}): string {
  if (!params.running) return "";
  return `${params.serviceStartedAtMs ?? 0}:${params.profileId ?? ""}:${params.profileUpdatedAtMs ?? 0}:${params.templateId ?? ""}:${params.backupRestoreSeq}`;
}

export function resolveEffectiveProviderList<T>(params: {
  items: T[] | null;
  loadedVersion: ProviderListVersion | null;
  currentBaseToken: string;
  currentGeneration: number | null;
  hasAnyUpdating: boolean;
}): T[] | null {
  const { items, loadedVersion, currentBaseToken, currentGeneration, hasAnyUpdating } =
    params;
  if (!items || !loadedVersion || !currentBaseToken) return null;
  if (loadedVersion.baseToken !== currentBaseToken) return null;
  if (
    isProviderListVersionMatching(
      loadedVersion,
      currentBaseToken,
      currentGeneration,
    )
  ) {
    return items;
  }
  // Keep list visible while an update queue is actively running and generation is
  // advancing forward, avoiding mid-batch UI flicker before list refresh finishes.
  if (
    hasAnyUpdating &&
    currentGeneration !== null &&
    currentGeneration > loadedVersion.generation
  ) {
    return items;
  }
  return null;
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
  adoptSiblingGeneration: (nextScope: ProviderUpdateScope) => void;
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

function isBaseScopeMatched(
  a: ProviderUpdateScope,
  b: ProviderUpdateScope,
): boolean {
  return (
    a.running === b.running &&
    a.serviceStartedAtMs === b.serviceStartedAtMs &&
    a.profileId === b.profileId &&
    a.templateId === b.templateId &&
    a.profileUpdatedAtMs === b.profileUpdatedAtMs
  );
}

export function createProviderUpdateQueue(deps: {
  initialScope: ProviderUpdateScope;
  updateProvider: (
    name: string,
    scope: ProviderUpdateScopeParams,
  ) => Promise<number | void>;
  onStateChange: (snapshot: ProviderQueueSnapshot) => void;
  onSelfGenerationAdvanced?: (
    nextGen: number,
    advancedScope: ProviderUpdateScope,
  ) => void;
  refreshScopeOnError?: () => Promise<ProviderUpdateScope | null>;
  isExternallyBusy?: () => boolean;
  onSettled?: (
    succeededCount: number,
    failedCount?: number,
  ) => void | Promise<void>;
}): ProviderUpdateQueue {
  let epoch = 0;
  let baseEpoch = 0;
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
    const baseChanged = !isBaseScopeMatched(nextScope, trackedScope);
    epoch += 1;
    if (baseChanged) {
      baseEpoch += 1;
    }
    trackedScope = { ...nextScope };
    selfAdvancedGeneration = null;
    pendingObservedGeneration = null;
    batchActive = false;
    inFlightNames.clear();
    queuedNames.clear();
    if (!keepErrors || baseChanged) {
      errors = {};
    }
    emit();
  };

  const recordSelfGeneration = (nextGen: number | void) => {
    if (
      typeof nextGen === "number" &&
      Number.isFinite(nextGen) &&
      (trackedScope.generation === null || nextGen >= trackedScope.generation)
    ) {
      const advanced =
        trackedScope.generation === null || nextGen > trackedScope.generation;
      trackedScope = { ...trackedScope, generation: nextGen };
      selfAdvancedGeneration = nextGen;
      if (advanced) {
        deps.onSelfGenerationAdvanced?.(nextGen, { ...trackedScope });
      }
    }
  };

  const adoptSiblingGeneration = (nextScope: ProviderUpdateScope) => {
    if (!isBaseScopeMatched(nextScope, trackedScope)) {
      return;
    }
    if (
      nextScope.generation === null ||
      !Number.isFinite(nextScope.generation)
    ) {
      return;
    }
    if (
      trackedScope.generation !== null &&
      nextScope.generation <= trackedScope.generation
    ) {
      return;
    }
    trackedScope = { ...trackedScope, generation: nextScope.generation };
    selfAdvancedGeneration = nextScope.generation;
    if (
      pendingObservedGeneration !== null &&
      pendingObservedGeneration <= nextScope.generation
    ) {
      pendingObservedGeneration = null;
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

  const reconcileErrorState = async (callEpoch: number): Promise<boolean> => {
    if (epoch !== callEpoch) {
      return true;
    }
    if (pendingObservedGeneration === null && deps.refreshScopeOnError) {
      const latestScope = await deps.refreshScopeOnError().catch(() => null);
      if (epoch !== callEpoch) {
        return true;
      }
      if (!latestScope) {
        return true;
      }
      if (!isBaseScopeMatched(latestScope, trackedScope)) {
        resetForScope(latestScope, false);
        return true;
      }
      if (
        latestScope.generation !== null &&
        (trackedScope.generation === null ||
          latestScope.generation > trackedScope.generation)
      ) {
        pendingObservedGeneration = latestScope.generation;
      }
    }
    return reconcilePendingGeneration(undefined, true);
  };

  const syncScope = (nextScope: ProviderUpdateScope) => {
    const baseMatched = isBaseScopeMatched(nextScope, trackedScope);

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
      // Keep provider error badges on same profile/template if runtime generation drifts.
      resetForScope(nextScope, true);
      return;
    }

    resetForScope(nextScope, false);
  };

  const runSingle = async (name: string) => {
    if (
      !trackedScope.running ||
      batchActive ||
      inFlightNames.size > 0 ||
      queuedNames.size > 0 ||
      deps.isExternallyBusy?.()
    ) {
      return;
    }
    const callEpoch = epoch;
    const callBaseEpoch = baseEpoch;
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
    let failed = false;
    try {
      const nextGen = await deps.updateProvider(name, {
        expectedProfileId,
        expectedRuntimeConfigGeneration,
      });
      if (epoch === callEpoch) {
        recordSelfGeneration(nextGen);
        succeeded = true;
        inFlightNames.delete(name);
        reconcilePendingGeneration(nextGen);
      }
    } catch (err) {
      if (epoch === callEpoch) {
        errors = { ...errors, [name]: String(err) };
        failed = true;
        await reconcileErrorState(callEpoch);
      }
    } finally {
      if (epoch === callEpoch) {
        inFlightNames.delete(name);
        emit();
      }
    }

    if ((succeeded || failed) && baseEpoch === callBaseEpoch) {
      await deps.onSettled?.(succeeded ? 1 : 0, failed ? 1 : 0);
    }
  };

  const runAll = async (names: string[]) => {
    const uniqueNames = Array.from(new Set(names));
    if (
      !trackedScope.running ||
      batchActive ||
      inFlightNames.size > 0 ||
      queuedNames.size > 0 ||
      deps.isExternallyBusy?.() ||
      uniqueNames.length === 0
    ) {
      return;
    }

    const callEpoch = epoch;
    const callBaseEpoch = baseEpoch;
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
    let failedCount = 0;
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
          succeededCount += 1;
          inFlightNames.delete(name);
          if (reconcilePendingGeneration(nextGen)) {
            break;
          }
        } catch (err) {
          if (epoch !== callEpoch) break;
          errors = { ...errors, [name]: String(err) };
          failedCount += 1;
          const shouldStop = await reconcileErrorState(callEpoch);
          if (shouldStop || epoch !== callEpoch) break;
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

    if ((succeededCount > 0 || failedCount > 0) && baseEpoch === callBaseEpoch) {
      await deps.onSettled?.(succeededCount, failedCount);
    }
  };

  return {
    syncScope,
    adoptSiblingGeneration,
    runSingle,
    runAll,
    getSnapshot: buildSnapshot,
  };
}
