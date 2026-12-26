export const SILENT_FETCH_RETRY_DELAYS_MS = [500, 1500, 3000] as const;

export function getSilentFetchRetryDelay(attempt: number): number | null {
  if (attempt < 0 || attempt >= SILENT_FETCH_RETRY_DELAYS_MS.length) {
    return null;
  }
  return SILENT_FETCH_RETRY_DELAYS_MS[attempt];
}

export function resolveSidebarRoutingRulesCount(params: {
  loadedRulesCount: number | null;
  statusRulesCount: number | null | undefined;
  mihomoRunning: boolean;
}): number | null {
  if (params.loadedRulesCount !== null) {
    return params.loadedRulesCount;
  }
  if (!params.mihomoRunning) {
    return null;
  }
  return typeof params.statusRulesCount === "number"
    ? params.statusRulesCount
    : null;
}

export function shouldFetchMihomoRules(params: {
  page: string;
  serviceOffline: boolean;
  mihomoRunning: boolean;
}): boolean {
  return Boolean(
    !params.serviceOffline && params.mihomoRunning && params.page === "routing",
  );
}

export function shouldFetchProxyProviders(params: {
  page: string;
  baseToken: string | null;
}): boolean {
  return Boolean(params.baseToken && params.page === "proxies");
}

export function shouldFetchRuleProviders(params: {
  page: string;
  baseToken: string | null;
}): boolean {
  return Boolean(params.baseToken && params.page === "routing");
}

export function isWaitingMihomoSnapForExit(params: {
  serviceOffline: boolean;
  mihomoEnabled: boolean;
  mihomoRunning: boolean;
  mihomoMode: string;
  snapToken: string | null;
  settledToken?: string | null;
  currentSnapToken: string;
  waitingRetry: boolean;
  runtimeConfigGeneration: number | undefined;
  profilesSettled: boolean;
}): boolean {
  const effectiveSettledToken =
    params.settledToken !== undefined ? params.settledToken : params.snapToken;
  return Boolean(
    !params.serviceOffline &&
      params.mihomoEnabled &&
      params.mihomoRunning &&
      params.mihomoMode !== "direct" &&
      (effectiveSettledToken !== params.currentSnapToken ||
        params.waitingRetry ||
        (params.runtimeConfigGeneration === undefined &&
          !params.profilesSettled)),
  );
}

export function canCacheExitProbeForMihomo(params: {
  mihomoEnabled: boolean;
  mihomoMode: string;
  hasSnapshot: boolean;
  snapToken: string | null;
  currentSnapToken: string;
}): boolean {
  if (!params.mihomoEnabled || params.mihomoMode === "direct") {
    return true;
  }
  return (
    params.hasSnapshot &&
    params.snapToken !== null &&
    params.snapToken === params.currentSnapToken
  );
}

export function buildMihomoSnapToken(params: {
  activePresetId?: string | null;
  presetsRevision?: number | null;
  activeProfileId?: string | null;
  activeRoutingTemplateId?: string | null;
  runtimeConfigGeneration?: number | null;
  mode?: string | null;
}): string {
  return `${params.activePresetId ?? ""}:${params.presetsRevision ?? 0}:${params.activeProfileId ?? ""}:${params.activeRoutingTemplateId ?? ""}:${params.runtimeConfigGeneration ?? 0}:${params.mode ?? "rule"}`;
}

export function buildMihomoSnapContextKey(params: {
  activePresetId?: string | null;
  activeProfileId?: string | null;
  activeRoutingTemplateId?: string | null;
  runtimeConfigGeneration?: number | null;
  mode?: string | null;
}): string {
  return JSON.stringify([
    params.activePresetId ?? "",
    params.activeProfileId ?? "",
    params.activeRoutingTemplateId ?? "",
    params.runtimeConfigGeneration ?? 0,
    params.mode ?? "rule",
  ]);
}

export function shouldSkipDuplicateSilentFetch(params: {
  silent: boolean;
  force?: boolean;
  inFlightKey: string | null;
  targetKey: string;
}): boolean {
  return Boolean(
    params.silent &&
      !params.force &&
      params.inFlightKey !== null &&
      params.inFlightKey === params.targetKey,
  );
}

export interface ProxiesSnapshotLifecycleState {
  page: string;
  serviceOffline: boolean;
  mihomoRunning: boolean;
  currentSnapToken: string;
  currentContextKey?: string;
}

export interface ProxiesSnapshotLifecycle<TSnap, TTimer = number> {
  refresh: (
    silent?: boolean,
    explicitSnapToken?: string,
    force?: boolean,
  ) => Promise<void>;
  ensureOnProxiesPage: () => void;
  reset: (opts?: { clearWaitingRetry?: boolean }) => void;
  dispose: () => void;
  getRetryCount: () => number;
  isWaitingRetry: () => boolean;
  getInFlightToken: () => string | null;
  _debugTimer?: () => TTimer | null;
  _debugLastSnap?: () => TSnap | null;
}

export function createProxiesSnapshotLifecycle<TSnap, TTimer = number>(opts: {
  fetchProxies: () => Promise<TSnap>;
  scheduleTimer: (fn: () => void, delayMs: number) => TTimer;
  clearTimer: (id: TTimer) => void;
  getState: () => ProxiesSnapshotLifecycleState;
  onSnap: (snap: TSnap | null) => void;
  onSnapToken: (token: string | null) => void;
  onSettledToken?: (token: string | null) => void;
  onSnapContextKey?: (contextKey: string | null) => void;
  onLoading: (loading: boolean) => void;
  onWaitingRetry: (waiting: boolean) => void;
  onError?: (err: unknown) => void;
  onClearError?: (reportedErr: unknown) => void;
}): ProxiesSnapshotLifecycle<TSnap, TTimer> {
  let reqSeq = 0;
  let retryCount = 0;
  let retryTimer: TTimer | null = null;
  let inFlightKey: string | null = null;
  let lastTargetToken: string | null = null;
  let lastSnap: TSnap | null = null;
  let lastSnapToken: string | null = null;
  let lastSnapContextKey: string | null = null;
  let hasReportedError = false;
  let lastReportedError: unknown = undefined;
  let loading = false;
  let waitingRetry = false;
  let disposed = false;

  const clearReportedError = () => {
    if (hasReportedError) {
      const prevErr = lastReportedError;
      hasReportedError = false;
      lastReportedError = undefined;
      opts.onClearError?.(prevErr);
    }
  };

  const clearRetryTimer = () => {
    if (retryTimer !== null) {
      opts.clearTimer(retryTimer);
      retryTimer = null;
    }
  };

  const refresh = async (
    silent = false,
    explicitSnapToken?: string,
    force = false,
  ): Promise<void> => {
    if (disposed) return;
    const state = opts.getState();
    const targetSnapToken = explicitSnapToken ?? state.currentSnapToken;
    const targetContextKey =
      targetSnapToken === state.currentSnapToken
        ? (state.currentContextKey ?? targetSnapToken)
        : targetSnapToken;
    if (
      shouldSkipDuplicateSilentFetch({
        silent,
        force,
        inFlightKey,
        targetKey: targetSnapToken,
      })
    ) {
      return;
    }
    clearRetryTimer();
    if (lastTargetToken !== targetSnapToken || !silent || force) {
      lastTargetToken = targetSnapToken;
      retryCount = 0;
      waitingRetry = false;
      opts.onWaitingRetry(false);
    }
    const seq = ++reqSeq;
    inFlightKey = targetSnapToken;
    if (lastSnapToken !== targetSnapToken) {
      opts.onSettledToken?.(null);
    }
    if (!silent) {
      clearReportedError();
      loading = true;
      opts.onLoading(true);
    }
    try {
      const snap = await opts.fetchProxies();
      if (disposed) return;
      const latest = opts.getState();
      if (seq === reqSeq && targetSnapToken === latest.currentSnapToken) {
        retryCount = 0;
        waitingRetry = false;
        lastSnap = snap;
        lastSnapToken = targetSnapToken;
        lastSnapContextKey = targetContextKey;
        clearReportedError();
        opts.onWaitingRetry(false);
        opts.onSnapToken(targetSnapToken);
        opts.onSettledToken?.(targetSnapToken);
        opts.onSnapContextKey?.(targetContextKey);
        opts.onSnap(snap);
      }
    } catch (err) {
      if (disposed) return;
      const latest = opts.getState();
      if (seq === reqSeq && targetSnapToken === latest.currentSnapToken) {
        const preserveExistingSnap =
          lastSnap !== null &&
          (lastSnapToken === targetSnapToken ||
            (lastSnapContextKey !== null &&
              lastSnapContextKey === targetContextKey));
        if (!preserveExistingSnap) {
          lastSnap = null;
          lastSnapToken = null;
          lastSnapContextKey = null;
          opts.onSnapToken(null);
          opts.onSnapContextKey?.(null);
          opts.onSnap(null);
        }
        if (!silent) {
          hasReportedError = true;
          lastReportedError = err;
          opts.onError?.(err);
        }
        const delay =
          !latest.serviceOffline && latest.mihomoRunning
            ? getSilentFetchRetryDelay(retryCount)
            : null;
        if (delay !== null) {
          retryCount += 1;
          waitingRetry = true;
          opts.onWaitingRetry(true);
          retryTimer = opts.scheduleTimer(() => {
            retryTimer = null;
            if (disposed) return;
            const now = opts.getState();
            if (
              !now.serviceOffline &&
              now.mihomoRunning &&
              targetSnapToken === now.currentSnapToken
            ) {
              void refresh(true, targetSnapToken, false);
            }
          }, delay);
        } else {
          waitingRetry = false;
          opts.onWaitingRetry(false);
          opts.onSettledToken?.(targetSnapToken);
        }
      }
    } finally {
      if (!disposed && seq === reqSeq) {
        inFlightKey = null;
        loading = false;
        opts.onLoading(false);
      }
    }
  };

  const ensureOnProxiesPage = () => {
    if (disposed) return;
    const state = opts.getState();
    if (
      state.page !== "proxies" ||
      state.serviceOffline ||
      !state.mihomoRunning ||
      (lastSnap !== null && lastSnapToken === state.currentSnapToken) ||
      loading ||
      waitingRetry ||
      inFlightKey === state.currentSnapToken
    ) {
      return;
    }
    retryCount = 0;
    lastTargetToken = state.currentSnapToken;
    void refresh(true, state.currentSnapToken, false);
  };

  const reset = () => {
    clearRetryTimer();
    reqSeq += 1;
    inFlightKey = null;
    lastTargetToken = null;
    retryCount = 0;
    lastSnap = null;
    lastSnapToken = null;
    lastSnapContextKey = null;
    clearReportedError();
    loading = false;
    waitingRetry = false;
    if (!disposed) {
      opts.onWaitingRetry(false);
      opts.onSnapContextKey?.(null);
      opts.onSnap(null);
      opts.onSnapToken(null);
      opts.onSettledToken?.(null);
      opts.onLoading(false);
    }
  };

  const dispose = () => {
    disposed = true;
    clearRetryTimer();
    reqSeq += 1;
    inFlightKey = null;
  };

  return {
    refresh,
    ensureOnProxiesPage,
    reset,
    dispose,
    getRetryCount: () => retryCount,
    isWaitingRetry: () => waitingRetry,
    getInFlightToken: () => inFlightKey,
    _debugTimer: () => retryTimer,
    _debugLastSnap: () => lastSnap,
  };
}

export function resolveProxiesPanelViewState<TSnap>(params: {
  serviceOffline: boolean;
  mihomoRunning: boolean;
  snap: TSnap | null;
  snapToken: string | null;
  settledToken?: string | null;
  snapContextKey?: string | null;
  currentSnapToken: string;
  currentContextKey?: string;
  loading: boolean;
  waitingRetry: boolean;
}): {
  snapshot: TSnap | null;
  loading: boolean;
  stale: boolean;
  contextStale: boolean;
} {
  const active = !params.serviceOffline && params.mihomoRunning;
  const stale = active && params.snapToken !== params.currentSnapToken;
  const settled =
    !active ||
    (params.settledToken !== undefined
      ? params.settledToken === params.currentSnapToken
      : params.snapToken === params.currentSnapToken);
  const contextStale =
    active &&
    (params.currentContextKey !== undefined
      ? params.snapContextKey !== params.currentContextKey
      : stale);
  const snapshot = contextStale ? null : params.snap;
  const loading =
    params.loading ||
    (stale && !settled) ||
    (active && snapshot === null && params.waitingRetry);
  return { snapshot, loading, stale, contextStale };
}

export function resolveMissingPageRecoveryTargets(params: {
  page: string;
  serviceOffline: boolean;
  hasStatus: boolean;
  profilesLoadedOk: boolean;
  profilesInFlight: boolean;
  routingTemplatesLoadedOk: boolean;
  routingTemplatesInFlight: boolean;
  presetsLoadedOk: boolean;
  presetsInFlight: boolean;
  automationLoadedOk: boolean;
  automationInFlight: boolean;
}): {
  profiles: boolean;
  routingTemplates: boolean;
  presets: boolean;
  automation: boolean;
} {
  if (params.serviceOffline || !params.hasStatus) {
    return {
      profiles: false,
      routingTemplates: false,
      presets: false,
      automation: false,
    };
  }
  return {
    profiles:
      !params.profilesLoadedOk &&
      !params.profilesInFlight &&
      (params.page === "profiles" ||
        params.page === "dashboard" ||
        params.page === "rules" ||
        params.page === "presets"),
    routingTemplates:
      !params.routingTemplatesLoadedOk &&
      !params.routingTemplatesInFlight &&
      (params.page === "routing" || params.page === "presets"),
    presets:
      !params.presetsLoadedOk &&
      !params.presetsInFlight &&
      (params.page === "presets" || params.page === "automation"),
    automation:
      !params.automationLoadedOk &&
      !params.automationInFlight &&
      (params.page === "automation" || params.page === "presets"),
  };
}
