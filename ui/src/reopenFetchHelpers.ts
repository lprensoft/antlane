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
  currentSnapToken: string;
  waitingRetry: boolean;
  runtimeConfigGeneration: number | undefined;
  profilesSettled: boolean;
}): boolean {
  return Boolean(
    !params.serviceOffline &&
      params.mihomoEnabled &&
      params.mihomoRunning &&
      params.mihomoMode !== "direct" &&
      (params.snapToken !== params.currentSnapToken ||
        params.waitingRetry ||
        (params.runtimeConfigGeneration === undefined &&
          !params.profilesSettled)),
  );
}

export function shouldSkipDuplicateSilentFetch(params: {
  silent: boolean;
  inFlightKey: string | null;
  targetKey: string;
}): boolean {
  return Boolean(
    params.silent &&
      params.inFlightKey !== null &&
      params.inFlightKey === params.targetKey,
  );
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
