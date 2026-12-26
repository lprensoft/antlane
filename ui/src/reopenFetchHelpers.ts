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
