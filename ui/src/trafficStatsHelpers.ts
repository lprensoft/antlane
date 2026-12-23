import type { TrafficBreakdownTab } from "./relaunchViewState";
import {
  TRAFFIC_OTHER_DOMAINS_KEY,
  TRAFFIC_UNRESOLVED_DOMAIN_KEY,
  type Locale,
  type TrafficAppStat,
  type TrafficDomainStat,
  type TrafficProxyStat,
  type TrafficRuleStat,
} from "./types";

export type TrafficSortColumn = "name" | "upload" | "download" | "connections";
export type TrafficSortDir = "asc" | "desc";
export type TrafficRuleChildMode = "apps" | "domains";

export interface TrafficMetricsLike {
  upload_bytes: number;
  download_bytes: number;
  connections: number;
}

export interface ProcessedTrafficRule extends TrafficRuleStat {
  apps: TrafficAppStat[];
  domains: TrafficDomainStat[];
  autoPreferDomains: boolean;
}

export function getNextTrafficSort(
  currentCol: TrafficSortColumn,
  currentDir: TrafficSortDir,
  clickedCol: TrafficSortColumn,
): { col: TrafficSortColumn; dir: TrafficSortDir } {
  if (currentCol === clickedCol) {
    return {
      col: clickedCol,
      dir: currentDir === "asc" ? "desc" : "asc",
    };
  }
  return {
    col: clickedCol,
    dir: clickedCol === "name" ? "asc" : "desc",
  };
}

export function isTrafficDomainSentinel(domain: string): boolean {
  return (
    domain === TRAFFIC_OTHER_DOMAINS_KEY ||
    domain === TRAFFIC_UNRESOLVED_DOMAIN_KEY
  );
}

export function trafficDomainSentinelRank(key?: string): number {
  if (key === TRAFFIC_UNRESOLVED_DOMAIN_KEY) return 1;
  if (key === TRAFFIC_OTHER_DOMAINS_KEY) return 2;
  return 0;
}

export function normalizeTrafficTabForPrivilege(
  tab: TrafficBreakdownTab,
  isElevated: boolean | null,
): TrafficBreakdownTab {
  if (isElevated === false && (tab === "apps" || tab === "domains")) {
    return "rules";
  }
  return tab;
}

export function normalizeTrafficSearchQuery(raw: string): string {
  return raw.trim().toLowerCase();
}

export function matchesTrafficKeyword(
  normalizedQuery: string,
  ...fields: Array<string | null | undefined>
): boolean {
  if (!normalizedQuery) return true;
  for (const field of fields) {
    if (typeof field === "string" && field.toLowerCase().includes(normalizedQuery)) {
      return true;
    }
  }
  return false;
}

export function compareTrafficItems(
  a: TrafficMetricsLike,
  b: TrafficMetricsLike,
  col: TrafficSortColumn,
  dir: TrafficSortDir,
  aName: string,
  bName: string,
  locale: Locale,
  aKey?: string,
  bKey?: string,
): number {
  const rankA = trafficDomainSentinelRank(aKey);
  const rankB = trafficDomainSentinelRank(bKey);

  if (col === "name") {
    if (rankA !== rankB) {
      return rankA - rankB;
    }
    const cmp = aName.localeCompare(bName, locale, {
      numeric: true,
      sensitivity: "base",
    });
    if (cmp !== 0) {
      return dir === "asc" ? cmp : -cmp;
    }
    const tieDown = b.download_bytes - a.download_bytes;
    if (tieDown !== 0) return tieDown;
    const tieUp = b.upload_bytes - a.upload_bytes;
    if (tieUp !== 0) return tieUp;
    return b.connections - a.connections;
  }

  const getVal = (item: TrafficMetricsLike) =>
    col === "upload"
      ? item.upload_bytes
      : col === "download"
        ? item.download_bytes
        : item.connections;
  const diff = getVal(a) - getVal(b);
  if (diff !== 0) {
    return dir === "desc" ? -diff : diff;
  }
  const tieDown = b.download_bytes - a.download_bytes;
  if (tieDown !== 0) return tieDown;
  const tieUp = b.upload_bytes - a.upload_bytes;
  if (tieUp !== 0) return tieUp;
  if (rankA !== rankB) {
    return rankA - rankB;
  }
  return aName.localeCompare(bName, locale, {
    numeric: true,
    sensitivity: "base",
  });
}

export function filterAndSortTrafficRules(params: {
  rules: TrafficRuleStat[];
  sortCol: TrafficSortColumn;
  sortDir: TrafficSortDir;
  locale: Locale;
  searchQuery: string;
  isElevated: boolean | null;
  resolveRuleLabel: (rule: TrafficRuleStat) => string;
  resolveAppLabel: (app: TrafficAppStat) => string;
  resolveDomainLabel: (domain: string) => string;
}): ProcessedTrafficRule[] {
  const {
    rules,
    sortCol,
    sortDir,
    locale,
    searchQuery,
    isElevated,
    resolveRuleLabel,
    resolveAppLabel,
    resolveDomainLabel,
  } = params;
  const q = normalizeTrafficSearchQuery(searchQuery);
  const allowDomains = isElevated !== false;
  const out: ProcessedTrafficRule[] = [];

  for (const rule of rules) {
    const ruleLabel = resolveRuleLabel(rule);
    const ruleMatchesSelf = matchesTrafficKeyword(q, ruleLabel);
    const rawDomains = allowDomains ? (rule.domains ?? []) : [];
    const matchedApps = q
      ? rule.apps.filter((app) =>
          matchesTrafficKeyword(q, resolveAppLabel(app), app.exe_path),
        )
      : rule.apps;
    const matchedDomains = q
      ? rawDomains.filter((d) =>
          matchesTrafficKeyword(q, d.domain, resolveDomainLabel(d.domain)),
        )
      : rawDomains;

    if (
      q &&
      !ruleMatchesSelf &&
      matchedApps.length === 0 &&
      matchedDomains.length === 0
    ) {
      continue;
    }

    const visibleApps = [...(!q || ruleMatchesSelf ? rule.apps : matchedApps)];
    visibleApps.sort((a, b) =>
      compareTrafficItems(
        a,
        b,
        sortCol,
        sortDir,
        resolveAppLabel(a),
        resolveAppLabel(b),
        locale,
      ),
    );

    const visibleDomains = [
      ...(!q || ruleMatchesSelf ? rawDomains : matchedDomains),
    ];
    visibleDomains.sort((a, b) =>
      compareTrafficItems(
        a,
        b,
        sortCol,
        sortDir,
        resolveDomainLabel(a.domain),
        resolveDomainLabel(b.domain),
        locale,
        a.domain,
        b.domain,
      ),
    );

    out.push({
      ...rule,
      apps: visibleApps,
      domains: visibleDomains,
      autoPreferDomains: Boolean(
        q &&
          !ruleMatchesSelf &&
          matchedApps.length === 0 &&
          matchedDomains.length > 0,
      ),
    });
  }

  out.sort((a, b) =>
    compareTrafficItems(
      a,
      b,
      sortCol,
      sortDir,
      resolveRuleLabel(a),
      resolveRuleLabel(b),
      locale,
    ),
  );
  return out;
}

export function filterAndSortTrafficDomains(params: {
  domains: TrafficDomainStat[];
  sortCol: TrafficSortColumn;
  sortDir: TrafficSortDir;
  locale: Locale;
  searchQuery: string;
  resolveDomainLabel: (domain: string) => string;
}): TrafficDomainStat[] {
  const { domains, sortCol, sortDir, locale, searchQuery, resolveDomainLabel } =
    params;
  const q = normalizeTrafficSearchQuery(searchQuery);
  const list = q
    ? domains.filter((d) =>
        matchesTrafficKeyword(q, d.domain, resolveDomainLabel(d.domain)),
      )
    : [...domains];
  list.sort((a, b) =>
    compareTrafficItems(
      a,
      b,
      sortCol,
      sortDir,
      resolveDomainLabel(a.domain),
      resolveDomainLabel(b.domain),
      locale,
      a.domain,
      b.domain,
    ),
  );
  return list;
}

export function filterAndSortTrafficProxies(params: {
  proxies: TrafficProxyStat[];
  sortCol: TrafficSortColumn;
  sortDir: TrafficSortDir;
  locale: Locale;
  searchQuery: string;
}): TrafficProxyStat[] {
  const { proxies, sortCol, sortDir, locale, searchQuery } = params;
  const q = normalizeTrafficSearchQuery(searchQuery);
  const list = q
    ? proxies.filter((p) => matchesTrafficKeyword(q, p.proxy_name))
    : [...proxies];
  list.sort((a, b) =>
    compareTrafficItems(
      a,
      b,
      sortCol,
      sortDir,
      a.proxy_name,
      b.proxy_name,
      locale,
    ),
  );
  return list;
}

export function filterAndSortTrafficApps(params: {
  apps: TrafficAppStat[];
  sortCol: TrafficSortColumn;
  sortDir: TrafficSortDir;
  locale: Locale;
  searchQuery: string;
  resolveAppLabel: (app: TrafficAppStat) => string;
}): TrafficAppStat[] {
  const { apps, sortCol, sortDir, locale, searchQuery, resolveAppLabel } =
    params;
  const q = normalizeTrafficSearchQuery(searchQuery);
  const list = q
    ? apps.filter((a) =>
        matchesTrafficKeyword(q, resolveAppLabel(a), a.exe_path),
      )
    : [...apps];
  list.sort((a, b) =>
    compareTrafficItems(
      a,
      b,
      sortCol,
      sortDir,
      resolveAppLabel(a),
      resolveAppLabel(b),
      locale,
    ),
  );
  return list;
}
