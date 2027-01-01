import type { NavPage } from "./components/Sidebar";
import type { ProxySubTab } from "./pages/ProxiesPage";
import type { RoutingSubTab } from "./pages/RoutingRulesPage";
import type { RulesSubTab } from "./pages/RulesPage";
import type { SystemLogsTab } from "./pages/SystemLogsPage";
import type { TrafficRange } from "./types";

export type TrafficBreakdownTab = "rules" | "domains" | "proxies" | "apps";
export type ConnectionsSubTab = "logs" | "lineage";

export const MAX_RESTORE_SCROLL_TOP = 100_000;

export interface RelaunchViewState {
  page: NavPage;
  proxy_sub_tab?: ProxySubTab;
  routing_sub_tab?: RoutingSubTab;
  rules_sub_tab?: RulesSubTab;
  logs_sub_tab?: SystemLogsTab;
  connections_sub_tab?: ConnectionsSubTab;
  traffic_tab?: TrafficBreakdownTab;
  traffic_range?: TrafficRange;
  scroll_top?: number;
}

export interface BuildRelaunchViewStateInput {
  page: NavPage;
  proxySubTab?: ProxySubTab;
  routingSubTab?: RoutingSubTab;
  rulesSubTab?: RulesSubTab;
  logsSubTab?: SystemLogsTab;
  connectionsSubTab?: ConnectionsSubTab;
  trafficTab?: TrafficBreakdownTab;
  trafficRange?: TrafficRange;
  scrollTop?: number;
}

const ALLOWED_PAGES = new Set<NavPage>([
  "dashboard",
  "proxies",
  "rules",
  "routing",
  "profiles",
  "presets",
  "automation",
  "connections",
  "traffic",
  "logs",
  "settings",
]);

const ALLOWED_PROXY_SUB_TABS = new Set<ProxySubTab>([
  "mihomo",
  "groups",
  "providers",
  "external",
]);

const ALLOWED_ROUTING_SUB_TABS = new Set<RoutingSubTab>([
  "active",
  "providers",
  "templates",
  "custom",
]);

const ALLOWED_RULES_SUB_TABS = new Set<RulesSubTab>(["apps", "shims", "inbounds"]);

const ALLOWED_LOGS_SUB_TABS = new Set<SystemLogsTab>(["antlane", "mihomo"]);

const ALLOWED_CONNECTIONS_SUB_TABS = new Set<ConnectionsSubTab>(["logs", "lineage"]);

const ALLOWED_TRAFFIC_TABS = new Set<TrafficBreakdownTab>([
  "rules",
  "domains",
  "proxies",
  "apps",
]);

const ALLOWED_TRAFFIC_RANGES = new Set<TrafficRange>([
  "today",
  "yesterday",
  "last_24h",
  "this_month",
  "last_month",
  "last_30d",
]);

export function clampRestoreScrollTop(value: unknown): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return undefined;
  }
  const rounded = Math.round(value);
  if (rounded <= 0) {
    return undefined;
  }
  return Math.min(rounded, MAX_RESTORE_SCROLL_TOP);
}

export function buildRelaunchViewState(
  input: BuildRelaunchViewStateInput,
): RelaunchViewState {
  const result: RelaunchViewState = {
    page: input.page,
  };

  if (
    input.page === "proxies" &&
    input.proxySubTab &&
    ALLOWED_PROXY_SUB_TABS.has(input.proxySubTab)
  ) {
    result.proxy_sub_tab = input.proxySubTab;
  } else if (
    input.page === "routing" &&
    input.routingSubTab &&
    ALLOWED_ROUTING_SUB_TABS.has(input.routingSubTab)
  ) {
    result.routing_sub_tab = input.routingSubTab;
  } else if (
    input.page === "rules" &&
    input.rulesSubTab &&
    ALLOWED_RULES_SUB_TABS.has(input.rulesSubTab)
  ) {
    result.rules_sub_tab = input.rulesSubTab;
  } else if (
    input.page === "logs" &&
    input.logsSubTab &&
    ALLOWED_LOGS_SUB_TABS.has(input.logsSubTab)
  ) {
    result.logs_sub_tab = input.logsSubTab;
  } else if (
    input.page === "connections" &&
    input.connectionsSubTab &&
    ALLOWED_CONNECTIONS_SUB_TABS.has(input.connectionsSubTab)
  ) {
    result.connections_sub_tab = input.connectionsSubTab;
  } else if (input.page === "traffic") {
    if (input.trafficTab && ALLOWED_TRAFFIC_TABS.has(input.trafficTab)) {
      result.traffic_tab = input.trafficTab;
    }
    if (input.trafficRange && ALLOWED_TRAFFIC_RANGES.has(input.trafficRange)) {
      result.traffic_range = input.trafficRange;
    }
  }

  const scrollTop = clampRestoreScrollTop(input.scrollTop);
  if (scrollTop !== undefined) {
    result.scroll_top = scrollTop;
  }

  return result;
}

export function sanitizeRelaunchViewState(
  raw: unknown,
): RelaunchViewState | null {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const candidate = raw as Record<string, unknown>;
  if (
    typeof candidate.page !== "string" ||
    !ALLOWED_PAGES.has(candidate.page as NavPage)
  ) {
    return null;
  }
  const page = candidate.page as NavPage;

  return buildRelaunchViewState({
    page,
    proxySubTab:
      typeof candidate.proxy_sub_tab === "string" &&
      ALLOWED_PROXY_SUB_TABS.has(candidate.proxy_sub_tab as ProxySubTab)
        ? (candidate.proxy_sub_tab as ProxySubTab)
        : undefined,
    routingSubTab:
      typeof candidate.routing_sub_tab === "string" &&
      ALLOWED_ROUTING_SUB_TABS.has(candidate.routing_sub_tab as RoutingSubTab)
        ? (candidate.routing_sub_tab as RoutingSubTab)
        : undefined,
    rulesSubTab:
      typeof candidate.rules_sub_tab === "string" &&
      ALLOWED_RULES_SUB_TABS.has(candidate.rules_sub_tab as RulesSubTab)
        ? (candidate.rules_sub_tab as RulesSubTab)
        : undefined,
    logsSubTab:
      typeof candidate.logs_sub_tab === "string" &&
      ALLOWED_LOGS_SUB_TABS.has(candidate.logs_sub_tab as SystemLogsTab)
        ? (candidate.logs_sub_tab as SystemLogsTab)
        : undefined,
    connectionsSubTab:
      typeof candidate.connections_sub_tab === "string" &&
      ALLOWED_CONNECTIONS_SUB_TABS.has(candidate.connections_sub_tab as ConnectionsSubTab)
        ? (candidate.connections_sub_tab as ConnectionsSubTab)
        : undefined,
    trafficTab:
      typeof candidate.traffic_tab === "string" &&
      ALLOWED_TRAFFIC_TABS.has(candidate.traffic_tab as TrafficBreakdownTab)
        ? (candidate.traffic_tab as TrafficBreakdownTab)
        : undefined,
    trafficRange:
      typeof candidate.traffic_range === "string" &&
      ALLOWED_TRAFFIC_RANGES.has(candidate.traffic_range as TrafficRange)
        ? (candidate.traffic_range as TrafficRange)
        : undefined,
    scrollTop: candidate.scroll_top as number | undefined,
  });
}
