import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  createProviderUpdateQueue,
  formatProviderUpdatedAt,
  isInlineProviderVehicle,
  type ProviderQueueSnapshot,
  type ProviderUpdateQueue,
  type ProviderUpdateScope,
} from "../providerHelpers";
import {
  BUILTIN_TEMPLATE_CLASH_FILTER_ID,
  BUILTIN_TEMPLATE_CLASH_MINIMAL_ID,
  customProxyMihomoName,
  parseCustomProxyMihomoName,
  type EngineStatus,
  type Locale,
  type MihomoConfig,
  type MihomoProxiesSnapshot,
  type MihomoRuleItem,
  type MihomoRuleProviderInfo,
  type RoutingTemplate,
  type SubscriptionRoutingState,
  type SubscriptionRoutingSummary,
} from "../types";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  CheckCircleIcon,
  CheckIcon,
  ClockIcon,
  CopyIcon,
  EditIcon,
  EyeIcon,
  FileIcon,
  FolderIcon,
  InfoIcon,
  LinkIcon,
  PlusIcon,
  RefreshIcon,
  RouteIcon,
  TrashIcon,
} from "../components/Icons";
import {
  Banner,
  Badge,
  Button,
  CustomSelect,
  EmptyState,
  HelpTooltip,
  Modal,
  PageHeader,
  SearchInput,
  SettingGroup,
  SettingRow,
  SubTabBar,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

export type RoutingSubTab = "active" | "providers" | "templates" | "custom";

interface RoutingRulesPageProps {
  activeSubTab: RoutingSubTab;
  onSubTabChange: (tab: RoutingSubTab) => void;
  status: EngineStatus | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  mihomoPending: boolean;
  activeRules: MihomoRuleItem[];
  activeRulesLoading: boolean;
  ruleProviders: MihomoRuleProviderInfo[] | null;
  ruleProvidersLoading: boolean;
  routingTemplates: RoutingTemplate[];
  activeRoutingTemplateId: string | null;
  subscriptionRouting: SubscriptionRoutingSummary | null;
  locale: Locale;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshActiveRules: (silent?: boolean) => Promise<void>;
  onRefreshRuleProviders: (silent?: boolean) => Promise<void>;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => Promise<boolean>;
  onTemplatesChanged: () => Promise<void>;
  onGoProfiles: () => void;
  onError: (msg: string | null) => void;
}

interface IndexedRuleRow {
  index: number;
  rule: MihomoRuleItem;
  friendlyProxy: string;
  isInjected: boolean;
}

const ROW_HEIGHT = 36;
const OVERSCAN = 12;
const MANUAL_TARGET_VALUE = "__custom__";
const MAX_BACKEND_RULES_LIMIT = 100_000;

const BLANK_TEMPLATE_STARTER_YAML = `proxy-groups:
  - name: "🟣 Default"
    type: select
    include-all: true

rules:
  - MATCH,🟣 Default
`;

function stripYamlExt(fileName: string): string {
  return fileName.replace(/\.(yaml|yml)$/i, "").trim();
}

function formatTemplateTime(tsMs: number, locale: Locale): string {
  if (!tsMs) return "-";
  return new Date(tsMs).toLocaleString(locale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

const CUSTOM_RULE_TYPES = [
  "DOMAIN-SUFFIX",
  "DOMAIN",
  "DOMAIN-KEYWORD",
  "DOMAIN-REGEX",
  "IP-CIDR",
  "IP-CIDR6",
  "DST-PORT",
  "GEOSITE",
  "GEOIP",
] as const;

const NO_RESOLVE_RULE_TYPES = new Set(["IP-CIDR", "IP-CIDR6", "GEOIP"]);

const ANTLANE_INJECTED_IN_NAME_PREFIXES = [
  "antlane-t-",
  "antlane-ks-",
  "antlane-quic-",
  "antlane-sys-updater",
];

const ANTLANE_INJECTED_SUB_RULE_MARKERS = [
  "antlane-ks-rules",
  "antlane-ks-sub",
  "antlane-quic-rules",
  "antlane-quic-sub",
  "antlane-ks-quic-rules",
  "antlane-ks-quic-sub",
];

function isAntlaneInjectedRule(rule: MihomoRuleItem): boolean {
  const ruleType = rule.type.trim().toUpperCase();
  const payload = rule.payload.trim().toLowerCase();
  const proxy = rule.proxy.trim().toLowerCase();
  if (ruleType === "IN-NAME") {
    return ANTLANE_INJECTED_IN_NAME_PREFIXES.some((prefix) =>
      payload.startsWith(prefix),
    );
  }
  if (ruleType === "SUB-RULE") {
    return (
      ANTLANE_INJECTED_SUB_RULE_MARKERS.some(
        (marker) => payload.includes(marker) || proxy.includes(marker),
      ) ||
      ANTLANE_INJECTED_IN_NAME_PREFIXES.some((prefix) =>
        payload.includes(prefix),
      )
    );
  }
  return false;
}

function ruleTypeToneClass(ruleType: string, isInjected = false): string {
  const upper = ruleType.trim().toUpperCase();
  if (isInjected || upper === "IN-NAME") return "is-injected";
  if (upper.startsWith("DOMAIN") || upper === "GEOSITE") return "is-domain";
  if (upper.startsWith("IP-CIDR") || upper === "GEOIP") return "is-ip";
  if (upper === "MATCH") return "is-match";
  return "is-other";
}

function targetToneClass(target: string, isCustomServer: boolean): string {
  const upper = target.trim().toUpperCase();
  if (upper === "DIRECT") return "is-direct";
  if (upper === "REJECT" || upper === "REJECT-DROP") return "is-reject";
  if (isCustomServer) return "is-custom";
  return "is-group";
}

function formatRuleCopyText(rule: MihomoRuleItem): string {
  const rType = rule.type.trim();
  const payload = rule.payload.trim();
  const proxy = rule.proxy.trim();
  if (rType.toUpperCase() === "MATCH" || !payload) {
    return `${rType},${proxy}`;
  }
  return `${rType},${payload},${proxy}`;
}

function parseCustomRuleParts(rawLine: string): {
  ruleType: string;
  payload: string;
  target: string;
  noResolve: boolean;
} | null {
  const parts = rawLine.split(",").map((p) => p.trim());
  if (parts.length < 2) return null;
  if (parts[0].toUpperCase() === "MATCH") {
    return {
      ruleType: parts[0],
      payload: "",
      target: parts[1] ?? "",
      noResolve: false,
    };
  }
  if (parts.length < 3) return null;
  const lastLower = parts[parts.length - 1].toLowerCase();
  const noResolve = parts.length >= 4 && lastLower === "no-resolve";
  const target = noResolve ? parts[parts.length - 2] : parts[parts.length - 1];
  const payloadEnd = noResolve ? parts.length - 2 : parts.length - 1;
  return {
    ruleType: parts[0],
    payload: parts.slice(1, payloadEnd).join(","),
    target,
    noResolve,
  };
}

async function copyText(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fallback below
    }
  }
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.style.position = "fixed";
  textarea.style.left = "-9999px";
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  const ok = document.execCommand("copy");
  document.body.removeChild(textarea);
  if (!ok) {
    throw new Error("Clipboard copy failed");
  }
}

export function RoutingRulesPage({
  activeSubTab,
  onSubTabChange,
  status,
  serviceOffline,
  adminUnavailable,
  mihomoProxiesSnap,
  mihomoPending,
  activeRules,
  activeRulesLoading,
  ruleProviders,
  ruleProvidersLoading,
  routingTemplates,
  activeRoutingTemplateId,
  subscriptionRouting,
  locale,
  t,
  onRefreshActiveRules,
  onRefreshRuleProviders,
  onSaveMihomoPatch,
  onTemplatesChanged,
  onGoProfiles,
  onError,
}: RoutingRulesPageProps) {
  const copiedTimerRef = useRef<number | null>(null);
  const viewportRef = useRef<HTMLDivElement | null>(null);

  // Active rules viewer state
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("__all__");
  const [targetFilter, setTargetFilter] = useState("__all__");
  const [hideAntlaneInjected, setHideAntlaneInjected] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(420);

  // Rule providers state
  const [ruleProviderSearch, setRuleProviderSearch] = useState("");
  const [ruleProviderQueueState, setRuleProviderQueueState] =
    useState<ProviderQueueSnapshot>({
      updatingNames: {},
      updatingAll: false,
      hasAnyUpdating: false,
      errors: {},
    });

  // Routing templates state
  const [tplBusy, setTplBusy] = useState(false);
  const [tplNotice, setTplNotice] = useState<string | null>(null);
  const [tplStrippedNotice, setTplStrippedNotice] = useState<string | null>(null);
  const [tplModalOpen, setTplModalOpen] = useState(false);
  const [tplModalMode, setTplModalMode] = useState<"create" | "edit" | "view">("create");
  const [tplEditingId, setTplEditingId] = useState<string | null>(null);
  const [tplNameInput, setTplNameInput] = useState("");
  const [tplDescInput, setTplDescInput] = useState("");
  const [tplYamlInput, setTplYamlInput] = useState(BLANK_TEMPLATE_STARTER_YAML);
  const [tplApplyAfterSave, setTplApplyAfterSave] = useState(true);
  const [tplModalStripped, setTplModalStripped] = useState<string[]>([]);
  const [tplModalRedacted, setTplModalRedacted] = useState(false);
  const [tplModalError, setTplModalError] = useState<string | null>(null);
  const [tplSaving, setTplSaving] = useState(false);
  const [tplCopiedYaml, setTplCopiedYaml] = useState(false);
  const [pendingDeleteTpl, setPendingDeleteTpl] = useState<RoutingTemplate | null>(null);

  // Custom prepend rules state
  const [customRulesDraft, setCustomRulesDraft] = useState<string[]>([]);
  const [customRulesDirty, setCustomRulesDirty] = useState(false);
  const [customRulesNotice, setCustomRulesNotice] = useState<string | null>(null);
  const [newRuleType, setNewRuleType] = useState<string>("DOMAIN-SUFFIX");
  const [newRulePayload, setNewRulePayload] = useState("");
  const [selectedTargetOpt, setSelectedTargetOpt] = useState<string>("");
  const [manualTargetInput, setManualTargetInput] = useState("Proxy");
  const [noResolveChecked, setNoResolveChecked] = useState(false);

  const mihomoRunning = Boolean(!serviceOffline && status?.mihomo?.running);
  const hasActiveProfile = Boolean(status?.mihomo?.has_profile);
  const ruleProviderScope = useMemo<ProviderUpdateScope>(
    () => ({
      profileId: status?.mihomo?.active_profile_id ?? null,
      templateId: status?.mihomo?.active_routing_template_id ?? null,
      profileUpdatedAtMs: status?.mihomo?.active_profile_updated_at_ms ?? null,
      generation: status?.mihomo?.runtime_config_generation ?? null,
      running: mihomoRunning,
    }),
    [
      status?.mihomo?.active_profile_id,
      status?.mihomo?.active_routing_template_id,
      status?.mihomo?.active_profile_updated_at_ms,
      status?.mihomo?.runtime_config_generation,
      mihomoRunning,
    ],
  );
  const ruleProviderCallbacksRef = useRef({
    onRefreshRuleProviders,
    onRefreshActiveRules,
  });
  ruleProviderCallbacksRef.current = {
    onRefreshRuleProviders,
    onRefreshActiveRules,
  };
  const ruleProviderQueueRef = useRef<ProviderUpdateQueue | null>(null);
  if (!ruleProviderQueueRef.current) {
    ruleProviderQueueRef.current = createProviderUpdateQueue({
      initialScope: ruleProviderScope,
      updateProvider: (name, scope) =>
        api.updateMihomoRuleProvider(name, scope),
      onStateChange: setRuleProviderQueueState,
      onSettled: async () => {
        await Promise.all([
          ruleProviderCallbacksRef.current.onRefreshRuleProviders(true),
          ruleProviderCallbacksRef.current.onRefreshActiveRules(true),
        ]);
      },
    });
  }
  useEffect(() => {
    ruleProviderQueueRef.current?.syncScope(ruleProviderScope);
  }, [ruleProviderScope]);

  const updatingRuleProviders = ruleProviderQueueState.updatingNames;
  const updatingAllRuleProviders = ruleProviderQueueState.updatingAll;
  const hasAnyRuleProviderUpdating = ruleProviderQueueState.hasAnyUpdating;
  const ruleProviderErrors = ruleProviderQueueState.errors;

  const filteredRuleProviders = useMemo(() => {
    const items = ruleProviders ?? [];
    const q = ruleProviderSearch.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.behavior.toLowerCase().includes(q) ||
        item.vehicle_type.toLowerCase().includes(q) ||
        (item.format ?? "").toLowerCase().includes(q),
    );
  }, [ruleProviders, ruleProviderSearch]);

  const updatableRuleProviderNames = useMemo(
    () =>
      (ruleProviders ?? [])
        .filter((p) => !isInlineProviderVehicle(p.vehicle_type))
        .map((p) => p.name),
    [ruleProviders],
  );

  const handleUpdateSingleRuleProvider = async (name: string) => {
    onError(null);
    ruleProviderQueueRef.current?.syncScope(ruleProviderScope);
    await ruleProviderQueueRef.current?.runSingle(name);
  };

  const handleUpdateAllRuleProviders = async () => {
    onError(null);
    ruleProviderQueueRef.current?.syncScope(ruleProviderScope);
    await ruleProviderQueueRef.current?.runAll(updatableRuleProviderNames);
  };
  const activeProfileName = status?.mihomo?.active_profile_name ?? null;
  const subRoutingState: SubscriptionRoutingState | null = !hasActiveProfile
    ? null
    : subscriptionRouting
      ? (subscriptionRouting.state ??
        (subscriptionRouting.has_routing ? "available" : "no_routing"))
      : null;
  const subCanExtract = !hasActiveProfile
    ? false
    : subscriptionRouting
      ? (subscriptionRouting.extractable ?? subRoutingState === "available")
      : true;
  const subExplicitlyNoRouting = Boolean(
    hasActiveProfile && subRoutingState === "no_routing",
  );
  const subExplicitlyUnavailable = Boolean(
    hasActiveProfile && subRoutingState === "unavailable",
  );
  const subUnavailableReason = (() => {
    switch (subscriptionRouting?.error_code) {
      case "empty_profile":
        return t("routing.subDefaultReasonEmptyProfile");
      case "too_large":
        return t("routing.subDefaultReasonTooLarge");
      case "invalid_yaml":
        return t("routing.subDefaultReasonInvalidYaml");
      case "invalid_routing":
        return t("routing.subDefaultReasonInvalidRouting");
      default:
        return null;
    }
  })();

  const resolveTemplateTitle = useCallback(
    (tpl: RoutingTemplate): string => {
      if (tpl.id === BUILTIN_TEMPLATE_CLASH_FILTER_ID) {
        return t("routing.builtinFilterName");
      }
      if (tpl.id === BUILTIN_TEMPLATE_CLASH_MINIMAL_ID) {
        return t("routing.builtinMinimalName");
      }
      return tpl.name;
    },
    [t],
  );

  const resolveTemplateDescription = useCallback(
    (tpl: RoutingTemplate): string => {
      if (tpl.id === BUILTIN_TEMPLATE_CLASH_FILTER_ID) {
        return t("routing.builtinFilterDesc");
      }
      if (tpl.id === BUILTIN_TEMPLATE_CLASH_MINIMAL_ID) {
        return t("routing.builtinMinimalDesc");
      }
      return tpl.description;
    },
    [t],
  );

  const activeTemplateDisplayName = useMemo(() => {
    if (!activeRoutingTemplateId) {
      return t("routing.subDefaultName");
    }
    const found = routingTemplates.find((tpl) => tpl.id === activeRoutingTemplateId);
    if (found) {
      return resolveTemplateTitle(found);
    }
    return status?.mihomo?.active_routing_template_name ?? t("routing.subDefaultName");
  }, [
    activeRoutingTemplateId,
    routingTemplates,
    resolveTemplateTitle,
    status?.mihomo?.active_routing_template_name,
    t,
  ]);
  const rawSavedCustomRules = status?.mihomo?.config.custom_rules;
  const customRulesKey = rawSavedCustomRules ? rawSavedCustomRules.join("\n") : "";
  const savedCustomRules = useMemo(
    () => (rawSavedCustomRules ? [...rawSavedCustomRules] : []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [customRulesKey],
  );
  const rawProxies = status?.config.proxies;
  const customProxiesKey = (rawProxies ?? [])
    .map((p) => `${p.id}\0${p.name}\0${p.host}\0${p.port}`)
    .join("\n");
  const customProxies = useMemo(
    () => (rawProxies ? [...rawProxies] : []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [customProxiesKey],
  );

  const customProxyNameByMihomo = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of customProxies) {
      map.set(customProxyMihomoName(p.id).toLowerCase(), p.name);
    }
    return map;
  }, [customProxies]);

  const resolveFriendlyTarget = useCallback(
    (rawTarget: string): { label: string; isCustomServer: boolean } => {
      const trimmed = rawTarget.trim();
      const lower = trimmed.toLowerCase();
      const friendly = customProxyNameByMihomo.get(lower);
      if (friendly) {
        return { label: friendly, isCustomServer: true };
      }
      return {
        label: trimmed,
        isCustomServer: parseCustomProxyMihomoName(trimmed) !== null,
      };
    },
    [customProxyNameByMihomo],
  );

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  // Sync draft with server config unless user has local edits
  useEffect(() => {
    if (customRulesDirty) return;
    setCustomRulesDraft(savedCustomRules);
  }, [customRulesKey, customRulesDirty, savedCustomRules]);

  // Keep target selector defaulted to first visible strategy group when available
  const visibleGroups = useMemo(
    () =>
      (mihomoProxiesSnap?.groups ?? []).filter(
        (g) => !g.hidden && g.name.toUpperCase() !== "GLOBAL",
      ),
    [mihomoProxiesSnap?.groups],
  );

  const targetOptions = useMemo<SelectOption<string>[]>(() => {
    const opts: SelectOption<string>[] = [];
    for (const g of visibleGroups) {
      opts.push({
        value: g.name,
        group: t("routing.customTargetGroups"),
        label: g.now ? `${g.name} (${g.now})` : g.name,
      });
    }
    for (const builtin of ["DIRECT", "REJECT", "GLOBAL"]) {
      opts.push({
        value: builtin,
        group: t("routing.customTargetBuiltin"),
        label: builtin,
      });
    }
    for (const p of customProxies) {
      opts.push({
        value: customProxyMihomoName(p.id),
        group: t("routing.customTargetServers"),
        label: `${p.name} (${p.host}:${p.port})`,
      });
    }
    opts.push({
      value: MANUAL_TARGET_VALUE,
      label: t("routing.customTargetManualOpt"),
    });
    return opts;
  }, [visibleGroups, customProxies, t]);

  useEffect(() => {
    const isStillValid =
      selectedTargetOpt === MANUAL_TARGET_VALUE ||
      (selectedTargetOpt !== "" &&
        targetOptions.some((o) => o.value === selectedTargetOpt));
    if (isStillValid) return;

    if (visibleGroups.length > 0) {
      setSelectedTargetOpt(visibleGroups[0].name);
    } else if (customProxies.length > 0) {
      setSelectedTargetOpt(customProxyMihomoName(customProxies[0].id));
    } else {
      setSelectedTargetOpt("DIRECT");
    }
  }, [selectedTargetOpt, targetOptions, visibleGroups, customProxies]);

  // Indexed rows with friendly target names and injected flag
  const indexedRows = useMemo<IndexedRuleRow[]>(
    () =>
      activeRules.map((rule, i) => ({
        index: i + 1,
        rule,
        friendlyProxy: resolveFriendlyTarget(rule.proxy).label,
        isInjected: isAntlaneInjectedRule(rule),
      })),
    [activeRules, resolveFriendlyTarget],
  );

  const injectedCount = useMemo(
    () => indexedRows.reduce((acc, row) => acc + (row.isInjected ? 1 : 0), 0),
    [indexedRows],
  );

  // Build dynamic Type and Target filter options ordered by descending frequency
  const typeFilterOptions = useMemo<SelectOption<string>[]>(() => {
    const counts = new Map<string, number>();
    for (const row of indexedRows) {
      if (hideAntlaneInjected && row.isInjected) continue;
      const key = row.rule.type.trim() || "UNKNOWN";
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    const baseTotal = hideAntlaneInjected
      ? indexedRows.filter((r) => !r.isInjected).length
      : indexedRows.length;
    const opts: SelectOption<string>[] = [
      { value: "__all__", label: t("routing.typeAll", { count: baseTotal }) },
    ];
    const sorted = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
    for (const [ruleType, cnt] of sorted) {
      opts.push({ value: ruleType, label: `${ruleType} (${cnt})` });
    }
    return opts;
  }, [indexedRows, hideAntlaneInjected, t]);

  const targetFilterOptions = useMemo<SelectOption<string>[]>(() => {
    const counts = new Map<string, { label: string; count: number }>();
    for (const row of indexedRows) {
      if (hideAntlaneInjected && row.isInjected) continue;
      const raw = row.rule.proxy.trim();
      const cur = counts.get(raw);
      if (cur) {
        cur.count += 1;
      } else {
        counts.set(raw, { label: row.friendlyProxy || raw, count: 1 });
      }
    }
    const baseTotal = hideAntlaneInjected
      ? indexedRows.filter((r) => !r.isInjected).length
      : indexedRows.length;
    const opts: SelectOption<string>[] = [
      { value: "__all__", label: t("routing.targetAll", { count: baseTotal }) },
    ];
    const sorted = Array.from(counts.entries()).sort(
      (a, b) => b[1].count - a[1].count,
    );
    for (const [raw, info] of sorted) {
      opts.push({ value: raw, label: `${info.label} (${info.count})` });
    }
    return opts;
  }, [indexedRows, hideAntlaneInjected, t]);

  // Reset invalid filter selections when rules update
  useEffect(() => {
    if (
      typeFilter !== "__all__" &&
      !typeFilterOptions.some((o) => o.value === typeFilter)
    ) {
      setTypeFilter("__all__");
    }
  }, [typeFilter, typeFilterOptions]);

  useEffect(() => {
    if (
      targetFilter !== "__all__" &&
      !targetFilterOptions.some((o) => o.value === targetFilter)
    ) {
      setTargetFilter("__all__");
    }
  }, [targetFilter, targetFilterOptions]);

  const filteredRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return indexedRows.filter((row) => {
      if (hideAntlaneInjected && row.isInjected) return false;
      if (typeFilter !== "__all__" && row.rule.type.trim() !== typeFilter) {
        return false;
      }
      if (targetFilter !== "__all__" && row.rule.proxy.trim() !== targetFilter) {
        return false;
      }
      if (!q) return true;
      return (
        row.rule.type.toLowerCase().includes(q) ||
        row.rule.payload.toLowerCase().includes(q) ||
        row.rule.proxy.toLowerCase().includes(q) ||
        row.friendlyProxy.toLowerCase().includes(q)
      );
    });
  }, [indexedRows, hideAntlaneInjected, typeFilter, targetFilter, search]);

  // Reset scroll to top when filter criteria change
  useEffect(() => {
    if (viewportRef.current) {
      viewportRef.current.scrollTop = 0;
    }
    setScrollTop(0);
  }, [search, typeFilter, targetFilter, hideAntlaneInjected, activeSubTab]);

  // Observe virtualized viewport height
  useEffect(() => {
    const el = viewportRef.current;
    if (!el || activeSubTab !== "active") return;
    const syncHeight = () => {
      if (el.clientHeight > 0) {
        setViewportHeight(el.clientHeight);
      }
    };
    syncHeight();
    const observer = new ResizeObserver(syncHeight);
    observer.observe(el);
    return () => observer.disconnect();
  }, [activeSubTab, serviceOffline, mihomoRunning]);

  const hasActiveFilters =
    search.trim().length > 0 ||
    typeFilter !== "__all__" ||
    targetFilter !== "__all__" ||
    hideAntlaneInjected;

  const resetFilters = () => {
    setSearch("");
    setTypeFilter("__all__");
    setTargetFilter("__all__");
    setHideAntlaneInjected(false);
  };

  const handleCopyRow = (row: IndexedRuleRow) => {
    const text = formatRuleCopyText(row.rule);
    const key = String(row.index);
    void copyText(text)
      .then(() => {
        setCopiedKey(key);
        if (copiedTimerRef.current !== null) {
          window.clearTimeout(copiedTimerRef.current);
        }
        copiedTimerRef.current = window.setTimeout(() => {
          setCopiedKey(null);
        }, 1500);
      })
      .catch(() => {
        // Ignore clipboard denial without showing copied state
      });
  };

  const supportsNoResolve = NO_RESOLVE_RULE_TYPES.has(newRuleType);
  const effectiveTarget = (
    selectedTargetOpt === MANUAL_TARGET_VALUE
      ? manualTargetInput
      : selectedTargetOpt
  )
    .trim()
    .replace(/,/g, "");

  const handleAddCustomRule = () => {
    const rawPayload = newRulePayload.trim();
    if (!rawPayload || !effectiveTarget) return;

    let payload = rawPayload;
    let hasNoResolve = supportsNoResolve && noResolveChecked;
    if (supportsNoResolve) {
      const m = rawPayload.match(/^(.*?)\s*,\s*no-resolve$/i);
      if (m) {
        payload = m[1].trim();
        hasNoResolve = true;
      }
    }
    if (!payload) return;
    if (newRuleType !== "DOMAIN-REGEX" && payload.includes(",")) {
      onError(t("routing.errInvalidPayloadComma"));
      return;
    }

    const line = hasNoResolve
      ? `${newRuleType},${payload},${effectiveTarget},no-resolve`
      : `${newRuleType},${payload},${effectiveTarget}`;
    if (
      customRulesDraft.some(
        (existing) => existing.trim().toLowerCase() === line.toLowerCase(),
      )
    ) {
      onError(t("routing.errDuplicateRule"));
      return;
    }
    onError(null);
    setCustomRulesNotice(null);
    setCustomRulesDirty(true);
    setCustomRulesDraft((prev) => [...prev, line]);
    setNewRulePayload("");
  };

  const handleMoveCustomRule = (idx: number, delta: -1 | 1) => {
    const nextIdx = idx + delta;
    if (nextIdx < 0 || nextIdx >= customRulesDraft.length) return;
    setCustomRulesNotice(null);
    setCustomRulesDirty(true);
    setCustomRulesDraft((prev) => {
      const copy = [...prev];
      const [item] = copy.splice(idx, 1);
      copy.splice(nextIdx, 0, item);
      return copy;
    });
  };

  const handleRemoveCustomRule = (idx: number) => {
    setCustomRulesNotice(null);
    setCustomRulesDirty(true);
    setCustomRulesDraft((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleDiscardCustomRules = () => {
    setCustomRulesNotice(null);
    setCustomRulesDraft(savedCustomRules);
    setCustomRulesDirty(false);
  };

  const handleSaveCustomRules = async () => {
    setCustomRulesNotice(null);
    const ok = await onSaveMihomoPatch({
      custom_rules: customRulesDraft,
    });
    if (ok) {
      setCustomRulesDirty(false);
      setCustomRulesNotice(t("routing.savedNotice"));
      if (mihomoRunning) {
        void onRefreshActiveRules(true);
      }
    }
  };

  // Routing template handlers
  const openCreateTemplateModal = (
    prefill?: {
      name: string;
      description: string;
      yamlContent: string;
      strippedKeys?: string[];
    },
  ) => {
    setTplModalMode("create");
    setTplEditingId(null);
    setTplNameInput(prefill?.name ?? "");
    setTplDescInput(prefill?.description ?? "");
    setTplYamlInput(prefill?.yamlContent ?? BLANK_TEMPLATE_STARTER_YAML);
    setTplApplyAfterSave(true);
    setTplModalStripped(prefill?.strippedKeys ?? []);
    setTplModalRedacted(false);
    setTplModalError(null);
    setTplCopiedYaml(false);
    setTplModalOpen(true);
  };

  const handleImportYamlToModalOrNew = async (forModal: boolean) => {
    onError(null);
    setTplModalError(null);
    try {
      const picked = await api.pickRoutingTemplateYamlFile();
      if (!picked) return;
      const extracted = await api.previewExtractRoutingTemplate(picked.content);
      const baseName = stripYamlExt(picked.file_name);
      if (forModal) {
        setTplYamlInput(extracted.yaml_content);
        if (!tplNameInput.trim() && baseName) {
          setTplNameInput(baseName);
        }
        setTplModalStripped(extracted.stripped_keys);
        setTplModalRedacted(false);
      } else {
        openCreateTemplateModal({
          name: baseName,
          description: "",
          yamlContent: extracted.yaml_content,
          strippedKeys: extracted.stripped_keys,
        });
      }
    } catch (err) {
      const msg = String(err);
      if (forModal) {
        setTplModalError(msg);
      } else {
        onError(msg);
      }
    }
  };

  const handleCleanCurrentYamlInModal = async () => {
    setTplModalError(null);
    if (!tplYamlInput.trim()) {
      setTplModalError(t("routing.tplErrYamlRequired"));
      return;
    }
    try {
      const extracted = await api.previewExtractRoutingTemplate(tplYamlInput);
      setTplYamlInput(extracted.yaml_content);
      setTplModalStripped(extracted.stripped_keys);
      setTplModalRedacted(false);
    } catch (err) {
      setTplModalError(String(err));
    }
  };

  const handleOpenTemplateDetail = async (
    id: string | null,
    mode: "view" | "edit",
    fallbackTitle?: string,
  ) => {
    if (tplBusy || serviceOffline) return;
    if (id === null && !subCanExtract) return;
    onError(null);
    setTplNotice(null);
    setTplStrippedNotice(null);
    setTplBusy(true);
    try {
      const detail = await api.getRoutingTemplate(id);
      const tpl = detail.template;
      setTplModalMode(mode);
      setTplEditingId(id);
      setTplNameInput(id === null ? (fallbackTitle ?? tpl.name) : resolveTemplateTitle(tpl));
      setTplDescInput(id === null ? tpl.description : resolveTemplateDescription(tpl));
      setTplYamlInput(detail.yaml_content);
      setTplModalStripped([]);
      setTplModalRedacted(Boolean(detail.redacted));
      setTplModalError(null);
      setTplCopiedYaml(false);
      setTplModalOpen(true);
    } catch (err) {
      onError(String(err));
    } finally {
      setTplBusy(false);
    }
  };

  const handleApplyTemplate = async (id: string | null, displayName: string) => {
    if (tplBusy || serviceOffline) return;
    onError(null);
    setTplNotice(null);
    setTplStrippedNotice(null);
    setTplBusy(true);
    try {
      await api.applyRoutingTemplate(id);
      await onTemplatesChanged();
      setTplNotice(t("routing.tplAppliedNotice", { name: displayName }));
    } catch (err) {
      onError(String(err));
    } finally {
      setTplBusy(false);
    }
  };

  const handleDuplicateTemplate = async (
    sourceId: string | null,
    displayName: string,
  ) => {
    if (tplBusy || serviceOffline) return;
    if (sourceId === null && !subCanExtract) return;
    onError(null);
    setTplNotice(null);
    setTplStrippedNotice(null);
    setTplBusy(true);
    try {
      const saved = await api.duplicateRoutingTemplate({
        sourceId,
        name: `${displayName} (${t("routing.tplDuplicateBtn")})`,
      });
      await onTemplatesChanged();
      setTplNotice(t("routing.tplDuplicatedNotice", { name: saved.template.name }));
      if (saved.stripped_keys.length > 0) {
        setTplStrippedNotice(
          t("routing.tplStrippedNotice", { keys: saved.stripped_keys.join(", ") }),
        );
      }
    } catch (err) {
      onError(String(err));
    } finally {
      setTplBusy(false);
    }
  };

  const handleSubmitTemplateModal = async (ev: FormEvent) => {
    ev.preventDefault();
    if (tplModalMode === "view" || tplSaving) return;
    setTplModalError(null);
    const name = tplNameInput.trim();
    if (!name) {
      setTplModalError(t("routing.tplErrNameRequired"));
      return;
    }
    if (!tplYamlInput.trim()) {
      setTplModalError(t("routing.tplErrYamlRequired"));
      return;
    }
    setTplSaving(true);
    onError(null);
    try {
      const isCreate = tplModalMode === "create";
      const res = await api.saveRoutingTemplate({
        id: isCreate ? null : tplEditingId,
        name,
        description: tplDescInput.trim(),
        yamlContent: tplYamlInput,
        apply: isCreate ? tplApplyAfterSave : tplEditingId === activeRoutingTemplateId,
      });
      setTplModalOpen(false);
      await onTemplatesChanged();
      setTplNotice(t("routing.tplSavedNotice", { name: res.template.name }));
      setTplStrippedNotice(
        res.stripped_keys.length > 0
          ? t("routing.tplStrippedNotice", { keys: res.stripped_keys.join(", ") })
          : null,
      );
    } catch (err) {
      setTplModalError(String(err));
    } finally {
      setTplSaving(false);
    }
  };

  const handleConfirmDeleteTemplate = async () => {
    if (!pendingDeleteTpl || tplBusy) return;
    const target = pendingDeleteTpl;
    setPendingDeleteTpl(null);
    onError(null);
    setTplNotice(null);
    setTplStrippedNotice(null);
    setTplBusy(true);
    try {
      await api.deleteRoutingTemplate(target.id);
      await onTemplatesChanged();
      setTplNotice(t("routing.tplDeletedNotice", { name: target.name }));
    } catch (err) {
      onError(String(err));
    } finally {
      setTplBusy(false);
    }
  };

  const handleCopyModalYaml = () => {
    void copyText(tplYamlInput)
      .then(() => {
        setTplCopiedYaml(true);
        window.setTimeout(() => setTplCopiedYaml(false), 1500);
      })
      .catch(() => {});
  };

  // Virtual window computation
  const totalHeight = filteredRows.length * ROW_HEIGHT;
  const visibleCount = Math.max(1, Math.ceil(viewportHeight / ROW_HEIGHT));
  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIdx = Math.min(
    filteredRows.length,
    Math.floor(scrollTop / ROW_HEIGHT) + visibleCount + OVERSCAN,
  );
  const visibleSlice = filteredRows.slice(startIdx, endIdx);

  return (
    <>
      <PageHeader
        title={t("routing.title")}
        actions={
          activeSubTab === "active" ? (
            <Button
              disabled={!mihomoRunning || activeRulesLoading}
              onClick={() => void onRefreshActiveRules(false)}
            >
              <RefreshIcon className={activeRulesLoading ? "spin" : ""} />
              <span>{t("routing.refreshBtn")}</span>
            </Button>
          ) : activeSubTab === "providers" ? undefined : activeSubTab === "templates" ? (
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Button
                disabled={serviceOffline || tplBusy}
                onClick={() => void handleImportYamlToModalOrNew(false)}
              >
                <FolderIcon />
                <span>{t("routing.importYamlBtn")}</span>
              </Button>
              <Button
                variant="primary"
                disabled={serviceOffline || tplBusy}
                onClick={() => openCreateTemplateModal()}
              >
                <PlusIcon />
                <span>{t("routing.newTemplateBtn")}</span>
              </Button>
            </div>
          ) : (
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              {customRulesDirty && (
                <>
                  <Badge tone="warn">{t("routing.unsavedHint")}</Badge>
                  <Button
                    disabled={serviceOffline || mihomoPending}
                    onClick={handleDiscardCustomRules}
                  >
                    {t("routing.discardBtn")}
                  </Button>
                </>
              )}
              <Button
                variant="primary"
                disabled={serviceOffline || mihomoPending || !customRulesDirty}
                onClick={() => void handleSaveCustomRules()}
              >
                {t("routing.saveBtn")}
              </Button>
            </div>
          )
        }
      />

      <SubTabBar<RoutingSubTab>
        value={activeSubTab}
        onChange={onSubTabChange}
        tabs={[
          {
            value: "active",
            label: mihomoRunning
              ? t("routing.tabActive", { count: activeRules.length })
              : t("routing.tabActiveEmpty"),
          },
          {
            value: "providers",
            label:
              mihomoRunning && ruleProviders !== null
                ? t("routing.tabProviders", { count: ruleProviders.length })
                : t("routing.tabProvidersEmpty"),
          },
          {
            value: "templates",
            label: t("routing.tabTemplates", {
              count: 1 + routingTemplates.length,
            }),
          },
          {
            value: "custom",
            label: t("routing.tabCustom", { count: customRulesDraft.length }),
          },
        ]}
      />

      {activeSubTab === "active" && (
        <>
          {!serviceOffline && status?.mihomo && !status.mihomo.running ? (
            <div className="routing-card" style={{ justifyContent: "center" }}>
              <EmptyState
                icon={<RouteIcon width={28} height={28} />}
                title={t("routing.coreDisabledTitle")}
                description={t("routing.coreDisabledDesc")}
                actions={
                  <>
                    <Button
                      variant="primary"
                      disabled={adminUnavailable || mihomoPending}
                      title={
                        adminUnavailable ? t("mihomoProxies.enableCoreAdminTip") : undefined
                      }
                      onClick={() => void onSaveMihomoPatch({ enabled: true })}
                    >
                      {t("routing.enableCoreBtn")}
                    </Button>
                    <Button onClick={onGoProfiles}>
                      {t("routing.goProfilesBtn")}
                    </Button>
                  </>
                }
              />
            </div>
          ) : (
            <>
              <div className="toolbar">
                <SearchInput
                  size="sm"
                  value={search}
                  onChange={setSearch}
                  placeholder={t("routing.searchPlaceholder")}
                />

                <div className="routing-toolbar-filters">
                  <CustomSelect
                    size="sm"
                    className="routing-filter-select"
                    ariaLabel={t("routing.typeFilterAria")}
                    value={typeFilter}
                    options={typeFilterOptions}
                    onChange={setTypeFilter}
                  />
                  <CustomSelect
                    size="sm"
                    className="routing-filter-select"
                    ariaLabel={t("routing.targetFilterAria")}
                    value={targetFilter}
                    options={targetFilterOptions}
                    onChange={setTargetFilter}
                  />
                  <div className="routing-hide-injected-toggle">
                    <label className="routing-hide-injected-label">
                      <ToggleSwitch
                        size="sm"
                        checked={hideAntlaneInjected}
                        onChange={setHideAntlaneInjected}
                        ariaLabel={t("routing.hideInjectedLabel")}
                      />
                      <span>
                        {injectedCount > 0
                          ? `${t("routing.hideInjectedLabel")} (${injectedCount})`
                          : t("routing.hideInjectedLabel")}
                      </span>
                    </label>
                    <HelpTooltip
                      title={t("routing.hideInjectedTipTitle")}
                      description={t("routing.hideInjectedTipDesc")}
                      ariaLabel={t("routing.hideInjectedTipAria")}
                    />
                  </div>
                </div>
              </div>

              <div className="routing-stats-bar">
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span>
                    {t("routing.statsShowing", {
                      shown: filteredRows.length,
                      total: activeRules.length,
                    })}
                    {activeRules.length >= MAX_BACKEND_RULES_LIMIT
                      ? ` · ${t("routing.statsCappedHint", { max: MAX_BACKEND_RULES_LIMIT })}`
                      : ""}
                  </span>
                  <Badge
                    tone="neutral"
                    onClick={() => onSubTabChange("templates")}
                  >
                    {t("routing.activeTemplatePill", {
                      name: activeTemplateDisplayName,
                    })}
                  </Badge>
                </div>
                {hasActiveFilters && (
                  <button
                    type="button"
                    className="routing-reset-link"
                    onClick={resetFilters}
                  >
                    {t("routing.resetFiltersBtn")}
                  </button>
                )}
              </div>

              <div className="routing-card">
                <div className="routing-table-head">
                  <span className="routing-col-index">{t("routing.colIndex")}</span>
                  <span className="routing-col-type">{t("routing.colType")}</span>
                  <span className="routing-col-payload">{t("routing.colPayload")}</span>
                  <span className="routing-col-target">{t("routing.colTarget")}</span>
                  <span className="routing-col-copy" aria-hidden="true" />
                </div>
                <div
                  className="routing-viewport"
                  ref={viewportRef}
                  onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
                >
                  {filteredRows.length === 0 ? (
                    <EmptyState
                      description={
                        activeRules.length === 0
                          ? t("routing.emptyActive")
                          : t("routing.emptyFiltered")
                      }
                      actions={
                        hasActiveFilters ? (
                          <Button size="sm" onClick={resetFilters}>
                            {t("routing.resetFiltersBtn")}
                          </Button>
                        ) : undefined
                      }
                    />
                  ) : (
                    <div
                      className="routing-virtual-spacer"
                      style={{ height: totalHeight }}
                    >
                      <div
                        className="routing-virtual-slice"
                        style={{
                          transform: `translateY(${startIdx * ROW_HEIGHT}px)`,
                        }}
                      >
                        {visibleSlice.map((row) => {
                          const targetInfo = resolveFriendlyTarget(row.rule.proxy);
                          const isCopied = copiedKey === String(row.index);
                          return (
                            <div key={row.index} className="routing-row">
                              <span className="routing-col-index mono">
                                #{row.index}
                              </span>
                              <span className="routing-col-type">
                                <span
                                  className={`routing-type-pill mono ${ruleTypeToneClass(row.rule.type, row.isInjected)}`}
                                >
                                  {row.rule.type}
                                </span>
                              </span>
                              <span className="routing-col-payload mono">
                                {row.isInjected && (
                                  <Badge tone="info" className="routing-injected-badge">
                                    {t("routing.antlaneBindingBadge")}
                                  </Badge>
                                )}
                                <span
                                  className="routing-payload-text selectable"
                                  title={row.rule.payload || "*"}
                                >
                                  {row.rule.payload || "*"}
                                </span>
                              </span>
                              <span className="routing-col-target">
                                <span
                                  className={`routing-target-pill ${targetToneClass(
                                    row.rule.proxy,
                                    targetInfo.isCustomServer,
                                  )}`}
                                  title={
                                    targetInfo.label !== row.rule.proxy
                                      ? `${targetInfo.label} (${row.rule.proxy})`
                                      : row.rule.proxy
                                  }
                                >
                                  {targetInfo.label || row.rule.proxy}
                                </span>
                              </span>
                              <span className="routing-col-copy">
                                <button
                                  type="button"
                                  className="routing-copy-btn"
                                  title={
                                    isCopied
                                      ? t("routing.copiedRuleTitle")
                                      : t("routing.copyRuleTitle")
                                  }
                                  onClick={() => handleCopyRow(row)}
                                >
                                  {isCopied ? (
                                    <CheckIcon width={13} height={13} />
                                  ) : (
                                    <CopyIcon width={13} height={13} />
                                  )}
                                </button>
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </>
      )}

      {activeSubTab === "providers" && (
        <>
          {serviceOffline || !mihomoRunning ? (
            <EmptyState
              card
              icon={<RouteIcon width={28} height={28} />}
              title={t("routing.coreDisabledTitle")}
              description={t("providers.ruleCoreDisabledDesc")}
              actions={
                <>
                  {!serviceOffline && !status?.mihomo?.enabled && (
                    <Button
                      variant="primary"
                      disabled={adminUnavailable || mihomoPending}
                      title={
                        adminUnavailable
                          ? t("mihomoProxies.enableCoreAdminTip")
                          : undefined
                      }
                      onClick={() => void onSaveMihomoPatch({ enabled: true })}
                    >
                      {t("routing.enableCoreBtn")}
                    </Button>
                  )}
                  <Button onClick={onGoProfiles}>
                    {t("routing.goProfilesBtn")}
                  </Button>
                </>
              }
            />
          ) : (
            <>
              <div className="providers-toolbar">
                <SearchInput
                  size="sm"
                  className="mihomo-search-box"
                  value={ruleProviderSearch}
                  onChange={setRuleProviderSearch}
                  placeholder={t("providers.ruleSearchPlaceholder")}
                />
                <div className="providers-toolbar-actions">
                  <Button
                    size="sm"
                    disabled={ruleProvidersLoading || hasAnyRuleProviderUpdating}
                    onClick={() => void onRefreshRuleProviders(false)}
                  >
                    <RefreshIcon />
                    <span>{t("providers.refreshListBtn")}</span>
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={
                      hasAnyRuleProviderUpdating ||
                      updatableRuleProviderNames.length === 0
                    }
                    onClick={() => void handleUpdateAllRuleProviders()}
                  >
                    <RefreshIcon
                      className={updatingAllRuleProviders ? "spin" : undefined}
                    />
                    <span>
                      {updatingAllRuleProviders
                        ? t("providers.updatingBtn")
                        : t("providers.updateAllBtn")}
                    </span>
                  </Button>
                </div>
              </div>

              <SettingGroup
                title={t("providers.ruleListTitle", {
                  count: filteredRuleProviders.length,
                })}
              >
                {(ruleProviders?.length ?? 0) === 0 ? (
                  <EmptyState
                    icon={<RouteIcon width={28} height={28} />}
                    title={t("providers.ruleEmptyTitle")}
                    description={t("providers.ruleEmptyDesc")}
                  />
                ) : filteredRuleProviders.length === 0 ? (
                  <EmptyState
                    title={t("providers.noSearchMatchTitle")}
                    description={t("providers.noSearchMatchDesc")}
                  />
                ) : (
                  filteredRuleProviders.map((prov) => {
                    const isInline = isInlineProviderVehicle(prov.vehicle_type);
                    const isUpdating = Boolean(updatingRuleProviders[prov.name]);
                    const err = ruleProviderErrors[prov.name];
                    const updatedStr = formatProviderUpdatedAt(
                      prov.updated_at,
                      locale,
                      t("providers.neverUpdated"),
                    );
                    return (
                      <SettingRow
                        key={prov.name}
                        icon={<RouteIcon />}
                        iconTone={err ? "danger" : "accent"}
                        title={
                          <>
                            <span>{prov.name}</span>
                            <Badge tone="neutral" mono>
                              {prov.vehicle_type}
                            </Badge>
                            {prov.behavior && (
                              <Badge tone="info" mono>
                                {prov.behavior}
                              </Badge>
                            )}
                            {prov.format && (
                              <Badge tone="neutral" mono>
                                {prov.format.toUpperCase()}
                              </Badge>
                            )}
                            <Badge tone="info">
                              {t("providers.ruleCountBadge", {
                                count: prov.rule_count,
                              })}
                            </Badge>
                          </>
                        }
                        description={
                          <span className="mono">
                            {t("providers.updatedAt", { time: updatedStr })}
                          </span>
                        }
                        control={
                          <>
                            {err && (
                              <span
                                className="badge err selectable"
                                title={err}
                              >
                                {t("providers.updateFailedBadge")}
                              </span>
                            )}
                            <Button
                              size="sm"
                              disabled={
                                isInline ||
                                isUpdating ||
                                hasAnyRuleProviderUpdating
                              }
                              title={
                                isInline
                                  ? t("providers.inlineNotUpdatableTip")
                                  : err ?? t("providers.updateBtn")
                              }
                              onClick={() =>
                                void handleUpdateSingleRuleProvider(prov.name)
                              }
                            >
                              <RefreshIcon
                                className={isUpdating ? "spin" : undefined}
                              />
                              <span>
                                {isUpdating
                                  ? t("providers.updatingBtn")
                                  : t("providers.updateBtn")}
                              </span>
                            </Button>
                          </>
                        }
                      />
                    );
                  })
                )}
              </SettingGroup>
            </>
          )}
        </>
      )}

      {activeSubTab === "templates" && (
        <>
          {tplNotice && (
            <Banner
              compact
              tone="accent"
              icon={<CheckCircleIcon width={14} height={14} />}
              description={tplNotice}
            />
          )}
          {tplStrippedNotice && (
            <Banner
              compact
              tone="warn"
              icon={<InfoIcon width={14} height={14} />}
              description={tplStrippedNotice}
            />
          )}

          <div className="routing-precedence-hint">
            <InfoIcon width={14} height={14} />
            <span>{t("routing.templatesHint")}</span>
          </div>

          <div className="routing-templates-grid">
            {/* Subscription built-in template card */}
            <div
              className={`routing-template-card ${
                activeRoutingTemplateId === null ? "is-active" : ""
              }`}
            >
              <div className="profile-card-head">
                <div className="profile-card-title-group">
                  <span className="profile-type-icon is-remote">
                    <LinkIcon width={15} height={15} />
                  </span>
                  <div className="profile-card-titles">
                    <div className="profile-card-name" title={t("routing.subDefaultName")}>
                      {t("routing.subDefaultName")}
                    </div>
                    <div className="profile-card-badges">
                      <Badge tone="neutral">{t("routing.badgeSubscription")}</Badge>
                      {activeRoutingTemplateId === null && (
                        <Badge tone="accent">
                          <CheckCircleIcon width={12} height={12} />
                          <span>{t("routing.badgeActive")}</span>
                        </Badge>
                      )}
                      {subExplicitlyNoRouting && (
                        <Badge tone="warn">
                          {t("routing.subDefaultNoRoutingBadge")}
                        </Badge>
                      )}
                      {subExplicitlyUnavailable && (
                        <Badge tone="warn">
                          {t("routing.subDefaultUnavailableBadge")}
                        </Badge>
                      )}
                    </div>
                  </div>
                </div>

                {activeRoutingTemplateId !== null && (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={serviceOffline || tplBusy}
                    onClick={() =>
                      void handleApplyTemplate(null, t("routing.subDefaultName"))
                    }
                  >
                    {t("routing.tplApplyBtn")}
                  </Button>
                )}
              </div>

              <p className="routing-template-desc">
                {!hasActiveProfile || !activeProfileName
                  ? t("routing.subDefaultDescNoProfile")
                  : subExplicitlyUnavailable
                    ? subUnavailableReason
                      ? t("routing.subDefaultDescUnavailableDetail", {
                          name: activeProfileName,
                          reason: subUnavailableReason,
                        })
                      : t("routing.subDefaultDescUnavailable", {
                          name: activeProfileName,
                        })
                    : subExplicitlyNoRouting
                      ? t("routing.subDefaultDescNoRouting", { name: activeProfileName })
                      : t("routing.subDefaultDesc", { name: activeProfileName })}
              </p>

              <div className="routing-template-meta">
                <Badge tone="neutral">
                  {hasActiveProfile && activeProfileName
                    ? t("routing.subDefaultActiveProfile", { name: activeProfileName })
                    : t("routing.subDefaultNoProfile")}
                </Badge>
                {hasActiveProfile && subscriptionRouting?.has_routing && (
                  <>
                    <Badge tone="neutral">
                      {t("routing.tplStatGroups", {
                        count: subscriptionRouting.group_count,
                      })}
                    </Badge>
                    {subscriptionRouting.rule_provider_count > 0 && (
                      <Badge tone="neutral">
                        {t("routing.tplStatProviders", {
                          count: subscriptionRouting.rule_provider_count,
                        })}
                      </Badge>
                    )}
                    <Badge tone="neutral">
                      {t("routing.tplStatRules", {
                        count: subscriptionRouting.rule_count,
                      })}
                    </Badge>
                    {subscriptionRouting.has_sniffer && (
                      <Badge tone="neutral">{t("routing.tplStatSniffer")}</Badge>
                    )}
                  </>
                )}
              </div>

              <div className="profile-card-actions">
                <Button
                  size="sm"
                  disabled={serviceOffline || tplBusy || !hasActiveProfile || !subCanExtract}
                  title={
                    subExplicitlyUnavailable
                      ? subUnavailableReason
                        ? `${t("routing.subDefaultUnavailableTip")} (${subUnavailableReason})`
                        : t("routing.subDefaultUnavailableTip")
                      : subExplicitlyNoRouting
                        ? t("routing.subDefaultNoRoutingTip")
                        : undefined
                  }
                  onClick={() =>
                    void handleOpenTemplateDetail(
                      null,
                      "view",
                      activeProfileName ?? t("routing.subDefaultName"),
                    )
                  }
                >
                  <EyeIcon width={13} height={13} />
                  <span>{t("routing.tplViewBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  disabled={serviceOffline || tplBusy || !hasActiveProfile || !subCanExtract}
                  title={
                    subExplicitlyUnavailable
                      ? subUnavailableReason
                        ? `${t("routing.subDefaultUnavailableTip")} (${subUnavailableReason})`
                        : t("routing.subDefaultUnavailableTip")
                      : subExplicitlyNoRouting
                        ? t("routing.subDefaultNoRoutingTip")
                        : undefined
                  }
                  onClick={() =>
                    void handleDuplicateTemplate(
                      null,
                      activeProfileName ?? t("routing.subDefaultName"),
                    )
                  }
                >
                  <CopyIcon width={13} height={13} />
                  <span>{t("routing.tplDuplicateBtn")}</span>
                </Button>
                {!hasActiveProfile && (
                  <Button size="sm" variant="ghost" onClick={onGoProfiles}>
                    {t("routing.goProfilesBtn")}
                  </Button>
                )}
              </div>
            </div>

            {/* Built-in default presets and user custom templates */}
            {routingTemplates.map((tpl) => {
              const isActive = tpl.id === activeRoutingTemplateId;
              const isBuiltin = tpl.kind === "builtin";
              const title = resolveTemplateTitle(tpl);
              const desc = resolveTemplateDescription(tpl);

              return (
                <div
                  key={tpl.id}
                  className={`routing-template-card ${isActive ? "is-active" : ""}`}
                >
                  <div className="profile-card-head">
                    <div className="profile-card-title-group">
                      <span
                        className={`profile-type-icon ${
                          isBuiltin ? "is-local" : "is-remote"
                        }`}
                      >
                        {isBuiltin ? (
                          <RouteIcon width={15} height={15} />
                        ) : (
                          <FileIcon width={15} height={15} />
                        )}
                      </span>
                      <div className="profile-card-titles">
                        <div className="profile-card-name" title={title}>
                          {title}
                        </div>
                        <div className="profile-card-badges">
                          <Badge tone={isBuiltin ? "info" : "neutral"}>
                            {isBuiltin
                              ? t("routing.badgeBuiltin")
                              : t("routing.badgeCustom")}
                          </Badge>
                          {isActive && (
                            <Badge tone="accent">
                              <CheckCircleIcon width={12} height={12} />
                              <span>{t("routing.badgeActive")}</span>
                            </Badge>
                          )}
                        </div>
                      </div>
                    </div>

                    {!isActive && (
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={serviceOffline || tplBusy}
                        onClick={() => void handleApplyTemplate(tpl.id, title)}
                      >
                        {t("routing.tplApplyBtn")}
                      </Button>
                    )}
                  </div>

                  {desc && <p className="routing-template-desc">{desc}</p>}

                  <div className="routing-template-meta">
                    <Badge tone="neutral">
                      {t("routing.tplStatGroups", { count: tpl.group_count })}
                    </Badge>
                    <Badge tone="neutral">
                      {t("routing.tplStatProviders", {
                        count: tpl.rule_provider_count,
                      })}
                    </Badge>
                    <Badge tone="neutral">
                      {t("routing.tplStatRules", { count: tpl.rule_count })}
                    </Badge>
                    {tpl.has_sniffer && (
                      <Badge tone="neutral">
                        {t("routing.tplStatSniffer")}
                      </Badge>
                    )}
                  </div>

                  {!isBuiltin && tpl.updated_at_ms > 0 && (
                    <div className="profile-meta-row">
                      <span className="profile-meta-item">
                        <ClockIcon width={12} height={12} />
                        {t("routing.tplUpdatedAt", {
                          time: formatTemplateTime(tpl.updated_at_ms, locale),
                        })}
                      </span>
                    </div>
                  )}

                  <div className="profile-card-actions">
                    {isBuiltin ? (
                      <Button
                        size="sm"
                        disabled={serviceOffline || tplBusy}
                        onClick={() => void handleOpenTemplateDetail(tpl.id, "view")}
                      >
                        <EyeIcon width={13} height={13} />
                        <span>{t("routing.tplViewBtn")}</span>
                      </Button>
                    ) : (
                      <Button
                        size="sm"
                        disabled={serviceOffline || tplBusy}
                        onClick={() => void handleOpenTemplateDetail(tpl.id, "edit")}
                      >
                        <EditIcon width={13} height={13} />
                        <span>{t("routing.tplEditBtn")}</span>
                      </Button>
                    )}
                    <Button
                      size="sm"
                      disabled={serviceOffline || tplBusy}
                      onClick={() => void handleDuplicateTemplate(tpl.id, title)}
                    >
                      <CopyIcon width={13} height={13} />
                      <span>{t("routing.tplDuplicateBtn")}</span>
                    </Button>
                    {!isBuiltin && (
                      <Button
                        variant="ghost"
                        size="sm"
                        iconOnly
                        disabled={serviceOffline || tplBusy}
                        title={t("routing.tplDeleteBtn")}
                        onClick={() => setPendingDeleteTpl(tpl)}
                      >
                        <TrashIcon width={13} height={13} />
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </>
      )}

      {activeSubTab === "custom" && (
        <>
          {customRulesNotice && (
            <Banner
              compact
              tone="accent"
              icon={<CheckCircleIcon width={14} height={14} />}
              description={customRulesNotice}
            />
          )}

          <div className="routing-precedence-hint">
            <InfoIcon width={14} height={14} />
            <span>{t("routing.precedenceHint")}</span>
          </div>

          <SettingGroup title={t("routing.composerTitle")}>
            <div className="routing-composer">
              <div className="routing-composer-grid">
                <CustomSelect
                  fullWidth
                  ariaLabel={t("routing.customTypeAria")}
                  value={newRuleType}
                  disabled={serviceOffline || mihomoPending}
                  onChange={setNewRuleType}
                  options={CUSTOM_RULE_TYPES.map((rt) => ({
                    value: rt,
                    label: rt,
                  }))}
                />

                <input
                  className="input mono"
                  type="text"
                  value={newRulePayload}
                  disabled={serviceOffline || mihomoPending}
                  placeholder={t("routing.payloadPlaceholder")}
                  onChange={(e) => setNewRulePayload(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleAddCustomRule();
                    }
                  }}
                />

                <CustomSelect
                  fullWidth
                  ariaLabel={t("routing.targetSelectAria")}
                  value={selectedTargetOpt}
                  disabled={serviceOffline || mihomoPending}
                  onChange={setSelectedTargetOpt}
                  options={targetOptions}
                />

                <Button
                  size="sm"
                  disabled={
                    serviceOffline ||
                    mihomoPending ||
                    !newRulePayload.trim() ||
                    !effectiveTarget
                  }
                  onClick={handleAddCustomRule}
                >
                  <PlusIcon />
                  <span>{t("routing.addBtn")}</span>
                </Button>
              </div>

              {(selectedTargetOpt === MANUAL_TARGET_VALUE || supportsNoResolve) && (
                <div className="routing-composer-extra">
                  {selectedTargetOpt === MANUAL_TARGET_VALUE && (
                    <input
                      className="input mono routing-manual-target-input"
                      type="text"
                      value={manualTargetInput}
                      disabled={serviceOffline || mihomoPending}
                      placeholder={t("routing.targetPlaceholder")}
                      onChange={(e) => setManualTargetInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          handleAddCustomRule();
                        }
                      }}
                    />
                  )}
                  {supportsNoResolve && (
                    <label className="routing-no-resolve-toggle">
                      <ToggleSwitch
                        size="sm"
                        checked={noResolveChecked}
                        disabled={serviceOffline || mihomoPending}
                        onChange={setNoResolveChecked}
                        ariaLabel={t("routing.noResolveLabel")}
                      />
                      <span className="mono">{t("routing.noResolveLabel")}</span>
                    </label>
                  )}
                </div>
              )}
            </div>
          </SettingGroup>

          <SettingGroup
            title={t("routing.customListTitle", {
              count: customRulesDraft.length,
            })}
          >
            {customRulesDraft.length === 0 ? (
              <EmptyState description={t("routing.customEmpty")} />
            ) : (
              <div className="routing-custom-list">
                {customRulesDraft.map((ruleLine, idx) => {
                  const parsed = parseCustomRuleParts(ruleLine);
                  const targetInfo = parsed
                    ? resolveFriendlyTarget(parsed.target)
                    : null;
                  return (
                    <div
                      key={`${ruleLine}-${idx}`}
                      className="routing-custom-item"
                    >
                      <span className="routing-custom-idx mono">
                        #{idx + 1}
                      </span>
                      {parsed ? (
                        <div className="routing-custom-main">
                          <span
                            className={`routing-type-pill mono ${ruleTypeToneClass(parsed.ruleType)}`}
                          >
                            {parsed.ruleType}
                          </span>
                          <span className="routing-custom-payload mono selectable">
                            {parsed.payload || "*"}
                          </span>
                          {parsed.noResolve && (
                            <Badge tone="neutral">no-resolve</Badge>
                          )}
                          <span
                            className={`routing-target-pill ${targetToneClass(
                              parsed.target,
                              Boolean(targetInfo?.isCustomServer),
                            )}`}
                          >
                            {targetInfo?.label || parsed.target}
                          </span>
                        </div>
                      ) : (
                        <span className="routing-custom-payload mono selectable">
                          {ruleLine}
                        </span>
                      )}
                      <div className="routing-custom-actions">
                        <Button
                          variant="ghost"
                          size="sm"
                          iconOnly
                          disabled={serviceOffline || mihomoPending || idx === 0}
                          title={t("routing.moveUpTitle")}
                          onClick={() => handleMoveCustomRule(idx, -1)}
                        >
                          <ArrowUpIcon width={14} height={14} />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          iconOnly
                          disabled={
                            serviceOffline ||
                            mihomoPending ||
                            idx === customRulesDraft.length - 1
                          }
                          title={t("routing.moveDownTitle")}
                          onClick={() => handleMoveCustomRule(idx, 1)}
                        >
                          <ArrowDownIcon width={14} height={14} />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          iconOnly
                          disabled={serviceOffline || mihomoPending}
                          title={t("routing.deleteTitle")}
                          onClick={() => handleRemoveCustomRule(idx)}
                        >
                          <TrashIcon width={14} height={14} />
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </SettingGroup>
        </>
      )}

      {/* Create / Edit / View Routing Template Modal */}
      <Modal
        open={tplModalOpen}
        onClose={() => setTplModalOpen(false)}
        preventClose={tplSaving}
        size="lg"
        title={
          tplModalMode === "view"
            ? t("routing.tplModalViewTitle")
            : tplModalMode === "edit"
              ? t("routing.tplModalEditTitle")
              : t("routing.tplModalCreateTitle")
        }
        headerActions={
          <Button
            variant="ghost"
            size="sm"
            disabled={tplSaving}
            onClick={() => setTplModalOpen(false)}
          >
            ✕
          </Button>
        }
      >
        <form className="modal-form" onSubmit={(ev) => void handleSubmitTemplateModal(ev)}>
          <div className="modal-body routing-template-modal-body">
            {tplModalRedacted && (
              <div className="span-2">
                <Banner
                  compact
                  tone="warn"
                  icon={<InfoIcon width={14} height={14} />}
                  description={t("routing.tplRedactedNotice")}
                />
              </div>
            )}
            {tplModalStripped.length > 0 && (
              <div className="span-2">
                <Banner
                  compact
                  tone="warn"
                  icon={<InfoIcon width={14} height={14} />}
                  description={t("routing.tplStrippedNotice", {
                    keys: tplModalStripped.join(", "),
                  })}
                />
              </div>
            )}

            <div className="field span-2">
              <label className="field-label">{t("routing.tplNameLabel")}</label>
              <input
                className="input"
                type="text"
                readOnly={tplModalMode === "view"}
                value={tplNameInput}
                onChange={(e) => setTplNameInput(e.target.value)}
                placeholder={t("routing.tplNamePlaceholder")}
              />
            </div>

            <div className="field span-2">
              <label className="field-label">{t("routing.tplDescLabel")}</label>
              <input
                className="input"
                type="text"
                readOnly={tplModalMode === "view"}
                value={tplDescInput}
                onChange={(e) => setTplDescInput(e.target.value)}
                placeholder={t("routing.tplDescPlaceholder")}
              />
            </div>

            <div className="field span-2">
              <div className="routing-template-editor-bar">
                <label className="field-label" style={{ marginBottom: 0 }}>
                  {t("routing.tplYamlLabel")}
                </label>
                <div className="routing-template-editor-tools">
                  {tplModalMode === "create" && (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      disabled={tplSaving}
                      onClick={() => {
                        setTplYamlInput(BLANK_TEMPLATE_STARTER_YAML);
                        setTplModalStripped([]);
                        setTplModalRedacted(false);
                        setTplModalError(null);
                      }}
                    >
                      {t("routing.tplPresetBlank")}
                    </Button>
                  )}
                  {tplModalMode !== "view" && (
                    <>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={tplSaving}
                        onClick={() => void handleImportYamlToModalOrNew(true)}
                      >
                        <FolderIcon width={13} height={13} />
                        <span>{t("routing.importYamlBtn")}</span>
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={tplSaving}
                        onClick={() => void handleCleanCurrentYamlInModal()}
                      >
                        <span>{t("routing.tplExtractBtn")}</span>
                      </Button>
                    </>
                  )}
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={handleCopyModalYaml}
                  >
                    {tplCopiedYaml ? (
                      <CheckIcon width={13} height={13} />
                    ) : (
                      <CopyIcon width={13} height={13} />
                    )}
                    <span>
                      {tplCopiedYaml
                        ? t("routing.copiedRuleTitle")
                        : t("routing.copyRuleTitle")}
                    </span>
                  </Button>
                </div>
              </div>
              <textarea
                className="input mono routing-template-editor"
                readOnly={tplModalMode === "view"}
                value={tplYamlInput}
                onChange={(e) => setTplYamlInput(e.target.value)}
                spellCheck={false}
              />
            </div>

            {tplModalMode === "create" && (
              <div className="span-2 switch-row">
                <div>
                  <div className="switch-title">{t("routing.tplApplyNowTitle")}</div>
                  <div className="switch-desc">{t("routing.tplApplyNowDesc")}</div>
                </div>
                <ToggleSwitch
                  checked={tplApplyAfterSave}
                  onChange={setTplApplyAfterSave}
                  ariaLabel={t("routing.tplApplyNowTitle")}
                />
              </div>
            )}
          </div>

          <div className="modal-footer">
            {tplModalError && (
              <div
                className="inline-hint warn selectable"
                style={{ flex: "1 0 100%", marginTop: 0 }}
              >
                {tplModalError}
              </div>
            )}
            <Button disabled={tplSaving} onClick={() => setTplModalOpen(false)}>
              {tplModalMode === "view" ? t("common.close") : t("common.cancel")}
            </Button>
            {tplModalMode === "view" ? (
              <Button
                type="button"
                variant="primary"
                onClick={() =>
                  openCreateTemplateModal({
                    name: `${tplNameInput.trim() || "Template"} (${t("routing.tplDuplicateBtn")})`,
                    description: tplDescInput.trim(),
                    yamlContent: tplYamlInput,
                  })
                }
              >
                <CopyIcon width={13} height={13} />
                <span>{t("routing.tplCopyEditBtn")}</span>
              </Button>
            ) : (
              <Button
                type="submit"
                variant="primary"
                disabled={tplSaving || serviceOffline}
              >
                {t("profiles.saveBtn")}
              </Button>
            )}
          </div>
        </form>
      </Modal>

      {/* Delete Routing Template Confirmation Modal */}
      <Modal
        open={Boolean(pendingDeleteTpl)}
        onClose={() => setPendingDeleteTpl(null)}
        preventClose={tplBusy}
        cardClassName="is-compact"
        title={t("routing.tplConfirmDeleteTitle")}
        bodyClassName="modal-body-pad"
        footer={
          <>
            <Button disabled={tplBusy} onClick={() => setPendingDeleteTpl(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={tplBusy}
              onClick={() => void handleConfirmDeleteTemplate()}
            >
              {t("routing.tplDeleteBtn")}
            </Button>
          </>
        }
      >
        {pendingDeleteTpl &&
          t("routing.tplConfirmDelete", { name: pendingDeleteTpl.name })}
      </Modal>
    </>
  );
}
