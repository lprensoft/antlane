import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type FormEvent,
  type SetStateAction,
} from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  formatExpireDate,
  formatProviderUpdatedAt,
  formatTrafficBytes,
  isInlineProviderVehicle,
  type ProviderQueueSnapshot,
} from "../providerHelpers";
import { getStatusPresetToken } from "../presetConflict";
import {
  DEFAULT_EXCLUDE_INFO_FILTER,
  MAX_CUSTOM_GROUP_MANUAL_MEMBERS,
  MAX_CUSTOM_GROUP_SOURCES,
  REGION_FILTER_PRESETS,
  applyBatchAdditionsWithLimit,
  buildSourcesPreviewCacheKey,
  mergeIncludeFilterPreset,
  previewDynamicSources,
  resolveAuthoritativeBackendPreview,
} from "../customProxyGroupHelpers";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  PASSWORD_MASK,
  crossProfileNodeMihomoName,
  customProxyMihomoName,
  formatCrossProfileProviderDisplay,
  formatCrossProfileTargetDisplay,
  formatProxyProtocolLabel,
  isCrossProfileMihomoName,
  parseCrossProfileNodeMihomoName,
  parseCrossProfileProviderNodeMihomoName,
  parseCustomProxyMihomoName,
  type CustomProxyGroupConfig,
  type CustomProxyGroupRuntimeStatus,
  type CustomProxyGroupSource,
  type CustomProxyGroupSourcesPreview,
  type CustomProxyGroupType,
  type EngineStatus,
  type LoadBalanceStrategy,
  type Locale,
  type MihomoConfig,
  type MihomoMode,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type MihomoProxyProviderInfo,
  type ParsedCustomProxyPreview,
  type ProfileBindableNodesEntry,
  type ProxyHealthStatus,
  type ProxyProtocol,
  type ProxyServerConfig,
} from "../types";
import {
  AlertIcon,
  ArrowDownIcon,
  ArrowUpIcon,
  EditIcon,
  ExternalLinkIcon,
  InfoIcon,
  LayersIcon,
  PlusIcon,
  RefreshIcon,
  ServerIcon,
  TrashIcon,
  XIcon,
  ZapIcon,
} from "../components/Icons";
import { MihomoProxiesPanel } from "../components/MihomoProxiesPanel";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  PageHeader,
  SearchInput,
  SettingGroup,
  SettingRow,
  SegmentedControl,
  SubTabBar,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

export type ProxySubTab = "mihomo" | "groups" | "providers" | "external";

function isLoopbackHost(host: string): boolean {
  const cleaned = host.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!cleaned) return false;
  if (cleaned === "localhost" || cleaned.endsWith(".localhost")) return true;
  if (cleaned === "::1") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(cleaned);
}

interface ProxiesPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated?: boolean | null;
  relaunchingAdmin?: boolean;
  onRelaunchAsAdmin?: () => void;
  proxySubTab: ProxySubTab;
  onSubTabChange: (tab: ProxySubTab) => void;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  mihomoProxiesLoading: boolean;
  proxyProviders: MihomoProxyProviderInfo[] | null;
  proxyProvidersLoading: boolean;
  proxyProviderQueueState: ProviderQueueSnapshot;
  proxyGroupsDefaultCollapsed: boolean;
  proxyGroupCollapseOverrides: Record<string, boolean>;
  onChangeProxyGroupCollapseOverrides: Dispatch<
    SetStateAction<Record<string, boolean>>
  >;
  locale: Locale;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshMihomoProxies: (silent?: boolean) => Promise<void>;
  onRefreshProxyProviders: (silent?: boolean) => Promise<void>;
  onUpdateProxyProvider: (name: string) => Promise<void>;
  onUpdateAllProxyProviders: () => Promise<void>;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => Promise<boolean>;
  onSetMihomoMode: (mode: MihomoMode) => Promise<void>;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onProxyMutated?: () => void;
  onGoProfiles: () => void;
  onScrollTop: () => void;
  onError: (msg: string | null) => void;
  mihomoProfiles?: MihomoProfile[];
  profileBindableNodes?: ProfileBindableNodesEntry[];
}

export function ProxiesPage({
  status,
  serviceOffline,
  adminUnavailable,
  isElevated,
  relaunchingAdmin = false,
  onRelaunchAsAdmin,
  proxySubTab,
  onSubTabChange,
  mihomoProxiesSnap,
  mihomoProxiesLoading,
  proxyProviders,
  proxyProvidersLoading,
  proxyProviderQueueState,
  proxyGroupsDefaultCollapsed,
  proxyGroupCollapseOverrides,
  onChangeProxyGroupCollapseOverrides,
  locale,
  t,
  onRefreshMihomoProxies,
  onRefreshProxyProviders,
  onUpdateProxyProvider,
  onUpdateAllProxyProviders,
  onSaveMihomoPatch,
  onSetMihomoMode,
  onRefreshStatus,
  onProxyMutated,
  onGoProfiles,
  onScrollTop,
  onError,
  mihomoProfiles = [],
  profileBindableNodes = [],
}: ProxiesPageProps) {
  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const adminUac = adminLocked && !serviceOffline && Boolean(onRelaunchAsAdmin);
  const adminBtnDisabled = adminUac ? relaunchingAdmin : adminUnavailable;
  const [showProxyForm, setShowProxyForm] = useState(false);
  const [proxyId, setProxyId] = useState<string>(() => crypto.randomUUID());
  const [editingProxy, setEditingProxy] = useState(false);
  const [proxyName, setProxyName] = useState(() => t("proxies.defaultName"));
  const [proxyMode, setProxyMode] = useState<"standard" | "import">("standard");
  const [proxyProto, setProxyProto] = useState<ProxyProtocol>("socks5");
  const [proxyHost, setProxyHost] = useState("");
  const [proxyPort, setProxyPort] = useState("1080");
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [proxyUdp, setProxyUdp] = useState(true);
  const [proxyTls, setProxyTls] = useState(false);
  const [proxyTlsSni, setProxyTlsSni] = useState("");
  const [proxyProbeTarget, setProxyProbeTarget] = useState("");
  const [proxyImportRaw, setProxyImportRaw] = useState("");
  const [proxyParsing, setProxyParsing] = useState(false);
  const [parsedPreview, setParsedPreview] = useState<ParsedCustomProxyPreview | null>(null);
  const [editingMaskedNodeYaml, setEditingMaskedNodeYaml] = useState(false);
  const [editingNodeMeta, setEditingNodeMeta] = useState<{
    mihomoType: string | null;
    host: string;
    port: number;
    udpEnabled: boolean;
    tls: boolean;
    summary: string | null;
  } | null>(null);
  const [proxyDialerProxy, setProxyDialerProxy] = useState("");
  const [probeResult, setProbeResult] = useState<ProxyHealthStatus | null>(null);
  const [testingRowIds, setTestingRowIds] = useState<Record<string, boolean>>({});
  const [rowTestResults, setRowTestResults] = useState<
    Record<string, { latencyMs?: number | null; error?: string | null }>
  >({});
  const [providerSearch, setProviderSearch] = useState("");
  const [showGroupForm, setShowGroupForm] = useState(false);
  const [editingGroup, setEditingGroup] = useState(false);
  const [groupId, setGroupId] = useState<string>(() => crypto.randomUUID());
  const [groupName, setGroupName] = useState("");
  const [groupType, setGroupType] = useState<CustomProxyGroupType>("select");
  const [groupMembers, setGroupMembers] = useState<string[]>([]);
  const [groupSources, setGroupSources] = useState<CustomProxyGroupSource[]>([]);
  const [showSourcePicker, setShowSourcePicker] = useState(false);
  const [pendingSourceIds, setPendingSourceIds] = useState<string[]>([]);
  const [showSourcePreviewNodes, setShowSourcePreviewNodes] = useState(false);
  const [showBatchMembers, setShowBatchMembers] = useState(false);
  const [batchMemberSearch, setBatchMemberSearch] = useState("");
  const [batchSelectedMembers, setBatchSelectedMembers] = useState<string[]>([]);
  const [pendingMember, setPendingMember] = useState("");
  const [backendSourcesPreview, setBackendSourcesPreview] = useState<{
    key: string;
    data: CustomProxyGroupSourcesPreview;
  } | null>(null);
  const previewReqSeqRef = useRef(0);
  const [groupInterval, setGroupInterval] = useState("300");
  const [groupTolerance, setGroupTolerance] = useState("50");
  const [groupStrategy, setGroupStrategy] =
    useState<LoadBalanceStrategy>("consistent_hashing");
  const [savingGroup, setSavingGroup] = useState(false);

  const loadBalanceStrategyLabel = useCallback(
    (strategy: LoadBalanceStrategy | null | undefined): string => {
      switch (strategy ?? "consistent_hashing") {
        case "round_robin":
          return t("customGroups.strategyRoundRobin");
        case "sticky_sessions":
          return t("customGroups.strategyStickySessions");
        default:
          return t("customGroups.strategyConsistentHashing");
      }
    },
    [t],
  );

  const loadBalanceStrategyDesc = useCallback(
    (strategy: LoadBalanceStrategy): string => {
      switch (strategy) {
        case "round_robin":
          return t("customGroups.strategyDescRoundRobin");
        case "sticky_sessions":
          return t("customGroups.strategyDescStickySessions");
        default:
          return t("customGroups.strategyDescConsistentHashing");
      }
    },
    [t],
  );

  const proxies = status?.config.proxies ?? [];
  const customProxyGroups = status?.config.custom_proxy_groups ?? [];
  const proxyEditorOpen = showProxyForm || editingProxy;
  const groupEditorOpen = showGroupForm || editingGroup;
  const mihomoRunning = Boolean(!serviceOffline && status?.mihomo?.running);

  const updatingProviders = proxyProviderQueueState.updatingNames;
  const updatingAllProviders = proxyProviderQueueState.updatingAll;
  const hasAnyProviderUpdating = proxyProviderQueueState.hasAnyUpdating;
  const providerErrors = proxyProviderQueueState.errors;

  const filteredProxyProviders = useMemo(() => {
    const items = proxyProviders ?? [];
    const q = providerSearch.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => {
      const xp = formatCrossProfileProviderDisplay(item.name, mihomoProfiles);
      return (
        item.name.toLowerCase().includes(q) ||
        item.vehicle_type.toLowerCase().includes(q) ||
        (xp ? xp.display.toLowerCase().includes(q) : false)
      );
    });
  }, [proxyProviders, providerSearch, mihomoProfiles]);
  const updatableProxyProviderNames = useMemo(
    () =>
      (proxyProviders ?? [])
        .filter((p) => !isInlineProviderVehicle(p.vehicle_type))
        .map((p) => p.name),
    [proxyProviders],
  );
  const privilegedBoundProxyIds = useMemo(() => {
    const bound = new Set<string>();
    for (const id of status?.privileged_proxy_ids ?? []) {
      bound.add(id.toLowerCase());
    }
    for (const rule of status?.config.rules ?? []) {
      if (
        rule.action.type === "proxy" &&
        rule.action.proxy_id !== BUILTIN_MIHOMO_PROXY_ID
      ) {
        bound.add(rule.action.proxy_id.toLowerCase());
      }
      const mihomoCustomId = parseCustomProxyMihomoName(rule.mihomo_target);
      if (mihomoCustomId) {
        bound.add(mihomoCustomId.toLowerCase());
      }
    }
    const defaultPolicy =
      status?.active_default_policy ?? status?.config.default_app_policy;
    if (defaultPolicy?.type === "proxy" && defaultPolicy.mihomo_target) {
      const dpCustomId = parseCustomProxyMihomoName(defaultPolicy.mihomo_target);
      if (dpCustomId) {
        bound.add(dpCustomId.toLowerCase());
      }
    }
    const upd = status?.config.system_updater;
    if (upd?.fallback_proxy_id) {
      bound.add(upd.fallback_proxy_id.toLowerCase());
    }
    if (upd?.target_override) {
      const updTargetId = parseCustomProxyMihomoName(upd.target_override);
      if (updTargetId) {
        bound.add(updTargetId.toLowerCase());
      }
    }
    if (upd?.enabled) {
      if (status?.config.default_proxy_id) {
        const hasDefault = proxies.some(
          (p) => p.id === status.config.default_proxy_id,
        );
        if (hasDefault) {
          bound.add(status.config.default_proxy_id.toLowerCase());
        }
      }
      if (!upd.target_override?.trim()) {
        const activeFallback =
          (upd.fallback_proxy_id
            ? proxies.find((p) => p.id === upd.fallback_proxy_id)
            : undefined) ??
          (status?.config.default_proxy_id
            ? proxies.find((p) => p.id === status.config.default_proxy_id)
            : undefined) ??
          proxies[0];
        if (activeFallback) {
          bound.add(activeFallback.id.toLowerCase());
        }
      }
    }
    return bound;
  }, [
    status?.privileged_proxy_ids,
    status?.config.rules,
    status?.active_default_policy,
    status?.config.default_app_policy,
    status?.config.system_updater,
    status?.config.default_proxy_id,
    proxies,
  ]);

  const brokenCustomProxyReasons = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of status?.mihomo?.broken_custom_proxies ?? []) {
      map.set(item.id.toLowerCase(), item.reason);
    }
    return map;
  }, [status?.mihomo?.broken_custom_proxies]);

  const customGroupStatusById = useMemo(() => {
    const map = new Map<string, CustomProxyGroupRuntimeStatus>();
    for (const item of status?.mihomo?.custom_proxy_group_statuses ?? []) {
      map.set(item.id.toLowerCase(), item);
    }
    return map;
  }, [status?.mihomo?.custom_proxy_group_statuses]);

  const privilegedCustomGroupIds = useMemo(() => {
    const set = new Set<string>();
    for (const id of status?.privileged_custom_proxy_group_ids ?? []) {
      set.add(id.toLowerCase());
    }
    return set;
  }, [status?.privileged_custom_proxy_group_ids]);

  const liveGroupByName = useMemo(() => {
    const map = new Map<string, { now: string; group_type: string }>();
    for (const g of mihomoProxiesSnap?.groups ?? []) {
      map.set(g.name, { now: g.now, group_type: g.group_type });
    }
    return map;
  }, [mihomoProxiesSnap]);

  const resolveDialerProxyLabel = useCallback(
    (target: string): string => {
      const cid = parseCustomProxyMihomoName(target);
      if (cid) {
        const found = proxies.find((item) => item.id.toLowerCase() === cid.toLowerCase());
        return found?.name ?? target;
      }
      if (
        parseCrossProfileNodeMihomoName(target) ||
        parseCrossProfileProviderNodeMihomoName(target)
      ) {
        return formatCrossProfileTargetDisplay(target, mihomoProfiles) ?? target;
      }
      return target;
    },
    [proxies, mihomoProfiles],
  );

  const dialerProxyOptions = useMemo<SelectOption<string>[]>(() => {
    const options: SelectOption<string>[] = [
      { value: "", label: t("proxies.dialerProxyNone") },
    ];
    const addedGroupNames = new Set<string>();
    for (const g of customProxyGroups) {
      if (addedGroupNames.has(g.name)) continue;
      addedGroupNames.add(g.name);
      const live = liveGroupByName.get(g.name);
      const typeLabel =
        g.group_type === "fallback"
          ? t("customGroups.typeFallback")
          : g.group_type === "url_test"
            ? t("customGroups.typeUrlTest")
            : g.group_type === "load_balance"
              ? t("customGroups.typeLoadBalance")
              : t("customGroups.typeSelect");
      options.push({
        value: g.name,
        group: t("proxies.dialerProxyCustomGroupsGroup"),
        label: live?.now ? `${g.name} (${typeLabel} · ${live.now})` : `${g.name} (${typeLabel})`,
      });
    }
    for (const p of proxies) {
      if (p.id.toLowerCase() === proxyId.toLowerCase()) continue;
      options.push({
        value: customProxyMihomoName(p.id),
        group: t("proxies.dialerProxySelfGroup"),
        label: `${p.name} (${formatProxyProtocolLabel(p)} ${p.host}:${p.port})`,
      });
    }
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) => !g.hidden && g.name !== "GLOBAL" && !addedGroupNames.has(g.name),
    );
    for (const g of groups) {
      options.push({
        value: g.name,
        group: t("rules.mihomoGroupOptGroup"),
        label: `${g.name} (${g.now || g.group_type})`,
      });
    }
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n) && !isCrossProfileMihomoName(n),
    );
    for (const nodeName of bindableNodes) {
      const node = mihomoProxiesSnap?.nodes[nodeName];
      options.push({
        value: nodeName,
        group: t("rules.mihomoNodeOptGroup"),
        label: node ? `${nodeName} (${node.proxy_type})` : nodeName,
      });
    }
    const activeProfileId = status?.mihomo?.active_profile_id?.toLowerCase();
    for (const entry of profileBindableNodes) {
      if (activeProfileId && entry.profile_id.toLowerCase() === activeProfileId) {
        continue;
      }
      for (const node of entry.nodes) {
        const xpName = crossProfileNodeMihomoName(entry.profile_id, node.name);
        if (!xpName) continue;
        options.push({
          value: xpName,
          group: `${entry.profile_name}`,
          label: `${entry.profile_name} / ${node.name}${node.proxy_type ? ` (${node.proxy_type})` : ""}`,
        });
      }
    }
    if (
      proxyDialerProxy.trim() !== "" &&
      !options.some((opt) => opt.value === proxyDialerProxy)
    ) {
      options.push({
        value: proxyDialerProxy,
        label: t("proxies.dialerProxyUnavailable", {
          target: resolveDialerProxyLabel(proxyDialerProxy),
        }),
      });
    }
    return options;
  }, [
    customProxyGroups,
    liveGroupByName,
    proxies,
    proxyId,
    mihomoProxiesSnap,
    profileBindableNodes,
    status?.mihomo?.active_profile_id,
    proxyDialerProxy,
    resolveDialerProxyLabel,
    t,
  ]);

  const groupMemberOptions = useMemo<SelectOption<string>[]>(() => {
    const options: SelectOption<string>[] = [
      { value: "", label: t("customGroups.memberSelectPlaceholder") },
    ];
    const selectedSet = new Set(groupMembers);
    const customGroupNames = new Set(customProxyGroups.map((g) => g.name));
    for (const p of proxies) {
      const val = customProxyMihomoName(p.id);
      if (selectedSet.has(val)) continue;
      options.push({
        value: val,
        group: t("proxies.dialerProxySelfGroup"),
        label: `${p.name} (${formatProxyProtocolLabel(p)} ${p.host}:${p.port})`,
      });
    }
    for (const g of customProxyGroups) {
      if (g.id.toLowerCase() === groupId.toLowerCase()) continue;
      if (editingGroup && g.name === groupName.trim()) continue;
      if (selectedSet.has(g.name)) continue;
      options.push({
        value: g.name,
        group: t("proxies.dialerProxyCustomGroupsGroup"),
        label: g.name,
      });
    }
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) => !g.hidden && g.name !== "GLOBAL" && !customGroupNames.has(g.name),
    );
    for (const g of groups) {
      if (selectedSet.has(g.name)) continue;
      options.push({
        value: g.name,
        group: t("rules.mihomoGroupOptGroup"),
        label: `${g.name} (${g.now || g.group_type})`,
      });
    }
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n) && !isCrossProfileMihomoName(n),
    );
    for (const nodeName of bindableNodes) {
      if (selectedSet.has(nodeName)) continue;
      const node = mihomoProxiesSnap?.nodes[nodeName];
      options.push({
        value: nodeName,
        group: t("rules.mihomoNodeOptGroup"),
        label: node ? `${nodeName} (${node.proxy_type})` : nodeName,
      });
    }
    const activeProfileId = status?.mihomo?.active_profile_id?.toLowerCase();
    for (const entry of profileBindableNodes) {
      if (activeProfileId && entry.profile_id.toLowerCase() === activeProfileId) {
        continue;
      }
      for (const node of entry.nodes) {
        const xpName = crossProfileNodeMihomoName(entry.profile_id, node.name);
        if (!xpName || selectedSet.has(xpName)) continue;
        options.push({
          value: xpName,
          group: `${entry.profile_name}`,
          label: `${entry.profile_name} / ${node.name}${node.proxy_type ? ` (${node.proxy_type})` : ""}`,
        });
      }
    }
    return options;
  }, [
    proxies,
    customProxyGroups,
    groupId,
    editingGroup,
    groupName,
    groupMembers,
    mihomoProxiesSnap,
    profileBindableNodes,
    status?.mihomo?.active_profile_id,
    t,
  ]);

  const localSourcesPreview = useMemo(
    () =>
      previewDynamicSources({
        sources: groupSources,
        staticMembers: groupMembers,
        activeProfileId: status?.mihomo?.active_profile_id ?? null,
        activeProfileLabel: t("customGroups.sourceActiveProfile"),
        profileBindableNodes,
        mihomoProxiesSnap,
        profiles: mihomoProfiles,
      }),
    [
      groupSources,
      groupMembers,
      status?.mihomo?.active_profile_id,
      profileBindableNodes,
      mihomoProxiesSnap,
      mihomoProfiles,
      t,
    ],
  );

  const normalizedGroupSourcesKey = useMemo(
    () =>
      JSON.stringify(
        groupSources.map((s) => ({
          profile_id: s.profile_id || null,
          include_filter: s.include_filter?.trim() || null,
          exclude_filter: s.exclude_filter?.trim() || null,
          include_providers: s.include_providers ?? true,
        })),
      ),
    [groupSources],
  );

  const previewRequestKey = useMemo(
    () =>
      buildSourcesPreviewCacheKey({
        members: groupMembers,
        sources: groupSources,
        activeProfileId: status?.mihomo?.active_profile_id ?? null,
        activeProfileUpdatedAtMs:
          status?.mihomo?.active_profile_updated_at_ms ?? null,
        runtimeConfigGeneration:
          status?.mihomo?.runtime_config_generation ?? null,
        profileBindableNodes,
        activeBindableNodes: mihomoProxiesSnap?.bindable_nodes ?? [],
      }),
    [
      groupMembers,
      groupSources,
      status?.mihomo?.active_profile_id,
      status?.mihomo?.active_profile_updated_at_ms,
      status?.mihomo?.runtime_config_generation,
      profileBindableNodes,
      mihomoProxiesSnap?.bindable_nodes,
    ],
  );

  useEffect(() => {
    // Immediately invalidate any previous preview result so stale errors/nodes
    // never linger during debounce or in-flight IPC.
    previewReqSeqRef.current += 1;
    setBackendSourcesPreview(null);
    if (!groupEditorOpen || groupSources.length === 0 || serviceOffline) {
      return;
    }
    const seq = previewReqSeqRef.current;
    const reqKey = previewRequestKey;
    const payloadSources: CustomProxyGroupSource[] = JSON.parse(
      normalizedGroupSourcesKey,
    );
    const membersSnapshot = [...groupMembers];
    const timer = window.setTimeout(() => {
      api
        .previewCustomProxyGroupSources(membersSnapshot, payloadSources)
        .then((res) => {
          if (previewReqSeqRef.current === seq) {
            setBackendSourcesPreview({ key: reqKey, data: res });
          }
        })
        .catch(() => {
          if (previewReqSeqRef.current === seq) {
            setBackendSourcesPreview(null);
          }
        });
    }, 200);
    return () => window.clearTimeout(timer);
  }, [
    groupEditorOpen,
    groupSources.length,
    normalizedGroupSourcesKey,
    groupMembers,
    previewRequestKey,
    serviceOffline,
  ]);

  const activeBackendSourcesPreview = useMemo(
    () =>
      resolveAuthoritativeBackendPreview(
        backendSourcesPreview,
        previewRequestKey,
      ),
    [backendSourcesPreview, previewRequestKey],
  );

  const sourcesPreview = useMemo(() => {
    if (
      activeBackendSourcesPreview &&
      activeBackendSourcesPreview.per_source.length === groupSources.length
    ) {
      return {
        perSource: activeBackendSourcesPreview.per_source.map((entry, index) => ({
          index,
          profileId: entry.profile_id ?? null,
          sourceLabel: entry.source_label,
          matchedCount: entry.matched_count,
          matchedNodes: entry.matched_nodes,
          displayNodes: entry.matched_nodes,
          includeError: entry.include_error ?? null,
          excludeError: entry.exclude_error ?? null,
          missingProfile: entry.missing_profile,
          includeProviders: entry.include_providers ?? true,
          providerCount: entry.provider_count ?? 0,
          providerNames: entry.provider_names ?? [],
          providerPreviewMatchedCount: entry.provider_preview_matched_count ?? 0,
          providerPreviewNodes: entry.provider_preview_nodes ?? [],
          providerWarnings: entry.provider_warnings ?? [],
        })),
        totalUniqueDynamic: activeBackendSourcesPreview.total_dynamic_count,
        rawDynamicMatchCount:
          activeBackendSourcesPreview.raw_dynamic_match_count ??
          activeBackendSourcesPreview.total_dynamic_count,
        totalUniqueCombined: activeBackendSourcesPreview.total_combined_count,
        totalProviderCount: activeBackendSourcesPreview.total_provider_count ?? 0,
        totalProviderPreviewCount:
          activeBackendSourcesPreview.total_provider_preview_count ?? 0,
        combinedDisplayNodes: activeBackendSourcesPreview.all_dynamic_nodes,
        truncated: activeBackendSourcesPreview.truncated,
        membersTruncated:
          activeBackendSourcesPreview.members_truncated ??
          activeBackendSourcesPreview.truncated,
        providersTruncated:
          activeBackendSourcesPreview.providers_truncated ?? false,
        hasErrors: activeBackendSourcesPreview.has_errors,
      };
    }
    return localSourcesPreview;
  }, [activeBackendSourcesPreview, groupSources.length, localSourcesPreview]);

  const remainingSourceSlots = Math.max(
    0,
    MAX_CUSTOM_GROUP_SOURCES - groupSources.length,
  );
  const atSourceLimit = pendingSourceIds.length >= remainingSourceSlots;
  const remainingMemberSlots = Math.max(
    0,
    MAX_CUSTOM_GROUP_MANUAL_MEMBERS - groupMembers.length,
  );
  const atMemberLimit = batchSelectedMembers.length >= remainingMemberSlots;

  const availableSourceChoices = useMemo(() => {
    const existingKeys = new Set(
      groupSources.map((s) => (s.profile_id ? s.profile_id.toLowerCase() : "__active__")),
    );
    const providerCountByProfileId = new Map<string, number>();
    for (const entry of profileBindableNodes) {
      providerCountByProfileId.set(
        entry.profile_id.toLowerCase(),
        entry.provider_count ?? 0,
      );
    }
    const choices: Array<{
      key: string;
      profileId: string | null;
      label: string;
      providerCount: number;
    }> = [];
    if (!existingKeys.has("__active__")) {
      const activeId = status?.mihomo?.active_profile_id?.toLowerCase();
      choices.push({
        key: "__active__",
        profileId: null,
        label: t("customGroups.sourceActiveProfile"),
        providerCount: activeId ? (providerCountByProfileId.get(activeId) ?? 0) : 0,
      });
    }
    for (const p of mihomoProfiles) {
      const k = p.id.toLowerCase();
      if (existingKeys.has(k)) continue;
      choices.push({
        key: p.id,
        profileId: p.id,
        label: p.name,
        providerCount: providerCountByProfileId.get(k) ?? 0,
      });
    }
    return choices;
  }, [groupSources, mihomoProfiles, profileBindableNodes, status?.mihomo?.active_profile_id, t]);

  const batchFilteredMemberOptions = useMemo(() => {
    const base = groupMemberOptions.filter((o) => o.value !== "");
    const q = batchMemberSearch.trim().toLowerCase();
    if (!q) return base;
    return base.filter(
      (o) =>
        o.label.toLowerCase().includes(q) ||
        (o.group && o.group.toLowerCase().includes(q)),
    );
  }, [groupMemberOptions, batchMemberSearch]);

  const resetGroupForm = () => {
    setGroupId(crypto.randomUUID());
    setEditingGroup(false);
    setGroupName("");
    setGroupType("select");
    setGroupMembers([]);
    setGroupSources([]);
    setShowSourcePicker(false);
    setPendingSourceIds([]);
    setShowSourcePreviewNodes(false);
    setShowBatchMembers(false);
    setBatchMemberSearch("");
    setBatchSelectedMembers([]);
    setPendingMember("");
    setBackendSourcesPreview(null);
    setGroupInterval("300");
    setGroupTolerance("50");
    setGroupStrategy("consistent_hashing");
  };

  const handleEditGroup = (g: CustomProxyGroupConfig) => {
    setGroupId(g.id);
    setEditingGroup(true);
    setShowGroupForm(true);
    setGroupName(g.name);
    setGroupType(g.group_type);
    setGroupMembers([...g.members]);
    setGroupSources(
      (g.sources ?? []).map((s) => ({
        profile_id: s.profile_id ?? null,
        include_filter: s.include_filter ?? null,
        exclude_filter: s.exclude_filter ?? null,
        include_providers: s.include_providers ?? true,
      })),
    );
    setShowSourcePicker(false);
    setPendingSourceIds([]);
    setShowSourcePreviewNodes(false);
    setShowBatchMembers(false);
    setBatchMemberSearch("");
    setBatchSelectedMembers([]);
    setPendingMember("");
    setBackendSourcesPreview(null);
    setGroupInterval(String(g.interval_secs ?? 300));
    setGroupTolerance(String(g.tolerance_ms ?? 50));
    setGroupStrategy(g.strategy ?? "consistent_hashing");
    onError(null);
    onScrollTop();
  };

  const handleApplyRegionPresetGlobal = (pattern: string) => {
    if (groupSources.length === 0) {
      setGroupSources([
        {
          profile_id: null,
          include_filter: pattern,
          exclude_filter: DEFAULT_EXCLUDE_INFO_FILTER,
          include_providers: true,
        },
      ]);
      return;
    }
    setGroupSources((prev) =>
      prev.map((src) => ({
        ...src,
        include_filter: mergeIncludeFilterPreset(src.include_filter ?? "", pattern),
      })),
    );
  };

  const handleSaveGroup = async (e: FormEvent) => {
    e.preventDefault();
    onError(null);
    const trimmedName = groupName.trim();
    if (!trimmedName) {
      onError(t("customGroups.nameRequiredErr"));
      return;
    }
    if (groupMembers.length === 0 && groupSources.length === 0) {
      onError(t("customGroups.sourcesRequiredErr"));
      return;
    }
    if (groupSources.length > MAX_CUSTOM_GROUP_SOURCES) {
      onError(t("customGroups.sourcesLimitErr"));
      return;
    }
    if (activeBackendSourcesPreview?.has_errors) {
      onError(t("customGroups.sourceRegexInvalidErr"));
      return;
    }
    let intervalSecs: number | null = null;
    let toleranceMs: number | null = null;
    if (
      groupType === "fallback" ||
      groupType === "url_test" ||
      groupType === "load_balance"
    ) {
      const iv = Number(groupInterval.trim());
      if (!Number.isInteger(iv) || iv < 60 || iv > 3600) {
        onError(t("customGroups.intervalRangeErr"));
        return;
      }
      intervalSecs = iv;
    }
    if (groupType === "url_test") {
      const tol = Number(groupTolerance.trim());
      if (!Number.isInteger(tol) || tol < 0 || tol > 1000) {
        onError(t("customGroups.toleranceRangeErr"));
        return;
      }
      toleranceMs = tol;
    }
    const normalizedSources: CustomProxyGroupSource[] = groupSources.map((s) => ({
      profile_id: s.profile_id || null,
      include_filter: s.include_filter?.trim() || null,
      exclude_filter: s.exclude_filter?.trim() || null,
      include_providers: s.include_providers ?? true,
    }));
    setSavingGroup(true);
    try {
      await api.saveCustomProxyGroup({
        id: groupId,
        name: trimmedName,
        group_type: groupType,
        members: groupMembers,
        sources: normalizedSources,
        interval_secs: intervalSecs,
        tolerance_ms: toleranceMs,
        strategy: groupType === "load_balance" ? groupStrategy : null,
      });
      onProxyMutated?.();
      resetGroupForm();
      setShowGroupForm(false);
      await onRefreshStatus(true);
      if (status?.mihomo?.running) {
        await onRefreshMihomoProxies(true);
      }
    } catch (err) {
      onError(String(err));
    } finally {
      setSavingGroup(false);
    }
  };

  const handleMoveGroupMember = (idx: number, delta: -1 | 1) => {
    setGroupMembers((prev) => {
      const target = idx + delta;
      if (target < 0 || target >= prev.length) return prev;
      const next = [...prev];
      const [moved] = next.splice(idx, 1);
      next.splice(target, 0, moved);
      return next;
    });
  };

  const resetProxyForm = () => {
    setProxyId(crypto.randomUUID());
    setEditingProxy(false);
    setProxyMode("standard");
    setProxyName(t("proxies.defaultName"));
    setProxyProto("socks5");
    setProxyHost("");
    setProxyPort("1080");
    setProxyUser("");
    setProxyPass("");
    setProxyUdp(true);
    setProxyTls(false);
    setProxyTlsSni("");
    setProxyProbeTarget("");
    setProxyImportRaw("");
    setParsedPreview(null);
    setEditingMaskedNodeYaml(false);
    setEditingNodeMeta(null);
    setProxyDialerProxy("");
    setProbeResult(null);
  };

  const clearMaskedPasswordOnIdentityChange = () => {
    if (editingProxy && proxyPass === "********") {
      setProxyPass("");
    }
  };

  const clearMaskedCredentialsOnIdentityChange = () => {
    if (editingProxy && proxyUser === "********") {
      setProxyUser("");
    }
    if (editingProxy && proxyPass === "********") {
      setProxyPass("");
    }
  };

  const buildProxyPayload = (portNum: number, nameFallback: string): ProxyServerConfig => ({
    id: proxyId,
    name: proxyName.trim() || nameFallback,
    protocol: proxyProto,
    host: proxyHost.trim(),
    port: portNum,
    username: proxyUser.trim() || null,
    password: proxyPass || null,
    udp_enabled: proxyProto === "socks5" ? proxyUdp : false,
    probe_target: proxyProto === "http" ? (proxyProbeTarget.trim() || null) : null,
    tls: proxyTls,
    tls_server_name: proxyProto === "http" && proxyTls ? (proxyTlsSni.trim() || null) : null,
    dialer_proxy: proxyDialerProxy.trim() !== "" ? proxyDialerProxy : null,
  });

  const handleParseImportNode = async () => {
    if (!proxyImportRaw.trim()) {
      onError(t("proxies.errMissingImport"));
      return;
    }
    onError(null);
    setProxyParsing(true);
    try {
      const preview = await api.parseCustomProxyNode(proxyImportRaw);
      setParsedPreview(preview);
      setEditingMaskedNodeYaml(false);
      if (
        preview.suggested_name &&
        (!proxyName.trim() || proxyName === t("proxies.defaultName"))
      ) {
        setProxyName(preview.suggested_name);
      }
    } catch (err) {
      setParsedPreview(null);
      onError(String(err));
    } finally {
      setProxyParsing(false);
    }
  };

  const handleSaveProxy = async (e: FormEvent) => {
    e.preventDefault();
    onError(null);
    let proxy: ProxyServerConfig;
    if (proxyMode === "import") {
      if (parsedPreview) {
        proxy = {
          id: proxyId,
          name:
            proxyName.trim() ||
            parsedPreview.suggested_name ||
            `${parsedPreview.host}:${parsedPreview.port}`,
          protocol: "mihomo_node",
          host: parsedPreview.host,
          port: parsedPreview.port,
          username: null,
          password: null,
          udp_enabled: parsedPreview.udp_enabled,
          probe_target: null,
          tls: parsedPreview.tls,
          tls_server_name: null,
          mihomo_type: parsedPreview.mihomo_type,
          mihomo_node_yaml: parsedPreview.normalized_yaml,
          mihomo_node_summary: parsedPreview.summary ?? null,
          dialer_proxy: proxyDialerProxy.trim() !== "" ? proxyDialerProxy : null,
        };
      } else if (editingProxy && editingMaskedNodeYaml && editingNodeMeta) {
        proxy = {
          id: proxyId,
          name: proxyName.trim() || `${editingNodeMeta.host}:${editingNodeMeta.port}`,
          protocol: "mihomo_node",
          host: editingNodeMeta.host,
          port: editingNodeMeta.port,
          username: null,
          password: null,
          udp_enabled: editingNodeMeta.udpEnabled,
          probe_target: null,
          tls: editingNodeMeta.tls,
          tls_server_name: null,
          mihomo_type: editingNodeMeta.mihomoType,
          mihomo_node_yaml: PASSWORD_MASK,
          mihomo_node_summary: editingNodeMeta.summary,
          dialer_proxy: proxyDialerProxy.trim() !== "" ? proxyDialerProxy : null,
        };
      } else {
        onError(t("proxies.errMissingImport"));
        return;
      }
    } else {
      const portNum = Number(proxyPort.trim());
      if (!proxyHost.trim()) {
        onError(t("proxies.errMissingHost"));
        return;
      }
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        onError(t("proxies.errInvalidPort"));
        return;
      }
      proxy = buildProxyPayload(portNum, `${proxyHost.trim()}:${portNum}`);
    }
    try {
      await api.saveProxy(proxy);
      onProxyMutated?.();
      setRowTestResults((prev) => {
        const next = { ...prev };
        delete next[proxy.id];
        return next;
      });
      resetProxyForm();
      setShowProxyForm(false);
      await onRefreshStatus(true);
      if (status?.mihomo?.running) {
        await onRefreshMihomoProxies(true);
      }
    } catch (err) {
      onError(String(err));
    }
  };

  const handleEditProxy = (proxy: ProxyServerConfig) => {
    setProxyId(proxy.id);
    setEditingProxy(true);
    setShowProxyForm(true);
    setProxyName(proxy.name);
    setProxyDialerProxy(proxy.dialer_proxy ?? "");
    setProxyImportRaw("");
    setParsedPreview(null);
    setProbeResult(null);
    if (proxy.protocol === "mihomo_node") {
      setProxyMode("import");
      setProxyProto("socks5");
      setProxyHost(proxy.host);
      setProxyPort(String(proxy.port));
      setProxyUser("");
      setProxyPass("");
      setProxyUdp(proxy.udp_enabled);
      setProxyTls(Boolean(proxy.tls));
      setProxyTlsSni("");
      setProxyProbeTarget("");
      setEditingMaskedNodeYaml(true);
      setEditingNodeMeta({
        mihomoType: proxy.mihomo_type ?? null,
        host: proxy.host,
        port: proxy.port,
        udpEnabled: proxy.udp_enabled,
        tls: Boolean(proxy.tls),
        summary: proxy.mihomo_node_summary ?? null,
      });
    } else {
      setProxyMode("standard");
      setProxyProto(proxy.protocol);
      setProxyHost(proxy.host);
      setProxyPort(String(proxy.port));
      setProxyUser(proxy.username ?? "");
      setProxyPass(proxy.password ?? "");
      setProxyUdp(proxy.udp_enabled);
      setProxyTls(Boolean(proxy.tls));
      setProxyTlsSni(proxy.tls_server_name ?? "");
      setProxyProbeTarget(proxy.probe_target ?? "");
      setEditingMaskedNodeYaml(false);
      setEditingNodeMeta(null);
    }
    onScrollTop();
  };

  const handleTestProxy = async () => {
    onError(null);
    const portNum = Number(proxyPort.trim());
    if (!proxyHost.trim()) {
      onError(t("proxies.errMissingHost"));
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      onError(t("proxies.errInvalidPort"));
      return;
    }
    const proxy = buildProxyPayload(portNum, proxyName);
    try {
      const res = await api.testProxy(proxy);
      setProbeResult(res);
    } catch (err) {
      onError(String(err));
    }
  };

  const handleTestRowProxy = async (proxy: ProxyServerConfig) => {
    if (testingRowIds[proxy.id]) return;
    onError(null);
    const requiresCore =
      proxy.protocol === "mihomo_node" || Boolean(proxy.dialer_proxy?.trim());
    if (requiresCore && !mihomoRunning) {
      setRowTestResults((prev) => ({
        ...prev,
        [proxy.id]: {
          latencyMs: null,
          error: t("proxies.requiresCoreStoppedErr"),
        },
      }));
      return;
    }
    setTestingRowIds((prev) => ({ ...prev, [proxy.id]: true }));
    try {
      const hasCustomHttpProbe =
        proxy.protocol === "http" && Boolean(proxy.probe_target?.trim());
      if (requiresCore || (mihomoRunning && !hasCustomHttpProbe)) {
        const res = await api.testMihomoProxyDelay(customProxyMihomoName(proxy.id));
        if (res.delay_ms != null && res.delay_ms >= 0) {
          setRowTestResults((prev) => ({
            ...prev,
            [proxy.id]: { latencyMs: res.delay_ms, error: null },
          }));
        } else {
          setRowTestResults((prev) => ({
            ...prev,
            [proxy.id]: {
              latencyMs: null,
              error: res.error ?? t("proxies.unreachable"),
            },
          }));
        }
      } else {
        const res = await api.testProxy(proxy);
        setRowTestResults((prev) => ({
          ...prev,
          [proxy.id]: res.healthy
            ? { latencyMs: res.latency_ms ?? 0, error: null }
            : { latencyMs: null, error: res.last_error ?? t("proxies.unreachable") },
        }));
      }
    } catch (err) {
      setRowTestResults((prev) => ({
        ...prev,
        [proxy.id]: { latencyMs: null, error: String(err) },
      }));
    } finally {
      setTestingRowIds((prev) => ({ ...prev, [proxy.id]: false }));
    }
  };

  const renderCoreStoppedBanner = (description: string) =>
    !serviceOffline && status?.mihomo && !status.mihomo.running ? (
      <Banner
        tone="warn"
        icon={<AlertIcon />}
        title={t("proxies.coreStoppedTitle")}
        description={description}
        actions={
          !status.mihomo.enabled ? (
            <Button
              variant="primary"
              size="sm"
              disabled={adminBtnDisabled}
              uacLocked={adminUac}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={() => void onSaveMihomoPatch({ enabled: true })}
            >
              {t("mihomoProxies.enableCoreBtn")}
            </Button>
          ) : undefined
        }
      />
    ) : null;

  return (
    <>
      <PageHeader
        title={t("proxies.title")}
        actions={
          proxySubTab === "groups" ? (
            !editingGroup ? (
              <Button
                variant="primary"
                disabled={serviceOffline}
                onClick={() => {
                  if (groupEditorOpen) {
                    setShowGroupForm(false);
                  } else {
                    setShowGroupForm(true);
                    onScrollTop();
                  }
                }}
              >
                <PlusIcon />
                <span>
                  {groupEditorOpen
                    ? t("proxies.collapseForm")
                    : t("customGroups.addBtn")}
                </span>
              </Button>
            ) : undefined
          ) : proxySubTab === "external" ? (
            <Button
              variant="primary"
              disabled={serviceOffline}
              onClick={() => {
                if (proxyEditorOpen && !editingProxy) {
                  setShowProxyForm(false);
                } else {
                  resetProxyForm();
                  setShowProxyForm(true);
                  onScrollTop();
                }
              }}
            >
              <PlusIcon />
              <span>
                {proxyEditorOpen && !editingProxy
                  ? t("proxies.collapseForm")
                  : t("proxies.addProxy")}
              </span>
            </Button>
          ) : undefined
        }
      />

      <SubTabBar<ProxySubTab>
        value={proxySubTab}
        onChange={onSubTabChange}
        tabs={[
          { value: "mihomo", label: t("proxies.tabMihomo") },
          {
            value: "groups",
            label: t("proxies.tabCustomGroups"),
            count: customProxyGroups.length,
          },
          {
            value: "providers",
            label: t("proxies.tabProviders"),
            count:
              mihomoRunning && proxyProviders !== null
                ? proxyProviders.length
                : undefined,
          },
          {
            value: "external",
            label: t("proxies.tabExternal"),
            count: proxies.length,
          },
        ]}
      />

      {proxySubTab === "mihomo" && (
        <MihomoProxiesPanel
          mihomoStatus={status?.mihomo}
          presetToken={getStatusPresetToken(status)}
          snapshot={mihomoProxiesSnap}
          customProxies={proxies}
          customProxyGroups={customProxyGroups}
          profiles={mihomoProfiles}
          loading={mihomoProxiesLoading}
          serviceOffline={serviceOffline}
          adminUnavailable={adminUnavailable}
          isElevated={isElevated}
          relaunchingAdmin={relaunchingAdmin}
          onRelaunchAsAdmin={onRelaunchAsAdmin}
          defaultCollapsed={proxyGroupsDefaultCollapsed}
          collapseOverrides={proxyGroupCollapseOverrides}
          onChangeCollapseOverrides={onChangeProxyGroupCollapseOverrides}
          t={t}
          onRefreshSnapshot={() => onRefreshMihomoProxies(false)}
          onRefreshStatus={onRefreshStatus}
          onEnableMihomo={async (patch) => {
            await onSaveMihomoPatch(patch);
          }}
          onSetMode={onSetMihomoMode}
          onGoProfiles={onGoProfiles}
          onError={onError}
        />
      )}

      {proxySubTab === "providers" && (
        <>
          {serviceOffline || !mihomoRunning ? (
            <EmptyState
              card
              title={t("mihomoProxies.disabledTitle")}
              description={t("providers.proxyCoreDisabledDesc")}
              actions={
                <>
                  {!serviceOffline && !status?.mihomo?.enabled && (
                    <Button
                      variant="primary"
                      disabled={adminBtnDisabled}
                      uacLocked={adminUac}
                      onUacElevate={onRelaunchAsAdmin}
                      title={adminTip}
                      onClick={() => void onSaveMihomoPatch({ enabled: true })}
                    >
                      {t("mihomoProxies.enableCoreBtn")}
                    </Button>
                  )}
                  <Button onClick={onGoProfiles}>
                    {t("mihomoProxies.goProfilesBtn")}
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
                  value={providerSearch}
                  onChange={setProviderSearch}
                  placeholder={t("providers.proxySearchPlaceholder")}
                />
                <div className="providers-toolbar-actions">
                  <Button
                    size="sm"
                    disabled={proxyProvidersLoading || hasAnyProviderUpdating}
                    onClick={() => void onRefreshProxyProviders(false)}
                  >
                    <RefreshIcon />
                    <span>{t("providers.refreshListBtn")}</span>
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={
                      hasAnyProviderUpdating ||
                      proxyProviders === null ||
                      updatableProxyProviderNames.length === 0
                    }
                    onClick={() => void onUpdateAllProxyProviders()}
                  >
                    <RefreshIcon
                      className={updatingAllProviders ? "spin" : undefined}
                    />
                    <span>
                      {updatingAllProviders
                        ? t("providers.updatingBtn")
                        : t("providers.updateAllBtn")}
                    </span>
                  </Button>
                </div>
              </div>

              <SettingGroup
                title={t("providers.proxyListTitle", {
                  count: filteredProxyProviders.length,
                })}
              >
                {(proxyProviders?.length ?? 0) === 0 ? (
                  <EmptyState
                    icon={<LayersIcon width={28} height={28} />}
                    title={t("providers.proxyEmptyTitle")}
                    description={t("providers.proxyEmptyDesc")}
                  />
                ) : filteredProxyProviders.length === 0 ? (
                  <EmptyState
                    title={t("providers.noSearchMatchTitle")}
                    description={t("providers.noSearchMatchDesc")}
                  />
                ) : (
                  filteredProxyProviders.map((prov) => {
                    const isInline = isInlineProviderVehicle(prov.vehicle_type);
                    const isUpdating = Boolean(updatingProviders[prov.name]);
                    const err = providerErrors[prov.name];
                    const updatedStr = formatProviderUpdatedAt(
                      prov.updated_at,
                      locale,
                      t("providers.neverUpdated"),
                    );
                    const subInfo = prov.subscription_info;
                    const usedBytes =
                      (subInfo?.upload ?? 0) + (subInfo?.download ?? 0);
                    const totalBytes = subInfo?.total ?? null;
                    const expireSecs = subInfo?.expire ?? null;

                    const xpDisplay = formatCrossProfileProviderDisplay(
                      prov.name,
                      mihomoProfiles,
                    );
                    return (
                      <SettingRow
                        key={prov.name}
                        icon={<LayersIcon />}
                        iconTone={err ? "danger" : "accent"}
                        title={
                          <>
                            <span>{xpDisplay ? xpDisplay.display : prov.name}</span>
                            {xpDisplay && (
                              <Badge tone="info">
                                {t("providers.crossProfileBadge")}
                              </Badge>
                            )}
                            <Badge tone="neutral" mono>
                              {prov.vehicle_type}
                            </Badge>
                            <Badge tone="info">
                              {t("mihomoProxies.nodeCount", {
                                count: prov.proxy_count,
                              })}
                            </Badge>
                          </>
                        }
                        description={
                          <span className="mono">
                            {t("providers.updatedAt", { time: updatedStr })}
                            {totalBytes && totalBytes > 0
                              ? ` · ${t("profiles.quotaUsed", {
                                  used: formatTrafficBytes(usedBytes),
                                  total: formatTrafficBytes(totalBytes),
                                })}`
                              : ""}
                            {expireSecs && expireSecs > 0
                              ? ` · ${t("profiles.expireLabel", {
                                  date: formatExpireDate(expireSecs, locale),
                                })}`
                              : ""}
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
                                isInline || isUpdating || hasAnyProviderUpdating
                              }
                              title={
                                isInline
                                  ? t("providers.inlineNotUpdatableTip")
                                  : err ?? t("providers.updateBtn")
                              }
                              onClick={() =>
                                void onUpdateProxyProvider(prov.name)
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

      {proxySubTab === "external" && (
        <>
          {renderCoreStoppedBanner(t("proxies.coreStoppedHint"))}

          {proxyEditorOpen && (
            <form className="form-card" onSubmit={(e) => void handleSaveProxy(e)}>
              <div className="form-card-header">
                <h2 className="form-card-title">
                  {editingProxy
                    ? t("proxies.formEditTitle")
                    : t("proxies.formCreateTitle")}
                </h2>
                <Button
                  size="sm"
                  onClick={() => {
                    resetProxyForm();
                    setShowProxyForm(false);
                  }}
                >
                  {t("common.cancel")}
                </Button>
              </div>

              <div className="seg-control is-surface is-sm" style={{ marginBottom: 14 }}>
                <button
                  type="button"
                  className={`seg-btn ${proxyMode === "standard" ? "active" : ""}`}
                  onClick={() => {
                    setProxyMode("standard");
                    setProbeResult(null);
                  }}
                >
                  {t("proxies.modeStandard")}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${proxyMode === "import" ? "active" : ""}`}
                  onClick={() => {
                    setProxyMode("import");
                    setProbeResult(null);
                  }}
                >
                  {t("proxies.modeImport")}
                </button>
              </div>

              {proxyMode === "import" ? (
                <>
                  <div className="field" style={{ marginBottom: 12 }}>
                    <label>{t("proxies.nameLabel")}</label>
                    <input
                      className="input"
                      type="text"
                      value={proxyName}
                      onChange={(e) => setProxyName(e.target.value)}
                    />
                  </div>
                  {editingProxy && editingMaskedNodeYaml && editingNodeMeta && !parsedPreview && (
                    <div className="inline-hint" style={{ marginBottom: 10 }}>
                      {t("proxies.maskedNodeHint")}
                    </div>
                  )}
                  <div className="field" style={{ marginBottom: 12 }}>
                    <label>
                      {editingProxy && editingMaskedNodeYaml
                        ? t("proxies.replaceNodeLabel")
                        : t("proxies.importLabel")}
                    </label>
                    <textarea
                      className="input mono"
                      rows={4}
                      placeholder={t("proxies.importPlaceholder")}
                      value={proxyImportRaw}
                      onChange={(e) => {
                        setProxyImportRaw(e.target.value);
                        setParsedPreview(null);
                      }}
                      style={{ resize: "vertical", minHeight: 92 }}
                    />
                    <div style={{ display: "flex", gap: 8, marginTop: 8, alignItems: "center" }}>
                      <Button
                        size="sm"
                        disabled={proxyParsing || !proxyImportRaw.trim()}
                        onClick={() => void handleParseImportNode()}
                      >
                        {proxyParsing ? t("proxies.parsing") : t("proxies.parseBtn")}
                      </Button>
                    </div>
                  </div>
                  {(parsedPreview || (editingProxy && editingMaskedNodeYaml && editingNodeMeta)) && (
                    <div
                      className="inline-hint"
                      style={{
                        display: "flex",
                        flexWrap: "wrap",
                        gap: 8,
                        alignItems: "center",
                        marginBottom: 12,
                        padding: "8px 10px",
                        borderRadius: 8,
                        border: "1px solid var(--border)",
                        background: "var(--bg-elevated)",
                      }}
                    >
                      <Badge tone="info">
                        {(
                          parsedPreview?.mihomo_type ??
                          editingNodeMeta?.mihomoType ??
                          "NODE"
                        ).toUpperCase()}
                      </Badge>
                      <span className="mono">
                        {parsedPreview
                          ? `${parsedPreview.host}:${parsedPreview.port}`
                          : `${editingNodeMeta!.host}:${editingNodeMeta!.port}`}
                      </span>
                      {(parsedPreview?.summary ?? editingNodeMeta?.summary) && (
                        <Badge tone="neutral">
                          {parsedPreview?.summary ?? editingNodeMeta?.summary}
                        </Badge>
                      )}
                      {(parsedPreview?.tls ?? editingNodeMeta?.tls) && (
                        <Badge tone="info">{t("proxies.tlsOnShort")}</Badge>
                      )}
                      {(parsedPreview?.udp_enabled ?? editingNodeMeta?.udpEnabled) && (
                        <Badge tone="neutral">{t("proxies.udpOnShort")}</Badge>
                      )}
                    </div>
                  )}
                </>
              ) : (
                <>
                  <div className="form-grid">
                    <div className="field">
                      <label>{t("proxies.nameLabel")}</label>
                      <input
                        className="input"
                        type="text"
                        value={proxyName}
                        onChange={(e) => setProxyName(e.target.value)}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.protoLabel")}</label>
                      <CustomSelect<ProxyProtocol>
                        fullWidth
                        value={proxyProto === "mihomo_node" ? "socks5" : proxyProto}
                        onChange={(next) => {
                          clearMaskedCredentialsOnIdentityChange();
                          setProxyProto(next);
                        }}
                        options={[
                          { value: "socks5", label: t("proxies.protoSocks5") },
                          { value: "http", label: t("proxies.protoHttp") },
                        ]}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.hostLabel")}</label>
                      <input
                        className="input mono"
                        type="text"
                        placeholder="1.2.3.4 / proxy.example.com"
                        value={proxyHost}
                        onChange={(e) => {
                          clearMaskedCredentialsOnIdentityChange();
                          setProxyHost(e.target.value);
                        }}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.portLabel")}</label>
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={65535}
                        value={proxyPort}
                        onChange={(e) => {
                          clearMaskedCredentialsOnIdentityChange();
                          setProxyPort(e.target.value);
                        }}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.userLabel")}</label>
                      <input
                        className="input"
                        type="text"
                        value={proxyUser}
                        onChange={(e) => {
                          clearMaskedPasswordOnIdentityChange();
                          setProxyUser(e.target.value);
                        }}
                      />
                    </div>

                    <div className="field">
                      <label>{t("proxies.passLabel")}</label>
                      <input
                        className="input"
                        type="password"
                        value={proxyPass}
                        onChange={(e) => setProxyPass(e.target.value)}
                      />
                    </div>
                  </div>

                  <div className="form-toggles">
                    <SettingRow
                      icon={<ServerIcon />}
                      iconTone="info"
                      title={t("proxies.tlsTitle")}
                      description={t("proxies.tlsDesc")}
                      control={
                        <ToggleSwitch
                          checked={proxyTls}
                          onChange={(next) => {
                            clearMaskedCredentialsOnIdentityChange();
                            setProxyTls(next);
                          }}
                          ariaLabel={t("proxies.tlsAria")}
                        />
                      }
                    />
                    {proxyProto === "socks5" && (
                      <SettingRow
                        icon={<ServerIcon />}
                        iconTone="info"
                        title={t("proxies.udpTitle")}
                        description={t("proxies.udpDesc")}
                        control={
                          <ToggleSwitch
                            checked={proxyUdp}
                            onChange={setProxyUdp}
                            ariaLabel={t("proxies.udpAria")}
                          />
                        }
                      />
                    )}
                  </div>

                  {proxyTls && proxyProto === "http" && (
                    <div className="field">
                      <label>{t("proxies.tlsSniLabel")}</label>
                      <input
                        className="input mono"
                        type="text"
                        placeholder={proxyHost.trim() || "proxy.example.com"}
                        value={proxyTlsSni}
                        onChange={(e) => {
                          clearMaskedCredentialsOnIdentityChange();
                          setProxyTlsSni(e.target.value);
                        }}
                      />
                      <div className="inline-hint">{t("proxies.tlsSniHint")}</div>
                    </div>
                  )}

                  {proxyTls && proxyProto === "socks5" && (
                    <div className="inline-hint">{t("proxies.socksTlsHint")}</div>
                  )}

                  {proxyProto === "http" && (
                    <div className="field">
                      <label>{t("proxies.probeTargetLabel")}</label>
                      <input
                        className="input mono"
                        type="text"
                        placeholder="cp.cloudflare.com:443"
                        value={proxyProbeTarget}
                        onChange={(e) => setProxyProbeTarget(e.target.value)}
                      />
                      <div className="inline-hint">{t("proxies.probeTargetHint")}</div>
                    </div>
                  )}

                  {!proxyTls &&
                    proxyHost.trim() !== "" &&
                    !isLoopbackHost(proxyHost) &&
                    (proxyUser.trim() !== "" || proxyPass !== "") && (
                      <div className="inline-hint warn">{t("proxies.plaintextAuthWarn")}</div>
                    )}

                  {isLoopbackHost(proxyHost) && (
                    <div className="inline-hint warn">{t("proxies.loopbackWarn")}</div>
                  )}
                </>
              )}

              <div className="field" style={{ marginTop: 12 }}>
                <label>{t("proxies.dialerProxyLabel")}</label>
                <CustomSelect<string>
                  fullWidth
                  searchable
                  value={proxyDialerProxy}
                  onChange={setProxyDialerProxy}
                  options={dialerProxyOptions}
                />
                <div className="inline-hint">{t("proxies.dialerProxyHint")}</div>
              </div>

              {(proxyMode === "import" || proxyDialerProxy.trim() !== "") && (
                <div className="inline-hint">{t("proxies.requiresCoreTestHint")}</div>
              )}

              {probeResult && (
                <div
                  className={`inline-hint ${probeResult.healthy ? "" : "warn"} mono`}
                >
                  {probeResult.healthy
                    ? t("proxies.probeOk", { ms: probeResult.latency_ms ?? 0 })
                    : t("proxies.probeFail", {
                        err: probeResult.last_error ?? t("proxies.unreachable"),
                      })}
                </div>
              )}

              <div className="form-footer">
                <Button
                  disabled={proxyMode === "import" || proxyDialerProxy.trim() !== ""}
                  title={
                    proxyMode === "import" || proxyDialerProxy.trim() !== ""
                      ? t("proxies.requiresCoreTestHint")
                      : undefined
                  }
                  onClick={() => void handleTestProxy()}
                >
                  {t("proxies.testBtn")}
                </Button>
                <Button type="submit" variant="primary">
                  {t("proxies.saveBtn")}
                </Button>
              </div>
            </form>
          )}

          <div className="inline-hint" style={{ marginTop: 0, marginBottom: 12, display: "flex", alignItems: "center", gap: 8 }}>
            <InfoIcon width={15} height={15} />
            <span>{t("proxies.customManagedHint")}</span>
          </div>

          <SettingGroup title={t("proxies.listTitle", { count: proxies.length })}>
            {proxies.length === 0 ? (
              <EmptyState
                description={t("proxies.emptyText")}
                actions={
                  !proxyEditorOpen ? (
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => {
                        resetProxyForm();
                        setShowProxyForm(true);
                        onScrollTop();
                      }}
                    >
                      <PlusIcon />
                      <span>{t("proxies.addFirst")}</span>
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              proxies.map((p) => {
                const mihomoName = customProxyMihomoName(p.id);
                const rowTest = rowTestResults[p.id];
                const snapDelay = mihomoRunning
                  ? (mihomoProxiesSnap?.nodes[mihomoName]?.delay_ms ?? null)
                  : null;
                const effectiveLatency =
                  rowTest?.latencyMs != null && rowTest.latencyMs >= 0
                    ? rowTest.latencyMs
                    : snapDelay != null && snapDelay > 0
                      ? snapDelay
                      : null;
                const hasTestError = Boolean(rowTest?.error);
                const isTestingRow = Boolean(testingRowIds[p.id]);
                const isRuleBound = privilegedBoundProxyIds.has(p.id.toLowerCase());
                const mutateUac = adminUac && isRuleBound;
                const mutateLocked =
                  serviceOffline ||
                  (isRuleBound
                    ? mutateUac
                      ? relaunchingAdmin
                      : adminUnavailable
                    : false);
                const mutateLockTip =
                  adminLocked && isRuleBound
                    ? t("proxies.boundToRuleAdminTip")
                    : undefined;
                const brokenReason = brokenCustomProxyReasons.get(p.id.toLowerCase()) ?? null;
                const requiresCore =
                  p.protocol === "mihomo_node" || Boolean(p.dialer_proxy?.trim());
                const iconTone =
                  brokenReason || hasTestError
                    ? "danger"
                    : effectiveLatency != null || mihomoRunning
                      ? "accent"
                      : "neutral";
                return (
                  <SettingRow
                    key={p.id}
                    icon={<ServerIcon />}
                    iconTone={iconTone}
                    title={
                      <>
                        <span>{p.name}</span>
                        <Badge tone="info">{formatProxyProtocolLabel(p)}</Badge>
                        {p.mihomo_node_summary && (
                          <Badge tone="neutral">{p.mihomo_node_summary}</Badge>
                        )}
                        {p.tls && !p.mihomo_node_summary && (
                          <Badge tone="info">{t("proxies.tlsBadge")}</Badge>
                        )}
                        {p.protocol === "socks5" && (
                          <Badge tone="neutral">
                            {p.udp_enabled ? t("proxies.udpOn") : t("proxies.tcpOnly")}
                          </Badge>
                        )}
                        {p.dialer_proxy && p.dialer_proxy.trim() !== "" && (
                          <Badge tone="neutral">
                            {t("proxies.relayBadge", {
                              target: resolveDialerProxyLabel(p.dialer_proxy),
                            })}
                          </Badge>
                        )}
                        {brokenReason && (
                          <span title={brokenReason}>
                            <Badge tone="danger">{t("proxies.brokenBadge")}</Badge>
                          </span>
                        )}
                        {isRuleBound && (
                          <Badge tone="warn">{t("proxies.boundToRuleBadge")}</Badge>
                        )}
                      </>
                    }
                    description={
                      <span className="mono">
                        {p.host}:{p.port}
                        {p.protocol === "http" && p.tls && p.tls_server_name
                          ? ` · SNI: ${p.tls_server_name}`
                          : ""}
                        {p.username
                          ? p.username === "********"
                            ? ` · ${t("proxies.authConfigured")}`
                            : ` · user: ${p.username}`
                          : ""}
                      </span>
                    }
                    control={
                      <>
                        {hasTestError ? (
                          <span className="badge err selectable">
                            {t("proxies.offline", {
                              err: rowTest?.error ?? t("proxies.unreachable"),
                            })}
                          </span>
                        ) : effectiveLatency != null ? (
                          <span className="badge ok">
                            {t("proxies.online", { ms: effectiveLatency })}
                          </span>
                        ) : mihomoRunning ? (
                          <Badge tone="accent">{t("proxies.inCoreBadge")}</Badge>
                        ) : (
                          <Badge tone="neutral">{t("proxies.coreStoppedBadge")}</Badge>
                        )}
                        <button
                          type="button"
                          className="rule-icon-btn"
                          disabled={
                            serviceOffline ||
                            isTestingRow ||
                            (requiresCore && !mihomoRunning)
                          }
                          title={
                            requiresCore && !mihomoRunning
                              ? t("proxies.requiresCoreStoppedErr")
                              : t("proxies.rowTestTitle")
                          }
                          aria-label={t("proxies.rowTestTitle")}
                          onClick={() => void handleTestRowProxy(p)}
                        >
                          <ZapIcon width={15} height={15} />
                        </button>
                        <Button
                          variant="ghost"
                          size="sm"
                          iconOnly
                          className="rule-icon-btn"
                          disabled={mutateLocked}
                          uacLocked={mutateUac}
                          onUacElevate={onRelaunchAsAdmin}
                          title={mutateLockTip ?? t("proxies.editTitle")}
                          aria-label={t("proxies.editTitle")}
                          onClick={() => handleEditProxy(p)}
                        >
                          <EditIcon width={15} height={15} />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          iconOnly
                          className="rule-icon-btn is-danger"
                          disabled={mutateLocked}
                          uacLocked={mutateUac}
                          onUacElevate={onRelaunchAsAdmin}
                          title={mutateLockTip ?? t("proxies.deleteTitle")}
                          aria-label={t("proxies.deleteTitle")}
                          onClick={async () => {
                            onError(null);
                            try {
                              await api.deleteProxy(p.id);
                              onProxyMutated?.();
                              setRowTestResults((prev) => {
                                const next = { ...prev };
                                delete next[p.id];
                                return next;
                              });
                              if (editingProxy && proxyId === p.id) {
                                resetProxyForm();
                                setShowProxyForm(false);
                              }
                              await onRefreshStatus(true);
                              if (status?.mihomo?.running) {
                                await onRefreshMihomoProxies(true);
                              }
                            } catch (err) {
                              onError(String(err));
                            }
                          }}
                        >
                          <TrashIcon width={15} height={15} />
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

      {proxySubTab === "groups" && (
        <>
          {renderCoreStoppedBanner(t("customGroups.coreStoppedHint"))}
          <SettingGroup title={t("customGroups.title")}>
            <div className="custom-group-subtitle">{t("customGroups.subtitle")}</div>
            {groupEditorOpen && (
              <form className="custom-group-form" onSubmit={handleSaveGroup}>
                <div className="custom-group-form-header">
                  <strong>
                    {editingGroup ? t("customGroups.editTitle") : t("customGroups.createTitle")}
                  </strong>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      resetGroupForm();
                      setShowGroupForm(false);
                    }}
                  >
                    {t("customGroups.cancelBtn")}
                  </Button>
                </div>
                <div className="custom-group-form-grid">
                  <div className="field">
                    <label htmlFor="custom-group-name">{t("customGroups.nameLabel")}</label>
                    <input
                      id="custom-group-name"
                      className="input"
                      type="text"
                      value={groupName}
                      onChange={(e) => setGroupName(e.target.value)}
                      placeholder={t("customGroups.namePlaceholder")}
                      maxLength={120}
                    />
                  </div>
                  <div className="field">
                    <label>{t("customGroups.typeLabel")}</label>
                    <SegmentedControl<CustomProxyGroupType>
                      className="custom-group-type-segmented"
                      value={groupType}
                      onChange={setGroupType}
                      options={[
                        { value: "select", label: t("customGroups.typeSelect") },
                        { value: "fallback", label: t("customGroups.typeFallback") },
                        { value: "url_test", label: t("customGroups.typeUrlTest") },
                        { value: "load_balance", label: t("customGroups.typeLoadBalance") },
                      ]}
                    />
                  </div>
                </div>
                <div className="custom-group-sources-section">
                  <div className="custom-group-section-head">
                    <div className="custom-group-section-title-group">
                      <label>{t("customGroups.sourcesLabel")}</label>
                      <span className="custom-group-section-quota">
                        {pendingSourceIds.length > 0
                          ? t("customGroups.sourcesRemainingHintWithPending", {
                              remaining: Math.max(
                                0,
                                remainingSourceSlots - pendingSourceIds.length,
                              ),
                              pending: pendingSourceIds.length,
                              max: MAX_CUSTOM_GROUP_SOURCES,
                            })
                          : t("customGroups.sourcesRemainingHint", {
                              remaining: remainingSourceSlots,
                              max: MAX_CUSTOM_GROUP_SOURCES,
                            })}
                      </span>
                    </div>
                    <div className="custom-group-section-actions">
                      <Button
                        size="sm"
                        disabled={
                          (remainingSourceSlots === 0 && pendingSourceIds.length === 0) ||
                          (availableSourceChoices.length === 0 && !showSourcePicker)
                        }
                        onClick={() => setShowSourcePicker((v) => !v)}
                      >
                        <PlusIcon width={13} height={13} />
                        <span>
                          {!showSourcePicker && pendingSourceIds.length > 0
                            ? t("customGroups.addSourceBtnWithCount", {
                                count: pendingSourceIds.length,
                              })
                            : t("customGroups.addSourceBtn")}
                        </span>
                      </Button>
                    </div>
                  </div>
                  <p className="custom-group-section-desc">
                    {t("customGroups.sourcesHint")}
                  </p>

                  <div className="custom-group-preset-bar">
                    <span className="custom-group-preset-label">
                      {t("customGroups.presetQuickLabel")}
                    </span>
                    {REGION_FILTER_PRESETS.map((preset) => (
                      <button
                        key={preset.id}
                        type="button"
                        className="custom-group-preset-chip"
                        onClick={() => handleApplyRegionPresetGlobal(preset.pattern)}
                      >
                        {t(preset.labelKey)}
                      </button>
                    ))}
                  </div>

                  {showSourcePicker && (
                    <div className="custom-group-source-picker">
                      {availableSourceChoices.length === 0 ? (
                        <span className="inline-hint">
                          {t("customGroups.sourceAllPicked")}
                        </span>
                      ) : (
                        <>
                          <div className="custom-group-check-grid">
                            {availableSourceChoices.map((choice) => {
                              const checked = pendingSourceIds.includes(choice.key);
                              const checkboxDisabled = !checked && atSourceLimit;
                              return (
                                <label
                                  key={choice.key}
                                  className="custom-group-check-item"
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    disabled={checkboxDisabled}
                                    onChange={(e) => {
                                      setPendingSourceIds((prev) =>
                                        e.target.checked
                                          ? prev.length < remainingSourceSlots
                                            ? [...prev, choice.key]
                                            : prev
                                          : prev.filter((id) => id !== choice.key),
                                      );
                                    }}
                                  />
                                  <span title={choice.label}>
                                    {choice.label}
                                    {choice.providerCount > 0
                                      ? ` (${t("customGroups.sourcePickerProviderHint", {
                                          count: choice.providerCount,
                                        })})`
                                      : ""}
                                  </span>
                                </label>
                              );
                            })}
                          </div>
                          <div className="custom-group-form-actions">
                            <Button
                              size="sm"
                              onClick={() => {
                                setPendingSourceIds([]);
                                setShowSourcePicker(false);
                              }}
                            >
                              {t("customGroups.cancelBtn")}
                            </Button>
                            <Button
                              size="sm"
                              variant="primary"
                              disabled={
                                pendingSourceIds.length === 0 ||
                                remainingSourceSlots === 0
                              }
                              onClick={() => {
                                const existingKeys = groupSources.map((s) =>
                                  s.profile_id ? s.profile_id.toLowerCase() : "__active__",
                                );
                                const { added, overflow } = applyBatchAdditionsWithLimit(
                                  existingKeys,
                                  pendingSourceIds,
                                  MAX_CUSTOM_GROUP_SOURCES,
                                );
                                if (added.length > 0) {
                                  const toAdd: CustomProxyGroupSource[] = added.map((key) => ({
                                    profile_id: key === "__active__" ? null : key,
                                    include_filter: null,
                                    exclude_filter: DEFAULT_EXCLUDE_INFO_FILTER,
                                    include_providers: true,
                                  }));
                                  setGroupSources((prev) => [...prev, ...toAdd]);
                                }
                                if (overflow.length > 0) {
                                  setPendingSourceIds(overflow);
                                  onError(
                                    t("customGroups.batchSourcesOverflowErr", {
                                      max: MAX_CUSTOM_GROUP_SOURCES,
                                      count: overflow.length,
                                    }),
                                  );
                                } else {
                                  setPendingSourceIds([]);
                                  setShowSourcePicker(false);
                                }
                              }}
                            >
                              {t("customGroups.addSelectedSourcesBtn", {
                                count: pendingSourceIds.length,
                              })}
                            </Button>
                          </div>
                        </>
                      )}
                    </div>
                  )}

                  {groupSources.length > 0 && (
                    <div className="custom-group-source-list">
                      {groupSources.map((src, idx) => {
                        const prev = sourcesPreview.perSource[idx];
                        const srcStaticCount = prev?.matchedCount ?? 0;
                        const srcProvCount = prev?.providerCount ?? 0;
                        const badgeTone =
                          prev?.includeError || prev?.excludeError
                            ? "danger"
                            : prev?.missingProfile || (srcStaticCount === 0 && srcProvCount === 0)
                              ? "warn"
                              : "accent";
                        const badgeText = prev?.missingProfile
                          ? t("customGroups.sourceMissingProfile")
                          : srcProvCount > 0 && srcStaticCount > 0
                            ? t("customGroups.sourceStaticAndProviderCount", {
                                nodes: srcStaticCount,
                                providers: srcProvCount,
                              })
                            : srcProvCount > 0
                              ? t("customGroups.sourceProviderCount", {
                                  count: srcProvCount,
                                })
                              : t("customGroups.sourceMatchedCount", {
                                  count: srcStaticCount,
                                });
                        return (
                          <div
                            key={`${src.profile_id ?? "__active__"}-${idx}`}
                            className="custom-group-source-card"
                          >
                            <div className="custom-group-source-head">
                              <div className="custom-group-source-head-left">
                                <Badge tone="info">
                                  {prev?.sourceLabel ?? t("customGroups.sourceActiveProfile")}
                                </Badge>
                                <Badge tone={badgeTone}>{badgeText}</Badge>
                              </div>
                              <button
                                type="button"
                                className="rule-icon-btn is-danger"
                                title={t("customGroups.sourceRemoveBtn")}
                                aria-label={t("customGroups.sourceRemoveBtn")}
                                onClick={() =>
                                  setGroupSources((p) => p.filter((_, i) => i !== idx))
                                }
                              >
                                <XIcon width={14} height={14} />
                              </button>
                            </div>
                            <label className="custom-group-source-provider-toggle">
                              <input
                                type="checkbox"
                                checked={src.include_providers ?? true}
                                onChange={(e) =>
                                  setGroupSources((p) =>
                                    p.map((item, i) =>
                                      i === idx
                                        ? {
                                            ...item,
                                            include_providers: e.target.checked,
                                          }
                                        : item,
                                    ),
                                  )
                                }
                              />
                              <span>{t("customGroups.sourceIncludeProviders")}</span>
                            </label>
                            <div className="custom-group-form-grid">
                              <div className="field">
                                <label>{t("customGroups.sourceIncludeLabel")}</label>
                                <input
                                  className="input mono"
                                  type="text"
                                  value={src.include_filter ?? ""}
                                  maxLength={512}
                                  placeholder={t("customGroups.sourceIncludePlaceholder")}
                                  onChange={(e) =>
                                    setGroupSources((p) =>
                                      p.map((item, i) =>
                                        i === idx
                                          ? { ...item, include_filter: e.target.value }
                                          : item,
                                      ),
                                    )
                                  }
                                />
                                {prev?.includeError && (
                                  <span className="custom-group-source-error">
                                    {t("customGroups.sourceRegexErr", {
                                      error: prev.includeError,
                                    })}
                                  </span>
                                )}
                              </div>
                              <div className="field">
                                <div className="custom-group-filter-label-row">
                                  <label>{t("customGroups.sourceExcludeLabel")}</label>
                                  <button
                                    type="button"
                                    className="custom-group-inline-link-btn"
                                    onClick={() =>
                                      setGroupSources((p) =>
                                        p.map((item, i) =>
                                          i === idx
                                            ? {
                                                ...item,
                                                exclude_filter: DEFAULT_EXCLUDE_INFO_FILTER,
                                              }
                                            : item,
                                        ),
                                      )
                                    }
                                  >
                                    {t("customGroups.sourceApplyExcludeDefault")}
                                  </button>
                                </div>
                                <input
                                  className="input mono"
                                  type="text"
                                  value={src.exclude_filter ?? ""}
                                  maxLength={512}
                                  placeholder={t("customGroups.sourceExcludePlaceholder")}
                                  onChange={(e) =>
                                    setGroupSources((p) =>
                                      p.map((item, i) =>
                                        i === idx
                                          ? { ...item, exclude_filter: e.target.value }
                                          : item,
                                      ),
                                    )
                                  }
                                />
                                {prev?.excludeError && (
                                  <span className="custom-group-source-error">
                                    {t("customGroups.sourceRegexErr", {
                                      error: prev.excludeError,
                                    })}
                                  </span>
                                )}
                              </div>
                            </div>
                            <div className="custom-group-preset-bar">
                              {REGION_FILTER_PRESETS.map((preset) => (
                                <button
                                  key={preset.id}
                                  type="button"
                                  className="custom-group-preset-chip"
                                  onClick={() =>
                                    setGroupSources((p) =>
                                      p.map((item, i) =>
                                        i === idx
                                          ? {
                                              ...item,
                                              include_filter: mergeIncludeFilterPreset(
                                                item.include_filter ?? "",
                                                preset.pattern,
                                              ),
                                            }
                                          : item,
                                      ),
                                    )
                                  }
                                >
                                  {t(preset.labelKey)}
                                </button>
                              ))}
                            </div>
                            {prev?.providerWarnings && prev.providerWarnings.length > 0 && (
                              <span className="custom-group-source-error">
                                {prev.providerWarnings.join("；")}
                              </span>
                            )}
                          </div>
                        );
                      })}

                      <div
                        className={`custom-group-preview-bar ${
                          sourcesPreview.hasErrors ||
                          (sourcesPreview.totalUniqueDynamic === 0 &&
                            sourcesPreview.totalProviderCount === 0) ||
                          sourcesPreview.truncated
                            ? "is-warn"
                            : ""
                        }`}
                      >
                        <div className="custom-group-preview-head">
                          <span>
                            {sourcesPreview.totalUniqueDynamic > 0
                              ? (() => {
                                  const detail = sourcesPreview.perSource
                                    .map(
                                      (s) =>
                                        `${s.sourceLabel}: ${
                                          s.providerCount > 0 && s.matchedCount > 0
                                            ? t("customGroups.sourceStaticAndProviderCount", {
                                                nodes: s.matchedCount,
                                                providers: s.providerCount,
                                              })
                                            : s.providerCount > 0
                                              ? t("customGroups.sourceProviderCount", {
                                                  count: s.providerCount,
                                                })
                                              : t("customGroups.sourceMatchedCount", {
                                                  count: s.matchedCount,
                                                })
                                        }`,
                                    )
                                    .join("、");
                                  return sourcesPreview.rawDynamicMatchCount >
                                    sourcesPreview.totalUniqueDynamic
                                    ? t("customGroups.sourcePreviewSummaryDedup", {
                                        raw: sourcesPreview.rawDynamicMatchCount,
                                        added: sourcesPreview.totalUniqueDynamic,
                                        detail,
                                      })
                                    : t("customGroups.sourcePreviewSummary", {
                                        total: sourcesPreview.totalUniqueDynamic,
                                        detail,
                                      });
                                })()
                              : sourcesPreview.rawDynamicMatchCount > 0
                                ? t("customGroups.sourcePreviewAllOverlap", {
                                    raw: sourcesPreview.rawDynamicMatchCount,
                                  })
                                : sourcesPreview.totalProviderCount > 0
                                  ? t("customGroups.sourcePreviewProvidersSummary", {
                                      count: sourcesPreview.totalProviderCount,
                                    })
                                  : t("customGroups.sourcePreviewSummaryEmpty")}
                            {sourcesPreview.totalUniqueDynamic > 0 &&
                            sourcesPreview.totalProviderCount > 0
                              ? ` · ${t("customGroups.sourcePreviewProvidersSummary", {
                                  count: sourcesPreview.totalProviderCount,
                                })}`
                              : ""}
                            {groupMembers.length > 0 && sourcesPreview.totalUniqueDynamic > 0
                              ? ` · ${t("customGroups.sourcePreviewCombined", {
                                  count: sourcesPreview.totalUniqueCombined,
                                })}`
                              : ""}
                          </span>
                          {(sourcesPreview.combinedDisplayNodes.length > 0 ||
                            sourcesPreview.totalProviderPreviewCount > 0) && (
                            <button
                              type="button"
                              className="custom-group-inline-link-btn"
                              onClick={() => setShowSourcePreviewNodes((v) => !v)}
                            >
                              {showSourcePreviewNodes
                                ? t("customGroups.sourcePreviewCollapse")
                                : t("customGroups.sourcePreviewToggle")}
                            </button>
                          )}
                        </div>
                        {sourcesPreview.membersTruncated && (
                          <span className="custom-group-source-error">
                            {t("customGroups.sourcePreviewTruncated")}
                          </span>
                        )}
                        {sourcesPreview.providersTruncated && (
                          <span className="custom-group-source-error">
                            {t("customGroups.sourcePreviewProvidersTruncated")}
                          </span>
                        )}
                        {showSourcePreviewNodes &&
                          (sourcesPreview.combinedDisplayNodes.length > 0 ||
                            sourcesPreview.totalProviderPreviewCount > 0) && (
                            <>
                              {sourcesPreview.combinedDisplayNodes.length > 0 && (
                                <div className="custom-group-preview-nodes">
                                  {sourcesPreview.combinedDisplayNodes.map((dn) => (
                                    <span
                                      key={dn}
                                      className="custom-group-preview-node-tag"
                                      title={dn}
                                    >
                                      {dn}
                                    </span>
                                  ))}
                                </div>
                              )}
                              {sourcesPreview.totalProviderPreviewCount > 0 && (
                                <div className="custom-group-preview-provider-section">
                                  <span className="custom-group-preview-provider-heading">
                                    {t("customGroups.sourcePreviewProviderNodesHeading", {
                                      count: sourcesPreview.totalProviderPreviewCount,
                                    })}
                                  </span>
                                  <div className="custom-group-preview-nodes">
                                    {sourcesPreview.perSource
                                      .flatMap((s) => s.providerPreviewNodes)
                                      .map((pn, pIdx) => (
                                        <span
                                          key={`${pn}-${pIdx}`}
                                          className="custom-group-preview-node-tag"
                                          title={pn}
                                        >
                                          {pn}
                                        </span>
                                      ))}
                                  </div>
                                </div>
                              )}
                            </>
                          )}
                      </div>
                    </div>
                  )}
                </div>

                <div className="field">
                  <div className="custom-group-section-head">
                    <div className="custom-group-section-title-group">
                      <label>{t("customGroups.manualMembersLabel")}</label>
                      <span className="custom-group-section-quota">
                        {batchSelectedMembers.length > 0
                          ? t("customGroups.membersRemainingHintWithPending", {
                              remaining: Math.max(
                                0,
                                MAX_CUSTOM_GROUP_MANUAL_MEMBERS -
                                  groupMembers.length -
                                  batchSelectedMembers.length,
                              ),
                              pending: batchSelectedMembers.length,
                              max: MAX_CUSTOM_GROUP_MANUAL_MEMBERS,
                            })
                          : t("customGroups.membersRemainingHint", {
                              remaining: remainingMemberSlots,
                              max: MAX_CUSTOM_GROUP_MANUAL_MEMBERS,
                            })}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="custom-group-inline-link-btn"
                      disabled={
                        remainingMemberSlots === 0 &&
                        !showBatchMembers &&
                        batchSelectedMembers.length === 0
                      }
                      onClick={() => setShowBatchMembers((v) => !v)}
                    >
                      {showBatchMembers
                        ? t("customGroups.batchAddClose")
                        : batchSelectedMembers.length > 0
                          ? t("customGroups.batchAddBtnWithCount", {
                              count: batchSelectedMembers.length,
                            })
                          : t("customGroups.batchAddBtn")}
                    </button>
                  </div>
                  <div className="custom-group-member-picker">
                    <CustomSelect<string>
                      fullWidth
                      searchable
                      searchPlaceholder={t("customGroups.memberSearchPlaceholder")}
                      emptySearchText={t("customGroups.memberSearchEmpty")}
                      value={pendingMember}
                      options={groupMemberOptions}
                      onChange={setPendingMember}
                    />
                    <Button
                      disabled={
                        !pendingMember ||
                        remainingMemberSlots === 0 ||
                        (!batchSelectedMembers.includes(pendingMember) &&
                          groupMembers.length + batchSelectedMembers.length >=
                            MAX_CUSTOM_GROUP_MANUAL_MEMBERS)
                      }
                      onClick={() => {
                        if (
                          !pendingMember ||
                          remainingMemberSlots === 0 ||
                          groupMembers.includes(pendingMember)
                        ) {
                          return;
                        }
                        if (
                          !batchSelectedMembers.includes(pendingMember) &&
                          groupMembers.length + batchSelectedMembers.length >=
                            MAX_CUSTOM_GROUP_MANUAL_MEMBERS
                        ) {
                          return;
                        }
                        setGroupMembers((prev) => [...prev, pendingMember]);
                        setBatchSelectedMembers((prev) =>
                          prev.filter((v) => v !== pendingMember),
                        );
                        setPendingMember("");
                      }}
                    >
                      <PlusIcon />
                      <span>{t("customGroups.addMemberBtn")}</span>
                    </Button>
                  </div>
                  {showBatchMembers && (
                    <div className="custom-group-batch-picker">
                      <input
                        className="input"
                        type="text"
                        value={batchMemberSearch}
                        onChange={(e) => setBatchMemberSearch(e.target.value)}
                        placeholder={t("customGroups.memberSearchPlaceholder")}
                      />
                      <div className="custom-group-check-grid">
                        {batchFilteredMemberOptions.map((opt) => {
                          const checked = batchSelectedMembers.includes(opt.value);
                          const checkboxDisabled = !checked && atMemberLimit;
                          return (
                            <label
                              key={opt.value}
                              className="custom-group-check-item"
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={checkboxDisabled}
                                onChange={(e) => {
                                  setBatchSelectedMembers((prev) =>
                                    e.target.checked
                                      ? prev.length < remainingMemberSlots
                                        ? [...prev, opt.value]
                                        : prev
                                      : prev.filter((v) => v !== opt.value),
                                  );
                                }}
                              />
                              <span title={opt.label}>{opt.label}</span>
                            </label>
                          );
                        })}
                      </div>
                      <div className="custom-group-form-actions">
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={
                            batchSelectedMembers.length === 0 ||
                            remainingMemberSlots === 0
                          }
                          onClick={() => {
                            const { next, overflow } = applyBatchAdditionsWithLimit(
                              groupMembers,
                              batchSelectedMembers,
                              MAX_CUSTOM_GROUP_MANUAL_MEMBERS,
                            );
                            setGroupMembers(next);
                            if (overflow.length > 0) {
                              setBatchSelectedMembers(overflow);
                              onError(
                                t("customGroups.batchMembersOverflowErr", {
                                  max: MAX_CUSTOM_GROUP_MANUAL_MEMBERS,
                                  count: overflow.length,
                                }),
                              );
                            } else {
                              setBatchSelectedMembers([]);
                              setBatchMemberSearch("");
                              setShowBatchMembers(false);
                            }
                          }}
                        >
                          {t("customGroups.batchAddApply", {
                            count: batchSelectedMembers.length,
                          })}
                        </Button>
                      </div>
                    </div>
                  )}
                  {groupMembers.length === 0 ? (
                    groupSources.length === 0 ? (
                      <div className="custom-group-empty-members">
                        {t("customGroups.emptyMembers")}
                      </div>
                    ) : null
                  ) : (
                    <div className="custom-group-member-list">
                      {groupMembers.map((member, idx) => (
                        <div key={member} className="custom-group-member-row">
                          <span className="custom-group-member-index">{idx + 1}</span>
                          <span className="custom-group-member-label">
                            {resolveDialerProxyLabel(member)}
                          </span>
                          <div className="custom-group-member-actions">
                            <button
                              type="button"
                              className="rule-icon-btn"
                              disabled={idx === 0}
                              title={t("customGroups.moveUp")}
                              aria-label={t("customGroups.moveUp")}
                              onClick={() => handleMoveGroupMember(idx, -1)}
                            >
                              <ArrowUpIcon width={14} height={14} />
                            </button>
                            <button
                              type="button"
                              className="rule-icon-btn"
                              disabled={idx === groupMembers.length - 1}
                              title={t("customGroups.moveDown")}
                              aria-label={t("customGroups.moveDown")}
                              onClick={() => handleMoveGroupMember(idx, 1)}
                            >
                              <ArrowDownIcon width={14} height={14} />
                            </button>
                            <button
                              type="button"
                              className="rule-icon-btn is-danger"
                              title={t("customGroups.removeMember")}
                              aria-label={t("customGroups.removeMember")}
                              onClick={() =>
                                setGroupMembers((prev) => prev.filter((_, i) => i !== idx))
                              }
                            >
                              <XIcon width={14} height={14} />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                {(groupType === "fallback" ||
                  groupType === "url_test" ||
                  groupType === "load_balance") && (
                  <div className="custom-group-form-grid">
                    <div className="field">
                      <label htmlFor="custom-group-interval">
                        {t("customGroups.intervalLabel")}
                      </label>
                      <input
                        id="custom-group-interval"
                        className="input mono"
                        type="number"
                        min={60}
                        max={3600}
                        value={groupInterval}
                        onChange={(e) => setGroupInterval(e.target.value)}
                      />
                      <span className="inline-hint">{t("customGroups.intervalDesc")}</span>
                    </div>
                    {groupType === "url_test" && (
                      <div className="field">
                        <label htmlFor="custom-group-tolerance">
                          {t("customGroups.toleranceLabel")}
                        </label>
                        <input
                          id="custom-group-tolerance"
                          className="input mono"
                          type="number"
                          min={0}
                          max={1000}
                          value={groupTolerance}
                          onChange={(e) => setGroupTolerance(e.target.value)}
                        />
                        <span className="inline-hint">{t("customGroups.toleranceDesc")}</span>
                      </div>
                    )}
                    {groupType === "load_balance" && (
                      <div className="field">
                        <label>{t("customGroups.strategyLabel")}</label>
                        <CustomSelect<LoadBalanceStrategy>
                          value={groupStrategy}
                          onChange={setGroupStrategy}
                          options={[
                            {
                              value: "consistent_hashing",
                              label: t("customGroups.strategyConsistentHashing"),
                            },
                            {
                              value: "round_robin",
                              label: t("customGroups.strategyRoundRobin"),
                            },
                            {
                              value: "sticky_sessions",
                              label: t("customGroups.strategyStickySessions"),
                            },
                          ]}
                        />
                        <span className="inline-hint">
                          {loadBalanceStrategyDesc(groupStrategy)}
                        </span>
                      </div>
                    )}
                  </div>
                )}
                <div className="custom-group-form-actions">
                  <Button
                    size="sm"
                    onClick={() => {
                      resetGroupForm();
                      setShowGroupForm(false);
                    }}
                  >
                    {t("customGroups.cancelBtn")}
                  </Button>
                  <Button
                    type="submit"
                    variant="primary"
                    size="sm"
                    disabled={savingGroup || serviceOffline}
                  >
                    {t("customGroups.saveBtn")}
                  </Button>
                </div>
              </form>
            )}
            {customProxyGroups.length === 0 ? (
              <EmptyState
                title={t("customGroups.emptyTitle")}
                description={t("customGroups.emptyDesc")}
              />
            ) : (
              customProxyGroups.map((g) => {
                const rt = customGroupStatusById.get(g.id.toLowerCase());
                const live = liveGroupByName.get(g.name);
                const isPriv = privilegedCustomGroupIds.has(g.id.toLowerCase());
                const mutateUac = adminUac && isPriv;
                const mutateLocked =
                  serviceOffline ||
                  (isPriv
                    ? mutateUac
                      ? relaunchingAdmin
                      : adminUnavailable
                    : false);
                const mutateTip =
                  adminLocked && isPriv ? t("customGroups.privilegedTip") : undefined;
                const modeLabel =
                  g.group_type === "fallback"
                    ? t("customGroups.typeFallback")
                    : g.group_type === "url_test"
                      ? t("customGroups.typeUrlTest")
                      : g.group_type === "load_balance"
                        ? t("customGroups.typeLoadBalance")
                        : t("customGroups.typeSelect");
                const degradedTips: string[] = [];
                if (rt?.state === "degraded" && rt.missing_members.length > 0) {
                  degradedTips.push(
                    t("customGroups.degradedTip", {
                      members: rt.missing_members
                        .map((m) => resolveDialerProxyLabel(m))
                        .join(", "),
                    }),
                  );
                }
                if (rt?.source_warnings && rt.source_warnings.length > 0) {
                  degradedTips.push(
                    t("customGroups.sourceWarningsTip", {
                      warnings: rt.source_warnings.join("；"),
                    }),
                  );
                }
                const degradedTip =
                  degradedTips.length > 0 ? degradedTips.join(" | ") : undefined;
                const sourceCount = g.sources?.length ?? 0;
                const expandedCount = rt?.expanded_member_count;
                const expandedProvCount = rt?.expanded_provider_count ?? 0;
                const effectiveMemberCount =
                  typeof expandedCount === "number" ? expandedCount : g.members.length;
                const expandedSummary =
                  expandedProvCount > 0 && effectiveMemberCount > 0
                    ? t("customGroups.expandedNodeAndProviderCount", {
                        nodes: effectiveMemberCount,
                        providers: expandedProvCount,
                      })
                    : expandedProvCount > 0
                      ? t("customGroups.expandedProviderCount", {
                          count: expandedProvCount,
                        })
                      : t("customGroups.expandedCount", {
                          count: effectiveMemberCount > 0 ? effectiveMemberCount : g.members.length,
                        });
                const iconTone =
                  rt?.state === "broken"
                    ? "danger"
                    : rt?.state === "degraded"
                      ? "warn"
                      : mihomoRunning
                        ? "accent"
                        : "neutral";
                return (
                  <SettingRow
                    key={g.id}
                    icon={<LayersIcon />}
                    iconTone={iconTone}
                    title={
                      <>
                        <span>{g.name}</span>
                        <Badge tone="info">{modeLabel}</Badge>
                        {rt?.state === "degraded" && (
                          <span title={degradedTip}>
                            <Badge tone="warn">{t("customGroups.degradedBadge")}</Badge>
                          </span>
                        )}
                        {rt?.state === "broken" && (
                          <span title={rt.reason ?? undefined}>
                            <Badge tone="danger">{t("customGroups.brokenBadge")}</Badge>
                          </span>
                        )}
                        {isPriv && (
                          <span title={t("customGroups.privilegedTip")}>
                            <Badge tone="warn">{t("customGroups.privilegedBadge")}</Badge>
                          </span>
                        )}
                      </>
                    }
                    description={
                      <span>
                        {sourceCount > 0
                          ? `${t("customGroups.sourceCount", { count: sourceCount })} · ${expandedSummary}`
                          : t("customGroups.memberCount", { count: g.members.length })}
                        {live?.now
                          ? ` · ${t("customGroups.activeNow", {
                              name: resolveDialerProxyLabel(live.now),
                            })}`
                          : ""}
                        {g.group_type !== "select"
                          ? ` · ${g.interval_secs ?? 300}s`
                          : ""}
                        {g.group_type === "url_test"
                          ? ` / ${g.tolerance_ms ?? 50}ms`
                          : ""}
                        {g.group_type === "load_balance"
                          ? ` / ${loadBalanceStrategyLabel(g.strategy)}`
                          : ""}
                        {rt?.source_warnings && rt.source_warnings.length > 0 && (
                          <span className="custom-group-card-warnings">
                            {rt.source_warnings.join("；")}
                          </span>
                        )}
                      </span>
                    }
                    control={
                      <>
                        {mihomoRunning && (
                          <Button
                            size="sm"
                            variant="ghost"
                            title={t("customGroups.openLiveBtn")}
                            onClick={() => onSubTabChange("mihomo")}
                          >
                            <ExternalLinkIcon width={14} height={14} />
                            <span>{t("customGroups.openLiveBtn")}</span>
                          </Button>
                        )}
                        <Button
                          variant="ghost"
                          size="sm"
                          iconOnly
                          className="rule-icon-btn"
                          disabled={mutateLocked}
                          uacLocked={mutateUac}
                          onUacElevate={onRelaunchAsAdmin}
                          title={mutateTip ?? t("customGroups.editBtn")}
                          aria-label={t("customGroups.editBtn")}
                          onClick={() => handleEditGroup(g)}
                        >
                          <EditIcon width={15} height={15} />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          iconOnly
                          className="rule-icon-btn is-danger"
                          disabled={mutateLocked}
                          uacLocked={mutateUac}
                          onUacElevate={onRelaunchAsAdmin}
                          title={mutateTip ?? t("customGroups.deleteBtn")}
                          aria-label={t("customGroups.deleteBtn")}
                          onClick={async () => {
                            onError(null);
                            try {
                              await api.deleteCustomProxyGroup(g.id);
                              onProxyMutated?.();
                              if (editingGroup && groupId === g.id) {
                                resetGroupForm();
                                setShowGroupForm(false);
                              }
                              await onRefreshStatus(true);
                              if (status?.mihomo?.running) {
                                await onRefreshMihomoProxies(true);
                              }
                            } catch (err) {
                              onError(String(err));
                            }
                          }}
                        >
                          <TrashIcon width={15} height={15} />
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
  );
}
