import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type SetStateAction,
} from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  areAllGroupsCollapsed,
  isProxyGroupCollapsed,
  setAllGroupsCollapsed,
  toggleSingleGroupCollapse,
} from "../proxyGroupCollapse";
import {
  buildActiveCustomGroupMap,
  shouldShowLoadBalanceStrategyBadge,
} from "../customProxyGroupHelpers";
import {
  formatPresetConflictError,
  isPresetChangedConflict,
} from "../presetConflict";
import {
  customProxyMihomoName,
  formatCrossProfileTargetDisplay,
  isCrossProfileMihomoName,
  parseCrossProfileNodeMihomoName,
  parseCrossProfileProviderNodeMihomoName,
  type CustomProxyGroupConfig,
  type LoadBalanceStrategy,
  type MihomoConfig,
  type MihomoMode,
  type MihomoProxiesSnapshot,
  type MihomoProxyGroup,
  type MihomoStatus,
  type PresetConcurrencyToken,
  type ProxyServerConfig,
} from "../types";
import {
  CheckCircleIcon,
  ChevronDownIcon,
  ChevronsDownUpIcon,
  ChevronsUpDownIcon,
  RefreshIcon,
  ZapIcon,
} from "./Icons";
import {
  Badge,
  Button,
  CustomSelect,
  EmptyState,
  SearchInput,
  SegmentedControl,
} from "./ui";

interface MihomoProxiesPanelProps {
  mihomoStatus?: MihomoStatus;
  presetToken?: PresetConcurrencyToken;
  snapshot: MihomoProxiesSnapshot | null;
  customProxies?: ProxyServerConfig[];
  customProxyGroups?: CustomProxyGroupConfig[];
  profiles?: Array<{ id: string; name: string }>;
  loading: boolean;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated?: boolean | null;
  relaunchingAdmin?: boolean;
  onRelaunchAsAdmin?: () => void;
  defaultCollapsed: boolean;
  collapseOverrides: Record<string, boolean>;
  onChangeCollapseOverrides: Dispatch<SetStateAction<Record<string, boolean>>>;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshSnapshot: () => Promise<void>;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onEnableMihomo: (patch: Partial<MihomoConfig>) => Promise<void>;
  onSetMode: (mode: MihomoMode) => Promise<void>;
  onGoProfiles: () => void;
  onError: (msg: string | null) => void;
}

type NodeSortMode = "default" | "delay" | "name";

const SELECTABLE_GROUP_TYPES = new Set(["selector", "select"]);
const BUILTIN_VIRTUAL_TYPES = new Set([
  "direct",
  "reject",
  "rejectdrop",
  "pass",
  "compatible",
]);
const BUILTIN_VIRTUAL_NAMES = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "PASS",
  "COMPATIBLE",
]);

function isBuiltinVirtualNode(name: string, proxyType?: string): boolean {
  if (BUILTIN_VIRTUAL_NAMES.has(name.toUpperCase())) return true;
  return proxyType ? BUILTIN_VIRTUAL_TYPES.has(proxyType.toLowerCase()) : false;
}

function isGroupSelectable(groupType: string): boolean {
  return SELECTABLE_GROUP_TYPES.has(groupType.toLowerCase());
}

function delayToneClass(delayMs: number | null | undefined, timedOut?: boolean): string {
  if (timedOut) return "is-timeout";
  if (delayMs == null || delayMs <= 0) return "is-untested";
  if (delayMs <= 150) return "is-fast";
  if (delayMs <= 400) return "is-medium";
  return "is-slow";
}

export function MihomoProxiesPanel({
  mihomoStatus,
  presetToken,
  snapshot,
  customProxies,
  customProxyGroups,
  profiles,
  loading,
  serviceOffline,
  adminUnavailable,
  isElevated,
  relaunchingAdmin = false,
  onRelaunchAsAdmin,
  defaultCollapsed,
  collapseOverrides,
  onChangeCollapseOverrides,
  t,
  onRefreshSnapshot,
  onRefreshStatus,
  onEnableMihomo,
  onSetMode,
  onGoProfiles,
  onError,
}: MihomoProxiesPanelProps) {
  const [search, setSearch] = useState("");
  const [sortMode, setSortMode] = useState<NodeSortMode>("default");
  const [testingGroups, setTestingGroups] = useState<Record<string, boolean>>({});
  const [testingNodes, setTestingNodes] = useState<Record<string, boolean>>({});
  const [localDelays, setLocalDelays] = useState<Record<string, number | null>>({});
  const [timedOutNodes, setTimedOutNodes] = useState<Record<string, boolean>>({});
  const [switchingKey, setSwitchingKey] = useState<string | null>(null);
  const delayEpochRef = useRef(0);

  const customProxyByMihomoName = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of customProxies ?? []) {
      map.set(customProxyMihomoName(p.id), p);
    }
    return map;
  }, [customProxies]);

  const customGroupByName = useMemo(
    () =>
      buildActiveCustomGroupMap(
        customProxyGroups,
        mihomoStatus?.custom_proxy_group_statuses,
      ),
    [customProxyGroups, mihomoStatus?.custom_proxy_group_statuses],
  );

  const customGroupNameSet = useMemo(
    () => new Set(customGroupByName.keys()),
    [customGroupByName],
  );

  const formatLoadBalanceStrategy = (
    strategy: LoadBalanceStrategy | null | undefined,
  ): string => {
    switch (strategy ?? "consistent_hashing") {
      case "round_robin":
        return t("customGroups.strategyRoundRobin");
      case "sticky_sessions":
        return t("customGroups.strategyStickySessions");
      default:
        return t("customGroups.strategyConsistentHashing");
    }
  };

  const resolveDisplayNodeName = (memberName: string): string => {
    const custom = customProxyByMihomoName.get(memberName);
    if (custom) return custom.name;
    if (
      parseCrossProfileNodeMihomoName(memberName) ||
      parseCrossProfileProviderNodeMihomoName(memberName)
    ) {
      return formatCrossProfileTargetDisplay(memberName, profiles) ?? memberName;
    }
    return memberName;
  };

  const clearCachedDelays = () => {
    setLocalDelays({});
    setTimedOutNodes({});
  };

  useEffect(() => {
    delayEpochRef.current += 1;
    clearCachedDelays();
  }, [
    mihomoStatus?.active_profile_id,
    mihomoStatus?.config.unified_delay,
    mihomoStatus?.config.delay_test_url,
  ]);

  const visibleGroups = useMemo(() => {
    if (!snapshot) return [];
    const q = search.trim().toLowerCase();
    return snapshot.groups
      .filter((g) => !g.hidden)
      .filter((g) => {
        if (!q) return true;
        if (g.name.toLowerCase().includes(q)) return true;
        const allowCrossProfile = customGroupNameSet.has(g.name);
        return g.all.some((n) => {
          if (!allowCrossProfile && isCrossProfileMihomoName(n)) return false;
          if (n.toLowerCase().includes(q)) return true;
          return resolveDisplayNodeName(n).toLowerCase().includes(q);
        });
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [snapshot, search, customProxyByMihomoName, customGroupNameSet, profiles]);

  const visibleGroupNames = useMemo(
    () => visibleGroups.map((g) => g.name),
    [visibleGroups],
  );

  const resolveDelay = (name: string): number | null => {
    if (Object.prototype.hasOwnProperty.call(localDelays, name)) {
      return localDelays[name];
    }
    return snapshot?.nodes[name]?.delay_ms ?? null;
  };

  const sortMembers = (group: MihomoProxyGroup): string[] => {
    const q = search.trim().toLowerCase();
    const isCustomGroup = customGroupNameSet.has(group.name);
    const baseMembers = isCustomGroup
      ? [...group.all]
      : group.all.filter((m) => !isCrossProfileMihomoName(m));
    const members = q && !group.name.toLowerCase().includes(q)
      ? baseMembers.filter((m) => {
          if (m.toLowerCase().includes(q)) return true;
          return resolveDisplayNodeName(m).toLowerCase().includes(q);
        })
      : baseMembers;

    if (sortMode === "name") {
      members.sort((a, b) =>
        resolveDisplayNodeName(a).localeCompare(resolveDisplayNodeName(b)),
      );
    } else if (sortMode === "delay") {
      members.sort((a, b) => {
        const da = resolveDelay(a) ?? Number.MAX_SAFE_INTEGER;
        const db = resolveDelay(b) ?? Number.MAX_SAFE_INTEGER;
        return da - db;
      });
    }
    return members;
  };

  const handleSelectNode = async (groupName: string, nodeName: string) => {
    if (switchingKey || loading || !snapshot) return;
    onError(null);
    setSwitchingKey(`${groupName}::${nodeName}`);
    try {
      await api.selectMihomoProxy(groupName, nodeName, presetToken);
      await Promise.all([onRefreshSnapshot(), onRefreshStatus(true)]);
    } catch (err) {
      if (isPresetChangedConflict(err)) {
        onError(formatPresetConflictError(err, t));
        await Promise.all([onRefreshStatus(true), onRefreshSnapshot()]);
      } else {
        onError(String(err));
      }
    } finally {
      setSwitchingKey(null);
    }
  };

  const handleTestNode = async (nodeName: string) => {
    if (testingNodes[nodeName]) return;
    const reqEpoch = delayEpochRef.current;
    onError(null);
    setTestingNodes((prev) => ({ ...prev, [nodeName]: true }));
    setTimedOutNodes((prev) => ({ ...prev, [nodeName]: false }));
    try {
      const res = await api.testMihomoProxyDelay(nodeName);
      if (delayEpochRef.current !== reqEpoch) return;
      if (res.delay_ms != null && res.delay_ms > 0) {
        setLocalDelays((prev) => ({ ...prev, [nodeName]: res.delay_ms ?? null }));
      } else {
        setLocalDelays((prev) => ({ ...prev, [nodeName]: null }));
        setTimedOutNodes((prev) => ({ ...prev, [nodeName]: true }));
      }
    } catch (err) {
      if (delayEpochRef.current !== reqEpoch) return;
      onError(String(err));
    } finally {
      setTestingNodes((prev) => ({ ...prev, [nodeName]: false }));
    }
  };

  const handleTestGroup = async (group: MihomoProxyGroup) => {
    if (testingGroups[group.name]) return;
    const reqEpoch = delayEpochRef.current;
    onError(null);
    setTestingGroups((prev) => ({ ...prev, [group.name]: true }));
    try {
      const delays = await api.testMihomoGroupDelay(group.name);
      if (delayEpochRef.current !== reqEpoch) return;
      setLocalDelays((prev) => {
        const next = { ...prev };
        for (const member of group.all) {
          const info = snapshot?.nodes[member];
          if (isBuiltinVirtualNode(member, info?.proxy_type)) continue;
          const val = delays[member];
          next[member] = val && val > 0 ? val : null;
        }
        return next;
      });
      setTimedOutNodes((prev) => {
        const next = { ...prev };
        for (const member of group.all) {
          const info = snapshot?.nodes[member];
          if (isBuiltinVirtualNode(member, info?.proxy_type)) continue;
          const val = delays[member];
          next[member] = !(val && val > 0);
        }
        return next;
      });
      await onRefreshSnapshot();
    } catch (err) {
      if (delayEpochRef.current !== reqEpoch) return;
      onError(String(err));
    } finally {
      setTestingGroups((prev) => ({ ...prev, [group.name]: false }));
    }
  };

  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const enableCoreUac = adminLocked && !serviceOffline && Boolean(onRelaunchAsAdmin);

  if (serviceOffline || !mihomoStatus?.running) {
    return (
      <EmptyState
        card
        title={t("mihomoProxies.disabledTitle")}
        description={t("mihomoProxies.disabledDesc")}
        actions={
          <>
            {!serviceOffline && !mihomoStatus?.enabled && (
              <Button
                variant="primary"
                disabled={
                  enableCoreUac ? relaunchingAdmin : adminUnavailable
                }
                uacLocked={enableCoreUac}
                onUacElevate={onRelaunchAsAdmin}
                title={getAdminRequiredTooltip(t, adminLocked)}
                onClick={() => void onEnableMihomo({ enabled: true })}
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
    );
  }

  const currentMode = snapshot?.mode ?? mihomoStatus.config.mode;
  const searchActive = search.trim().length > 0;
  const allGroupsCollapsed = areAllGroupsCollapsed(
    visibleGroupNames,
    defaultCollapsed,
    collapseOverrides,
  );

  return (
    <>
      <div className="mihomo-proxies-toolbar">
        <SegmentedControl<MihomoMode>
          size="sm"
          tone="accent"
          value={currentMode}
          ariaLabel={t("settings.mihomoModeAria")}
          onChange={(m) => void onSetMode(m)}
          options={[
            { value: "rule", label: t("mihomo.modeRuleShort") },
            { value: "global", label: t("mihomo.modeGlobalShort") },
            { value: "direct", label: t("mihomo.modeDirectShort") },
          ]}
        />

        <div className="mihomo-proxies-filters">
          <SearchInput
            size="sm"
            className="mihomo-search-box"
            value={search}
            onChange={setSearch}
            placeholder={t("mihomoProxies.searchPlaceholder")}
          />

          <CustomSelect<NodeSortMode>
            size="sm"
            className="mihomo-sort-select"
            value={sortMode}
            onChange={setSortMode}
            options={[
              { value: "default", label: t("mihomoProxies.sortDefault") },
              { value: "delay", label: t("mihomoProxies.sortDelay") },
              { value: "name", label: t("mihomoProxies.sortName") },
            ]}
          />

          <Button
            size="sm"
            iconOnly
            disabled={visibleGroups.length === 0 || searchActive}
            title={
              allGroupsCollapsed
                ? t("mihomoProxies.expandAllBtn")
                : t("mihomoProxies.collapseAllBtn")
            }
            aria-label={
              allGroupsCollapsed
                ? t("mihomoProxies.expandAllBtn")
                : t("mihomoProxies.collapseAllBtn")
            }
            onClick={() =>
              onChangeCollapseOverrides((prev) =>
                setAllGroupsCollapsed(
                  prev,
                  visibleGroupNames,
                  !allGroupsCollapsed,
                  defaultCollapsed,
                ),
              )
            }
          >
            {allGroupsCollapsed ? <ChevronsUpDownIcon /> : <ChevronsDownUpIcon />}
          </Button>

          <Button
            size="sm"
            disabled={loading}
            onClick={() => {
              onError(null);
              clearCachedDelays();
              void onRefreshSnapshot();
            }}
          >
            <RefreshIcon />
            <span>{t("mihomoProxies.refreshBtn")}</span>
          </Button>
        </div>
      </div>

      {loading && !snapshot ? (
        <EmptyState
          card
          icon={<RefreshIcon className="spin" />}
          title={t("mihomoProxies.loadingTitle")}
          description={t("mihomoProxies.loadingDesc")}
        />
      ) : visibleGroups.length === 0 ? (
        <EmptyState
          card
          title={t("mihomoProxies.emptyTitle")}
          description={t("mihomoProxies.emptyDesc")}
          actions={
            <Button variant="primary" onClick={onGoProfiles}>
              {t("mihomoProxies.goProfilesBtn")}
            </Button>
          }
        />
      ) : (
        <div className="proxy-groups-stack">
          {visibleGroups.map((group) => {
            const isCollapsed = isProxyGroupCollapsed(
              group.name,
              defaultCollapsed,
              collapseOverrides,
              search,
            );
            const isTestingGroup = Boolean(testingGroups[group.name]);
            const selectable = isGroupSelectable(group.group_type);
            const members = sortMembers(group);

            return (
              <div key={group.name} className="proxy-group-card">
                <div
                  className={`proxy-group-header ${
                    searchActive ? "is-search-locked" : ""
                  }`}
                  onClick={() => {
                    if (searchActive) return;
                    onChangeCollapseOverrides((prev) =>
                      toggleSingleGroupCollapse(
                        prev,
                        group.name,
                        defaultCollapsed,
                      ),
                    );
                  }}
                >
                  <div className="proxy-group-title-left">
                    <span
                      className={`proxy-group-chevron ${
                        isCollapsed ? "is-collapsed" : ""
                      }`}
                    >
                      <ChevronDownIcon width={15} height={15} />
                    </span>
                    <span className="proxy-group-name">{group.name}</span>
                    {customGroupNameSet.has(group.name) && (
                      <Badge tone="info">{t("mihomoProxies.customGroupBadge")}</Badge>
                    )}
                    <Badge tone="neutral" mono>
                      {group.group_type}
                    </Badge>
                    {shouldShowLoadBalanceStrategyBadge(
                      group.group_type,
                      customGroupByName.get(group.name),
                    ) && (
                      <Badge tone="neutral">
                        {formatLoadBalanceStrategy(
                          customGroupByName.get(group.name)?.strategy,
                        )}
                      </Badge>
                    )}
                    <span className="proxy-group-count">
                      {t("mihomoProxies.nodeCount", { count: members.length })}
                    </span>
                    {group.now && (
                      <Badge tone="accent" className="proxy-group-now">
                        {resolveDisplayNodeName(group.now)}
                      </Badge>
                    )}
                  </div>

                  <div
                    className="proxy-group-actions"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <Button
                      size="sm"
                      disabled={isTestingGroup}
                      onClick={() => void handleTestGroup(group)}
                    >
                      <ZapIcon width={13} height={13} />
                      <span>
                        {isTestingGroup
                          ? t("mihomoProxies.testingBtn")
                          : t("mihomoProxies.testGroupBtn")}
                      </span>
                    </Button>
                  </div>
                </div>

                {!isCollapsed && (
                  <div className="proxy-nodes-grid">
                    {members.map((memberName) => {
                      const info = snapshot?.nodes[memberName];
                      const displayName = resolveDisplayNodeName(memberName);
                      const isVirtual = isBuiltinVirtualNode(
                        memberName,
                        info?.proxy_type,
                      );
                      const isSelected = group.now === memberName;
                      const isTestingNode = Boolean(testingNodes[memberName]);
                      const delay = resolveDelay(memberName);
                      const isTimeout = !isVirtual && Boolean(timedOutNodes[memberName]);
                      const tone = delayToneClass(delay, isTimeout);

                      const canSelect = selectable && !loading;

                      return (
                        <div
                          key={`${group.name}:${memberName}`}
                          className={`proxy-node-card ${
                            isSelected ? "is-selected" : ""
                          } ${canSelect ? "is-selectable" : ""}`}
                          onClick={() => {
                            if (canSelect) {
                              void handleSelectNode(group.name, memberName);
                            }
                          }}
                        >
                          <div className="proxy-node-top">
                            <span className="proxy-node-name" title={displayName}>
                              {displayName}
                            </span>
                            {isSelected && (
                              <span className="proxy-node-check">
                                <CheckCircleIcon width={14} height={14} />
                              </span>
                            )}
                          </div>
                          <div className="proxy-node-bottom">
                            <div className="proxy-node-tags">
                              <span className="proxy-node-proto mono">
                                {info?.proxy_type ?? "Proxy"}
                              </span>
                              {info?.udp && !isVirtual && (
                                <>
                                  <span className="proxy-node-tag-sep" aria-hidden="true">·</span>
                                  <span className="proxy-node-udp mono">UDP</span>
                                </>
                              )}
                            </div>
                            {!isVirtual && (() => {
                              const showNumericDelay =
                                isTestingNode || (!isTimeout && Boolean(delay && delay > 0));
                              return (
                                <button
                                  type="button"
                                  className={`proxy-node-delay ${showNumericDelay ? "mono " : ""}${tone}`.trim()}
                                  disabled={isTestingNode}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleTestNode(memberName);
                                  }}
                                >
                                  {isTestingNode
                                    ? "..."
                                    : isTimeout
                                      ? t("mihomoProxies.timeoutLabel")
                                      : delay && delay > 0
                                        ? `${delay} ms`
                                        : t("mihomoProxies.untestedLabel")}
                                </button>
                              );
                            })()}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
