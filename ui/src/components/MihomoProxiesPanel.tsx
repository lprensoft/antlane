import {
  useEffect,
  useMemo,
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
  formatPresetConflictError,
  isPresetChangedConflict,
} from "../presetConflict";
import {
  customProxyMihomoName,
  isCrossProfileMihomoName,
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
  loading: boolean;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated?: boolean | null;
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
  loading,
  serviceOffline,
  adminUnavailable,
  isElevated,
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

  const customProxyByMihomoName = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of customProxies ?? []) {
      map.set(customProxyMihomoName(p.id), p);
    }
    return map;
  }, [customProxies]);

  const resolveDisplayNodeName = (memberName: string): string =>
    customProxyByMihomoName.get(memberName)?.name ?? memberName;

  const clearCachedDelays = () => {
    setLocalDelays({});
    setTimedOutNodes({});
  };

  useEffect(() => {
    clearCachedDelays();
  }, [mihomoStatus?.active_profile_id, mihomoStatus?.config.unified_delay]);

  const visibleGroups = useMemo(() => {
    if (!snapshot) return [];
    const q = search.trim().toLowerCase();
    return snapshot.groups
      .filter((g) => !g.hidden)
      .filter((g) => {
        if (!q) return true;
        if (g.name.toLowerCase().includes(q)) return true;
        return g.all.some((n) => {
          if (n.toLowerCase().includes(q)) return true;
          const custom = customProxyByMihomoName.get(n);
          return Boolean(custom && custom.name.toLowerCase().includes(q));
        });
      });
  }, [snapshot, search, customProxyByMihomoName]);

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
    const baseMembers = group.all.filter((m) => !isCrossProfileMihomoName(m));
    const members = q && !group.name.toLowerCase().includes(q)
      ? baseMembers.filter((m) => {
          if (m.toLowerCase().includes(q)) return true;
          const custom = customProxyByMihomoName.get(m);
          return Boolean(custom && custom.name.toLowerCase().includes(q));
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
    onError(null);
    setTestingNodes((prev) => ({ ...prev, [nodeName]: true }));
    setTimedOutNodes((prev) => ({ ...prev, [nodeName]: false }));
    try {
      const res = await api.testMihomoProxyDelay(nodeName);
      if (res.delay_ms != null && res.delay_ms > 0) {
        setLocalDelays((prev) => ({ ...prev, [nodeName]: res.delay_ms ?? null }));
      } else {
        setLocalDelays((prev) => ({ ...prev, [nodeName]: null }));
        setTimedOutNodes((prev) => ({ ...prev, [nodeName]: true }));
      }
    } catch (err) {
      onError(String(err));
    } finally {
      setTestingNodes((prev) => ({ ...prev, [nodeName]: false }));
    }
  };

  const handleTestGroup = async (group: MihomoProxyGroup) => {
    if (testingGroups[group.name]) return;
    onError(null);
    setTestingGroups((prev) => ({ ...prev, [group.name]: true }));
    try {
      const delays = await api.testMihomoGroupDelay(group.name);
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
      onError(String(err));
    } finally {
      setTestingGroups((prev) => ({ ...prev, [group.name]: false }));
    }
  };

  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);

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
                disabled={adminUnavailable}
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
                    <Badge tone="neutral" mono>
                      {group.group_type}
                    </Badge>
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
