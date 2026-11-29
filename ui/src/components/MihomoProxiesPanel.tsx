import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import type {
  MihomoConfig,
  MihomoMode,
  MihomoProxiesSnapshot,
  MihomoProxyGroup,
  MihomoStatus,
} from "../types";
import { CustomSelect } from "./Controls";
import {
  CheckCircleIcon,
  ChevronDownIcon,
  RefreshIcon,
  SearchIcon,
  ZapIcon,
} from "./Icons";

interface MihomoProxiesPanelProps {
  mihomoStatus?: MihomoStatus;
  snapshot: MihomoProxiesSnapshot | null;
  loading: boolean;
  serviceOffline: boolean;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshSnapshot: () => Promise<void>;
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
  snapshot,
  loading,
  serviceOffline,
  t,
  onRefreshSnapshot,
  onEnableMihomo,
  onSetMode,
  onGoProfiles,
  onError,
}: MihomoProxiesPanelProps) {
  const [search, setSearch] = useState("");
  const [sortMode, setSortMode] = useState<NodeSortMode>("default");
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [testingGroups, setTestingGroups] = useState<Record<string, boolean>>({});
  const [testingNodes, setTestingNodes] = useState<Record<string, boolean>>({});
  const [localDelays, setLocalDelays] = useState<Record<string, number | null>>({});
  const [timedOutNodes, setTimedOutNodes] = useState<Record<string, boolean>>({});
  const [switchingKey, setSwitchingKey] = useState<string | null>(null);

  const clearCachedDelays = () => {
    setLocalDelays({});
    setTimedOutNodes({});
  };

  useEffect(() => {
    clearCachedDelays();
  }, [mihomoStatus?.active_profile_id]);

  const visibleGroups = useMemo(() => {
    if (!snapshot) return [];
    const q = search.trim().toLowerCase();
    return snapshot.groups
      .filter((g) => !g.hidden)
      .filter((g) => {
        if (!q) return true;
        if (g.name.toLowerCase().includes(q)) return true;
        return g.all.some((n) => n.toLowerCase().includes(q));
      });
  }, [snapshot, search]);

  const resolveDelay = (name: string): number | null => {
    if (Object.prototype.hasOwnProperty.call(localDelays, name)) {
      return localDelays[name];
    }
    return snapshot?.nodes[name]?.delay_ms ?? null;
  };

  const sortMembers = (group: MihomoProxyGroup): string[] => {
    const q = search.trim().toLowerCase();
    const members = q && !group.name.toLowerCase().includes(q)
      ? group.all.filter((m) => m.toLowerCase().includes(q))
      : [...group.all];

    if (sortMode === "name") {
      members.sort((a, b) => a.localeCompare(b));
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
    if (switchingKey) return;
    onError(null);
    setSwitchingKey(`${groupName}::${nodeName}`);
    try {
      await api.selectMihomoProxy(groupName, nodeName);
      await onRefreshSnapshot();
    } catch (err) {
      onError(String(err));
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

  if (serviceOffline || !mihomoStatus?.running) {
    return (
      <div className="empty-card">
        <div className="empty-state-title">{t("mihomoProxies.disabledTitle")}</div>
        <div className="empty-state-desc">{t("mihomoProxies.disabledDesc")}</div>
        <div className="empty-state-actions">
          {!serviceOffline && !mihomoStatus?.enabled && (
            <button
              type="button"
              className="btn is-primary"
              onClick={() => void onEnableMihomo({ enabled: true })}
            >
              {t("mihomoProxies.enableCoreBtn")}
            </button>
          )}
          <button type="button" className="btn" onClick={onGoProfiles}>
            {t("mihomoProxies.goProfilesBtn")}
          </button>
        </div>
      </div>
    );
  }

  const currentMode = snapshot?.mode ?? mihomoStatus.config.mode;

  return (
    <>
      <div className="mihomo-proxies-toolbar">
        <div className="dash-seg-group">
          {(["rule", "global", "direct"] as MihomoMode[]).map((m) => (
            <button
              key={m}
              type="button"
              className={`dash-seg-btn ${currentMode === m ? "active" : ""}`}
              onClick={() => void onSetMode(m)}
            >
              {m === "rule"
                ? t("mihomo.modeRuleShort")
                : m === "global"
                  ? t("mihomo.modeGlobalShort")
                  : t("mihomo.modeDirectShort")}
            </button>
          ))}
        </div>

        <div className="mihomo-proxies-filters">
          <div className="search-box mihomo-search-box">
            <span className="search-box-icon">
              <SearchIcon />
            </span>
            <input
              className="search-input"
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("mihomoProxies.searchPlaceholder")}
            />
          </div>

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

          <button
            type="button"
            className="btn is-sm"
            disabled={loading}
            onClick={() => {
              clearCachedDelays();
              void onRefreshSnapshot();
            }}
          >
            <RefreshIcon />
            <span>{t("mihomoProxies.refreshBtn")}</span>
          </button>
        </div>
      </div>

      {visibleGroups.length === 0 ? (
        <div className="empty-card">
          <div className="empty-state-title">{t("mihomoProxies.emptyTitle")}</div>
          <div className="empty-state-desc">{t("mihomoProxies.emptyDesc")}</div>
          <div className="empty-state-actions">
            <button type="button" className="btn is-primary" onClick={onGoProfiles}>
              {t("mihomoProxies.goProfilesBtn")}
            </button>
          </div>
        </div>
      ) : (
        <div className="proxy-groups-stack">
          {visibleGroups.map((group) => {
            const isCollapsed = Boolean(collapsedGroups[group.name]);
            const isTestingGroup = Boolean(testingGroups[group.name]);
            const selectable = isGroupSelectable(group.group_type);
            const members = sortMembers(group);

            return (
              <div key={group.name} className="proxy-group-card">
                <div
                  className="proxy-group-header"
                  onClick={() =>
                    setCollapsedGroups((prev) => ({
                      ...prev,
                      [group.name]: !prev[group.name],
                    }))
                  }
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
                    <span className="badge neutral mono">{group.group_type}</span>
                    <span className="proxy-group-count">
                      {t("mihomoProxies.nodeCount", { count: members.length })}
                    </span>
                    {group.now && (
                      <span className="badge ok proxy-group-now">{group.now}</span>
                    )}
                  </div>

                  <div
                    className="proxy-group-actions"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      className="btn is-sm"
                      disabled={isTestingGroup}
                      onClick={() => void handleTestGroup(group)}
                    >
                      <ZapIcon width={13} height={13} />
                      <span>
                        {isTestingGroup
                          ? t("mihomoProxies.testingBtn")
                          : t("mihomoProxies.testGroupBtn")}
                      </span>
                    </button>
                  </div>
                </div>

                {!isCollapsed && (
                  <div className="proxy-nodes-grid">
                    {members.map((memberName) => {
                      const info = snapshot?.nodes[memberName];
                      const isVirtual = isBuiltinVirtualNode(
                        memberName,
                        info?.proxy_type,
                      );
                      const isSelected = group.now === memberName;
                      const isTestingNode = Boolean(testingNodes[memberName]);
                      const delay = resolveDelay(memberName);
                      const isTimeout = !isVirtual && Boolean(timedOutNodes[memberName]);
                      const tone = delayToneClass(delay, isTimeout);

                      return (
                        <div
                          key={`${group.name}:${memberName}`}
                          className={`proxy-node-card ${
                            isSelected ? "is-selected" : ""
                          } ${selectable ? "is-selectable" : ""}`}
                          onClick={() => {
                            if (selectable) {
                              void handleSelectNode(group.name, memberName);
                            }
                          }}
                        >
                          <div className="proxy-node-top">
                            <span className="proxy-node-name" title={memberName}>
                              {memberName}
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
                                <span className="proxy-node-udp mono">UDP</span>
                              )}
                            </div>
                            {!isVirtual && (
                              <button
                                type="button"
                                className={`proxy-node-delay mono ${tone}`}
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
                            )}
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
