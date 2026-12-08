import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { TranslationKey } from "../i18n";
import {
  customProxyMihomoName,
  parseCustomProxyMihomoName,
  type EngineStatus,
  type MihomoConfig,
  type MihomoProxiesSnapshot,
  type MihomoRuleItem,
} from "../types";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  CheckCircleIcon,
  CheckIcon,
  CopyIcon,
  InfoIcon,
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
  PageHeader,
  SearchInput,
  SettingGroup,
  SubTabBar,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

export type RoutingSubTab = "active" | "custom";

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
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshActiveRules: (silent?: boolean) => Promise<void>;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => Promise<boolean>;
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

function isAntlaneInjectedRule(rule: MihomoRuleItem): boolean {
  return (
    rule.type.trim().toUpperCase() === "IN-NAME" &&
    rule.payload.trim().startsWith("antlane-t-")
  );
}

function ruleTypeToneClass(ruleType: string): string {
  const upper = ruleType.trim().toUpperCase();
  if (upper === "IN-NAME") return "is-injected";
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
  t,
  onRefreshActiveRules,
  onSaveMihomoPatch,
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
        subtitle={t("routing.subtitle")}
        actions={
          activeSubTab === "active" ? (
            <Button
              disabled={!mihomoRunning || activeRulesLoading}
              onClick={() => void onRefreshActiveRules(false)}
            >
              <RefreshIcon className={activeRulesLoading ? "spin" : ""} />
              <span>{t("routing.refreshBtn")}</span>
            </Button>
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
                <span>
                  {t("routing.statsShowing", {
                    shown: filteredRows.length,
                    total: activeRules.length,
                  })}
                  {activeRules.length >= MAX_BACKEND_RULES_LIMIT
                    ? ` · ${t("routing.statsCappedHint", { max: MAX_BACKEND_RULES_LIMIT })}`
                    : ""}
                </span>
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
                                  className={`routing-type-pill mono ${ruleTypeToneClass(row.rule.type)}`}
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
    </>
  );
}
