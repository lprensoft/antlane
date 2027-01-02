import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  buildChildSplitLaneDraftFromNode,
  buildRuleCreatePrefillFromNode,
  filterLineageSnapshot,
  findLineageNodeByFocus,
  flattenLineageNodes,
  getInheritanceLabelKey,
  getInheritanceTooltipKey,
  getLineageActionTooltipKey,
  getTreeKindTooltipKey,
  type LineageScope,
  type PendingConnLogFilter,
  type PendingLineageFocus,
  type PendingRuleCreateJump,
} from "../lineageHelpers";
import { canRuleUseSplitLanes } from "../splitLaneHelpers";
import type {
  AppRule,
  EngineStatus,
  ProcessLineageNode,
  ProcessLineageSnapshot,
  ProcessLineageTree,
} from "../types";
import {
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  PlusIcon,
  RefreshIcon,
  ShieldIcon,
} from "./Icons";
import { CompactProcessIcon, RuleAppIcon } from "./RuleAppIcon";
import {
  Badge,
  Banner,
  Button,
  EmptyState,
  SearchInput,
  SegmentedControl,
  ToggleSwitch,
} from "./ui";

const POLL_INTERVAL_MS = 2500;

export interface LineagePollScheduler {
  start: () => void;
  stop: () => void;
  triggerManual: () => Promise<void>;
}

/**
 * Non-overlapping chained-timeout poll scheduler:
 * - Never cancels an in-flight slow (>2.5s) fetch when the timer would have fired.
 * - Clears initial/manual loading state cleanly once that fetch settles.
 * - Stops scheduling and ignores late callbacks after stop().
 */
export function createLineagePollScheduler<T>(opts: {
  intervalMs: number;
  fetchFn: () => Promise<T>;
  onData: (data: T) => void;
  onError: (err: unknown, silent: boolean) => void;
  onLoadingChange: (loading: boolean) => void;
  isLiveEnabled: () => boolean;
  setTimer?: (cb: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimer?: (id: ReturnType<typeof setTimeout>) => void;
}): LineagePollScheduler {
  const setTimer = opts.setTimer ?? ((cb, ms) => setTimeout(cb, ms));
  const clearTimer = opts.clearTimer ?? ((id) => clearTimeout(id));
  let stopped = false;
  let inFlight = false;
  let timerId: ReturnType<typeof setTimeout> | null = null;

  const clearPendingTimer = () => {
    if (timerId !== null) {
      clearTimer(timerId);
      timerId = null;
    }
  };

  const scheduleNext = () => {
    clearPendingTimer();
    if (stopped || !opts.isLiveEnabled()) return;
    timerId = setTimer(() => {
      timerId = null;
      void runFetch(true);
    }, opts.intervalMs);
  };

  const runFetch = async (silent: boolean) => {
    if (stopped || inFlight) return;
    inFlight = true;
    clearPendingTimer();
    if (!silent) {
      opts.onLoadingChange(true);
    }
    try {
      const data = await opts.fetchFn();
      if (stopped) return;
      opts.onData(data);
    } catch (err) {
      if (stopped) return;
      opts.onError(err, silent);
    } finally {
      inFlight = false;
      if (!stopped && !silent) {
        opts.onLoadingChange(false);
      }
      if (!stopped) {
        scheduleNext();
      }
    }
  };

  return {
    start: () => {
      stopped = false;
      void runFetch(false);
    },
    stop: () => {
      stopped = true;
      clearPendingTimer();
    },
    triggerManual: () => runFetch(false),
  };
}

export interface ProcessLineagePanelProps {
  status: EngineStatus | null;
  rules?: AppRule[];
  serviceOffline: boolean;
  adminLocked: boolean;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  focusRequest?: PendingLineageFocus | null;
  onConsumeFocus?: () => void;
  onFilterLogs: (filter: PendingConnLogFilter) => void;
  onCreateRuleFromNode: (prefill: PendingRuleCreateJump) => void;
  onAddChildToSplitLane: (ruleId: string, childProcess: string) => void;
  onAddDomainToSplitLane?: (ruleId: string, domain: string) => void;
  onError: (msg: string | null) => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
}

function actionToneClass(action: string): string {
  switch (action.toLowerCase()) {
    case "proxy":
      return "is-proxy";
    case "block":
      return "is-block";
    case "direct":
      return "is-direct";
    default:
      return "is-neutral";
  }
}

function treeKindLabelKey(kind: ProcessLineageTree["kind"]): TranslationKey {
  switch (kind) {
    case "app_rule":
      return "lineage.treeKind.appRule";
    case "shim_session":
      return "lineage.treeKind.shimSession";
    case "cli_run_session":
      return "lineage.treeKind.cliRunSession";
    case "default_policy":
      return "lineage.treeKind.defaultPolicy";
    case "active_unmatched":
      return "lineage.treeKind.unmatched";
  }
}

export function ProcessLineagePanel({
  status,
  rules,
  serviceOffline,
  adminLocked,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  focusRequest = null,
  onConsumeFocus,
  onFilterLogs,
  onCreateRuleFromNode,
  onAddChildToSplitLane,
  onAddDomainToSplitLane,
  onError,
  t,
}: ProcessLineagePanelProps) {
  const [snapshot, setSnapshot] = useState<ProcessLineageSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [liveRefresh, setLiveRefresh] = useState(true);
  const [scope, setScope] = useState<LineageScope>("controlled");
  const [activeOnly, setActiveOnly] = useState(false);
  const [search, setSearch] = useState("");
  const [collapsedTrees, setCollapsedTrees] = useState<Record<string, boolean>>({});
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [cmdlineExpanded, setCmdlineExpanded] = useState(false);
  const [copiedDomain, setCopiedDomain] = useState<string | null>(null);
  const schedulerRef = useRef<LineagePollScheduler | null>(null);
  const liveRefreshRef = useRef(liveRefresh);
  liveRefreshRef.current = liveRefresh;
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  const canPoll = !adminLocked && !serviceOffline;

  // Non-overlapping chained-timeout polling (strictly guarded: never polls while adminLocked or serviceOffline)
  useEffect(() => {
    if (!canPoll) {
      schedulerRef.current?.stop();
      schedulerRef.current = null;
      setLoading(false);
      return;
    }
    const scheduler = createLineagePollScheduler<ProcessLineageSnapshot>({
      intervalMs: POLL_INTERVAL_MS,
      fetchFn: () => api.getProcessLineageSnapshot(),
      onData: (next) => setSnapshot(next),
      onError: (err, silent) => {
        if (!silent) {
          onErrorRef.current(String(err));
        }
      },
      onLoadingChange: (nextLoading) => setLoading(nextLoading),
      isLiveEnabled: () => liveRefreshRef.current,
    });
    schedulerRef.current = scheduler;
    scheduler.start();
    return () => {
      scheduler.stop();
      if (schedulerRef.current === scheduler) {
        schedulerRef.current = null;
      }
    };
  }, [canPoll, liveRefresh]);

  const fetchSnapshot = useCallback(async () => {
    if (!canPoll) return;
    await schedulerRef.current?.triggerManual();
  }, [canPoll]);

  const filteredTrees = useMemo(
    () => filterLineageSnapshot(snapshot, { scope, activeOnly, query: search }),
    [snapshot, scope, activeOnly, search],
  );

  const flatNodes = useMemo(() => flattenLineageNodes(filteredTrees), [filteredTrees]);

  // Apply external focus requests (e.g. from Connection Detail Modal or Dashboard)
  useEffect(() => {
    if (!focusRequest || !snapshot) return;
    // First search across ALL trees so we switch scope if needed.
    const allHit = findLineageNodeByFocus(snapshot.trees, focusRequest);
    if (allHit) {
      if (
        allHit.tree.kind === "cli_run_session" ||
        allHit.tree.kind === "shim_session"
      ) {
        setScope("sessions");
      } else if (allHit.tree.kind === "app_rule") {
        setScope("controlled");
      } else {
        setScope("all");
      }
      setActiveOnly(false);
      setCollapsedTrees((prev) => ({ ...prev, [allHit.tree.id]: false }));
      setSelectedKey(`${allHit.tree.id}:${allHit.node.pid}:${allHit.node.alive ? "1" : "0"}`);
      setCmdlineExpanded(false);
    } else if (focusRequest.query) {
      setScope("all");
      setSearch(focusRequest.query);
    }
    onConsumeFocus?.();
  }, [focusRequest, snapshot, onConsumeFocus]);

  // Keep a valid node selected whenever filtered results change.
  const selectedItem = useMemo(() => {
    if (flatNodes.length === 0) return null;
    if (selectedKey) {
      const hit = flatNodes.find(
        (item) => `${item.tree.id}:${item.node.pid}:${item.node.alive ? "1" : "0"}` === selectedKey,
      );
      if (hit) return hit;
    }
    return flatNodes[0];
  }, [flatNodes, selectedKey]);

  const ruleIconById = useMemo(() => {
    const map = new Map<string, { exePath?: string; packageFamily?: string }>();
    for (const r of status?.config?.rules ?? []) {
      if (r.match_mode === "executable_path") {
        map.set(r.id, { exePath: r.pattern });
      } else if (r.match_mode === "package_family") {
        map.set(r.id, { packageFamily: r.pattern });
      }
    }
    return map;
  }, [status?.config?.rules]);

  if (adminLocked) {
    return (
      <div className="lineage-empty-guard">
        <Banner
          tone="info"
          icon={<ShieldIcon />}
          title={t("lineage.adminLockedTitle")}
          description={t("lineage.adminLockedDesc")}
          actions={
            <Button
              variant="primary"
              size="sm"
              showUacShield
              disabled={relaunchingAdmin}
              onClick={onRelaunchAsAdmin}
            >
              {relaunchingAdmin
                ? t("banner.relaunchingAdminBtn")
                : t("banner.relaunchAdminBtn")}
            </Button>
          }
        />
      </div>
    );
  }

  const toggleTree = (treeId: string) => {
    setCollapsedTrees((prev) => ({ ...prev, [treeId]: !prev[treeId] }));
  };

  const renderNodeRow = (
    tree: ProcessLineageTree,
    node: ProcessLineageNode,
    depth: number,
  ) => {
    const key = `${tree.id}:${node.pid}:${node.alive ? "1" : "0"}`;
    const isSelected =
      selectedItem !== null &&
      `${selectedItem.tree.id}:${selectedItem.node.pid}:${selectedItem.node.alive ? "1" : "0"}` ===
        key;
    const srcKey = getInheritanceLabelKey(node.inheritance_source);
    const showTomb = !node.alive;
    const ruleIcon =
      node.effective_rule_id ? ruleIconById.get(node.effective_rule_id) : undefined;

    return (
      <div key={key} className="lineage-node-branch">
        <button
          type="button"
          className={`lineage-node-row${isSelected ? " is-selected" : ""}${showTomb ? " is-tombstone" : ""}`}
          style={{ paddingLeft: `${12 + Math.min(depth, 8) * 18}px` }}
          onClick={() => {
            setSelectedKey(key);
            setCmdlineExpanded(false);
          }}
        >
          {depth > 0 && <span className="lineage-connector" aria-hidden="true" />}
          <CompactProcessIcon
            exePath={node.exe_path || ruleIcon?.exePath}
            packageFamily={ruleIcon?.packageFamily}
          />
          <span className="lineage-node-name" title={node.exe_path || node.name}>
            {node.name}
          </span>
          <span className="lineage-node-pid mono">#{node.pid}</span>
          {showTomb && (
            <span
              className="lineage-micro-tag is-tombstone"
              title={t("lineage.stateTombstone")}
            >
              {t("lineage.exitedTag")}
            </span>
          )}
          <span
            className={`lineage-micro-tag is-src-${node.inheritance_source}`}
            title={t(getInheritanceTooltipKey(node.inheritance_source))}
          >
            {t(srcKey)}
          </span>
          <span className="lineage-node-metrics mono">
            {node.active_connections > 0 && (
              <span
                className="lineage-metric-conn"
                title={t("lineage.metricConnsTip", { count: node.active_connections })}
              >
                {node.active_connections}
              </span>
            )}
            {node.recent_blocked > 0 && (
              <span
                className="lineage-metric-blocked"
                title={t("lineage.metricBlockedTip", { count: node.recent_blocked })}
              >
                !{node.recent_blocked}
              </span>
            )}
          </span>
        </button>
        {(node.children ?? []).map((child) => renderNodeRow(tree, child, depth + 1))}
      </div>
    );
  };

  const selectedTree = selectedItem?.tree ?? null;
  const selectedNode = selectedItem?.node ?? null;
  const selectedTreeRule = selectedTree?.rule_id
    ? (rules ?? status?.config?.rules ?? []).find(
        (r) => r.id === selectedTree.rule_id,
      )
    : undefined;
  const selectedTreeCanSplitLane = canRuleUseSplitLanes(selectedTreeRule);
  const childSplitDraft =
    selectedNode && selectedTree && selectedTreeCanSplitLane
      ? buildChildSplitLaneDraftFromNode(selectedNode, selectedTree)
      : null;

  const handleCopyDomain = async (domain: string) => {
    try {
      await navigator.clipboard.writeText(domain);
      setCopiedDomain(domain);
      window.setTimeout(() => {
        setCopiedDomain((cur) => (cur === domain ? null : cur));
      }, 1500);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  return (
    <div className="lineage-panel">
      <div className="toolbar lineage-toolbar">
        <div className="conn-search-group">
          <SearchInput
            size="sm"
            value={search}
            onChange={setSearch}
            placeholder={t("lineage.searchPlaceholder")}
          />
        </div>
        <div className="conn-toolbar-right">
          <SegmentedControl<LineageScope>
            tone="surface"
            size="sm"
            value={scope}
            onChange={setScope}
            ariaLabel={t("lineage.scopeAria")}
            options={[
              { value: "controlled", label: t("lineage.scopeControlled") },
              { value: "sessions", label: t("lineage.scopeSessions") },
              { value: "all", label: t("lineage.scopeAll") },
            ]}
          />
          <label className="lineage-active-toggle">
            <span className="lineage-toggle-label">{t("lineage.activeOnly")}</span>
            <ToggleSwitch
              size="sm"
              checked={activeOnly}
              onChange={setActiveOnly}
              ariaLabel={t("lineage.activeOnly")}
            />
          </label>
          <div className={`conn-recording-toggle ${liveRefresh ? "is-recording" : ""}`}>
            <span className="conn-recording-dot" aria-hidden="true" />
            <span className="conn-recording-label">
              {liveRefresh ? t("lineage.liveRefresh") : t("lineage.paused")}
            </span>
            <ToggleSwitch
              size="sm"
              checked={liveRefresh}
              disabled={serviceOffline}
              onChange={setLiveRefresh}
              ariaLabel={t("lineage.liveRefreshAria")}
            />
          </div>
          <Button
            size="sm"
            disabled={!canPoll || loading}
            onClick={() => void fetchSnapshot()}
            title={t("lineage.refresh")}
            aria-label={t("lineage.refresh")}
          >
            <RefreshIcon width={13} height={13} />
          </Button>
        </div>
      </div>

      {snapshot?.truncated && (
        <Banner
          tone="warn"
          compact
          title={t("lineage.truncatedTitle")}
          description={t("lineage.truncatedDesc")}
        />
      )}

      {serviceOffline ? (
        <div className="conn-log-card">
          <EmptyState description={t("lineage.offlineEmpty")} />
        </div>
      ) : filteredTrees.length === 0 ? (
        <div className="conn-log-card">
          <EmptyState
            description={
              loading ? t("lineage.loading") : t("lineage.empty")
            }
          />
        </div>
      ) : (
        <div className="lineage-grid">
          <div className="lineage-tree-pane" role="tree" aria-label={t("lineage.treeAria")}>
            {filteredTrees.map((tree) => {
              const collapsed = Boolean(collapsedTrees[tree.id]);
              return (
                <section key={tree.id} className="lineage-tree-group">
                  <button
                    type="button"
                    className="lineage-tree-header"
                    onClick={() => toggleTree(tree.id)}
                  >
                    <span className="lineage-tree-chevron" aria-hidden="true">
                      {collapsed ? (
                        <ChevronRightIcon width={12} height={12} />
                      ) : (
                        <ChevronDownIcon width={12} height={12} />
                      )}
                    </span>
                    <span className="lineage-tree-label" title={tree.label}>
                      {tree.label}
                    </span>
                    <span
                      className="lineage-micro-tag is-kind"
                      title={t(getTreeKindTooltipKey(tree.kind))}
                    >
                      {t(treeKindLabelKey(tree.kind))}
                    </span>
                    <span
                      className={`lineage-micro-tag ${actionToneClass(tree.effective_action)}`}
                      title={t(getLineageActionTooltipKey(tree.effective_action))}
                    >
                      {tree.effective_action.toUpperCase()}
                    </span>
                    {tree.kill_switch && (
                      <span
                        className="lineage-micro-tag is-ks"
                        title={t("lineage.tip.ks")}
                      >
                        KS
                      </span>
                    )}
                    <span className="lineage-tree-stats mono">
                      <span
                        title={t("lineage.metricProcsTip", {
                          count: tree.total_live_processes,
                        })}
                      >
                        {tree.total_live_processes}p
                      </span>
                      {tree.total_active_connections > 0 && (
                        <span
                          className="lineage-metric-conn"
                          title={t("lineage.metricConnsTip", {
                            count: tree.total_active_connections,
                          })}
                        >
                          {tree.total_active_connections}c
                        </span>
                      )}
                      {tree.total_recent_blocked > 0 && (
                        <span
                          className="lineage-metric-blocked"
                          title={t("lineage.metricBlockedTip", {
                            count: tree.total_recent_blocked,
                          })}
                        >
                          !{tree.total_recent_blocked}
                        </span>
                      )}
                    </span>
                  </button>
                  {!collapsed && (
                    <div className="lineage-tree-body">
                      {tree.roots.map((root) => renderNodeRow(tree, root, 0))}
                    </div>
                  )}
                </section>
              );
            })}
          </div>

          <aside className="lineage-detail-pane">
            {selectedNode && selectedTree ? (
              <div className="lineage-detail-card">
                <div className="lineage-detail-head">
                  <RuleAppIcon
                    matchMode="executable_path"
                    pattern={selectedNode.exe_path}
                    iconTone="info"
                    fallbackPackageFamily={
                      selectedNode.effective_rule_id
                        ? ruleIconById.get(selectedNode.effective_rule_id)?.packageFamily
                        : undefined
                    }
                  />
                  <div className="lineage-detail-head-text">
                    <div className="lineage-detail-title">
                      <span>{selectedNode.name}</span>
                      <span className="mono muted">PID {selectedNode.pid}</span>
                      {!selectedNode.alive && (
                        <Badge tone="warn">{t("lineage.exitedTag")}</Badge>
                      )}
                    </div>
                    <div className="lineage-detail-sub mono" title={selectedNode.exe_path}>
                      {selectedNode.exe_path || "-"}
                    </div>
                  </div>
                </div>

                <div className="lineage-detail-section">
                  <div className="lineage-section-title">{t("lineage.sectionIdentity")}</div>
                  <div className="conn-detail-grid">
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("lineage.pidPpid")}</span>
                      <span className="conn-detail-value mono">
                        {selectedNode.pid} / {selectedNode.ppid}
                      </span>
                    </div>
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("lineage.state")}</span>
                      <span className="conn-detail-value">
                        {selectedNode.alive
                          ? t("lineage.stateAlive")
                          : t("lineage.stateTombstone")}
                      </span>
                    </div>
                    {selectedNode.cwd && (
                      <div className="conn-detail-row">
                        <span className="conn-detail-label">{t("lineage.cwd")}</span>
                        <span className="conn-detail-value mono">{selectedNode.cwd}</span>
                      </div>
                    )}
                    {selectedNode.cmdline_redacted && (
                      <div className="conn-detail-row">
                        <span className="conn-detail-label">{t("lineage.cmdline")}</span>
                        <div className="conn-detail-value">
                          <div
                            className={`lineage-cmdline mono${cmdlineExpanded ? " is-expanded" : ""}`}
                          >
                            {selectedNode.cmdline_redacted}
                          </div>
                          <div className="lineage-cmdline-footer">
                            <span className="muted">{t("lineage.cmdlineRedactedNote")}</span>
                            {selectedNode.cmdline_redacted.length > 90 && (
                              <button
                                type="button"
                                className="lineage-link-btn"
                                onClick={() => setCmdlineExpanded((v) => !v)}
                              >
                                {cmdlineExpanded
                                  ? t("lineage.collapse")
                                  : t("lineage.expand")}
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                <div className="lineage-detail-section">
                  <div className="lineage-section-title">{t("lineage.sectionRouting")}</div>
                  <div className="conn-detail-grid">
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("lineage.attribution")}</span>
                      <span className="conn-detail-value">
                        <span
                          className={`lineage-micro-tag is-src-${selectedNode.inheritance_source}`}
                        >
                          {t(getInheritanceLabelKey(selectedNode.inheritance_source))}
                        </span>
                      </span>
                    </div>
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("lineage.effectiveRule")}</span>
                      <span className="conn-detail-value">
                        {selectedNode.effective_rule_name ?? t("lineage.noneRule")}
                      </span>
                    </div>
                    <div className="conn-detail-row">
                      <span className="conn-detail-label">{t("lineage.effectiveAction")}</span>
                      <span className="conn-detail-value">
                        <span
                          className={`lineage-micro-tag ${actionToneClass(selectedNode.effective_action)}`}
                        >
                          {selectedNode.effective_action.toUpperCase()}
                        </span>
                        {selectedNode.kill_switch && (
                          <span className="lineage-micro-tag is-ks" style={{ marginLeft: 6 }}>
                            Kill Switch
                          </span>
                        )}
                      </span>
                    </div>
                    {selectedNode.effective_target && (
                      <div className="conn-detail-row">
                        <span className="conn-detail-label">{t("lineage.effectiveTarget")}</span>
                        <span className="conn-detail-value mono">
                          {selectedNode.effective_target}
                        </span>
                      </div>
                    )}
                    {selectedNode.shim_name && (
                      <div className="conn-detail-row">
                        <span className="conn-detail-label">{t("lineage.shimName")}</span>
                        <span className="conn-detail-value mono">{selectedNode.shim_name}</span>
                      </div>
                    )}
                  </div>
                </div>

                {(selectedNode.recent_domains?.length ?? 0) > 0 && (
                  <div className="lineage-detail-section">
                    <div className="lineage-section-title">{t("lineage.topDomains")}</div>
                    <div className="lineage-domain-list">
                      {(selectedNode.recent_domains ?? []).map((domain) => (
                        <div key={domain} className="lineage-domain-row">
                          <span className="lineage-domain-name mono" title={domain}>
                            {domain}
                          </span>
                          <div className="lineage-domain-actions">
                            <button
                              type="button"
                              className="lineage-icon-btn"
                              title={
                                copiedDomain === domain
                                  ? t("lineage.copied")
                                  : t("lineage.copyDomain")
                              }
                              onClick={() => void handleCopyDomain(domain)}
                            >
                              <CopyIcon width={12} height={12} />
                            </button>
                            {selectedTree.kind === "app_rule" &&
                              selectedTree.rule_id &&
                              selectedTreeCanSplitLane &&
                              onAddDomainToSplitLane && (
                                <button
                                  type="button"
                                  className="lineage-icon-btn"
                                  title={t("lineage.addDomainToSplitLane")}
                                  onClick={() =>
                                    onAddDomainToSplitLane(selectedTree.rule_id!, domain)
                                  }
                                >
                                  <PlusIcon width={12} height={12} />
                                </button>
                              )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="lineage-detail-actions">
                  <Button
                    size="sm"
                    onClick={() =>
                      onFilterLogs({
                        query: selectedNode.name,
                        decision: "all",
                        seq: Date.now(),
                      })
                    }
                  >
                    {t("lineage.action.filterLogs")}
                  </Button>
                  {selectedNode.exe_path && (
                    <Button
                      size="sm"
                      variant="primary"
                      onClick={() =>
                        onCreateRuleFromNode(buildRuleCreatePrefillFromNode(selectedNode))
                      }
                    >
                      {t("lineage.action.createRule")}
                    </Button>
                  )}
                  {childSplitDraft && (
                    <Button
                      size="sm"
                      onClick={() =>
                        onAddChildToSplitLane(
                          childSplitDraft.ruleId,
                          childSplitDraft.childProcess,
                        )
                      }
                    >
                      {t("lineage.action.addChildSplitLane")}
                    </Button>
                  )}
                </div>
              </div>
            ) : (
              <EmptyState description={t("lineage.selectHint")} />
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
