import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  type AppRule,
  type EngineStatus,
  type MatchMode,
  type MihomoProxiesSnapshot,
  type ProxyServerConfig,
  type RuleAction,
  type RunningProcessInfo,
} from "../types";
import {
  CpuIcon,
  FileIcon,
  FolderIcon,
  PlusIcon,
  RefreshIcon,
  SettingsIcon,
  ShieldIcon,
  TrashIcon,
} from "../components/Icons";
import { RuleAppIcon } from "../components/RuleAppIcon";
import {
  Badge,
  Button,
  CustomSelect,
  EmptyState,
  Modal,
  PageHeader,
  SearchInput,
  SettingGroup,
  SettingRow,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

interface RulesPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  openNewRuleSignal: number;
  onConsumeOpenNewRule: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onOptimisticRulePatch: (rule: AppRule) => void;
  onRuleOpPendingChange: (ruleId: string, pending: boolean) => void;
  onScrollTop: () => void;
  onError: (msg: string | null) => void;
}

export function RulesPage({
  status,
  serviceOffline,
  mihomoProxiesSnap,
  openNewRuleSignal,
  onConsumeOpenNewRule,
  t,
  onRefreshStatus,
  onOptimisticRulePatch,
  onRuleOpPendingChange,
  onScrollTop,
  onError,
}: RulesPageProps) {
  const processReqSeqRef = useRef(0);
  const pendingRuleIdsRef = useRef<Set<string>>(new Set());

  const [showRuleForm, setShowRuleForm] = useState(false);
  const [ruleId, setRuleId] = useState<string>(() => crypto.randomUUID());
  const [editingRule, setEditingRule] = useState(false);
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleName, setRuleName] = useState("");
  const [matchMode, setMatchMode] = useState<MatchMode>("executable_path");
  const [pattern, setPattern] = useState("");
  const [actionType, setActionType] = useState<"proxy" | "direct" | "block">("proxy");
  const [selectedProxyId, setSelectedProxyId] = useState("");
  const [ruleMihomoTarget, setRuleMihomoTarget] = useState("");
  const [includeChildren, setIncludeChildren] = useState(true);
  const [killSwitch, setKillSwitch] = useState(false);
  const [pendingRuleOps, setPendingRuleOps] = useState<Record<string, boolean>>({});

  // Process picker modal state
  const [showProcessPicker, setShowProcessPicker] = useState(false);
  const [processList, setProcessList] = useState<RunningProcessInfo[]>([]);
  const [processPickerLoading, setProcessPickerLoading] = useState(false);
  const [processPickerError, setProcessPickerError] = useState<string | null>(null);
  const [processSearch, setProcessSearch] = useState("");

  const rules = status?.config.rules ?? [];
  const proxies = status?.config.proxies ?? [];
  const ruleEditorOpen = showRuleForm || editingRule;

  const resetRuleForm = () => {
    setRuleId(crypto.randomUUID());
    setEditingRule(false);
    setRuleEnabled(true);
    setRuleName("");
    setMatchMode("executable_path");
    setPattern("");
    setActionType("proxy");
    setRuleMihomoTarget("");
    setIncludeChildren(true);
    setKillSwitch(false);
    processReqSeqRef.current += 1;
    setShowProcessPicker(false);
  };

  useEffect(() => {
    if (openNewRuleSignal > 0) {
      resetRuleForm();
      setShowRuleForm(true);
      onScrollTop();
      onConsumeOpenNewRule();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openNewRuleSignal]);

  const proxiesKey = proxies.map((p) => p.id).join(",");
  const defaultProxyId = status?.config.default_proxy_id;

  useEffect(() => {
    if (!status || editingRule) return;
    setSelectedProxyId((prev) => {
      if (
        prev === BUILTIN_MIHOMO_PROXY_ID ||
        (prev && proxies.some((p) => p.id === prev))
      ) {
        return prev;
      }
      return (
        defaultProxyId ||
        proxies[0]?.id ||
        BUILTIN_MIHOMO_PROXY_ID
      );
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [defaultProxyId, proxiesKey, editingRule]);

  const proxiesMap = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of proxies) {
      map.set(p.id, p);
    }
    return map;
  }, [proxies]);

  const filteredProcesses = useMemo(() => {
    const q = processSearch.trim().toLowerCase();
    if (!q) return processList;
    return processList.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.exe_path.toLowerCase().includes(q) ||
        (p.pids && p.pids.length > 0
          ? p.pids.some((id) => String(id).includes(q))
          : String(p.pid).includes(q)),
    );
  }, [processList, processSearch]);

  const handlePickExe = async () => {
    const path = await api.pickExecutable();
    if (path) {
      setMatchMode("executable_path");
      setPattern(path);
      if (!ruleName) {
        const file = path.split(/[/\\]/).pop() || "";
        setRuleName(file.replace(/\.exe$/i, ""));
      }
    }
  };

  const handlePickDir = async () => {
    const dir = await api.pickDirectory();
    if (dir) {
      setMatchMode("directory_prefix");
      setPattern(dir);
      if (!ruleName) {
        setRuleName(dir.split(/[/\\]/).filter(Boolean).pop() || "AppDir");
      }
    }
  };

  const closeProcessPicker = () => {
    processReqSeqRef.current += 1;
    setShowProcessPicker(false);
  };

  const refreshProcessList = async () => {
    const seq = ++processReqSeqRef.current;
    setProcessPickerLoading(true);
    setProcessPickerError(null);
    try {
      const items = await api.listRunningProcesses();
      if (seq !== processReqSeqRef.current) return;
      setProcessList(items);
    } catch (err) {
      if (seq !== processReqSeqRef.current) return;
      setProcessPickerError(String(err));
    } finally {
      if (seq === processReqSeqRef.current) {
        setProcessPickerLoading(false);
      }
    }
  };

  const handleOpenProcessPicker = () => {
    setProcessSearch("");
    setShowProcessPicker(true);
    void refreshProcessList();
  };

  const handleSelectProcess = (proc: RunningProcessInfo) => {
    const prevBase =
      pattern
        .trim()
        .split(/[/\\]/)
        .pop()
        ?.replace(/\.exe$/i, "") ?? "";
    setMatchMode("executable_path");
    setPattern(proc.exe_path);
    if (
      !ruleName.trim() ||
      (prevBase && ruleName.trim().toLowerCase() === prevBase.toLowerCase())
    ) {
      setRuleName(proc.name.replace(/\.exe$/i, ""));
    }
    closeProcessPicker();
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    onError(null);
    if (!pattern.trim()) {
      onError(t("rules.errMissingTarget"));
      return;
    }
    let action: RuleAction;
    if (actionType === "proxy") {
      const pid = selectedProxyId || BUILTIN_MIHOMO_PROXY_ID;
      action = { type: "proxy", proxy_id: pid };
    } else if (actionType === "direct") {
      action = { type: "direct" };
    } else {
      action = { type: "block" };
    }

    const mihomoTarget =
      action.type === "proxy" && action.proxy_id === BUILTIN_MIHOMO_PROXY_ID
        ? ruleMihomoTarget.trim() || null
        : null;

    const rule: AppRule = {
      id: ruleId,
      name: ruleName.trim() || pattern.trim(),
      enabled: editingRule ? ruleEnabled : true,
      match_mode: matchMode,
      pattern: pattern.trim(),
      include_children: includeChildren,
      kill_switch:
        actionType === "direct" ? false : actionType === "block" ? true : killSwitch,
      action,
      mihomo_target: mihomoTarget,
    };
    try {
      await api.saveRule(rule);
      resetRuleForm();
      setShowRuleForm(false);
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      await onRefreshStatus(true);
    }
  };

  const handleEditRule = (rule: AppRule) => {
    setRuleId(rule.id);
    setEditingRule(true);
    setShowRuleForm(true);
    setRuleEnabled(rule.enabled);
    setRuleName(rule.name);
    setMatchMode(rule.match_mode);
    setPattern(rule.pattern);
    setIncludeChildren(rule.include_children);
    setKillSwitch(rule.kill_switch);
    if (rule.action.type === "proxy") {
      setActionType("proxy");
      setSelectedProxyId(rule.action.proxy_id);
      setRuleMihomoTarget(rule.mihomo_target ?? "");
    } else {
      setActionType(rule.action.type);
      setRuleMihomoTarget("");
    }
    onScrollTop();
  };

  const updateRuleRealtime = async (rule: AppRule, patch: Partial<AppRule>) => {
    if (pendingRuleIdsRef.current.has(rule.id)) return;
    pendingRuleIdsRef.current.add(rule.id);
    onRuleOpPendingChange(rule.id, true);
    onError(null);
    setPendingRuleOps((prev) => ({ ...prev, [rule.id]: true }));
    const updated: AppRule = { ...rule, ...patch };
    onOptimisticRulePatch(updated);
    if (editingRule && ruleId === rule.id) {
      setRuleEnabled(updated.enabled);
      setKillSwitch(updated.kill_switch);
    }
    try {
      await api.saveRule(updated);
      pendingRuleIdsRef.current.delete(rule.id);
      onRuleOpPendingChange(rule.id, false);
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      pendingRuleIdsRef.current.delete(rule.id);
      onRuleOpPendingChange(rule.id, false);
      await onRefreshStatus(true);
    } finally {
      pendingRuleIdsRef.current.delete(rule.id);
      onRuleOpPendingChange(rule.id, false);
      setPendingRuleOps((prev) => {
        const next = { ...prev };
        delete next[rule.id];
        return next;
      });
    }
  };

  const handleToggleRule = (rule: AppRule) => {
    void updateRuleRealtime(rule, { enabled: !rule.enabled });
  };

  const handleToggleKillSwitch = (rule: AppRule) => {
    if (rule.action.type !== "proxy") return;
    void updateRuleRealtime(rule, { kill_switch: !rule.kill_switch });
  };

  const handleDeleteRule = async (id: string) => {
    onError(null);
    try {
      await api.deleteRule(id);
      if (editingRule && ruleId === id) {
        resetRuleForm();
        setShowRuleForm(false);
      }
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      await onRefreshStatus(true);
    }
  };

  return (
    <>
      <PageHeader
        title={t("rules.title")}
        subtitle={t("rules.subtitle")}
        actions={
          <Button
            variant="primary"
            onClick={() => {
              if (ruleEditorOpen && !editingRule) {
                setShowRuleForm(false);
              } else {
                resetRuleForm();
                setShowRuleForm(true);
                onScrollTop();
              }
            }}
          >
            <PlusIcon />
            <span>
              {ruleEditorOpen && !editingRule
                ? t("rules.collapseForm")
                : t("rules.newRule")}
            </span>
          </Button>
        }
      />

      {ruleEditorOpen && (
        <form className="form-card" onSubmit={(e) => void handleSaveRule(e)}>
          <div className="form-card-header">
            <h2 className="form-card-title">
              {editingRule ? t("rules.formEditTitle") : t("rules.formCreateTitle")}
            </h2>
            <Button
              size="sm"
              onClick={() => {
                resetRuleForm();
                setShowRuleForm(false);
              }}
            >
              {t("common.cancel")}
            </Button>
          </div>

          <div className="form-grid">
            <div className="field">
              <label>{t("rules.nameLabel")}</label>
              <input
                className="input"
                type="text"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder={t("rules.namePlaceholder")}
              />
            </div>

            <div className="field">
              <label>{t("rules.matchModeLabel")}</label>
              <CustomSelect<MatchMode>
                fullWidth
                value={matchMode}
                onChange={setMatchMode}
                options={[
                  { value: "executable_path", label: t("rules.matchModeExe") },
                  { value: "directory_prefix", label: t("rules.matchModeDir") },
                  { value: "process_name", label: t("rules.matchModeProc") },
                ]}
              />
            </div>

            <div className="field span-2">
              <label>{t("rules.targetLabel")}</label>
              <div className="input-row">
                <input
                  className="input mono"
                  type="text"
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder={t("rules.targetPlaceholder")}
                />
                <Button onClick={() => void handlePickExe()}>
                  <FileIcon />
                  <span>{t("rules.pickExe")}</span>
                </Button>
                <Button onClick={() => void handlePickDir()}>
                  <FolderIcon />
                  <span>{t("rules.pickDir")}</span>
                </Button>
                <Button onClick={handleOpenProcessPicker}>
                  <CpuIcon />
                  <span>{t("rules.pickProcess")}</span>
                </Button>
              </div>
            </div>

            <div className="field">
              <label>{t("rules.actionLabel")}</label>
              <CustomSelect<"proxy" | "direct" | "block">
                fullWidth
                value={actionType}
                onChange={setActionType}
                options={[
                  { value: "proxy", label: t("rules.actionProxyOpt") },
                  { value: "block", label: t("rules.actionBlockOpt") },
                  { value: "direct", label: t("rules.actionDirectOpt") },
                ]}
              />
            </div>

            {actionType === "proxy" && (
              <div className="field">
                <label>{t("rules.upstreamProxyLabel")}</label>
                <CustomSelect
                  fullWidth
                  value={selectedProxyId || BUILTIN_MIHOMO_PROXY_ID}
                  onChange={setSelectedProxyId}
                  options={[
                    {
                      value: BUILTIN_MIHOMO_PROXY_ID,
                      label: `${t("rules.builtinMihomoName")} (${
                        status?.mihomo?.running
                          ? t("settings.mihomoStatusRunning")
                          : !status?.mihomo?.binary_exists
                            ? t("settings.mihomoStatusMissing")
                            : status?.mihomo?.enabled
                              ? t("settings.mihomoStatusStopped")
                              : t("settings.mihomoStatusDisabled")
                      })`,
                    },
                    ...proxies.map((p) => ({
                      value: p.id,
                      label: `${p.name} (${p.protocol.toUpperCase()} ${p.host}:${p.port})`,
                    })),
                  ]}
                />
              </div>
            )}

            {actionType === "proxy" &&
              (selectedProxyId || BUILTIN_MIHOMO_PROXY_ID) ===
                BUILTIN_MIHOMO_PROXY_ID && (() => {
                const groups = (mihomoProxiesSnap?.groups ?? []).filter(
                  (g) => !g.hidden && g.name !== "GLOBAL",
                );
                const bindableNodes = mihomoProxiesSnap?.bindable_nodes ?? [];
                const knownNames = new Set<string>([
                  ...groups.map((g) => g.name),
                  ...bindableNodes,
                  "GLOBAL",
                  "DIRECT",
                  "REJECT",
                ]);
                const savedTarget = ruleMihomoTarget.trim();
                const hasMissingSaved =
                  savedTarget.length > 0 && !knownNames.has(savedTarget);

                const targetOptions: SelectOption[] = [
                  { value: "", label: t("rules.mihomoTargetAuto") },
                  ...groups.map((g) => ({
                    value: g.name,
                    group: t("rules.mihomoGroupOptGroup"),
                    label: `${g.name} (${g.now || g.group_type})`,
                  })),
                  {
                    value: "GLOBAL",
                    group: t("rules.mihomoGroupOptGroup"),
                    label: "GLOBAL",
                  },
                  {
                    value: "DIRECT",
                    group: t("rules.mihomoGroupOptGroup"),
                    label: "DIRECT",
                  },
                  {
                    value: "REJECT",
                    group: t("rules.mihomoGroupOptGroup"),
                    label: "REJECT",
                  },
                  ...bindableNodes.map((nodeName) => {
                    const node = mihomoProxiesSnap?.nodes[nodeName];
                    const suffix = node
                      ? ` (${node.proxy_type}${
                          typeof node.delay_ms === "number" && node.delay_ms > 0
                            ? ` · ${node.delay_ms}ms`
                            : ""
                        })`
                      : "";
                    return {
                      value: nodeName,
                      group: t("rules.mihomoNodeOptGroup"),
                      label: `${nodeName}${suffix}`,
                    };
                  }),
                  ...(hasMissingSaved
                    ? [
                        {
                          value: savedTarget,
                          label:
                            mihomoProxiesSnap !== null ||
                            status?.mihomo?.stale_rule_bindings?.includes(ruleId)
                              ? t("rules.mihomoTargetStaleOpt", {
                                  name: savedTarget,
                                })
                              : savedTarget,
                        },
                      ]
                    : []),
                ];

                return (
                  <div className="field span-2">
                    <label>{t("rules.mihomoTargetLabel")}</label>
                    <CustomSelect
                      fullWidth
                      value={ruleMihomoTarget}
                      onChange={setRuleMihomoTarget}
                      options={targetOptions}
                    />
                  </div>
                );
              })()}
          </div>

          <div className="form-toggles">
            <SettingRow
              icon={<CpuIcon />}
              iconTone="info"
              title={t("rules.includeChildrenTitle")}
              description={t("rules.includeChildrenDesc")}
              control={
                <ToggleSwitch
                  checked={includeChildren}
                  onChange={setIncludeChildren}
                  ariaLabel={t("rules.includeChildrenAria")}
                />
              }
            />
            {actionType !== "direct" && (
              <SettingRow
                icon={<ShieldIcon />}
                iconTone="accent"
                title={t("rules.killSwitchTitle")}
                description={
                  actionType === "block"
                    ? t("rules.killSwitchBlockAlwaysTip")
                    : t("rules.killSwitchDesc")
                }
                control={
                  <ToggleSwitch
                    checked={actionType === "block" ? true : killSwitch}
                    disabled={actionType === "block"}
                    onChange={setKillSwitch}
                    ariaLabel={t("rules.killSwitchAria")}
                  />
                }
              />
            )}
          </div>

          {actionType !== "direct" && killSwitch && matchMode === "process_name" && (
            <div className="inline-hint warn">{t("rules.processNameHint")}</div>
          )}

          <div className="form-footer">
            <Button type="submit" variant="primary">
              {t("rules.saveAndApply")}
            </Button>
          </div>
        </form>
      )}

      <SettingGroup
        title={t("rules.listTitle", { count: rules.length })}
        action={
          status ? (
            <Badge tone="neutral">
              {t("rules.trackedPids", { count: status.active_tracked_pids })}
            </Badge>
          ) : undefined
        }
      >
        {rules.length === 0 ? (
          <EmptyState
            description={t("rules.emptyText")}
            actions={
              !ruleEditorOpen ? (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    resetRuleForm();
                    setShowRuleForm(true);
                    onScrollTop();
                  }}
                >
                  <PlusIcon />
                  <span>{t("rules.createFirst")}</span>
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="rules-table-wrap">
            <table className="rules-table">
              <thead>
                <tr>
                  <th className="col-enabled">{t("rules.colEnabled")}</th>
                  <th className="col-app">{t("rules.colApp")}</th>
                  <th className="col-type">{t("rules.colType")}</th>
                  <th className="col-action">{t("rules.colAction")}</th>
                  <th className="col-proxy">{t("rules.colProxy")}</th>
                  <th className="col-kill-switch">{t("rules.colKillSwitch")}</th>
                  <th className="col-actions">{t("rules.colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => {
                  const isPending = Boolean(pendingRuleOps[r.id]);
                  const iconTone =
                    r.action.type === "proxy"
                      ? "info"
                      : r.action.type === "block"
                        ? "danger"
                        : "accent";
                  const actionShortLabel =
                    r.action.type === "proxy"
                      ? t("rules.actionProxyShort")
                      : r.action.type === "block"
                        ? t("rules.actionBlockShort")
                        : t("rules.actionDirectShort");
                  const proxyLabel =
                    r.action.type === "proxy"
                      ? r.action.proxy_id === BUILTIN_MIHOMO_PROXY_ID
                        ? t("rules.builtinMihomoName")
                        : (proxiesMap.get(r.action.proxy_id)?.name ??
                          t("rules.unknownProxy"))
                      : "—";

                  const killSwitchChecked =
                    r.action.type === "block"
                      ? true
                      : r.action.type === "direct"
                        ? false
                        : r.kill_switch;
                  const killSwitchDisabled =
                    serviceOffline ||
                    isPending ||
                    r.action.type !== "proxy";
                  const killSwitchTitle =
                    r.action.type === "block"
                      ? r.enabled
                        ? t("rules.killSwitchBlockAlwaysTip")
                        : t("rules.killSwitchRuleDisabledTip")
                      : r.action.type === "direct"
                        ? t("rules.killSwitchDirectNA")
                        : !r.enabled
                          ? t("rules.killSwitchRuleDisabledTip")
                          : r.kill_switch
                            ? r.match_mode === "process_name"
                              ? t("rules.killSwitchDynamicTip")
                              : t("rules.killSwitchPersistentTip")
                            : t("rules.killSwitchOffTip");

                  return (
                    <tr
                      key={r.id}
                      className={`rule-row ${r.enabled ? "" : "is-disabled"}`}
                    >
                      <td className="col-enabled">
                        <div className="rule-switch-cell">
                          <ToggleSwitch
                            size="sm"
                            checked={r.enabled}
                            disabled={serviceOffline || isPending}
                            onChange={() => handleToggleRule(r)}
                            ariaLabel={t("rules.enableAria", { name: r.name })}
                          />
                        </div>
                      </td>
                      <td className="col-app">
                        <div className="rule-app-cell">
                          <RuleAppIcon
                            matchMode={r.match_mode}
                            pattern={r.pattern}
                            iconTone={iconTone}
                          />
                          <div className="rule-app-info">
                            <div className="rule-app-name" title={r.name}>
                              {r.name}
                            </div>
                            <div
                              className="rule-app-pattern mono"
                              title={r.pattern}
                            >
                              {r.pattern}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="col-type">
                        <div className="rule-type-cell">
                          <Badge tone="info" className="rule-type-badge">
                            {t(`mode.${r.match_mode}`)}
                          </Badge>
                          <span className="rule-type-sub">
                            {r.include_children
                              ? t("rules.withChildren")
                              : t("rules.selfOnly")}
                          </span>
                        </div>
                      </td>
                      <td className="col-action">
                        <div className="rule-action-cell">
                          <span className={`rule-action-dot ${r.action.type}`} />
                          <span>{actionShortLabel}</span>
                        </div>
                      </td>
                      <td className="col-proxy">
                        {(() => {
                          const isBuiltinMihomo =
                            r.action.type === "proxy" &&
                            r.action.proxy_id === BUILTIN_MIHOMO_PROXY_ID;
                          const boundTarget =
                            isBuiltinMihomo && r.mihomo_target
                              ? r.mihomo_target
                              : null;
                          const targetTitle = boundTarget
                            ? `${proxyLabel} · ${boundTarget}`
                            : proxyLabel;
                          const isStaleBinding = Boolean(
                            isBuiltinMihomo &&
                              boundTarget &&
                              status?.mihomo?.stale_rule_bindings?.includes(r.id),
                          );
                          return (
                            <div className="rule-proxy-cell-wrap">
                              <span
                                className={`rule-proxy-cell ${r.action.type === "proxy" ? "" : "is-muted"}`}
                                title={targetTitle}
                              >
                                {proxyLabel}
                              </span>
                              {boundTarget && (
                                <div className="rule-proxy-sub-row">
                                  <span className="rule-proxy-sub" title={boundTarget}>
                                    {boundTarget}
                                  </span>
                                  {isStaleBinding && (
                                    <Badge
                                      tone="warn"
                                      className="rule-stale-badge"
                                      title={t("rules.mihomoTargetStaleTip")}
                                    >
                                      {t("rules.mihomoTargetStaleBadge")}
                                    </Badge>
                                  )}
                                </div>
                              )}
                            </div>
                          );
                        })()}
                      </td>
                      <td className="col-kill-switch">
                        <div className="rule-switch-cell">
                          <ToggleSwitch
                            size="sm"
                            checked={killSwitchChecked}
                            disabled={killSwitchDisabled}
                            onChange={() => handleToggleKillSwitch(r)}
                            ariaLabel={t("rules.killSwitchToggleAria", {
                              name: r.name,
                            })}
                            title={killSwitchTitle}
                          />
                          {status?.wfp_error &&
                            r.enabled &&
                            r.match_mode !== "process_name" &&
                            (r.kill_switch || r.action.type === "block") && (
                              <Badge tone="danger" title={status.wfp_error}>
                                {t("rules.wfpUnsynced")}
                              </Badge>
                            )}
                        </div>
                      </td>
                      <td className="col-actions">
                        <div className="rule-actions-cell">
                          <button
                            type="button"
                            className="rule-icon-btn"
                            title={t("rules.editTitle")}
                            aria-label={t("rules.editTitle")}
                            onClick={() => handleEditRule(r)}
                          >
                            <SettingsIcon />
                          </button>
                          <button
                            type="button"
                            className="rule-icon-btn is-danger"
                            title={t("rules.deleteTitle")}
                            aria-label={t("rules.deleteTitle")}
                            onClick={() => void handleDeleteRule(r.id)}
                          >
                            <TrashIcon />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </SettingGroup>

      <Modal
        open={showProcessPicker}
        onClose={closeProcessPicker}
        ariaLabel={t("rules.procPickerTitle")}
        title={t("rules.procPickerTitle")}
        subtitle={t("rules.procPickerSubtitle")}
        headerActions={
          <>
            <Button
              size="sm"
              disabled={processPickerLoading}
              onClick={() => void refreshProcessList()}
            >
              <RefreshIcon />
              <span>{t("rules.procPickerRefresh")}</span>
            </Button>
            <Button size="sm" onClick={closeProcessPicker}>
              {t("common.close")}
            </Button>
          </>
        }
      >
        <div className="modal-toolbar">
          <SearchInput
            className="modal-search-box"
            autoFocus
            value={processSearch}
            onChange={setProcessSearch}
            placeholder={t("rules.procPickerSearch")}
          />
        </div>

        {processPickerError && (
          <div className="inline-hint warn selectable" style={{ margin: "0 18px 10px" }}>
            {processPickerError}
          </div>
        )}

        <div className="process-picker-list">
          {processPickerLoading ? (
            <EmptyState description={t("rules.procPickerLoading")} />
          ) : filteredProcesses.length === 0 ? (
            <EmptyState description={t("rules.procPickerEmpty")} />
          ) : (
            filteredProcesses.map((proc) => {
              const trimmedSearch = processSearch.trim();
              const isNumericSearch = /^\d+$/.test(trimmedSearch);
              const matchedPid = isNumericSearch
                ? proc.pids?.find((id) => String(id).includes(trimmedSearch))
                : undefined;
              const displayPid = matchedPid ?? proc.pid;
              return (
                <button
                  key={proc.exe_path}
                  type="button"
                  className="process-picker-item"
                  onClick={() => handleSelectProcess(proc)}
                >
                  <RuleAppIcon
                    matchMode="executable_path"
                    pattern={proc.exe_path}
                    iconTone="info"
                  />
                  <div className="process-picker-main">
                    <div className="process-picker-head">
                      <span className="process-picker-name">{proc.name}</span>
                      <Badge tone="neutral" mono>
                        PID {displayPid}
                      </Badge>
                      {proc.instance_count > 1 && (
                        <Badge tone="info">
                          {t("rules.procPickerInstances", { count: proc.instance_count })}
                        </Badge>
                      )}
                    </div>
                    <div className="process-picker-path mono" title={proc.exe_path}>
                      {proc.exe_path}
                    </div>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </Modal>
    </>
  );
}
