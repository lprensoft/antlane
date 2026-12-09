import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  customProxyMihomoName,
  parseCustomProxyMihomoName,
  type AppRule,
  type EngineStatus,
  type MatchMode,
  type MihomoProxiesSnapshot,
  type ProxyServerConfig,
  type RuleAction,
  type RunningProcessInfo,
} from "../types";
import {
  AlertIcon,
  CpuIcon,
  DownloadIcon,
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
  Banner,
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

function extractPackageFamilyFromPath(rawPath: string): string | null {
  let norm = rawPath.trim().replace(/\//g, "\\").toLowerCase();
  if (norm.startsWith("\\\\?\\") || norm.startsWith("\\\\.\\")) {
    norm = norm.slice(4);
  }
  const match = /^[a-z]:\\(?:program files\\)?windowsapps\\([^\\]+)/.exec(norm);
  if (!match) return null;
  const folder = match[1] ?? "";
  const parts = folder.split("_");
  if (parts.length < 5) return null;
  const publisherId = parts[parts.length - 1];
  const arch = parts[parts.length - 3];
  const version = parts[parts.length - 4];
  const name = parts.slice(0, parts.length - 4).join("_");
  if (
    !name ||
    name.includes("..") ||
    !/^[a-z0-9.-]+$/.test(name) ||
    !/^[a-z0-9]{13}$/.test(publisherId) ||
    !["x86", "x64", "arm", "arm64", "neutral"].includes(arch) ||
    !version.includes(".") ||
    !/^[0-9.]+$/.test(version)
  ) {
    return null;
  }
  const candidate = `${name}_${publisherId}`;
  if (candidate.length < 15 || candidate.length > 80) {
    return null;
  }
  return candidate;
}

interface RulesPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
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
  adminUnavailable,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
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
  const [ruleMihomoTarget, setRuleMihomoTarget] = useState("");
  const [includeChildren, setIncludeChildren] = useState(true);
  const [killSwitch, setKillSwitch] = useState(false);
  const [pendingRuleOps, setPendingRuleOps] = useState<Record<string, boolean>>({});
  const [sysUpdaterQuickPending, setSysUpdaterQuickPending] = useState(false);

  // Process picker modal state
  const [showProcessPicker, setShowProcessPicker] = useState(false);
  const [processList, setProcessList] = useState<RunningProcessInfo[]>([]);
  const [processPickerLoading, setProcessPickerLoading] = useState(false);
  const [processPickerError, setProcessPickerError] = useState<string | null>(null);
  const [processSearch, setProcessSearch] = useState("");

  const rules = status?.config.rules ?? [];
  const proxies = status?.config.proxies ?? [];
  const hasActiveProfile = Boolean(status?.mihomo?.has_profile);
  const ruleEditorOpen = showRuleForm || editingRule;
  const hasMsixRule = useMemo(
    () =>
      rules.some(
        (r) =>
          r.enabled &&
          (r.match_mode === "package_family" ||
            Boolean(extractPackageFamilyFromPath(r.pattern))),
      ),
    [rules],
  );
  const detectedPatternPackageFamily = useMemo(() => {
    if (matchMode !== "executable_path" && matchMode !== "directory_prefix") {
      return null;
    }
    return extractPackageFamilyFromPath(pattern);
  }, [matchMode, pattern]);

  const resetRuleForm = () => {
    setRuleId(crypto.randomUUID());
    setEditingRule(false);
    setRuleEnabled(true);
    setRuleName("");
    setMatchMode("executable_path");
    setPattern("");
    setActionType("proxy");
    setRuleMihomoTarget(
      !hasActiveProfile && proxies.length > 0
        ? customProxyMihomoName(proxies[0].id)
        : "",
    );
    setIncludeChildren(true);
    setKillSwitch(false);
    processReqSeqRef.current += 1;
    setShowProcessPicker(false);
  };

  useEffect(() => {
    if (adminUnavailable) {
      setShowRuleForm(false);
      setEditingRule(false);
    }
  }, [adminUnavailable]);

  useEffect(() => {
    if (openNewRuleSignal > 0) {
      if (!adminUnavailable) {
        resetRuleForm();
        setShowRuleForm(true);
        onScrollTop();
      }
      onConsumeOpenNewRule();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openNewRuleSignal, adminUnavailable]);

  const proxiesMap = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of proxies) {
      map.set(p.id.toLowerCase(), p);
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
    const detectedPfn = proc.package_family_name?.trim() || null;
    if (detectedPfn) {
      setMatchMode("package_family");
      setPattern(detectedPfn);
    } else {
      setMatchMode("executable_path");
      setPattern(proc.exe_path);
    }
    if (
      !ruleName.trim() ||
      (prevBase && ruleName.trim().toLowerCase() === prevBase.toLowerCase())
    ) {
      setRuleName(proc.name.replace(/\.exe$/i, ""));
    }
    closeProcessPicker();
  };

  const handleEnableSystemUpdaterQuick = async () => {
    if (adminUnavailable || sysUpdaterQuickPending) return;
    onError(null);
    setSysUpdaterQuickPending(true);
    try {
      const cur = status?.config.system_updater;
      await api.saveSystemUpdaterConfig({
        enabled: true,
        target_override: cur?.target_override ?? null,
        bypass_microsoft_update: cur?.bypass_microsoft_update ?? true,
      });
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      await onRefreshStatus(true);
    } finally {
      setSysUpdaterQuickPending(false);
    }
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    if (adminUnavailable) return;
    onError(null);
    if (!pattern.trim()) {
      onError(t("rules.errMissingTarget"));
      return;
    }
    let action: RuleAction;
    if (actionType === "proxy") {
      action = { type: "proxy", proxy_id: BUILTIN_MIHOMO_PROXY_ID };
    } else if (actionType === "direct") {
      action = { type: "direct" };
    } else {
      action = { type: "block" };
    }

    const mihomoTarget =
      action.type === "proxy" && ruleMihomoTarget.trim().length > 0
        ? ruleMihomoTarget
        : null;
    const finalKillSwitch =
      actionType === "direct" ? false : actionType === "block" ? true : killSwitch;
    if (
      action.type === "proxy" &&
      finalKillSwitch &&
      mihomoTarget &&
      ["DIRECT", "PASS", "COMPATIBLE"].includes(mihomoTarget.trim().toUpperCase())
    ) {
      onError(t("rules.errKillSwitchDirectTarget"));
      return;
    }

    const rule: AppRule = {
      id: ruleId,
      name: ruleName.trim() || pattern.trim(),
      enabled: editingRule ? ruleEnabled : true,
      match_mode: matchMode,
      pattern: pattern.trim(),
      include_children: includeChildren,
      kill_switch: finalKillSwitch,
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
    if (adminUnavailable) return;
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
      setRuleMihomoTarget(
        rule.action.proxy_id !== BUILTIN_MIHOMO_PROXY_ID
          ? customProxyMihomoName(rule.action.proxy_id)
          : (rule.mihomo_target ?? ""),
      );
    } else {
      setActionType(rule.action.type);
      setRuleMihomoTarget("");
    }
    onScrollTop();
  };

  const updateRuleRealtime = async (rule: AppRule, patch: Partial<AppRule>) => {
    if (adminUnavailable || pendingRuleIdsRef.current.has(rule.id)) return;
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
    if (adminUnavailable) return;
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
            disabled={adminUnavailable}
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

      {!serviceOffline && isElevated === false && (
        <Banner
          tone="info"
          compact
          icon={<ShieldIcon />}
          title={t("banner.adminRulesTitle")}
          description={t("banner.adminRulesDesc")}
          actions={
            <Button
              variant="primary"
              size="sm"
              disabled={relaunchingAdmin}
              onClick={onRelaunchAsAdmin}
            >
              {relaunchingAdmin
                ? t("banner.relaunchingAdminBtn")
                : t("banner.relaunchAdminBtn")}
            </Button>
          }
        />
      )}

      {hasMsixRule &&
        status &&
        Boolean(status.mihomo?.config.enabled) &&
        !status.config.system_updater?.enabled && (
        <Banner
          tone="info"
          compact
          icon={<DownloadIcon />}
          title={t("rules.msixUpdaterBannerTitle")}
          description={t("rules.msixUpdaterBannerDesc")}
          actions={
            <Button
              size="sm"
              variant="primary"
              disabled={adminUnavailable || sysUpdaterQuickPending}
              onClick={() => void handleEnableSystemUpdaterQuick()}
            >
              <span>{t("rules.msixUpdaterBannerBtn")}</span>
            </Button>
          }
        />
      )}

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
                  { value: "package_family", label: t("rules.matchModePkg") },
                ]}
              />
            </div>

            <div className="field span-2">
              <label>
                {matchMode === "package_family"
                  ? t("rules.targetLabelPkg")
                  : t("rules.targetLabel")}
              </label>
              <div className="input-row">
                <input
                  className="input mono"
                  type="text"
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder={
                    matchMode === "package_family"
                      ? t("rules.targetPlaceholderPkg")
                      : t("rules.targetPlaceholder")
                  }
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
              {detectedPatternPackageFamily && (
                <div
                  className="inline-hint"
                  style={{
                    marginTop: 8,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                  }}
                >
                  <span>
                    <AlertIcon style={{ verticalAlign: "middle", marginRight: 6 }} />
                    {t("rules.msixDetectedHint", {
                      family: detectedPatternPackageFamily,
                    })}
                  </span>
                  <Button
                    size="sm"
                    onClick={() => {
                      setMatchMode("package_family");
                      setPattern(detectedPatternPackageFamily);
                    }}
                  >
                    {t("rules.msixSwitchBtn")}
                  </Button>
                </div>
              )}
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

            {actionType === "proxy" && (() => {
              const groups = (mihomoProxiesSnap?.groups ?? []).filter(
                (g) => !g.hidden && g.name !== "GLOBAL",
              );
              const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
                (n) => !parseCustomProxyMihomoName(n),
              );
              const customTargetNames = proxies.map((p) => customProxyMihomoName(p.id));
              const knownNames = new Set<string>([
                ...customTargetNames,
                ...groups.map((g) => g.name),
                ...bindableNodes,
                "GLOBAL",
                "DIRECT",
                "REJECT",
              ]);
              const hasSavedTarget = ruleMihomoTarget.trim().length > 0;
              const savedTarget = hasSavedTarget ? ruleMihomoTarget : "";
              const customSavedId = parseCustomProxyMihomoName(savedTarget);
              const hasMissingSaved =
                hasSavedTarget && !knownNames.has(savedTarget);
              const allowDirectTargetOption =
                !killSwitch || savedTarget.trim().toUpperCase() === "DIRECT";

              const targetOptions: SelectOption[] = [
                { value: "", label: t("rules.mihomoTargetAuto") },
                ...proxies.map((p) => ({
                  value: customProxyMihomoName(p.id),
                  group: t("rules.customProxyOptGroup"),
                  label: `${p.name} (${p.protocol.toUpperCase()} ${p.host}:${p.port})`,
                })),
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
                ...(allowDirectTargetOption
                  ? [
                      {
                        value: "DIRECT",
                        group: t("rules.mihomoGroupOptGroup"),
                        label: "DIRECT",
                      },
                    ]
                  : []),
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
                        label: customSavedId
                          ? t("rules.unknownProxy")
                          : mihomoProxiesSnap !== null ||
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
                <div className="field">
                  <label>{t("rules.proxyTargetLabel")}</label>
                  <CustomSelect
                    fullWidth
                    value={ruleMihomoTarget}
                    onChange={setRuleMihomoTarget}
                    options={targetOptions}
                  />
                  {!serviceOffline && status?.mihomo && !status.mihomo.running && (
                    <div className="inline-hint warn" style={{ marginTop: 8 }}>
                      {t("rules.coreNotRunningHint")}
                    </div>
                  )}
                  {!serviceOffline &&
                    status?.mihomo &&
                    !status.mihomo.has_profile &&
                    ruleMihomoTarget.trim() === "" && (
                      <div className="inline-hint warn" style={{ marginTop: 8 }}>
                        {t("rules.noProfileAutoWarn")}
                      </div>
                    )}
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
        title={t("rules.listTitle", {
          count: status?.rules_count ?? rules.length,
        })}
        action={
          status && (status.diagnostics || status.user_scoped) ? (
            <Badge tone="neutral">
              {t("rules.trackedPids", { count: status.active_tracked_pids })}
            </Badge>
          ) : undefined
        }
      >
        {rules.length === 0 ? (
          !serviceOffline && isElevated === false ? (
            <>
              <div className="rules-summary-grid">
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryTotalLabel")}
                  </span>
                  <span className="rules-summary-val mono">
                    {status?.rules_count ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryEnabledLabel")}
                  </span>
                  <span className="rules-summary-val is-accent mono">
                    {status?.enabled_rules_count ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryKillSwitchLabel")}
                  </span>
                  <span className="rules-summary-val mono">
                    {status?.kill_switch_rules_count ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryTrackedLabel")}
                  </span>
                  <span className="rules-summary-val mono">
                    {status?.active_tracked_pids ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryUpdaterLabel")}
                  </span>
                  <span className="rules-summary-val is-state">
                    {status?.config.system_updater?.enabled
                      ? t("rules.summaryStateEnabled")
                      : t("rules.summaryStateDisabled")}
                  </span>
                </div>
              </div>
              <EmptyState
                icon={<ShieldIcon width={24} height={24} />}
                description={
                  (status?.rules_count ?? 0) > 0
                    ? t("rules.adminOnlyEmpty", {
                        count: status?.rules_count ?? 0,
                      })
                    : t("rules.adminOnlyEmptyZero")
                }
                actions={
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={relaunchingAdmin}
                    onClick={onRelaunchAsAdmin}
                  >
                    {relaunchingAdmin
                      ? t("banner.relaunchingAdminBtn")
                      : t("banner.relaunchAdminBtn")}
                  </Button>
                }
              />
            </>
          ) : (
            <EmptyState
              description={t("rules.emptyText")}
              actions={
                !ruleEditorOpen ? (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={adminUnavailable}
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
          )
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
                  const customTargetId =
                    r.action.type === "proxy"
                      ? r.action.proxy_id !== BUILTIN_MIHOMO_PROXY_ID
                        ? r.action.proxy_id
                        : parseCustomProxyMihomoName(r.mihomo_target)
                      : null;
                  const customProxyObj = customTargetId
                    ? proxiesMap.get(customTargetId.toLowerCase())
                    : undefined;
                  const proxyLabel =
                    r.action.type !== "proxy"
                      ? "—"
                      : customTargetId
                        ? t("rules.customProxyShort")
                        : t("rules.builtinMihomoName");

                  const killSwitchChecked =
                    r.action.type === "block"
                      ? true
                      : r.action.type === "direct"
                        ? false
                        : r.kill_switch;
                  const killSwitchDisabled =
                    adminUnavailable ||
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
                            disabled={adminUnavailable || isPending}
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
                          if (r.action.type !== "proxy") {
                            return (
                              <div className="rule-proxy-cell-wrap">
                                <span className="rule-proxy-cell is-muted">—</span>
                              </div>
                            );
                          }
                          const boundTarget = customTargetId
                            ? (customProxyObj?.name ?? t("rules.unknownProxy"))
                            : r.mihomo_target
                              ? r.mihomo_target
                              : t("rules.mihomoTargetAutoShort");
                          const targetTitle = `${proxyLabel} · ${boundTarget}`;
                          const isStaleBinding = Boolean(
                            (customTargetId && !customProxyObj) ||
                              (r.mihomo_target &&
                                status?.mihomo?.stale_rule_bindings?.includes(r.id)),
                          );
                          const directBlockInfo =
                            status?.mihomo?.direct_blocked_rules?.find(
                              (item) => item.rule_id === r.id,
                            );
                          return (
                            <div className="rule-proxy-cell-wrap">
                              <span
                                className="rule-proxy-cell"
                                title={targetTitle}
                              >
                                {proxyLabel}
                              </span>
                              <div className="rule-proxy-sub-row">
                                <span className="rule-proxy-sub" title={boundTarget}>
                                  {boundTarget}
                                </span>
                                {directBlockInfo && (
                                  <Badge
                                    tone="danger"
                                    className="rule-stale-badge"
                                    title={directBlockInfo.detail}
                                  >
                                    {t("rules.directBlockedBadge")}
                                  </Badge>
                                )}
                                {isStaleBinding && !directBlockInfo && (
                                  <Badge
                                    tone="warn"
                                    className="rule-stale-badge"
                                    title={t("rules.mihomoTargetStaleTip")}
                                  >
                                    {t("rules.mihomoTargetStaleBadge")}
                                  </Badge>
                                )}
                              </div>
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
                            disabled={adminUnavailable}
                            title={t("rules.editTitle")}
                            aria-label={t("rules.editTitle")}
                            onClick={() => handleEditRule(r)}
                          >
                            <SettingsIcon />
                          </button>
                          <button
                            type="button"
                            className="rule-icon-btn is-danger"
                            disabled={adminUnavailable || isPending}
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
                    fallbackPackageFamily={proc.package_family_name}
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
                      {proc.package_family_name && (
                        <Badge tone="accent">MSIX</Badge>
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
