import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { api } from "../api";
import { buildCustomProxyGroupOptions } from "../customProxyGroupHelpers";
import type { TranslationKey } from "../i18n";
import {
  SHIM_ROUTE_MIHOMO_PREFIX,
  SHIM_ROUTE_PROXY_PREFIX,
  decodeShimRouteSelection,
  encodeShimRouteSelection,
  filterUnshimmedDiscoveredTools,
  formatShimDoctorIssue,
  formatShimModeTags,
  getShimHealthFlags,
  makeShimMihomoRouteOptionValue,
  makeShimProxyRouteOptionValue,
  validateShimName,
} from "../shimHelpers";
import {
  crossProfileNodeMihomoName,
  isCrossProfileMihomoName,
  parseCrossProfileNodeMihomoName,
  parseCustomProxyMihomoName,
  type DiscoveredCliTool,
  type EngineStatus,
  type MihomoProxiesSnapshot,
  type ProfileBindableNodesEntry,
  type ShimCommandCandidate,
  type ShimConfig,
  type ShimDoctorReport,
  type ShimSnapshot,
} from "../types";
import {
  AlertIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  EditIcon,
  GlobeIcon,
  LayersIcon,
  LockIcon,
  PlusIcon,
  RefreshIcon,
  SearchIcon,
  ShieldIcon,
  TerminalIcon,
  TrashIcon,
  WifiIcon,
  ZapIcon,
} from "./Icons";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  Modal,
  SettingRow,
  ToggleSwitch,
  type SelectOption,
} from "./ui";

interface ShimsTabPanelProps {
  status: EngineStatus | null;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  profileBindableNodes?: ProfileBindableNodesEntry[];
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onError: (msg: string | null) => void;
  onScrollTop: () => void;
  onCountChange?: (count: number) => void;
}

export function ShimsTabPanel({
  status,
  mihomoProxiesSnap,
  profileBindableNodes = [],
  t,
  onError,
  onScrollTop,
  onCountChange,
}: ShimsTabPanelProps) {
  const [snapshot, setSnapshot] = useState<ShimSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create / Edit form state
  const [showForm, setShowForm] = useState(false);
  const [editingOriginalName, setEditingOriginalName] = useState<string | null>(null);
  const [editingExpectedUpdatedAtMs, setEditingExpectedUpdatedAtMs] = useState<number | null>(null);
  const [formName, setFormName] = useState("");
  const [formTargetCmd, setFormTargetCmd] = useState("");
  const [formRoute, setFormRoute] = useState("");
  const [formFailClosed, setFormFailClosed] = useState(false);
  const [formIncludeChildren, setFormIncludeChildren] = useState(true);
  const [formAllowQuic, setFormAllowQuic] = useState(false);
  const [formBypassTailscale, setFormBypassTailscale] = useState(false);
  const [formBypassLan, setFormBypassLan] = useState(false);
  const [formCwd, setFormCwd] = useState("");
  const [formExtraArgsText, setFormExtraArgsText] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Candidate auto-detect state
  const [candidates, setCandidates] = useState<ShimCommandCandidate[]>([]);
  const [detecting, setDetecting] = useState(false);

  // Delete & Doctor modals
  const [deleteTarget, setDeleteTarget] = useState<ShimConfig | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [doctorModalReport, setDoctorModalReport] = useState<ShimDoctorReport | null>(null);

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    try {
      const next = await api.getShimsSnapshot();
      setSnapshot(next);
      onCountChange?.(next.manifest.shims.length);
    } catch (err) {
      onError(String(err));
    } finally {
      setLoading(false);
    }
  }, [onCountChange, onError]);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot]);

  const showTransientNotice = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((prev) => (prev === msg ? null : prev));
    }, 3200);
  };

  const proxies = status?.config.proxies ?? [];
  const proxiesMap = useMemo(() => {
    const m = new Map<string, (typeof proxies)[number]>();
    for (const p of proxies) {
      m.set(p.id.toLowerCase(), p);
    }
    return m;
  }, [proxies]);

  const customProxyGroups = status?.config.custom_proxy_groups ?? [];
  const routeOptions = useMemo<SelectOption[]>(() => {
    const customGroupOpts = buildCustomProxyGroupOptions(
      customProxyGroups,
      t("rules.customGroupOptGroup"),
      mihomoProxiesSnap?.groups,
    );
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) => !g.hidden && !customGroupOpts.nameSet.has(g.name),
    );
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n) && !isCrossProfileMihomoName(n),
    );
    const activeProfileId = status?.mihomo?.active_profile_id ?? null;

    const opts: SelectOption[] = [
      { value: "", label: t("shims.routeDefault") },
      ...customGroupOpts.options.map((o) => ({
        ...o,
        value: makeShimMihomoRouteOptionValue(o.value),
      })),
      ...proxies.map((p) => ({
        value: makeShimProxyRouteOptionValue(p.id),
        group: t("rules.customProxyOptGroup"),
        label: `${p.name} (${p.protocol.toUpperCase()} ${p.host}:${p.port})`,
      })),
      ...groups.map((g) => ({
        value: makeShimMihomoRouteOptionValue(g.name),
        group: t("rules.mihomoGroupOptGroup"),
        label: g.name,
      })),
      ...bindableNodes.map((n) => ({
        value: makeShimMihomoRouteOptionValue(n),
        group: t("rules.mihomoNodeOptGroup"),
        label: n,
      })),
    ];

    for (const entry of profileBindableNodes) {
      if (activeProfileId && entry.profile_id === activeProfileId) continue;
      for (const node of entry.nodes) {
        const encoded = crossProfileNodeMihomoName(entry.profile_id, node.name);
        if (!encoded) continue;
        opts.push({
          value: makeShimMihomoRouteOptionValue(encoded),
          group: `${entry.profile_name} (${t("shims.crossProfileTag")})`,
          label: node.name,
        });
      }
    }

    if (formRoute && !opts.some((o) => o.value === formRoute)) {
      const displayLabel = formRoute.startsWith(SHIM_ROUTE_PROXY_PREFIX)
        ? `${formRoute.slice(SHIM_ROUTE_PROXY_PREFIX.length)} (${t("rules.customProxyOptGroup")})`
        : formRoute.startsWith(SHIM_ROUTE_MIHOMO_PREFIX)
          ? formRoute.slice(SHIM_ROUTE_MIHOMO_PREFIX.length)
          : formRoute;
      opts.push({
        value: formRoute,
        group: t("shims.routeSavedGroup"),
        label: displayLabel,
      });
    }
    return opts;
  }, [
    customProxyGroups,
    formRoute,
    mihomoProxiesSnap,
    profileBindableNodes,
    proxies,
    status?.mihomo?.active_profile_id,
    t,
  ]);

  const formatRouteLabel = (shim: ShimConfig): string => {
    const sel = shim.proxy_selector?.trim();
    if (sel) {
      const p = proxiesMap.get(sel.toLowerCase());
      return p ? p.name : sel;
    }
    const target = shim.mihomo_target?.trim();
    if (!target) return t("shims.routeDefault");
    const customId = parseCustomProxyMihomoName(target);
    if (customId) {
      return proxiesMap.get(customId.toLowerCase())?.name ?? target;
    }
    const xp = parseCrossProfileNodeMihomoName(target);
    if (xp) {
      return xp.nodeName;
    }
    return target;
  };

  const resetForm = () => {
    setEditingOriginalName(null);
    setEditingExpectedUpdatedAtMs(null);
    setFormName("");
    setFormTargetCmd("");
    setFormRoute("");
    setFormFailClosed(false);
    setFormIncludeChildren(true);
    setFormAllowQuic(false);
    setFormBypassTailscale(false);
    setFormBypassLan(false);
    setFormCwd("");
    setFormExtraArgsText("");
    setShowAdvanced(false);
    setFormError(null);
    setCandidates([]);
  };

  const openCreateForm = (prefill?: DiscoveredCliTool) => {
    resetForm();
    if (prefill) {
      setFormName(prefill.name);
      setFormTargetCmd(prefill.command_path);
      if (prefill.shadowed_by_system_path && prefill.system_path_hit) {
        setCandidates([
          {
            command_path: prefill.command_path,
            extension: prefill.extension,
            is_batch: prefill.is_batch,
            source: "process_path",
            shadowed_by_system_path: true,
          },
        ]);
      }
    }
    setShowForm(true);
    onScrollTop();
  };

  const openEditForm = (shim: ShimConfig) => {
    resetForm();
    setEditingOriginalName(shim.name);
    setEditingExpectedUpdatedAtMs(shim.updated_at_ms);
    setFormName(shim.name);
    setFormTargetCmd(shim.target_command);
    setFormRoute(decodeShimRouteSelection(shim));
    setFormFailClosed(shim.fail_closed);
    setFormIncludeChildren(shim.include_children);
    setFormAllowQuic(shim.allow_quic);
    setFormBypassTailscale(shim.bypass_tailscale);
    setFormBypassLan(shim.bypass_lan_direct);
    setFormCwd(shim.cwd ?? "");
    setFormExtraArgsText((shim.extra_args ?? []).join("\n"));
    setShowAdvanced(Boolean(shim.cwd || (shim.extra_args && shim.extra_args.length > 0)));
    setShowForm(true);
    onScrollTop();
  };

  const handleAutoDetect = async () => {
    const query = formTargetCmd.trim() || formName.trim();
    if (!query) {
      setFormError(t("shims.errNameRequiredForDetect"));
      return;
    }
    setDetecting(true);
    setFormError(null);
    try {
      const list = await api.resolveShimCommandCandidates(query);
      setCandidates(list);
      if (list.length > 0) {
        setFormTargetCmd(list[0].command_path);
      } else {
        setFormError(t("shims.errDetectNotFound", { cmd: query }));
      }
    } catch (err) {
      setFormError(String(err));
    } finally {
      setDetecting(false);
    }
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const { normalized, error } = validateShimName(formName);
    if (error) {
      const map: Record<typeof error, TranslationKey> = {
        empty: "shims.errNameEmpty",
        has_path: "shims.errNameInvalid",
        has_dot: "shims.errNameNoExt",
        too_long: "shims.errNameInvalid",
        invalid_chars: "shims.errNameInvalid",
        reserved: "shims.errNameReserved",
      };
      setFormError(t(map[error], { name: formName.trim() }));
      return;
    }

    const encodedRoute = encodeShimRouteSelection(formRoute);
    const extraArgs = formExtraArgsText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const trimmedTarget = formTargetCmd.trim();

    setSaving(true);
    try {
      const next = await api.saveShim({
        original_name: editingOriginalName,
        overwrite: false,
        expected_updated_at_ms: editingOriginalName ? editingExpectedUpdatedAtMs : null,
        auto_detect_target: trimmedTarget.length === 0,
        config: {
          name: normalized,
          enabled: editingOriginalName
            ? (snapshot?.manifest.shims.find((s) => s.name === editingOriginalName)?.enabled ?? true)
            : true,
          target_command: trimmedTarget,
          mihomo_target: encodedRoute.mihomo_target,
          proxy_selector: encodedRoute.proxy_selector,
          fail_closed: formFailClosed,
          include_children: formIncludeChildren,
          allow_quic: formAllowQuic,
          bypass_tailscale: formBypassTailscale,
          bypass_lan_direct: formBypassLan,
          extra_args: extraArgs,
          cwd: formCwd.trim() || null,
          created_at_ms: 0,
          updated_at_ms: 0,
        },
      });
      setSnapshot(next);
      onCountChange?.(next.manifest.shims.length);
      setShowForm(false);
      resetForm();
      showTransientNotice(t("shims.noticeSaved", { name: normalized }));
    } catch (err) {
      setFormError(String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleTogglePath = async () => {
    if (!snapshot) return;
    const nextEnabled = !snapshot.path_status.hkcu_enabled;
    setBusyAction("path");
    onError(null);
    try {
      await api.setShimsPathEnabled(nextEnabled);
      await loadSnapshot();
      showTransientNotice(
        nextEnabled ? t("shims.noticePathEnabled") : t("shims.noticePathDisabled"),
      );
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleSync = async () => {
    setBusyAction("sync");
    onError(null);
    try {
      const [, updatedCount] = await api.syncShims();
      await loadSnapshot();
      showTransientNotice(t("shims.noticeSynced", { count: updatedCount }));
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleDoctor = async () => {
    setBusyAction("doctor");
    onError(null);
    try {
      const report = await api.runShimsDoctor();
      setDoctorModalReport(report);
      setSnapshot((prev) =>
        prev ? { ...prev, path_status: report.path_status, doctor: report } : prev,
      );
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleShim = async (shim: ShimConfig, enabled: boolean) => {
    setBusyAction(`toggle:${shim.name}`);
    onError(null);
    try {
      const next = await api.toggleShim(shim.name, enabled);
      setSnapshot(next);
      onCountChange?.(next.manifest.shims.length);
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    onError(null);
    try {
      const next = await api.deleteShim(deleteTarget.name);
      setSnapshot(next);
      onCountChange?.(next.manifest.shims.length);
      if (editingOriginalName === deleteTarget.name) {
        setShowForm(false);
        resetForm();
      }
      setDeleteTarget(null);
    } catch (err) {
      onError(String(err));
    } finally {
      setDeleting(false);
    }
  };

  const shims = snapshot?.manifest.shims ?? [];
  const pathStatus = snapshot?.path_status;
  const doctor = snapshot?.doctor;
  const needsSync =
    (doctor?.outdated_shims.length ?? 0) > 0 || (doctor?.missing_binary_shims.length ?? 0) > 0;
  const unshimmedTools = useMemo(
    () => filterUnshimmedDiscoveredTools(snapshot?.discovered_tools),
    [snapshot?.discovered_tools],
  );
  const selectedCandidateShadowed = candidates.some((c) => c.shadowed_by_system_path);

  return (
    <div className="shims-panel">
      {/* PATH status & quick actions banner */}
      <Banner
        tone={pathStatus?.hkcu_enabled ? (needsSync ? "warn" : "accent") : "info"}
        icon={<TerminalIcon />}
        title={
          <div className="shims-banner-title-row">
            <span>{t("shims.pathTitle")}</span>
            <Badge tone={pathStatus?.hkcu_enabled ? "accent" : "neutral"}>
              {pathStatus?.hkcu_enabled
                ? t("shims.pathEnabledBadge")
                : t("shims.pathDisabledBadge")}
            </Badge>
            {pathStatus?.hkcu_enabled && !pathStatus.effective_in_process_path && (
              <Badge tone="info">{t("shims.pathNewTerminalBadge")}</Badge>
            )}
            {needsSync && <Badge tone="warn">{t("shims.badgeNeedsSync")}</Badge>}
          </div>
        }
        description={
          <span className="mono shims-dir-text" title={pathStatus?.shims_dir ?? ""}>
            {pathStatus?.shims_dir ?? "%LOCALAPPDATA%\\Antlane\\shims"}
          </span>
        }
        actions={
          <div className="shims-banner-actions">
            <Button
              size="sm"
              variant={pathStatus?.hkcu_enabled ? "default" : "primary"}
              disabled={busyAction !== null || loading}
              onClick={() => void handleTogglePath()}
            >
              {pathStatus?.hkcu_enabled
                ? t("shims.pathDisableBtn")
                : t("shims.pathEnableBtn")}
            </Button>
            <Button
              size="sm"
              variant={needsSync ? "warn" : "default"}
              disabled={busyAction !== null || loading || shims.length === 0}
              onClick={() => void handleSync()}
            >
              <RefreshIcon />
              <span>{t("shims.syncBtn")}</span>
            </Button>
            <Button
              size="sm"
              disabled={busyAction !== null || loading}
              onClick={() => void handleDoctor()}
            >
              <ShieldIcon />
              <span>{t("shims.doctorBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                if (showForm && !editingOriginalName) {
                  setShowForm(false);
                } else {
                  openCreateForm();
                }
              }}
            >
              <PlusIcon />
              <span>{t("shims.newBtn")}</span>
            </Button>
          </div>
        }
      />

      {notice && (
        <div className="shims-notice">
          <CheckCircleIcon />
          <span>{notice}</span>
        </div>
      )}

      {/* Quick AI CLI discovery chips */}
      {unshimmedTools.length > 0 && (
        <div className="shims-discover-bar">
          <span className="shims-discover-label">{t("shims.discoverLabel")}</span>
          <div className="shims-discover-chips">
            {unshimmedTools.slice(0, 10).map((tool) => (
              <button
                key={tool.name}
                type="button"
                className={`shims-discover-chip${tool.shadowed_by_system_path ? " is-warn" : ""}`}
                title={`${tool.display_name}\n${tool.command_path}${
                  tool.shadowed_by_system_path ? `\n${t("shims.shadowWarningShort")}` : ""
                }`}
                onClick={() => openCreateForm(tool)}
              >
                <PlusIcon />
                <span className="mono">{tool.name}</span>
                {tool.shadowed_by_system_path && <AlertIcon />}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Create / Edit form card */}
      {showForm && (
        <form className="form-card shims-form-card" onSubmit={(e) => void handleSave(e)}>
          <div className="form-card-header">
            <h3 className="form-card-title">
              {editingOriginalName
                ? t("shims.formEditTitle", { name: editingOriginalName })
                : t("shims.formCreateTitle")}
            </h3>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setShowForm(false);
                resetForm();
              }}
            >
              {t("common.cancel")}
            </Button>
          </div>

          <div className="shims-form-grid">
            <label className="field">
              <span className="field-label">{t("shims.fieldName")}</span>
              <input
                type="text"
                className="input mono"
                value={formName}
                onChange={(e) => {
                  setFormName(e.target.value);
                  setFormError(null);
                }}
                placeholder="claude"
                autoComplete="off"
                spellCheck={false}
              />
            </label>

            <label className="field">
              <span className="field-label">{t("shims.fieldRoute")}</span>
              <CustomSelect
                value={formRoute}
                options={routeOptions}
                searchable
                searchPlaceholder={t("rules.proxyTargetSearchPlaceholder")}
                emptySearchText={t("rules.proxyTargetSearchEmpty")}
                onChange={setFormRoute}
              />
            </label>
          </div>

          <div className="field">
            <span className="field-label">{t("shims.fieldTargetCommand")}</span>
            <div className="shims-target-row">
              <input
                type="text"
                className="input mono"
                value={formTargetCmd}
                onChange={(e) => {
                  setFormTargetCmd(e.target.value);
                  setFormError(null);
                }}
                placeholder={t("shims.fieldTargetPlaceholder")}
                autoComplete="off"
                spellCheck={false}
              />
              <Button
                disabled={detecting}
                onClick={() => void handleAutoDetect()}
              >
                <SearchIcon />
                <span>{detecting ? t("shims.detecting") : t("shims.detectBtn")}</span>
              </Button>
            </div>
            {candidates.length > 1 && (
              <div className="shims-candidate-list">
                {candidates.map((c) => (
                  <button
                    key={c.command_path}
                    type="button"
                    className={`shims-candidate-chip mono${
                      formTargetCmd === c.command_path ? " is-active" : ""
                    }`}
                    title={c.command_path}
                    onClick={() => setFormTargetCmd(c.command_path)}
                  >
                    {c.command_path}
                  </button>
                ))}
              </div>
            )}
          </div>

          {selectedCandidateShadowed && (
            <Banner
              tone="warn"
              compact
              icon={<AlertIcon />}
              title={t("shims.shadowBannerTitle")}
              description={t("shims.shadowBannerDesc")}
            />
          )}

          {/* Protection toggles */}
          <div className="rule-adv-net">
            <button
              type="button"
              className="rule-adv-net-toggle"
              onClick={() => setShowAdvanced((v) => !v)}
            >
              <div className="rule-adv-net-left">
                {showAdvanced ? <ChevronDownIcon /> : <ChevronRightIcon />}
                <span>{t("shims.protectionSectionTitle")}</span>
              </div>
              <div className="rule-adv-net-badges">
                {formFailClosed && <Badge tone="danger">{t("shims.tagStrict")}</Badge>}
                {!formIncludeChildren && <Badge tone="warn">{t("shims.tagRootOnly")}</Badge>}
                {formAllowQuic && <Badge tone="info">{t("shims.tagQuic")}</Badge>}
                {formBypassTailscale && <Badge tone="neutral">{t("shims.tagBypassTs")}</Badge>}
                {formBypassLan && <Badge tone="neutral">{t("shims.tagBypassLan")}</Badge>}
              </div>
            </button>
            <div className="rule-adv-net-body">
              <SettingRow
                icon={<LockIcon />}
                title={t("shims.toggleStrictTitle")}
                description={t("shims.toggleStrictDesc")}
                control={
                  <ToggleSwitch
                    size="sm"
                    checked={formFailClosed}
                    onChange={setFormFailClosed}
                    ariaLabel={t("shims.toggleStrictTitle")}
                  />
                }
              />
              <SettingRow
                icon={<LayersIcon />}
                title={t("shims.toggleChildrenTitle")}
                description={t("shims.toggleChildrenDesc")}
                control={
                  <ToggleSwitch
                    size="sm"
                    checked={formIncludeChildren}
                    onChange={setFormIncludeChildren}
                    ariaLabel={t("shims.toggleChildrenTitle")}
                  />
                }
              />
              <SettingRow
                icon={<ZapIcon />}
                title={t("shims.toggleQuicTitle")}
                description={t("shims.toggleQuicDesc")}
                control={
                  <ToggleSwitch
                    size="sm"
                    checked={formAllowQuic}
                    onChange={setFormAllowQuic}
                    ariaLabel={t("shims.toggleQuicTitle")}
                  />
                }
              />
              <SettingRow
                icon={<WifiIcon />}
                title={t("shims.toggleTailscaleTitle")}
                description={t("shims.toggleTailscaleDesc")}
                control={
                  <ToggleSwitch
                    size="sm"
                    checked={formBypassTailscale}
                    onChange={setFormBypassTailscale}
                    ariaLabel={t("shims.toggleTailscaleTitle")}
                  />
                }
              />
              <SettingRow
                icon={<GlobeIcon />}
                title={t("shims.toggleLanTitle")}
                description={t("shims.toggleLanDesc")}
                control={
                  <ToggleSwitch
                    size="sm"
                    checked={formBypassLan}
                    onChange={setFormBypassLan}
                    ariaLabel={t("shims.toggleLanTitle")}
                  />
                }
              />

              {showAdvanced && (
                <div className="shims-adv-fields">
                  <label className="field">
                    <span className="field-label">{t("shims.fieldCwd")}</span>
                    <input
                      type="text"
                      className="input mono"
                      value={formCwd}
                      onChange={(e) => setFormCwd(e.target.value)}
                      placeholder={t("shims.fieldCwdPlaceholder")}
                    />
                  </label>
                  <label className="field">
                    <span className="field-label">{t("shims.fieldExtraArgs")}</span>
                    <textarea
                      className="input mono shims-extra-args"
                      rows={2}
                      value={formExtraArgsText}
                      onChange={(e) => setFormExtraArgsText(e.target.value)}
                      placeholder={t("shims.fieldExtraArgsPlaceholder")}
                    />
                  </label>
                </div>
              )}
            </div>
          </div>

          {formError && (
            <Banner tone="danger" compact icon={<AlertIcon />} title={formError} />
          )}

          <div className="shims-form-actions">
            <Button
              variant="default"
              onClick={() => {
                setShowForm(false);
                resetForm();
              }}
            >
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="primary" disabled={saving}>
              {saving ? t("shims.savingBtn") : t("shims.saveBtn")}
            </Button>
          </div>
        </form>
      )}

      {/* Shim list */}
      {loading && !snapshot ? (
        <div className="shims-loading">{t("shims.loading")}</div>
      ) : shims.length === 0 ? (
        <EmptyState
          icon={<TerminalIcon />}
          title={t("shims.emptyTitle")}
          description={t("shims.emptyDesc")}
          actions={
            <Button variant="primary" size="sm" onClick={() => openCreateForm()}>
              <PlusIcon />
              <span>{t("shims.newBtn")}</span>
            </Button>
          }
        />
      ) : (
        <div className="shims-list">
          {shims.map((shim) => {
            const health = getShimHealthFlags(shim.name, doctor);
            const modeTags = formatShimModeTags(shim);
            const displayTarget = health.resolvedTarget ?? shim.target_command;
            return (
              <div
                key={shim.name}
                className={`shim-card${shim.enabled ? "" : " is-passthrough"}`}
              >
                <div className="shim-card-main">
                  <div className="shim-card-top">
                    <span className="shim-card-name mono">{shim.name}</span>
                    <Badge tone={shim.enabled ? "accent" : "neutral"}>
                      {shim.enabled ? t("shims.modeProxied") : t("shims.modePassthrough")}
                    </Badge>
                    <Badge tone="info">{formatRouteLabel(shim)}</Badge>
                    {health.shadowed && (
                      <Badge tone="warn" title={t("shims.shadowBannerDesc")}>
                        {t("shims.badgeShadowed")}
                      </Badge>
                    )}
                    {health.missingTarget && (
                      <Badge tone="danger">{t("shims.badgeMissingTarget")}</Badge>
                    )}
                    {(health.outdated || health.missingBinary) && (
                      <Badge tone="warn">{t("shims.badgeNeedsSync")}</Badge>
                    )}
                  </div>
                  <div className="shim-card-target mono" title={displayTarget}>
                    {displayTarget}
                  </div>
                  {modeTags.length > 0 && (
                    <div className="shim-card-tags">
                      {modeTags.map((tag) => (
                        <span key={tag} className={`shim-micro-tag is-${tag}`}>
                          {tag === "strict"
                            ? t("shims.tagStrict")
                            : tag === "root_only"
                              ? t("shims.tagRootOnly")
                              : tag === "quic"
                                ? t("shims.tagQuic")
                                : tag === "bypass_ts"
                                  ? t("shims.tagBypassTs")
                                  : t("shims.tagBypassLan")}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <div className="shim-card-actions">
                  <ToggleSwitch
                    size="sm"
                    checked={shim.enabled}
                    disabled={busyAction === `toggle:${shim.name}`}
                    onChange={(next) => void handleToggleShim(shim, next)}
                    ariaLabel={shim.name}
                  />
                  <button
                    type="button"
                    className="rule-icon-btn"
                    title={t("shims.editBtn")}
                    onClick={() => openEditForm(shim)}
                  >
                    <EditIcon />
                  </button>
                  <button
                    type="button"
                    className="rule-icon-btn is-danger"
                    title={t("shims.deleteBtn")}
                    onClick={() => setDeleteTarget(shim)}
                  >
                    <TrashIcon />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Delete confirmation modal */}
      <Modal
        open={deleteTarget !== null}
        title={t("shims.deleteModalTitle")}
        size="sm"
        bodyClassName="modal-body"
        onClose={() => {
          if (!deleting) setDeleteTarget(null);
        }}
        footer={
          <>
            <Button disabled={deleting} onClick={() => setDeleteTarget(null)}>
              {t("common.cancel")}
            </Button>
            <Button variant="danger" disabled={deleting} onClick={() => void handleConfirmDelete()}>
              {deleting ? t("shims.deletingBtn") : t("shims.deleteBtn")}
            </Button>
          </>
        }
      >
        <p className="shims-modal-text">
          {t("shims.deleteModalDesc", { name: deleteTarget?.name ?? "" })}
        </p>
      </Modal>

      {/* Doctor report modal */}
      <Modal
        open={doctorModalReport !== null}
        title={t("shims.doctorModalTitle")}
        bodyClassName="modal-body"
        onClose={() => setDoctorModalReport(null)}
        footer={
          <Button variant="primary" onClick={() => setDoctorModalReport(null)}>
            {t("common.close")}
          </Button>
        }
      >
        {doctorModalReport && (
          <div className="shims-doctor-body">
            <div className="shims-doctor-meta">
              <div className="shims-doctor-meta-row">
                <span className="shims-doctor-label">{t("shims.doctorSourceLabel")}</span>
                <span className="shims-doctor-meta-value mono">
                  {doctorModalReport.cli_source_path ?? t("shims.doctorSourceMissing")}
                </span>
              </div>
              <div className="shims-doctor-meta-row">
                <span className="shims-doctor-label">{t("shims.doctorStatusLabel")}</span>
                <Badge tone={doctorModalReport.healthy ? "accent" : "warn"}>
                  {doctorModalReport.healthy
                    ? t("shims.doctorHealthy")
                    : t("shims.doctorHasIssues", { count: doctorModalReport.issues.length })}
                </Badge>
              </div>
            </div>
            {doctorModalReport.issues.length === 0 ? (
              <div className="shims-doctor-ok">
                <CheckCircleIcon />
                <span>{t("shims.doctorAllGood")}</span>
              </div>
            ) : (
              <div className="shims-doctor-issues">
                {doctorModalReport.issues.map((issue, idx) => {
                  const formatted = formatShimDoctorIssue(issue, t);
                  const severityKey =
                    issue.severity === "error"
                      ? "shims.doctorSeverity.error"
                      : issue.severity === "warning"
                        ? "shims.doctorSeverity.warning"
                        : "shims.doctorSeverity.info";
                  return (
                    <div key={`${issue.code}-${idx}`} className="shims-doctor-issue">
                      <Badge
                        tone={
                          issue.severity === "error"
                            ? "danger"
                            : issue.severity === "warning"
                              ? "warn"
                              : "info"
                        }
                      >
                        {t(severityKey)}
                      </Badge>
                      <div className="shims-doctor-issue-text">
                        <div className="shims-doctor-issue-msg">
                          {issue.shim_name && (
                            <span className="mono shims-issue-name">[{issue.shim_name}] </span>
                          )}
                          {formatted.message}
                        </div>
                        {formatted.detail && (
                          <div className="shims-doctor-issue-detail mono">{formatted.detail}</div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
