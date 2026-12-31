import { useMemo, useState, type FormEvent } from "react";
import { api } from "../api";
import { buildCustomProxyGroupOptions } from "../customProxyGroupHelpers";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  formatPresetConflictError,
  isPresetChangedConflict,
} from "../presetConflict";
import {
  BUILTIN_TEMPLATE_CLASH_FILTER_ID,
  BUILTIN_TEMPLATE_CLASH_MINIMAL_ID,
  MAX_PRESET_NAME_CHARS,
  formatCrossProfileTargetDisplay,
  getEffectiveAutomationRules,
  isCrossProfileMihomoName,
  parseCustomProxyMihomoName,
  type AutomationConfig,
  type DefaultAppPolicy,
  type EngineStatus,
  type MihomoMode,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type PresetRegistrySnapshot,
  type PresetSummary,
  type RoutingTemplate,
} from "../types";
import {
  AlertIcon,
  CheckCircleIcon,
  CopyIcon,
  EditIcon,
  PlusIcon,
  ShieldIcon,
  SlidersIcon,
  TrashIcon,
} from "../components/Icons";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  Modal,
  PageHeader,
  SegmentedControl,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

interface PresetsPageProps {
  status: EngineStatus | null;
  snapshot: PresetRegistrySnapshot | null;
  automationConfig: AutomationConfig | null;
  profiles: MihomoProfile[];
  routingTemplates: RoutingTemplate[];
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshAll: () => Promise<void>;
  onError: (msg: string | null) => void;
}

type DefaultPolicyKind = "direct" | "proxy" | "block";
type CreateMethod = "blank" | "clone";

export function PresetsPage({
  status,
  snapshot,
  automationConfig,
  profiles,
  routingTemplates,
  mihomoProxiesSnap,
  serviceOffline,
  adminUnavailable,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  t,
  onRefreshAll,
  onError,
}: PresetsPageProps) {
  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{
    tone: "accent" | "warn";
    text: string;
  } | null>(null);

  // Create / Edit Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingPreset, setEditingPreset] = useState<PresetSummary | null>(null);
  const [nameInput, setNameInput] = useState("");
  const [createMethod, setCreateMethod] = useState<CreateMethod>("blank");
  const [cloneFromId, setCloneFromId] = useState<string>("");
  const [policyType, setPolicyType] = useState<DefaultPolicyKind>("direct");
  const [policyTarget, setPolicyTarget] = useState<string>("");
  const [policyAllowQuic, setPolicyAllowQuic] = useState(false);
  const [profileIdInput, setProfileIdInput] = useState<string>("");
  const [templateIdInput, setTemplateIdInput] = useState<string>("");
  const [mihomoModeInput, setMihomoModeInput] = useState<MihomoMode>("rule");
  const [allowStandardSwitch, setAllowStandardSwitch] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [modalSnapshotToken, setModalSnapshotToken] = useState<{
    expectedPresetId: string | null;
    expectedRevision: number | null;
  }>({ expectedPresetId: null, expectedRevision: null });

  // Duplicate Modal state
  const [dupSource, setDupSource] = useState<PresetSummary | null>(null);
  const [dupNameInput, setDupNameInput] = useState("");
  const [dupSubmitting, setDupSubmitting] = useState(false);
  const [dupError, setDupError] = useState<string | null>(null);

  // Delete Confirmation Modal state
  const [pendingDelete, setPendingDelete] = useState<PresetSummary | null>(null);

  const presets = snapshot?.presets ?? [];
  const activePresetId =
    snapshot?.active_preset_id ?? status?.active_preset_id ?? null;
  const blockIpv6OnProxy = status?.config.block_ipv6_on_proxy ?? true;

  const resolveTemplateTitle = (tpl: RoutingTemplate): string => {
    if (tpl.id === BUILTIN_TEMPLATE_CLASH_FILTER_ID) {
      return t("routing.builtinFilterName");
    }
    if (tpl.id === BUILTIN_TEMPLATE_CLASH_MINIMAL_ID) {
      return t("routing.builtinMinimalName");
    }
    return tpl.name;
  };

  const resolveTemplateLabelById = (
    templateId?: string | null,
    fallbackName?: string | null,
  ): string => {
    if (!templateId) return t("presets.templateSubDefault");
    const found = routingTemplates.find((tpl) => tpl.id === templateId);
    if (found) return resolveTemplateTitle(found);
    return fallbackName || templateId;
  };

  const formatModeLabel = (mode: MihomoMode): string => {
    switch (mode) {
      case "global":
        return t("mihomo.modeGlobalShort");
      case "direct":
        return t("mihomo.modeDirectShort");
      default:
        return t("mihomo.modeRuleShort");
    }
  };

  const customProxyGroups = status?.config.custom_proxy_groups ?? [];
  const proxyTargetOptions = useMemo<SelectOption[]>(() => {
    const customGroupOpts = buildCustomProxyGroupOptions(
      customProxyGroups,
      t("rules.customGroupOptGroup"),
      mihomoProxiesSnap?.groups,
    );
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) =>
        !g.hidden &&
        g.name !== "GLOBAL" &&
        !customGroupOpts.nameSet.has(g.name),
    );
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n) && !isCrossProfileMihomoName(n),
    );
    const opts: SelectOption[] = [
      { value: "", label: t("presets.proxyTargetAuto") },
      ...customGroupOpts.options,
      ...groups.map((g) => ({
        value: g.name,
        group: t("rules.mihomoGroupOptGroup"),
        label: `${g.name} (${g.now || g.group_type})`,
      })),
      { value: "GLOBAL", group: t("rules.mihomoGroupOptGroup"), label: "GLOBAL" },
      ...bindableNodes.map((nodeName) => {
        const node = mihomoProxiesSnap?.nodes[nodeName];
        return {
          value: nodeName,
          group: t("rules.mihomoNodeOptGroup"),
          label: node ? `${nodeName} (${node.proxy_type})` : nodeName,
        };
      }),
    ];
    const trimmedTarget = policyTarget.trim();
    if (trimmedTarget && !opts.some((o) => o.value === trimmedTarget)) {
      opts.push({
        value: trimmedTarget,
        label:
          formatCrossProfileTargetDisplay(trimmedTarget, profiles) ??
          trimmedTarget,
      });
    }
    return opts;
  }, [customProxyGroups, mihomoProxiesSnap, policyTarget, profiles, t]);

  const profileOptions = useMemo<SelectOption[]>(() => {
    const opts: SelectOption[] = [
      { value: "", label: t("presets.noProfileOption") },
      ...profiles.map((p) => ({
        value: p.id,
        label: p.name,
      })),
    ];
    if (profileIdInput && !opts.some((o) => o.value === profileIdInput)) {
      opts.push({ value: profileIdInput, label: profileIdInput });
    }
    return opts;
  }, [profiles, profileIdInput, t]);

  const templateOptions = useMemo<SelectOption[]>(() => {
    const opts: SelectOption[] = [
      { value: "", label: t("presets.templateSubDefault") },
      ...routingTemplates.map((tpl) => ({
        value: tpl.id,
        label: resolveTemplateTitle(tpl),
      })),
    ];
    if (templateIdInput && !opts.some((o) => o.value === templateIdInput)) {
      opts.push({ value: templateIdInput, label: templateIdInput });
    }
    return opts;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routingTemplates, templateIdInput, t]);

  const cloneSourceOptions = useMemo<SelectOption[]>(
    () =>
      presets.map((p) => ({
        value: p.id,
        label: p.name,
      })),
    [presets],
  );

  const captureConcurrencyToken = () => ({
    expectedPresetId: snapshot?.active_preset_id ?? status?.active_preset_id ?? null,
    expectedRevision: snapshot?.revision ?? status?.presets_revision ?? null,
  });

  const openCreateModal = () => {
    if (adminUnavailable || serviceOffline) return;
    setEditingPreset(null);
    setNameInput("");
    setCreateMethod("blank");
    const defaultCloneSource =
      presets.find((p) => p.id === activePresetId)?.id ?? presets[0]?.id ?? "";
    setCloneFromId(defaultCloneSource);
    setPolicyType("direct");
    setPolicyTarget("");
    setPolicyAllowQuic(false);
    setProfileIdInput(
      status?.mihomo?.active_profile_id ?? profiles[0]?.id ?? "",
    );
    setTemplateIdInput(status?.mihomo?.active_routing_template_id ?? "");
    setMihomoModeInput(status?.mihomo?.config.mode ?? "rule");
    setAllowStandardSwitch(false);
    setModalError(null);
    setModalSnapshotToken(captureConcurrencyToken());
    setModalOpen(true);
  };

  const applyPresetToForm = (preset: PresetSummary) => {
    if (preset.default_app_policy.type === "proxy") {
      setPolicyType("proxy");
      setPolicyTarget(preset.default_app_policy.mihomo_target ?? "");
      setPolicyAllowQuic(Boolean(preset.default_app_policy.allow_quic));
    } else if (preset.default_app_policy.type === "block") {
      setPolicyType("block");
      setPolicyTarget("");
      setPolicyAllowQuic(false);
    } else {
      setPolicyType("direct");
      setPolicyTarget("");
      setPolicyAllowQuic(false);
    }
    setProfileIdInput(preset.active_profile_id ?? "");
    setTemplateIdInput(preset.active_routing_template_id ?? "");
    setMihomoModeInput(preset.mihomo_mode ?? "rule");
    setAllowStandardSwitch(Boolean(preset.allow_standard_user_switch));
  };

  const openEditModal = (preset: PresetSummary) => {
    if (adminUnavailable || serviceOffline) return;
    setEditingPreset(preset);
    setNameInput(preset.name);
    setCreateMethod("blank");
    setCloneFromId("");
    applyPresetToForm(preset);
    setModalError(null);
    setModalSnapshotToken(captureConcurrencyToken());
    setModalOpen(true);
  };

  const handleSelectCloneSource = (sourceId: string) => {
    setCloneFromId(sourceId);
    const source = presets.find((p) => p.id === sourceId);
    if (source) {
      applyPresetToForm(source);
      setAllowStandardSwitch(false);
    }
  };

  const handleCreateMethodChange = (next: CreateMethod) => {
    setCreateMethod(next);
    if (next === "clone") {
      const targetId =
        cloneFromId ||
        presets.find((p) => p.id === activePresetId)?.id ||
        presets[0]?.id ||
        "";
      if (targetId) {
        handleSelectCloneSource(targetId);
      }
    }
  };

  const buildDefaultAppPolicy = (): DefaultAppPolicy => {
    if (policyType === "proxy") {
      const target = policyTarget.trim();
      return {
        type: "proxy",
        mihomo_target: target ? target : null,
        allow_quic: policyAllowQuic,
      };
    }
    if (policyType === "block") {
      return { type: "block" };
    }
    return { type: "direct" };
  };

  const handleSubmitModal = async (ev: FormEvent) => {
    ev.preventDefault();
    if (submitting || adminUnavailable) return;
    const trimmedName = nameInput.trim();
    if (!trimmedName) {
      setModalError(t("presets.errNameRequired"));
      return;
    }

    setModalError(null);
    onError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      const res = await api.savePreset({
        preset: {
          id: editingPreset ? editingPreset.id : null,
          name: trimmedName,
          default_app_policy: buildDefaultAppPolicy(),
          active_profile_id: profileIdInput || null,
          active_routing_template_id: templateIdInput || null,
          mihomo_mode: mihomoModeInput,
          allow_standard_user_switch: allowStandardSwitch,
        },
        cloneFromId:
          !editingPreset && createMethod === "clone" && cloneFromId
            ? cloneFromId
            : null,
        expectedPresetId: modalSnapshotToken.expectedPresetId,
        expectedRevision: modalSnapshotToken.expectedRevision,
      });
      setModalOpen(false);
      await onRefreshAll();
      if (res.apply_error) {
        setNotice({
          tone: "warn",
          text: `${t("presets.savedNotice", { name: res.preset.name })} (${res.apply_error})`,
        });
      } else {
        setNotice({
          tone: "accent",
          text: t("presets.savedNotice", { name: res.preset.name }),
        });
      }
    } catch (err) {
      if (isPresetChangedConflict(err)) {
        const msg = formatPresetConflictError(err, t);
        setModalError(msg);
        onError(msg);
        await onRefreshAll();
      } else {
        setModalError(String(err));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleActivate = async (preset: PresetSummary) => {
    if (busyId || serviceOffline) return;
    onError(null);
    setNotice(null);
    setBusyId(preset.id);
    try {
      const res = await api.switchPreset(preset.id);
      await onRefreshAll();
      if (res.apply_error) {
        setNotice({
          tone: "warn",
          text: t("presets.switchApplyErrPrefix", { error: res.apply_error }),
        });
      } else if (res.warnings && res.warnings.length > 0) {
        setNotice({
          tone: "warn",
          text: t("presets.switchWarningPrefix", {
            warnings: res.warnings.join("；"),
          }),
        });
      } else {
        setNotice({
          tone: "accent",
          text: t("presets.switchedNotice", { name: preset.name }),
        });
      }
    } catch (err) {
      onError(formatPresetConflictError(err, t));
      await onRefreshAll();
    } finally {
      setBusyId(null);
    }
  };

  const openDuplicateModal = (preset: PresetSummary) => {
    if (adminUnavailable || serviceOffline) return;
    setDupSource(preset);
    setDupNameInput(t("presets.dupNameDefault", { name: preset.name }));
    setDupError(null);
  };

  const handleConfirmDuplicate = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!dupSource || dupSubmitting || adminUnavailable) return;
    const trimmed = dupNameInput.trim();
    if (!trimmed) {
      setDupError(t("presets.errNameRequired"));
      return;
    }
    setDupSubmitting(true);
    setDupError(null);
    onError(null);
    setNotice(null);
    try {
      const res = await api.duplicatePreset(dupSource.id, trimmed);
      setDupSource(null);
      await onRefreshAll();
      setNotice({
        tone: "accent",
        text: t("presets.savedNotice", { name: res.preset.name }),
      });
    } catch (err) {
      setDupError(String(err));
    } finally {
      setDupSubmitting(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete || busyId || adminUnavailable) return;
    const target = pendingDelete;
    setPendingDelete(null);
    onError(null);
    setNotice(null);
    setBusyId(target.id);
    try {
      await api.deletePreset(target.id);
      await onRefreshAll();
      setNotice({ tone: "accent", text: t("presets.deletedNotice") });
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyId(null);
    }
  };

  const pendingDeleteReferencedByAutomation = Boolean(
    pendingDelete &&
      getEffectiveAutomationRules(automationConfig).some(
        (rule) => rule.target_preset_id === pendingDelete.id,
      ),
  );

  const activePresetName =
    presets.find((p) => p.id === activePresetId || p.is_active)?.name ?? null;

  return (
    <>
      <PageHeader
        title={t("presets.title")}
        subtitle={
          presets.length > 0
            ? activePresetName
              ? t("presets.headerSummary", {
                  count: presets.length,
                  active: activePresetName,
                })
              : t("presets.headerSummaryNoActive", { count: presets.length })
            : undefined
        }
        actions={
          <Button
            variant="primary"
            disabled={serviceOffline || busyId !== null || (adminLocked ? relaunchingAdmin : adminUnavailable)}
            uacLocked={adminLocked && !serviceOffline && busyId === null}
            onUacElevate={onRelaunchAsAdmin}
            title={adminTip}
            onClick={openCreateModal}
          >
            <PlusIcon />
            <span>{t("presets.newBtn")}</span>
          </Button>
        }
      />

      {notice && (
        <Banner
          tone={notice.tone}
          compact
          icon={notice.tone === "warn" ? <AlertIcon /> : <CheckCircleIcon />}
          description={notice.text}
          actions={
            <Button size="sm" onClick={() => setNotice(null)}>
              {t("common.close")}
            </Button>
          }
        />
      )}

      {presets.length === 0 ? (
        <EmptyState
          card
          icon={<SlidersIcon width={28} height={28} />}
          title={t("presets.emptyTitle")}
          description={t("presets.emptyDesc")}
        />
      ) : (
        <div className="table-card">
          <div className="presets-list">
            <div className="presets-table-head">
              <span>{t("presets.colName")}</span>
              <span>{t("presets.colPolicy")}</span>
              <span>{t("presets.colProfileRouting")}</span>
              <span className="preset-head-status">{t("presets.colStatus")}</span>
              <span aria-hidden="true" />
            </div>

            {presets.map((preset) => {
              const isActive = preset.id === activePresetId || preset.is_active;
              const anyBusy = busyId !== null;
              const hasMissingRefs =
                !preset.profile_valid ||
                !preset.template_valid ||
                !preset.proxies_valid;
              const standardBlocked =
                isElevated === false && !preset.allow_standard_user_switch;
              const activateUac = adminLocked && !serviceOffline && !anyBusy && !hasMissingRefs && standardBlocked;
              const activateDisabled =
                serviceOffline || anyBusy || hasMissingRefs || (standardBlocked && (activateUac ? relaunchingAdmin : true));
              const activateTitle = hasMissingRefs
                ? t("presets.cannotActivateMissing")
                : !serviceOffline && standardBlocked
                  ? t("presets.standardUserNoSwitchTip")
                  : undefined;

              const policyLane =
                preset.default_app_policy.type === "proxy"
                  ? "proxy"
                  : preset.default_app_policy.type === "block"
                    ? "block"
                    : "direct";
              const policyLabel =
                preset.default_app_policy.type === "proxy"
                  ? t("dash.defaultPolicyProxyBadge")
                  : preset.default_app_policy.type === "block"
                    ? t("dash.defaultPolicyBlockBadge")
                    : t("dash.defaultPolicyDirectBadge");
              const proxyTargetLabel =
                preset.default_app_policy.type === "proxy"
                  ? formatCrossProfileTargetDisplay(
                      preset.default_app_policy.mihomo_target,
                      profiles,
                    ) ||
                    preset.default_app_policy.mihomo_target ||
                    t("presets.proxyTargetAuto")
                  : null;

              const deleteUac =
                adminLocked && !serviceOffline && !anyBusy && !preset.is_builtin && !isActive;
              const deleteDisabled =
                serviceOffline ||
                anyBusy ||
                preset.is_builtin ||
                isActive ||
                (adminLocked ? relaunchingAdmin : adminUnavailable);
              const deleteTitle = preset.is_builtin
                ? t("presets.deleteBuiltinTip")
                : isActive
                  ? t("presets.deleteActiveTip")
                  : getAdminRequiredTooltip(t, adminLocked, {
                      actionLabel: t("presets.deleteBtn"),
                      fallbackTitle: t("presets.deleteBtn"),
                    });

              const editDuplicateUac = adminLocked && !serviceOffline && !anyBusy;
              const editDuplicateDisabled =
                serviceOffline ||
                anyBusy ||
                (adminLocked ? relaunchingAdmin : adminUnavailable);
              const editDuplicateTitle = (labelKey: TranslationKey) =>
                getAdminRequiredTooltip(t, adminLocked, {
                  actionLabel: t(labelKey),
                  fallbackTitle: t(labelKey),
                });

              const profileLabel = preset.active_profile_id
                ? preset.active_profile_name || preset.active_profile_id
                : t("presets.noProfileOption");
              const templateLabel = resolveTemplateLabelById(
                preset.active_routing_template_id,
                preset.active_routing_template_name,
              );

              const metaItems: string[] = [
                t("presets.metaRules", { count: preset.rules_count }),
                t("presets.metaMode", {
                  mode: formatModeLabel(preset.mihomo_mode),
                }),
              ];
              if (preset.group_selections_count > 0) {
                metaItems.push(
                  t("presets.metaSelections", {
                    count: preset.group_selections_count,
                  }),
                );
              } else if (
                preset.group_selections_state ===
                "legacy_migrated_pending_capture"
              ) {
                metaItems.push(t("presets.metaSelectionsPending"));
              }

              const metaText = metaItems.join(" · ");

              return (
                <div
                  key={preset.id}
                  className={`preset-row ${isActive ? "is-active" : ""}`}
                >
                  <div className="preset-col-name">
                    <span
                      className={`preset-row-icon ${isActive ? "is-active" : ""}`}
                    >
                      <SlidersIcon width={15} height={15} />
                    </span>
                    <div className="preset-name-body">
                      <div className="preset-name-line">
                        <span className="preset-row-title" title={preset.name}>
                          {preset.name}
                        </span>
                        {preset.is_builtin && (
                          <Badge tone="neutral">
                            {t("presets.badgeBuiltin")}
                          </Badge>
                        )}
                        {preset.allow_standard_user_switch && (
                          <Badge tone="info">
                            {t("presets.badgeStandardAllowed")}
                          </Badge>
                        )}
                        {!preset.profile_valid && (
                          <Badge tone="danger">
                            {t("presets.badgeMissingProfile")}
                          </Badge>
                        )}
                        {!preset.template_valid && (
                          <Badge tone="danger">
                            {t("presets.badgeMissingTemplate")}
                          </Badge>
                        )}
                        {!preset.proxies_valid && (
                          <Badge tone="danger">
                            {t("presets.badgeMissingProxy")}
                          </Badge>
                        )}
                      </div>
                      <span className="preset-row-sub" title={metaText}>
                        {metaText}
                      </span>
                      {preset.reference_errors.length > 0 ? (
                        <div className="preset-row-error selectable">
                          {preset.reference_errors.join(" · ")}
                        </div>
                      ) : standardBlocked && !isActive ? (
                        <div className="preset-row-hint">
                          {t("presets.standardUserNoSwitchTip")}
                        </div>
                      ) : null}
                    </div>
                  </div>

                  <div className="preset-col-policy">
                    <span className="preset-policy-line">
                      <span className={`preset-policy-dot is-${policyLane}`} />
                      <span className="preset-cell-primary">{policyLabel}</span>
                    </span>
                    {proxyTargetLabel && (
                      <span
                        className="preset-cell-sub"
                        title={proxyTargetLabel}
                      >
                        {proxyTargetLabel}
                      </span>
                    )}
                  </div>

                  <div className="preset-col-routing">
                    <span
                      className={`preset-cell-primary ${
                        !preset.profile_valid
                          ? "is-danger"
                          : !preset.active_profile_id
                            ? "is-muted"
                            : ""
                      }`}
                      title={profileLabel}
                    >
                      {profileLabel}
                    </span>
                    <span
                      className={`preset-cell-sub ${
                        !preset.template_valid ? "is-danger" : ""
                      }`}
                      title={templateLabel}
                    >
                      {templateLabel}
                    </span>
                  </div>

                  <div className="preset-col-status">
                    {isActive ? (
                      <span className="preset-active-indicator">
                        <span className="preset-active-dot" />
                        <span>{t("presets.badgeActive")}</span>
                      </span>
                    ) : (
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={activateDisabled}
                        uacLocked={activateUac}
                        onUacElevate={onRelaunchAsAdmin}
                        title={activateTitle}
                        onClick={() => void handleActivate(preset)}
                      >
                        {busyId === preset.id
                          ? t("presets.activatingBtn")
                          : t("presets.activateBtn")}
                      </Button>
                    )}
                  </div>

                  <div className="preset-col-actions">
                    <div className="rule-actions-cell">
                      <Button
                        variant="ghost"
                        size="sm"
                        iconOnly
                        className="rule-icon-btn"
                        disabled={editDuplicateDisabled}
                        uacLocked={editDuplicateUac}
                        onUacElevate={onRelaunchAsAdmin}
                        title={editDuplicateTitle("presets.editBtn")}
                        aria-label={t("presets.editBtn")}
                        onClick={() => openEditModal(preset)}
                      >
                        <EditIcon width={15} height={15} />
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        iconOnly
                        className="rule-icon-btn"
                        disabled={editDuplicateDisabled}
                        uacLocked={editDuplicateUac}
                        onUacElevate={onRelaunchAsAdmin}
                        title={editDuplicateTitle("presets.duplicateBtn")}
                        aria-label={t("presets.duplicateBtn")}
                        onClick={() => openDuplicateModal(preset)}
                      >
                        <CopyIcon width={15} height={15} />
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        iconOnly
                        className="rule-icon-btn is-danger"
                        disabled={deleteDisabled}
                        uacLocked={deleteUac}
                        onUacElevate={onRelaunchAsAdmin}
                        title={deleteTitle}
                        aria-label={t("presets.deleteBtn")}
                        onClick={() => setPendingDelete(preset)}
                      >
                        <TrashIcon width={15} height={15} />
                      </Button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Create / Edit Preset Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        preventClose={submitting}
        title={
          editingPreset
            ? t("presets.modalEditTitle")
            : t("presets.modalCreateTitle")
        }
        headerActions={
          <Button
            size="sm"
            disabled={submitting}
            onClick={() => setModalOpen(false)}
          >
            {t("common.close")}
          </Button>
        }
      >
        <form className="modal-form" onSubmit={(ev) => void handleSubmitModal(ev)}>
          <div className="modal-body">
            <div className="form-grid">
              <div className="field span-2">
                <label className="field-label">{t("presets.nameLabel")}</label>
                <input
                  className="input"
                  type="text"
                  maxLength={MAX_PRESET_NAME_CHARS}
                  required
                  value={nameInput}
                  onChange={(e) => setNameInput(e.target.value)}
                  placeholder={t("presets.namePlaceholder")}
                />
              </div>

              {!editingPreset && (
                <>
                  <div className="field">
                    <label className="field-label">
                      {t("presets.createModeLabel")}
                    </label>
                    <SegmentedControl<CreateMethod>
                      value={createMethod}
                      onChange={handleCreateMethodChange}
                      options={[
                        { value: "blank", label: t("presets.createBlank") },
                        { value: "clone", label: t("presets.createClone") },
                      ]}
                    />
                  </div>
                  {createMethod === "clone" && (
                    <div className="field">
                      <label className="field-label">
                        {t("presets.cloneSourceLabel")}
                      </label>
                      <CustomSelect
                        fullWidth
                        value={cloneFromId}
                        onChange={handleSelectCloneSource}
                        options={cloneSourceOptions}
                      />
                    </div>
                  )}
                </>
              )}

              <div className="field span-2">
                <label className="field-label">
                  {t("presets.defaultPolicyLabel")}
                </label>
                <SegmentedControl<DefaultPolicyKind>
                  value={policyType}
                  onChange={setPolicyType}
                  options={[
                    { value: "direct", label: t("presets.policyDirect") },
                    { value: "proxy", label: t("presets.policyProxy") },
                    { value: "block", label: t("presets.policyBlock") },
                  ]}
                />
              </div>

              {policyType === "proxy" && (
                <>
                  <div className="field span-2">
                    <label className="field-label">
                      {t("presets.proxyTargetLabel")}
                    </label>
                    <CustomSelect
                      fullWidth
                      searchable
                      value={policyTarget}
                      onChange={setPolicyTarget}
                      options={proxyTargetOptions}
                    />
                  </div>
                  <div className="span-2 switch-row">
                    <div>
                      <div className="switch-title">
                        {t("presets.allowQuicTitle")}
                      </div>
                      <div className="switch-desc">
                        {t("presets.allowQuicDesc")}
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={policyAllowQuic}
                      onChange={setPolicyAllowQuic}
                      ariaLabel={t("presets.allowQuicTitle")}
                    />
                  </div>
                  {!blockIpv6OnProxy && (
                    <div className="span-2 inline-hint warn" style={{ marginTop: 0 }}>
                      {t("presets.ipv6WarnHint")}
                    </div>
                  )}
                </>
              )}

              {(policyType === "proxy" || policyType === "block") && (
                <div className="span-2 inline-hint" style={{ marginTop: 0 }}>
                  {t("presets.systemExemptionHint")}
                </div>
              )}

              <div className="field">
                <label className="field-label">
                  {t("presets.profileLabel")}
                </label>
                <CustomSelect
                  fullWidth
                  value={profileIdInput}
                  onChange={setProfileIdInput}
                  options={profileOptions}
                />
              </div>

              <div className="field">
                <label className="field-label">
                  {t("presets.templateLabel")}
                </label>
                <CustomSelect
                  fullWidth
                  value={templateIdInput}
                  onChange={setTemplateIdInput}
                  options={templateOptions}
                />
              </div>

              <div className="field span-2">
                <label className="field-label">{t("presets.modeLabel")}</label>
                <SegmentedControl<MihomoMode>
                  value={mihomoModeInput}
                  onChange={setMihomoModeInput}
                  options={[
                    { value: "rule", label: t("mihomo.modeRuleShort") },
                    { value: "global", label: t("mihomo.modeGlobalShort") },
                    { value: "direct", label: t("mihomo.modeDirectShort") },
                  ]}
                />
              </div>

              <div className="span-2 switch-row">
                <div>
                  <div className="switch-title">
                    {t("presets.allowStandardTitle")}
                  </div>
                  <div className="switch-desc">
                    {t("presets.allowStandardDesc")}
                  </div>
                </div>
                <ToggleSwitch
                  checked={allowStandardSwitch}
                  onChange={setAllowStandardSwitch}
                  ariaLabel={t("presets.allowStandardTitle")}
                />
              </div>
            </div>
          </div>

          <div className="modal-footer">
            {modalError && (
              <div
                className="inline-hint danger selectable"
                style={{ flex: "1 0 100%", marginTop: 0 }}
              >
                {modalError}
              </div>
            )}
            <Button disabled={submitting} onClick={() => setModalOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="primary" disabled={submitting}>
              {submitting
                ? t("presets.savingBtn")
                : editingPreset
                  ? t("presets.saveBtn")
                  : t("presets.createBtn")}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Duplicate Preset Modal */}
      <Modal
        open={Boolean(dupSource)}
        onClose={() => setDupSource(null)}
        preventClose={dupSubmitting}
        cardClassName="is-compact"
        title={t("presets.modalDupTitle")}
      >
        <form
          className="modal-form"
          onSubmit={(ev) => void handleConfirmDuplicate(ev)}
        >
          <div className="modal-body">
            <div className="form-grid">
              {dupSource && (
                <div className="field span-2">
                  <label className="field-label">
                    {t("presets.dupSourceLabel")}
                  </label>
                  <input
                    className="input"
                    type="text"
                    readOnly
                    disabled
                    value={dupSource.name}
                  />
                </div>
              )}
              <div className="field span-2">
                <label className="field-label">
                  {t("presets.dupNewNameLabel")}
                </label>
                <input
                  className="input"
                  type="text"
                  maxLength={MAX_PRESET_NAME_CHARS}
                  required
                  value={dupNameInput}
                  onChange={(e) => setDupNameInput(e.target.value)}
                />
              </div>
            </div>
          </div>
          <div className="modal-footer">
            {dupError && (
              <div
                className="inline-hint danger selectable"
                style={{ flex: "1 0 100%", marginTop: 0 }}
              >
                {dupError}
              </div>
            )}
            <Button disabled={dupSubmitting} onClick={() => setDupSource(null)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="primary" disabled={dupSubmitting}>
              {dupSubmitting ? t("presets.savingBtn") : t("presets.duplicateBtn")}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation Modal */}
      <Modal
        open={Boolean(pendingDelete)}
        onClose={() => setPendingDelete(null)}
        preventClose={busyId !== null}
        cardClassName="is-compact"
        title={t("presets.confirmDeleteTitle")}
        bodyClassName="modal-body-pad"
        footer={
          <>
            <Button
              disabled={busyId !== null}
              onClick={() => setPendingDelete(null)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={busyId !== null}
              onClick={() => void handleConfirmDelete()}
            >
              {t("presets.deleteBtn")}
            </Button>
          </>
        }
      >
        <div className="banner-desc-stack">
          {pendingDelete && (
            <span>
              {t("presets.confirmDeleteDesc", { name: pendingDelete.name })}
            </span>
          )}
          {pendingDeleteReferencedByAutomation && (
            <div className="inline-hint warn">
              {t("presets.confirmDeleteRefWarn")}
            </div>
          )}
        </div>
      </Modal>
    </>
  );
}
