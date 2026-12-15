import { useMemo, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  formatPresetConflictError,
  isPresetChangedConflict,
} from "../presetConflict";
import {
  BUILTIN_TEMPLATE_CLASH_FILTER_ID,
  BUILTIN_TEMPLATE_CLASH_MINIMAL_ID,
  MAX_PRESET_NAME_CHARS,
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

  const proxyTargetOptions = useMemo<SelectOption[]>(() => {
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) => !g.hidden && g.name !== "GLOBAL",
    );
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n),
    );
    const opts: SelectOption[] = [
      { value: "", label: t("presets.proxyTargetAuto") },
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
      opts.push({ value: trimmedTarget, label: trimmedTarget });
    }
    return opts;
  }, [mihomoProxiesSnap, policyTarget, t]);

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
      automationConfig?.wifi_rules.some(
        (rule) => rule.target_preset_id === pendingDelete.id,
      ),
  );

  return (
    <>
      <PageHeader
        title={t("presets.title")}
        actions={
          <Button
            variant="primary"
            disabled={serviceOffline || adminUnavailable || busyId !== null}
            title={
              adminUnavailable && isElevated === false
                ? t("presets.standardUserNoSwitchTip")
                : undefined
            }
            onClick={openCreateModal}
          >
            <PlusIcon />
            <span>{t("presets.newBtn")}</span>
          </Button>
        }
      />

      {isElevated === false && !serviceOffline && (
        <Banner
          tone="info"
          icon={<ShieldIcon />}
          title={t("presets.standardUserReadOnlyBannerTitle")}
          description={t("presets.standardUserReadOnlyBannerDesc")}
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
        <div className="profiles-grid">
          {presets.map((preset) => {
            const isActive = preset.id === activePresetId || preset.is_active;
            const anyBusy = busyId !== null;
            const hasMissingRefs =
              !preset.profile_valid ||
              !preset.template_valid ||
              !preset.proxies_valid;
            const standardBlocked =
              isElevated === false && !preset.allow_standard_user_switch;
            const activateDisabled =
              serviceOffline || anyBusy || hasMissingRefs || standardBlocked;
            const activateTitle = hasMissingRefs
              ? t("presets.cannotActivateMissing")
              : standardBlocked
                ? t("presets.standardUserNoSwitchTip")
                : undefined;

            const policyBadge =
              preset.default_app_policy.type === "proxy"
                ? { tone: "info" as const, label: t("dash.defaultPolicyProxyBadge") }
                : preset.default_app_policy.type === "block"
                  ? { tone: "danger" as const, label: t("dash.defaultPolicyBlockBadge") }
                  : { tone: "accent" as const, label: t("dash.defaultPolicyDirectBadge") };

            const deleteDisabled =
              serviceOffline ||
              adminUnavailable ||
              anyBusy ||
              preset.is_builtin ||
              isActive;
            const deleteTitle = preset.is_builtin
              ? t("presets.deleteBuiltinTip")
              : isActive
                ? t("presets.deleteActiveTip")
                : adminUnavailable && isElevated === false
                  ? t("presets.standardUserNoSwitchTip")
                  : undefined;

            return (
              <div
                key={preset.id}
                className={`profile-card ${isActive ? "is-active" : ""}`}
              >
                <div className="profile-card-head">
                  <div className="profile-card-title-group">
                    <span
                      className={`profile-type-icon ${
                        preset.is_builtin ? "is-local" : "is-remote"
                      }`}
                    >
                      <SlidersIcon width={15} height={15} />
                    </span>
                    <div className="profile-card-titles">
                      <div className="profile-card-name" title={preset.name}>
                        {preset.name}
                      </div>
                      <div className="profile-card-badges">
                        {isActive && (
                          <Badge tone="accent">
                            <CheckCircleIcon width={12} height={12} />
                            <span>{t("presets.badgeActive")}</span>
                          </Badge>
                        )}
                        {preset.is_builtin && (
                          <Badge tone="neutral">{t("presets.badgeBuiltin")}</Badge>
                        )}
                        <Badge tone={policyBadge.tone}>{policyBadge.label}</Badge>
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
                        {preset.allow_standard_user_switch && (
                          <Badge tone="info">
                            {t("presets.badgeStandardAllowed")}
                          </Badge>
                        )}
                      </div>
                    </div>
                  </div>

                  {!isActive && (
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={activateDisabled}
                      title={activateTitle}
                      onClick={() => void handleActivate(preset)}
                    >
                      {busyId === preset.id
                        ? t("presets.activatingBtn")
                        : t("presets.activateBtn")}
                    </Button>
                  )}
                </div>

                <div className="profile-meta-row">
                  <span className="profile-meta-item">
                    {t("presets.metaRules", { count: preset.rules_count })}
                  </span>
                  <span className="profile-meta-item">
                    {preset.active_profile_id
                      ? t("presets.metaProfile", {
                          name:
                            preset.active_profile_name ||
                            preset.active_profile_id,
                        })
                      : t("presets.metaNoProfile")}
                  </span>
                  <span className="profile-meta-item">
                    {t("presets.metaTemplate", {
                      name: resolveTemplateLabelById(
                        preset.active_routing_template_id,
                        preset.active_routing_template_name,
                      ),
                    })}
                  </span>
                  <span className="profile-meta-item">
                    {t("presets.metaMode", {
                      mode: formatModeLabel(preset.mihomo_mode),
                    })}
                  </span>
                  {preset.group_selections_count > 0 ? (
                    <span className="profile-meta-item">
                      {t("presets.metaSelections", {
                        count: preset.group_selections_count,
                      })}
                    </span>
                  ) : preset.group_selections_state ===
                    "legacy_migrated_pending_capture" ? (
                    <span className="profile-meta-item">
                      {t("presets.metaSelectionsPending")}
                    </span>
                  ) : null}
                </div>

                {preset.reference_errors.length > 0 && (
                  <div className="inline-hint danger selectable">
                    {preset.reference_errors.join(" · ")}
                  </div>
                )}

                {standardBlocked && !isActive && (
                  <div className="inline-hint">
                    {t("presets.standardUserNoSwitchTip")}
                  </div>
                )}

                <div className="profile-card-actions">
                  <Button
                    size="sm"
                    disabled={serviceOffline || adminUnavailable || anyBusy}
                    title={
                      adminUnavailable && isElevated === false
                        ? t("presets.standardUserNoSwitchTip")
                        : undefined
                    }
                    onClick={() => openEditModal(preset)}
                  >
                    <EditIcon />
                    <span>{t("presets.editBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    disabled={serviceOffline || adminUnavailable || anyBusy}
                    title={
                      adminUnavailable && isElevated === false
                        ? t("presets.standardUserNoSwitchTip")
                        : undefined
                    }
                    onClick={() => openDuplicateModal(preset)}
                  >
                    <CopyIcon />
                    <span>{t("presets.duplicateBtn")}</span>
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={deleteDisabled}
                    title={deleteTitle}
                    onClick={() => setPendingDelete(preset)}
                  >
                    <TrashIcon />
                    <span>{t("presets.deleteBtn")}</span>
                  </Button>
                </div>
              </div>
            );
          })}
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
                      size="sm"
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
                  size="sm"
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
                  size="sm"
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
