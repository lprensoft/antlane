import { useMemo, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import { isWifiPermissionRequired } from "../presetConflict";
import {
  DEFAULT_PRESET_ID,
  type AutomationConfig,
  type AutomationFallback,
  type AutomationStatusSnapshot,
  type Locale,
  type PresetSummary,
  type WifiAutomationRule,
} from "../types";
import {
  AlertIcon,
  ArrowLeftRightIcon,
  EditIcon,
  PlusIcon,
  RefreshIcon,
  ShieldIcon,
  TrashIcon,
  WifiIcon,
  ZapIcon,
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
  SettingGroup,
  SettingRow,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

interface AutomationPageProps {
  snapshot: AutomationStatusSnapshot | null;
  presets: PresetSummary[];
  locale: Locale;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshAutomation: () => Promise<void>;
  onSnapshotUpdated: (next: AutomationStatusSnapshot) => void;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onError: (msg: string | null) => void;
}

const DEFAULT_AUTOMATION_CONFIG: AutomationConfig = {
  enabled: false,
  fallback: "keep_current",
  wifi_rules: [],
};

function formatDateTime(tsMs: number, locale: Locale): string {
  return new Date(tsMs).toLocaleString(locale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

export function AutomationPage({
  snapshot,
  presets,
  locale,
  serviceOffline,
  adminUnavailable,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  t,
  onRefreshAutomation,
  onSnapshotUpdated,
  onRefreshStatus,
  onError,
}: AutomationPageProps) {
  const [saving, setSaving] = useState(false);
  const [refreshingWifi, setRefreshingWifi] = useState(false);

  // Add / Edit Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<WifiAutomationRule | null>(null);
  const [ssidInput, setSsidInput] = useState("");
  const [targetPresetId, setTargetPresetId] = useState<string>(DEFAULT_PRESET_ID);
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [modalError, setModalError] = useState<string | null>(null);

  // Delete Confirmation Modal
  const [pendingDelete, setPendingDelete] = useState<WifiAutomationRule | null>(
    null,
  );

  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const configLoaded = snapshot !== null;
  const writeDisabled =
    serviceOffline || adminUnavailable || saving || !configLoaded;
  const config = snapshot?.config ?? DEFAULT_AUTOMATION_CONFIG;
  const runtime = snapshot?.runtime;
  const wlanState = runtime?.wlan_state ?? null;

  const connectedSsids = useMemo(() => {
    if (wlanState?.type === "connected") {
      return wlanState.ssids;
    }
    if (runtime?.current_ssids && runtime.current_ssids.length > 0) {
      return runtime.current_ssids;
    }
    return runtime?.current_ssid ? [runtime.current_ssid] : [];
  }, [wlanState, runtime]);

  const connectedSsidSet = useMemo(
    () => new Set(connectedSsids),
    [connectedSsids],
  );

  const presetById = useMemo(() => {
    const map = new Map<string, PresetSummary>();
    for (const p of presets) {
      map.set(p.id, p);
    }
    return map;
  }, [presets]);

  const presetOptions = useMemo<SelectOption[]>(() => {
    const opts: SelectOption[] = presets.map((p) => ({
      value: p.id,
      label: p.name,
    }));
    if (targetPresetId && !opts.some((o) => o.value === targetPresetId)) {
      opts.push({
        value: targetPresetId,
        label: `${targetPresetId} (${t("automation.badgeMissingPreset")})`,
      });
    }
    return opts;
  }, [presets, targetPresetId, t]);

  const permissionRequired = Boolean(
    (wlanState?.type === "unavailable" &&
      isWifiPermissionRequired(wlanState.reason)) ||
      isWifiPermissionRequired(runtime?.last_error),
  );

  const networkStatusDesc = useMemo(() => {
    if (wlanState?.type === "connected") {
      return wlanState.ssids.length > 0
        ? t("automation.connectedLabel", { ssids: wlanState.ssids.join(", ") })
        : t("automation.disconnectedLabel");
    }
    if (wlanState?.type === "disconnected") {
      return t("automation.disconnectedLabel");
    }
    if (wlanState?.type === "unavailable") {
      return t("automation.unavailableLabel", { reason: wlanState.reason });
    }
    if (connectedSsids.length > 0) {
      return t("automation.connectedLabel", {
        ssids: connectedSsids.join(", "),
      });
    }
    return t("automation.disconnectedLabel");
  }, [wlanState, connectedSsids, t]);

  const persistConfig = async (nextConfig: AutomationConfig): Promise<boolean> => {
    if (saving || serviceOffline || adminUnavailable || !snapshot) return false;
    onError(null);
    setSaving(true);
    try {
      const updated = await api.saveAutomationConfig(nextConfig);
      onSnapshotUpdated(updated);
      await onRefreshStatus(true);
      return true;
    } catch (err) {
      onError(String(err));
      await onRefreshAutomation();
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleRefreshWifi = async () => {
    if (refreshingWifi || serviceOffline) return;
    onError(null);
    setRefreshingWifi(true);
    try {
      const updated = await api.refreshWifiStatus();
      onSnapshotUpdated(updated);
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
    } finally {
      setRefreshingWifi(false);
    }
  };

  const openAddModal = () => {
    if (writeDisabled) return;
    setEditingRule(null);
    setSsidInput("");
    setTargetPresetId(presets[0]?.id ?? DEFAULT_PRESET_ID);
    setRuleEnabled(true);
    setModalError(null);
    setModalOpen(true);
  };

  const openEditModal = (rule: WifiAutomationRule) => {
    if (writeDisabled) return;
    setEditingRule(rule);
    setSsidInput(rule.ssid);
    setTargetPresetId(rule.target_preset_id);
    setRuleEnabled(rule.enabled);
    setModalError(null);
    setModalOpen(true);
  };

  const handleSubmitRuleModal = async (ev: FormEvent) => {
    ev.preventDefault();
    if (writeDisabled || !snapshot) return;
    const trimmedSsid = ssidInput.trim();
    if (!trimmedSsid) {
      setModalError(t("automation.errSsidRequired"));
      return;
    }
    if (!targetPresetId) {
      setModalError(t("automation.errPresetRequired"));
      return;
    }
    setModalError(null);
    const nextRule: WifiAutomationRule = {
      id: editingRule ? editingRule.id : crypto.randomUUID(),
      enabled: ruleEnabled,
      ssid: trimmedSsid,
      target_preset_id: targetPresetId,
    };
    const nextRules = editingRule
      ? snapshot.config.wifi_rules.map((r) =>
          r.id === editingRule.id ? nextRule : r,
        )
      : [...snapshot.config.wifi_rules, nextRule];

    const ok = await persistConfig({
      ...snapshot.config,
      wifi_rules: nextRules,
    });
    if (ok) {
      setModalOpen(false);
    }
  };

  const handleToggleRule = (rule: WifiAutomationRule, nextEnabled: boolean) => {
    if (writeDisabled || !snapshot) return;
    void persistConfig({
      ...snapshot.config,
      wifi_rules: snapshot.config.wifi_rules.map((r) =>
        r.id === rule.id ? { ...r, enabled: nextEnabled } : r,
      ),
    });
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete || writeDisabled || !snapshot) return;
    const targetId = pendingDelete.id;
    setPendingDelete(null);
    await persistConfig({
      ...snapshot.config,
      wifi_rules: snapshot.config.wifi_rules.filter((r) => r.id !== targetId),
    });
  };

  const lastSwitchedPresetName = runtime?.last_switched_preset_id
    ? (presetById.get(runtime.last_switched_preset_id)?.name ??
      runtime.last_switched_preset_id)
    : null;

  return (
    <>
      <PageHeader
        title={t("automation.title")}
        actions={
          <Button
            variant="primary"
            disabled={writeDisabled}
            title={adminTip}
            onClick={openAddModal}
          >
            <PlusIcon />
            <span>{t("automation.addRuleBtn")}</span>
          </Button>
        }
      />

      {isElevated === false && !serviceOffline && (
        <Banner
          tone="info"
          icon={<ShieldIcon />}
          title={t("automation.adminOnlyBannerTitle")}
          description={t("automation.adminOnlyBannerDesc")}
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

      <SettingGroup title={t("automation.generalGroupTitle")}>
        <SettingRow
          icon={<ZapIcon />}
          iconTone={config.enabled ? "accent" : "neutral"}
          title={t("automation.enableTitle")}
          description={t("automation.enableDesc")}
          control={
            <ToggleSwitch
              checked={config.enabled}
              disabled={writeDisabled}
              title={adminTip}
              onChange={(next) => {
                if (snapshot) {
                  void persistConfig({ ...snapshot.config, enabled: next });
                }
              }}
              ariaLabel={t("automation.enableTitle")}
            />
          }
        />

        <SettingRow
          icon={<WifiIcon />}
          iconTone={
            connectedSsids.length > 0
              ? "accent"
              : permissionRequired
                ? "warn"
                : "neutral"
          }
          title={t("automation.currentNetworkTitle")}
          description={
            <>
              <div>{networkStatusDesc}</div>
              {lastSwitchedPresetName && runtime?.last_switch_at_ms ? (
                <div style={{ marginTop: 4 }}>
                  {t("automation.lastSwitchHint", {
                    preset: lastSwitchedPresetName,
                    time: formatDateTime(runtime.last_switch_at_ms, locale),
                  })}
                </div>
              ) : null}
            </>
          }
          control={
            <Button
              size="sm"
              disabled={serviceOffline || refreshingWifi}
              onClick={() => void handleRefreshWifi()}
            >
              <RefreshIcon className={refreshingWifi ? "spin" : ""} />
              <span>
                {refreshingWifi
                  ? t("automation.refreshingBtn")
                  : t("automation.refreshBtn")}
              </span>
            </Button>
          }
        />

        <SettingRow
          icon={<ArrowLeftRightIcon />}
          iconTone="neutral"
          title={t("automation.fallbackTitle")}
          description={t("automation.fallbackDesc")}
          control={
            <SegmentedControl<AutomationFallback>
              size="sm"
              value={config.fallback}
              disabled={writeDisabled}
              title={adminTip}
              ariaLabel={t("automation.fallbackTitle")}
              onChange={(next) => {
                if (snapshot) {
                  void persistConfig({ ...snapshot.config, fallback: next });
                }
              }}
              options={[
                { value: "keep_current", label: t("automation.fallbackKeep") },
                {
                  value: "switch_to_default",
                  label: t("automation.fallbackDefault"),
                },
              ]}
            />
          }
        />
      </SettingGroup>

      {permissionRequired && (
        <Banner
          tone="warn"
          icon={<AlertIcon />}
          title={t("dash.automationStatePermRequired")}
          description={t("automation.permRequiredHint")}
          actions={
            <Button
              size="sm"
              disabled={serviceOffline || refreshingWifi}
              onClick={() => void handleRefreshWifi()}
            >
              <RefreshIcon />
              <span>{t("automation.refreshBtn")}</span>
            </Button>
          }
        />
      )}

      {!permissionRequired &&
        runtime &&
        !runtime.wlan_supported &&
        wlanState?.type === "unavailable" && (
          <Banner
            tone="info"
            compact
            description={t("automation.wlanUnsupportedHint")}
          />
        )}

      {!permissionRequired && runtime?.last_error && (
        <Banner
          tone="warn"
          compact
          icon={<AlertIcon />}
          description={<span className="mono">{runtime.last_error}</span>}
        />
      )}

      <section className="setting-group">
        <div className="setting-group-header">
          <h2 className="setting-group-title">
            {t("automation.rulesGroupTitle", {
              count: config.wifi_rules.length,
            })}
          </h2>
        </div>

        {config.wifi_rules.length === 0 ? (
          <EmptyState
            card
            icon={<ZapIcon width={28} height={28} />}
            title={t("automation.emptyTitle")}
            description={t("automation.emptyDesc")}
            actions={
              <Button
                variant="primary"
                disabled={writeDisabled}
                title={adminTip}
                onClick={openAddModal}
              >
                <PlusIcon />
                <span>{t("automation.addRuleBtn")}</span>
              </Button>
            }
          />
        ) : (
          <>
            <div className="table-card">
              <div className="rules-table-wrap">
                <table className="rules-table automation-rules-table">
                  <thead>
                    <tr>
                      <th className="col-ssid">{t("automation.colSsid")}</th>
                      <th className="col-preset">
                        {t("automation.colTargetPreset")}
                      </th>
                      <th className="col-enabled">
                        {t("automation.colEnabled")}
                      </th>
                      <th className="col-actions" aria-label={t("automation.colActions")} />
                    </tr>
                  </thead>
                  <tbody>
                    {config.wifi_rules.map((rule) => {
                      const targetPreset = presetById.get(rule.target_preset_id);
                      const isConnected = connectedSsidSet.has(rule.ssid);

                      return (
                        <tr
                          key={rule.id}
                          data-lane={rule.enabled ? "proxy" : undefined}
                          className={`rule-row ${!rule.enabled ? "is-disabled" : ""}`}
                        >
                          <td className="col-ssid">
                            <div className="automation-ssid-cell">
                              <span className="automation-ssid-name mono">
                                {rule.ssid}
                              </span>
                              {isConnected && (
                                <Badge tone="accent">
                                  {t("automation.badgeConnected")}
                                </Badge>
                              )}
                            </div>
                          </td>
                          <td className="col-preset">
                            {targetPreset ? (
                              <Badge tone="info">{targetPreset.name}</Badge>
                            ) : (
                              <Badge tone="danger">
                                {t("automation.badgeMissingPreset")}
                              </Badge>
                            )}
                          </td>
                          <td className="col-enabled">
                            <ToggleSwitch
                              size="sm"
                              checked={rule.enabled}
                              disabled={writeDisabled}
                              title={adminTip}
                              onChange={(next) => handleToggleRule(rule, next)}
                              ariaLabel={rule.ssid}
                            />
                          </td>
                          <td className="col-actions">
                            <div className="rule-actions-cell">
                              <button
                                type="button"
                                className="rule-icon-btn"
                                disabled={writeDisabled}
                                title={getAdminRequiredTooltip(t, adminLocked, {
                                  actionLabel: t("presets.editBtn"),
                                  fallbackTitle: t("presets.editBtn"),
                                })}
                                aria-label={t("presets.editBtn")}
                                onClick={() => openEditModal(rule)}
                              >
                                <EditIcon width={15} height={15} />
                              </button>
                              <button
                                type="button"
                                className="rule-icon-btn is-danger"
                                disabled={writeDisabled}
                                title={getAdminRequiredTooltip(t, adminLocked, {
                                  actionLabel: t("presets.deleteBtn"),
                                  fallbackTitle: t("presets.deleteBtn"),
                                })}
                                aria-label={t("presets.deleteBtn")}
                                onClick={() => setPendingDelete(rule)}
                              >
                                <TrashIcon width={15} height={15} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="inline-hint" style={{ marginTop: 10 }}>
              {t("automation.rulesPriorityHint")}
            </div>
          </>
        )}
      </section>

      {/* Add / Edit Wi-Fi Rule Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        preventClose={saving}
        cardClassName="is-compact"
        title={
          editingRule
            ? t("automation.modalEditTitle")
            : t("automation.modalAddTitle")
        }
        headerActions={
          <Button
            size="sm"
            disabled={saving}
            onClick={() => setModalOpen(false)}
          >
            {t("common.close")}
          </Button>
        }
      >
        <form
          className="modal-form"
          onSubmit={(ev) => void handleSubmitRuleModal(ev)}
        >
          <div className="modal-body">
            <div className="form-grid">
              <div className="field span-2">
                <label className="field-label">
                  {t("automation.ssidLabel")}
                </label>
                <div className="automation-ssid-input-row">
                  <input
                    className="input mono"
                    type="text"
                    required
                    value={ssidInput}
                    onChange={(e) => setSsidInput(e.target.value)}
                    placeholder={t("automation.ssidPlaceholder")}
                  />
                  {connectedSsids.map((ssid) => (
                    <Button
                      key={ssid}
                      disabled={saving}
                      onClick={() => setSsidInput(ssid)}
                    >
                      {t("automation.fillCurrentBtn", { ssid })}
                    </Button>
                  ))}
                </div>
              </div>

              <div className="field span-2">
                <label className="field-label">
                  {t("automation.targetPresetLabel")}
                </label>
                <CustomSelect
                  fullWidth
                  value={targetPresetId}
                  onChange={setTargetPresetId}
                  options={presetOptions}
                />
              </div>

              <div className="span-2 switch-row">
                <div>
                  <div className="switch-title">
                    {t("automation.ruleEnabledTitle")}
                  </div>
                  <div className="switch-desc">
                    {t("automation.ruleEnabledDesc")}
                  </div>
                </div>
                <ToggleSwitch
                  checked={ruleEnabled}
                  onChange={setRuleEnabled}
                  ariaLabel={t("automation.ruleEnabledTitle")}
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
            <Button disabled={saving} onClick={() => setModalOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="primary" disabled={writeDisabled}>
              {saving ? t("automation.savingBtn") : t("automation.saveRuleBtn")}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation Modal */}
      <Modal
        open={Boolean(pendingDelete)}
        onClose={() => setPendingDelete(null)}
        preventClose={saving}
        cardClassName="is-compact"
        title={t("automation.confirmDeleteTitle")}
        bodyClassName="modal-body-pad"
        footer={
          <>
            <Button disabled={saving} onClick={() => setPendingDelete(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={writeDisabled}
              onClick={() => void handleConfirmDelete()}
            >
              {t("presets.deleteBtn")}
            </Button>
          </>
        }
      >
        {pendingDelete &&
          t("automation.confirmDeleteDesc", { ssid: pendingDelete.ssid })}
      </Modal>
    </>
  );
}
