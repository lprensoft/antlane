import { useEffect, useRef, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  formatPresetConflictError,
  isPresetChangedConflict,
} from "../presetConflict";
import type { Locale, MihomoProfile, PresetConcurrencyToken } from "../types";
import {
  CheckCircleIcon,
  ClockIcon,
  EditIcon,
  ExternalLinkIcon,
  FileIcon,
  FolderIcon,
  LinkIcon,
  PlusIcon,
  RefreshIcon,
  TrashIcon,
} from "../components/Icons";
import {
  Badge,
  Button,
  CustomSelect,
  EmptyState,
  Modal,
  PageHeader,
  ToggleSwitch,
} from "../components/ui";

interface ProfilesPageProps {
  profiles: MihomoProfile[];
  activeProfileId: string | null;
  presetToken?: PresetConcurrencyToken;
  refreshingAll: boolean;
  serviceOffline: boolean;
  locale: Locale;
  openAddSignal: number;
  onConsumeOpenAdd: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshProfiles: (clearIgnoredIds?: string[]) => Promise<void>;
  onStatusRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

const UA_PRESETS = [
  "clash.meta/v1.19.36",
  "clash-verge/v2.2.0",
  "Clash/1.18.0",
];

function formatTrafficBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[idx]}`;
}

function formatDateTime(tsMs: number, locale: Locale): string {
  if (!tsMs) return "-";
  return new Date(tsMs).toLocaleString(locale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

function formatExpireDate(expireSecs: number, locale: Locale): string {
  return new Date(expireSecs * 1000).toLocaleDateString(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
}

export function ProfilesPage({
  profiles,
  activeProfileId,
  presetToken,
  refreshingAll,
  serviceOffline,
  locale,
  openAddSignal,
  onConsumeOpenAdd,
  t,
  onRefreshProfiles,
  onStatusRefresh,
  onError,
}: ProfilesPageProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<MihomoProfile | null>(null);
  const [nameInput, setNameInput] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [uaPreset, setUaPreset] = useState<string>(UA_PRESETS[0]);
  const [customUa, setCustomUa] = useState("");
  const [intervalMinutes, setIntervalMinutes] = useState<number>(720);
  const [useProxyForUpdate, setUseProxyForUpdate] = useState<boolean>(false);
  const [activateOnImport, setActivateOnImport] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [busyProfileId, setBusyProfileId] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<MihomoProfile | null>(null);
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [shareNameInput, setShareNameInput] = useState("");
  const [shareLinksInput, setShareLinksInput] = useState("");
  const [shareActivateOnImport, setShareActivateOnImport] = useState(true);
  const [shareSubmitting, setShareSubmitting] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);
  const addModalTokenRef = useRef<PresetConcurrencyToken | undefined>(undefined);
  const shareModalTokenRef = useRef<PresetConcurrencyToken | undefined>(undefined);

  const openAddModal = () => {
    addModalTokenRef.current = presetToken;
    setEditingProfile(null);
    setNameInput("");
    setUrlInput("");
    setUaPreset(UA_PRESETS[0]);
    setCustomUa("");
    setIntervalMinutes(720);
    setUseProxyForUpdate(false);
    setActivateOnImport(true);
    setModalError(null);
    setModalOpen(true);
  };

  useEffect(() => {
    if (openAddSignal > 0) {
      openAddModal();
      onConsumeOpenAdd();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openAddSignal]);

  const openEditModal = (p: MihomoProfile) => {
    setEditingProfile(p);
    setNameInput(p.name);
    setUrlInput("");
    const existingUa = p.user_agent?.trim() ?? "";
    if (!existingUa || UA_PRESETS.includes(existingUa)) {
      setUaPreset(existingUa || UA_PRESETS[0]);
      setCustomUa("");
    } else {
      setUaPreset("__custom__");
      setCustomUa(existingUa);
    }
    setIntervalMinutes(p.update_interval_minutes ?? 0);
    setUseProxyForUpdate(Boolean(p.use_proxy_for_update));
    setModalError(null);
    setModalOpen(true);
  };

  const resolveEffectiveUa = (): string | null => {
    if (uaPreset === "__custom__") {
      return customUa.trim() || null;
    }
    return uaPreset;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setModalError(null);
    onError(null);

    if (editingProfile) {
      setSubmitting(true);
      try {
        await api.updateMihomoProfileMeta({
          id: editingProfile.id,
          name: nameInput.trim() || editingProfile.name,
          url:
            editingProfile.source_type === "remote"
              ? urlInput.trim() || null
              : null,
          userAgent:
            editingProfile.source_type === "remote" ? resolveEffectiveUa() : null,
          updateIntervalMinutes: intervalMinutes,
          useProxyForUpdate,
        });
        setModalOpen(false);
        await onRefreshProfiles();
        await onStatusRefresh();
      } catch (err) {
        setModalError(String(err));
      } finally {
        setSubmitting(false);
      }
      return;
    }

    const cleanUrl = urlInput.trim();
    if (!/^https?:\/\//i.test(cleanUrl)) {
      setModalError(t("profiles.errUrlRequired"));
      return;
    }

    setSubmitting(true);
    const token = addModalTokenRef.current ?? presetToken;
    try {
      await api.addRemoteMihomoProfile({
        name: nameInput.trim() || null,
        url: cleanUrl,
        userAgent: resolveEffectiveUa(),
        updateIntervalMinutes: intervalMinutes,
        useProxyForUpdate,
        activate: activateOnImport,
        expectedPresetId: token?.expectedPresetId ?? null,
        expectedRevision: token?.expectedRevision ?? null,
      });
      setModalOpen(false);
      await onRefreshProfiles();
      await onStatusRefresh();
    } catch (err) {
      if (isPresetChangedConflict(err)) {
        const msg = formatPresetConflictError(err, t);
        setModalError(msg);
        onError(msg);
        await Promise.all([onRefreshProfiles(), onStatusRefresh()]);
      } else {
        setModalError(String(err));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleImportLocal = async () => {
    onError(null);
    try {
      const saved = await api.pickAndImportMihomoYaml(presetToken);
      if (saved) {
        await onRefreshProfiles();
        await onStatusRefresh();
      }
    } catch (err) {
      if (isPresetChangedConflict(err)) {
        onError(formatPresetConflictError(err, t));
        await Promise.all([onRefreshProfiles(), onStatusRefresh()]);
      } else {
        onError(String(err));
      }
    }
  };

  const openShareModal = () => {
    shareModalTokenRef.current = presetToken;
    setShareNameInput("");
    setShareLinksInput("");
    setShareActivateOnImport(true);
    setShareError(null);
    setShareModalOpen(true);
  };

  const handleSubmitShareLinks = async (ev: FormEvent) => {
    ev.preventDefault();
    if (shareSubmitting) return;
    const linksText = shareLinksInput.trim();
    if (!linksText) {
      setShareError(t("profiles.errShareRequired"));
      return;
    }
    setShareSubmitting(true);
    setShareError(null);
    const token = shareModalTokenRef.current ?? presetToken;
    try {
      await api.importMihomoShareLinks({
        name: shareNameInput.trim(),
        linksText,
        activate: shareActivateOnImport,
        expectedPresetId: token?.expectedPresetId ?? null,
        expectedRevision: token?.expectedRevision ?? null,
      });
      setShareModalOpen(false);
      await onRefreshProfiles();
      await onStatusRefresh();
    } catch (err) {
      if (isPresetChangedConflict(err)) {
        const msg = formatPresetConflictError(err, t);
        setShareError(msg);
        onError(msg);
        await Promise.all([onRefreshProfiles(), onStatusRefresh()]);
      } else {
        setShareError(String(err));
      }
    } finally {
      setShareSubmitting(false);
    }
  };

  const handleActivate = async (id: string) => {
    if (busyProfileId || serviceOffline) return;
    onError(null);
    setBusyProfileId(id);
    try {
      await api.activateMihomoProfile(id, presetToken);
      await onRefreshProfiles();
      await onStatusRefresh();
    } catch (err) {
      if (isPresetChangedConflict(err)) {
        onError(formatPresetConflictError(err, t));
        await Promise.all([onRefreshProfiles(), onStatusRefresh()]);
      } else {
        onError(String(err));
      }
    } finally {
      setBusyProfileId(null);
    }
  };

  const handleRefreshOne = async (id: string) => {
    if (busyProfileId || serviceOffline) return;
    onError(null);
    setBusyProfileId(id);
    try {
      await api.refreshMihomoProfile(id);
      await onRefreshProfiles([id]);
      await onStatusRefresh();
    } catch (err) {
      await onRefreshProfiles([id]);
      onError(String(err));
    } finally {
      setBusyProfileId(null);
    }
  };

  const handleRefreshAll = async () => {
    if (refreshingAll || serviceOffline) return;
    const remotes = profiles.filter((p) => p.source_type === "remote");
    if (remotes.length === 0) return;
    onError(null);
    try {
      await api.refreshAllMihomoProfiles(remotes.map((p) => p.id));
    } catch (err) {
      onError(String(err));
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete || busyProfileId) return;
    const target = pendingDelete;
    setPendingDelete(null);
    onError(null);
    setBusyProfileId(target.id);
    try {
      await api.deleteMihomoProfile(target.id);
      await onRefreshProfiles();
      await onStatusRefresh();
    } catch (err) {
      onError(String(err));
    } finally {
      setBusyProfileId(null);
    }
  };

  const hasRemotes = profiles.some((p) => p.source_type === "remote");

  return (
    <>
      <PageHeader
        title={t("sidebar.navProfiles")}
        actions={
          <>
            {hasRemotes && (
              <Button
                disabled={serviceOffline || refreshingAll}
                onClick={() => void handleRefreshAll()}
              >
                <RefreshIcon />
                <span>{t("profiles.refreshAllBtn")}</span>
              </Button>
            )}
            <Button
              disabled={serviceOffline}
              onClick={() => void handleImportLocal()}
            >
              <FolderIcon />
              <span>{t("profiles.importLocalBtn")}</span>
            </Button>
            <Button disabled={serviceOffline} onClick={openShareModal}>
              <LinkIcon />
              <span>{t("profiles.importShareBtn")}</span>
            </Button>
            <Button
              variant="primary"
              disabled={serviceOffline}
              onClick={openAddModal}
            >
              <PlusIcon />
              <span>{t("profiles.addRemoteBtn")}</span>
            </Button>
          </>
        }
      />

      {profiles.length === 0 ? (
        <EmptyState
          card
          title={t("profiles.emptyTitle")}
          description={t("profiles.emptyDesc")}
          actions={
            <>
              <Button
                variant="primary"
                disabled={serviceOffline}
                onClick={openAddModal}
              >
                <PlusIcon />
                <span>{t("profiles.addRemoteBtn")}</span>
              </Button>
              <Button
                disabled={serviceOffline}
                onClick={() => void handleImportLocal()}
              >
                <FolderIcon />
                <span>{t("profiles.importLocalBtn")}</span>
              </Button>
            </>
          }
        />
      ) : (
        <div className="profiles-grid">
          {profiles.map((p) => {
            const isActive = p.id === activeProfileId;
            const anyBusy = busyProfileId !== null;
            const subInfo = p.subscription_info;
            const usedBytes = subInfo ? subInfo.upload + subInfo.download : 0;
            const totalBytes = subInfo?.total ?? 0;
            const usagePct =
              totalBytes > 0
                ? Math.min(100, Math.round((usedBytes / totalBytes) * 100))
                : 0;

            return (
              <div
                key={p.id}
                className={`profile-card ${isActive ? "is-active" : ""}`}
              >
                <div className="profile-card-head">
                  <div className="profile-card-title-group">
                    <span
                      className={`profile-type-icon ${
                        p.source_type === "remote" ? "is-remote" : "is-local"
                      }`}
                    >
                      {p.source_type === "remote" ? (
                        <LinkIcon width={15} height={15} />
                      ) : (
                        <FileIcon width={15} height={15} />
                      )}
                    </span>
                    <div className="profile-card-titles">
                      <div className="profile-card-name" title={p.name}>
                        {p.name}
                      </div>
                      <div className="profile-card-badges">
                        <Badge tone={p.source_type === "remote" ? "info" : "neutral"}>
                          {p.source_type === "remote"
                            ? t("profiles.badgeRemote")
                            : t("profiles.badgeLocal")}
                        </Badge>
                        {isActive && (
                          <Badge tone="accent">
                            <CheckCircleIcon width={12} height={12} />
                            <span>{t("profiles.badgeActive")}</span>
                          </Badge>
                        )}
                      </div>
                    </div>
                  </div>

                  {!isActive && (
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={serviceOffline || anyBusy}
                      onClick={() => void handleActivate(p.id)}
                    >
                      {t("profiles.activateBtn")}
                    </Button>
                  )}
                </div>

                {subInfo && totalBytes > 0 && (
                  <div className="profile-quota-box">
                    <div className="profile-quota-row">
                      <span>
                        {t("profiles.quotaUsed", {
                          used: formatTrafficBytes(usedBytes),
                          total: formatTrafficBytes(totalBytes),
                        })}
                      </span>
                      <span className="mono">{usagePct}%</span>
                    </div>
                    <div className="profile-quota-track">
                      <div
                        className={`profile-quota-bar ${
                          usagePct >= 90 ? "is-high" : ""
                        }`}
                        style={{ width: `${usagePct}%` }}
                      />
                    </div>
                  </div>
                )}

                <div className="profile-meta-row">
                  <span className="profile-meta-item">
                    <ClockIcon width={13} height={13} />
                    <span>
                      {t("profiles.updatedLabel", {
                        time: formatDateTime(p.updated_at_ms, locale),
                      })}
                    </span>
                  </span>
                  {p.source_type === "remote" && (
                    <span className="profile-meta-item">
                      {p.update_interval_minutes > 0
                        ? t("profiles.autoUpdateEvery", {
                            hours: Math.max(
                              1,
                              Math.round(p.update_interval_minutes / 60),
                            ),
                          })
                        : t("profiles.autoUpdateOff")}
                    </span>
                  )}
                  {subInfo && (
                    <span className="profile-meta-item">
                      {subInfo.expire
                        ? t("profiles.expireLabel", {
                            date: formatExpireDate(subInfo.expire, locale),
                          })
                        : t("profiles.noExpireLabel")}
                    </span>
                  )}
                </div>

                {p.last_error && (
                  <div className="inline-hint warn selectable">
                    {p.last_error}
                  </div>
                )}

                <div className="profile-card-actions">
                  {p.source_type === "remote" && (
                    <Button
                      size="sm"
                      disabled={serviceOffline || anyBusy}
                      onClick={() => void handleRefreshOne(p.id)}
                    >
                      <RefreshIcon />
                      <span>{t("profiles.refreshBtn")}</span>
                    </Button>
                  )}
                  <Button
                    size="sm"
                    disabled={serviceOffline || anyBusy}
                    onClick={() => openEditModal(p)}
                  >
                    <EditIcon />
                    <span>{t("profiles.editBtn")}</span>
                  </Button>
                  {p.home_page && (
                    <Button
                      size="sm"
                      onClick={() => {
                        if (p.home_page) {
                          api.openExternalUrl(p.home_page).catch((e) => onError(String(e)));
                        }
                      }}
                    >
                      <ExternalLinkIcon />
                      <span>{t("profiles.homeBtn")}</span>
                    </Button>
                  )}
                  <Button
                    variant="warn"
                    size="sm"
                    disabled={serviceOffline || anyBusy}
                    onClick={() => setPendingDelete(p)}
                  >
                    <TrashIcon />
                    <span>{t("profiles.deleteBtn")}</span>
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Add / Edit Remote Subscription Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        preventClose={submitting}
        title={
          editingProfile ? t("profiles.modalEditTitle") : t("profiles.modalAddTitle")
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
        <form className="modal-form" onSubmit={handleSubmit}>
          <div className="modal-body">
            <div className="form-grid">
              <div className="field span-2">
              <label className="field-label">{t("profiles.nameLabel")}</label>
              <input
                className="input"
                type="text"
                value={nameInput}
                onChange={(e) => setNameInput(e.target.value)}
                placeholder={t("profiles.namePlaceholder")}
              />
            </div>

            {(!editingProfile || editingProfile.source_type === "remote") && (
              <>
                <div className="field span-2">
                  <label className="field-label">{t("profiles.urlLabel")}</label>
                  <input
                    className="input mono"
                    type="url"
                    required={!editingProfile}
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder={
                      editingProfile && editingProfile.url
                        ? t("profiles.urlKeepPlaceholder", {
                            masked: editingProfile.url,
                          })
                        : t("profiles.urlPlaceholder")
                    }
                  />
                  <div className="inline-hint">{t("profiles.urlFormatHint")}</div>
                </div>

                <div className="field">
                  <label className="field-label">{t("profiles.uaLabel")}</label>
                  <CustomSelect
                    fullWidth
                    value={uaPreset}
                    onChange={setUaPreset}
                    options={[
                      ...UA_PRESETS.map((ua) => ({ value: ua, label: ua })),
                      { value: "__custom__", label: t("profiles.uaCustom") },
                    ]}
                  />
                </div>

                <div className="field">
                  <label className="field-label">
                    {t("profiles.intervalLabel")}
                  </label>
                  <CustomSelect
                    fullWidth
                    value={String(intervalMinutes)}
                    onChange={(val) => setIntervalMinutes(Number(val))}
                    options={[
                      { value: "0", label: t("profiles.intervalManual") },
                      {
                        value: "60",
                        label: t("profiles.intervalHours", { hours: 1 }),
                      },
                      {
                        value: "360",
                        label: t("profiles.intervalHours", { hours: 6 }),
                      },
                      {
                        value: "720",
                        label: t("profiles.intervalHours", { hours: 12 }),
                      },
                      {
                        value: "1440",
                        label: t("profiles.intervalHours", { hours: 24 }),
                      },
                    ]}
                  />
                </div>

                {uaPreset === "__custom__" && (
                  <div className="field span-2">
                    <input
                      className="input mono"
                      type="text"
                      value={customUa}
                      onChange={(e) => setCustomUa(e.target.value)}
                      placeholder="clash.meta/v1.19.36"
                    />
                  </div>
                )}

                <div className="span-2 switch-row">
                  <div>
                    <div className="switch-title">
                      {t("profiles.useProxyTitle")}
                    </div>
                    <div className="switch-desc">
                      {t("profiles.useProxyDesc")}
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={useProxyForUpdate}
                    onChange={setUseProxyForUpdate}
                    ariaLabel={t("profiles.useProxyTitle")}
                  />
                </div>

                {!editingProfile && (
                  <div className="span-2 switch-row">
                    <div>
                      <div className="switch-title">
                        {t("profiles.activateNowTitle")}
                      </div>
                      <div className="switch-desc">
                        {t("profiles.activateNowDesc")}
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={activateOnImport}
                      onChange={setActivateOnImport}
                      ariaLabel={t("profiles.activateNowTitle")}
                    />
                  </div>
                )}
              </>
            )}
            </div>
          </div>

          <div className="modal-footer">
            {modalError && (
              <div
                className="inline-hint warn selectable"
                style={{ flex: "1 0 100%", marginTop: 0 }}
              >
                {modalError}
              </div>
            )}
            <Button disabled={submitting} onClick={() => setModalOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="primary" disabled={submitting}>
              {submitting ? t("profiles.downloadingBtn") : t("profiles.saveBtn")}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation Modal */}
      <Modal
        open={Boolean(pendingDelete)}
        onClose={() => setPendingDelete(null)}
        preventClose={busyProfileId !== null}
        cardClassName="is-compact"
        title={t("profiles.deleteBtn")}
        bodyClassName="modal-body-pad"
        footer={
          <>
            <Button
              disabled={busyProfileId !== null}
              onClick={() => setPendingDelete(null)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={busyProfileId !== null}
              onClick={() => void handleConfirmDelete()}
            >
              {t("profiles.deleteBtn")}
            </Button>
          </>
        }
      >
        {pendingDelete && t("profiles.confirmDelete", { name: pendingDelete.name })}
      </Modal>

      {/* Import Share Links Modal */}
      <Modal
        open={shareModalOpen}
        onClose={() => setShareModalOpen(false)}
        preventClose={shareSubmitting}
        title={t("profiles.modalShareTitle")}
        headerActions={
          <Button
            variant="ghost"
            size="sm"
            disabled={shareSubmitting}
            onClick={() => setShareModalOpen(false)}
          >
            ✕
          </Button>
        }
      >
        <form className="modal-form" onSubmit={(ev) => void handleSubmitShareLinks(ev)}>
          <div className="modal-body">
            <div className="field span-2">
              <label className="field-label">{t("profiles.nameLabel")}</label>
              <input
                className="input"
                type="text"
                value={shareNameInput}
                onChange={(e) => setShareNameInput(e.target.value)}
                placeholder={t("profiles.shareNamePlaceholder")}
              />
            </div>
            <div className="field span-2">
              <label className="field-label">{t("profiles.shareLinksLabel")}</label>
              <textarea
                className="input mono dns-advanced-textarea"
                style={{ minHeight: 150 }}
                value={shareLinksInput}
                onChange={(e) => setShareLinksInput(e.target.value)}
                placeholder={t("profiles.shareLinksPlaceholder")}
              />
            </div>
            <div className="span-2 switch-row">
              <div>
                <div className="switch-title">{t("profiles.activateNowTitle")}</div>
                <div className="switch-desc">{t("profiles.activateNowDesc")}</div>
              </div>
              <ToggleSwitch
                checked={shareActivateOnImport}
                onChange={setShareActivateOnImport}
                ariaLabel={t("profiles.activateNowTitle")}
              />
            </div>
          </div>
          <div className="modal-footer">
            {shareError && (
              <div
                className="inline-hint warn selectable"
                style={{ flex: "1 0 100%", marginTop: 0 }}
              >
                {shareError}
              </div>
            )}
            <Button
              disabled={shareSubmitting}
              onClick={() => setShareModalOpen(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="primary"
              disabled={shareSubmitting || serviceOffline}
            >
              {shareSubmitting
                ? t("profiles.importingBtn")
                : t("profiles.importConfirmBtn")}
            </Button>
          </div>
        </form>
      </Modal>
    </>
  );
}
