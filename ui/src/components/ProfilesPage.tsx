import { useEffect, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import type { Locale, MihomoProfile } from "../types";
import { CustomSelect, ToggleSwitch } from "./Controls";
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
} from "./Icons";

interface ProfilesPageProps {
  profiles: MihomoProfile[];
  activeProfileId: string | null;
  serviceOffline: boolean;
  locale: Locale;
  openAddSignal: number;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshProfiles: (clearIgnoredIds?: string[]) => Promise<void>;
  onStatusRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

const UA_PRESETS = [
  "clash.meta/v1.19.34",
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
  serviceOffline,
  locale,
  openAddSignal,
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
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<MihomoProfile | null>(null);
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [shareNameInput, setShareNameInput] = useState("");
  const [shareLinksInput, setShareLinksInput] = useState("");
  const [shareActivateOnImport, setShareActivateOnImport] = useState(true);
  const [shareSubmitting, setShareSubmitting] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);

  const openAddModal = () => {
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
    }
  }, [openAddSignal]);

  useEffect(() => {
    if (!modalOpen && !pendingDelete && !shareModalOpen) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        if (pendingDelete) {
          setPendingDelete(null);
        } else if (shareModalOpen && !shareSubmitting) {
          setShareModalOpen(false);
        } else if (modalOpen && !submitting) {
          setModalOpen(false);
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [modalOpen, pendingDelete, submitting]);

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
    try {
      await api.addRemoteMihomoProfile({
        name: nameInput.trim() || null,
        url: cleanUrl,
        userAgent: resolveEffectiveUa(),
        updateIntervalMinutes: intervalMinutes,
        useProxyForUpdate,
        activate: activateOnImport,
      });
      setModalOpen(false);
      await onRefreshProfiles();
      await onStatusRefresh();
    } catch (err) {
      setModalError(String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleImportLocal = async () => {
    onError(null);
    try {
      const saved = await api.pickAndImportMihomoYaml();
      if (saved) {
        await onRefreshProfiles();
        await onStatusRefresh();
      }
    } catch (err) {
      onError(String(err));
    }
  };

  const openShareModal = () => {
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
    try {
      await api.importMihomoShareLinks({
        name: shareNameInput.trim(),
        linksText,
        activate: shareActivateOnImport,
      });
      setShareModalOpen(false);
      await onRefreshProfiles();
      await onStatusRefresh();
    } catch (err) {
      setShareError(String(err));
    } finally {
      setShareSubmitting(false);
    }
  };

  const handleActivate = async (id: string) => {
    if (busyProfileId || serviceOffline) return;
    onError(null);
    setBusyProfileId(id);
    try {
      await api.activateMihomoProfile(id);
      await onRefreshProfiles();
      await onStatusRefresh();
    } catch (err) {
      onError(String(err));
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
    setRefreshingAll(true);
    try {
      for (const p of remotes) {
        try {
          await api.refreshMihomoProfile(p.id);
        } catch (err) {
          onError(String(err));
        }
      }
      await onRefreshProfiles(remotes.map((p) => p.id));
      await onStatusRefresh();
    } finally {
      setRefreshingAll(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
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
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("sidebar.navProfiles")}</h1>
          <p className="page-subtitle">{t("profiles.subtitle")}</p>
        </div>
        <div className="page-actions">
          {hasRemotes && (
            <button
              type="button"
              className="btn"
              disabled={serviceOffline || refreshingAll}
              onClick={() => void handleRefreshAll()}
            >
              <RefreshIcon />
              <span>{t("profiles.refreshAllBtn")}</span>
            </button>
          )}
          <button
            type="button"
            className="btn"
            disabled={serviceOffline}
            onClick={() => void handleImportLocal()}
          >
            <FolderIcon />
            <span>{t("profiles.importLocalBtn")}</span>
          </button>
          <button
            type="button"
            className="btn"
            disabled={serviceOffline}
            onClick={openShareModal}
          >
            <LinkIcon />
            <span>{t("profiles.importShareBtn")}</span>
          </button>
          <button
            type="button"
            className="btn is-primary"
            disabled={serviceOffline}
            onClick={openAddModal}
          >
            <PlusIcon />
            <span>{t("profiles.addRemoteBtn")}</span>
          </button>
        </div>
      </div>

      {profiles.length === 0 ? (
        <div className="empty-card">
          <div className="empty-state-title">{t("profiles.emptyTitle")}</div>
          <div className="empty-state-desc">{t("profiles.emptyDesc")}</div>
          <div className="empty-state-actions">
            <button
              type="button"
              className="btn is-primary"
              disabled={serviceOffline}
              onClick={openAddModal}
            >
              <PlusIcon />
              <span>{t("profiles.addRemoteBtn")}</span>
            </button>
            <button
              type="button"
              className="btn"
              disabled={serviceOffline}
              onClick={() => void handleImportLocal()}
            >
              <FolderIcon />
              <span>{t("profiles.importLocalBtn")}</span>
            </button>
          </div>
        </div>
      ) : (
        <div className="profiles-grid">
          {profiles.map((p) => {
            const isActive = p.id === activeProfileId;
            const isBusy = busyProfileId === p.id;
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
                        <span
                          className={`badge ${
                            p.source_type === "remote" ? "info" : "neutral"
                          }`}
                        >
                          {p.source_type === "remote"
                            ? t("profiles.badgeRemote")
                            : t("profiles.badgeLocal")}
                        </span>
                        {isActive && (
                          <span className="badge ok">
                            <CheckCircleIcon width={12} height={12} />
                            <span>{t("profiles.badgeActive")}</span>
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  {!isActive && (
                    <button
                      type="button"
                      className="btn is-primary is-sm"
                      disabled={serviceOffline || isBusy}
                      onClick={() => void handleActivate(p.id)}
                    >
                      {t("profiles.activateBtn")}
                    </button>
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
                    <button
                      type="button"
                      className="btn is-sm"
                      disabled={serviceOffline || isBusy}
                      onClick={() => void handleRefreshOne(p.id)}
                    >
                      <RefreshIcon />
                      <span>{t("profiles.refreshBtn")}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn is-sm"
                    disabled={serviceOffline || isBusy}
                    onClick={() => openEditModal(p)}
                  >
                    <EditIcon />
                    <span>{t("profiles.editBtn")}</span>
                  </button>
                  {p.home_page && (
                    <button
                      type="button"
                      className="btn is-sm"
                      onClick={() => {
                        if (p.home_page) {
                          api.openExternalUrl(p.home_page).catch((e) => onError(String(e)));
                        }
                      }}
                    >
                      <ExternalLinkIcon />
                      <span>{t("profiles.homeBtn")}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn is-sm is-danger"
                    disabled={serviceOffline || isBusy}
                    onClick={() => setPendingDelete(p)}
                  >
                    <TrashIcon />
                    <span>{t("profiles.deleteBtn")}</span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Add / Edit Remote Subscription Modal */}
      {modalOpen && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!submitting) setModalOpen(false);
          }}
          role="dialog"
          aria-modal="true"
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h2 className="modal-title">
                  {editingProfile
                    ? t("profiles.modalEditTitle")
                    : t("profiles.modalAddTitle")}
                </h2>
              </div>
              <button
                type="button"
                className="btn is-sm"
                disabled={submitting}
                onClick={() => setModalOpen(false)}
              >
                {t("common.close")}
              </button>
            </div>

            <form className="profile-modal-form" onSubmit={handleSubmit}>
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
                          placeholder="clash.meta/v1.19.34"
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

              <div className="modal-footer">
                {modalError && (
                  <div className="inline-hint warn selectable" style={{ flex: "1 0 100%" }}>
                    {modalError}
                  </div>
                )}
                <button
                  type="button"
                  className="btn"
                  disabled={submitting}
                  onClick={() => setModalOpen(false)}
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="submit"
                  className="btn is-primary"
                  disabled={submitting}
                >
                  {submitting
                    ? t("profiles.downloadingBtn")
                    : t("profiles.saveBtn")}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {pendingDelete && (
        <div
          className="modal-backdrop"
          onClick={() => setPendingDelete(null)}
          role="dialog"
          aria-modal="true"
        >
          <div className="modal-card is-compact" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="modal-title">{t("profiles.deleteBtn")}</h2>
            </div>
            <div className="modal-body-pad">
              {t("profiles.confirmDelete", { name: pendingDelete.name })}
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                onClick={() => setPendingDelete(null)}
              >
                {t("common.cancel")}
              </button>
              <button
                type="button"
                className="btn is-danger"
                onClick={() => void handleConfirmDelete()}
              >
                {t("profiles.deleteBtn")}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Import Share Links Modal */}
      {shareModalOpen && (
        <div
          className="modal-backdrop"
          onClick={() => !shareSubmitting && setShareModalOpen(false)}
          role="dialog"
          aria-modal="true"
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="modal-title">{t("profiles.modalShareTitle")}</h2>
              <button
                type="button"
                className="btn is-sm is-ghost"
                disabled={shareSubmitting}
                onClick={() => setShareModalOpen(false)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={(ev) => void handleSubmitShareLinks(ev)}>
              <div className="modal-body form-grid">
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
                  <div className="inline-hint warn selectable" style={{ flex: "1 0 100%" }}>
                    {shareError}
                  </div>
                )}
                <button
                  type="button"
                  className="btn"
                  disabled={shareSubmitting}
                  onClick={() => setShareModalOpen(false)}
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="submit"
                  className="btn is-primary"
                  disabled={shareSubmitting || serviceOffline}
                >
                  {shareSubmitting
                    ? t("profiles.importingBtn")
                    : t("profiles.importConfirmBtn")}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
