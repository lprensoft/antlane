import type { TranslationKey } from "../i18n";
import type {
  Locale,
  ReleaseNoteEntry,
  UpdateCheckResult,
  UpdateProgressEvent,
} from "../types";
import { ChangelogMarkdown } from "./ChangelogMarkdown";
import { DownloadIcon } from "./Icons";
import { Badge, Button, Modal } from "./ui";

function pickReleaseNotes(entry: ReleaseNoteEntry, locale: Locale): string {
  if (locale === "zh-CN" || locale === "zh-TW") {
    return entry.notes_zh ?? entry.notes_raw;
  }
  return entry.notes_en ?? entry.notes_raw;
}

function formatBytesMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

interface UpdateModalProps {
  open: boolean;
  onClose: () => void;
  updateInfo: UpdateCheckResult | null;
  appVersion: string;
  locale: Locale;
  updateRunning: boolean;
  updateProgress: UpdateProgressEvent | null;
  updateInstallError: string | null;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onStartInstall: () => Promise<void>;
}

export function UpdateModal({
  open,
  onClose,
  updateInfo,
  appVersion,
  locale,
  updateRunning,
  updateProgress,
  updateInstallError,
  t,
  onStartInstall,
}: UpdateModalProps) {
  const ready = Boolean(open && updateInfo?.has_update && updateInfo.latest_version);
  if (!ready || !updateInfo?.latest_version) {
    return null;
  }

  return (
    <Modal
      open={ready}
      onClose={onClose}
      preventClose={updateRunning}
      cardClassName="update-modal-card"
      ariaLabel={t("update.modalTitle", { version: updateInfo.latest_version })}
      headerLead={
        <div className="row-icon tone-accent">
          <DownloadIcon />
        </div>
      }
      title={t("update.modalTitle", { version: updateInfo.latest_version })}
      subtitle={t("update.modalSubtitle", {
        current: appVersion || updateInfo.current_version,
        count: updateInfo.releases.length,
      })}
      headerActions={
        <Button size="sm" disabled={updateRunning} onClick={onClose}>
          {t("common.close")}
        </Button>
      }
    >
      <div className="update-changelog-list selectable">
        {updateInfo.releases.map((rel) => {
          const notes = pickReleaseNotes(rel, locale).trim();
          const dateStr = rel.published_at ? rel.published_at.slice(0, 10) : null;
          return (
            <div key={rel.tag} className="update-release-card">
              <div className="update-release-header">
                <div className="update-release-badges">
                  <Badge tone="info" mono>
                    v{rel.version}
                  </Badge>
                  {rel.prerelease && (
                    <Badge tone="warn">{t("update.prereleaseBadge")}</Badge>
                  )}
                </div>
                {dateStr && (
                  <span className="update-release-date mono">{dateStr}</span>
                )}
              </div>
              {notes ? (
                <ChangelogMarkdown markdown={notes} />
              ) : (
                <div className="muted" style={{ fontSize: 12 }}>
                  {t("update.noNotes")}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {updateRunning && updateProgress && (
        <div className="update-progress-box">
          <div className="update-progress-row">
            <span className="update-progress-label">
              {updateProgress.phase === "verifying"
                ? t("update.phaseVerifying")
                : updateProgress.phase === "extracting"
                  ? t("update.phaseExtracting")
                  : updateProgress.phase === "launching_updater"
                    ? t("update.phaseLaunching")
                    : t("update.phaseDownloading")}
            </span>
            <span className="update-progress-meta mono">
              {updateProgress.downloaded_bytes > 0
                ? updateProgress.total_bytes
                  ? `${formatBytesMb(updateProgress.downloaded_bytes)} / ${formatBytesMb(updateProgress.total_bytes)}${
                      updateProgress.percent != null
                        ? ` (${Math.round(updateProgress.percent)}%)`
                        : ""
                    }`
                  : formatBytesMb(updateProgress.downloaded_bytes)
                : updateProgress.percent != null
                  ? `${Math.round(updateProgress.percent)}%`
                  : ""}
            </span>
          </div>
          <div
            className="update-progress-track"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={
              updateProgress.phase === "downloading" && updateProgress.percent != null
                ? Math.round(updateProgress.percent)
                : undefined
            }
          >
            <div
              className={`update-progress-bar ${
                updateProgress.phase !== "downloading" ||
                updateProgress.percent == null
                  ? "is-indeterminate"
                  : ""
              }`}
              style={
                updateProgress.phase === "downloading" &&
                updateProgress.percent != null
                  ? { width: `${Math.min(100, Math.max(0, updateProgress.percent))}%` }
                  : undefined
              }
            />
          </div>
        </div>
      )}

      {updateInstallError && (
        <div
          className="inline-hint danger selectable"
          style={{ margin: "10px 18px 12px" }}
        >
          {updateInstallError}
        </div>
      )}

      <div className="modal-footer update-modal-footer">
        <div className="update-footer-hint">{t("update.serviceHint")}</div>
        <div className="modal-header-actions">
          <Button autoFocus disabled={updateRunning} onClick={onClose}>
            {t("update.laterBtn")}
          </Button>
          <Button
            variant="primary"
            disabled={updateRunning}
            onClick={() => void onStartInstall()}
          >
            <DownloadIcon />
            <span>
              {updateRunning
                ? t("update.updatingBtn")
                : updateInstallError
                  ? t("update.retryBtn")
                  : t("update.updateAndRestartBtn")}
            </span>
          </Button>
        </div>
      </div>
    </Modal>
  );
}
