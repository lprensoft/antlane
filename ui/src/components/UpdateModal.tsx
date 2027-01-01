import { api } from "../api";
import type { TranslationKey } from "../i18n";
import type {
  Locale,
  UpdateCheckResult,
  UpdateProgressEvent,
} from "../types";
import {
  getEmptyReleaseNotesKey,
  pickReleaseNotes,
  resolveSafeReleaseHtmlUrl,
  resolveUpdateModalView,
} from "../updateModalHelpers";
import { ChangelogMarkdown } from "./ChangelogMarkdown";
import { DownloadIcon, ExternalLinkIcon, FileIcon } from "./Icons";
import { Badge, Button, Modal } from "./ui";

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
  const view = resolveUpdateModalView(open, updateInfo);
  if (!view || !updateInfo) {
    return null;
  }

  const isCurrentChangelog = view.mode === "current_changelog";
  const safeReleaseUrl = isCurrentChangelog
    ? resolveSafeReleaseHtmlUrl(view.release)
    : null;
  const modalTitle = isCurrentChangelog
    ? t("update.currentModalTitle", { version: view.version })
    : t("update.modalTitle", { version: view.version });
  const modalSubtitle = isCurrentChangelog
    ? t("update.currentModalSubtitle")
    : t("update.modalSubtitle", {
        current: appVersion || updateInfo.current_version,
        count: view.releases.length,
      });

  return (
    <Modal
      open={true}
      onClose={onClose}
      preventClose={!isCurrentChangelog && updateRunning}
      cardClassName="update-modal-card"
      ariaLabel={modalTitle}
      headerLead={
        <div
          className={
            isCurrentChangelog ? "row-icon tone-info" : "row-icon tone-accent"
          }
        >
          {isCurrentChangelog ? <FileIcon /> : <DownloadIcon />}
        </div>
      }
      title={modalTitle}
      subtitle={modalSubtitle}
      headerActions={
        <Button
          size="sm"
          disabled={!isCurrentChangelog && updateRunning}
          onClick={onClose}
        >
          {t("common.close")}
        </Button>
      }
    >
      <div className="update-changelog-list selectable">
        {view.releases.map((rel) => {
          const notes = pickReleaseNotes(rel, locale).trim();
          const dateStr = rel.published_at ? rel.published_at.slice(0, 10) : null;
          return (
            <div key={rel.tag} className="update-release-card">
              <div className="update-release-header">
                <div className="update-release-badges">
                  <Badge tone="info" mono>
                    v{rel.version}
                  </Badge>
                  {isCurrentChangelog && (
                    <Badge tone="accent">{t("update.currentVersionBadge")}</Badge>
                  )}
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
                  {t(getEmptyReleaseNotesKey(rel))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {!isCurrentChangelog && updateRunning && updateProgress && (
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

      {!isCurrentChangelog && updateInstallError && (
        <div
          className="inline-hint danger selectable"
          style={{ margin: "10px 18px 12px" }}
        >
          {updateInstallError}
        </div>
      )}

      {isCurrentChangelog ? (
        <div className="modal-footer">
          {safeReleaseUrl && (
            <Button
              onClick={() => {
                void api.openExternalUrl(safeReleaseUrl).catch((err) => {
                  console.warn("Failed to open release page URL:", err);
                });
              }}
            >
              <ExternalLinkIcon />
              <span>{t("update.viewOnGithubBtn")}</span>
            </Button>
          )}
          <Button autoFocus onClick={onClose}>
            {t("common.close")}
          </Button>
        </div>
      ) : (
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
      )}
    </Modal>
  );
}
