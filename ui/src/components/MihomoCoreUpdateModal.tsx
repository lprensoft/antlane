import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import type {
  EngineStatus,
  Locale,
  MihomoCoreChannel,
  MihomoCoreSource,
  MihomoCoreUpdateCheckResult,
  MihomoCoreUpdateProgress,
} from "../types";
import { ChangelogMarkdown } from "./ChangelogMarkdown";
import {
  AlertIcon,
  CheckCircleIcon,
  CpuIcon,
  DownloadIcon,
  ExternalLinkIcon,
  InfoIcon,
  RefreshIcon,
} from "./Icons";
import {
  Badge,
  Banner,
  Button,
  Modal,
  SegmentedControl,
  ToggleSwitch,
} from "./ui";

function formatBytesMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function sourceLabelKey(
  source: MihomoCoreSource,
  channel?: MihomoCoreChannel | null,
): TranslationKey {
  if (source === "custom") return "mihomoCore.sourceCustom";
  if (source === "managed") {
    return channel === "alpha"
      ? "mihomoCore.sourceManagedAlpha"
      : "mihomoCore.sourceManagedStable";
  }
  return "mihomoCore.sourceBundled";
}

function sourceBadgeTone(
  source: MihomoCoreSource,
  channel?: MihomoCoreChannel | null,
): "neutral" | "info" | "warn" | "accent" {
  if (source === "custom") return "accent";
  if (source === "managed") {
    return channel === "alpha" ? "warn" : "info";
  }
  return "neutral";
}

function phaseLabelKey(phase: MihomoCoreUpdateProgress["phase"]): TranslationKey {
  switch (phase) {
    case "checking":
      return "mihomoCore.phaseChecking";
    case "downloading":
      return "mihomoCore.phaseDownloading";
    case "verifying":
      return "mihomoCore.phaseVerifying";
    case "testing_config":
      return "mihomoCore.phaseTestingConfig";
    case "swapping":
      return "mihomoCore.phaseSwapping";
    case "restarting":
      return "mihomoCore.phaseRestarting";
    case "done":
      return "mihomoCore.phaseDone";
    case "failed":
      return "mihomoCore.phaseFailed";
    default:
      return "mihomoCore.phaseIdle";
  }
}

interface MihomoCoreUpdateModalProps {
  open: boolean;
  onClose: () => void;
  status: EngineStatus | null;
  locale: Locale;
  controlUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
}

export function MihomoCoreUpdateModal({
  open,
  onClose,
  status,
  locale,
  controlUnavailable,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  onRefreshStatus,
  t,
}: MihomoCoreUpdateModalProps) {
  const [channel, setChannel] = useState<MihomoCoreChannel>("stable");
  const [useProxy, setUseProxy] = useState(true);
  const [checking, setChecking] = useState(false);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [checkResult, setCheckResult] =
    useState<MihomoCoreUpdateCheckResult | null>(null);
  const [progress, setProgress] = useState<MihomoCoreUpdateProgress | null>(
    null,
  );
  const [startPending, setStartPending] = useState(false);
  const [resetPending, setResetPending] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [doneNotice, setDoneNotice] = useState<string | null>(null);

  const checkSeqRef = useRef(0);
  const prevActiveRef = useRef(false);
  const openRef = useRef(open);
  openRef.current = open;

  const runCheck = useCallback(
    async (targetChannel: MihomoCoreChannel, proxyFlag: boolean) => {
      const seq = ++checkSeqRef.current;
      setChecking(true);
      setCheckError(null);
      try {
        const res = await api.checkMihomoCoreUpdate(targetChannel, proxyFlag);
        if (!openRef.current || seq !== checkSeqRef.current) return;
        setCheckResult(res);
      } catch (e) {
        if (!openRef.current || seq !== checkSeqRef.current) return;
        setCheckError(String(e));
      } finally {
        if (seq === checkSeqRef.current) {
          setChecking(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    if (!open) {
      prevActiveRef.current = false;
      return;
    }
    const initialChannel: MihomoCoreChannel =
      status?.mihomo?.managed_core?.channel ?? "stable";
    setChannel(initialChannel);
    setActionError(null);
    setDoneNotice(null);
    void (async () => {
      try {
        const currentProg = await api.getMihomoCoreUpdateProgress();
        if (!openRef.current) return;
        setProgress(currentProg);
        prevActiveRef.current = currentProg.active;
        if (currentProg.active && currentProg.channel) {
          setChannel(currentProg.channel);
          void runCheck(currentProg.channel, useProxy);
          return;
        }
      } catch {
        // Ignore progress sync error outside Tauri or transient IPC hiccup
      }
      void runCheck(initialChannel, useProxy);
    })();
    // Only run initialization when modal transitions to open.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const updateActive = Boolean(progress?.active) || startPending;
  const busy = updateActive || resetPending;

  useEffect(() => {
    if (!open || !progress?.active) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const next = await api.getMihomoCoreUpdateProgress();
        if (cancelled || !openRef.current) return;
        setProgress(next);
        if (prevActiveRef.current && !next.active) {
          prevActiveRef.current = false;
          if (next.phase === "done") {
            await onRefreshStatus(true);
            setDoneNotice(
              t("mihomoCore.updateSuccess", {
                version: next.target_version ?? checkResult?.latest_version ?? "",
              }),
            );
            void runCheck(channel, useProxy);
          } else if (next.phase === "failed") {
            setActionError(next.error ?? t("mihomoCore.updateFailedGeneric"));
            await onRefreshStatus(true);
          }
        }
      } catch {
        // Keep polling on transient error
      }
    };
    const timer = window.setInterval(() => {
      void poll();
    }, 300);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [
    open,
    progress?.active,
    channel,
    useProxy,
    checkResult?.latest_version,
    onRefreshStatus,
    runCheck,
    t,
  ]);

  const handleChannelChange = (nextChannel: MihomoCoreChannel) => {
    if (busy || nextChannel === channel) return;
    setChannel(nextChannel);
    setDoneNotice(null);
    setActionError(null);
    void runCheck(nextChannel, useProxy);
  };

  const handleStartUpdate = async () => {
    if (busy || controlUnavailable) return;
    setActionError(null);
    setDoneNotice(null);
    setStartPending(true);
    try {
      const started = await api.startMihomoCoreUpdate(
        channel,
        useProxy,
        checkResult?.latest_tag ?? null,
      );
      setProgress(started);
      prevActiveRef.current = started.active;
      if (!started.active) {
        if (started.phase === "done") {
          await onRefreshStatus(true);
          setDoneNotice(
            t("mihomoCore.updateSuccess", {
              version: started.target_version ?? checkResult?.latest_version ?? "",
            }),
          );
          void runCheck(channel, useProxy);
        } else if (started.phase === "failed") {
          setActionError(started.error ?? t("mihomoCore.updateFailedGeneric"));
        }
      }
    } catch (e) {
      setActionError(String(e));
    } finally {
      setStartPending(false);
    }
  };

  const handleResetToBundled = async () => {
    if (busy || controlUnavailable) return;
    setActionError(null);
    setDoneNotice(null);
    setResetPending(true);
    try {
      await api.resetMihomoManagedCore();
      await onRefreshStatus(true);
      setDoneNotice(t("mihomoCore.resetSuccess"));
      void runCheck(channel, useProxy);
    } catch (e) {
      setActionError(String(e));
    } finally {
      setResetPending(false);
    }
  };

  const mihomoStatus = status?.mihomo;
  const isUsingCustomBinary = Boolean(
    mihomoStatus?.config.custom_binary_path || mihomoStatus?.has_custom_binary,
  );
  const managedCore =
    checkResult?.managed_core ?? mihomoStatus?.managed_core ?? null;
  const currentSource: MihomoCoreSource = isUsingCustomBinary
    ? "custom"
    : managedCore
      ? "managed"
      : (checkResult?.current_source ?? mihomoStatus?.core_source ?? "bundled");
  const currentVersion =
    checkResult?.current_version ??
    mihomoStatus?.version ??
    managedCore?.version ??
    mihomoStatus?.bundled_version ??
    null;
  const bundledVersion =
    checkResult?.bundled_version ?? mihomoStatus?.bundled_version ?? null;
  const aliasName = !isUsingCustomBinary
    ? mihomoStatus?.config.bundled_binary_name?.trim() || null
    : null;

  const canResetManaged = Boolean(managedCore) && !isUsingCustomBinary;
  const isStandardMode = controlUnavailable && isElevated === false;
  const showProgressBox = Boolean(
    progress &&
      (progress.active ||
        (progress.phase !== "idle" &&
          progress.phase !== "done" &&
          progress.phase !== "failed")),
  );

  const primaryActionLabel = updateActive
    ? t("mihomoCore.updatingBtn")
    : actionError
      ? t("update.retryBtn")
      : checkResult && !checkResult.has_update
        ? t("mihomoCore.reinstallBtn")
        : t("mihomoCore.updateNowBtn");

  return (
    <Modal
      open={open}
      onClose={onClose}
      preventClose={busy}
      cardClassName="mihomo-core-modal-card"
      ariaLabel={t("mihomoCore.modalTitle")}
      headerLead={
        <div className="row-icon tone-accent">
          <CpuIcon />
        </div>
      }
      title={t("mihomoCore.modalTitle")}
      subtitle={t("mihomoCore.modalSubtitle")}
      headerActions={
        <Button size="sm" disabled={busy} onClick={onClose}>
          {t("common.close")}
        </Button>
      }
      footer={
        <div className="mihomo-core-modal-footer">
          <div className="update-footer-hint">
            {isStandardMode ? (
              <div className="mihomo-core-admin-hint">
                <span>{t("mihomoCore.adminRequiredHint")}</span>
                <Button
                  size="sm"
                  disabled={relaunchingAdmin}
                  onClick={onRelaunchAsAdmin}
                >
                  {relaunchingAdmin
                    ? t("sidebar.elevatingShortBtn")
                    : t("banner.relaunchAdminBtn")}
                </Button>
              </div>
            ) : (
              t("mihomoCore.restartHint")
            )}
          </div>
          <div className="modal-footer-actions">
            <Button disabled={busy} onClick={onClose}>
              {t("common.close")}
            </Button>
            <Button
              variant="primary"
              disabled={busy || controlUnavailable || checking || !checkResult}
              onClick={() => void handleStartUpdate()}
            >
              <DownloadIcon />
              <span>{primaryActionLabel}</span>
            </Button>
          </div>
        </div>
      }
    >
      <div className="mihomo-core-modal-body">
        {isUsingCustomBinary && (
          <Banner
            compact
            tone="warn"
            icon={<AlertIcon />}
            title={t("mihomoCore.customActiveTitle")}
            description={t("mihomoCore.customActiveDesc")}
          />
        )}

        <div className="mihomo-core-status-card">
          <div className="mihomo-core-status-main">
            <div className="mihomo-core-status-badges">
              <span className="mihomo-core-status-label">
                {t("mihomoCore.currentCoreLabel")}
              </span>
              <Badge tone="info" mono>
                {currentVersion || t("common.unknown")}
              </Badge>
              <Badge
                tone={sourceBadgeTone(
                  currentSource,
                  managedCore?.channel ?? null,
                )}
              >
                {t(
                  sourceLabelKey(currentSource, managedCore?.channel ?? null),
                )}
              </Badge>
              {aliasName && (
                <Badge tone="accent" mono>
                  {aliasName}
                </Badge>
              )}
            </div>
            <div className="mihomo-core-status-meta mono">
              <span>windows-amd64-compatible</span>
              {managedCore && (
                <span>
                  {t("mihomoCore.updatedAtMeta", {
                    date: new Date(managedCore.updated_at_ms).toLocaleDateString(
                      locale,
                    ),
                  })}
                </span>
              )}
            </div>
          </div>
          {canResetManaged && (
            <Button
              size="sm"
              disabled={busy || controlUnavailable}
              onClick={() => void handleResetToBundled()}
            >
              <span>
                {resetPending
                  ? t("mihomoCore.resettingBtn")
                  : bundledVersion
                    ? t("mihomoCore.resetBundledWithVerBtn", {
                        version: bundledVersion,
                      })
                    : t("mihomoCore.resetBundledBtn")}
              </span>
            </Button>
          )}
        </div>

        <div className="mihomo-core-controls">
          <div className="mihomo-core-control-row">
            <span className="mihomo-core-control-label">
              {t("mihomoCore.channelLabel")}
            </span>
            <div className="mihomo-core-control-right">
              <SegmentedControl<MihomoCoreChannel>
                ariaLabel={t("mihomoCore.channelLabel")}
                disabled={busy || checking}
                value={channel}
                onChange={handleChannelChange}
                options={[
                  { value: "stable", label: t("mihomoCore.channelStable") },
                  { value: "alpha", label: t("mihomoCore.channelAlpha") },
                ]}
              />
              <Button
                size="sm"
                disabled={busy || checking}
                onClick={() => void runCheck(channel, useProxy)}
              >
                <RefreshIcon />
                <span>
                  {checking
                    ? t("mihomoCore.checkingBtn")
                    : t("mihomoCore.refreshCheckBtn")}
                </span>
              </Button>
            </div>
          </div>

          {channel === "alpha" && (
            <div className="hint-line setting-hint-warn">
              <AlertIcon width={14} height={14} />
              <span>{t("mihomoCore.alphaWarningHint")}</span>
            </div>
          )}

          <div className="mihomo-core-control-row">
            <div className="mihomo-core-proxy-text">
              <span className="mihomo-core-control-label">
                {t("mihomoCore.useProxyLabel")}
              </span>
              <span className="mihomo-core-control-desc">
                {t("mihomoCore.useProxyDesc")}
              </span>
            </div>
            <ToggleSwitch
              checked={useProxy}
              disabled={busy || checking}
              onChange={(next) => {
                setUseProxy(next);
                void runCheck(channel, next);
              }}
              ariaLabel={t("mihomoCore.useProxyLabel")}
            />
          </div>
        </div>

        {doneNotice && (
          <div className="hint-line" style={{ color: "var(--accent)" }}>
            <CheckCircleIcon width={14} height={14} />
            <span>{doneNotice}</span>
          </div>
        )}

        {checkError && (
          <div className="inline-hint danger selectable">{checkError}</div>
        )}

        {actionError && (
          <div className="inline-hint danger selectable">{actionError}</div>
        )}

        <div className="mihomo-core-release-box">
          {checking && !checkResult ? (
            <div className="mihomo-core-loading muted">
              {t("mihomoCore.checkingReleaseText")}
            </div>
          ) : checkResult ? (
            <div className="update-release-card">
              <div className="update-release-header">
                <div className="update-release-badges">
                  <Badge tone="neutral" mono>
                    {checkResult.current_version || t("common.unknown")}
                  </Badge>
                  <span className="mihomo-core-version-arrow">→</span>
                  <Badge
                    tone={checkResult.has_update ? "accent" : "info"}
                    mono
                  >
                    {checkResult.latest_version}
                  </Badge>
                  <Badge tone={checkResult.has_update ? "accent" : "neutral"}>
                    {checkResult.has_update
                      ? t("mihomoCore.updateAvailableBadge")
                      : t("mihomoCore.upToDateBadge")}
                  </Badge>
                </div>
                <div className="mihomo-core-release-meta mono">
                  {checkResult.published_at && (
                    <span>{checkResult.published_at.slice(0, 10)}</span>
                  )}
                  {checkResult.asset_size > 0 && (
                    <span>{formatBytesMb(checkResult.asset_size)}</span>
                  )}
                  <button
                    type="button"
                    className="link-btn"
                    title={checkResult.html_url}
                    onClick={() => void api.openExternalUrl(checkResult.html_url)}
                  >
                    <ExternalLinkIcon width={13} height={13} />
                  </button>
                </div>
              </div>
              <div className="mihomo-core-asset-line mono">
                {checkResult.asset_name}
              </div>
              <div className="mihomo-core-notes-scroll selectable">
                {checkResult.release_notes.trim() ? (
                  <ChangelogMarkdown markdown={checkResult.release_notes} />
                ) : (
                  <div className="hint-line muted">
                    <InfoIcon width={14} height={14} />
                    <span>{t("update.noNotes")}</span>
                  </div>
                )}
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {showProgressBox && progress && (
        <div className="update-progress-box">
          <div className="update-progress-row">
            <span className="update-progress-label">
              {t(phaseLabelKey(progress.phase))}
            </span>
            <span className="update-progress-meta mono">
              {progress.phase === "downloading" && progress.downloaded_bytes > 0
                ? progress.total_bytes
                  ? `${formatBytesMb(progress.downloaded_bytes)} / ${formatBytesMb(progress.total_bytes)}${
                      progress.percent != null ? ` (${progress.percent}%)` : ""
                    }`
                  : formatBytesMb(progress.downloaded_bytes)
                : progress.percent != null
                  ? `${progress.percent}%`
                  : ""}
            </span>
          </div>
          <div
            className="update-progress-track"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={
              progress.phase === "downloading" && progress.percent != null
                ? progress.percent
                : undefined
            }
          >
            <div
              className={`update-progress-bar ${
                progress.phase !== "downloading" || progress.percent == null
                  ? "is-indeterminate"
                  : ""
              }`}
              style={
                progress.phase === "downloading" && progress.percent != null
                  ? {
                      width: `${Math.min(100, Math.max(0, progress.percent))}%`,
                    }
                  : undefined
              }
            />
          </div>
        </div>
      )}
    </Modal>
  );
}
