import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  advancePollFailureCount,
  buildCoreUpdateTarget,
  canSubmitCoreUpdate,
  getActiveCheckResult,
  resolveModalCurrentCoreState,
} from "../mihomoCoreUpdateHelpers";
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
  serviceOffline?: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  mihomoPending?: boolean;
  updateRunning?: boolean;
  onRelaunchAsAdmin: () => void;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onRepairBundledMihomo?: () => Promise<void>;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
}

export function MihomoCoreUpdateModal({
  open,
  onClose,
  status,
  locale,
  controlUnavailable,
  serviceOffline = false,
  isElevated,
  relaunchingAdmin,
  mihomoPending = false,
  updateRunning = false,
  onRelaunchAsAdmin,
  onRefreshStatus,
  onRepairBundledMihomo,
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
  const [pollDisconnected, setPollDisconnected] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [doneNotice, setDoneNotice] = useState<string | null>(null);

  const checkSeqRef = useRef(0);
  const prevActiveRef = useRef(false);
  const consecutivePollErrorsRef = useRef(0);
  const openRef = useRef(open);
  openRef.current = open;

  const runCheck = useCallback(
    async (targetChannel: MihomoCoreChannel, proxyFlag: boolean) => {
      const seq = ++checkSeqRef.current;
      setChecking(true);
      setCheckResult(null);
      setCheckError(null);
      try {
        const res = await api.checkMihomoCoreUpdate(targetChannel, proxyFlag);
        if (!openRef.current || seq !== checkSeqRef.current) return;
        setCheckResult(res);
      } catch (e) {
        if (!openRef.current || seq !== checkSeqRef.current) return;
        setCheckResult(null);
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
      consecutivePollErrorsRef.current = 0;
      setPollDisconnected(false);
      return;
    }
    const initialChannel: MihomoCoreChannel =
      status?.mihomo?.managed_core?.channel ?? "stable";
    setChannel(initialChannel);
    setCheckResult(null);
    setCheckError(null);
    setActionError(null);
    setDoneNotice(null);
    setPollDisconnected(false);
    consecutivePollErrorsRef.current = 0;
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

  const activeCheckResult = getActiveCheckResult(checkResult, channel);
  const updateActive = Boolean(progress?.active) || startPending;
  const busy = updateActive || resetPending;

  const syncPollOnce = useCallback(async () => {
    try {
      const next = await api.getMihomoCoreUpdateProgress();
      if (!openRef.current) return;
      consecutivePollErrorsRef.current = 0;
      setPollDisconnected(false);
      setProgress(next);
      if (prevActiveRef.current && !next.active) {
        prevActiveRef.current = false;
        if (next.phase === "done") {
          setCheckResult(null);
          await onRefreshStatus(true);
          setDoneNotice(
            t("mihomoCore.updateSuccess", {
              version:
                next.target_version ?? activeCheckResult?.latest_version ?? "",
            }),
          );
          void runCheck(channel, useProxy);
        } else if (next.phase === "failed") {
          setActionError(next.error ?? t("mihomoCore.updateFailedGeneric"));
          await onRefreshStatus(true);
        }
      }
    } catch {
      if (!openRef.current) return;
      const { nextCount, disconnected } = advancePollFailureCount(
        consecutivePollErrorsRef.current,
      );
      consecutivePollErrorsRef.current = nextCount;
      if (disconnected) {
        setPollDisconnected(true);
        setActionError(t("mihomoCore.pollDisconnectedError"));
      }
    }
  }, [
    activeCheckResult?.latest_version,
    channel,
    onRefreshStatus,
    runCheck,
    t,
    useProxy,
  ]);

  useEffect(() => {
    if (!open || !progress?.active || pollDisconnected) return;
    let cancelled = false;
    const timer = window.setInterval(() => {
      if (!cancelled) {
        void syncPollOnce();
      }
    }, 300);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [open, progress?.active, pollDisconnected, syncPollOnce]);

  const handleChannelChange = (nextChannel: MihomoCoreChannel) => {
    if (busy || nextChannel === channel) return;
    setChannel(nextChannel);
    setCheckResult(null);
    setCheckError(null);
    setDoneNotice(null);
    setActionError(null);
    void runCheck(nextChannel, useProxy);
  };

  const handleStartUpdate = async () => {
    if (busy || controlUnavailable) return;
    const pinnedTarget = buildCoreUpdateTarget(activeCheckResult);
    if (!pinnedTarget) {
      setActionError(t("mihomoCore.missingDigestError"));
      return;
    }
    setActionError(null);
    setDoneNotice(null);
    setPollDisconnected(false);
    consecutivePollErrorsRef.current = 0;
    setStartPending(true);
    try {
      const started = await api.startMihomoCoreUpdate(
        channel,
        useProxy,
        pinnedTarget,
      );
      setProgress(started);
      prevActiveRef.current = started.active;
      if (!started.active) {
        if (started.phase === "done") {
          setCheckResult(null);
          await onRefreshStatus(true);
          setDoneNotice(
            t("mihomoCore.updateSuccess", {
              version: started.target_version ?? pinnedTarget.version,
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
      setCheckResult(null);
      await onRefreshStatus(true);
      setDoneNotice(t("mihomoCore.resetSuccess"));
      void runCheck(channel, useProxy);
    } catch (e) {
      setActionError(String(e));
    } finally {
      setResetPending(false);
    }
  };

  const handleReconnectPoll = () => {
    consecutivePollErrorsRef.current = 0;
    setPollDisconnected(false);
    setActionError(null);
    void syncPollOnce();
  };

  const {
    isUsingCustomBinary,
    managedCore,
    coreRecoveryPending,
    currentSource,
    currentVersion,
    bundledVersion,
    bundledBinaryMissing,
    aliasName,
    canResetManaged,
  } = resolveModalCurrentCoreState(status, activeCheckResult);
  const adminLocked =
    controlUnavailable && isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const canSubmit = canSubmitCoreUpdate({
    activeResult: activeCheckResult,
    busy,
    controlUnavailable,
    checking,
  });
  const missingDigest = Boolean(
    activeCheckResult && !buildCoreUpdateTarget(activeCheckResult),
  );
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
      : activeCheckResult && !activeCheckResult.has_update
        ? t("mihomoCore.reinstallBtn")
        : t("mihomoCore.updateNowBtn");

  return (
    <Modal
      open={open}
      onClose={onClose}
      preventClose={busy && !pollDisconnected}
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
        <Button
          size="sm"
          disabled={busy && !pollDisconnected}
          onClick={onClose}
        >
          {t("common.close")}
        </Button>
      }
      footer={
        <div className="mihomo-core-modal-footer">
          <div className="update-footer-hint">
            {adminLocked ? (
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
            {pollDisconnected && (
              <Button size="sm" onClick={handleReconnectPoll}>
                <RefreshIcon />
                <span>{t("mihomoCore.reconnectPollBtn")}</span>
              </Button>
            )}
            <Button disabled={busy && !pollDisconnected} onClick={onClose}>
              {t("common.close")}
            </Button>
            <Button
              variant="primary"
              disabled={!canSubmit}
              title={adminTip}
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

        {coreRecoveryPending && (
          <Banner
            compact
            tone="warn"
            icon={<AlertIcon />}
            title={t("mihomoCore.recoveryPendingTitle")}
            description={t("mihomoCore.recoveryPendingDesc")}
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
            <div className="mihomo-core-control-right">
              {bundledBinaryMissing && onRepairBundledMihomo && (
                <Button
                  size="sm"
                  disabled={
                    busy || controlUnavailable || mihomoPending || updateRunning
                  }
                  title={adminTip}
                  onClick={() => void onRepairBundledMihomo()}
                >
                  <DownloadIcon />
                  <span>{t("settings.mihomoRepairBtn")}</span>
                </Button>
              )}
              <Button
                variant={coreRecoveryPending ? "primary" : "default"}
                size="sm"
                disabled={busy || controlUnavailable || bundledBinaryMissing}
                title={adminTip}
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
            </div>
          )}
        </div>

        {canResetManaged && bundledBinaryMissing && (
          <div className="hint-line setting-hint-warn">
            <AlertIcon width={14} height={14} />
            <span>{t("mihomoCore.resetNeedsBundledRepairHint")}</span>
          </div>
        )}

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
                setCheckResult(null);
                setCheckError(null);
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

        {missingDigest && (
          <div className="inline-hint danger selectable">
            {t("mihomoCore.missingDigestError")}
          </div>
        )}

        {checkError && (
          <div className="inline-hint danger selectable">{checkError}</div>
        )}

        {actionError && (
          <div className="inline-hint danger selectable">{actionError}</div>
        )}

        <div className="mihomo-core-release-box">
          {checking && !activeCheckResult ? (
            <div className="mihomo-core-loading muted">
              {t("mihomoCore.checkingReleaseText")}
            </div>
          ) : activeCheckResult ? (
            <div className="update-release-card">
              <div className="update-release-header">
                <div className="update-release-badges">
                  <Badge tone="neutral" mono>
                    {currentVersion ||
                      activeCheckResult.current_version ||
                      t("common.unknown")}
                  </Badge>
                  <span className="mihomo-core-version-arrow">→</span>
                  <Badge
                    tone={activeCheckResult.has_update ? "accent" : "info"}
                    mono
                  >
                    {activeCheckResult.latest_version}
                  </Badge>
                  <Badge
                    tone={activeCheckResult.has_update ? "accent" : "neutral"}
                  >
                    {activeCheckResult.has_update
                      ? t("mihomoCore.updateAvailableBadge")
                      : t("mihomoCore.upToDateBadge")}
                  </Badge>
                </div>
                <div className="mihomo-core-release-meta mono">
                  {activeCheckResult.published_at && (
                    <span>{activeCheckResult.published_at.slice(0, 10)}</span>
                  )}
                  {activeCheckResult.asset_size > 0 && (
                    <span>{formatBytesMb(activeCheckResult.asset_size)}</span>
                  )}
                  <button
                    type="button"
                    className="mihomo-core-link-btn"
                    title={`${t("mihomoCore.openReleasePageAria")} (${activeCheckResult.html_url})`}
                    aria-label={t("mihomoCore.openReleasePageAria")}
                    onClick={() =>
                      void api.openExternalUrl(activeCheckResult.html_url)
                    }
                  >
                    <ExternalLinkIcon width={13} height={13} />
                  </button>
                </div>
              </div>
              <div className="mihomo-core-asset-line mono">
                {activeCheckResult.asset_name}
              </div>
              <div className="mihomo-core-notes-scroll selectable">
                {activeCheckResult.release_notes.trim() ? (
                  <ChangelogMarkdown
                    markdown={activeCheckResult.release_notes}
                  />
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
