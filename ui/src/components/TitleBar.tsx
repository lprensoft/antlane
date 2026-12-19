import type { MouseEvent } from "react";
import type { TranslationKey } from "../i18n";
import { isProtectStateLive, type ProtectState } from "../protectState";

export interface TitleBarProps {
  appVersion: string;
  protectState: ProtectState;
  isMaximized: boolean;
  onStartDragging: () => void;
  onMinimize: () => void;
  onToggleMaximize: () => void;
  onClose: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
}

const STATE_LABEL_KEY: Record<ProtectState, TranslationKey> = {
  ok: "titlebar.stateOk",
  locked: "titlebar.stateLocked",
  core_down: "titlebar.stateCoreDown",
  degraded: "titlebar.stateDegraded",
  paused: "titlebar.statePaused",
  starting: "titlebar.stateStarting",
  offline: "titlebar.stateOffline",
};

/** Custom merged title bar for the undecorated main window (Scheme A). */
export function TitleBar({
  appVersion,
  protectState,
  isMaximized,
  onStartDragging,
  onMinimize,
  onToggleMaximize,
  onClose,
  t,
}: TitleBarProps) {
  const live = isProtectStateLive(protectState);
  const stateLabel = t(STATE_LABEL_KEY[protectState]);
  const maxLabel = isMaximized ? t("titlebar.restore") : t("titlebar.maximize");

  const handleDragMouseDown = (e: MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    if ((e.target as HTMLElement | null)?.closest("button")) return;
    e.preventDefault();
    if (e.detail === 2) {
      onToggleMaximize();
    } else if (e.detail === 1) {
      onStartDragging();
    }
  };

  return (
    <header className="titlebar">
      <div className="titlebar-drag" onMouseDown={handleDragMouseDown}>
        <img
          src="/app-icon.png"
          alt="Antlane"
          className="titlebar-logo"
          draggable={false}
        />
        <span className="titlebar-brand-text">
          <span className="titlebar-name">Antlane</span>
          {appVersion && (
            <span className="titlebar-version mono">v{appVersion}</span>
          )}
        </span>
        <div className="titlebar-spacer" />
        <div className={`titlebar-state is-${protectState}`}>
          <span className={`status-dot is-state ${live ? "is-live" : ""}`} />
          <span>{stateLabel}</span>
        </div>
      </div>

      <div className="titlebar-controls">
        <button
          type="button"
          className="titlebar-btn"
          aria-label={t("titlebar.minimize")}
          title={t("titlebar.minimize")}
          onClick={onMinimize}
        >
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <path d="M0.5 5h9" stroke="currentColor" strokeWidth="1" strokeLinecap="round" />
          </svg>
        </button>
        <button
          type="button"
          className="titlebar-btn"
          aria-label={maxLabel}
          title={maxLabel}
          onClick={onToggleMaximize}
        >
          {isMaximized ? (
            <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
              <rect x="0.5" y="2.5" width="7" height="7" rx="1.4" stroke="currentColor" strokeWidth="1" />
              <path
                d="M2.5 2.5V1.9A1.4 1.4 0 0 1 3.9 0.5H8.1A1.4 1.4 0 0 1 9.5 1.9V6.1A1.4 1.4 0 0 1 8.1 7.5H7.5"
                stroke="currentColor"
                strokeWidth="1"
                strokeLinecap="round"
              />
            </svg>
          ) : (
            <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
              <rect x="0.5" y="0.5" width="9" height="9" rx="1.6" stroke="currentColor" strokeWidth="1" />
            </svg>
          )}
        </button>
        <button
          type="button"
          className="titlebar-btn is-close"
          aria-label={t("titlebar.close")}
          title={t("titlebar.close")}
          onClick={onClose}
        >
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <path d="M0.75 0.75l8.5 8.5M9.25 0.75l-8.5 8.5" stroke="currentColor" strokeWidth="1" strokeLinecap="round" />
          </svg>
        </button>
      </div>
    </header>
  );
}
