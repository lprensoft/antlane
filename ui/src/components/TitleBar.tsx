import type { MouseEvent } from "react";
import type { TranslationKey } from "../i18n";
import {
  ChromeCloseIcon,
  ChromeMaximizeIcon,
  ChromeMinimizeIcon,
  ChromeRestoreIcon,
  PanelLeftIcon,
} from "./Icons";

export interface TitleBarProps {
  appVersion: string;
  isMaximized: boolean;
  sidebarCollapsed?: boolean;
  onToggleSidebar?: () => void;
  onStartDragging: () => void;
  onMinimize: () => void;
  onToggleMaximize: () => void;
  onClose: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
}

/** Custom merged title bar for the undecorated main window (Scheme A). */
export function TitleBar({
  appVersion,
  isMaximized,
  sidebarCollapsed = false,
  onToggleSidebar,
  onStartDragging,
  onMinimize,
  onToggleMaximize,
  onClose,
  t,
}: TitleBarProps) {
  const maxLabel = isMaximized ? t("titlebar.restore") : t("titlebar.maximize");
  const sidebarToggleLabel = sidebarCollapsed
    ? t("titlebar.expandSidebar")
    : t("titlebar.collapseSidebar");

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
        {onToggleSidebar && (
          <button
            type="button"
            className="titlebar-sidebar-toggle"
            aria-expanded={!sidebarCollapsed}
            aria-label={sidebarToggleLabel}
            title={sidebarToggleLabel}
            onClick={onToggleSidebar}
          >
            <PanelLeftIcon width={15} height={15} />
          </button>
        )}
        <img
          src="/app-icon-small.svg"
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
      </div>

      <div className="titlebar-controls">
        <button
          type="button"
          className="titlebar-btn"
          aria-label={t("titlebar.minimize")}
          title={t("titlebar.minimize")}
          onClick={onMinimize}
        >
          <ChromeMinimizeIcon width={10} height={10} />
        </button>
        <button
          type="button"
          className="titlebar-btn"
          aria-label={maxLabel}
          title={maxLabel}
          onClick={onToggleMaximize}
        >
          {isMaximized ? (
            <ChromeRestoreIcon width={10} height={10} />
          ) : (
            <ChromeMaximizeIcon width={10} height={10} />
          )}
        </button>
        <button
          type="button"
          className="titlebar-btn is-close"
          aria-label={t("titlebar.close")}
          title={t("titlebar.close")}
          onClick={onClose}
        >
          <ChromeCloseIcon width={10} height={10} />
        </button>
      </div>
    </header>
  );
}
