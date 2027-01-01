import {
  useEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type PointerEvent,
  type TransitionEvent,
} from "react";
import type { TranslationKey } from "../i18n";
import {
  SIDEBAR_DEFAULT_WIDTH,
  SIDEBAR_MAX_WIDTH,
  SIDEBAR_MIN_WIDTH,
  clampSidebarWidthToRange,
  resolveSidebarResizeEnd,
  resolveSidebarResizeKeyboardAction,
  type SidebarResizeEndReason,
  type SidebarResizeSession,
} from "../sidebarState";
import { requestGlobalTooltipReposition } from "./ui/GlobalTooltip";
import type { ProtectState } from "../protectState";
import {
  hasEnabledWifiRule,
  type AutomationRuntimeSummary,
  type AutomationStatusSnapshot,
  type MihomoProxiesSnapshot,
} from "../types";
import { countRealMihomoNodes } from "../pages/DashboardPage";
import { SidebarFontIcon } from "./FontIcon";

export type NavPage =
  | "dashboard"
  | "proxies"
  | "rules"
  | "routing"
  | "profiles"
  | "presets"
  | "automation"
  | "connections"
  | "traffic"
  | "logs"
  | "settings";

function formatNavCount(count: number): string {
  if (count < 10_000) return String(count);
  return `${(count / 1000).toFixed(1).replace(/\.0$/, "")}k`;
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

const STATE_TOOLTIP_KEY: Record<ProtectState, TranslationKey> = {
  ok: "sidebar.protectTooltipOk",
  locked: "sidebar.protectTooltipLocked",
  core_down: "sidebar.protectTooltipCoreDown",
  degraded: "sidebar.protectTooltipDegraded",
  paused: "sidebar.protectTooltipPaused",
  starting: "sidebar.protectTooltipStarting",
  offline: "sidebar.protectTooltipOffline",
};

export type SidebarAutomationState = "off" | "active" | "warn";

export function resolveSidebarAutomationState(
  summary?: AutomationRuntimeSummary | null,
  snapshot?: AutomationStatusSnapshot | null,
  serviceOffline = false,
): SidebarAutomationState {
  if (serviceOffline) return "off";
  if (summary) {
    const enabled = Boolean(summary.enabled || summary.lan_guard_enabled);
    if (!enabled) return "off";
    const hasError = Boolean(
      (summary.last_error && summary.last_error.trim()) ||
        (summary.lan_guard_apply_error && summary.lan_guard_apply_error.trim()),
    );
    if (hasError) return "warn";
    const hasWifiRules = Boolean(summary.has_enabled_wifi_rules);
    if (
      summary.enabled &&
      hasWifiRules &&
      summary.wlan_state?.type === "unavailable"
    ) {
      return "warn";
    }
    return "active";
  }
  if (!snapshot) return "off";
  const enabled = Boolean(
    snapshot.config.enabled || snapshot.config.lan_guard?.enabled,
  );
  if (!enabled) return "off";
  const hasError = Boolean(
    (snapshot.runtime.last_error && snapshot.runtime.last_error.trim()) ||
      (snapshot.runtime.lan_guard_apply_error &&
        snapshot.runtime.lan_guard_apply_error.trim()),
  );
  if (hasError) return "warn";
  const hasWifiRules =
    snapshot.runtime.has_enabled_wifi_rules ??
    hasEnabledWifiRule(snapshot.config);
  const wlanState =
    snapshot.runtime.network?.wlan_state ?? snapshot.runtime.wlan_state;
  if (
    snapshot.config.enabled &&
    hasWifiRules &&
    wlanState?.type === "unavailable"
  ) {
    return "warn";
  }
  return "active";
}

export function shouldRepositionTooltipOnSidebarTransition(event: {
  target: EventTarget | null;
  currentTarget: EventTarget | null;
  propertyName: string;
}): boolean {
  return (
    event.target === event.currentTarget &&
    event.propertyName === "width"
  );
}

interface SidebarProps {
  page: NavPage;
  onSelectPage: (page: NavPage) => void;
  collapsed?: boolean;
  width?: number;
  minWidth?: number;
  maxWidth?: number;
  onResizeWidth?: (width: number) => void;
  onCommitWidth?: (width: number) => void;
  onCancelResize?: () => void;
  onResetWidth?: () => void;
  protectState: ProtectState;
  automationState?: SidebarAutomationState;
  isElevated?: boolean | null;
  proxiesCount: number;
  rulesCount: number;
  routingRulesCount: number | null;
  customRulesCount: number;
  profilesCount: number;
  presetsCount: number;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  proxiesCountLoading?: boolean;
  hasUpdate: boolean;
  relaunchingAdmin: boolean;
  relaunchingStandard: boolean;
  onRelaunchAsAdmin: () => void;
  onRelaunchAsStandardUser: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
}

export function Sidebar({
  page,
  onSelectPage,
  collapsed = false,
  width = SIDEBAR_DEFAULT_WIDTH,
  minWidth = SIDEBAR_MIN_WIDTH,
  maxWidth = SIDEBAR_MAX_WIDTH,
  onResizeWidth,
  onCommitWidth,
  onCancelResize,
  onResetWidth,
  protectState,
  automationState = "off",
  isElevated,
  proxiesCount,
  rulesCount,
  routingRulesCount,
  customRulesCount,
  profilesCount,
  presetsCount,
  mihomoProxiesSnap,
  proxiesCountLoading = false,
  hasUpdate,
  relaunchingAdmin,
  relaunchingStandard,
  onRelaunchAsAdmin,
  onRelaunchAsStandardUser,
  t,
}: SidebarProps) {
  const stateLabel = t(STATE_LABEL_KEY[protectState]);
  const stateDesc = t(STATE_TOOLTIP_KEY[protectState]);
  const stateTooltip =
    page === "dashboard"
      ? stateDesc
      : t("sidebar.protectTooltipWithAction", { desc: stateDesc });
  const automationTooltip =
    automationState === "active"
      ? t("sidebar.automationTooltipActive")
      : automationState === "warn"
        ? t("sidebar.automationTooltipWarn")
        : undefined;
  const modeLabel = isElevated
    ? t("sidebar.modeAdmin")
    : t("sidebar.modeStandard");
  const actionLabel = isElevated
    ? relaunchingStandard
      ? t("sidebar.returningStandardBtn")
      : t("sidebar.returnStandardBtn")
    : relaunchingAdmin
      ? t("sidebar.elevatingShortBtn")
      : t("sidebar.relaunchAdminShortBtn");
  const privPending = isElevated ? relaunchingStandard : relaunchingAdmin;
  const privTooltip = isElevated
    ? t("sidebar.privTooltipAdmin")
    : t("sidebar.privTooltipStandard");
  const tooltipPlacement = collapsed ? "right" : undefined;
  const navTip = (label: string, count?: string | number | null) => {
    if (!collapsed) return undefined;
    return count !== undefined && count !== null && count !== ""
      ? `${label} (${count})`
      : label;
  };
  const proxiesCountValue =
    !proxiesCountLoading || mihomoProxiesSnap !== null
      ? mihomoProxiesSnap
        ? countRealMihomoNodes(mihomoProxiesSnap)
        : proxiesCount
      : null;
  const routingCountValue =
    routingRulesCount !== null || customRulesCount > 0
      ? formatNavCount(routingRulesCount ?? customRulesCount)
      : null;
  const asideRef = useRef<HTMLElement | null>(null);
  const dragRef = useRef<SidebarResizeSession | null>(null);
  const onResizeWidthRef = useRef(onResizeWidth);
  const onCommitWidthRef = useRef(onCommitWidth);
  const onCancelResizeRef = useRef(onCancelResize);
  onResizeWidthRef.current = onResizeWidth;
  onCommitWidthRef.current = onCommitWidth;
  onCancelResizeRef.current = onCancelResize;
  const [isResizing, setIsResizing] = useState(false);

  const endActiveResize = (
    reason: SidebarResizeEndReason,
    expectedPointerId?: number,
    targetEl?: HTMLDivElement | null,
  ) => {
    const session = dragRef.current;
    if (!session) return;
    if (expectedPointerId !== undefined && session.pointerId !== expectedPointerId) {
      return;
    }
    dragRef.current = null;
    if (targetEl?.hasPointerCapture?.(session.pointerId)) {
      targetEl.releasePointerCapture(session.pointerId);
    }
    if (reason !== "unmount") {
      setIsResizing(false);
    }
    if (typeof document !== "undefined") {
      document.body.classList.remove("is-resizing-sidebar");
    }
    const result = resolveSidebarResizeEnd(session, reason);
    if (result.action === "commit") {
      (onCommitWidthRef.current ?? onResizeWidthRef.current)?.(result.width);
    } else if (result.action === "cancel") {
      if (onCancelResizeRef.current) {
        onCancelResizeRef.current();
      } else {
        onResizeWidthRef.current?.(result.width);
      }
    }
  };

  useEffect(() => {
    if (collapsed) {
      if (dragRef.current) {
        endActiveResize("collapse");
      } else if (isResizing) {
        setIsResizing(false);
        document.body.classList.remove("is-resizing-sidebar");
      }
    }
  }, [collapsed, isResizing]);

  useEffect(() => {
    return () => {
      endActiveResize("unmount");
    };
  }, []);

  const canResize = Boolean(onResizeWidth || onCommitWidth || onResetWidth);

  const handleResizePointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (
      collapsed ||
      !onResizeWidth ||
      e.button !== 0 ||
      e.isPrimary === false ||
      dragRef.current
    ) {
      return;
    }
    e.preventDefault();
    e.currentTarget.setPointerCapture?.(e.pointerId);
    const renderedWidth = asideRef.current?.getBoundingClientRect().width;
    const startWidth = clampSidebarWidthToRange(
      renderedWidth && renderedWidth > 0 ? renderedWidth : width,
      minWidth,
      maxWidth,
    );
    dragRef.current = {
      pointerId: e.pointerId,
      startX: e.clientX,
      startWidth,
      latestWidth: startWidth,
      moved: false,
    };
    setIsResizing(true);
    document.body.classList.add("is-resizing-sidebar");
  };

  const handleResizePointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const session = dragRef.current;
    if (!session || session.pointerId !== e.pointerId) return;
    const next = clampSidebarWidthToRange(
      session.startWidth + (e.clientX - session.startX),
      minWidth,
      maxWidth,
    );
    if (next !== session.latestWidth) {
      session.latestWidth = next;
      session.moved = true;
      onResizeWidth?.(next);
    }
  };

  const handleResizeDoubleClick = (e: MouseEvent<HTMLDivElement>) => {
    e.preventDefault();
    endActiveResize("cancel");
    onResetWidth?.();
  };

  const handleResizeKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const result = resolveSidebarResizeKeyboardAction(
      e.key,
      width,
      minWidth,
      maxWidth,
      e.shiftKey,
    );
    if (result === null) return;
    e.preventDefault();
    if (result.action === "reset") {
      if (onResetWidth) {
        onResetWidth();
      } else {
        (onCommitWidth ?? onResizeWidth)?.(minWidth);
      }
    } else if (result.action === "commit") {
      (onCommitWidth ?? onResizeWidth)?.(result.width);
    }
  };

  return (
    <aside
      ref={asideRef}
      className={`sidebar${collapsed ? " is-collapsed" : ""}${isResizing ? " is-resizing" : ""}`}
      onTransitionEnd={(e: TransitionEvent<HTMLElement>) => {
        if (shouldRepositionTooltipOnSidebarTransition(e)) {
          requestGlobalTooltipReposition();
        }
      }}
    >
      <nav className="sidebar-nav" aria-label={t("sidebar.navAria")}>
        <div>
          <div className="nav-list">
            <button
              type="button"
              className={`nav-item ${page === "dashboard" ? "active" : ""}`}
              title={navTip(t("sidebar.navDashboard"))}
              data-tooltip-placement={tooltipPlacement}
              aria-label={collapsed ? t("sidebar.navDashboard") : undefined}
              onClick={() => onSelectPage("dashboard")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="dashboard" />
              </span>
              <span className="nav-item-label">{t("sidebar.navDashboard")}</span>
            </button>
          </div>
        </div>

        <div>
          <div className="nav-section-label">{t("sidebar.groupConfig")}</div>
          <div className="nav-list">
            <button
              type="button"
              className={`nav-item ${page === "proxies" ? "active" : ""}`}
              title={navTip(t("sidebar.navProxies"), proxiesCountValue)}
              data-tooltip-placement={tooltipPlacement}
              aria-label={
                collapsed ? navTip(t("sidebar.navProxies"), proxiesCountValue) : undefined
              }
              onClick={() => onSelectPage("proxies")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="server" />
              </span>
              <span className="nav-item-label">{t("sidebar.navProxies")}</span>
              {proxiesCountValue !== null && (
                <span className="nav-count">{proxiesCountValue}</span>
              )}
            </button>
            <button
              type="button"
              className={`nav-item ${page === "rules" ? "active" : ""}`}
              title={navTip(t("sidebar.navRules"), rulesCount)}
              data-tooltip-placement={tooltipPlacement}
              aria-label={
                collapsed ? navTip(t("sidebar.navRules"), rulesCount) : undefined
              }
              onClick={() => onSelectPage("rules")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="rules" />
              </span>
              <span className="nav-item-label">{t("sidebar.navRules")}</span>
              <span className="nav-count">{rulesCount}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "routing" ? "active" : ""}`}
              title={navTip(t("sidebar.navRouting"), routingCountValue)}
              data-tooltip-placement={tooltipPlacement}
              aria-label={
                collapsed ? navTip(t("sidebar.navRouting"), routingCountValue) : undefined
              }
              onClick={() => onSelectPage("routing")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="route" />
              </span>
              <span className="nav-item-label">{t("sidebar.navRouting")}</span>
              {routingCountValue !== null && (
                <span className="nav-count">{routingCountValue}</span>
              )}
            </button>
            <button
              type="button"
              className={`nav-item ${page === "profiles" ? "active" : ""}`}
              title={navTip(t("sidebar.navProfiles"), profilesCount)}
              data-tooltip-placement={tooltipPlacement}
              aria-label={
                collapsed ? navTip(t("sidebar.navProfiles"), profilesCount) : undefined
              }
              onClick={() => onSelectPage("profiles")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="layers" />
              </span>
              <span className="nav-item-label">{t("sidebar.navProfiles")}</span>
              <span className="nav-count">{profilesCount}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "presets" ? "active" : ""}`}
              title={navTip(t("sidebar.navPresets"), presetsCount)}
              data-tooltip-placement={tooltipPlacement}
              aria-label={
                collapsed ? navTip(t("sidebar.navPresets"), presetsCount) : undefined
              }
              onClick={() => onSelectPage("presets")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="sliders" />
              </span>
              <span className="nav-item-label">{t("sidebar.navPresets")}</span>
              <span className="nav-count">{presetsCount}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "automation" ? "active" : ""}`}
              onClick={() => onSelectPage("automation")}
              data-tooltip-placement={tooltipPlacement}
              title={
                automationTooltip
                  ? collapsed
                    ? `${t("sidebar.navAutomation")} - ${automationTooltip}`
                    : automationTooltip
                  : navTip(t("sidebar.navAutomation"))
              }
              aria-label={
                automationTooltip
                  ? `${t("sidebar.navAutomation")} - ${automationTooltip}`
                  : collapsed
                    ? t("sidebar.navAutomation")
                    : undefined
              }
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="zap" />
              </span>
              <span className="nav-item-label">{t("sidebar.navAutomation")}</span>
              {automationState !== "off" && (
                <span
                  className={`nav-status-dot ${
                    automationState === "warn" ? "is-warn" : "is-active"
                  }`}
                  aria-hidden="true"
                />
              )}
            </button>
          </div>
        </div>

        <div>
          <div className="nav-section-label">{t("sidebar.groupMonitor")}</div>
          <div className="nav-list">
            <button
              type="button"
              className={`nav-item ${page === "connections" ? "active" : ""}`}
              title={navTip(t("sidebar.navConnections"))}
              data-tooltip-placement={tooltipPlacement}
              aria-label={collapsed ? t("sidebar.navConnections") : undefined}
              onClick={() => onSelectPage("connections")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="activity" />
              </span>
              <span className="nav-item-label">{t("sidebar.navConnections")}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "traffic" ? "active" : ""}`}
              title={navTip(t("sidebar.navTraffic"))}
              data-tooltip-placement={tooltipPlacement}
              aria-label={collapsed ? t("sidebar.navTraffic") : undefined}
              onClick={() => onSelectPage("traffic")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="bar-chart" />
              </span>
              <span className="nav-item-label">{t("sidebar.navTraffic")}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "logs" ? "active" : ""}`}
              title={navTip(t("sidebar.navSystemLogs"))}
              data-tooltip-placement={tooltipPlacement}
              aria-label={collapsed ? t("sidebar.navSystemLogs") : undefined}
              onClick={() => onSelectPage("logs")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="terminal" />
              </span>
              <span className="nav-item-label">{t("sidebar.navSystemLogs")}</span>
            </button>
          </div>
        </div>

        <div>
          <div className="nav-section-label">{t("sidebar.groupSystem")}</div>
          <div className="nav-list">
            <button
              type="button"
              className={`nav-item ${page === "settings" ? "active" : ""}`}
              title={navTip(t("sidebar.navSettings"))}
              data-tooltip-placement={tooltipPlacement}
              aria-label={collapsed ? t("sidebar.navSettings") : undefined}
              onClick={() => onSelectPage("settings")}
            >
              <span className="nav-item-icon">
                <SidebarFontIcon name="settings" />
              </span>
              <span className="nav-item-label">{t("sidebar.navSettings")}</span>
              {hasUpdate && (
                <span className="nav-update-dot" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </nav>

      <div className="sidebar-footer">
        <button
          type="button"
          className={`sidebar-protect-status is-${protectState} ${
            page === "dashboard" ? "is-on-dashboard" : ""
          }`}
          onClick={() => onSelectPage("dashboard")}
          title={stateTooltip}
          data-tooltip-placement={tooltipPlacement}
          aria-label={stateLabel}
        >
          <span className="sidebar-protect-dot-wrap" aria-hidden="true">
            <span
              className={`status-dot is-state ${
                protectState === "starting" ? "is-live" : ""
              }`}
            />
          </span>
          <span className="sidebar-protect-label">{stateLabel}</span>
        </button>

        {isElevated !== null && (
          <button
            type="button"
            className={`sidebar-priv-trigger ${isElevated ? "is-admin" : ""} ${
              privPending ? "is-pending" : ""
            }`}
            disabled={privPending}
            onClick={isElevated ? onRelaunchAsStandardUser : onRelaunchAsAdmin}
            title={privTooltip}
            data-tooltip-placement={tooltipPlacement}
            aria-label={`${modeLabel} - ${actionLabel}`}
          >
            <span className="sidebar-priv-badge" aria-hidden="true">
              {isElevated ? (
                <SidebarFontIcon name="shield" size={14} />
              ) : (
                <SidebarFontIcon name="lock" size={14} />
              )}
            </span>
            <span className="sidebar-priv-text">
              <span className="sidebar-priv-mode">{modeLabel}</span>
              <span className="sidebar-priv-action" aria-hidden="true">
                {actionLabel}
              </span>
            </span>
            <span className="sidebar-priv-switch" aria-hidden="true">
              <SidebarFontIcon name="arrow-left-right" size={12} />
            </span>
          </button>
        )}
      </div>

      {!collapsed && canResize && (
        <div
          className="sidebar-resize-handle"
          role="separator"
          aria-orientation="vertical"
          aria-label={t("sidebar.resizeAria")}
          aria-valuemin={minWidth}
          aria-valuemax={maxWidth}
          aria-valuenow={Math.round(width)}
          tabIndex={0}
          onPointerDown={handleResizePointerDown}
          onPointerMove={handleResizePointerMove}
          onPointerUp={(e) => endActiveResize("commit", e.pointerId, e.currentTarget)}
          onPointerCancel={(e) => endActiveResize("cancel", e.pointerId, e.currentTarget)}
          onLostPointerCapture={(e) => endActiveResize("cancel", e.pointerId, e.currentTarget)}
          onDoubleClick={handleResizeDoubleClick}
          onKeyDown={handleResizeKeyDown}
        />
      )}
    </aside>
  );
}
