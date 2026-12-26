import type { TranslationKey } from "../i18n";
import type { ProtectState } from "../protectState";
import {
  hasEnabledWifiRule,
  type AutomationRuntimeSummary,
  type AutomationStatusSnapshot,
  type MihomoProxiesSnapshot,
} from "../types";
import { countRealMihomoNodes } from "../pages/DashboardPage";
import {
  ActivityIcon,
  ArrowLeftRightIcon,
  BarChartIcon,
  DashboardIcon,
  LayersIcon,
  LockIcon,
  RouteIcon,
  RulesIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  SlidersIcon,
  TerminalIcon,
  ZapIcon,
} from "./Icons";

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

interface SidebarProps {
  page: NavPage;
  onSelectPage: (page: NavPage) => void;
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

  return (
    <aside className="sidebar">
      <nav className="sidebar-nav" aria-label={t("sidebar.navAria")}>
        <div>
          <div className="nav-list">
            <button
              type="button"
              className={`nav-item ${page === "dashboard" ? "active" : ""}`}
              onClick={() => onSelectPage("dashboard")}
            >
              <span className="nav-item-icon">
                <DashboardIcon />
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
              onClick={() => onSelectPage("proxies")}
            >
              <span className="nav-item-icon">
                <ServerIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navProxies")}</span>
              {(!proxiesCountLoading || mihomoProxiesSnap !== null) && (
                <span className="nav-count">
                  {mihomoProxiesSnap
                    ? countRealMihomoNodes(mihomoProxiesSnap)
                    : proxiesCount}
                </span>
              )}
            </button>
            <button
              type="button"
              className={`nav-item ${page === "rules" ? "active" : ""}`}
              onClick={() => onSelectPage("rules")}
            >
              <span className="nav-item-icon">
                <RulesIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navRules")}</span>
              <span className="nav-count">{rulesCount}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "routing" ? "active" : ""}`}
              onClick={() => onSelectPage("routing")}
            >
              <span className="nav-item-icon">
                <RouteIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navRouting")}</span>
              {(routingRulesCount !== null || customRulesCount > 0) && (
                <span className="nav-count">
                  {formatNavCount(routingRulesCount ?? customRulesCount)}
                </span>
              )}
            </button>
            <button
              type="button"
              className={`nav-item ${page === "profiles" ? "active" : ""}`}
              onClick={() => onSelectPage("profiles")}
            >
              <span className="nav-item-icon">
                <LayersIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navProfiles")}</span>
              <span className="nav-count">{profilesCount}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "presets" ? "active" : ""}`}
              onClick={() => onSelectPage("presets")}
            >
              <span className="nav-item-icon">
                <SlidersIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navPresets")}</span>
              <span className="nav-count">{presetsCount}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "automation" ? "active" : ""}`}
              onClick={() => onSelectPage("automation")}
              title={automationTooltip}
              aria-label={
                automationTooltip
                  ? `${t("sidebar.navAutomation")} - ${automationTooltip}`
                  : undefined
              }
            >
              <span className="nav-item-icon">
                <ZapIcon />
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
              onClick={() => onSelectPage("connections")}
            >
              <span className="nav-item-icon">
                <ActivityIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navConnections")}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "traffic" ? "active" : ""}`}
              onClick={() => onSelectPage("traffic")}
            >
              <span className="nav-item-icon">
                <BarChartIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navTraffic")}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${page === "logs" ? "active" : ""}`}
              onClick={() => onSelectPage("logs")}
            >
              <span className="nav-item-icon">
                <TerminalIcon />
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
              onClick={() => onSelectPage("settings")}
            >
              <span className="nav-item-icon">
                <SettingsIcon />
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
            aria-label={`${modeLabel} - ${actionLabel}`}
          >
            <span className="sidebar-priv-badge" aria-hidden="true">
              {isElevated ? (
                <ShieldIcon width={14} height={14} />
              ) : (
                <LockIcon width={14} height={14} />
              )}
            </span>
            <span className="sidebar-priv-text">
              <span className="sidebar-priv-mode">{modeLabel}</span>
              <span className="sidebar-priv-action" aria-hidden="true">
                {actionLabel}
              </span>
            </span>
            <span className="sidebar-priv-switch" aria-hidden="true">
              <ArrowLeftRightIcon width={12} height={12} />
            </span>
          </button>
        )}
      </div>
    </aside>
  );
}
