import type { TranslationKey } from "../i18n";
import type {
  EngineStatus,
  MihomoProxiesSnapshot,
  MinimalEngineStatus,
} from "../types";
import { countRealMihomoNodes } from "../pages/DashboardPage";
import {
  ActivityIcon,
  BarChartIcon,
  DashboardIcon,
  LayersIcon,
  RefreshIcon,
  RouteIcon,
  RulesIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  TerminalIcon,
} from "./Icons";
import { Button } from "./ui";

export type NavPage =
  | "dashboard"
  | "proxies"
  | "rules"
  | "routing"
  | "profiles"
  | "connections"
  | "traffic"
  | "logs"
  | "settings";

function formatNavCount(count: number): string {
  if (count < 10_000) return String(count);
  return `${(count / 1000).toFixed(1).replace(/\.0$/, "")}k`;
}

interface SidebarProps {
  page: NavPage;
  onSelectPage: (page: NavPage) => void;
  appVersion: string;
  status: EngineStatus | null;
  minimalStatus?: MinimalEngineStatus | null;
  isElevated?: boolean | null;
  serviceOffline: boolean;
  isStartingService: boolean;
  proxiesCount: number;
  rulesCount: number;
  routingRulesCount: number | null;
  customRulesCount: number;
  profilesCount: number;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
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
  appVersion,
  status,
  minimalStatus,
  isElevated,
  serviceOffline,
  isStartingService,
  proxiesCount,
  rulesCount,
  routingRulesCount,
  customRulesCount,
  profilesCount,
  mihomoProxiesSnap,
  hasUpdate,
  relaunchingAdmin,
  relaunchingStandard,
  onRelaunchAsAdmin,
  onRelaunchAsStandardUser,
  t,
}: SidebarProps) {
  const isReadOnlyOnline =
    isElevated === false &&
    !serviceOffline &&
    status === null &&
    Boolean(minimalStatus);
  const effectiveEngineEnabled = isReadOnlyOnline
    ? Boolean(minimalStatus?.engine_enabled)
    : Boolean(status?.config.engine_enabled);

  const statusDotClass = serviceOffline
    ? isStartingService
      ? "warn"
      : "err"
    : effectiveEngineEnabled
      ? "ok"
      : "warn";

  const statusSummaryText = serviceOffline
    ? isStartingService
      ? t("sidebar.statusStarting")
      : t("sidebar.statusOffline")
    : isReadOnlyOnline
      ? effectiveEngineEnabled
        ? t("sidebar.statusRunningReadOnly")
        : t("sidebar.statusPausedReadOnly")
      : effectiveEngineEnabled
        ? t("sidebar.statusRunning")
        : t("sidebar.statusPaused");

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-badge">
          <img
            src="/app-icon.png"
            alt="Antlane"
            className="brand-badge-img"
            draggable={false}
          />
        </div>
        <div className="brand-meta">
          <div className="brand-title-row">
            <div className="brand-title">Antlane</div>
            {appVersion && <span className="brand-version">v{appVersion}</span>}
          </div>
          <div className="brand-subtitle">
            <span className={`status-dot ${statusDotClass}`} />
            <span>{statusSummaryText}</span>
          </div>
        </div>
      </div>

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
              <span className="nav-count">
                {mihomoProxiesSnap
                  ? countRealMihomoNodes(mihomoProxiesSnap)
                  : proxiesCount}
              </span>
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

      {isElevated !== null && (
        <div className="sidebar-footer">
          <div className="sidebar-priv-row">
            <span
              className={`sidebar-priv-icon ${isElevated ? "is-admin" : ""}`}
            >
              {isElevated ? (
                <ShieldIcon width={14} height={14} />
              ) : (
                <RefreshIcon width={13} height={13} />
              )}
            </span>
            <span className="sidebar-priv-label">
              {isElevated ? t("sidebar.modeAdmin") : t("sidebar.modeStandard")}
            </span>
          </div>
          {isElevated ? (
            <Button
              size="sm"
              className="sidebar-priv-btn"
              disabled={relaunchingStandard}
              onClick={onRelaunchAsStandardUser}
            >
              <span>
                {relaunchingStandard
                  ? t("sidebar.returningStandardBtn")
                  : t("sidebar.returnStandardBtn")}
              </span>
            </Button>
          ) : (
            <Button
              variant="primary"
              size="sm"
              className="sidebar-priv-btn"
              disabled={relaunchingAdmin}
              onClick={onRelaunchAsAdmin}
            >
              <span>
                {relaunchingAdmin
                  ? t("banner.relaunchingAdminBtn")
                  : t("sidebar.relaunchAdminShortBtn")}
              </span>
            </Button>
          )}
        </div>
      )}
    </aside>
  );
}
