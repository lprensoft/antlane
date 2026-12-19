import type { TranslationKey } from "../i18n";
import type { MihomoProxiesSnapshot } from "../types";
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

interface SidebarProps {
  page: NavPage;
  onSelectPage: (page: NavPage) => void;
  isElevated?: boolean | null;
  proxiesCount: number;
  rulesCount: number;
  routingRulesCount: number | null;
  customRulesCount: number;
  profilesCount: number;
  presetsCount: number;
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
  isElevated,
  proxiesCount,
  rulesCount,
  routingRulesCount,
  customRulesCount,
  profilesCount,
  presetsCount,
  mihomoProxiesSnap,
  hasUpdate,
  relaunchingAdmin,
  relaunchingStandard,
  onRelaunchAsAdmin,
  onRelaunchAsStandardUser,
  t,
}: SidebarProps) {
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
            >
              <span className="nav-item-icon">
                <ZapIcon />
              </span>
              <span className="nav-item-label">{t("sidebar.navAutomation")}</span>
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
          <button
            type="button"
            className={`sidebar-priv-trigger ${isElevated ? "is-admin" : ""}`}
            disabled={privPending}
            onClick={isElevated ? onRelaunchAsStandardUser : onRelaunchAsAdmin}
            title={privTooltip}
            aria-label={`${modeLabel} - ${actionLabel}`}
          >
            <span className="sidebar-priv-badge" aria-hidden="true">
              {isElevated ? (
                <ShieldIcon width={16} height={16} />
              ) : (
                <LockIcon width={16} height={16} />
              )}
            </span>
            <span className="sidebar-priv-text">
              <span className="sidebar-priv-label">{modeLabel}</span>
              <span className="sidebar-priv-sub">{actionLabel}</span>
            </span>
            <span className="sidebar-priv-switch" aria-hidden="true">
              <ArrowLeftRightIcon width={13} height={13} />
            </span>
          </button>
        </div>
      )}
    </aside>
  );
}
