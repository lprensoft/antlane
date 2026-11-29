import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  type DnsEnhancedMode,
  type DnsProxyScope,
  type EngineStatus,
  type GeoAssetInfo,
  type Locale,
  type MihomoConfig,
  type MihomoDnsConfig,
  type MihomoLogLevel,
  type MihomoMode,
  type MihomoRuleItem,
  type ThemeMode,
  type UpdateCheckResult,
  type WindowsServiceState,
} from "../types";
import {
  AlertIcon,
  CheckCircleIcon,
  CpuIcon,
  DownloadIcon,
  EditIcon,
  FileIcon,
  GlobeIcon,
  InfoIcon,
  MonitorIcon,
  MoonIcon,
  PlusIcon,
  PowerIcon,
  RefreshIcon,
  RulesIcon,
  SearchIcon,
  ServerIcon,
  ShieldIcon,
  SunIcon,
  TerminalIcon,
  TrashIcon,
  UnlockIcon,
} from "../components/Icons";
import {
  Badge,
  Button,
  CustomSelect,
  Modal,
  PageHeader,
  SegmentedControl,
  SettingGroup,
  SettingRow,
  ToggleSwitch,
} from "../components/ui";

const DEFAULT_MIHOMO_DNS_CONFIG: MihomoDnsConfig = {
  scope: "off",
  enhanced_mode: "redir_host",
  block_dot_853: true,
  default_nameservers: ["223.5.5.5", "119.29.29.29"],
  nameservers: [
    "https://doh.pub/dns-query",
    "https://dns.alidns.com/dns-query",
  ],
  fallback: ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"],
  fake_ip_filter: [
    "*.lan",
    "*.local",
    "*.localhost",
    "*.home.arpa",
    "localhost.ptlogin2.qq.com",
    "dns.msftncsi.com",
    "www.msftncsi.com",
    "www.msftconnecttest.com",
    "time.*.com",
    "time.*.gov",
    "time.*.edu.cn",
    "time.*.apple.com",
    "time1.*.com",
    "ntp.*.com",
    "stun.*.*",
    "stun.*.*.*",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "*.mcdn.bilivideo.cn",
    "WORKGROUP",
  ],
};

interface SettingsPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  isStartingService: boolean;
  windowsServiceState: WindowsServiceState | null;
  serviceOpPending: "install" | "uninstall" | null;
  autostartEnabled: boolean;
  autostartPending: boolean;
  appVersion: string;
  locale: Locale;
  setLocale: (loc: Locale) => void;
  themeMode: ThemeMode;
  setThemeMode: (mode: ThemeMode) => void;
  mihomoPending: boolean;
  setMihomoPending: (next: boolean) => void;
  autoCheckUpdate: boolean;
  includePrerelease: boolean;
  updateInfo: UpdateCheckResult | null;
  updateChecking: boolean;
  updateCheckError: string | null;
  updateRunning: boolean;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => Promise<boolean>;
  onSetMihomoMode: (mode: MihomoMode) => Promise<void>;
  onReloadMihomo: () => Promise<void>;
  onChangeMihomoLogLevel: (level: MihomoLogLevel) => Promise<void>;
  onToggleEngine: () => Promise<void>;
  onStartDaemon: () => Promise<void>;
  onInstallService: () => Promise<void>;
  onUninstallService: () => Promise<void>;
  onToggleAutostart: () => Promise<void>;
  onCheckForUpdates: (includePre: boolean, silent: boolean) => Promise<void>;
  onOpenUpdateModal: () => void;
  onToggleAutoCheckUpdate: (next: boolean) => void;
  onTogglePrerelease: (next: boolean) => void;
  onError: (msg: string | null) => void;
}

export function SettingsPage({
  status,
  serviceOffline,
  isStartingService,
  windowsServiceState,
  serviceOpPending,
  autostartEnabled,
  autostartPending,
  appVersion,
  locale,
  setLocale,
  themeMode,
  setThemeMode,
  mihomoPending,
  setMihomoPending,
  autoCheckUpdate,
  includePrerelease,
  updateInfo,
  updateChecking,
  updateCheckError,
  updateRunning,
  t,
  onRefreshStatus,
  onSaveMihomoPatch,
  onSetMihomoMode,
  onReloadMihomo,
  onChangeMihomoLogLevel,
  onToggleEngine,
  onStartDaemon,
  onInstallService,
  onUninstallService,
  onToggleAutostart,
  onCheckForUpdates,
  onOpenUpdateModal,
  onToggleAutoCheckUpdate,
  onTogglePrerelease,
  onError,
}: SettingsPageProps) {
  const mihomoPortDirtyRef = useRef(false);
  const [mihomoMixedPortInput, setMihomoMixedPortInput] = useState("7897");
  const [ipv6Pending, setIpv6Pending] = useState(false);
  const [showWfpDetails, setShowWfpDetails] = useState(false);

  const [showDnsAdvanced, setShowDnsAdvanced] = useState(false);
  const [dnsFlushPending, setDnsFlushPending] = useState(false);
  const [dnsActionNotice, setDnsActionNotice] = useState<string | null>(null);
  const [dnsDefaultNsInput, setDnsDefaultNsInput] = useState("223.5.5.5\n119.29.29.29");
  const [dnsNsInput, setDnsNsInput] = useState(
    "https://doh.pub/dns-query\nhttps://dns.alidns.com/dns-query",
  );
  const [dnsFallbackInput, setDnsFallbackInput] = useState(
    "https://1.1.1.1/dns-query\nhttps://dns.google/dns-query",
  );
  const [dnsFakeIpFilterInput, setDnsFakeIpFilterInput] = useState(
    DEFAULT_MIHOMO_DNS_CONFIG.fake_ip_filter.join("\n"),
  );

  const [customRulesDraft, setCustomRulesDraft] = useState<string[]>([]);
  const [customRulesDirty, setCustomRulesDirty] = useState(false);
  const [newCustomRuleType, setNewCustomRuleType] = useState("DOMAIN-SUFFIX");
  const [newCustomRulePayload, setNewCustomRulePayload] = useState("");
  const [newCustomRuleTarget, setNewCustomRuleTarget] = useState("Proxy");
  const [customRulesNotice, setCustomRulesNotice] = useState<string | null>(null);
  const [showActiveRules, setShowActiveRules] = useState(false);
  const [activeRules, setActiveRules] = useState<MihomoRuleItem[]>([]);
  const [activeRulesLoading, setActiveRulesLoading] = useState(false);
  const [activeRulesFilter, setActiveRulesFilter] = useState("");

  const [geoAssets, setGeoAssets] = useState<GeoAssetInfo[]>([]);
  const [geoUseProxy, setGeoUseProxy] = useState(true);
  const [updatingGeoName, setUpdatingGeoName] = useState<string | null>(null);
  const [geoNotice, setGeoNotice] = useState<string | null>(null);

  const [showUnlockConfirm, setShowUnlockConfirm] = useState(false);
  const [unlockPending, setUnlockPending] = useState(false);

  const isWindowsServiceInstalled =
    windowsServiceState !== null && windowsServiceState !== "not_installed";
  const isWindowsServiceRunning =
    windowsServiceState === "running" || windowsServiceState === "start_pending";

  useEffect(() => {
    if (!mihomoPortDirtyRef.current && status?.mihomo?.config.mixed_port) {
      setMihomoMixedPortInput(String(status.mihomo.config.mixed_port));
    }
  }, [status?.mihomo?.config.mixed_port]);

  useEffect(() => {
    if (showDnsAdvanced) return;
    const d = status?.mihomo?.config.dns;
    if (!d) return;
    setDnsDefaultNsInput(d.default_nameservers.join("\n"));
    setDnsNsInput(d.nameservers.join("\n"));
    setDnsFallbackInput(d.fallback.join("\n"));
    setDnsFakeIpFilterInput(d.fake_ip_filter.join("\n"));
  }, [status?.mihomo?.config.dns, showDnsAdvanced]);

  useEffect(() => {
    if (customRulesDirty) return;
    setCustomRulesDraft(status?.mihomo?.config.custom_rules ?? []);
  }, [status?.mihomo?.config.custom_rules, customRulesDirty]);

  const refreshGeoAssets = async () => {
    if (serviceOffline) return;
    try {
      const list = await api.listGeoAssets();
      setGeoAssets(list);
    } catch {
      // ignore background refresh error when service offline
    }
  };

  useEffect(() => {
    if (!serviceOffline) {
      void refreshGeoAssets();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serviceOffline]);

  const currentDnsConfig = (): MihomoDnsConfig =>
    status?.mihomo?.config.dns ?? DEFAULT_MIHOMO_DNS_CONFIG;

  const handleImportMihomoYaml = async () => {
    onError(null);
    setMihomoPending(true);
    try {
      const imported = await api.pickAndImportMihomoYaml();
      if (imported) {
        await onRefreshStatus(true);
      }
    } catch (e) {
      onError(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handlePickCustomMihomoBinary = async () => {
    onError(null);
    setMihomoPending(true);
    try {
      const chosen = await api.pickAndSetCustomMihomoBinary();
      if (chosen) {
        await onRefreshStatus(true);
      }
    } catch (e) {
      onError(String(e));
    } finally {
      setMihomoPending(false);
    }
  };

  const handleRepairBundledMihomo = async () => {
    if (mihomoPending) return;
    onError(null);
    setMihomoPending(true);
    try {
      await api.repairBundledMihomo();
    } catch (e) {
      onError(String(e));
      setMihomoPending(false);
    }
  };

  const handleApplyMihomoMixedPort = async () => {
    const parsed = Number(mihomoMixedPortInput.trim());
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
      onError(t("settings.mihomoErrInvalidMixedPort"));
      return;
    }
    mihomoPortDirtyRef.current = false;
    await onSaveMihomoPatch({ mixed_port: parsed });
  };

  const handleAddCustomRule = () => {
    const rawPayload = newCustomRulePayload.trim();
    const target = newCustomRuleTarget.trim().replace(/,/g, "") || "Proxy";
    if (!rawPayload) return;

    let payload = rawPayload;
    let hasNoResolve = false;
    if (
      newCustomRuleType === "IP-CIDR" ||
      newCustomRuleType === "IP-CIDR6" ||
      newCustomRuleType === "GEOIP"
    ) {
      const m = rawPayload.match(/^(.*?)\s*,\s*no-resolve$/i);
      if (m) {
        payload = m[1].trim();
        hasNoResolve = true;
      }
    }
    if (!payload) return;

    const line = hasNoResolve
      ? `${newCustomRuleType},${payload},${target},no-resolve`
      : `${newCustomRuleType},${payload},${target}`;
    setCustomRulesNotice(null);
    setCustomRulesDirty(true);
    setCustomRulesDraft((prev) => [...prev, line]);
    setNewCustomRulePayload("");
  };

  const handleRefreshActiveRules = async () => {
    if (serviceOffline || activeRulesLoading) return;
    onError(null);
    setActiveRulesLoading(true);
    try {
      const items = await api.getMihomoRules();
      setActiveRules(items);
    } catch (e) {
      onError(String(e));
    } finally {
      setActiveRulesLoading(false);
    }
  };

  const handleSaveCustomRules = async () => {
    setCustomRulesNotice(null);
    const ok = await onSaveMihomoPatch({
      custom_rules: customRulesDraft,
    });
    if (ok) {
      setCustomRulesDirty(false);
      setCustomRulesNotice(t("settings.rulesSavedNotice"));
      if (showActiveRules) {
        void handleRefreshActiveRules();
      }
    }
  };

  const handleUpdateGeoAsset = async (name: string) => {
    if (serviceOffline || updatingGeoName) return;
    onError(null);
    setGeoNotice(null);
    setUpdatingGeoName(name);
    try {
      const updated = await api.updateGeoAsset(name, geoUseProxy);
      setGeoAssets(updated);
      setGeoNotice(t("settings.geoUpdatedNotice"));
      await onRefreshStatus(true);
    } catch (e) {
      onError(String(e));
    } finally {
      setUpdatingGeoName(null);
    }
  };

  const saveDnsConfigPatch = async (patch: Partial<MihomoDnsConfig>) => {
    setDnsActionNotice(null);
    await onSaveMihomoPatch({
      dns: {
        ...currentDnsConfig(),
        ...patch,
      },
    });
  };

  const handleSaveDnsLists = async () => {
    const parseLines = (text: string): string[] =>
      text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
    setDnsActionNotice(null);
    const ok = await onSaveMihomoPatch({
      dns: {
        ...currentDnsConfig(),
        default_nameservers: parseLines(dnsDefaultNsInput),
        nameservers: parseLines(dnsNsInput),
        fallback: parseLines(dnsFallbackInput),
        fake_ip_filter: parseLines(dnsFakeIpFilterInput),
      },
    });
    if (ok) {
      setDnsActionNotice(t("settings.dnsSaveSuccess"));
    }
  };

  const handleFlushDnsCache = async () => {
    if (dnsFlushPending) return;
    onError(null);
    setDnsActionNotice(null);
    setDnsFlushPending(true);
    try {
      await api.flushDnsCache();
      setDnsActionNotice(t("settings.dnsFlushSuccess"));
    } catch (e) {
      onError(String(e));
    } finally {
      setDnsFlushPending(false);
    }
  };

  const handleConfirmEmergencyUnlock = async () => {
    if (unlockPending) return;
    onError(null);
    setUnlockPending(true);
    try {
      await api.emergencyUnlock();
      setShowUnlockConfirm(false);
      await onRefreshStatus(true);
    } catch (err) {
      setShowUnlockConfirm(false);
      onError(String(err));
    } finally {
      setUnlockPending(false);
    }
  };

  return (
    <>
      <PageHeader title={t("settings.title")} subtitle={t("settings.subtitle")} />

      <SettingGroup title={t("settings.appearance")}>
        <SettingRow
          icon={
            themeMode === "system" ? (
              <MonitorIcon />
            ) : themeMode === "dark" ? (
              <MoonIcon />
            ) : (
              <SunIcon />
            )
          }
          iconTone="accent"
          title={t("settings.themeTitle")}
          description={t("settings.themeDesc")}
          control={
            <CustomSelect<ThemeMode>
              ariaLabel={t("settings.themeAria")}
              value={themeMode}
              onChange={setThemeMode}
              options={[
                { value: "system", label: t("theme.systemDefault") },
                { value: "light", label: t("theme.lightMode") },
                { value: "dark", label: t("theme.darkMode") },
              ]}
            />
          }
        />
        <SettingRow
          icon={<GlobeIcon />}
          iconTone="info"
          title={t("settings.languageTitle")}
          description={t("settings.languageDesc")}
          control={
            <CustomSelect<Locale>
              ariaLabel={t("settings.languageAria")}
              value={locale}
              onChange={setLocale}
              options={[
                { value: "zh-CN", label: "简体中文" },
                { value: "zh-TW", label: "繁體中文" },
                { value: "en", label: "English" },
              ]}
            />
          }
        />
      </SettingGroup>

      <SettingGroup title={t("settings.coreGroup")}>
        <SettingRow
          icon={<PowerIcon />}
          iconTone={status?.config.engine_enabled ? "accent" : "warn"}
          title={t("settings.masterSwitchTitle")}
          description={t("settings.masterSwitchDesc")}
          control={
            <ToggleSwitch
              checked={Boolean(status?.config.engine_enabled)}
              disabled={serviceOffline || !status}
              onChange={() => void onToggleEngine()}
              ariaLabel={t("settings.masterSwitchAria")}
            />
          }
        />
        <SettingRow
          icon={<ShieldIcon />}
          iconTone={status?.config.block_ipv6_on_proxy ? "accent" : "neutral"}
          title={t("settings.blockIpv6Title")}
          description={t("settings.blockIpv6Desc")}
          control={
            <ToggleSwitch
              checked={Boolean(status?.config.block_ipv6_on_proxy)}
              disabled={serviceOffline || !status || ipv6Pending}
              onChange={(next) => {
                if (ipv6Pending) return;
                onError(null);
                setIpv6Pending(true);
                void api
                  .setBlockIpv6OnProxy(next)
                  .then(() => onRefreshStatus(true))
                  .catch((err) => {
                    onError(String(err));
                    return onRefreshStatus(true);
                  })
                  .finally(() => setIpv6Pending(false));
              }}
              ariaLabel={t("settings.blockIpv6Aria")}
            />
          }
        />
        <SettingRow
          icon={<MonitorIcon />}
          iconTone={autostartEnabled ? "accent" : "neutral"}
          title={t("settings.autostartTitle")}
          description={
            <>
              <div>{t("settings.autostartDesc")}</div>
              {autostartEnabled && windowsServiceState === "not_installed" && (
                <div className="setting-hint-warn">
                  {t("settings.autostartNoServiceHint")}
                </div>
              )}
            </>
          }
          control={
            <ToggleSwitch
              checked={autostartEnabled}
              disabled={autostartPending}
              onChange={() => void onToggleAutostart()}
              ariaLabel={t("settings.autostartAria")}
            />
          }
        />
        <SettingRow
          icon={<ShieldIcon />}
          iconTone={
            isWindowsServiceRunning
              ? "accent"
              : isWindowsServiceInstalled || !serviceOffline
                ? "info"
                : "warn"
          }
          title={t("settings.daemonTitle")}
          description={
            isWindowsServiceRunning
              ? t("settings.serviceInstalledRunningDesc")
              : isWindowsServiceInstalled
                ? t("settings.serviceInstalledStoppedDesc")
                : !serviceOffline
                  ? t("settings.serviceTempDaemonDesc")
                  : t("settings.serviceNotInstalledOfflineDesc")
          }
          control={
            <>
              <span
                className={`badge ${
                  isWindowsServiceRunning
                    ? "ok"
                    : isWindowsServiceInstalled
                      ? "warn"
                      : !serviceOffline
                        ? "proxy"
                        : "neutral"
                }`}
              >
                {isWindowsServiceRunning
                  ? t("settings.serviceBadgeRunning")
                  : isWindowsServiceInstalled
                    ? t("settings.serviceBadgeStopped")
                    : !serviceOffline
                      ? t("settings.serviceBadgeTempDaemon")
                      : t("settings.serviceBadgeNotInstalled")}
              </span>
              {serviceOffline && (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={isStartingService || serviceOpPending !== null}
                  onClick={() => void onStartDaemon()}
                >
                  {isStartingService
                    ? t("settings.startingBtn")
                    : isWindowsServiceInstalled
                      ? t("settings.startServiceBtn")
                      : t("settings.startDaemonBtn")}
                </Button>
              )}
              {isWindowsServiceInstalled ? (
                <Button
                  size="sm"
                  disabled={serviceOpPending !== null}
                  onClick={() => void onUninstallService()}
                >
                  {serviceOpPending === "uninstall"
                    ? t("settings.uninstallingServiceBtn")
                    : t("settings.uninstallServiceBtn")}
                </Button>
              ) : (
                <Button
                  size="sm"
                  disabled={serviceOpPending !== null}
                  onClick={() => void onInstallService()}
                >
                  {serviceOpPending === "install"
                    ? t("settings.installingServiceBtn")
                    : t("settings.installServiceBtn")}
                </Button>
              )}
            </>
          }
        />
        <SettingRow
          icon={<UnlockIcon />}
          iconTone="danger"
          title={t("settings.unlockTitle")}
          description={t("settings.unlockDesc")}
          control={
            <Button
              variant="danger"
              size="sm"
              disabled={unlockPending}
              onClick={() => setShowUnlockConfirm(true)}
            >
              {t("settings.unlockBtn")}
            </Button>
          }
        />
      </SettingGroup>

      <SettingGroup title={t("settings.mihomoGroup")}>
        <SettingRow
          icon={<ServerIcon />}
          iconTone={
            status?.mihomo?.running
              ? "accent"
              : status?.mihomo?.last_error
                ? "danger"
                : "neutral"
          }
          title={
            <>
              <span>{t("settings.mihomoEnableTitle")}</span>
              {status?.mihomo && (
                <Badge
                  tone={
                    status.mihomo.running
                      ? "accent"
                      : !status.mihomo.binary_exists
                        ? "danger"
                        : "neutral"
                  }
                >
                  {status.mihomo.running
                    ? `${t("settings.mihomoStatusRunning")}${
                        status.mihomo.version ? ` · ${status.mihomo.version}` : ""
                      }`
                    : !status.mihomo.binary_exists
                      ? t("settings.mihomoStatusMissing")
                      : t("settings.mihomoStatusStopped")}
                </Badge>
              )}
            </>
          }
          description={
            <>
              <div>{t("settings.mihomoEnableDesc")}</div>
              {status?.mihomo?.last_error && (
                <div className="setting-hint-warn selectable mono">
                  {status.mihomo.last_error}
                </div>
              )}
            </>
          }
          control={
            <>
              {status?.mihomo?.enabled && (
                <Button
                  size="sm"
                  disabled={serviceOffline || mihomoPending}
                  onClick={() => void onReloadMihomo()}
                >
                  <RefreshIcon />
                  <span>{t("settings.mihomoReloadBtn")}</span>
                </Button>
              )}
              <ToggleSwitch
                checked={Boolean(status?.mihomo?.enabled)}
                disabled={serviceOffline || !status || mihomoPending}
                onChange={(next) => void onSaveMihomoPatch({ enabled: next })}
                ariaLabel={t("settings.mihomoEnableAria")}
              />
            </>
          }
        />
        <SettingRow
          icon={<RulesIcon />}
          iconTone="info"
          title={t("settings.mihomoModeTitle")}
          description={t("settings.mihomoModeDesc")}
          control={
            <CustomSelect<MihomoMode>
              ariaLabel={t("settings.mihomoModeAria")}
              disabled={serviceOffline || !status || mihomoPending}
              value={status?.mihomo?.config.mode ?? "rule"}
              onChange={(mode) => void onSetMihomoMode(mode)}
              options={[
                { value: "rule", label: t("settings.mihomoModeRule") },
                { value: "global", label: t("settings.mihomoModeGlobal") },
                { value: "direct", label: t("settings.mihomoModeDirect") },
              ]}
            />
          }
        />
        <SettingRow
          icon={<FileIcon />}
          iconTone={status?.mihomo?.has_profile ? "accent" : "neutral"}
          title={t("settings.mihomoProfileTitle")}
          description={
            status?.mihomo?.active_profile_name
              ? t("settings.mihomoProfileActive", {
                  name: status.mihomo.active_profile_name,
                })
              : t("settings.mihomoProfileNone")
          }
          control={
            <Button
              size="sm"
              disabled={serviceOffline || mihomoPending}
              onClick={() => void handleImportMihomoYaml()}
            >
              <span>{t("settings.mihomoImportYamlBtn")}</span>
            </Button>
          }
        />
        <SettingRow
          icon={<CpuIcon />}
          iconTone={status?.mihomo?.binary_exists ? "info" : "warn"}
          title={t("settings.mihomoBinaryTitle")}
          description={
            <>
              <span className="mono selectable">
                {status?.mihomo?.config.custom_binary_path
                  ? t("settings.mihomoBinaryCustom", {
                      path: status.mihomo.config.custom_binary_path,
                    })
                  : t("settings.mihomoBinaryBundled", {
                      path: status?.mihomo?.binary_path ?? "-",
                    })}
              </span>
              {status?.mihomo &&
                !status.mihomo.binary_exists &&
                !status.mihomo.config.custom_binary_path && (
                  <div className="setting-hint-warn">
                    {t("settings.mihomoMissingUpgradeHint")}
                  </div>
                )}
            </>
          }
          control={
            <>
              {status?.mihomo &&
                !status.mihomo.binary_exists &&
                !status.mihomo.config.custom_binary_path && (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={mihomoPending || updateRunning}
                    onClick={() => void handleRepairBundledMihomo()}
                  >
                    <DownloadIcon />
                    <span>{t("settings.mihomoRepairBtn")}</span>
                  </Button>
                )}
              {status?.mihomo?.config.custom_binary_path && (
                <Button
                  size="sm"
                  disabled={serviceOffline || mihomoPending}
                  onClick={() =>
                    void onSaveMihomoPatch({ custom_binary_path: null })
                  }
                >
                  <span>{t("settings.mihomoResetBinaryBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                disabled={serviceOffline || mihomoPending}
                onClick={() => void handlePickCustomMihomoBinary()}
              >
                <span>{t("settings.mihomoPickBinaryBtn")}</span>
              </Button>
            </>
          }
        />
        <SettingRow
          icon={<GlobeIcon />}
          iconTone={status?.mihomo?.config.mixed_port_enabled ? "accent" : "neutral"}
          title={t("settings.mihomoMixedTitle")}
          description={t("settings.mihomoMixedDesc")}
          control={
            <div className="mihomo-mixed-controls">
              <input
                type="number"
                min={1}
                max={65535}
                className="input mono mihomo-port-input"
                disabled={serviceOffline || mihomoPending}
                value={mihomoMixedPortInput}
                onChange={(e) => {
                  mihomoPortDirtyRef.current = true;
                  setMihomoMixedPortInput(e.target.value);
                }}
              />
              <Button
                size="sm"
                disabled={serviceOffline || mihomoPending}
                onClick={() => void handleApplyMihomoMixedPort()}
              >
                <span>{t("settings.mihomoMixedSaveBtn")}</span>
              </Button>
              <ToggleSwitch
                checked={Boolean(status?.mihomo?.config.mixed_port_enabled)}
                disabled={serviceOffline || !status || mihomoPending}
                onChange={(next) => {
                  const parsed = Number(mihomoMixedPortInput.trim());
                  const port =
                    Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535
                      ? parsed
                      : 7897;
                  mihomoPortDirtyRef.current = false;
                  void onSaveMihomoPatch({
                    mixed_port_enabled: next,
                    mixed_port: port,
                  });
                }}
                ariaLabel={t("settings.mihomoMixedAria")}
              />
            </div>
          }
        />
        <SettingRow
          icon={<TerminalIcon />}
          iconTone="neutral"
          title={t("settings.mihomoLogLevelTitle")}
          description={t("settings.mihomoLogLevelDesc")}
          control={
            <CustomSelect<MihomoLogLevel>
              ariaLabel={t("settings.mihomoLogLevelAria")}
              disabled={serviceOffline || mihomoPending}
              value={status?.mihomo?.config.log_level ?? "info"}
              onChange={(level) => void onChangeMihomoLogLevel(level)}
              options={[
                { value: "silent", label: t("settings.mihomoLogLevelSilent") },
                { value: "error", label: t("settings.mihomoLogLevelError") },
                { value: "warning", label: t("settings.mihomoLogLevelWarning") },
                { value: "info", label: t("settings.mihomoLogLevelInfo") },
                { value: "debug", label: t("settings.mihomoLogLevelDebug") },
              ]}
            />
          }
        />
      </SettingGroup>

      <SettingGroup title={t("settings.dnsGroup")}>
        {status?.mihomo && !status.mihomo.config.enabled && (
          <div className="hint-line" style={{ padding: "8px 16px 0" }}>
            <InfoIcon width={14} height={14} />
            <span>{t("settings.dnsNeedMihomoHint")}</span>
          </div>
        )}
        {dnsActionNotice && (
          <div
            className="hint-line"
            style={{ padding: "8px 16px 0", color: "var(--accent)" }}
          >
            <CheckCircleIcon width={14} height={14} />
            <span>{dnsActionNotice}</span>
          </div>
        )}
        <SettingRow
          icon={<GlobeIcon />}
          iconTone={
            (status?.mihomo?.config.dns?.scope ?? "off") !== "off"
              ? "accent"
              : "neutral"
          }
          title={t("settings.dnsScopeTitle")}
          description={t("settings.dnsScopeDesc")}
          control={
            <SegmentedControl<DnsProxyScope>
              value={status?.mihomo?.config.dns?.scope ?? "off"}
              disabled={serviceOffline || !status || mihomoPending}
              ariaLabel={t("settings.dnsScopeTitle")}
              onChange={(val) => void saveDnsConfigPatch({ scope: val })}
              options={[
                { value: "off", label: t("settings.dnsScopeOff") },
                { value: "controlled_apps", label: t("settings.dnsScopeControlled") },
                { value: "system_transparent", label: t("settings.dnsScopeSystem") },
              ]}
            />
          }
        />
        <SettingRow
          icon={<CpuIcon />}
          iconTone={
            (status?.mihomo?.config.dns?.enhanced_mode ?? "redir_host") === "fake_ip"
              ? "accent"
              : "neutral"
          }
          title={t("settings.dnsModeTitle")}
          description={t("settings.dnsModeDesc")}
          control={
            <SegmentedControl<DnsEnhancedMode>
              value={status?.mihomo?.config.dns?.enhanced_mode ?? "redir_host"}
              disabled={serviceOffline || !status || mihomoPending}
              ariaLabel={t("settings.dnsModeTitle")}
              onChange={(val) => void saveDnsConfigPatch({ enhanced_mode: val })}
              options={[
                { value: "redir_host", label: t("settings.dnsModeRedirHost") },
                { value: "fake_ip", label: t("settings.dnsModeFakeIp") },
              ]}
            />
          }
        />
        <SettingRow
          icon={<ShieldIcon />}
          iconTone={
            (status?.mihomo?.config.dns?.block_dot_853 ?? true) ? "accent" : "neutral"
          }
          title={t("settings.dnsBlockDotTitle")}
          description={t("settings.dnsBlockDotDesc")}
          control={
            <ToggleSwitch
              checked={Boolean(status?.mihomo?.config.dns?.block_dot_853 ?? true)}
              disabled={serviceOffline || !status || mihomoPending}
              onChange={(next) => void saveDnsConfigPatch({ block_dot_853: next })}
              ariaLabel={t("settings.dnsBlockDotAria")}
            />
          }
        />
        <SettingRow
          icon={<RefreshIcon />}
          iconTone="neutral"
          title={t("settings.dnsFlushTitle")}
          description={t("settings.dnsFlushDesc")}
          control={
            <Button
              size="sm"
              disabled={serviceOffline || dnsFlushPending}
              onClick={() => void handleFlushDnsCache()}
            >
              <RefreshIcon />
              <span>{t("settings.dnsFlushBtn")}</span>
            </Button>
          }
        />
        <SettingRow
          icon={<EditIcon />}
          iconTone="neutral"
          title={t("settings.dnsAdvancedTitle")}
          description={t("settings.dnsAdvancedDesc")}
          control={
            <Button
              size="sm"
              disabled={serviceOffline || !status}
              onClick={() => {
                const d = currentDnsConfig();
                if (!showDnsAdvanced) {
                  setDnsDefaultNsInput(d.default_nameservers.join("\n"));
                  setDnsNsInput(d.nameservers.join("\n"));
                  setDnsFallbackInput(d.fallback.join("\n"));
                  setDnsFakeIpFilterInput(d.fake_ip_filter.join("\n"));
                }
                setShowDnsAdvanced((v) => !v);
              }}
            >
              {showDnsAdvanced
                ? t("settings.dnsAdvancedHide")
                : t("settings.dnsAdvancedShow")}
            </Button>
          }
        />
        {showDnsAdvanced && (
          <div className="dns-advanced-panel">
            <div className="dns-advanced-grid">
              <label className="dns-advanced-field">
                <span className="dns-advanced-label">
                  {t("settings.dnsDefaultNsLabel")}
                </span>
                <textarea
                  className="input mono dns-advanced-textarea"
                  value={dnsDefaultNsInput}
                  disabled={serviceOffline || mihomoPending}
                  onChange={(e) => setDnsDefaultNsInput(e.target.value)}
                />
              </label>
              <label className="dns-advanced-field">
                <span className="dns-advanced-label">{t("settings.dnsNsLabel")}</span>
                <textarea
                  className="input mono dns-advanced-textarea"
                  value={dnsNsInput}
                  disabled={serviceOffline || mihomoPending}
                  onChange={(e) => setDnsNsInput(e.target.value)}
                />
              </label>
              <label className="dns-advanced-field">
                <span className="dns-advanced-label">
                  {t("settings.dnsFallbackLabel")}
                </span>
                <textarea
                  className="input mono dns-advanced-textarea"
                  value={dnsFallbackInput}
                  disabled={serviceOffline || mihomoPending}
                  onChange={(e) => setDnsFallbackInput(e.target.value)}
                />
              </label>
              <label className="dns-advanced-field">
                <span className="dns-advanced-label">
                  {t("settings.dnsFakeIpFilterLabel")}
                </span>
                <textarea
                  className="input mono dns-advanced-textarea"
                  value={dnsFakeIpFilterInput}
                  disabled={serviceOffline || mihomoPending}
                  onChange={(e) => setDnsFakeIpFilterInput(e.target.value)}
                />
              </label>
            </div>
            <div className="dns-advanced-actions">
              <span className="muted mono">
                {status?.mihomo?.internal_dns_port
                  ? `127.0.0.1:${status.mihomo.internal_dns_port}`
                  : "198.18.0.1/16"}
              </span>
              <Button
                variant="primary"
                size="sm"
                disabled={serviceOffline || mihomoPending}
                onClick={() => void handleSaveDnsLists()}
              >
                {t("settings.dnsSaveUpstreamsBtn")}
              </Button>
            </div>
          </div>
        )}
      </SettingGroup>

      <SettingGroup title={t("settings.rulesGroup")}>
        {customRulesNotice && (
          <div
            className="hint-line"
            style={{ padding: "8px 16px 0", color: "var(--accent)" }}
          >
            <CheckCircleIcon width={14} height={14} />
            <span>{customRulesNotice}</span>
          </div>
        )}
        <SettingRow
          icon={<RulesIcon />}
          iconTone={customRulesDraft.length > 0 ? "accent" : "neutral"}
          title={t("settings.rulesCustomTitle")}
          description={t("settings.rulesCustomDesc")}
          control={
            <>
              {customRulesDirty && (
                <Badge tone="warn">{t("settings.rulesUnsavedHint")}</Badge>
              )}
              <Button
                variant="primary"
                size="sm"
                disabled={serviceOffline || mihomoPending}
                onClick={() => void handleSaveCustomRules()}
              >
                {t("settings.rulesSaveBtn")}
              </Button>
            </>
          }
        />
        <div className="stage5-rules-panel">
          <div className="stage5-rule-add-row">
            <CustomSelect
              fullWidth
              value={newCustomRuleType}
              disabled={serviceOffline || mihomoPending}
              onChange={setNewCustomRuleType}
              options={[
                { value: "DOMAIN-SUFFIX", label: "DOMAIN-SUFFIX" },
                { value: "DOMAIN", label: "DOMAIN" },
                { value: "DOMAIN-KEYWORD", label: "DOMAIN-KEYWORD" },
                { value: "IP-CIDR", label: "IP-CIDR" },
                { value: "IP-CIDR6", label: "IP-CIDR6" },
                { value: "GEOSITE", label: "GEOSITE" },
                { value: "GEOIP", label: "GEOIP" },
              ]}
            />
            <input
              className="input mono"
              type="text"
              value={newCustomRulePayload}
              disabled={serviceOffline || mihomoPending}
              placeholder={t("settings.rulesPayloadPlaceholder")}
              onChange={(e) => setNewCustomRulePayload(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  handleAddCustomRule();
                }
              }}
            />
            <input
              className="input mono"
              type="text"
              value={newCustomRuleTarget}
              disabled={serviceOffline || mihomoPending}
              placeholder={t("settings.rulesTargetPlaceholder")}
              onChange={(e) => setNewCustomRuleTarget(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  handleAddCustomRule();
                }
              }}
            />
            <Button
              size="sm"
              disabled={
                serviceOffline || mihomoPending || !newCustomRulePayload.trim()
              }
              onClick={handleAddCustomRule}
            >
              <PlusIcon />
              <span>{t("settings.rulesAddBtn")}</span>
            </Button>
          </div>
          {customRulesDraft.length === 0 ? (
            <div className="muted" style={{ fontSize: 12 }}>
              {t("settings.rulesEmpty")}
            </div>
          ) : (
            <div className="stage5-rule-list">
              {customRulesDraft.map((ruleLine, idx) => (
                <div key={`${ruleLine}-${idx}`} className="stage5-rule-item mono">
                  <span className="selectable">{ruleLine}</span>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={serviceOffline || mihomoPending}
                    onClick={() => {
                      setCustomRulesNotice(null);
                      setCustomRulesDirty(true);
                      setCustomRulesDraft((prev) =>
                        prev.filter((_, itemIdx) => itemIdx !== idx),
                      );
                    }}
                  >
                    <TrashIcon width={14} height={14} />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
        <SettingRow
          icon={<SearchIcon />}
          iconTone="neutral"
          title={t("settings.rulesActiveTitle")}
          description={t("settings.rulesActiveDesc")}
          control={
            <>
              {showActiveRules && (
                <Button
                  size="sm"
                  disabled={serviceOffline || activeRulesLoading}
                  onClick={() => void handleRefreshActiveRules()}
                >
                  <RefreshIcon />
                  <span>{t("settings.rulesActiveRefresh")}</span>
                </Button>
              )}
              <Button
                size="sm"
                disabled={serviceOffline}
                onClick={() => {
                  const next = !showActiveRules;
                  setShowActiveRules(next);
                  if (next) {
                    void handleRefreshActiveRules();
                  }
                }}
              >
                {showActiveRules
                  ? t("settings.rulesActiveHide")
                  : t("settings.rulesActiveShow")}
              </Button>
            </>
          }
        />
        {showActiveRules && (() => {
          const q = activeRulesFilter.trim().toLowerCase();
          const filteredActiveRules = q
            ? activeRules.filter(
                (r) =>
                  r.type.toLowerCase().includes(q) ||
                  r.payload.toLowerCase().includes(q) ||
                  r.proxy.toLowerCase().includes(q),
              )
            : activeRules;
          return (
            <div className="stage5-rules-panel">
              <input
                className="input"
                type="text"
                value={activeRulesFilter}
                placeholder={t("settings.rulesFilterPlaceholder")}
                onChange={(e) => setActiveRulesFilter(e.target.value)}
              />
              {activeRules.length === 0 ? (
                <div className="muted" style={{ fontSize: 12 }}>
                  {t("settings.rulesActiveEmpty")}
                </div>
              ) : filteredActiveRules.length === 0 ? (
                <div className="muted" style={{ fontSize: 12 }}>
                  {t("settings.rulesFilterEmpty")}
                </div>
              ) : (
                <>
                  <div className="stage5-active-rules-box mono">
                    {filteredActiveRules.slice(0, 300).map((r, i) => (
                      <div key={`${r.type}-${r.payload}-${i}`} className="stage5-active-rule-row">
                        <span className="muted">{r.type}</span>
                        <span className="selectable">{r.payload || "*"}</span>
                        <span>{r.proxy}</span>
                      </div>
                    ))}
                  </div>
                  {filteredActiveRules.length > 300 && (
                    <div className="muted" style={{ fontSize: 12 }}>
                      {t("settings.rulesTruncatedHint", {
                        total: filteredActiveRules.length,
                      })}
                    </div>
                  )}
                </>
              )}
            </div>
          );
        })()}
      </SettingGroup>

      <SettingGroup title={t("settings.geoGroup")}>
        {geoNotice && (
          <div
            className="hint-line"
            style={{ padding: "8px 16px 0", color: "var(--accent)" }}
          >
            <CheckCircleIcon width={14} height={14} />
            <span>{geoNotice}</span>
          </div>
        )}
        <SettingRow
          icon={<GlobeIcon />}
          iconTone={geoUseProxy ? "accent" : "neutral"}
          title={t("settings.geoUseProxyTitle")}
          description={t("settings.geoUseProxyDesc")}
          control={
            <ToggleSwitch
              checked={geoUseProxy}
              disabled={serviceOffline || Boolean(updatingGeoName)}
              onChange={setGeoUseProxy}
              ariaLabel={t("settings.geoUseProxyTitle")}
            />
          }
        />
        {(geoAssets.length > 0
          ? geoAssets
          : [
              { name: "geoip.metadb", exists: false, size_bytes: 0, modified_ms: null },
              { name: "geoip.dat", exists: false, size_bytes: 0, modified_ms: null },
              { name: "geosite.dat", exists: false, size_bytes: 0, modified_ms: null },
            ]
        ).map((asset) => {
          const sizeLabel = asset.exists
            ? `${(asset.size_bytes / (1024 * 1024)).toFixed(2)} MB`
            : t("settings.geoMissing");
          const dateLabel =
            asset.exists && asset.modified_ms
              ? new Date(asset.modified_ms).toLocaleDateString(locale)
              : "";
          const busy = updatingGeoName === asset.name;
          return (
            <SettingRow
              key={asset.name}
              icon={<FileIcon />}
              iconTone={asset.exists ? "accent" : "neutral"}
              title={asset.name}
              description={
                dateLabel ? `${sizeLabel} · ${dateLabel}` : sizeLabel
              }
              control={
                <Button
                  size="sm"
                  disabled={serviceOffline || Boolean(updatingGeoName)}
                  onClick={() => void handleUpdateGeoAsset(asset.name)}
                >
                  <DownloadIcon />
                  <span>
                    {busy
                      ? t("settings.geoUpdatingBtn")
                      : asset.exists
                        ? t("settings.geoUpdateBtn")
                        : t("settings.geoDownloadBtn")}
                  </span>
                </Button>
              }
            />
          );
        })}
      </SettingGroup>

      <SettingGroup title={t("settings.diagGroup")}>
        <SettingRow
          icon={<CheckCircleIcon />}
          iconTone={status?.windivert_loaded ? "accent" : "warn"}
          title={t("settings.windivertTitle")}
          description={
            status?.windivert_error ? (
              <span className="selectable">{status.windivert_error}</span>
            ) : (
              t("settings.windivertDesc")
            )
          }
          control={
            <Badge tone={status?.windivert_loaded ? "accent" : "warn"}>
              {status
                ? status.windivert_loaded
                  ? t("sidebar.driverLoaded")
                  : t("sidebar.driverUnloaded")
                : t("common.unknown")}
            </Badge>
          }
        />
        <SettingRow
          icon={<ShieldIcon />}
          iconTone={status?.wfp_active ? "accent" : "neutral"}
          title={t("settings.wfpTitle")}
          description={t("settings.wfpDesc")}
          control={
            <>
              <Badge tone={status?.wfp_active ? "accent" : "neutral"}>
                {status
                  ? t("settings.wfpRulesCount", {
                      count: status.persistent_kill_switch_rules,
                    })
                  : t("settings.wfpOffline")}
              </Badge>
              {(status?.wfp_filters?.length ?? 0) > 0 && (
                <Button
                  size="sm"
                  onClick={() => setShowWfpDetails((prev) => !prev)}
                >
                  {showWfpDetails
                    ? t("settings.wfpHideDetails")
                    : t("settings.wfpShowDetails")}
                </Button>
              )}
            </>
          }
        />
        {showWfpDetails && status?.wfp_filters && status.wfp_filters.length > 0 && (
          <div className="wfp-filter-list">
            {status.wfp_filters.map((f) => (
              <div key={`${f.filter_id}-${f.layer}`} className="wfp-filter-item">
                <div className="wfp-filter-main">
                  <span className="wfp-filter-name mono" title={f.name}>
                    {f.name || `#${f.filter_id}`}
                  </span>
                  <div className="wfp-filter-meta mono">
                    <span>{f.layer}</span>
                    <span>#{f.filter_id}</span>
                  </div>
                </div>
                <div className="wfp-filter-badges">
                  <Badge
                    tone={
                      f.action === "block"
                        ? "danger"
                        : f.action === "permit"
                          ? "accent"
                          : "neutral"
                    }
                  >
                    {f.action.toUpperCase()}
                  </Badge>
                  <Badge
                    tone={f.persistent || f.boottime ? "warn" : "info"}
                  >
                    {f.persistent || f.boottime
                      ? t("settings.wfpFilterPersistent")
                      : t("settings.wfpFilterDynamic")}
                  </Badge>
                  {f.legacy && (
                    <Badge tone="danger">
                      {t("settings.wfpFilterLegacy")}
                    </Badge>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
        <SettingRow
          icon={<CpuIcon />}
          iconTone="info"
          title={t("settings.statsTitle")}
          description={
            status?.diagnostics
              ? t("settings.statsDesc", {
                  pids: status.active_tracked_pids,
                  jobs: status.diagnostics.active_jobs,
                  nat: status.diagnostics.nat_entries,
                  proxied: status.diagnostics.total_proxied,
                  blocked: status.diagnostics.total_blocked,
                })
              : t("settings.statsOffline")
          }
          control={
            <span className="badge neutral mono selectable">
              {status?.diagnostics ? `Port ${status.diagnostics.relay_port}` : "-"}
            </span>
          }
        />
      </SettingGroup>

      <SettingGroup title={t("settings.versionGroup")}>
        <SettingRow
          icon={<DownloadIcon />}
          iconTone={updateInfo?.has_update ? "accent" : "info"}
          title={
            <>
              <span>{t("settings.versionTitle")}</span>
              {appVersion && (
                <Badge tone="neutral" mono>
                  v{appVersion}
                </Badge>
              )}
              {updateInfo?.has_update && updateInfo.latest_version && (
                <Badge tone="accent" mono className="version-arrow-badge">
                  → v{updateInfo.latest_version}
                </Badge>
              )}
            </>
          }
          description={
            updateCheckError ? (
              <span className="text-danger selectable">{updateCheckError}</span>
            ) : updateChecking ? (
              t("settings.versionChecking")
            ) : updateInfo?.has_update && updateInfo.latest_version ? (
              <>
                {updateInfo.releases.length > 1
                  ? t("settings.versionNewMulti", {
                      version: updateInfo.latest_version,
                      count: updateInfo.releases.length,
                    })
                  : t("settings.versionNewAvailable", {
                      version: updateInfo.latest_version,
                    })}
                {updateInfo.used_proxy_name &&
                  t("settings.versionViaProxy", {
                    proxy: updateInfo.used_proxy_name,
                  })}
              </>
            ) : updateInfo ? (
              <>
                {t("settings.versionUpToDate")}
                {updateInfo.used_proxy_name &&
                  t("settings.versionViaProxy", {
                    proxy: updateInfo.used_proxy_name,
                  })}
              </>
            ) : (
              t("settings.versionIdle")
            )
          }
          control={
            <>
              <Button
                size="sm"
                disabled={updateChecking || updateRunning}
                onClick={() => void onCheckForUpdates(includePrerelease, false)}
              >
                <RefreshIcon />
                <span>
                  {updateChecking
                    ? t("settings.versionCheckingBtn")
                    : t("settings.versionCheckBtn")}
                </span>
              </Button>
              {updateInfo?.has_update && (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={updateChecking || updateRunning}
                  onClick={onOpenUpdateModal}
                >
                  <DownloadIcon />
                  <span>{t("settings.versionUpdateBtn")}</span>
                </Button>
              )}
            </>
          }
        />
        <SettingRow
          icon={<CheckCircleIcon />}
          iconTone={autoCheckUpdate ? "accent" : "neutral"}
          title={t("settings.autoCheckUpdateTitle")}
          description={t("settings.autoCheckUpdateDesc")}
          control={
            <ToggleSwitch
              checked={autoCheckUpdate}
              disabled={updateRunning}
              onChange={onToggleAutoCheckUpdate}
              ariaLabel={t("settings.autoCheckUpdateAria")}
            />
          }
        />
        <SettingRow
          icon={<RefreshIcon />}
          iconTone={includePrerelease ? "warn" : "neutral"}
          title={t("settings.prereleaseTitle")}
          description={t("settings.prereleaseDesc")}
          control={
            <ToggleSwitch
              checked={includePrerelease}
              disabled={updateChecking || updateRunning}
              onChange={onTogglePrerelease}
              ariaLabel={t("settings.prereleaseAria")}
            />
          }
        />
      </SettingGroup>

      <Modal
        open={showUnlockConfirm}
        onClose={() => setShowUnlockConfirm(false)}
        preventClose={unlockPending}
        cardClassName="is-compact"
        ariaLabel={t("settings.unlockConfirmTitle")}
        headerLead={
          <div className="row-icon tone-danger">
            <AlertIcon />
          </div>
        }
        title={t("settings.unlockConfirmTitle")}
        bodyClassName="modal-body"
        footer={
          <>
            <Button
              autoFocus
              disabled={unlockPending}
              onClick={() => setShowUnlockConfirm(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={unlockPending}
              onClick={() => void handleConfirmEmergencyUnlock()}
            >
              {unlockPending
                ? t("settings.unlockingBtn")
                : t("settings.unlockConfirmBtn")}
            </Button>
          </>
        }
      >
        <div>{t("settings.unlockConfirmBody")}</div>
        {status && status.persistent_kill_switch_rules > 0 && (
          <div>
            <Badge tone="warn">
              {t("settings.wfpRulesCount", {
                count: status.persistent_kill_switch_rules,
              })}
            </Badge>
          </div>
        )}
        <div className="inline-hint danger">{t("settings.unlockConfirmRisk")}</div>
      </Modal>
    </>
  );
}
