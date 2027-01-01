import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { buildCustomProxyGroupOptions } from "../customProxyGroupHelpers";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  formatPresetConflictError,
  getStatusPresetToken,
  isPresetChangedConflict,
} from "../presetConflict";
import { getWinDivertErrorHintKey } from "../windivertHints";
import {
  formatDnsNameserverPolicyInput,
  parseDnsNameserverPolicyInput,
} from "../dnsPolicy";
import {
  customProxyMihomoName,
  formatProxyProtocolLabel,
  parseCustomProxyMihomoName,
  type BackupImportResult,
  type BackupPreview,
  type CliEntrypointStatus,
  type DnsEnhancedMode,
  type DnsProxyScope,
  type EngineStatus,
  type GeoAssetInfo,
  type InstalledCustomTheme,
  type Locale,
  type MihomoConfig,
  type MihomoDnsConfig,
  type MihomoLogLevel,
  type MihomoMode,
  type MihomoProxiesSnapshot,
  type PickedBackupFile,
  type SystemUpdaterProxyConfig,
  type ThemeMode,
  type ThemePalette,
  type UpdateCheckResult,
  type WindowsServiceState,
} from "../types";
import type { WorkspaceWidthMode } from "../workspaceWidth";
import { BUILTIN_THEME_PALETTES, type CustomThemesLoadState } from "../theme";
import { MihomoCoreUpdateModal } from "../components/MihomoCoreUpdateModal";
import { ThemeManagerModal } from "../components/ThemeManagerModal";
import { computeCoreMissingStates } from "../mihomoCoreUpdateHelpers";
import { canShowCurrentChangelogButton } from "../updateModalHelpers";
import {
  AlertIcon,
  CheckCircleIcon,
  ContentWidthIcon,
  CpuIcon,
  DownloadIcon,
  EditIcon,
  FileIcon,
  GlobeIcon,
  InfoIcon,
  LayersIcon,
  MonitorIcon,
  MoonIcon,
  PaletteIcon,
  PowerIcon,
  RefreshIcon,
  RulesIcon,
  ServerIcon,
  ShieldIcon,
  SunIcon,
  TerminalIcon,
  UnlockIcon,
  UploadIcon,
  ZapIcon,
} from "../components/Icons";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  Modal,
  PageHeader,
  SegmentedControl,
  SettingGroup,
  SettingRow,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

const DELAY_TEST_PRESET_GSTATIC = "https://www.gstatic.com/generate_204";
const DELAY_TEST_PRESET_CLOUDFLARE = "https://cp.cloudflare.com/generate_204";

type DelayTestUrlMode = "gstatic" | "cloudflare" | "custom";

function resolveDelayTestUrlMode(rawUrl: string): DelayTestUrlMode {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed === DELAY_TEST_PRESET_GSTATIC) return "gstatic";
  if (trimmed === DELAY_TEST_PRESET_CLOUDFLARE) return "cloudflare";
  return "custom";
}

function isValidHttpUrlInput(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

const DEFAULT_MIHOMO_DNS_CONFIG: MihomoDnsConfig = {
  scope: "off",
  enhanced_mode: "redir_host",
  block_dot_853: true,
  fail_closed: false,
  default_nameservers: ["223.5.5.5", "119.29.29.29"],
  nameservers: [
    "https://doh.pub/dns-query",
    "https://dns.alidns.com/dns-query",
  ],
  fallback: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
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
  nameserver_policy: [],
  sync_windows_nrpt: false,
};

const BUNDLED_RENAME_FORBIDDEN_EXES = new Set([
  "antlane.exe",
  "antlane-service.exe",
  "agentwall.exe",
  "agentwall-service.exe",
  "svchost.exe",
  "lsass.exe",
  "services.exe",
  "csrss.exe",
  "wininit.exe",
  "smss.exe",
  "winlogon.exe",
  "system",
  "uninstall.exe",
  "custom-mihomo.exe",
  "windivert.exe",
  "windivert64.exe",
]);

const WINDOWS_RESERVED_DEVICE_NAMES = new Set([
  "con",
  "prn",
  "aux",
  "nul",
  "com1",
  "com2",
  "com3",
  "com4",
  "com5",
  "com6",
  "com7",
  "com8",
  "com9",
  "lpt1",
  "lpt2",
  "lpt3",
  "lpt4",
  "lpt5",
  "lpt6",
  "lpt7",
  "lpt8",
  "lpt9",
]);

type BundledRenameParseResult =
  | {
      ok: true;
      normalized: string | null;
      preview: string;
      isDefault: boolean;
    }
  | {
      ok: false;
      error: string;
    };

function normalizeAndValidateBundledBinaryName(
  raw: string,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): BundledRenameParseResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: t("settings.mihomoRenameErrEmpty") };
  }
  if (
    trimmed.includes("..") ||
    /[\s\u0000-\u001f\u007f/\\:*?"<>|]/.test(trimmed)
  ) {
    return { ok: false, error: t("settings.mihomoRenameErrInvalidChars") };
  }
  const stem = trimmed.toLowerCase().endsWith(".exe")
    ? trimmed.slice(0, -4)
    : trimmed;
  if (
    !stem ||
    stem.startsWith(".") ||
    stem.endsWith(".") ||
    stem.includes("..") ||
    !/^[A-Za-z0-9._-]+$/.test(stem)
  ) {
    return { ok: false, error: t("settings.mihomoRenameErrInvalidChars") };
  }
  const normalized = `${stem}.exe`;
  if (normalized.length > 64) {
    return { ok: false, error: t("settings.mihomoRenameErrTooLong") };
  }
  const baseStem = stem.split(".")[0]?.toLowerCase() ?? "";
  if (WINDOWS_RESERVED_DEVICE_NAMES.has(baseStem)) {
    return {
      ok: false,
      error: t("settings.mihomoRenameErrReserved", { name: baseStem }),
    };
  }
  const lower = normalized.toLowerCase();
  if (lower === "mihomo.exe") {
    return {
      ok: true,
      normalized: null,
      preview: "mihomo.exe",
      isDefault: true,
    };
  }
  if (BUNDLED_RENAME_FORBIDDEN_EXES.has(lower)) {
    return {
      ok: false,
      error: t("settings.mihomoRenameErrReserved", { name: normalized }),
    };
  }
  return {
    ok: true,
    normalized,
    preview: normalized,
    isDefault: false,
  };
}

export type SettingsFocusTarget =
  | "block-ipv6"
  | "dns-scope"
  | "mihomo-enable"
  | "mihomo-log-level";

export interface SettingsFocusRequest {
  target: SettingsFocusTarget;
  seq: number;
}

const settingRowId = (target: SettingsFocusTarget) => `setting-row-${target}`;

interface SettingsPageProps {
  status: EngineStatus | null;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  serviceOffline: boolean;
  userUnavailable: boolean;
  controlUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  relaunchingStandard: boolean;
  onRelaunchAsAdmin: () => void;
  onRelaunchAsStandardUser: () => void;
  isStartingService: boolean;
  windowsServiceState: WindowsServiceState | null;
  serviceOpPending: "install" | "uninstall" | null;
  windivertReloadPending: boolean;
  onReloadWinDivert: () => void;
  autostartEnabled: boolean;
  autostartPending: boolean;
  lightweightMode: boolean;
  lightweightPending: boolean;
  desktopNotificationsEnabled: boolean;
  desktopNotificationsPending: boolean;
  appVersion: string;
  locale: Locale;
  setLocale: (loc: Locale) => void;
  themeMode: ThemeMode;
  setThemeMode: (mode: ThemeMode) => void;
  themePalette: ThemePalette;
  setThemePalette: (palette: ThemePalette) => void;
  customThemes: InstalledCustomTheme[];
  customThemesLoadState: CustomThemesLoadState;
  onRefreshCustomThemes: () => Promise<InstalledCustomTheme[] | null>;
  onUpsertCustomTheme: (theme: InstalledCustomTheme) => void;
  onRemoveCustomTheme: (idOrPaletteId: string) => void;
  workspaceWidth: WorkspaceWidthMode;
  onSetWorkspaceWidth: (mode: WorkspaceWidthMode) => void;
  mihomoPending: boolean;
  setMihomoPending: (next: boolean) => void;
  autoCheckUpdate: boolean;
  includePrerelease: boolean;
  updateUseProxy: boolean;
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
  onSetLightweightMode: (enabled: boolean) => Promise<void>;
  onSetDesktopNotificationsEnabled: (enabled: boolean) => Promise<void>;
  onSendTestNotification: () => Promise<void>;
  proxyGroupsDefaultCollapsed: boolean;
  onSetProxyGroupsDefaultCollapsed: (next: boolean) => void;
  onCheckForUpdates: (includePre: boolean, silent: boolean) => Promise<void>;
  onOpenUpdateModal: () => void;
  onToggleAutoCheckUpdate: (next: boolean) => void;
  onTogglePrerelease: (next: boolean) => void;
  onToggleUpdateUseProxy: (next: boolean) => void;
  onBackupRestored: (result: BackupImportResult) => Promise<string | null>;
  onError: (msg: string | null) => void;
  focusRequest?: SettingsFocusRequest | null;
  onConsumeFocusRequest?: () => void;
  onGoInbounds: () => void;
}

export function SettingsPage({
  status,
  mihomoProxiesSnap,
  serviceOffline,
  userUnavailable,
  controlUnavailable,
  isElevated,
  relaunchingAdmin,
  relaunchingStandard,
  onRelaunchAsAdmin,
  onRelaunchAsStandardUser,
  isStartingService,
  windowsServiceState,
  serviceOpPending,
  windivertReloadPending,
  onReloadWinDivert,
  autostartEnabled,
  autostartPending,
  lightweightMode,
  lightweightPending,
  desktopNotificationsEnabled,
  desktopNotificationsPending,
  appVersion,
  locale,
  setLocale,
  themeMode,
  setThemeMode,
  themePalette,
  setThemePalette,
  customThemes,
  customThemesLoadState,
  onRefreshCustomThemes,
  onUpsertCustomTheme,
  onRemoveCustomTheme,
  workspaceWidth,
  onSetWorkspaceWidth,
  mihomoPending,
  setMihomoPending,
  autoCheckUpdate,
  includePrerelease,
  updateUseProxy,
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
  onSetLightweightMode,
  onSetDesktopNotificationsEnabled,
  onSendTestNotification,
  proxyGroupsDefaultCollapsed,
  onSetProxyGroupsDefaultCollapsed,
  onCheckForUpdates,
  onOpenUpdateModal,
  onToggleAutoCheckUpdate,
  onTogglePrerelease,
  onToggleUpdateUseProxy,
  onBackupRestored,
  onError,
  focusRequest,
  onConsumeFocusRequest,
  onGoInbounds,
}: SettingsPageProps) {
  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const adminControlDisabled = adminLocked
    ? userUnavailable || relaunchingAdmin
    : controlUnavailable;
  const uacLock = adminLocked && !userUnavailable;
  const [highlightedTarget, setHighlightedTarget] =
    useState<SettingsFocusTarget | null>(null);
  const scrollRafRef = useRef<number | null>(null);
  const highlightTimerRef = useRef<number | null>(null);
  const mihomoPortDirtyRef = useRef(false);
  const [mihomoMixedPortInput, setMihomoMixedPortInput] = useState("7897");
  const delayTestUrlDirtyRef = useRef(false);
  const [delayTestUrlMode, setDelayTestUrlMode] = useState<DelayTestUrlMode>("gstatic");
  const [delayTestUrlInput, setDelayTestUrlInput] = useState(DELAY_TEST_PRESET_GSTATIC);
  const delayTestTimeoutDirtyRef = useRef(false);
  const [delayTestTimeoutInput, setDelayTestTimeoutInput] = useState("5000");
  const [ipv6Pending, setIpv6Pending] = useState(false);
  const [systemUpdaterPending, setSystemUpdaterPending] = useState(false);
  const [showWfpDetails, setShowWfpDetails] = useState(false);

  const [showDnsAdvanced, setShowDnsAdvanced] = useState(false);
  const [dnsFlushPending, setDnsFlushPending] = useState(false);
  const [dnsActionNotice, setDnsActionNotice] = useState<string | null>(null);
  const [dnsDefaultNsInput, setDnsDefaultNsInput] = useState("223.5.5.5\n119.29.29.29");
  const [dnsNsInput, setDnsNsInput] = useState(
    "https://doh.pub/dns-query\nhttps://dns.alidns.com/dns-query",
  );
  const [dnsFallbackInput, setDnsFallbackInput] = useState(
    "https://1.1.1.1/dns-query\nhttps://8.8.8.8/dns-query",
  );
  const [dnsFakeIpFilterInput, setDnsFakeIpFilterInput] = useState(
    DEFAULT_MIHOMO_DNS_CONFIG.fake_ip_filter.join("\n"),
  );
  const [dnsNameserverPolicyInput, setDnsNameserverPolicyInput] = useState("");

  const [geoAssets, setGeoAssets] = useState<GeoAssetInfo[]>([]);
  const [geoUseProxy, setGeoUseProxy] = useState(true);
  const [updatingGeoName, setUpdatingGeoName] = useState<string | null>(null);
  const [geoNotice, setGeoNotice] = useState<string | null>(null);

  const [showUnlockConfirm, setShowUnlockConfirm] = useState(false);
  const [unlockPending, setUnlockPending] = useState(false);

  const [backupNotice, setBackupNotice] = useState<{
    primary: string;
    secondary?: string | null;
  } | null>(null);

  const [showExportModal, setShowExportModal] = useState(false);
  const [exportMode, setExportMode] = useState<"encrypted" | "plaintext">("encrypted");
  const [exportPass, setExportPass] = useState("");
  const [exportPassConfirm, setExportPassConfirm] = useState("");
  const [exportPending, setExportPending] = useState(false);
  const [exportModalError, setExportModalError] = useState<string | null>(null);

  const [backupPicking, setBackupPicking] = useState(false);
  const [pickedBackup, setPickedBackup] = useState<PickedBackupFile | null>(null);
  const [importPreview, setImportPreview] = useState<BackupPreview | null>(null);
  const [decryptPass, setDecryptPass] = useState("");
  const [decryptPending, setDecryptPending] = useState(false);
  const [importPending, setImportPending] = useState(false);
  const [importModalError, setImportModalError] = useState<string | null>(null);

  const [showRenameModal, setShowRenameModal] = useState(false);
  const [showCoreUpdateModal, setShowCoreUpdateModal] = useState(false);
  const [showThemeManagerModal, setShowThemeManagerModal] = useState(false);
  const [renameInput, setRenameInput] = useState("");
  const [renamePending, setRenamePending] = useState(false);
  const [renameModalError, setRenameModalError] = useState<string | null>(null);
  const [cliStatus, setCliStatus] = useState<CliEntrypointStatus | null>(null);
  const [cliRepairPending, setCliRepairPending] = useState(false);

  const isWindowsServiceInstalled =
    windowsServiceState !== null && windowsServiceState !== "not_installed";
  const isWindowsServiceDisabled = windowsServiceState === "disabled";
  const isWindowsServiceRunning =
    windowsServiceState === "running" || windowsServiceState === "start_pending";

  useEffect(() => {
    if (showExportModal && controlUnavailable && exportMode === "plaintext") {
      setExportMode("encrypted");
    }
  }, [showExportModal, controlUnavailable, exportMode]);

  useEffect(() => {
    if (!mihomoPortDirtyRef.current && status?.mihomo?.config.mixed_port) {
      setMihomoMixedPortInput(String(status.mihomo.config.mixed_port));
    }
  }, [status?.mihomo?.config.mixed_port]);

  useEffect(() => {
    if (delayTestUrlDirtyRef.current) return;
    const raw = status?.mihomo?.config.delay_test_url ?? DELAY_TEST_PRESET_GSTATIC;
    const effective = raw.trim() || DELAY_TEST_PRESET_GSTATIC;
    setDelayTestUrlMode(resolveDelayTestUrlMode(effective));
    setDelayTestUrlInput(effective);
  }, [status?.mihomo?.config.delay_test_url]);

  useEffect(() => {
    if (delayTestTimeoutDirtyRef.current) return;
    const timeout = status?.mihomo?.config.delay_test_timeout_ms ?? 5000;
    setDelayTestTimeoutInput(String(timeout));
  }, [status?.mihomo?.config.delay_test_timeout_ms]);

  useEffect(() => {
    if (showDnsAdvanced) return;
    const d = status?.mihomo?.config.dns;
    if (!d) return;
    setDnsDefaultNsInput(d.default_nameservers.join("\n"));
    setDnsNsInput(d.nameservers.join("\n"));
    setDnsFallbackInput(d.fallback.join("\n"));
    setDnsFakeIpFilterInput(d.fake_ip_filter.join("\n"));
    setDnsNameserverPolicyInput(formatDnsNameserverPolicyInput(d.nameserver_policy));
  }, [status?.mihomo?.config.dns, showDnsAdvanced]);

  const refreshGeoAssets = async () => {
    if (userUnavailable || !status) return;
    try {
      const list = await api.listGeoAssets();
      setGeoAssets(list);
    } catch {
      // ignore background refresh error when service user pipe is unavailable
    }
  };

  useEffect(() => {
    if (!userUnavailable && status) {
      void refreshGeoAssets();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userUnavailable, Boolean(status)]);

  useEffect(() => {
    return () => {
      if (scrollRafRef.current !== null) {
        window.cancelAnimationFrame(scrollRafRef.current);
        scrollRafRef.current = null;
      }
      if (highlightTimerRef.current !== null) {
        window.clearTimeout(highlightTimerRef.current);
        highlightTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!focusRequest) return;
    const { target } = focusRequest;
    if (scrollRafRef.current !== null) {
      window.cancelAnimationFrame(scrollRafRef.current);
    }
    if (highlightTimerRef.current !== null) {
      window.clearTimeout(highlightTimerRef.current);
    }
    scrollRafRef.current = window.requestAnimationFrame(() => {
      scrollRafRef.current = null;
      document
        .getElementById(settingRowId(target))
        ?.scrollIntoView({ behavior: "smooth", block: "center" });
    });
    setHighlightedTarget(target);
    highlightTimerRef.current = window.setTimeout(() => {
      highlightTimerRef.current = null;
      setHighlightedTarget(null);
    }, 1800);
    onConsumeFocusRequest?.();
  }, [focusRequest, onConsumeFocusRequest]);

  const currentDnsConfig = (): MihomoDnsConfig =>
    status?.mihomo?.config.dns ?? DEFAULT_MIHOMO_DNS_CONFIG;

  const handleImportMihomoYaml = async () => {
    onError(null);
    setMihomoPending(true);
    try {
      const imported = await api.pickAndImportMihomoYaml(
        getStatusPresetToken(status),
      );
      if (imported) {
        await onRefreshStatus(true);
      }
    } catch (e) {
      if (isPresetChangedConflict(e)) {
        onError(formatPresetConflictError(e, t));
        await onRefreshStatus(true);
      } else {
        onError(String(e));
      }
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

  useEffect(() => {
    let active = true;
    api
      .getCliEntrypointStatus()
      .then((res) => {
        if (active) setCliStatus(res);
      })
      .catch(() => {
        // Ignore outside Tauri runtime
      });
    return () => {
      active = false;
    };
  }, []);

  const handleRepairBundledMihomo = async () => {
    if (mihomoPending) return;
    onError(null);
    setMihomoPending(true);
    try {
      await api.repairBundledMihomo(updateUseProxy);
    } catch (e) {
      onError(String(e));
      setMihomoPending(false);
    }
  };

  const handleRepairCliLauncher = async () => {
    if (cliRepairPending) return;
    onError(null);
    setCliRepairPending(true);
    try {
      await api.repairCliLauncher(updateUseProxy);
    } catch (e) {
      onError(String(e));
      setCliRepairPending(false);
    }
  };

  const {
    isUsingCustomBinary,
    managedCore,
    coreSource,
    renamedBundledName,
    activeCoreMissing,
    bundledSourceMissing,
    managedWorkingWithoutBundledSource,
    renamedCopyWorkingWithoutSource,
    showRepairButton,
  } = computeCoreMissingStates(status);
  const coreRecoveryPending = Boolean(status?.mihomo?.core_recovery_pending);
  const coreVersionLabel =
    status?.mihomo?.version?.trim() ||
    managedCore?.version?.trim() ||
    (!isUsingCustomBinary ? status?.mihomo?.bundled_version?.trim() : null) ||
    null;
  const supportsBundledRename =
    typeof status?.mihomo?.bundled_binary_exists === "boolean" ||
    Boolean(renamedBundledName);
  const renameValidation = normalizeAndValidateBundledBinaryName(renameInput, t);

  const handleOpenRenameModal = () => {
    if (
      controlUnavailable ||
      !status?.mihomo ||
      !supportsBundledRename ||
      mihomoPending
    ) {
      return;
    }
    const current = status.mihomo.config.bundled_binary_name?.trim() || "";
    const stem = current.toLowerCase().endsWith(".exe")
      ? current.slice(0, -4)
      : current;
    setRenameInput(stem);
    setRenameModalError(null);
    setShowRenameModal(true);
  };

  const closeRenameModal = () => {
    if (renamePending) return;
    setShowRenameModal(false);
    setRenameModalError(null);
  };

  const handleSubmitBundledRename = async (overrideTarget?: string | null) => {
    if (renamePending || controlUnavailable || !status?.mihomo) return;
    let targetName: string | null;
    if (overrideTarget !== undefined) {
      targetName = overrideTarget;
    } else {
      const parsed = normalizeAndValidateBundledBinaryName(renameInput, t);
      if (!parsed.ok) {
        setRenameModalError(parsed.error);
        return;
      }
      targetName = parsed.normalized;
    }

    onError(null);
    setRenameModalError(null);
    setRenamePending(true);
    setMihomoPending(true);
    try {
      await api.setMihomoBundledBinaryName(targetName);
      await onRefreshStatus(true);
      setShowRenameModal(false);
    } catch (e) {
      setRenameModalError(String(e));
    } finally {
      setRenamePending(false);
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

  const restorePersistedDelayTestUrl = () => {
    const raw = status?.mihomo?.config.delay_test_url ?? DELAY_TEST_PRESET_GSTATIC;
    const effective = raw.trim() || DELAY_TEST_PRESET_GSTATIC;
    setDelayTestUrlMode(resolveDelayTestUrlMode(effective));
    setDelayTestUrlInput(effective);
    delayTestUrlDirtyRef.current = false;
  };

  const handleSelectDelayTestUrlMode = async (mode: DelayTestUrlMode) => {
    onError(null);
    setDelayTestUrlMode(mode);
    if (mode === "custom") {
      delayTestUrlDirtyRef.current = true;
      return;
    }
    const presetUrl =
      mode === "cloudflare"
        ? DELAY_TEST_PRESET_CLOUDFLARE
        : DELAY_TEST_PRESET_GSTATIC;
    setDelayTestUrlInput(presetUrl);
    const ok = await onSaveMihomoPatch({ delay_test_url: presetUrl });
    if (ok) {
      delayTestUrlDirtyRef.current = false;
    } else {
      restorePersistedDelayTestUrl();
    }
  };

  const handleApplyDelayTestUrl = async () => {
    onError(null);
    const trimmed = delayTestUrlInput.trim();
    if (!trimmed) {
      setDelayTestUrlMode("gstatic");
      setDelayTestUrlInput(DELAY_TEST_PRESET_GSTATIC);
      const ok = await onSaveMihomoPatch({
        delay_test_url: DELAY_TEST_PRESET_GSTATIC,
      });
      if (ok) {
        delayTestUrlDirtyRef.current = false;
      } else {
        restorePersistedDelayTestUrl();
      }
      return;
    }
    if (!isValidHttpUrlInput(trimmed)) {
      onError(t("settings.mihomoErrInvalidDelayTestUrl"));
      return;
    }
    const ok = await onSaveMihomoPatch({ delay_test_url: trimmed });
    if (ok) {
      setDelayTestUrlMode(resolveDelayTestUrlMode(trimmed));
      setDelayTestUrlInput(trimmed);
      delayTestUrlDirtyRef.current = false;
    }
  };

  const handleApplyDelayTestTimeout = async () => {
    onError(null);
    const parsed = Number(delayTestTimeoutInput.trim());
    if (!Number.isInteger(parsed) || parsed < 500 || parsed > 15000) {
      onError(t("settings.mihomoErrInvalidDelayTestTimeout"));
      return;
    }
    setDelayTestTimeoutInput(String(parsed));
    const ok = await onSaveMihomoPatch({ delay_test_timeout_ms: parsed });
    if (ok) {
      delayTestTimeoutDirtyRef.current = false;
    }
  };

  const handleUpdateGeoAsset = async (name: string) => {
    if (userUnavailable || updatingGeoName) return;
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
    const parsedPolicy = parseDnsNameserverPolicyInput(dnsNameserverPolicyInput);
    if (parsedPolicy.error) {
      const errKeyMap = {
        missing_separator: "settings.dnsNameserverPolicyErrMissingSep",
        empty_pattern: "settings.dnsNameserverPolicyErrEmptyPattern",
        invalid_pattern: "settings.dnsNameserverPolicyErrInvalidPattern",
        empty_servers: "settings.dnsNameserverPolicyErrEmptyServers",
        duplicate_pattern: "settings.dnsNameserverPolicyErrDuplicate",
      } as const;
      onError(
        t(errKeyMap[parsedPolicy.error.reason], {
          line: String(parsedPolicy.error.lineNumber),
        }),
      );
      return;
    }
    onError(null);
    const ok = await onSaveMihomoPatch({
      dns: {
        ...currentDnsConfig(),
        default_nameservers: parseLines(dnsDefaultNsInput),
        nameservers: parseLines(dnsNsInput),
        fallback: parseLines(dnsFallbackInput),
        fake_ip_filter: parseLines(dnsFakeIpFilterInput),
        nameserver_policy: parsedPolicy.entries,
      },
    });
    if (ok) {
      setDnsActionNotice(t("settings.dnsSaveSuccess"));
    }
  };

  const handleFlushDnsCache = async () => {
    if (userUnavailable || dnsFlushPending) return;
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

  const formatBackupTimestamp = (tsMs: number): string => {
    if (!tsMs) return "-";
    try {
      return new Date(tsMs).toLocaleString(locale);
    } catch {
      return String(tsMs);
    }
  };

  const buildBackupFilename = (encrypted: boolean): string => {
    const now = new Date();
    const pad = (n: number) => String(n).padStart(2, "0");
    const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    return encrypted
      ? `antlane-backup-${stamp}.json`
      : `antlane-backup-sanitized-${stamp}.json`;
  };

  const closeExportModal = () => {
    if (exportPending) return;
    setShowExportModal(false);
    setExportPass("");
    setExportPassConfirm("");
    setExportModalError(null);
  };

  const handleOpenExportModal = () => {
    setExportMode("encrypted");
    setExportPass("");
    setExportPassConfirm("");
    setExportModalError(null);
    setShowExportModal(true);
  };

  const handleSubmitExport = async () => {
    if (exportPending) return;
    if (exportMode === "plaintext" && controlUnavailable) {
      setExportModalError(t("settings.backupPlaintextAdminOnlyHint"));
      return;
    }
    const encrypted = exportMode === "encrypted";
    if (encrypted) {
      if ([...exportPass].length < 6) {
        setExportModalError(t("settings.backupPassTooShort"));
        return;
      }
      if (exportPass !== exportPassConfirm) {
        setExportModalError(t("settings.backupPassMismatch"));
        return;
      }
    }
    setExportModalError(null);
    setExportPending(true);
    try {
      const savedPath = await api.exportConfigBackup({
        encrypted,
        passphrase: encrypted ? exportPass : null,
        uiPrefs: {
          locale,
          theme_mode: themeMode,
          theme_palette: themePalette,
          auto_check_update: autoCheckUpdate,
          include_prerelease: includePrerelease,
          update_use_proxy: updateUseProxy,
          lightweight_mode: lightweightMode,
          proxy_groups_default_collapsed: proxyGroupsDefaultCollapsed,
          desktop_notifications_enabled: desktopNotificationsEnabled,
        },
        defaultName: buildBackupFilename(encrypted),
      });
      if (savedPath) {
        setBackupNotice({
          primary: t("settings.backupExportSuccess", { path: savedPath }),
          secondary: null,
        });
        setShowExportModal(false);
        setExportPass("");
        setExportPassConfirm("");
      }
    } catch (e) {
      setExportModalError(String(e));
    } finally {
      setExportPending(false);
    }
  };

  const closeImportModal = () => {
    if (decryptPending || importPending) return;
    setPickedBackup(null);
    setImportPreview(null);
    setDecryptPass("");
    setImportModalError(null);
  };

  const handlePickImportFile = async () => {
    if (backupPicking || controlUnavailable) return;
    onError(null);
    setBackupNotice(null);
    setBackupPicking(true);
    try {
      const picked = await api.pickBackupFile();
      if (!picked) return;
      setPickedBackup(picked);
      setImportPreview(null);
      setDecryptPass("");
      setImportModalError(null);

      if (picked.info.compatible && !picked.info.encrypted) {
        setDecryptPending(true);
        try {
          const preview = await api.previewConfigBackup(picked.json_content, null);
          setImportPreview(preview);
        } catch (e) {
          setImportModalError(String(e));
        } finally {
          setDecryptPending(false);
        }
      }
    } catch (e) {
      onError(String(e));
    } finally {
      setBackupPicking(false);
    }
  };

  const handleDecryptAndPreview = async () => {
    if (!pickedBackup || decryptPending) return;
    setImportModalError(null);
    setDecryptPending(true);
    try {
      const preview = await api.previewConfigBackup(
        pickedBackup.json_content,
        decryptPass,
      );
      setImportPreview(preview);
    } catch (e) {
      setImportModalError(String(e));
    } finally {
      setDecryptPending(false);
    }
  };

  const handleConfirmImport = async () => {
    if (!pickedBackup || !importPreview || importPending) return;
    setImportModalError(null);
    setImportPending(true);
    try {
      const result = await api.importConfigBackup(
        pickedBackup.json_content,
        pickedBackup.info.encrypted ? decryptPass : null,
      );
      mihomoPortDirtyRef.current = false;
      const uiPrefWarn = await onBackupRestored(result);
      const postRestoreAlertCodes = new Set([
        "wfp_sync_failed",
        "orphan_profile_cleanup_failed",
        "orphan_template_cleanup_failed",
      ]);
      const postRestoreAlerts = result.warnings
        .filter((w) => postRestoreAlertCodes.has(w.code))
        .map((w) => w.message);
      const restoreAlerts = [...postRestoreAlerts, uiPrefWarn].filter(
        (msg): msg is string => Boolean(msg),
      );
      if (restoreAlerts.length > 0) {
        onError(restoreAlerts.join("；"));
      }
      const profilesText = result.profiles_preserved_existing
        ? t("settings.backupImportSuccessProfilesKept")
        : t("settings.backupImportSuccessProfilesCount", {
            count: result.profiles_imported,
          });
      setBackupNotice({
        primary: t("settings.backupImportSuccess", {
          rules: result.rules_imported,
          proxies: result.custom_proxies_imported,
          customRules: result.custom_rules_imported,
          profiles: profilesText,
        }),
        secondary: result.rollback_backup_path
          ? t("settings.backupImportRollbackSaved", {
              path: result.rollback_backup_path,
            })
          : null,
      });
      setPickedBackup(null);
      setImportPreview(null);
      setDecryptPass("");
    } catch (e) {
      setImportModalError(String(e));
    } finally {
      setImportPending(false);
    }
  };

  const formatBackupDnsScope = (scope: DnsProxyScope): string => {
    switch (scope) {
      case "off":
        return t("settings.dnsScopeOff");
      case "controlled_apps":
        return t("settings.dnsScopeControlled");
      case "system_transparent":
        return t("settings.dnsScopeSystem");
      default:
        return scope;
    }
  };

  return (
    <>
      <PageHeader title={t("settings.title")} />

      <SettingGroup title={t("settings.appearance")}>
        {isElevated !== null && (
          <SettingRow
            icon={<ShieldIcon />}
            iconTone={isElevated ? "warn" : "info"}
            title={
              <>
                <span>{t("settings.privilegeTitle")}</span>
                <Badge tone={isElevated ? "warn" : "info"}>
                  {isElevated ? t("sidebar.modeAdmin") : t("sidebar.modeStandard")}
                </Badge>
              </>
            }
            description={
              isElevated
                ? t("settings.privilegeAdminDesc")
                : t("settings.privilegeStandardDesc")
            }
            control={
              isElevated ? (
                <Button
                  size="sm"
                  disabled={relaunchingStandard}
                  onClick={onRelaunchAsStandardUser}
                >
                  {relaunchingStandard
                    ? t("settings.returningStandardBtn")
                    : t("settings.returnStandardBtn")}
                </Button>
              ) : (
                <Button
                  variant="primary"
                  size="sm"
                  showUacShield
                  disabled={relaunchingAdmin}
                  onClick={onRelaunchAsAdmin}
                >
                  {relaunchingAdmin
                    ? t("banner.relaunchingAdminBtn")
                    : t("banner.relaunchAdminBtn")}
                </Button>
              )
            }
          />
        )}
        <SettingRow
          icon={<MonitorIcon />}
          iconTone={autostartEnabled ? "accent" : "neutral"}
          title={t("settings.autostartTitle")}
          description={
            <>
              <div>{t("settings.autostartDesc")}</div>
              {autostartEnabled &&
                (windowsServiceState === "not_installed" ||
                  windowsServiceState === "disabled") && (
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
          icon={<CpuIcon />}
          iconTone={lightweightMode ? "accent" : "neutral"}
          title={t("settings.lightweightModeTitle")}
          description={t("settings.lightweightModeDesc")}
          control={
            <ToggleSwitch
              checked={lightweightMode}
              disabled={lightweightPending}
              onChange={(next) => void onSetLightweightMode(next)}
              ariaLabel={t("settings.lightweightModeAria")}
            />
          }
        />
        <SettingRow
          icon={<InfoIcon />}
          iconTone={desktopNotificationsEnabled ? "accent" : "neutral"}
          title={t("settings.desktopNotificationsTitle")}
          description={t("settings.desktopNotificationsDesc")}
          control={
            <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
              <Button
                size="sm"
                disabled={desktopNotificationsPending}
                onClick={() => void onSendTestNotification()}
              >
                {t("settings.testNotificationBtn")}
              </Button>
              <ToggleSwitch
                checked={desktopNotificationsEnabled}
                disabled={desktopNotificationsPending}
                onChange={(next) => void onSetDesktopNotificationsEnabled(next)}
                ariaLabel={t("settings.desktopNotificationsAria")}
              />
            </div>
          }
        />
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
            <SegmentedControl<ThemeMode>
              className="theme-segmented"
              role="radiogroup"
              ariaLabel={t("settings.themeAria")}
              value={themeMode}
              onChange={setThemeMode}
              options={[
                {
                  value: "system",
                  label: <MonitorIcon width={15} height={15} />,
                  title: t("theme.systemDefault"),
                  ariaLabel: t("theme.systemDefault"),
                },
                {
                  value: "light",
                  label: <SunIcon width={15} height={15} />,
                  title: t("theme.lightMode"),
                  ariaLabel: t("theme.lightMode"),
                },
                {
                  value: "dark",
                  label: <MoonIcon width={15} height={15} />,
                  title: t("theme.darkMode"),
                  ariaLabel: t("theme.darkMode"),
                },
              ]}
            />
          }
        />
        <SettingRow
          icon={<PaletteIcon />}
          iconTone="accent"
          title={t("settings.themePaletteTitle")}
          description={t("settings.themePaletteDesc")}
          control={
            <div className="theme-palette-control">
              <CustomSelect<ThemePalette>
                ariaLabel={t("settings.themePaletteAria")}
                value={themePalette}
                onChange={setThemePalette}
                options={[
                  ...BUILTIN_THEME_PALETTES.map((palette) => ({
                    value: palette.id,
                    label: t(palette.labelKey),
                  })),
                  ...customThemes.map((item) => ({
                    value: item.palette_id,
                    label: item.name,
                  })),
                ]}
              />
              <Button onClick={() => setShowThemeManagerModal(true)}>
                {t("themeManager.openBtn")}
              </Button>
            </div>
          }
        />
        <SettingRow
          icon={<ContentWidthIcon />}
          iconTone="accent"
          title={t("settings.workspaceWidthTitle")}
          description={t("settings.workspaceWidthDesc")}
          control={
            <SegmentedControl<WorkspaceWidthMode>
              role="radiogroup"
              ariaLabel={t("settings.workspaceWidthAria")}
              value={workspaceWidth}
              onChange={onSetWorkspaceWidth}
              options={[
                {
                  value: "narrow",
                  label: t("settings.workspaceWidthNarrow"),
                  title: t("settings.workspaceWidthNarrowTip"),
                },
                {
                  value: "medium",
                  label: t("settings.workspaceWidthMedium"),
                  title: t("settings.workspaceWidthMediumTip"),
                },
                {
                  value: "wide",
                  label: t("settings.workspaceWidthWide"),
                  title: t("settings.workspaceWidthWideTip"),
                },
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
                { value: "ru", label: "Русский" },
              ]}
            />
          }
        />
        <SettingRow
          icon={<LayersIcon />}
          iconTone={proxyGroupsDefaultCollapsed ? "accent" : "neutral"}
          title={t("settings.proxyGroupsDefaultCollapsedTitle")}
          description={t("settings.proxyGroupsDefaultCollapsedDesc")}
          control={
            <ToggleSwitch
              checked={proxyGroupsDefaultCollapsed}
              onChange={onSetProxyGroupsDefaultCollapsed}
              ariaLabel={t("settings.proxyGroupsDefaultCollapsedAria")}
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
              disabled={adminControlDisabled || !status}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onChange={() => void onToggleEngine()}
              ariaLabel={t("settings.masterSwitchAria")}
            />
          }
        />
        <SettingRow
          id={settingRowId("block-ipv6")}
          highlighted={highlightedTarget === "block-ipv6"}
          icon={<ShieldIcon />}
          iconTone={status?.config.block_ipv6_on_proxy ? "accent" : "neutral"}
          title={t("settings.blockIpv6Title")}
          description={t("settings.blockIpv6Desc")}
          control={
            <ToggleSwitch
              checked={Boolean(status?.config.block_ipv6_on_proxy)}
              disabled={adminControlDisabled || !status || ipv6Pending}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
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
        {(() => {
          const curUpdater: SystemUpdaterProxyConfig = status?.config.system_updater ?? {
            enabled: false,
            target_override: null,
            bypass_microsoft_update: true,
          };
          const saveSystemUpdater = (patch: Partial<SystemUpdaterProxyConfig>) => {
            if (systemUpdaterPending) return;
            onError(null);
            setSystemUpdaterPending(true);
            void api
              .saveSystemUpdaterConfig({
                ...curUpdater,
                ...patch,
              })
              .then(() => onRefreshStatus(true))
              .catch((err) => {
                onError(String(err));
                return onRefreshStatus(true);
              })
              .finally(() => setSystemUpdaterPending(false));
          };

          const proxies = status?.config.proxies ?? [];
          const customProxyGroups = status?.config.custom_proxy_groups ?? [];
          const customGroupOpts = buildCustomProxyGroupOptions(
            customProxyGroups,
            t("rules.customGroupOptGroup"),
            mihomoProxiesSnap?.groups,
          );
          const hasProfile = Boolean(status?.mihomo?.has_profile);
          const hasNoUpstream =
            !hasProfile && proxies.length === 0 && customProxyGroups.length === 0;
          const groups = (mihomoProxiesSnap?.groups ?? []).filter(
            (g) =>
              !g.hidden &&
              g.name !== "GLOBAL" &&
              !customGroupOpts.nameSet.has(g.name),
          );
          const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
            (n) => !parseCustomProxyMihomoName(n),
          );
          const customTargetNames = proxies.map((p) => customProxyMihomoName(p.id));
          const knownNames = new Set<string>([
            ...customGroupOpts.nameSet,
            ...customTargetNames,
            ...groups.map((g) => g.name),
            ...bindableNodes,
            ...(hasProfile ? ["GLOBAL"] : []),
          ]);
          const savedTarget = curUpdater.target_override?.trim() ?? "";
          const hasMissingSaved = savedTarget.length > 0 && !knownNames.has(savedTarget);
          const backendTargetStale = status?.mihomo?.system_updater_target_stale;
          const isTargetStale = Boolean(
            curUpdater.enabled &&
              savedTarget &&
              (typeof backendTargetStale === "boolean"
                ? backendTargetStale
                : status?.mihomo?.running &&
                  mihomoProxiesSnap !== null &&
                  hasMissingSaved),
          );
          const updaterTargetOptions: SelectOption[] = [
            { value: "", label: t("settings.sysUpdaterTargetAuto") },
            ...customGroupOpts.options,
            ...proxies.map((p) => ({
              value: customProxyMihomoName(p.id),
              group: t("rules.customProxyOptGroup"),
              label: `${p.name} (${formatProxyProtocolLabel(p)} ${p.host}:${p.port})`,
            })),
            ...groups.map((g) => ({
              value: g.name,
              group: t("rules.mihomoGroupOptGroup"),
              label: `${g.name} (${g.now || g.group_type})`,
            })),
            ...(hasProfile
              ? [
                  {
                    value: "GLOBAL",
                    group: t("rules.mihomoGroupOptGroup"),
                    label: "GLOBAL",
                  },
                ]
              : []),
            ...bindableNodes.map((nodeName) => ({
              value: nodeName,
              group: t("rules.mihomoNodeOptGroup"),
              label: nodeName,
            })),
            ...(hasMissingSaved
              ? [
                  {
                    value: savedTarget,
                    label: isTargetStale
                      ? `${savedTarget}${t("settings.sysUpdaterTargetMissingSuffix")}`
                      : savedTarget,
                  },
                ]
              : []),
          ];

          return (
            <>
              <SettingRow
                icon={<DownloadIcon />}
                iconTone={curUpdater.enabled ? "accent" : "neutral"}
                title={t("settings.sysUpdaterTitle")}
                description={
                  <>
                    <div>{t("settings.sysUpdaterDesc")}</div>
                    {curUpdater.enabled && status?.mihomo && !status.mihomo.config.enabled && (
                      <div className="setting-hint-warn">
                        {t("settings.sysUpdaterMihomoDisabledHint")}
                      </div>
                    )}
                    {isTargetStale && (
                      <div className="setting-hint-warn">
                        {t("settings.sysUpdaterTargetStaleHint")}
                      </div>
                    )}
                    {curUpdater.enabled && hasNoUpstream && (
                      <div className="setting-hint-warn">
                        {t("settings.sysUpdaterNoUpstreamHint")}
                      </div>
                    )}
                    {curUpdater.enabled &&
                      (status?.mihomo?.config?.dns?.scope ?? "off") !== "system_transparent" && (
                        <div className="setting-hint-muted">
                          {t("settings.sysUpdaterDnsHint")}
                        </div>
                      )}
                  </>
                }
                control={
                  <ToggleSwitch
                    checked={curUpdater.enabled}
                    disabled={adminControlDisabled || !status || systemUpdaterPending}
                    uacLocked={uacLock}
                    onUacElevate={onRelaunchAsAdmin}
                    title={adminTip}
                    onChange={(next) => saveSystemUpdater({ enabled: next })}
                    ariaLabel={t("settings.sysUpdaterAria")}
                  />
                }
              />
              {curUpdater.enabled && (
                <>
                  <SettingRow
                    icon={<GlobeIcon />}
                    iconTone="info"
                    title={t("settings.sysUpdaterTargetTitle")}
                    description={t("settings.sysUpdaterTargetDesc")}
                    control={
                      <CustomSelect
                        value={savedTarget}
                        disabled={adminControlDisabled || !status || systemUpdaterPending}
                        uacLocked={uacLock}
                        onUacElevate={onRelaunchAsAdmin}
                        title={adminTip}
                        onChange={(next) =>
                          saveSystemUpdater({ target_override: next || null })
                        }
                        options={updaterTargetOptions}
                      />
                    }
                  />
                  <SettingRow
                    icon={<ShieldIcon />}
                    iconTone={curUpdater.bypass_microsoft_update ? "accent" : "neutral"}
                    title={t("settings.sysUpdaterBypassTitle")}
                    description={
                      <>
                        <div>{t("settings.sysUpdaterBypassDesc")}</div>
                        {curUpdater.bypass_microsoft_update &&
                          status?.mihomo?.config?.mode === "global" && (
                            <div className="setting-hint-muted">
                              {t("settings.sysUpdaterGlobalBypassHint")}
                            </div>
                          )}
                      </>
                    }
                    control={
                      <ToggleSwitch
                        checked={curUpdater.bypass_microsoft_update}
                        disabled={adminControlDisabled || !status || systemUpdaterPending}
                        uacLocked={uacLock}
                        onUacElevate={onRelaunchAsAdmin}
                        title={adminTip}
                        onChange={(next) =>
                          saveSystemUpdater({ bypass_microsoft_update: next })
                        }
                        ariaLabel={t("settings.sysUpdaterBypassAria")}
                      />
                    }
                  />
                </>
              )}
            </>
          );
        })()}
        <SettingRow
          icon={<ShieldIcon />}
          iconTone={
            isWindowsServiceRunning
              ? "accent"
              : isWindowsServiceDisabled
                ? "warn"
                : isWindowsServiceInstalled || !serviceOffline
                  ? "info"
                  : "warn"
          }
          title={t("settings.daemonTitle")}
          description={
            isWindowsServiceRunning
              ? t("settings.serviceInstalledRunningDesc")
              : isWindowsServiceDisabled
                ? !serviceOffline
                  ? t("settings.serviceDisabledTempDaemonDesc")
                  : t("settings.serviceDisabledOfflineDesc")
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
                    : isWindowsServiceDisabled
                      ? "danger"
                      : isWindowsServiceInstalled
                        ? "warn"
                        : !serviceOffline
                          ? "proxy"
                          : "neutral"
                }`}
              >
                {isWindowsServiceRunning
                  ? t("settings.serviceBadgeRunning")
                  : isWindowsServiceDisabled
                    ? t("settings.serviceBadgeDisabled")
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
                    : isWindowsServiceInstalled && !isWindowsServiceDisabled
                      ? t("settings.startServiceBtn")
                      : t("settings.startDaemonBtn")}
                </Button>
              )}
              {isWindowsServiceDisabled ? (
                <>
                  <Button
                    size="sm"
                    disabled={serviceOpPending !== null}
                    onClick={() => void onInstallService()}
                  >
                    {serviceOpPending === "install"
                      ? t("settings.installingServiceBtn")
                      : t("settings.reinstallServiceBtn")}
                  </Button>
                  <Button
                    size="sm"
                    disabled={serviceOpPending !== null}
                    onClick={() => void onUninstallService()}
                  >
                    {serviceOpPending === "uninstall"
                      ? t("settings.uninstallingServiceBtn")
                      : t("settings.uninstallServiceBtn")}
                  </Button>
                </>
              ) : isWindowsServiceInstalled ? (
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
              variant="warn"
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
          id={settingRowId("mihomo-enable")}
          highlighted={highlightedTarget === "mihomo-enable"}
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
                  disabled={userUnavailable || mihomoPending}
                  onClick={() => void onReloadMihomo()}
                >
                  <RefreshIcon />
                  <span>{t("settings.mihomoReloadBtn")}</span>
                </Button>
              )}
              <ToggleSwitch
                checked={Boolean(status?.mihomo?.enabled)}
                disabled={adminControlDisabled || !status || mihomoPending}
                uacLocked={uacLock}
                onUacElevate={onRelaunchAsAdmin}
                title={adminTip}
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
            <SegmentedControl<MihomoMode>
              ariaLabel={t("settings.mihomoModeAria")}
              disabled={userUnavailable || !status || mihomoPending}
              value={status?.mihomo?.config.mode ?? "rule"}
              onChange={(mode) => void onSetMihomoMode(mode)}
              options={[
                { value: "rule", label: t("mihomo.modeRuleShort") },
                { value: "global", label: t("mihomo.modeGlobalShort") },
                { value: "direct", label: t("mihomo.modeDirectShort") },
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
              disabled={userUnavailable || mihomoPending}
              onClick={() => void handleImportMihomoYaml()}
            >
              <span>{t("settings.mihomoImportYamlBtn")}</span>
            </Button>
          }
        />
        <SettingRow
          icon={<CpuIcon />}
          iconTone={
            activeCoreMissing || bundledSourceMissing || coreRecoveryPending
              ? "warn"
              : "info"
          }
          title={
            <>
              <span>{t("settings.mihomoBinaryTitle")}</span>
              {coreVersionLabel && (
                <Badge tone="info" mono>
                  {coreVersionLabel}
                </Badge>
              )}
              {status?.mihomo && (
                <Badge
                  tone={
                    coreSource === "custom"
                      ? "accent"
                      : coreSource === "managed"
                        ? managedCore?.channel === "alpha"
                          ? "warn"
                          : "info"
                        : "neutral"
                  }
                >
                  {t(
                    coreSource === "custom"
                      ? "mihomoCore.sourceCustom"
                      : coreSource === "managed"
                        ? managedCore?.channel === "alpha"
                          ? "mihomoCore.sourceManagedAlpha"
                          : "mihomoCore.sourceManagedStable"
                        : "mihomoCore.sourceBundled",
                  )}
                </Badge>
              )}
              {renamedBundledName && (
                <Badge tone="accent" mono>
                  {renamedBundledName}
                </Badge>
              )}
            </>
          }
          description={
            <>
              <span className="mono selectable">
                {status?.user_scoped ||
                (isElevated === false && !status?.mihomo?.binary_path)
                  ? status?.mihomo?.has_custom_binary
                    ? t("settings.mihomoBinaryCustomMasked")
                    : renamedBundledName
                      ? t("settings.mihomoBinaryRenamedMasked")
                      : t("settings.mihomoBinaryBundledMasked")
                  : status?.mihomo?.config.custom_binary_path
                    ? t("settings.mihomoBinaryCustom", {
                        path: status.mihomo.config.custom_binary_path,
                      })
                    : renamedBundledName
                      ? t("settings.mihomoBinaryRenamed", {
                          path: status?.mihomo?.binary_path ?? "-",
                        })
                      : t("settings.mihomoBinaryBundled", {
                          path: status?.mihomo?.binary_path ?? "-",
                        })}
              </span>
              {(activeCoreMissing || bundledSourceMissing) && (
                <div className="setting-hint-warn">
                  {managedWorkingWithoutBundledSource
                    ? t("mihomoCore.managedWorkingWithoutBundledHint")
                    : renamedCopyWorkingWithoutSource
                      ? t("settings.mihomoBundledSourceMissingHint")
                      : t("settings.mihomoMissingUpgradeHint")}
                </div>
              )}
              {coreRecoveryPending && (
                <div className="setting-hint-warn">
                  {t("mihomoCore.recoveryPendingSettingsHint")}
                </div>
              )}
            </>
          }
          control={
            <>
              {showRepairButton && (
                <Button
                  variant={activeCoreMissing ? "primary" : "default"}
                  size="sm"
                  disabled={adminControlDisabled || mihomoPending || updateRunning}
                  uacLocked={uacLock}
                  onUacElevate={onRelaunchAsAdmin}
                  title={adminTip}
                  onClick={() => void handleRepairBundledMihomo()}
                >
                  <DownloadIcon />
                  <span>{t("settings.mihomoRepairBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                disabled={userUnavailable || !status || mihomoPending}
                onClick={() => setShowCoreUpdateModal(true)}
              >
                <DownloadIcon />
                <span>{t("mihomoCore.openModalBtn")}</span>
              </Button>
              {!isUsingCustomBinary && supportsBundledRename && (
                <Button
                  size="sm"
                  disabled={adminControlDisabled || !status || mihomoPending}
                  uacLocked={uacLock}
                  onUacElevate={onRelaunchAsAdmin}
                  title={adminTip}
                  onClick={handleOpenRenameModal}
                >
                  <EditIcon />
                  <span>{t("settings.mihomoRenameBtn")}</span>
                </Button>
              )}
              {status?.mihomo?.config.custom_binary_path && (
                <Button
                  size="sm"
                  disabled={adminControlDisabled || mihomoPending}
                  uacLocked={uacLock}
                  onUacElevate={onRelaunchAsAdmin}
                  title={adminTip}
                  onClick={() =>
                    void onSaveMihomoPatch({ custom_binary_path: null })
                  }
                >
                  <span>{t("settings.mihomoResetBinaryBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                disabled={adminControlDisabled || mihomoPending}
                uacLocked={uacLock}
                onUacElevate={onRelaunchAsAdmin}
                title={adminTip}
                onClick={() => void handlePickCustomMihomoBinary()}
              >
                <span>{t("settings.mihomoPickBinaryBtn")}</span>
              </Button>
            </>
          }
        />
        {(() => {
          const mixedEnabled = Boolean(status?.mihomo?.config.mixed_port_enabled);
          const mixedAllowLan = Boolean(status?.mihomo?.config.mixed_allow_lan);
          const mixedPort = status?.mihomo?.config.mixed_port ?? 7897;
          const mixedCoreRunning = Boolean(!userUnavailable && status?.mihomo?.running);
          const mixedLanGuardActive = Boolean(
            mixedCoreRunning && status?.mihomo?.lan_guard_active,
          );
          const mixedLanGuardReason = status?.mihomo?.lan_guard_reason ?? null;
          const mixedLanGuardReasonText = mixedLanGuardReason
            ? t(
                mixedLanGuardReason === "public_network"
                  ? "automation.lanGuardReasonShortPublic"
                  : mixedLanGuardReason === "category_unavailable"
                    ? "automation.lanGuardReasonShortUnavailable"
                    : mixedLanGuardReason === "untrusted_network"
                      ? "automation.lanGuardReasonShortUntrusted"
                      : "automation.lanGuardReasonShortInitializing",
              )
            : t("automation.lanGuardReasonShortInitializing");
          const mixedRuntimeActivePort =
            mixedCoreRunning && (status?.mihomo?.mixed_port ?? 0) > 0
              ? (status?.mihomo?.mixed_port ?? null)
              : null;
          const mixedRuntimeListening = mixedRuntimeActivePort !== null;
          const mixedRuntimeAddr = mixedRuntimeListening
            ? status?.mihomo?.mixed_listen_addr?.trim() ||
              `${mixedAllowLan && !mixedLanGuardActive ? "0.0.0.0" : "127.0.0.1"}:${mixedRuntimeActivePort}`
            : null;
          const mixedRuntimeIsLan = Boolean(
            mixedRuntimeAddr?.startsWith("0.0.0.0:"),
          );
          const expectedMixedAddr = mixedEnabled
            ? `${mixedAllowLan && !mixedLanGuardActive ? "0.0.0.0" : "127.0.0.1"}:${mixedPort}`
            : null;
          const mixedClampedByGuard = Boolean(
            mixedAllowLan && mixedLanGuardActive && !mixedRuntimeIsLan,
          );
          const mixedSyncing = Boolean(
            mixedRuntimeListening &&
              (!mixedEnabled || mixedRuntimeAddr !== expectedMixedAddr),
          );
          const mixedStaleLanExposure = Boolean(
            mixedSyncing &&
              mixedRuntimeIsLan &&
              (!mixedEnabled || !mixedAllowLan || mixedLanGuardActive),
          );
          const mixedFwWarn = Boolean(
            mixedCoreRunning &&
              mixedEnabled &&
              mixedAllowLan &&
              !mixedLanGuardActive &&
              !mixedSyncing &&
              mixedRuntimeListening &&
              status?.mihomo?.mixed_firewall_rule_synced === false,
          );
          const mixedPortLocked = mixedAllowLan && controlUnavailable;
          const mixedToggleLocked = mixedAllowLan && !mixedEnabled && controlUnavailable;
          return (
            <>
              <SettingRow
                icon={<GlobeIcon />}
                iconTone={
                  mixedStaleLanExposure
                    ? "danger"
                    : mixedSyncing
                      ? "warn"
                      : mixedEnabled
                        ? "accent"
                        : "neutral"
                }
                title={
                  <span className="rules-other-row-title">
                    <span>{t("settings.mihomoMixedTitle")}</span>
                    {(mixedAllowLan || mixedRuntimeIsLan) && (
                      <Badge tone={mixedStaleLanExposure ? "danger" : "warn"}>
                        {t("settings.mihomoMixedLanBadge")}
                      </Badge>
                    )}
                  </span>
                }
                description={
                  <>
                    <div>{t("settings.mihomoMixedDesc")}</div>
                    {mixedSyncing && mixedRuntimeAddr && (
                      <div className="setting-hint-warn">
                        {t(
                          mixedStaleLanExposure
                            ? "rules.mixedDriftLanWarn"
                            : "rules.mixedDriftGenericWarn",
                          { addr: mixedRuntimeAddr },
                        )}
                      </div>
                    )}
                  </>
                }
                control={
                  <div className="mihomo-mixed-controls">
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      className="input is-sm mono mihomo-port-input"
                      disabled={userUnavailable || mihomoPending || mixedPortLocked}
                      title={
                        adminLocked && mixedPortLocked
                          ? t("settings.mihomoMixedPortLanAdminTip")
                          : undefined
                      }
                      value={mihomoMixedPortInput}
                      onChange={(e) => {
                        mihomoPortDirtyRef.current = true;
                        setMihomoMixedPortInput(e.target.value);
                      }}
                    />
                    <Button
                      size="sm"
                      disabled={
                        userUnavailable ||
                        mihomoPending ||
                        (mixedPortLocked && !(uacLock && !relaunchingAdmin))
                      }
                      uacLocked={uacLock && mixedPortLocked}
                      onUacElevate={onRelaunchAsAdmin}
                      title={
                        adminLocked && mixedPortLocked
                          ? t("settings.mihomoMixedPortLanAdminTip")
                          : undefined
                      }
                      onClick={() => void handleApplyMihomoMixedPort()}
                    >
                      <span>{t("settings.mihomoMixedSaveBtn")}</span>
                    </Button>
                    <Button
                      size="sm"
                      onClick={onGoInbounds}
                    >
                      <span>{t("settings.mihomoManageInboundsBtn")}</span>
                    </Button>
                    <ToggleSwitch
                      checked={mixedEnabled}
                      disabled={
                        userUnavailable ||
                        !status ||
                        mihomoPending ||
                        (mixedToggleLocked && !(uacLock && !relaunchingAdmin))
                      }
                      uacLocked={uacLock && mixedToggleLocked}
                      onUacElevate={onRelaunchAsAdmin}
                      title={
                        adminLocked && mixedToggleLocked
                          ? t("settings.mihomoMixedPortLanAdminTip")
                          : undefined
                      }
                      onChange={(next) => {
                        if (!next) {
                          mihomoPortDirtyRef.current = false;
                          void onSaveMihomoPatch({ mixed_port_enabled: false });
                          return;
                        }
                        if (mixedAllowLan) {
                          void onSaveMihomoPatch({ mixed_port_enabled: true });
                          return;
                        }
                        const parsed = Number(mihomoMixedPortInput.trim());
                        const port =
                          Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535
                            ? parsed
                            : 7897;
                        mihomoPortDirtyRef.current = false;
                        void onSaveMihomoPatch({
                          mixed_port_enabled: true,
                          mixed_port: port,
                        });
                      }}
                      ariaLabel={t("settings.mihomoMixedAria")}
                    />
                  </div>
                }
              />
              <SettingRow
                icon={<ServerIcon />}
                iconTone={
                  mixedStaleLanExposure
                    ? "danger"
                    : mixedAllowLan
                      ? "warn"
                      : "neutral"
                }
                title={
                  <span className="rules-other-row-title">
                    <span>{t("settings.mihomoMixedAllowLanTitle")}</span>
                    {mixedStaleLanExposure && mixedRuntimeAddr ? (
                      <Badge tone="danger" mono>
                        {mixedRuntimeAddr}
                      </Badge>
                    ) : mixedClampedByGuard ? (
                      <>
                        <Badge tone="neutral" mono>
                          {mixedRuntimeAddr ?? `127.0.0.1:${mixedPort}`}
                        </Badge>
                        <Badge tone="warn" title={mixedLanGuardReasonText}>
                          {t("automation.lanGuardActiveBadge")}
                        </Badge>
                      </>
                    ) : mixedAllowLan ? (
                      <Badge tone="neutral" mono>
                        0.0.0.0:{mixedPort}
                      </Badge>
                    ) : null}
                  </span>
                }
                description={
                  <>
                    <div>{t("settings.mihomoMixedAllowLanDesc")}</div>
                    {mixedClampedByGuard && (
                      <div className="setting-hint-warn">
                        {t("automation.lanGuardClampedHint", {
                          reason: mixedLanGuardReasonText,
                        })}
                      </div>
                    )}
                    {mixedSyncing && mixedRuntimeAddr && (
                      <div className="setting-hint-warn">
                        {t(
                          mixedStaleLanExposure
                            ? "rules.mixedDriftLanWarn"
                            : "rules.mixedDriftGenericWarn",
                          { addr: mixedRuntimeAddr },
                        )}
                      </div>
                    )}
                    {mixedFwWarn && (
                      <div className="setting-hint-warn">
                        {t("settings.mihomoMixedFwWarn")}
                      </div>
                    )}
                    {mixedFwWarn && status?.mihomo?.mixed_firewall_error && (
                      <div className="setting-hint-muted">
                        {status.mihomo.mixed_firewall_error}
                      </div>
                    )}
                  </>
                }
                control={
                  <ToggleSwitch
                    checked={mixedAllowLan}
                    disabled={adminControlDisabled || !status || mihomoPending}
                    uacLocked={uacLock}
                    onUacElevate={onRelaunchAsAdmin}
                    title={adminTip}
                    onChange={(next) =>
                      void onSaveMihomoPatch({ mixed_allow_lan: next })
                    }
                    ariaLabel={t("settings.mihomoMixedAllowLanAria")}
                  />
                }
              />
            </>
          );
        })()}
        <SettingRow
          icon={<ZapIcon />}
          iconTone={
            (status?.mihomo?.config.unified_delay ?? true) ? "accent" : "neutral"
          }
          title={t("settings.mihomoUnifiedDelayTitle")}
          description={t("settings.mihomoUnifiedDelayDesc")}
          control={
            <ToggleSwitch
              checked={Boolean(status?.mihomo?.config.unified_delay ?? true)}
              disabled={userUnavailable || !status || mihomoPending}
              onChange={(next) =>
                void onSaveMihomoPatch({ unified_delay: next })
              }
              ariaLabel={t("settings.mihomoUnifiedDelayAria")}
            />
          }
        />
        <SettingRow
          icon={<GlobeIcon />}
          iconTone="neutral"
          title={t("settings.mihomoDelayTestUrlTitle")}
          description={t("settings.mihomoDelayTestUrlDesc")}
          control={
            <div className="mihomo-delay-url-controls">
              <CustomSelect<DelayTestUrlMode>
                ariaLabel={t("settings.mihomoDelayTestUrlAria")}
                disabled={userUnavailable || !status || mihomoPending}
                value={delayTestUrlMode}
                onChange={(mode) => void handleSelectDelayTestUrlMode(mode)}
                options={[
                  {
                    value: "gstatic",
                    label: t("settings.mihomoDelayTestUrlPresetGstatic"),
                  },
                  {
                    value: "cloudflare",
                    label: t("settings.mihomoDelayTestUrlPresetCloudflare"),
                  },
                  {
                    value: "custom",
                    label: t("settings.mihomoDelayTestUrlPresetCustom"),
                  },
                ]}
              />
              {delayTestUrlMode === "custom" && (
                <div className="mihomo-delay-url-custom-row">
                  <input
                    type="text"
                    className="input is-sm mono mihomo-delay-url-input"
                    disabled={userUnavailable || !status || mihomoPending}
                    placeholder={DELAY_TEST_PRESET_CLOUDFLARE}
                    value={delayTestUrlInput}
                    onChange={(e) => {
                      delayTestUrlDirtyRef.current = true;
                      setDelayTestUrlInput(e.target.value);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void handleApplyDelayTestUrl();
                      }
                    }}
                  />
                  <Button
                    size="sm"
                    disabled={userUnavailable || !status || mihomoPending}
                    onClick={() => void handleApplyDelayTestUrl()}
                  >
                    <span>{t("settings.mihomoDelayTestSaveBtn")}</span>
                  </Button>
                </div>
              )}
            </div>
          }
        />
        <SettingRow
          icon={<ZapIcon />}
          iconTone="neutral"
          title={t("settings.mihomoDelayTestTimeoutTitle")}
          description={t("settings.mihomoDelayTestTimeoutDesc")}
          control={
            <div className="mihomo-delay-timeout-input-row">
              <input
                type="number"
                min={500}
                max={15000}
                step={500}
                className="input is-sm mono mihomo-delay-timeout-input"
                disabled={userUnavailable || !status || mihomoPending}
                value={delayTestTimeoutInput}
                onChange={(e) => {
                  delayTestTimeoutDirtyRef.current = true;
                  setDelayTestTimeoutInput(e.target.value);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void handleApplyDelayTestTimeout();
                  }
                }}
              />
              <span className="mihomo-delay-unit mono">ms</span>
              <Button
                size="sm"
                disabled={userUnavailable || !status || mihomoPending}
                onClick={() => void handleApplyDelayTestTimeout()}
              >
                <span>{t("settings.mihomoDelayTestSaveBtn")}</span>
              </Button>
            </div>
          }
        />
        <SettingRow
          id={settingRowId("mihomo-log-level")}
          highlighted={highlightedTarget === "mihomo-log-level"}
          icon={<TerminalIcon />}
          iconTone="neutral"
          title={t("settings.mihomoLogLevelTitle")}
          description={t("settings.mihomoLogLevelDesc")}
          control={
            <CustomSelect<MihomoLogLevel>
              ariaLabel={t("settings.mihomoLogLevelAria")}
              disabled={adminControlDisabled || mihomoPending}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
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
        {(status?.mihomo?.config.dns?.scope ?? "off") === "controlled_apps" && (
          <div
            className="hint-line setting-hint-warn"
            style={{ padding: "8px 16px 0" }}
          >
            <AlertIcon width={14} height={14} />
            <span>{t("settings.dnsControlledScopeWarn")}</span>
          </div>
        )}
        {(status?.mihomo?.config.dns?.scope ?? "off") !== "off" &&
          geoAssets.length > 0 &&
          !geoAssets.some((a) => a.name === "geosite.dat" && a.exists) && (
            <div className="hint-line" style={{ padding: "8px 16px 0" }}>
              <InfoIcon width={14} height={14} />
              <span>{t("settings.dnsMissingGeositeHint")}</span>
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
          id={settingRowId("dns-scope")}
          highlighted={highlightedTarget === "dns-scope"}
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
              disabled={adminControlDisabled || !status || mihomoPending}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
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
              disabled={adminControlDisabled || !status || mihomoPending}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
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
              disabled={adminControlDisabled || !status || mihomoPending}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onChange={(next) => void saveDnsConfigPatch({ block_dot_853: next })}
              ariaLabel={t("settings.dnsBlockDotAria")}
            />
          }
        />
        {(status?.mihomo?.config.dns?.scope ?? "off") === "system_transparent" && (
          <SettingRow
            icon={<ShieldIcon />}
            iconTone={
              (status?.mihomo?.config.dns?.fail_closed ?? false) ? "warn" : "neutral"
            }
            title={t("settings.dnsFailClosedTitle")}
            description={t("settings.dnsFailClosedDesc")}
            control={
              <ToggleSwitch
                checked={Boolean(status?.mihomo?.config.dns?.fail_closed ?? false)}
                disabled={adminControlDisabled || !status || mihomoPending}
                uacLocked={uacLock}
                onUacElevate={onRelaunchAsAdmin}
                title={adminTip}
                onChange={(next) => void saveDnsConfigPatch({ fail_closed: next })}
                ariaLabel={t("settings.dnsFailClosedAria")}
              />
            }
          />
        )}
        <SettingRow
          icon={<GlobeIcon />}
          iconTone={
            (status?.mihomo?.config.dns?.sync_windows_nrpt ?? false)
              ? "accent"
              : "neutral"
          }
          title={t("settings.dnsSyncNrptTitle")}
          description={t("settings.dnsSyncNrptDesc")}
          control={
            <ToggleSwitch
              checked={Boolean(status?.mihomo?.config.dns?.sync_windows_nrpt ?? false)}
              disabled={adminControlDisabled || !status || mihomoPending}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onChange={(next) => void saveDnsConfigPatch({ sync_windows_nrpt: next })}
              ariaLabel={t("settings.dnsSyncNrptAria")}
            />
          }
        />
        {Boolean(status?.mihomo?.config.dns?.sync_windows_nrpt) &&
          !controlUnavailable && (
            <div className="dns-nrpt-preview">
              {(status?.mihomo?.config.dns?.scope ?? "off") === "off" ||
              !status?.mihomo?.config.enabled ? (
                <span className="dns-nrpt-preview-empty">
                  {t("settings.dnsSyncNrptInactiveHint")}
                </span>
              ) : (status?.mihomo?.nrpt_synced_policies?.length ?? 0) === 0 ? (
                <span className="dns-nrpt-preview-empty">
                  {t("settings.dnsSyncNrptEmptyHint")}
                </span>
              ) : (
                <>
                  <div className="dns-nrpt-preview-header">
                    {t("settings.dnsSyncNrptPreviewTitle", {
                      count: String(status?.mihomo?.nrpt_synced_policies?.length ?? 0),
                    })}
                  </div>
                  <div className="dns-nrpt-preview-list mono">
                    {(status?.mihomo?.nrpt_synced_policies ?? []).map((entry) => (
                      <div key={entry.pattern} className="dns-nrpt-preview-item">
                        {entry.pattern} = {entry.servers.join(", ")}
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}
        <SettingRow
          icon={<RefreshIcon />}
          iconTone="neutral"
          title={t("settings.dnsFlushTitle")}
          description={t("settings.dnsFlushDesc")}
          control={
            <Button
              size="sm"
              disabled={userUnavailable || dnsFlushPending}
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
              disabled={adminControlDisabled || !status}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={() => {
                const d = currentDnsConfig();
                if (!showDnsAdvanced) {
                  setDnsDefaultNsInput(d.default_nameservers.join("\n"));
                  setDnsNsInput(d.nameservers.join("\n"));
                  setDnsFallbackInput(d.fallback.join("\n"));
                  setDnsFakeIpFilterInput(d.fake_ip_filter.join("\n"));
                  setDnsNameserverPolicyInput(
                    formatDnsNameserverPolicyInput(d.nameserver_policy),
                  );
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
                  disabled={controlUnavailable || mihomoPending}
                  onChange={(e) => setDnsDefaultNsInput(e.target.value)}
                />
              </label>
              <label className="dns-advanced-field">
                <span className="dns-advanced-label">{t("settings.dnsNsLabel")}</span>
                <textarea
                  className="input mono dns-advanced-textarea"
                  value={dnsNsInput}
                  disabled={controlUnavailable || mihomoPending}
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
                  disabled={controlUnavailable || mihomoPending}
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
                  disabled={controlUnavailable || mihomoPending}
                  onChange={(e) => setDnsFakeIpFilterInput(e.target.value)}
                />
              </label>
              <label className="dns-advanced-field dns-advanced-field-wide">
                <span className="dns-advanced-label">
                  {t("settings.dnsNameserverPolicyLabel")}
                </span>
                <textarea
                  className="input mono dns-advanced-textarea"
                  value={dnsNameserverPolicyInput}
                  placeholder={"+.corp.example.com = 10.0.0.53\n+.ts.net = 100.100.100.100"}
                  disabled={controlUnavailable || mihomoPending}
                  onChange={(e) => setDnsNameserverPolicyInput(e.target.value)}
                />
                <span className="dns-advanced-hint">
                  {t("settings.dnsNameserverPolicyHint")}
                </span>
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
                disabled={adminControlDisabled || mihomoPending}
                uacLocked={uacLock}
                onUacElevate={onRelaunchAsAdmin}
                title={adminTip}
                onClick={() => void handleSaveDnsLists()}
              >
                {t("settings.dnsSaveUpstreamsBtn")}
              </Button>
            </div>
            <div className="hint-line" style={{ marginTop: 8 }}>
              <InfoIcon width={14} height={14} />
              <span>{t("settings.dnsDohNote")}</span>
            </div>
          </div>
        )}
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
              disabled={userUnavailable || Boolean(updatingGeoName)}
              onChange={setGeoUseProxy}
              ariaLabel={t("settings.geoUseProxyTitle")}
            />
          }
        />
        <div className="geo-assets-grid">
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
            const metaText = dateLabel ? `${sizeLabel} · ${dateLabel}` : sizeLabel;
            const busy = updatingGeoName === asset.name;
            return (
              <div key={asset.name} className="geo-asset-cell">
                <div className="geo-asset-head">
                  <div className="geo-asset-name-wrap">
                    <span className={`geo-asset-icon ${asset.exists ? "is-ready" : ""}`}>
                      <FileIcon width={14} height={14} />
                    </span>
                    <span className="geo-asset-name mono" title={asset.name}>
                      {asset.name}
                    </span>
                  </div>
                  <Button
                    size="sm"
                    disabled={userUnavailable || Boolean(updatingGeoName)}
                    onClick={() => void handleUpdateGeoAsset(asset.name)}
                  >
                    <DownloadIcon width={13} height={13} />
                    <span>
                      {busy
                        ? t("settings.geoUpdatingBtn")
                        : asset.exists
                          ? t("settings.geoUpdateBtn")
                          : t("settings.geoDownloadBtn")}
                    </span>
                  </Button>
                </div>
                <div className="geo-asset-meta" title={metaText}>
                  {metaText}
                </div>
              </div>
            );
          })}
        </div>
      </SettingGroup>

      <SettingGroup title={t("settings.diagGroup")}>
        <SettingRow
          icon={<CheckCircleIcon />}
          iconTone={status?.windivert_loaded ? "accent" : "warn"}
          title={t("settings.windivertTitle")}
          description={
            status?.windivert_error ? (() => {
              const wdHintKey = getWinDivertErrorHintKey(status.windivert_error);
              return (
                <div className="banner-desc-stack">
                  {wdHintKey && <span>{t(wdHintKey)}</span>}
                  <span className="mono banner-desc-raw selectable">
                    {status.windivert_error}
                  </span>
                </div>
              );
            })() : (
              t("settings.windivertDesc")
            )
          }
          control={
            <>
              <Badge tone={status?.windivert_loaded ? "accent" : "warn"}>
                {status
                  ? status.windivert_loaded
                    ? t("sidebar.driverLoaded")
                    : t("sidebar.driverUnloaded")
                  : t("common.unknown")}
              </Badge>
              {status && !status.windivert_loaded && (
                <Button
                  size="sm"
                  disabled={adminControlDisabled || windivertReloadPending}
                  uacLocked={uacLock}
                  onUacElevate={onRelaunchAsAdmin}
                  title={adminTip}
                  onClick={onReloadWinDivert}
                >
                  <RefreshIcon />
                  <span>
                    {windivertReloadPending
                      ? t("banner.windivertRetryingBtn")
                      : t("banner.windivertRetryBtn")}
                  </span>
                </Button>
              )}
            </>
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
      </SettingGroup>

      <SettingGroup title={t("settings.backupGroup")}>
        <SettingRow
          icon={<UploadIcon />}
          iconTone="accent"
          title={t("settings.backupExportTitle")}
          description={t("settings.backupExportDesc")}
          control={
            <Button
              size="sm"
              disabled={serviceOffline}
              onClick={handleOpenExportModal}
            >
              <UploadIcon />
              <span>{t("settings.backupExportBtn")}</span>
            </Button>
          }
        />
        <SettingRow
          icon={<DownloadIcon />}
          iconTone="info"
          title={t("settings.backupImportTitle")}
          description={t("settings.backupImportDesc")}
          control={
            <Button
              size="sm"
              disabled={adminControlDisabled || backupPicking}
              uacLocked={uacLock}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={() => void handlePickImportFile()}
            >
              <DownloadIcon />
              <span>
                {backupPicking
                  ? t("settings.backupPickingBtn")
                  : t("settings.backupImportBtn")}
              </span>
            </Button>
          }
        />
        {backupNotice && (
          <div className="backup-notice">
            <span className="backup-notice-icon">
              <CheckCircleIcon />
            </span>
            <div className="backup-notice-body">
              <span className="selectable">{backupNotice.primary}</span>
              {backupNotice.secondary && (
                <span className="muted mono selectable">{backupNotice.secondary}</span>
              )}
            </div>
          </div>
        )}
      </SettingGroup>

      <SettingGroup title={t("settings.versionGroup")}>
        <SettingRow
          icon={<InfoIcon />}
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
              {updateInfo?.has_update ? (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={updateChecking || updateRunning}
                  onClick={onOpenUpdateModal}
                >
                  <DownloadIcon />
                  <span>{t("settings.versionUpdateBtn")}</span>
                </Button>
              ) : (
                canShowCurrentChangelogButton(updateInfo) && (
                  <Button
                    size="sm"
                    disabled={updateChecking || updateRunning}
                    onClick={onOpenUpdateModal}
                  >
                    <FileIcon />
                    <span>{t("settings.versionChangelogBtn")}</span>
                  </Button>
                )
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
        <SettingRow
          icon={<GlobeIcon />}
          iconTone={updateUseProxy ? "accent" : "neutral"}
          title={t("settings.updateUseProxyTitle")}
          description={t("settings.updateUseProxyDesc")}
          control={
            <ToggleSwitch
              checked={updateUseProxy}
              disabled={updateChecking || updateRunning}
              onChange={onToggleUpdateUseProxy}
              ariaLabel={t("settings.updateUseProxyAria")}
            />
          }
        />
        {cliStatus && !cliStatus.cli_exists && (
          <SettingRow
            icon={<TerminalIcon />}
            iconTone="warn"
            title={t("settings.cliRepairTitle")}
            description={t("settings.cliRepairDesc")}
            control={
              <Button
                variant="primary"
                size="sm"
                disabled={cliRepairPending || updateRunning || updateChecking}
                onClick={() => void handleRepairCliLauncher()}
              >
                <DownloadIcon />
                <span>
                  {cliRepairPending
                    ? t("settings.cliRepairRunning")
                    : t("settings.cliRepairBtn")}
                </span>
              </Button>
            }
          />
        )}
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

      <Modal
        open={showExportModal}
        onClose={closeExportModal}
        preventClose={exportPending}
        size="md"
        ariaLabel={t("settings.backupExportModalTitle")}
        headerLead={
          <div className="row-icon tone-accent">
            <UploadIcon />
          </div>
        }
        title={t("settings.backupExportModalTitle")}
        bodyClassName="modal-body"
        footer={
          <>
            <Button disabled={exportPending} onClick={closeExportModal}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="primary"
              disabled={exportPending}
              onClick={() => void handleSubmitExport()}
            >
              {exportPending
                ? t("settings.backupExportingBtn")
                : t("settings.backupExportSubmitBtn")}
            </Button>
          </>
        }
      >
        <div className="field">
          <label>{t("settings.backupModeLabel")}</label>
          <SegmentedControl<"encrypted" | "plaintext">
            value={exportMode}
            disabled={exportPending}
            ariaLabel={t("settings.backupModeLabel")}
            onChange={(next) => {
              setExportMode(next);
              setExportModalError(null);
            }}
            options={[
              { value: "encrypted", label: t("settings.backupModeEncrypted") },
              {
                value: "plaintext",
                label: t("settings.backupModePlaintext"),
                disabled: controlUnavailable,
                title: adminLocked
                  ? t("settings.backupPlaintextAdminOnlyHint")
                  : undefined,
              },
            ]}
          />
          {controlUnavailable && (
            <div className="setting-hint-muted">
              {t("settings.backupPlaintextAdminOnlyHint")}
            </div>
          )}
        </div>

        <div className="backup-callout">
          {exportMode === "encrypted"
            ? t("settings.backupEncryptedDesc")
            : t("settings.backupPlaintextDesc")}
        </div>

        {exportMode === "encrypted" && (
          <div className="backup-pass-fields">
            <div className="field">
              <label htmlFor="backup-export-pass">
                {t("settings.backupPassphraseLabel")}
              </label>
              <input
                id="backup-export-pass"
                className="input"
                type="password"
                value={exportPass}
                disabled={exportPending}
                placeholder={t("settings.backupPassphrasePlaceholder")}
                onChange={(e) => {
                  setExportPass(e.target.value);
                  setExportModalError(null);
                }}
              />
            </div>

            <div className="field">
              <label htmlFor="backup-export-pass-confirm">
                {t("settings.backupConfirmPassLabel")}
              </label>
              <input
                id="backup-export-pass-confirm"
                className="input"
                type="password"
                value={exportPassConfirm}
                disabled={exportPending}
                placeholder={t("settings.backupConfirmPassPlaceholder")}
                onChange={(e) => {
                  setExportPassConfirm(e.target.value);
                  setExportModalError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    void handleSubmitExport();
                  }
                }}
              />
            </div>
          </div>
        )}

        {exportModalError && (
          <div className="inline-hint danger selectable">{exportModalError}</div>
        )}
      </Modal>

      <Modal
        open={Boolean(pickedBackup)}
        onClose={closeImportModal}
        preventClose={decryptPending || importPending}
        size="md"
        ariaLabel={t("settings.backupImportModalTitle")}
        headerLead={
          <div className="row-icon tone-info">
            <DownloadIcon />
          </div>
        }
        title={t("settings.backupImportModalTitle")}
        subtitle={pickedBackup?.file_name}
        bodyClassName="modal-body"
        footer={
          pickedBackup &&
          (!pickedBackup.info.compatible ||
            (!pickedBackup.info.encrypted && !importPreview && !decryptPending)) ? (
            <Button autoFocus onClick={closeImportModal}>
              {t("common.cancel")}
            </Button>
          ) : pickedBackup && pickedBackup.info.encrypted && !importPreview ? (
            <>
              <Button disabled={decryptPending} onClick={closeImportModal}>
                {t("common.cancel")}
              </Button>
              <Button
                variant="primary"
                disabled={decryptPending || !decryptPass}
                onClick={() => void handleDecryptAndPreview()}
              >
                {decryptPending
                  ? t("settings.backupDecryptingBtn")
                  : t("settings.backupDecryptBtn")}
              </Button>
            </>
          ) : (
            <>
              <Button disabled={importPending} onClick={closeImportModal}>
                {t("common.cancel")}
              </Button>
              <Button
                variant="primary"
                disabled={importPending || !importPreview}
                onClick={() => void handleConfirmImport()}
              >
                {importPending
                  ? t("settings.backupRestoringBtn")
                  : t("settings.backupConfirmRestoreBtn")}
              </Button>
            </>
          )
        }
      >
        {pickedBackup && (
          <>
            <div className="backup-meta-grid">
              <div className="backup-meta-item">
                <span className="backup-meta-label">
                  {t("settings.backupMetaAppVer")}
                </span>
                <span className="backup-meta-val mono">
                  v{pickedBackup.info.app_version}
                </span>
              </div>
              <div className="backup-meta-item">
                <span className="backup-meta-label">
                  {t("settings.backupMetaSchema")}
                </span>
                <span className="backup-meta-val mono">
                  v{pickedBackup.info.schema_version}
                </span>
              </div>
              <div className="backup-meta-item">
                <span className="backup-meta-label">
                  {t("settings.backupMetaTime")}
                </span>
                <span className="backup-meta-val">
                  {formatBackupTimestamp(pickedBackup.info.exported_at_ms)}
                </span>
              </div>
              <div className="backup-meta-item">
                <span className="backup-meta-label">
                  {t("settings.backupMetaType")}
                </span>
                <Badge tone={pickedBackup.info.encrypted ? "accent" : "neutral"}>
                  {pickedBackup.info.encrypted
                    ? t("settings.backupTypeEncrypted")
                    : t("settings.backupTypePlaintext")}
                </Badge>
              </div>
            </div>

            {!pickedBackup.info.compatible ? (
              <Banner
                tone="danger"
                icon={<AlertIcon />}
                title={t("settings.backupIncompatibleTitle")}
                description={pickedBackup.info.incompatibility_reason}
              />
            ) : pickedBackup.info.encrypted && !importPreview ? (
              <div className="field">
                <label htmlFor="backup-decrypt-pass">
                  {t("settings.backupDecryptPassLabel")}
                </label>
                <input
                  id="backup-decrypt-pass"
                  className="input"
                  autoFocus
                  type="password"
                  value={decryptPass}
                  disabled={decryptPending}
                  placeholder={t("settings.backupDecryptPassPlaceholder")}
                  onChange={(e) => {
                    setDecryptPass(e.target.value);
                    setImportModalError(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && decryptPass) {
                      void handleDecryptAndPreview();
                    }
                  }}
                />
              </div>
            ) : !importPreview && decryptPending ? (
              <div className="backup-callout">
                {t("settings.backupDecryptingBtn")}
              </div>
            ) : importPreview ? (
              <>
                <div className="backup-summary-grid">
                  <div className="backup-summary-card">
                    <span className="backup-summary-label">
                      {t("settings.backupSummaryRules")}
                    </span>
                    <span className="backup-summary-value mono">
                      {importPreview.rules_count}
                    </span>
                  </div>
                  <div className="backup-summary-card">
                    <span className="backup-summary-label">
                      {t("settings.backupSummaryProxies")}
                    </span>
                    <span className="backup-summary-value mono">
                      {importPreview.custom_proxies_count}
                    </span>
                  </div>
                  <div className="backup-summary-card">
                    <span className="backup-summary-label">
                      {t("settings.backupSummaryCustomRules")}
                    </span>
                    <span className="backup-summary-value mono">
                      {importPreview.custom_rules_count}
                    </span>
                  </div>
                  <div className="backup-summary-card">
                    <span className="backup-summary-label">
                      {t("settings.backupSummaryProfiles")}
                    </span>
                    <span className="backup-summary-value">
                      {importPreview.includes_profiles
                        ? importPreview.profiles_count
                        : t("settings.backupSummaryProfilesKept")}
                    </span>
                  </div>
                  <div className="backup-summary-card">
                    <span className="backup-summary-label">
                      {t("settings.backupSummaryCore")}
                    </span>
                    <span className="backup-summary-value">
                      {(importPreview.mihomo_enabled
                        ? t("settings.backupStateEnabled")
                        : t("settings.backupStateDisabled"))}{" "}
                      /{" "}
                      {importPreview.engine_enabled
                        ? t("settings.backupStateEnabled")
                        : t("settings.backupStateDisabled")}
                    </span>
                  </div>
                  <div className="backup-summary-card">
                    <span className="backup-summary-label">
                      {t("settings.backupSummaryDns")}
                    </span>
                    <span className="backup-summary-value">
                      {formatBackupDnsScope(importPreview.dns_scope)}
                    </span>
                  </div>
                </div>

                {importPreview.warnings.length > 0 && (
                  <div className="backup-warnings">
                    {importPreview.warnings.map((w, idx) => (
                      <div key={`${w.code}-${idx}`} className="inline-hint warn">
                        {w.message}
                      </div>
                    ))}
                  </div>
                )}

                {importPreview.unknown_fields.length > 0 && (
                  <div className="backup-detail-box">
                    <span className="backup-detail-title">
                      {t("settings.backupDetailsUnknownFields")}
                    </span>
                    <ul className="backup-detail-list mono">
                      {importPreview.unknown_fields.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {importPreview.skipped_items.length > 0 && (
                  <div className="backup-detail-box">
                    <span className="backup-detail-title">
                      {t("settings.backupDetailsSkippedItems")}
                    </span>
                    <ul className="backup-detail-list">
                      {importPreview.skipped_items.map((item, idx) => (
                        <li key={`${idx}-${item}`}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {importPreview.proxies_missing_passwords.length > 0 && (
                  <div className="backup-detail-box">
                    <span className="backup-detail-title">
                      {t("settings.backupDetailsMissingPass")}
                    </span>
                    <ul className="backup-detail-list">
                      {importPreview.proxies_missing_passwords.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {importPreview.missing_local_paths.length > 0 && (
                  <div className="backup-detail-box">
                    <span className="backup-detail-title">
                      {t("settings.backupDetailsMissingPaths")}
                    </span>
                    <ul className="backup-detail-list mono">
                      {importPreview.missing_local_paths.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="backup-callout">
                  {t("settings.backupRollbackNotice")}
                </div>
              </>
            ) : null}

            {importModalError && (
              <div className="inline-hint danger selectable">{importModalError}</div>
            )}
          </>
        )}
      </Modal>

      <Modal
        open={showRenameModal}
        onClose={closeRenameModal}
        preventClose={renamePending}
        size="sm"
        ariaLabel={t("settings.mihomoRenameModalTitle")}
        headerLead={
          <div className="row-icon tone-accent">
            <EditIcon />
          </div>
        }
        title={t("settings.mihomoRenameModalTitle")}
        bodyClassName="modal-body"
        footer={
          renamedBundledName ? (
            <div className="modal-footer-split">
              <Button
                disabled={renamePending}
                onClick={() => void handleSubmitBundledRename(null)}
              >
                {t("settings.mihomoRenameResetBtn")}
              </Button>
              <div className="modal-footer-actions">
                <Button disabled={renamePending} onClick={closeRenameModal}>
                  {t("common.cancel")}
                </Button>
                <Button
                  variant="primary"
                  disabled={renamePending || !renameValidation.ok}
                  onClick={() => void handleSubmitBundledRename()}
                >
                  {renamePending
                    ? t("settings.mihomoRenameSavingBtn")
                    : t("settings.mihomoRenameSaveBtn")}
                </Button>
              </div>
            </div>
          ) : (
            <>
              <Button disabled={renamePending} onClick={closeRenameModal}>
                {t("common.cancel")}
              </Button>
              <Button
                variant="primary"
                disabled={renamePending || !renameValidation.ok}
                onClick={() => void handleSubmitBundledRename()}
              >
                {renamePending
                  ? t("settings.mihomoRenameSavingBtn")
                  : t("settings.mihomoRenameSaveBtn")}
              </Button>
            </>
          )
        }
      >
        <div className="field">
          <label htmlFor="mihomo-bundled-rename-input">
            {t("settings.mihomoRenameInputLabel")}
          </label>
          <div className="input-suffix-group">
            <input
              id="mihomo-bundled-rename-input"
              className="input mono"
              autoFocus
              type="text"
              maxLength={64}
              value={renameInput}
              disabled={renamePending}
              placeholder={t("settings.mihomoRenameInputPlaceholder")}
              onChange={(e) => {
                setRenameInput(e.target.value);
                setRenameModalError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void handleSubmitBundledRename();
                }
              }}
            />
            <span className="input-suffix-addon mono">.exe</span>
          </div>
          {renameModalError ? (
            <div className="inline-hint danger selectable">{renameModalError}</div>
          ) : renameInput.trim() && !renameValidation.ok ? (
            <div className="inline-hint danger">{renameValidation.error}</div>
          ) : renameValidation.ok ? (
            <div className="setting-hint-muted mono">
              {renameValidation.isDefault
                ? t("settings.mihomoRenamePreviewDefault")
                : t("settings.mihomoRenamePreview", {
                    name: renameValidation.preview,
                  })}
            </div>
          ) : null}
        </div>

        <div className="backup-callout">
          {t("settings.mihomoRenameCallout")}
        </div>
      </Modal>

      <ThemeManagerModal
        open={showThemeManagerModal}
        onClose={() => setShowThemeManagerModal(false)}
        themePalette={themePalette}
        onSelectPalette={setThemePalette}
        customThemes={customThemes}
        customThemesLoadState={customThemesLoadState}
        onRefreshCustomThemes={onRefreshCustomThemes}
        onUpsertCustomTheme={onUpsertCustomTheme}
        onRemoveCustomTheme={onRemoveCustomTheme}
        t={t}
      />

      <MihomoCoreUpdateModal
        open={showCoreUpdateModal}
        onClose={() => setShowCoreUpdateModal(false)}
        status={status}
        locale={locale}
        controlUnavailable={controlUnavailable}
        serviceOffline={serviceOffline}
        isElevated={isElevated}
        relaunchingAdmin={relaunchingAdmin}
        mihomoPending={mihomoPending}
        updateRunning={updateRunning}
        onRelaunchAsAdmin={onRelaunchAsAdmin}
        onRefreshStatus={onRefreshStatus}
        onRepairBundledMihomo={handleRepairBundledMihomo}
        t={t}
      />
    </>
  );
}
