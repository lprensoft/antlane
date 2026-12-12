import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  customProxyMihomoName,
  parseCustomProxyMihomoName,
  type AppRule,
  type EngineStatus,
  type MatchMode,
  type MihomoProxiesSnapshot,
  type ProxyServerConfig,
  type RuleAction,
  type RunningProcessInfo,
  type WslProxyConfig,
} from "../types";
import {
  AlertIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  CpuIcon,
  DownloadIcon,
  FileIcon,
  FolderIcon,
  InfoIcon,
  PlusIcon,
  RefreshIcon,
  RouteIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  TrashIcon,
  ZapIcon,
} from "../components/Icons";
import { RuleAppIcon } from "../components/RuleAppIcon";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  Modal,
  PageHeader,
  SearchInput,
  SegmentedControl,
  SettingGroup,
  SettingRow,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

function extractPackageFamilyFromPath(rawPath: string): string | null {
  let norm = rawPath.trim().replace(/\//g, "\\").toLowerCase();
  if (norm.startsWith("\\\\?\\") || norm.startsWith("\\\\.\\")) {
    norm = norm.slice(4);
  }
  const match = /^[a-z]:\\(?:program files\\)?windowsapps\\([^\\]+)/.exec(norm);
  if (!match) return null;
  const folder = match[1] ?? "";
  const parts = folder.split("_");
  if (parts.length < 5) return null;
  const publisherId = parts[parts.length - 1];
  const arch = parts[parts.length - 3];
  const version = parts[parts.length - 4];
  const name = parts.slice(0, parts.length - 4).join("_");
  if (
    !name ||
    name.includes("..") ||
    !/^[a-z0-9.-]+$/.test(name) ||
    !/^[a-z0-9]{13}$/.test(publisherId) ||
    !["x86", "x64", "arm", "arm64", "neutral"].includes(arch) ||
    !version.includes(".") ||
    !/^[0-9.]+$/.test(version)
  ) {
    return null;
  }
  const candidate = `${name}_${publisherId}`;
  if (candidate.length < 15 || candidate.length > 80) {
    return null;
  }
  return candidate;
}

function parseLanTargetsText(raw: string): string[] {
  const expanded: string[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    let hostPart: string | null = null;
    let portPart: string | null = null;
    if (line.startsWith("[")) {
      const closeBracket = line.indexOf("]");
      if (closeBracket > 1 && line[closeBracket + 1] === ":") {
        hostPart = line.slice(0, closeBracket + 1).trim();
        portPart = line.slice(closeBracket + 2).trim();
      }
    } else {
      const colonIdx = line.indexOf(":");
      if (colonIdx > 0 && line.indexOf(":", colonIdx + 1) === -1) {
        hostPart = line.slice(0, colonIdx).trim();
        portPart = line.slice(colonIdx + 1).trim();
      }
    }
    if (hostPart && portPart && /[，,]/.test(portPart)) {
      const portTokens = portPart
        .split(/[，,]/)
        .map((p) => p.trim())
        .filter(Boolean);
      if (portTokens.length > 0) {
        for (const token of portTokens) {
          expanded.push(`${hostPart}:${token}`);
        }
        continue;
      }
    }
    expanded.push(line);
  }
  const seen = new Set<string>();
  const deduped: string[] = [];
  for (const entry of expanded) {
    const key = entry.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(entry);
    }
  }
  return deduped;
}

interface RulesPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  openNewRuleSignal: number;
  onConsumeOpenNewRule: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onOptimisticRulePatch: (rule: AppRule) => void;
  onRuleOpPendingChange: (ruleId: string, pending: boolean) => void;
  onScrollTop: () => void;
  onError: (msg: string | null) => void;
}

export function RulesPage({
  status,
  serviceOffline,
  adminUnavailable,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  mihomoProxiesSnap,
  openNewRuleSignal,
  onConsumeOpenNewRule,
  t,
  onRefreshStatus,
  onOptimisticRulePatch,
  onRuleOpPendingChange,
  onScrollTop,
  onError,
}: RulesPageProps) {
  const processReqSeqRef = useRef(0);
  const pendingRuleIdsRef = useRef<Set<string>>(new Set());
  const directBypassGroupRef = useRef<HTMLDivElement | null>(null);
  const wslGroupRef = useRef<HTMLDivElement | null>(null);
  const lanTargetsTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const directBypassHighlightTimerRef = useRef<number | null>(null);
  const ignoreStaleDirectBypassKeyRef = useRef<string | null>(null);

  const [showRuleForm, setShowRuleForm] = useState(false);
  const [ruleId, setRuleId] = useState<string>(() => crypto.randomUUID());
  const [editingRule, setEditingRule] = useState(false);
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleName, setRuleName] = useState("");
  const [matchMode, setMatchMode] = useState<MatchMode>("executable_path");
  const [pattern, setPattern] = useState("");
  const [actionType, setActionType] = useState<"proxy" | "direct" | "block">("proxy");
  const [ruleMihomoTarget, setRuleMihomoTarget] = useState("");
  const [includeChildren, setIncludeChildren] = useState(true);
  const [killSwitch, setKillSwitch] = useState(false);
  const [allowQuic, setAllowQuic] = useState(false);
  const [bypassTailscale, setBypassTailscale] = useState(false);
  const [bypassLanDirect, setBypassLanDirect] = useState(false);
  const [pendingRuleOps, setPendingRuleOps] = useState<Record<string, boolean>>({});
  const [sysUpdaterQuickPending, setSysUpdaterQuickPending] = useState(false);
  const [wslConfigOpen, setWslConfigOpen] = useState(false);
  const [wslSaving, setWslSaving] = useState(false);
  const [wslRefreshing, setWslRefreshing] = useState(false);
  const [wslCopied, setWslCopied] = useState(false);
  const [wslError, setWslError] = useState<string | null>(null);
  const [wslSavedNotice, setWslSavedNotice] = useState<string | null>(null);
  const [wslDraft, setWslDraft] = useState<WslProxyConfig | null>(null);
  const [wslPortInput, setWslPortInput] = useState("7898");

  // Shared Direct Bypass Policy state
  const [directBypassExpanded, setDirectBypassExpanded] = useState(false);
  const [directBypassHighlight, setDirectBypassHighlight] = useState(false);
  const [lanTargetsText, setLanTargetsText] = useState("");
  const [excludeDefaultGateway, setExcludeDefaultGateway] = useState(true);
  const [allowDuringKillSwitch, setAllowDuringKillSwitch] = useState(false);
  const [directBypassDirty, setDirectBypassDirty] = useState(false);
  const [directBypassSaving, setDirectBypassSaving] = useState(false);
  const [directBypassSavedNotice, setDirectBypassSavedNotice] = useState<string | null>(null);
  const [directBypassError, setDirectBypassError] = useState<string | null>(null);

  // Process picker modal state
  const [showProcessPicker, setShowProcessPicker] = useState(false);
  const [processList, setProcessList] = useState<RunningProcessInfo[]>([]);
  const [processPickerLoading, setProcessPickerLoading] = useState(false);
  const [processPickerError, setProcessPickerError] = useState<string | null>(null);
  const [processSearch, setProcessSearch] = useState("");

  const rules = status?.config.rules ?? [];
  const proxies = status?.config.proxies ?? [];
  const hasActiveProfile = Boolean(status?.mihomo?.has_profile);
  const ruleEditorOpen = showRuleForm || editingRule;
  const hasMsixRule = useMemo(
    () =>
      rules.some(
        (r) =>
          r.enabled &&
          (r.match_mode === "package_family" ||
            Boolean(extractPackageFamilyFromPath(r.pattern))),
      ),
    [rules],
  );
  const detectedPatternPackageFamily = useMemo(() => {
    if (matchMode !== "executable_path" && matchMode !== "directory_prefix") {
      return null;
    }
    return extractPackageFamilyFromPath(pattern);
  }, [matchMode, pattern]);

  const defaultWslConfig: WslProxyConfig = {
    enabled: false,
    mode: "auto",
    target_override: null,
    fallback_proxy_id: null,
    proxy_dns: true,
    bypass_lan: true,
    port_enabled: false,
    port: 7898,
  };
  const savedWslConfig = status?.config.wsl_proxy ?? defaultWslConfig;
  const wslStatus = status?.wsl_status;
  const wslConfig = wslConfigOpen ? (wslDraft ?? savedWslConfig) : savedWslConfig;
  const wslPortActive =
    wslConfig.port_enabled ||
    wslConfig.mode === "port" ||
    (wslConfig.mode === "auto" &&
      wslStatus?.detected_network_mode === "mirrored");
  const wslPortEditable =
    wslConfig.port_enabled ||
    wslConfig.mode === "port" ||
    wslConfig.mode === "auto";

  useEffect(() => {
    if (!wslConfigOpen) setWslDraft(savedWslConfig);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status?.config.wsl_proxy, wslConfigOpen]);

  const wslNetworkBadge =
    wslStatus?.detected_network_mode === "mirrored"
      ? t("rules.wslBadgeMirrored")
      : wslStatus?.detected_network_mode === "nat"
        ? t("rules.wslBadgeNat")
        : wslStatus?.detected_network_mode === "unknown"
          ? t("rules.wslBadgeUnknown")
          : t("rules.wslBadgeNotDetected");

  const wslEffectiveLabel = (() => {
    const port = wslStatus?.active_port ?? savedWslConfig.port;
    switch (wslStatus?.effective_mode) {
      case "transparent_nat":
        return wslStatus.transparent_active
          ? t("rules.wslStateTransparentNat")
          : t("rules.wslStateTransparentDegraded");
      case "port_only":
        return t("rules.wslStatePortOnly", { port });
      case "transparent_and_port":
        if (wslStatus.transparent_active) {
          return t("rules.wslStateTransparentAndPort", { port });
        }
        return wslStatus.active_port
          ? t("rules.wslStatePortOnly", { port })
          : t("rules.wslStateTransparentDegraded");
      case "waiting_for_wsl":
        return t("rules.wslStateWaiting");
      default:
        return t("rules.wslStateDisabled");
    }
  })();

  const wslEffectiveTone =
    wslStatus?.effective_mode === "transparent_nat"
      ? wslStatus.transparent_active
        ? "accent"
        : "warn"
      : wslStatus?.effective_mode === "transparent_and_port"
        ? wslStatus.transparent_active
          ? "accent"
          : wslStatus.active_port
            ? "info"
            : "warn"
        : wslStatus?.effective_mode === "port_only"
          ? "info"
          : "neutral";

  const wslAdapterIps = (wslStatus?.adapters ?? []).map((a) => a.host_ip);
  const wslAdapterCidrs = (wslStatus?.adapters ?? []).map((a) => a.subnet_cidr);
  const wslEnvIp =
    wslStatus?.detected_network_mode === "mirrored"
      ? "127.0.0.1"
      : (wslAdapterIps[0] ?? "127.0.0.1");
  const wslEnvPort = wslStatus?.active_port ?? savedWslConfig.port;
  const wslEnvSnippet = `export http_proxy=http://${wslEnvIp}:${wslEnvPort} https_proxy=http://${wslEnvIp}:${wslEnvPort} all_proxy=socks5://${wslEnvIp}:${wslEnvPort}`;

  const wslDescription = (() => {
    if (!wslStatus?.wsl_installed) return t("rules.wslDescNoWsl");
    if (wslStatus?.effective_mode === "waiting_for_wsl") {
      return t("rules.wslDescWaiting");
    }
    if (wslStatus?.detected_network_mode === "mirrored") {
      const mirroredIps =
        wslStatus?.active_listen_ips && wslStatus.active_listen_ips.length > 0
          ? wslStatus.active_listen_ips.join(", ")
          : "127.0.0.1";
      return t("rules.wslDescMirrored", {
        ips: mirroredIps,
      });
    }
    if (wslAdapterCidrs.length > 0) {
      return t("rules.wslDescNat", { subnets: wslAdapterCidrs.join(", ") });
    }
    return t("rules.wslDescWaiting");
  })();

  const wslTargetOptions = useMemo<SelectOption[]>(() => {
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) => !g.hidden && g.name !== "GLOBAL",
    );
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n),
    );
    const options: SelectOption[] = [
      { value: "", label: t("rules.wslFollowRules") },
      ...proxies.map((p) => ({
        value: customProxyMihomoName(p.id),
        group: t("rules.customProxyOptGroup"),
        label: `${p.name} (${p.protocol.toUpperCase()} ${p.host}:${p.port})`,
      })),
      ...groups.map((g) => ({
        value: g.name,
        group: t("rules.mihomoGroupOptGroup"),
        label: `${g.name} (${g.now || g.group_type})`,
      })),
      { value: "GLOBAL", group: t("rules.mihomoGroupOptGroup"), label: "GLOBAL" },
      ...bindableNodes.map((nodeName) => {
        const node = mihomoProxiesSnap?.nodes[nodeName];
        return {
          value: nodeName,
          group: t("rules.mihomoNodeOptGroup"),
          label: node ? `${nodeName} (${node.proxy_type})` : nodeName,
        };
      }),
    ];
    const savedTarget = savedWslConfig.target_override?.trim();
    if (savedTarget && !options.some((option) => option.value === savedTarget)) {
      options.push({ value: savedTarget, label: savedTarget });
    }
    return options;
  }, [mihomoProxiesSnap, proxies, savedWslConfig.target_override, t]);

  const wslPatternHint = useMemo(() => {
    const base = pattern
      .trim()
      .split(/[/\\]/)
      .pop()
      ?.toLowerCase();
    if (!base) return false;
    return (
      /^(wsl|wslhost|wslservice|vmmem|vmmemwsl|ubuntu|debian|kali|arch|fedora)\.exe$/.test(base) ||
      /^opensuse.*\.exe$/.test(base)
    );
  }, [pattern]);

  const saveWslConfig = async (
    next: WslProxyConfig,
    options?: { close?: boolean; notice?: boolean },
  ) => {
    if (adminUnavailable || wslSaving) return;
    if (!Number.isInteger(next.port) || next.port < 1 || next.port > 65535) {
      setWslError(t("rules.wslErrPort"));
      return;
    }
    setWslError(null);
    setWslSavedNotice(null);
    setWslSaving(true);
    try {
      await api.saveWslProxyConfig(next);
      await onRefreshStatus(true);
      setWslDraft(next);
      if (options?.close) setWslConfigOpen(false);
      if (options?.notice !== false) {
        setWslSavedNotice(t("rules.wslSaved"));
      }
    } catch (err) {
      setWslError(String(err));
      await onRefreshStatus(true);
    } finally {
      setWslSaving(false);
    }
  };

  const handleToggleWsl = () => {
    void saveWslConfig({ ...savedWslConfig, enabled: !savedWslConfig.enabled }, { notice: false });
  };

  const handleRefreshWsl = async () => {
    if (adminUnavailable || wslRefreshing) return;
    setWslRefreshing(true);
    setWslError(null);
    try {
      await api.refreshWslStatus();
      await onRefreshStatus(true);
    } catch (err) {
      setWslError(String(err));
    } finally {
      setWslRefreshing(false);
    }
  };

  const handleCopyWslEnv = async () => {
    try {
      await navigator.clipboard.writeText(wslEnvSnippet);
      setWslCopied(true);
      window.setTimeout(() => setWslCopied(false), 1600);
    } catch {
      // Clipboard can be unavailable in restricted webviews.
    }
  };

  const handleJumpToWsl = () => {
    wslGroupRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const resetRuleForm = () => {
    setRuleId(crypto.randomUUID());
    setEditingRule(false);
    setRuleEnabled(true);
    setRuleName("");
    setMatchMode("executable_path");
    setPattern("");
    setActionType("proxy");
    setRuleMihomoTarget(
      !hasActiveProfile && proxies.length > 0
        ? customProxyMihomoName(proxies[0].id)
        : "",
    );
    setIncludeChildren(true);
    setKillSwitch(false);
    setAllowQuic(false);
    setBypassTailscale(false);
    setBypassLanDirect(false);
    processReqSeqRef.current += 1;
    setShowProcessPicker(false);
  };

  useEffect(() => {
    return () => {
      if (directBypassHighlightTimerRef.current !== null) {
        window.clearTimeout(directBypassHighlightTimerRef.current);
      }
    };
  }, []);

  const savedDirectBypass = status?.config.direct_bypass;
  const savedDirectBypassKey = useMemo(
    () =>
      JSON.stringify({
        lan_targets: savedDirectBypass?.lan_targets ?? [],
        exclude_default_gateway: savedDirectBypass?.exclude_default_gateway ?? true,
        allow_during_kill_switch: savedDirectBypass?.allow_during_kill_switch ?? false,
      }),
    [savedDirectBypass],
  );

  useEffect(() => {
    if (directBypassDirty) return;
    if (
      ignoreStaleDirectBypassKeyRef.current !== null &&
      savedDirectBypassKey === ignoreStaleDirectBypassKeyRef.current
    ) {
      return;
    }
    ignoreStaleDirectBypassKeyRef.current = null;
    setLanTargetsText((savedDirectBypass?.lan_targets ?? []).join("\n"));
    setExcludeDefaultGateway(savedDirectBypass?.exclude_default_gateway ?? true);
    setAllowDuringKillSwitch(savedDirectBypass?.allow_during_kill_switch ?? false);
  }, [savedDirectBypassKey, directBypassDirty, savedDirectBypass]);

  const savedLanTargetsCount = savedDirectBypass?.lan_targets.length ?? 0;
  const savedAllowDuringKs = Boolean(savedDirectBypass?.allow_during_kill_switch);
  const parsedLanTargetsCount = useMemo(
    () => parseLanTargetsText(lanTargetsText).length,
    [lanTargetsText],
  );
  const detectedDefaultGateways = status?.detected_default_gateways ?? [];

  useEffect(() => {
    if (adminUnavailable) {
      setShowRuleForm(false);
      setEditingRule(false);
    }
  }, [adminUnavailable]);

  useEffect(() => {
    if (openNewRuleSignal > 0) {
      if (!adminUnavailable) {
        resetRuleForm();
        setShowRuleForm(true);
        onScrollTop();
      }
      onConsumeOpenNewRule();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openNewRuleSignal, adminUnavailable]);

  const proxiesMap = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of proxies) {
      map.set(p.id.toLowerCase(), p);
    }
    return map;
  }, [proxies]);

  const selectedCustomProxyId =
    actionType === "proxy" ? parseCustomProxyMihomoName(ruleMihomoTarget) : null;
  const selectedCustomProxy = selectedCustomProxyId
    ? proxiesMap.get(selectedCustomProxyId.toLowerCase())
    : undefined;
  const quicUnsupportedReason: "http" | "udp_disabled" | null =
    actionType === "proxy" && selectedCustomProxy
      ? selectedCustomProxy.protocol === "http"
        ? "http"
        : !selectedCustomProxy.udp_enabled
          ? "udp_disabled"
          : null
      : null;
  const quicDisabled = quicUnsupportedReason !== null;

  useEffect(() => {
    if (quicDisabled && allowQuic) {
      setAllowQuic(false);
    }
  }, [quicDisabled, allowQuic]);

  const handleJumpToDirectBypass = () => {
    setDirectBypassExpanded(true);
    setDirectBypassHighlight(true);
    window.setTimeout(() => {
      directBypassGroupRef.current?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
      lanTargetsTextareaRef.current?.focus({ preventScroll: true });
    }, 60);
    if (directBypassHighlightTimerRef.current !== null) {
      window.clearTimeout(directBypassHighlightTimerRef.current);
    }
    directBypassHighlightTimerRef.current = window.setTimeout(() => {
      setDirectBypassHighlight(false);
      directBypassHighlightTimerRef.current = null;
    }, 1900);
  };

  const handleDiscardDirectBypass = () => {
    ignoreStaleDirectBypassKeyRef.current = null;
    setLanTargetsText((savedDirectBypass?.lan_targets ?? []).join("\n"));
    setExcludeDefaultGateway(savedDirectBypass?.exclude_default_gateway ?? true);
    setAllowDuringKillSwitch(savedDirectBypass?.allow_during_kill_switch ?? false);
    setDirectBypassDirty(false);
    setDirectBypassError(null);
    setDirectBypassSavedNotice(null);
  };

  const handleSaveDirectBypass = async () => {
    if (adminUnavailable || directBypassSaving) return;
    setDirectBypassError(null);
    setDirectBypassSavedNotice(null);
    onError(null);
    const normalizedTargets = parseLanTargetsText(lanTargetsText);
    if (normalizedTargets.length > 32) {
      setDirectBypassError(
        t("rules.directBypassErrTooMany", { count: normalizedTargets.length }),
      );
      return;
    }
    const preSaveKey = savedDirectBypassKey;
    const submittedKey = JSON.stringify({
      lan_targets: normalizedTargets,
      exclude_default_gateway: excludeDefaultGateway,
      allow_during_kill_switch: allowDuringKillSwitch,
    });
    setDirectBypassSaving(true);
    try {
      await api.saveDirectBypassConfig({
        lan_targets: normalizedTargets,
        exclude_default_gateway: excludeDefaultGateway,
        allow_during_kill_switch: allowDuringKillSwitch,
      });
      ignoreStaleDirectBypassKeyRef.current =
        submittedKey !== preSaveKey ? preSaveKey : null;
      await onRefreshStatus(true);
      setLanTargetsText(normalizedTargets.join("\n"));
      setDirectBypassDirty(false);
      setDirectBypassSavedNotice(t("rules.directBypassSavedNotice"));
    } catch (err) {
      setDirectBypassError(String(err));
      await onRefreshStatus(true);
    } finally {
      setDirectBypassSaving(false);
    }
  };

  const filteredProcesses = useMemo(() => {
    const q = processSearch.trim().toLowerCase();
    if (!q) return processList;
    return processList.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.exe_path.toLowerCase().includes(q) ||
        (p.pids && p.pids.length > 0
          ? p.pids.some((id) => String(id).includes(q))
          : String(p.pid).includes(q)),
    );
  }, [processList, processSearch]);

  const handlePickExe = async () => {
    const path = await api.pickExecutable();
    if (path) {
      setMatchMode("executable_path");
      setPattern(path);
      if (!ruleName) {
        const file = path.split(/[/\\]/).pop() || "";
        setRuleName(file.replace(/\.exe$/i, ""));
      }
    }
  };

  const handlePickDir = async () => {
    const dir = await api.pickDirectory();
    if (dir) {
      setMatchMode("directory_prefix");
      setPattern(dir);
      if (!ruleName) {
        setRuleName(dir.split(/[/\\]/).filter(Boolean).pop() || "AppDir");
      }
    }
  };

  const closeProcessPicker = () => {
    processReqSeqRef.current += 1;
    setShowProcessPicker(false);
  };

  const refreshProcessList = async () => {
    const seq = ++processReqSeqRef.current;
    setProcessPickerLoading(true);
    setProcessPickerError(null);
    try {
      const items = await api.listRunningProcesses();
      if (seq !== processReqSeqRef.current) return;
      setProcessList(items);
    } catch (err) {
      if (seq !== processReqSeqRef.current) return;
      setProcessPickerError(String(err));
    } finally {
      if (seq === processReqSeqRef.current) {
        setProcessPickerLoading(false);
      }
    }
  };

  const handleOpenProcessPicker = () => {
    setProcessSearch("");
    setShowProcessPicker(true);
    void refreshProcessList();
  };

  const handleSelectProcess = (proc: RunningProcessInfo) => {
    const prevBase =
      pattern
        .trim()
        .split(/[/\\]/)
        .pop()
        ?.replace(/\.exe$/i, "") ?? "";
    const detectedPfn = proc.package_family_name?.trim() || null;
    if (detectedPfn) {
      setMatchMode("package_family");
      setPattern(detectedPfn);
    } else {
      setMatchMode("executable_path");
      setPattern(proc.exe_path);
    }
    if (
      !ruleName.trim() ||
      (prevBase && ruleName.trim().toLowerCase() === prevBase.toLowerCase())
    ) {
      setRuleName(proc.name.replace(/\.exe$/i, ""));
    }
    closeProcessPicker();
  };

  const handleEnableSystemUpdaterQuick = async () => {
    if (adminUnavailable || sysUpdaterQuickPending) return;
    onError(null);
    setSysUpdaterQuickPending(true);
    try {
      const cur = status?.config.system_updater;
      await api.saveSystemUpdaterConfig({
        enabled: true,
        target_override: cur?.target_override ?? null,
        bypass_microsoft_update: cur?.bypass_microsoft_update ?? true,
      });
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      await onRefreshStatus(true);
    } finally {
      setSysUpdaterQuickPending(false);
    }
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    if (adminUnavailable) return;
    onError(null);
    if (!pattern.trim()) {
      onError(t("rules.errMissingTarget"));
      return;
    }
    let action: RuleAction;
    if (actionType === "proxy") {
      action = { type: "proxy", proxy_id: BUILTIN_MIHOMO_PROXY_ID };
    } else if (actionType === "direct") {
      action = { type: "direct" };
    } else {
      action = { type: "block" };
    }

    const mihomoTarget =
      action.type === "proxy" && ruleMihomoTarget.trim().length > 0
        ? ruleMihomoTarget
        : null;
    const finalKillSwitch =
      actionType === "direct" ? false : actionType === "block" ? true : killSwitch;
    if (
      action.type === "proxy" &&
      finalKillSwitch &&
      mihomoTarget &&
      ["DIRECT", "PASS", "COMPATIBLE"].includes(mihomoTarget.trim().toUpperCase())
    ) {
      onError(t("rules.errKillSwitchDirectTarget"));
      return;
    }

    const finalAllowQuic =
      actionType === "proxy" && !quicDisabled ? allowQuic : false;
    const finalBypassTailscale =
      actionType === "proxy" ? bypassTailscale : false;
    const finalBypassLanDirect =
      actionType === "proxy" ? bypassLanDirect : false;

    const rule: AppRule = {
      id: ruleId,
      name: ruleName.trim() || pattern.trim(),
      enabled: editingRule ? ruleEnabled : true,
      match_mode: matchMode,
      pattern: pattern.trim(),
      include_children: includeChildren,
      kill_switch: finalKillSwitch,
      action,
      mihomo_target: mihomoTarget,
      allow_quic: finalAllowQuic,
      bypass_tailscale: finalBypassTailscale,
      bypass_lan_direct: finalBypassLanDirect,
    };
    try {
      await api.saveRule(rule);
      resetRuleForm();
      setShowRuleForm(false);
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      await onRefreshStatus(true);
    }
  };

  const handleEditRule = (rule: AppRule) => {
    if (adminUnavailable) return;
    setRuleId(rule.id);
    setEditingRule(true);
    setShowRuleForm(true);
    setRuleEnabled(rule.enabled);
    setRuleName(rule.name);
    setMatchMode(rule.match_mode);
    setPattern(rule.pattern);
    setIncludeChildren(rule.include_children);
    setKillSwitch(rule.kill_switch);
    if (rule.action.type === "proxy") {
      setActionType("proxy");
      setRuleMihomoTarget(
        rule.action.proxy_id !== BUILTIN_MIHOMO_PROXY_ID
          ? customProxyMihomoName(rule.action.proxy_id)
          : (rule.mihomo_target ?? ""),
      );
      setAllowQuic(Boolean(rule.allow_quic));
      setBypassTailscale(Boolean(rule.bypass_tailscale));
      setBypassLanDirect(Boolean(rule.bypass_lan_direct));
    } else {
      setActionType(rule.action.type);
      setRuleMihomoTarget("");
      setAllowQuic(false);
      setBypassTailscale(false);
      setBypassLanDirect(false);
    }
    onScrollTop();
  };

  const updateRuleRealtime = async (rule: AppRule, patch: Partial<AppRule>) => {
    if (adminUnavailable || pendingRuleIdsRef.current.has(rule.id)) return;
    pendingRuleIdsRef.current.add(rule.id);
    onRuleOpPendingChange(rule.id, true);
    onError(null);
    setPendingRuleOps((prev) => ({ ...prev, [rule.id]: true }));
    const updated: AppRule = { ...rule, ...patch };
    onOptimisticRulePatch(updated);
    if (editingRule && ruleId === rule.id) {
      setRuleEnabled(updated.enabled);
      setKillSwitch(updated.kill_switch);
    }
    try {
      await api.saveRule(updated);
      pendingRuleIdsRef.current.delete(rule.id);
      onRuleOpPendingChange(rule.id, false);
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      pendingRuleIdsRef.current.delete(rule.id);
      onRuleOpPendingChange(rule.id, false);
      await onRefreshStatus(true);
    } finally {
      pendingRuleIdsRef.current.delete(rule.id);
      onRuleOpPendingChange(rule.id, false);
      setPendingRuleOps((prev) => {
        const next = { ...prev };
        delete next[rule.id];
        return next;
      });
    }
  };

  const handleToggleRule = (rule: AppRule) => {
    void updateRuleRealtime(rule, { enabled: !rule.enabled });
  };

  const handleToggleKillSwitch = (rule: AppRule) => {
    if (rule.action.type !== "proxy") return;
    void updateRuleRealtime(rule, { kill_switch: !rule.kill_switch });
  };

  const handleDeleteRule = async (id: string) => {
    if (adminUnavailable) return;
    onError(null);
    try {
      await api.deleteRule(id);
      if (editingRule && ruleId === id) {
        resetRuleForm();
        setShowRuleForm(false);
      }
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
      await onRefreshStatus(true);
    }
  };

  return (
    <>
      <PageHeader
        title={t("rules.title")}
        subtitle={t("rules.subtitle")}
        actions={
          <Button
            variant="primary"
            disabled={adminUnavailable}
            onClick={() => {
              if (ruleEditorOpen && !editingRule) {
                setShowRuleForm(false);
              } else {
                resetRuleForm();
                setShowRuleForm(true);
                onScrollTop();
              }
            }}
          >
            <PlusIcon />
            <span>
              {ruleEditorOpen && !editingRule
                ? t("rules.collapseForm")
                : t("rules.newRule")}
            </span>
          </Button>
        }
      />

      {!serviceOffline && isElevated === false && (
        <Banner
          tone="info"
          compact
          icon={<ShieldIcon />}
          title={t("banner.adminRulesTitle")}
          description={t("banner.adminRulesDesc")}
          actions={
            <Button
              variant="primary"
              size="sm"
              disabled={relaunchingAdmin}
              onClick={onRelaunchAsAdmin}
            >
              {relaunchingAdmin
                ? t("banner.relaunchingAdminBtn")
                : t("banner.relaunchAdminBtn")}
            </Button>
          }
        />
      )}

      {hasMsixRule &&
        status &&
        Boolean(status.mihomo?.config.enabled) &&
        !status.config.system_updater?.enabled && (
        <Banner
          tone="info"
          compact
          icon={<DownloadIcon />}
          title={t("rules.msixUpdaterBannerTitle")}
          description={t("rules.msixUpdaterBannerDesc")}
          actions={
            <Button
              size="sm"
              variant="primary"
              disabled={adminUnavailable || sysUpdaterQuickPending}
              onClick={() => void handleEnableSystemUpdaterQuick()}
            >
              <span>{t("rules.msixUpdaterBannerBtn")}</span>
            </Button>
          }
        />
      )}

      <div ref={wslGroupRef}>
        <SettingGroup
          title={t("rules.wslGroupTitle")}
          action={
            <>
              <Badge tone={wslStatus?.detected_network_mode === "mirrored" ? "info" : "neutral"}>
                {wslNetworkBadge}
              </Badge>
              <Badge
                tone={wslEffectiveTone}
              >
                {wslEffectiveLabel}
              </Badge>
            </>
          }
        >
          <SettingRow
            icon={<CpuIcon />}
            iconTone={savedWslConfig.enabled ? "accent" : "neutral"}
            title={t("rules.wslTitle")}
            description={
              <>
                <div>{wslDescription}</div>
                {!serviceOffline && status?.mihomo && !status.mihomo.running && savedWslConfig.enabled && (
                  <div className="setting-hint-warn">{t("rules.wslWarnMihomo")}</div>
                )}
                {wslStatus?.target_stale && (
                  <div className="setting-hint-warn">{t("rules.wslWarnStale")}</div>
                )}
                {savedWslConfig.enabled &&
                  (wslStatus?.effective_mode === "port_only" ||
                    wslStatus?.effective_mode === "transparent_and_port") &&
                  (wslStatus?.adapters.length ?? 0) > 0 &&
                  !wslStatus?.firewall_rule_synced && (
                    <div className="setting-hint-warn">{t("rules.wslWarnFirewall")}</div>
                  )}
                {wslStatus?.last_error && (
                  <div className="setting-hint-muted">
                    {t("rules.wslLastError", { error: wslStatus.last_error })}
                  </div>
                )}
              </>
            }
            control={
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <CustomSelect
                  value={savedWslConfig.target_override ?? ""}
                  onChange={(value) =>
                    void saveWslConfig(
                      {
                        ...savedWslConfig,
                        target_override: value ? value : null,
                      },
                      { notice: false },
                    )
                  }
                  options={wslTargetOptions}
                  disabled={adminUnavailable}
                />
                <Button
                  size="sm"
                  disabled={adminUnavailable}
                  onClick={() => {
                    setWslDraft(savedWslConfig);
                    setWslPortInput(String(savedWslConfig.port));
                    setWslError(null);
                    setWslConfigOpen(true);
                  }}
                >
                  <SettingsIcon />
                  <span>{t("rules.wslConfigBtn")}</span>
                </Button>
                <ToggleSwitch
                  checked={savedWslConfig.enabled}
                  disabled={adminUnavailable || wslSaving}
                  onChange={handleToggleWsl}
                  ariaLabel={t("rules.wslTitle")}
                />
              </div>
            }
          />
          {wslSavedNotice && (
            <div className="inline-hint">
              <CheckCircleIcon width={14} height={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              {wslSavedNotice}
            </div>
          )}
          {wslError && <div className="inline-hint danger selectable">{wslError}</div>}
        </SettingGroup>
      </div>

      {ruleEditorOpen && (
        <form className="form-card" onSubmit={(e) => void handleSaveRule(e)}>
          <div className="form-card-header">
            <h2 className="form-card-title">
              {editingRule ? t("rules.formEditTitle") : t("rules.formCreateTitle")}
            </h2>
            <Button
              size="sm"
              onClick={() => {
                resetRuleForm();
                setShowRuleForm(false);
              }}
            >
              {t("common.cancel")}
            </Button>
          </div>

          <div className="form-grid">
            <div className="field">
              <label>{t("rules.nameLabel")}</label>
              <input
                className="input"
                type="text"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder={t("rules.namePlaceholder")}
              />
            </div>

            <div className="field">
              <label>{t("rules.matchModeLabel")}</label>
              <CustomSelect<MatchMode>
                fullWidth
                value={matchMode}
                onChange={setMatchMode}
                options={[
                  { value: "executable_path", label: t("rules.matchModeExe") },
                  { value: "directory_prefix", label: t("rules.matchModeDir") },
                  { value: "process_name", label: t("rules.matchModeProc") },
                  { value: "package_family", label: t("rules.matchModePkg") },
                ]}
              />
            </div>

            <div className="field span-2">
              <label>
                {matchMode === "package_family"
                  ? t("rules.targetLabelPkg")
                  : t("rules.targetLabel")}
              </label>
              <div className="input-row">
                <input
                  className="input mono"
                  type="text"
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder={
                    matchMode === "package_family"
                      ? t("rules.targetPlaceholderPkg")
                      : t("rules.targetPlaceholder")
                  }
                />
                <Button onClick={() => void handlePickExe()}>
                  <FileIcon />
                  <span>{t("rules.pickExe")}</span>
                </Button>
                <Button onClick={() => void handlePickDir()}>
                  <FolderIcon />
                  <span>{t("rules.pickDir")}</span>
                </Button>
                <Button onClick={handleOpenProcessPicker}>
                  <CpuIcon />
                  <span>{t("rules.pickProcess")}</span>
                </Button>
              </div>
              {detectedPatternPackageFamily && (
                <div
                  className="inline-hint"
                  style={{
                    marginTop: 8,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                  }}
                >
                  <span>
                    <AlertIcon style={{ verticalAlign: "middle", marginRight: 6 }} />
                    {t("rules.msixDetectedHint", {
                      family: detectedPatternPackageFamily,
                    })}
                  </span>
                  <Button
                    size="sm"
                    onClick={() => {
                      setMatchMode("package_family");
                      setPattern(detectedPatternPackageFamily);
                    }}
                  >
                    {t("rules.msixSwitchBtn")}
                  </Button>
                </div>
              )}
            </div>

            {wslPatternHint && (
              <div
                className="inline-hint warn"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                }}
              >
                <span>
                  <InfoIcon style={{ verticalAlign: "middle", marginRight: 6 }} />
                  {t("rules.wslAntiFootgunHint")}
                </span>
                <Button size="sm" onClick={handleJumpToWsl}>
                  {t("rules.wslAntiFootgunBtn")}
                </Button>
              </div>
            )}

            <div className="field">
              <label>{t("rules.actionLabel")}</label>
              <CustomSelect<"proxy" | "direct" | "block">
                fullWidth
                value={actionType}
                onChange={setActionType}
                options={[
                  { value: "proxy", label: t("rules.actionProxyOpt") },
                  { value: "block", label: t("rules.actionBlockOpt") },
                  { value: "direct", label: t("rules.actionDirectOpt") },
                ]}
              />
            </div>

            {actionType === "proxy" && (() => {
              const groups = (mihomoProxiesSnap?.groups ?? []).filter(
                (g) => !g.hidden && g.name !== "GLOBAL",
              );
              const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
                (n) => !parseCustomProxyMihomoName(n),
              );
              const customTargetNames = proxies.map((p) => customProxyMihomoName(p.id));
              const knownNames = new Set<string>([
                ...customTargetNames,
                ...groups.map((g) => g.name),
                ...bindableNodes,
                "GLOBAL",
                "DIRECT",
                "REJECT",
              ]);
              const hasSavedTarget = ruleMihomoTarget.trim().length > 0;
              const savedTarget = hasSavedTarget ? ruleMihomoTarget : "";
              const customSavedId = parseCustomProxyMihomoName(savedTarget);
              const hasMissingSaved =
                hasSavedTarget && !knownNames.has(savedTarget);
              const allowDirectTargetOption =
                !killSwitch || savedTarget.trim().toUpperCase() === "DIRECT";

              const targetOptions: SelectOption[] = [
                { value: "", label: t("rules.mihomoTargetAuto") },
                ...proxies.map((p) => ({
                  value: customProxyMihomoName(p.id),
                  group: t("rules.customProxyOptGroup"),
                  label: `${p.name} (${p.protocol.toUpperCase()} ${p.host}:${p.port})`,
                })),
                ...groups.map((g) => ({
                  value: g.name,
                  group: t("rules.mihomoGroupOptGroup"),
                  label: `${g.name} (${g.now || g.group_type})`,
                })),
                {
                  value: "GLOBAL",
                  group: t("rules.mihomoGroupOptGroup"),
                  label: "GLOBAL",
                },
                ...(allowDirectTargetOption
                  ? [
                      {
                        value: "DIRECT",
                        group: t("rules.mihomoGroupOptGroup"),
                        label: "DIRECT",
                      },
                    ]
                  : []),
                {
                  value: "REJECT",
                  group: t("rules.mihomoGroupOptGroup"),
                  label: "REJECT",
                },
                ...bindableNodes.map((nodeName) => {
                  const node = mihomoProxiesSnap?.nodes[nodeName];
                  const suffix = node
                    ? ` (${node.proxy_type}${
                        typeof node.delay_ms === "number" && node.delay_ms > 0
                          ? ` · ${node.delay_ms}ms`
                          : ""
                      })`
                    : "";
                  return {
                    value: nodeName,
                    group: t("rules.mihomoNodeOptGroup"),
                    label: `${nodeName}${suffix}`,
                  };
                }),
                ...(hasMissingSaved
                  ? [
                      {
                        value: savedTarget,
                        label: customSavedId
                          ? t("rules.unknownProxy")
                          : mihomoProxiesSnap !== null ||
                              status?.mihomo?.stale_rule_bindings?.includes(ruleId)
                            ? t("rules.mihomoTargetStaleOpt", {
                                name: savedTarget,
                              })
                            : savedTarget,
                      },
                    ]
                  : []),
              ];

              return (
                <div className="field">
                  <label>{t("rules.proxyTargetLabel")}</label>
                  <CustomSelect
                    fullWidth
                    value={ruleMihomoTarget}
                    onChange={setRuleMihomoTarget}
                    options={targetOptions}
                  />
                  {!serviceOffline && status?.mihomo && !status.mihomo.running && (
                    <div className="inline-hint warn" style={{ marginTop: 8 }}>
                      {t("rules.coreNotRunningHint")}
                    </div>
                  )}
                  {!serviceOffline &&
                    status?.mihomo &&
                    !status.mihomo.has_profile &&
                    ruleMihomoTarget.trim() === "" && (
                      <div className="inline-hint warn" style={{ marginTop: 8 }}>
                        {t("rules.noProfileAutoWarn")}
                      </div>
                    )}
                </div>
              );
            })()}
          </div>

          <div className="form-toggles">
            <SettingRow
              icon={<CpuIcon />}
              iconTone="info"
              title={t("rules.includeChildrenTitle")}
              description={t("rules.includeChildrenDesc")}
              control={
                <ToggleSwitch
                  checked={includeChildren}
                  onChange={setIncludeChildren}
                  ariaLabel={t("rules.includeChildrenAria")}
                />
              }
            />
            {actionType !== "direct" && (
              <SettingRow
                icon={<ShieldIcon />}
                iconTone="accent"
                title={t("rules.killSwitchTitle")}
                description={
                  actionType === "block"
                    ? t("rules.killSwitchBlockAlwaysTip")
                    : t("rules.killSwitchDesc")
                }
                control={
                  <ToggleSwitch
                    checked={actionType === "block" ? true : killSwitch}
                    disabled={actionType === "block"}
                    onChange={setKillSwitch}
                    ariaLabel={t("rules.killSwitchAria")}
                  />
                }
              />
            )}
            {actionType === "proxy" && (
              <>
                <SettingRow
                  icon={<ZapIcon />}
                  iconTone={quicDisabled ? "neutral" : allowQuic ? "info" : "neutral"}
                  title={t("rules.allowQuicTitle")}
                  description={
                    <>
                      <div>{t("rules.allowQuicDesc")}</div>
                      {quicUnsupportedReason === "http" && (
                        <div className="setting-hint-warn">
                          {t("rules.allowQuicHttpHint")}
                        </div>
                      )}
                      {quicUnsupportedReason === "udp_disabled" && (
                        <div className="setting-hint-warn">
                          {t("rules.allowQuicUdpDisabledHint")}
                        </div>
                      )}
                    </>
                  }
                  control={
                    <ToggleSwitch
                      checked={quicDisabled ? false : allowQuic}
                      disabled={quicDisabled}
                      onChange={setAllowQuic}
                      ariaLabel={t("rules.allowQuicAria")}
                    />
                  }
                />
                <SettingRow
                  icon={<RouteIcon />}
                  iconTone={bypassTailscale ? "info" : "neutral"}
                  title={t("rules.bypassTailscaleTitle")}
                  description={t("rules.bypassTailscaleDesc")}
                  control={
                    <ToggleSwitch
                      checked={bypassTailscale}
                      onChange={setBypassTailscale}
                      ariaLabel={t("rules.bypassTailscaleAria")}
                    />
                  }
                />
                <SettingRow
                  icon={<ServerIcon />}
                  iconTone={bypassLanDirect ? "info" : "neutral"}
                  title={t("rules.bypassLanTitle")}
                  description={t("rules.bypassLanDesc")}
                  control={
                    <ToggleSwitch
                      checked={bypassLanDirect}
                      onChange={setBypassLanDirect}
                      ariaLabel={t("rules.bypassLanAria")}
                    />
                  }
                />
              </>
            )}
          </div>

          {actionType === "proxy" &&
            bypassLanDirect &&
            savedLanTargetsCount === 0 && (
              <div className="inline-hint direct-bypass-inline-hint">
                <span>
                  <InfoIcon
                    width={14}
                    height={14}
                    style={{ verticalAlign: "middle", marginRight: 6 }}
                  />
                  {t("rules.bypassLanEmptyHint")}
                </span>
                <Button size="sm" onClick={handleJumpToDirectBypass}>
                  {t("rules.bypassLanConfigureBtn")}
                </Button>
              </div>
            )}

          {actionType !== "direct" && killSwitch && matchMode === "process_name" && (
            <div className="inline-hint warn">{t("rules.processNameHint")}</div>
          )}

          <div className="form-footer">
            <Button type="submit" variant="primary">
              {t("rules.saveAndApply")}
            </Button>
          </div>
        </form>
      )}

      <SettingGroup
        title={t("rules.listTitle", {
          count: status?.rules_count ?? rules.length,
        })}
        action={
          status && (status.diagnostics || status.user_scoped) ? (
            <Badge tone="neutral">
              {t("rules.trackedPids", { count: status.active_tracked_pids })}
            </Badge>
          ) : undefined
        }
      >
        {rules.length === 0 ? (
          !serviceOffline && isElevated === false ? (
            <>
              <div className="rules-summary-grid">
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryTotalLabel")}
                  </span>
                  <span className="rules-summary-val mono">
                    {status?.rules_count ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryEnabledLabel")}
                  </span>
                  <span className="rules-summary-val is-accent mono">
                    {status?.enabled_rules_count ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryKillSwitchLabel")}
                  </span>
                  <span className="rules-summary-val mono">
                    {status?.kill_switch_rules_count ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryTrackedLabel")}
                  </span>
                  <span className="rules-summary-val mono">
                    {status?.active_tracked_pids ?? 0}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.summaryUpdaterLabel")}
                  </span>
                  <span className="rules-summary-val is-state">
                    {status?.config.system_updater?.enabled
                      ? t("rules.summaryStateEnabled")
                      : t("rules.summaryStateDisabled")}
                  </span>
                </div>
                <div className="rules-summary-tile">
                  <span className="rules-summary-label">
                    {t("rules.wslSummaryLabel")}
                  </span>
                  <span className="rules-summary-val is-state">
                    {status?.config.wsl_proxy?.enabled
                      ? t("rules.summaryStateEnabled")
                      : t("rules.summaryStateDisabled")}
                  </span>
                </div>
              </div>
              <EmptyState
                icon={<ShieldIcon width={24} height={24} />}
                description={
                  (status?.rules_count ?? 0) > 0
                    ? t("rules.adminOnlyEmpty", {
                        count: status?.rules_count ?? 0,
                      })
                    : t("rules.adminOnlyEmptyZero")
                }
                actions={
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={relaunchingAdmin}
                    onClick={onRelaunchAsAdmin}
                  >
                    {relaunchingAdmin
                      ? t("banner.relaunchingAdminBtn")
                      : t("banner.relaunchAdminBtn")}
                  </Button>
                }
              />
            </>
          ) : (
            <EmptyState
              description={t("rules.emptyText")}
              actions={
                !ruleEditorOpen ? (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={adminUnavailable}
                    onClick={() => {
                      resetRuleForm();
                      setShowRuleForm(true);
                      onScrollTop();
                    }}
                  >
                    <PlusIcon />
                    <span>{t("rules.createFirst")}</span>
                  </Button>
                ) : undefined
              }
            />
          )
        ) : (
          <div className="rules-table-wrap">
            <table className="rules-table">
              <thead>
                <tr>
                  <th className="col-enabled">{t("rules.colEnabled")}</th>
                  <th className="col-app">{t("rules.colApp")}</th>
                  <th className="col-type">{t("rules.colType")}</th>
                  <th className="col-action">{t("rules.colAction")}</th>
                  <th className="col-proxy">{t("rules.colProxy")}</th>
                  <th className="col-kill-switch">{t("rules.colKillSwitch")}</th>
                  <th className="col-actions">{t("rules.colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => {
                  const isPending = Boolean(pendingRuleOps[r.id]);
                  const iconTone =
                    r.action.type === "proxy"
                      ? "info"
                      : r.action.type === "block"
                        ? "danger"
                        : "accent";
                  const actionShortLabel =
                    r.action.type === "proxy"
                      ? t("rules.actionProxyShort")
                      : r.action.type === "block"
                        ? t("rules.actionBlockShort")
                        : t("rules.actionDirectShort");
                  const customTargetId =
                    r.action.type === "proxy"
                      ? r.action.proxy_id !== BUILTIN_MIHOMO_PROXY_ID
                        ? r.action.proxy_id
                        : parseCustomProxyMihomoName(r.mihomo_target)
                      : null;
                  const customProxyObj = customTargetId
                    ? proxiesMap.get(customTargetId.toLowerCase())
                    : undefined;
                  const proxyLabel =
                    r.action.type !== "proxy"
                      ? "—"
                      : customTargetId
                        ? t("rules.customProxyShort")
                        : t("rules.builtinMihomoName");

                  const killSwitchChecked =
                    r.action.type === "block"
                      ? true
                      : r.action.type === "direct"
                        ? false
                        : r.kill_switch;
                  const killSwitchDisabled =
                    adminUnavailable ||
                    isPending ||
                    r.action.type !== "proxy";
                  const killSwitchTitle =
                    r.action.type === "block"
                      ? r.enabled
                        ? t("rules.killSwitchBlockAlwaysTip")
                        : t("rules.killSwitchRuleDisabledTip")
                      : r.action.type === "direct"
                        ? t("rules.killSwitchDirectNA")
                        : !r.enabled
                          ? t("rules.killSwitchRuleDisabledTip")
                          : r.kill_switch
                            ? r.match_mode === "process_name"
                              ? t("rules.killSwitchDynamicTip")
                              : t("rules.killSwitchPersistentTip")
                            : t("rules.killSwitchOffTip");

                  return (
                    <tr
                      key={r.id}
                      className={`rule-row ${r.enabled ? "" : "is-disabled"}`}
                    >
                      <td className="col-enabled">
                        <div className="rule-switch-cell">
                          <ToggleSwitch
                            size="sm"
                            checked={r.enabled}
                            disabled={adminUnavailable || isPending}
                            onChange={() => handleToggleRule(r)}
                            ariaLabel={t("rules.enableAria", { name: r.name })}
                          />
                        </div>
                      </td>
                      <td className="col-app">
                        <div className="rule-app-cell">
                          <RuleAppIcon
                            matchMode={r.match_mode}
                            pattern={r.pattern}
                            iconTone={iconTone}
                          />
                          <div className="rule-app-info">
                            <div className="rule-app-name" title={r.name}>
                              {r.name}
                            </div>
                            <div
                              className="rule-app-pattern mono"
                              title={r.pattern}
                            >
                              {r.pattern}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="col-type">
                        <div className="rule-type-cell">
                          <Badge tone="info" className="rule-type-badge">
                            {t(`mode.${r.match_mode}`)}
                          </Badge>
                          <span className="rule-type-sub">
                            {r.include_children
                              ? t("rules.withChildren")
                              : t("rules.selfOnly")}
                          </span>
                        </div>
                      </td>
                      <td className="col-action">
                        <div className="rule-action-cell">
                          <span className={`rule-action-dot ${r.action.type}`} />
                          <span>{actionShortLabel}</span>
                        </div>
                      </td>
                      <td className="col-proxy">
                        {(() => {
                          if (r.action.type !== "proxy") {
                            return (
                              <div className="rule-proxy-cell-wrap">
                                <span className="rule-proxy-cell is-muted">—</span>
                              </div>
                            );
                          }
                          const boundTarget = customTargetId
                            ? (customProxyObj?.name ?? t("rules.unknownProxy"))
                            : r.mihomo_target
                              ? r.mihomo_target
                              : t("rules.mihomoTargetAutoShort");
                          const targetTitle = `${proxyLabel} · ${boundTarget}`;
                          const isStaleBinding = Boolean(
                            (customTargetId && !customProxyObj) ||
                              (r.mihomo_target &&
                                status?.mihomo?.stale_rule_bindings?.includes(r.id)),
                          );
                          const directBlockInfo =
                            status?.mihomo?.direct_blocked_rules?.find(
                              (item) => item.rule_id === r.id,
                            );
                          return (
                            <div className="rule-proxy-cell-wrap">
                              <span
                                className="rule-proxy-cell"
                                title={targetTitle}
                              >
                                {proxyLabel}
                              </span>
                              <div className="rule-proxy-sub-row">
                                <span className="rule-proxy-sub" title={boundTarget}>
                                  {boundTarget}
                                </span>
                                {r.allow_quic && (
                                  <Badge
                                    tone="info"
                                    className="rule-feature-badge"
                                    title={t("rules.badgeQuicTip")}
                                  >
                                    QUIC
                                  </Badge>
                                )}
                                {r.bypass_tailscale && (
                                  <Badge
                                    tone="neutral"
                                    className="rule-feature-badge"
                                    title={t("rules.badgeTailscaleTip")}
                                  >
                                    Tailscale
                                  </Badge>
                                )}
                                {r.bypass_lan_direct && (
                                  <Badge
                                    tone="neutral"
                                    className="rule-feature-badge"
                                    title={t("rules.badgeLanTip")}
                                  >
                                    LAN
                                  </Badge>
                                )}
                                {directBlockInfo && (
                                  <Badge
                                    tone="danger"
                                    className="rule-stale-badge"
                                    title={directBlockInfo.detail}
                                  >
                                    {t("rules.directBlockedBadge")}
                                  </Badge>
                                )}
                                {isStaleBinding && !directBlockInfo && (
                                  <Badge
                                    tone="warn"
                                    className="rule-stale-badge"
                                    title={t("rules.mihomoTargetStaleTip")}
                                  >
                                    {t("rules.mihomoTargetStaleBadge")}
                                  </Badge>
                                )}
                              </div>
                            </div>
                          );
                        })()}
                      </td>
                      <td className="col-kill-switch">
                        <div className="rule-switch-cell">
                          <ToggleSwitch
                            size="sm"
                            checked={killSwitchChecked}
                            disabled={killSwitchDisabled}
                            onChange={() => handleToggleKillSwitch(r)}
                            ariaLabel={t("rules.killSwitchToggleAria", {
                              name: r.name,
                            })}
                            title={killSwitchTitle}
                          />
                          {status?.wfp_error &&
                            r.enabled &&
                            r.match_mode !== "process_name" &&
                            (r.kill_switch || r.action.type === "block") && (
                              <Badge tone="danger" title={status.wfp_error}>
                                {t("rules.wfpUnsynced")}
                              </Badge>
                            )}
                        </div>
                      </td>
                      <td className="col-actions">
                        <div className="rule-actions-cell">
                          <button
                            type="button"
                            className="rule-icon-btn"
                            disabled={adminUnavailable}
                            title={t("rules.editTitle")}
                            aria-label={t("rules.editTitle")}
                            onClick={() => handleEditRule(r)}
                          >
                            <SettingsIcon />
                          </button>
                          <button
                            type="button"
                            className="rule-icon-btn is-danger"
                            disabled={adminUnavailable || isPending}
                            title={t("rules.deleteTitle")}
                            aria-label={t("rules.deleteTitle")}
                            onClick={() => void handleDeleteRule(r.id)}
                          >
                            <TrashIcon />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </SettingGroup>

      {isElevated !== false && !status?.user_scoped && (
        <div ref={directBypassGroupRef} className="direct-bypass-anchor">
          <SettingGroup
            title={t("rules.directBypassGroupTitle")}
            action={
              <>
                <Badge tone={savedLanTargetsCount > 0 ? "info" : "neutral"}>
                  {t("rules.directBypassLanCountBadge", {
                    count: savedLanTargetsCount,
                  })}
                </Badge>
                <Badge tone={savedAllowDuringKs ? "warn" : "accent"}>
                  {savedAllowDuringKs
                    ? t("rules.directBypassModePracticalBadge")
                    : t("rules.directBypassModeStrictBadge")}
                </Badge>
              </>
            }
          >
            <SettingRow
              highlighted={directBypassHighlight}
              icon={<RouteIcon />}
              iconTone={
                savedLanTargetsCount > 0 || savedAllowDuringKs
                  ? "info"
                  : "neutral"
              }
              title={t("rules.directBypassSummaryTitle")}
              description={t("rules.directBypassSummaryDesc")}
              control={
                <Button
                  size="sm"
                  disabled={adminUnavailable}
                  onClick={() => setDirectBypassExpanded((v) => !v)}
                >
                  <span>
                    {directBypassExpanded
                      ? t("rules.directBypassCollapseBtn")
                      : t("rules.directBypassExpandBtn")}
                  </span>
                  <ChevronDownIcon
                    width={14}
                    height={14}
                    className={`direct-bypass-chevron ${directBypassExpanded ? "is-open" : ""}`}
                  />
                </Button>
              }
            />

            {directBypassExpanded && (
              <div className="direct-bypass-panel">
                <div className="direct-bypass-field">
                  <div className="direct-bypass-field-head">
                    <label
                      htmlFor="direct-bypass-lan-targets"
                      className="direct-bypass-field-label"
                    >
                      {t("rules.directBypassTargetsLabel")}
                    </label>
                    <Badge
                      tone={parsedLanTargetsCount > 32 ? "danger" : "neutral"}
                      mono
                    >
                      {t("rules.directBypassTargetsCount", {
                        count: parsedLanTargetsCount,
                      })}
                    </Badge>
                  </div>
                  <textarea
                    id="direct-bypass-lan-targets"
                    ref={lanTargetsTextareaRef}
                    className="input mono direct-bypass-textarea"
                    rows={5}
                    value={lanTargetsText}
                    disabled={adminUnavailable || directBypassSaving}
                    placeholder={
                      "192.168.8.100\n192.168.8.100:445\n192.168.8.100:5000-5001\n192.168.8.0/24"
                    }
                    onChange={(e) => {
                      setLanTargetsText(e.target.value);
                      setDirectBypassDirty(true);
                      setDirectBypassSavedNotice(null);
                      setDirectBypassError(null);
                    }}
                  />
                  <div className="direct-bypass-field-hint">
                    {t("rules.directBypassTargetsHint")}
                  </div>
                </div>

                <div className="direct-bypass-toggles">
                  <SettingRow
                    icon={<ShieldIcon />}
                    iconTone={excludeDefaultGateway ? "accent" : "warn"}
                    title={t("rules.directBypassExcludeGwTitle")}
                    description={
                      <>
                        <div>{t("rules.directBypassExcludeGwDesc")}</div>
                        {detectedDefaultGateways.length > 0 ? (
                          <div className="direct-bypass-gw-list">
                            <span className="direct-bypass-gw-label">
                              {excludeDefaultGateway
                                ? t("rules.directBypassProtectedGwLabel")
                                : t("rules.directBypassDetectedGwLabel")}
                            </span>
                            {detectedDefaultGateways.map((gw) => (
                              <Badge
                                key={gw}
                                tone={excludeDefaultGateway ? "accent" : "neutral"}
                                mono
                              >
                                {gw}
                              </Badge>
                            ))}
                          </div>
                        ) : (
                          <div className="setting-hint-muted">
                            {t("rules.directBypassNoGwDetected")}
                          </div>
                        )}
                      </>
                    }
                    control={
                      <ToggleSwitch
                        checked={excludeDefaultGateway}
                        disabled={adminUnavailable || directBypassSaving}
                        onChange={(next) => {
                          setExcludeDefaultGateway(next);
                          setDirectBypassDirty(true);
                          setDirectBypassSavedNotice(null);
                          setDirectBypassError(null);
                        }}
                        ariaLabel={t("rules.directBypassExcludeGwAria")}
                      />
                    }
                  />

                  <SettingRow
                    icon={<AlertIcon />}
                    iconTone={allowDuringKillSwitch ? "warn" : "accent"}
                    title={
                      <>
                        <span>{t("rules.directBypassKsTitle")}</span>
                        <Badge tone={allowDuringKillSwitch ? "warn" : "accent"}>
                          {allowDuringKillSwitch
                            ? t("rules.directBypassModePracticalBadge")
                            : t("rules.directBypassModeStrictBadge")}
                        </Badge>
                      </>
                    }
                    description={
                      allowDuringKillSwitch
                        ? t("rules.directBypassKsDescPractical")
                        : t("rules.directBypassKsDescStrict")
                    }
                    control={
                      <ToggleSwitch
                        checked={allowDuringKillSwitch}
                        disabled={adminUnavailable || directBypassSaving}
                        onChange={(next) => {
                          setAllowDuringKillSwitch(next);
                          setDirectBypassDirty(true);
                          setDirectBypassSavedNotice(null);
                          setDirectBypassError(null);
                        }}
                        ariaLabel={t("rules.directBypassKsAria")}
                      />
                    }
                  />
                </div>

                {status?.config.block_ipv6_on_proxy && (
                  <div className="direct-bypass-note">
                    <InfoIcon width={14} height={14} />
                    <span>{t("rules.directBypassIpv6Note")}</span>
                  </div>
                )}

                {directBypassError && (
                  <div className="inline-hint danger selectable">
                    {directBypassError}
                  </div>
                )}

                <div className="direct-bypass-footer">
                  <div className="direct-bypass-status">
                    {directBypassSavedNotice && !directBypassDirty ? (
                      <span className="direct-bypass-saved">
                        <CheckCircleIcon width={14} height={14} />
                        <span>{directBypassSavedNotice}</span>
                      </span>
                    ) : directBypassDirty ? (
                      <span className="direct-bypass-unsaved">
                        {t("rules.directBypassUnsavedHint")}
                      </span>
                    ) : null}
                  </div>
                  <div className="direct-bypass-actions">
                    {directBypassDirty && (
                      <Button
                        size="sm"
                        disabled={directBypassSaving}
                        onClick={handleDiscardDirectBypass}
                      >
                        {t("rules.directBypassDiscardBtn")}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={adminUnavailable || directBypassSaving}
                      onClick={() => void handleSaveDirectBypass()}
                    >
                      {directBypassSaving
                        ? t("rules.directBypassSavingBtn")
                        : t("rules.directBypassSaveBtn")}
                    </Button>
                  </div>
                </div>
              </div>
            )}
          </SettingGroup>
        </div>
      )}

      <Modal
        open={wslConfigOpen}
        onClose={() => setWslConfigOpen(false)}
        ariaLabel={t("rules.wslTitle")}
        title={t("rules.wslTitle")}
        subtitle={t("rules.wslGroupTitle")}
        headerActions={
          <Button size="sm" onClick={() => setWslConfigOpen(false)}>
            {t("common.close")}
          </Button>
        }
      >
        <div className="form-grid">
          <div className="field span-2">
            <label>{t("rules.wslModeLabel")}</label>
            <SegmentedControl<WslProxyConfig["mode"]>
              value={wslConfig.mode}
              onChange={(mode) =>
                setWslDraft({
                  ...wslConfig,
                  mode,
                  port_enabled: mode === "port" ? true : wslConfig.port_enabled,
                })
              }
              options={[
                { value: "auto", label: t("rules.wslModeAuto") },
                { value: "transparent", label: t("rules.wslModeTransparent") },
                { value: "port", label: t("rules.wslModePort") },
              ]}
            />
          </div>

          <div className="field span-2">
            <SettingRow
              icon={<ShieldIcon />}
              iconTone={wslConfig.proxy_dns ? "accent" : "neutral"}
              title={t("rules.wslDnsTitle")}
              description={t("rules.wslDnsDesc")}
              control={
                <ToggleSwitch
                  checked={wslConfig.proxy_dns}
                  onChange={(proxy_dns) => setWslDraft({ ...wslConfig, proxy_dns })}
                  ariaLabel={t("rules.wslDnsTitle")}
                />
              }
            />
            <SettingRow
              icon={<RouteIcon />}
              iconTone={wslConfig.bypass_lan ? "info" : "neutral"}
              title={t("rules.wslBypassLanTitle")}
              description={t("rules.wslBypassLanDesc")}
              control={
                <ToggleSwitch
                  checked={wslConfig.bypass_lan}
                  onChange={(bypass_lan) => setWslDraft({ ...wslConfig, bypass_lan })}
                  ariaLabel={t("rules.wslBypassLanTitle")}
                />
              }
            />
            <SettingRow
              icon={<ServerIcon />}
              iconTone={wslPortActive ? "info" : "neutral"}
              title={t("rules.wslPortEnabledTitle")}
              description={t("rules.wslPortEnabledDesc")}
              control={
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <input
                    className="input mono"
                    style={{ width: 96 }}
                    type="text"
                    inputMode="numeric"
                    value={wslPortInput}
                    disabled={adminUnavailable || !wslPortEditable}
                    onChange={(e) => setWslPortInput(e.target.value)}
                    aria-label={t("rules.wslPortLabel")}
                  />
                  <ToggleSwitch
                    checked={wslConfig.mode === "port" ? true : wslConfig.port_enabled}
                    disabled={adminUnavailable || wslConfig.mode === "port"}
                    onChange={(port_enabled) =>
                      setWslDraft({ ...wslConfig, port_enabled })
                    }
                    ariaLabel={t("rules.wslPortEnabledTitle")}
                  />
                </div>
              }
            />
          </div>

          <div className="field span-2">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <label>{t("rules.wslAdaptersTitle")}</label>
              <Button
                size="sm"
                disabled={adminUnavailable || wslRefreshing}
                onClick={() => void handleRefreshWsl()}
              >
                <RefreshIcon />
                <span>{t("rules.wslRefreshBtn")}</span>
              </Button>
            </div>
            {wslStatus?.adapters && wslStatus.adapters.length > 0 ? (
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8 }}>
                {wslStatus.adapters.map((adapter) => (
                  <Badge key={`${adapter.if_idx}-${adapter.host_ip}`} tone="neutral" mono>
                    {adapter.name} · {adapter.host_ip} · {adapter.subnet_cidr}
                  </Badge>
                ))}
              </div>
            ) : (
              <div className="setting-hint-muted" style={{ marginTop: 8 }}>
                {t("rules.wslNoAdapters")}
              </div>
            )}
          </div>

          <div className="field span-2">
            <label>{t("rules.wslEnvTitle")}</label>
            <div className="input-row">
              <input className="input mono" readOnly value={wslEnvSnippet} />
              <Button size="sm" onClick={() => void handleCopyWslEnv()}>
                {wslCopied ? t("rules.wslCopied") : t("rules.wslCopyEnvBtn")}
              </Button>
            </div>
            <div className="setting-hint-muted">{t("rules.wslEnvHint")}</div>
            {wslStatus?.transparent_active === true && (
              <div className="inline-hint" style={{ marginTop: 8 }}>
                {t("rules.wslNoManualExport")}
              </div>
            )}
          </div>
        </div>

        {wslError && <div className="inline-hint danger selectable">{wslError}</div>}
        <div className="form-footer">
          <Button size="sm" onClick={() => setWslConfigOpen(false)}>
            {t("common.cancel")}
          </Button>
          <Button
            size="sm"
            variant="primary"
            disabled={adminUnavailable || wslSaving}
            onClick={() => {
              const parsedPort = Number(wslPortInput.trim());
              if (
                !Number.isInteger(parsedPort) ||
                parsedPort < 1 ||
                parsedPort > 65535
              ) {
                setWslError(t("rules.wslErrPort"));
                return;
              }
              void saveWslConfig(
                {
                  ...wslConfig,
                  port: parsedPort,
                  port_enabled:
                    wslConfig.mode === "port" ? true : wslConfig.port_enabled,
                },
                { close: true },
              );
            }}
          >
            {wslSaving ? t("rules.wslSaving") : t("rules.wslSaveBtn")}
          </Button>
        </div>
      </Modal>

      <Modal
        open={showProcessPicker}
        onClose={closeProcessPicker}
        ariaLabel={t("rules.procPickerTitle")}
        title={t("rules.procPickerTitle")}
        subtitle={t("rules.procPickerSubtitle")}
        headerActions={
          <>
            <Button
              size="sm"
              disabled={processPickerLoading}
              onClick={() => void refreshProcessList()}
            >
              <RefreshIcon />
              <span>{t("rules.procPickerRefresh")}</span>
            </Button>
            <Button size="sm" onClick={closeProcessPicker}>
              {t("common.close")}
            </Button>
          </>
        }
      >
        <div className="modal-toolbar">
          <SearchInput
            className="modal-search-box"
            autoFocus
            value={processSearch}
            onChange={setProcessSearch}
            placeholder={t("rules.procPickerSearch")}
          />
        </div>

        {processPickerError && (
          <div className="inline-hint warn selectable" style={{ margin: "0 18px 10px" }}>
            {processPickerError}
          </div>
        )}

        <div className="process-picker-list">
          {processPickerLoading ? (
            <EmptyState description={t("rules.procPickerLoading")} />
          ) : filteredProcesses.length === 0 ? (
            <EmptyState description={t("rules.procPickerEmpty")} />
          ) : (
            filteredProcesses.map((proc) => {
              const trimmedSearch = processSearch.trim();
              const isNumericSearch = /^\d+$/.test(trimmedSearch);
              const matchedPid = isNumericSearch
                ? proc.pids?.find((id) => String(id).includes(trimmedSearch))
                : undefined;
              const displayPid = matchedPid ?? proc.pid;
              return (
                <button
                  key={proc.exe_path}
                  type="button"
                  className="process-picker-item"
                  onClick={() => handleSelectProcess(proc)}
                >
                  <RuleAppIcon
                    matchMode="executable_path"
                    pattern={proc.exe_path}
                    iconTone="info"
                    fallbackPackageFamily={proc.package_family_name}
                  />
                  <div className="process-picker-main">
                    <div className="process-picker-head">
                      <span className="process-picker-name">{proc.name}</span>
                      <Badge tone="neutral" mono>
                        PID {displayPid}
                      </Badge>
                      {proc.instance_count > 1 && (
                        <Badge tone="info">
                          {t("rules.procPickerInstances", { count: proc.instance_count })}
                        </Badge>
                      )}
                      {proc.package_family_name && (
                        <Badge tone="accent">MSIX</Badge>
                      )}
                    </div>
                    <div className="process-picker-path mono" title={proc.exe_path}>
                      {proc.exe_path}
                    </div>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </Modal>
    </>
  );
}
