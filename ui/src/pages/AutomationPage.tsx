import { useMemo, useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import { isWifiPermissionRequired } from "../presetConflict";
import {
  DEFAULT_PRESET_ID,
  getEffectiveAutomationRules,
  type AdapterMatchMode,
  type AutomationConfig,
  type AutomationFallback,
  type AutomationStatusSnapshot,
  type LanGuardConfig,
  type LanGuardMode,
  type LanGuardReason,
  type Locale,
  type NetworkAutomationRule,
  type NetworkContextSnapshot,
  type NetworkProfileCategory,
  type NetworkTriggerCondition,
  type PresetSummary,
} from "../types";
import {
  AlertIcon,
  ArrowDownIcon,
  ArrowLeftRightIcon,
  ArrowUpIcon,
  EditIcon,
  PlusIcon,
  RefreshIcon,
  ShieldIcon,
  TrashIcon,
  WifiIcon,
  ZapIcon,
} from "../components/Icons";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  Modal,
  PageHeader,
  SegmentedControl,
  SettingGroup,
  SettingRow,
  ToggleSwitch,
  type SelectOption,
} from "../components/ui";

export { getEffectiveAutomationRules };

type ConditionType = NetworkTriggerCondition["type"];

interface AutomationPageProps {
  snapshot: AutomationStatusSnapshot | null;
  presets: PresetSummary[];
  locale: Locale;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshAutomation: () => Promise<void>;
  onSnapshotUpdated: (next: AutomationStatusSnapshot) => void;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onError: (msg: string | null) => void;
}

const DEFAULT_LAN_GUARD_CONFIG: LanGuardConfig = {
  enabled: false,
  mode: "public_network_only",
};

const DEFAULT_AUTOMATION_CONFIG: AutomationConfig = {
  enabled: false,
  fallback: "keep_current",
  rules: [],
  lan_guard: DEFAULT_LAN_GUARD_CONFIG,
};

function formatDateTime(tsMs: number, locale: Locale): string {
  return new Date(tsMs).toLocaleString(locale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

function parseIpv4BigInt(input: string): bigint | null {
  const parts = input.trim().split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function parseIpv6BigInt(input: string): bigint | null {
  let raw = input.trim().toLowerCase();
  const zoneIdx = raw.indexOf("%");
  if (zoneIdx >= 0) raw = raw.slice(0, zoneIdx);
  if (!raw) return null;

  // Handle IPv4-mapped tail like ::ffff:192.0.2.1
  let v4Tail: [number, number] | null = null;
  if (raw.includes(".")) {
    const lastColon = raw.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4 = parseIpv4BigInt(raw.slice(lastColon + 1));
    if (v4 === null) return null;
    v4Tail = [Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn)];
    raw = raw.slice(0, lastColon + 1) + "0:0";
  }

  const dblParts = raw.split("::");
  if (dblParts.length > 2) return null;

  const parseGroups = (seg: string): number[] | null => {
    if (!seg) return [];
    const items = seg.split(":");
    const out: number[] = [];
    for (const item of items) {
      if (!/^[0-9a-f]{1,4}$/.test(item)) return null;
      out.push(parseInt(item, 16));
    }
    return out;
  };

  const head = parseGroups(dblParts[0]);
  if (!head) return null;

  let groups: number[];
  if (dblParts.length === 2) {
    const tail = parseGroups(dblParts[1]);
    if (!tail) return null;
    const missing = 8 - head.length - tail.length;
    if (missing < 0) return null;
    groups = [...head, ...Array<number>(missing).fill(0), ...tail];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }

  if (v4Tail) {
    groups[6] = v4Tail[0];
    groups[7] = v4Tail[1];
  }

  let value = 0n;
  for (const g of groups) {
    value = (value << 16n) | BigInt(g);
  }
  return value;
}

interface ParsedCidr {
  family: 4 | 6;
  addr: bigint;
  prefix: number;
}

function parseCidr(input: string): ParsedCidr | null {
  const trimmed = input.trim();
  const slash = trimmed.indexOf("/");
  if (slash <= 0 || slash !== trimmed.lastIndexOf("/")) return null;
  const addrStr = trimmed.slice(0, slash).trim();
  const prefixStr = trimmed.slice(slash + 1).trim();
  if (!/^\d{1,3}$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);

  if (addrStr.includes(":")) {
    if (prefix < 0 || prefix > 128) return null;
    const addr = parseIpv6BigInt(addrStr);
    if (addr === null) return null;
    return { family: 6, addr, prefix };
  }

  if (prefix < 0 || prefix > 32) return null;
  const addr = parseIpv4BigInt(addrStr);
  if (addr === null) return null;
  return { family: 4, addr, prefix };
}

function cidrsOverlap(a: ParsedCidr, b: ParsedCidr): boolean {
  if (a.family !== b.family) return false;
  const minPrefix = Math.min(a.prefix, b.prefix);
  if (minPrefix === 0) return true;
  const bits = a.family === 4 ? 32n : 128n;
  const shift = bits - BigInt(minPrefix);
  return (a.addr >> shift) === (b.addr >> shift);
}

function isWslAdapterName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return (
    lower.startsWith("vethernet (wsl") ||
    lower.includes("vethernet (wsl") ||
    lower.startsWith("v ethernet (wsl") ||
    lower.includes("wsl (hyper-v firewall)")
  );
}

function isWslAdapter(adapter: {
  friendly_name: string;
  description: string;
}): boolean {
  return (
    isWslAdapterName(adapter.friendly_name) ||
    isWslAdapterName(adapter.description)
  );
}

function normalizeDnsSuffix(input: string): string {
  return input.trim().replace(/^\.+|\.+$/g, "").toLowerCase();
}

export function matchNetworkCondition(
  condition: NetworkTriggerCondition,
  network?: NetworkContextSnapshot | null,
  fallbackSsids?: string[],
): boolean {
  const ssids =
    network?.wlan_state.type === "connected"
      ? network.wlan_state.ssids
      : fallbackSsids ?? [];

  switch (condition.type) {
    case "wifi_ssid": {
      const target = condition.ssid.trim();
      return Boolean(target && ssids.some((s) => s === target));
    }
    case "default_gateway": {
      const target = condition.gateway.trim().toLowerCase();
      if (!target || !network) return false;
      return network.gateways_v4.some((gw) => gw.trim().toLowerCase() === target);
    }
    case "local_subnet": {
      const targetRaw = condition.cidr.trim().toLowerCase();
      if (!targetRaw || !network) return false;
      const parsedRule = parseCidr(targetRaw);
      if (!parsedRule) return false;
      for (const adapter of network.adapters) {
        if (isWslAdapter(adapter)) continue;
        const allCidrs = [...adapter.ipv4_cidrs, ...adapter.ipv6_cidrs];
        for (const c of allCidrs) {
          const parsedAdapter = parseCidr(c);
          if (parsedAdapter && cidrsOverlap(parsedAdapter, parsedRule)) {
            return true;
          }
        }
      }
      return false;
    }
    case "adapter": {
      const needle = condition.name.trim().toLowerCase();
      if (!needle || !network) return false;
      return network.adapters.some((adapter) => {
        const fields = [adapter.friendly_name, adapter.description].map((f) =>
          f.toLowerCase(),
        );
        if (condition.match_mode === "exact") {
          return fields.some((f) => f === needle);
        }
        return fields.some((f) => f.includes(needle));
      });
    }
    case "dns_suffix": {
      const ruleSuffix = normalizeDnsSuffix(condition.suffix);
      if (!ruleSuffix || !network) return false;
      return network.adapters.some((adapter) => {
        if (isWslAdapter(adapter)) return false;
        if (!adapter.dns_suffix) return false;
        const candidate = normalizeDnsSuffix(adapter.dns_suffix);
        return (
          candidate === ruleSuffix || candidate.endsWith(`.${ruleSuffix}`)
        );
      });
    }
    case "network_category": {
      if (!network || network.category_state.type !== "resolved") return false;
      return network.category_state.categories.includes(condition.category);
    }
  }
}

export function formatNetworkConditionTarget(
  condition: NetworkTriggerCondition,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): string {
  switch (condition.type) {
    case "wifi_ssid":
      return condition.ssid;
    case "default_gateway":
      return condition.gateway;
    case "local_subnet":
      return condition.cidr;
    case "adapter":
      return condition.match_mode === "exact"
        ? `${condition.name} (${t("automation.matchExact")})`
        : condition.name;
    case "dns_suffix":
      return condition.suffix;
    case "network_category":
      return formatCategoryLabel(condition.category, t);
  }
}

function formatConditionTypeLabel(
  type: ConditionType,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): string {
  switch (type) {
    case "wifi_ssid":
      return t("automation.condWifiSsid");
    case "default_gateway":
      return t("automation.condDefaultGateway");
    case "local_subnet":
      return t("automation.condLocalSubnet");
    case "adapter":
      return t("automation.condAdapter");
    case "dns_suffix":
      return t("automation.condDnsSuffix");
    case "network_category":
      return t("automation.condNetworkCategory");
  }
}

function formatCategoryLabel(
  category: NetworkProfileCategory,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): string {
  switch (category) {
    case "public":
      return t("automation.categoryPublic");
    case "private":
      return t("automation.categoryPrivate");
    case "domain":
      return t("automation.categoryDomain");
  }
}

function formatLanGuardReasonDetail(
  reason: LanGuardReason | null | undefined,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): string {
  switch (reason) {
    case "public_network":
      return t("automation.lanGuardReasonPublic");
    case "category_unavailable":
      return t("automation.lanGuardReasonUnavailable");
    case "untrusted_network":
      return t("automation.lanGuardReasonUntrusted");
    case "initializing":
    default:
      return t("automation.lanGuardReasonInitializing");
  }
}

function getConditionLabelForConfirm(
  rule: NetworkAutomationRule,
  t: (key: TranslationKey, params?: Record<string, string | number>) => string,
): string {
  if (rule.name && rule.name.trim()) return rule.name.trim();
  return `${formatConditionTypeLabel(rule.condition.type, t)}: ${formatNetworkConditionTarget(rule.condition, t)}`;
}

export function AutomationPage({
  snapshot,
  presets,
  locale,
  serviceOffline,
  adminUnavailable,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  t,
  onRefreshAutomation,
  onSnapshotUpdated,
  onRefreshStatus,
  onError,
}: AutomationPageProps) {
  const [saving, setSaving] = useState(false);
  const [refreshingWifi, setRefreshingWifi] = useState(false);

  // Add / Edit Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<NetworkAutomationRule | null>(
    null,
  );
  const [condType, setCondType] = useState<ConditionType>("wifi_ssid");
  const [valueInput, setValueInput] = useState("");
  const [adapterMatchMode, setAdapterMatchMode] =
    useState<AdapterMatchMode>("contains");
  const [categoryInput, setCategoryInput] =
    useState<NetworkProfileCategory>("private");
  const [ruleNameInput, setRuleNameInput] = useState("");
  const [targetPresetId, setTargetPresetId] = useState<string>(DEFAULT_PRESET_ID);
  const [trustedForLan, setTrustedForLan] = useState(false);
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [modalError, setModalError] = useState<string | null>(null);

  // Delete Confirmation Modal
  const [pendingDelete, setPendingDelete] =
    useState<NetworkAutomationRule | null>(null);

  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const configLoaded = snapshot !== null;
  const writeDisabled =
    serviceOffline || adminUnavailable || saving || !configLoaded;
  const config = snapshot?.config ?? DEFAULT_AUTOMATION_CONFIG;
  const lanGuard: LanGuardConfig = config.lan_guard ?? DEFAULT_LAN_GUARD_CONFIG;
  const effectiveRules = useMemo(
    () => getEffectiveAutomationRules(config),
    [config],
  );

  const runtime = snapshot?.runtime;
  const network = runtime?.network ?? null;
  const wlanState = network?.wlan_state ?? runtime?.wlan_state ?? null;
  const wlanSupported = network?.wlan_supported ?? runtime?.wlan_supported ?? true;

  const connectedSsids = useMemo(() => {
    if (wlanState?.type === "connected") {
      return wlanState.ssids;
    }
    if (runtime?.current_ssids && runtime.current_ssids.length > 0) {
      return runtime.current_ssids;
    }
    return runtime?.current_ssid ? [runtime.current_ssid] : [];
  }, [wlanState, runtime]);

  const activeGateways = useMemo(
    () => network?.gateways_v4 ?? [],
    [network],
  );

  const activeAdapters = useMemo(() => network?.adapters ?? [], [network]);

  const activeCidrs = useMemo(() => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const adapter of activeAdapters) {
      for (const c of [...adapter.ipv4_cidrs, ...adapter.ipv6_cidrs]) {
        const trimmed = c.trim();
        if (trimmed && !seen.has(trimmed)) {
          seen.add(trimmed);
          out.push(trimmed);
        }
      }
    }
    return out;
  }, [activeAdapters]);

  const activeDnsSuffixes = useMemo(() => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const adapter of activeAdapters) {
      const s = adapter.dns_suffix?.trim();
      if (s && !seen.has(s.toLowerCase())) {
        seen.add(s.toLowerCase());
        out.push(s);
      }
    }
    return out;
  }, [activeAdapters]);

  const hasEnabledWifiRules = useMemo(
    () =>
      runtime?.has_enabled_wifi_rules ??
      effectiveRules.some(
        (r) => r.enabled && r.condition.type === "wifi_ssid",
      ),
    [runtime?.has_enabled_wifi_rules, effectiveRules],
  );

  const presetById = useMemo(() => {
    const map = new Map<string, PresetSummary>();
    for (const p of presets) {
      map.set(p.id, p);
    }
    return map;
  }, [presets]);

  const presetOptions = useMemo<SelectOption[]>(() => {
    const opts: SelectOption[] = presets.map((p) => ({
      value: p.id,
      label: p.name,
    }));
    if (targetPresetId && !opts.some((o) => o.value === targetPresetId)) {
      opts.push({
        value: targetPresetId,
        label: `${targetPresetId} (${t("automation.badgeMissingPreset")})`,
      });
    }
    return opts;
  }, [presets, targetPresetId, t]);

  const conditionTypeOptions = useMemo<SelectOption[]>(
    () => [
      { value: "wifi_ssid", label: t("automation.condWifiSsid") },
      { value: "default_gateway", label: t("automation.condDefaultGateway") },
      { value: "local_subnet", label: t("automation.condLocalSubnet") },
      { value: "adapter", label: t("automation.condAdapter") },
      { value: "dns_suffix", label: t("automation.condDnsSuffix") },
      { value: "network_category", label: t("automation.condNetworkCategory") },
    ],
    [t],
  );

  const wlanPermissionError = Boolean(
    (wlanState?.type === "unavailable" &&
      isWifiPermissionRequired(wlanState.reason)) ||
      isWifiPermissionRequired(runtime?.last_error),
  );
  const wifiContextRelevant =
    hasEnabledWifiRules || (modalOpen && condType === "wifi_ssid");
  const permissionRequired = wlanPermissionError && wifiContextRelevant;

  const wifiStatusSummary = useMemo(() => {
    if (wlanState?.type === "connected") {
      return wlanState.ssids.length > 0
        ? wlanState.ssids.join(", ")
        : t("automation.disconnectedLabel");
    }
    if (wlanState?.type === "disconnected") {
      return t("automation.disconnectedLabel");
    }
    if (wlanState?.type === "unavailable") {
      return t("automation.unavailableLabel", { reason: wlanState.reason });
    }
    if (connectedSsids.length > 0) {
      return connectedSsids.join(", ");
    }
    return t("automation.disconnectedLabel");
  }, [wlanState, connectedSsids, t]);

  const lanGuardActive = Boolean(runtime?.lan_guard_active);
  const lanGuardApplyError = runtime?.lan_guard_apply_error?.trim() || null;
  const lanGuardStatusLabel = !lanGuard.enabled
    ? t("automation.lanGuardStatusOff")
    : lanGuardApplyError && !lanGuardActive
      ? t("automation.lanGuardStatusApplyError")
      : lanGuardActive
        ? t("automation.lanGuardStatusActive")
        : t("automation.lanGuardStatusAllow");

  const persistConfig = async (
    nextConfig: AutomationConfig,
  ): Promise<boolean> => {
    if (saving || serviceOffline || adminUnavailable || !snapshot) return false;
    onError(null);
    setSaving(true);
    try {
      const normalizedConfig: AutomationConfig = {
        ...nextConfig,
        rules: nextConfig.rules,
        wifi_rules: [],
        lan_guard: nextConfig.lan_guard ?? lanGuard,
      };
      const updated = await api.saveAutomationConfig(normalizedConfig);
      onSnapshotUpdated(updated);
      await onRefreshStatus(true);
      return true;
    } catch (err) {
      onError(String(err));
      await onRefreshAutomation();
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleRefreshWifi = async () => {
    if (refreshingWifi || serviceOffline) return;
    onError(null);
    setRefreshingWifi(true);
    try {
      const updated = await api.refreshWifiStatus();
      onSnapshotUpdated(updated);
      await onRefreshStatus(true);
    } catch (err) {
      onError(String(err));
    } finally {
      setRefreshingWifi(false);
    }
  };

  const openAddModal = () => {
    if (writeDisabled) return;
    setEditingRule(null);
    setCondType("wifi_ssid");
    setValueInput("");
    setAdapterMatchMode("contains");
    setCategoryInput("private");
    setRuleNameInput("");
    setTargetPresetId(presets[0]?.id ?? DEFAULT_PRESET_ID);
    setTrustedForLan(false);
    setRuleEnabled(true);
    setModalError(null);
    setModalOpen(true);
  };

  const openEditModal = (rule: NetworkAutomationRule) => {
    if (writeDisabled) return;
    setEditingRule(rule);
    setCondType(rule.condition.type);
    switch (rule.condition.type) {
      case "wifi_ssid":
        setValueInput(rule.condition.ssid);
        break;
      case "default_gateway":
        setValueInput(rule.condition.gateway);
        break;
      case "local_subnet":
        setValueInput(rule.condition.cidr);
        break;
      case "adapter":
        setValueInput(rule.condition.name);
        setAdapterMatchMode(rule.condition.match_mode);
        break;
      case "dns_suffix":
        setValueInput(rule.condition.suffix);
        break;
      case "network_category":
        setCategoryInput(rule.condition.category);
        setValueInput("");
        break;
    }
    setRuleNameInput(rule.name ?? "");
    setTargetPresetId(rule.target_preset_id);
    setTrustedForLan(Boolean(rule.trusted_for_lan));
    setRuleEnabled(rule.enabled);
    setModalError(null);
    setModalOpen(true);
  };

  const handleConditionTypeChange = (nextType: string) => {
    setCondType(nextType as ConditionType);
    setValueInput("");
    setModalError(null);
  };

  const buildValidatedCondition = ():
    | { condition: NetworkTriggerCondition }
    | { error: string } => {
    const trimmed = valueInput.trim();
    switch (condType) {
      case "wifi_ssid":
        if (!trimmed) return { error: t("automation.errSsidRequired") };
        return { condition: { type: "wifi_ssid", ssid: trimmed } };
      case "default_gateway":
        if (!trimmed || parseIpv4BigInt(trimmed) === null) {
          return { error: t("automation.errGatewayRequired") };
        }
        return { condition: { type: "default_gateway", gateway: trimmed } };
      case "local_subnet":
        if (!trimmed || parseCidr(trimmed) === null) {
          return { error: t("automation.errSubnetRequired") };
        }
        return { condition: { type: "local_subnet", cidr: trimmed } };
      case "adapter":
        if (!trimmed) return { error: t("automation.errAdapterRequired") };
        return {
          condition: {
            type: "adapter",
            name: trimmed,
            match_mode: adapterMatchMode,
          },
        };
      case "dns_suffix":
        if (!normalizeDnsSuffix(trimmed)) {
          return { error: t("automation.errDnsSuffixRequired") };
        }
        return {
          condition: {
            type: "dns_suffix",
            suffix: normalizeDnsSuffix(trimmed),
          },
        };
      case "network_category":
        return {
          condition: { type: "network_category", category: categoryInput },
        };
    }
  };

  const handleSubmitRuleModal = async (ev: FormEvent) => {
    ev.preventDefault();
    if (writeDisabled || !snapshot) return;

    const validated = buildValidatedCondition();
    if ("error" in validated) {
      setModalError(validated.error);
      return;
    }
    if (!targetPresetId) {
      setModalError(t("automation.errPresetRequired"));
      return;
    }

    setModalError(null);
    const trimmedName = ruleNameInput.trim();
    const nextRule: NetworkAutomationRule = {
      id: editingRule ? editingRule.id : crypto.randomUUID(),
      enabled: ruleEnabled,
      name: trimmedName ? trimmedName : null,
      condition: validated.condition,
      target_preset_id: targetPresetId,
      trusted_for_lan: trustedForLan,
    };

    const nextRules = editingRule
      ? effectiveRules.map((r) => (r.id === editingRule.id ? nextRule : r))
      : [...effectiveRules, nextRule];

    const ok = await persistConfig({
      ...snapshot.config,
      rules: nextRules,
      lan_guard: lanGuard,
    });
    if (ok) {
      setModalOpen(false);
    }
  };

  const handleToggleRule = (
    rule: NetworkAutomationRule,
    nextEnabled: boolean,
  ) => {
    if (writeDisabled || !snapshot) return;
    void persistConfig({
      ...snapshot.config,
      rules: effectiveRules.map((r) =>
        r.id === rule.id ? { ...r, enabled: nextEnabled } : r,
      ),
      lan_guard: lanGuard,
    });
  };

  const handleMoveRule = (index: number, delta: -1 | 1) => {
    if (writeDisabled || !snapshot) return;
    const targetIdx = index + delta;
    if (targetIdx < 0 || targetIdx >= effectiveRules.length) return;
    const nextRules = [...effectiveRules];
    const [item] = nextRules.splice(index, 1);
    nextRules.splice(targetIdx, 0, item);
    void persistConfig({
      ...snapshot.config,
      rules: nextRules,
      lan_guard: lanGuard,
    });
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete || writeDisabled || !snapshot) return;
    const targetId = pendingDelete.id;
    setPendingDelete(null);
    await persistConfig({
      ...snapshot.config,
      rules: effectiveRules.filter((r) => r.id !== targetId),
      lan_guard: lanGuard,
    });
  };

  const lastSwitchedPresetName = runtime?.last_switched_preset_id
    ? (presetById.get(runtime.last_switched_preset_id)?.name ??
      runtime.last_switched_preset_id)
    : null;

  const preAutomationPresetName = runtime?.pre_automation_preset_id
    ? (presetById.get(runtime.pre_automation_preset_id)?.name ??
      runtime.pre_automation_preset_id)
    : null;

  const categoryState = network?.category_state ?? null;

  return (
    <>
      <PageHeader
        title={t("automation.title")}
        actions={
          <Button
            variant="primary"
            disabled={writeDisabled}
            title={adminTip}
            onClick={openAddModal}
          >
            <PlusIcon />
            <span>{t("automation.addRuleBtn")}</span>
          </Button>
        }
      />

      {isElevated === false && !serviceOffline && (
        <Banner
          tone="info"
          icon={<ShieldIcon />}
          title={t("automation.adminOnlyBannerTitle")}
          description={t("automation.adminOnlyBannerDesc")}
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

      {/* Current Network Context */}
      <SettingGroup title={t("automation.currentNetworkTitle")}>
        <SettingRow
          icon={<WifiIcon />}
          iconTone={
            connectedSsids.length > 0 || activeGateways.length > 0
              ? "accent"
              : permissionRequired
                ? "warn"
                : "neutral"
          }
          title={t("automation.currentNetworkTitle")}
          description={
            <div className="automation-context-grid">
              <div className="automation-context-line">
                <span className="automation-context-key">
                  {t("automation.ctxWifiLabel")}:
                </span>
                <span className="automation-context-vals">
                  <span>{wifiStatusSummary}</span>
                </span>
              </div>

              <div className="automation-context-line">
                <span className="automation-context-key">
                  {t("automation.ctxGatewayLabel")}:
                </span>
                <span className="automation-context-vals">
                  {activeGateways.length > 0 ? (
                    activeGateways.map((gw) => (
                      <Badge key={gw} tone="neutral" mono>
                        {gw}
                      </Badge>
                    ))
                  ) : (
                    <span>{t("automation.ctxNone")}</span>
                  )}
                </span>
              </div>

              <div className="automation-context-line">
                <span className="automation-context-key">
                  {t("automation.ctxAdaptersLabel")}:
                </span>
                <span className="automation-context-vals">
                  {activeAdapters.length > 0 ? (
                    activeAdapters.map((ad, idx) => (
                      <Badge
                        key={`${ad.friendly_name}-${idx}`}
                        tone={ad.is_vpn_like ? "info" : "neutral"}
                      >
                        {ad.friendly_name}
                        {ad.is_vpn_like ? ` · ${t("automation.ctxVpnTag")}` : ""}
                      </Badge>
                    ))
                  ) : (
                    <span>{t("automation.ctxNone")}</span>
                  )}
                </span>
              </div>

              <div className="automation-context-line">
                <span className="automation-context-key">
                  {t("automation.ctxCategoryLabel")}:
                </span>
                <span className="automation-context-vals">
                  {categoryState?.type === "resolved" &&
                  categoryState.categories.length > 0 ? (
                    categoryState.categories.map((cat) => (
                      <Badge
                        key={cat}
                        tone={
                          cat === "public"
                            ? "warn"
                            : cat === "domain"
                              ? "accent"
                              : "info"
                        }
                      >
                        {formatCategoryLabel(cat, t)}
                      </Badge>
                    ))
                  ) : categoryState?.type === "unavailable" ? (
                    <Badge tone="warn">
                      {t("automation.ctxCategoryUnavailable")}
                    </Badge>
                  ) : (
                    <span>{t("automation.ctxNoConnectedNetwork")}</span>
                  )}
                </span>
              </div>

              {lastSwitchedPresetName && runtime?.last_switch_at_ms ? (
                <div className="inline-hint" style={{ marginTop: 2 }}>
                  {t("automation.lastSwitchHint", {
                    preset: lastSwitchedPresetName,
                    time: formatDateTime(runtime.last_switch_at_ms, locale),
                  })}
                </div>
              ) : null}
            </div>
          }
          control={
            <Button
              size="sm"
              disabled={serviceOffline || refreshingWifi}
              onClick={() => void handleRefreshWifi()}
            >
              <RefreshIcon className={refreshingWifi ? "spin" : ""} />
              <span>
                {refreshingWifi
                  ? t("automation.refreshingBtn")
                  : t("automation.refreshBtn")}
              </span>
            </Button>
          }
        />
      </SettingGroup>

      {/* LAN Exposure Guard (independent from preset auto-switching) */}
      <SettingGroup title={t("automation.lanGuardGroupTitle")}>
        <SettingRow
          icon={<ShieldIcon />}
          iconTone={
            lanGuardApplyError
              ? "danger"
              : lanGuard.enabled
                ? lanGuardActive
                  ? "warn"
                  : "accent"
                : "neutral"
          }
          title={
            <span className="rules-other-row-title">
              <span>{t("automation.lanGuardEnableTitle")}</span>
              <Badge
                tone={
                  !lanGuard.enabled
                    ? "neutral"
                    : lanGuardApplyError && !lanGuardActive
                      ? "danger"
                      : lanGuardActive
                        ? "warn"
                        : "accent"
                }
              >
                {lanGuardStatusLabel}
              </Badge>
            </span>
          }
          description={
            <>
              <div>{t("automation.lanGuardEnableDesc")}</div>
              {lanGuard.enabled && lanGuardActive && (
                <div className="setting-hint-warn" style={{ marginTop: 4 }}>
                  {formatLanGuardReasonDetail(runtime?.lan_guard_reason, t)}
                </div>
              )}
            </>
          }
          control={
            <ToggleSwitch
              checked={lanGuard.enabled}
              disabled={writeDisabled}
              title={adminTip}
              onChange={(next) => {
                if (snapshot) {
                  void persistConfig({
                    ...snapshot.config,
                    rules: effectiveRules,
                    lan_guard: { ...lanGuard, enabled: next },
                  });
                }
              }}
              ariaLabel={t("automation.lanGuardEnableTitle")}
            />
          }
        />

        <SettingRow
          icon={<ShieldIcon />}
          iconTone="neutral"
          title={t("automation.lanGuardModeTitle")}
          description={t("automation.lanGuardModeDesc")}
          control={
            <SegmentedControl<LanGuardMode>
              size="sm"
              value={lanGuard.mode}
              disabled={writeDisabled}
              title={adminTip}
              ariaLabel={t("automation.lanGuardModeTitle")}
              onChange={(next) => {
                if (snapshot) {
                  void persistConfig({
                    ...snapshot.config,
                    rules: effectiveRules,
                    lan_guard: { ...lanGuard, mode: next },
                  });
                }
              }}
              options={[
                {
                  value: "public_network_only",
                  label: t("automation.lanGuardModePublic"),
                },
                {
                  value: "strict_trusted_only",
                  label: t("automation.lanGuardModeStrict"),
                },
              ]}
            />
          }
        />
      </SettingGroup>

      {/* Preset Switch Automation */}
      <SettingGroup title={t("automation.generalGroupTitle")}>
        <SettingRow
          icon={<ZapIcon />}
          iconTone={config.enabled ? "accent" : "neutral"}
          title={t("automation.enableTitle")}
          description={t("automation.enableDesc")}
          control={
            <ToggleSwitch
              checked={config.enabled}
              disabled={writeDisabled}
              title={adminTip}
              onChange={(next) => {
                if (snapshot) {
                  void persistConfig({
                    ...snapshot.config,
                    enabled: next,
                    rules: effectiveRules,
                    lan_guard: lanGuard,
                  });
                }
              }}
              ariaLabel={t("automation.enableTitle")}
            />
          }
        />

        <SettingRow
          icon={<ArrowLeftRightIcon />}
          iconTone="neutral"
          title={t("automation.fallbackTitle")}
          description={
            <>
              <div>{t("automation.fallbackDesc")}</div>
              {config.fallback === "restore_previous" &&
                preAutomationPresetName && (
                  <div className="inline-hint" style={{ marginTop: 4 }}>
                    {t("automation.preAutomationHint", {
                      preset: preAutomationPresetName,
                    })}
                  </div>
                )}
            </>
          }
          control={
            <SegmentedControl<AutomationFallback>
              size="sm"
              value={config.fallback}
              disabled={writeDisabled}
              title={adminTip}
              ariaLabel={t("automation.fallbackTitle")}
              onChange={(next) => {
                if (snapshot) {
                  void persistConfig({
                    ...snapshot.config,
                    fallback: next,
                    rules: effectiveRules,
                    lan_guard: lanGuard,
                  });
                }
              }}
              options={[
                { value: "keep_current", label: t("automation.fallbackKeep") },
                {
                  value: "switch_to_default",
                  label: t("automation.fallbackDefault"),
                },
                {
                  value: "restore_previous",
                  label: t("automation.fallbackRestore"),
                },
              ]}
            />
          }
        />
      </SettingGroup>

      {lanGuardApplyError && (
        <Banner
          tone="danger"
          icon={<AlertIcon />}
          title={t("automation.lanGuardApplyErrorTitle")}
          description={
            <>
              <div>{t("automation.lanGuardApplyErrorDesc")}</div>
              <div className="mono" style={{ marginTop: 4 }}>
                {lanGuardApplyError}
              </div>
            </>
          }
          actions={
            <Button
              size="sm"
              disabled={serviceOffline || refreshingWifi}
              onClick={() => void handleRefreshWifi()}
            >
              <RefreshIcon />
              <span>{t("automation.refreshBtn")}</span>
            </Button>
          }
        />
      )}

      {permissionRequired && (
        <Banner
          tone="warn"
          icon={<AlertIcon />}
          title={t("dash.automationStatePermRequired")}
          description={t("automation.permRequiredHint")}
          actions={
            <Button
              size="sm"
              disabled={serviceOffline || refreshingWifi}
              onClick={() => void handleRefreshWifi()}
            >
              <RefreshIcon />
              <span>{t("automation.refreshBtn")}</span>
            </Button>
          }
        />
      )}

      {!permissionRequired &&
        wifiContextRelevant &&
        runtime &&
        !wlanSupported &&
        wlanState?.type === "unavailable" && (
          <Banner
            tone="info"
            compact
            description={t("automation.wlanUnsupportedHint")}
          />
        )}

      {!wlanPermissionError && runtime?.last_error && (
        <Banner
          tone="warn"
          compact
          icon={<AlertIcon />}
          description={<span className="mono">{runtime.last_error}</span>}
        />
      )}

      {/* Unified Network Rules Table */}
      <section className="setting-group">
        <div className="setting-group-header">
          <h2 className="setting-group-title">
            {t("automation.rulesGroupTitle", {
              count: effectiveRules.length,
            })}
          </h2>
        </div>

        {effectiveRules.length === 0 ? (
          <EmptyState
            card
            icon={<ZapIcon width={28} height={28} />}
            title={t("automation.emptyTitle")}
            description={t("automation.emptyDesc")}
            actions={
              <Button
                variant="primary"
                disabled={writeDisabled}
                title={adminTip}
                onClick={openAddModal}
              >
                <PlusIcon />
                <span>{t("automation.addRuleBtn")}</span>
              </Button>
            }
          />
        ) : (
          <>
            <div className="table-card">
              <div className="rules-table-wrap">
                <table className="rules-table automation-rules-table">
                  <thead>
                    <tr>
                      <th className="col-ssid">
                        {t("automation.colCondition")}
                      </th>
                      <th className="col-preset">
                        {t("automation.colTargetPreset")}
                      </th>
                      <th className="col-enabled">
                        {t("automation.colEnabled")}
                      </th>
                      <th
                        className="col-actions"
                        aria-label={t("automation.colActions")}
                      />
                    </tr>
                  </thead>
                  <tbody>
                    {effectiveRules.map((rule, index) => {
                      const targetPreset = presetById.get(rule.target_preset_id);
                      const isMatched = matchNetworkCondition(
                        rule.condition,
                        network,
                        connectedSsids,
                      );
                      const targetText = formatNetworkConditionTarget(
                        rule.condition,
                        t,
                      );
                      const typeLabel = formatConditionTypeLabel(
                        rule.condition.type,
                        t,
                      );

                      return (
                        <tr
                          key={rule.id}
                          data-lane={rule.enabled ? "proxy" : undefined}
                          className={`rule-row ${!rule.enabled ? "is-disabled" : ""}`}
                        >
                          <td className="col-ssid">
                            <div className="automation-ssid-cell">
                              <Badge tone="neutral">{typeLabel}</Badge>
                              <span
                                className={`automation-ssid-name ${
                                  rule.condition.type === "network_category"
                                    ? ""
                                    : "mono"
                                }`}
                                title={targetText}
                              >
                                {targetText}
                              </span>
                              {rule.name && rule.name.trim() && (
                                <span
                                  className="automation-rule-name"
                                  title={rule.name}
                                >
                                  {rule.name}
                                </span>
                              )}
                              {isMatched && (
                                <Badge tone="accent">
                                  {t("automation.badgeMatched")}
                                </Badge>
                              )}
                            </div>
                          </td>
                          <td className="col-preset">
                            <div className="automation-preset-cell">
                              {targetPreset ? (
                                <Badge tone="info">{targetPreset.name}</Badge>
                              ) : (
                                <Badge tone="danger">
                                  {t("automation.badgeMissingPreset")}
                                </Badge>
                              )}
                              {rule.trusted_for_lan && (
                                <Badge tone="accent">
                                  {t("automation.badgeLanTrusted")}
                                </Badge>
                              )}
                            </div>
                          </td>
                          <td className="col-enabled">
                            <ToggleSwitch
                              size="sm"
                              checked={rule.enabled}
                              disabled={writeDisabled}
                              title={adminTip}
                              onChange={(next) => handleToggleRule(rule, next)}
                              ariaLabel={
                                rule.name?.trim() || `${typeLabel}: ${targetText}`
                              }
                            />
                          </td>
                          <td className="col-actions">
                            <div className="rule-actions-cell">
                              <button
                                type="button"
                                className="rule-icon-btn"
                                disabled={writeDisabled || index === 0}
                                title={t("automation.moveUpBtn")}
                                aria-label={t("automation.moveUpBtn")}
                                onClick={() => handleMoveRule(index, -1)}
                              >
                                <ArrowUpIcon width={14} height={14} />
                              </button>
                              <button
                                type="button"
                                className="rule-icon-btn"
                                disabled={
                                  writeDisabled ||
                                  index === effectiveRules.length - 1
                                }
                                title={t("automation.moveDownBtn")}
                                aria-label={t("automation.moveDownBtn")}
                                onClick={() => handleMoveRule(index, 1)}
                              >
                                <ArrowDownIcon width={14} height={14} />
                              </button>
                              <button
                                type="button"
                                className="rule-icon-btn"
                                disabled={writeDisabled}
                                title={getAdminRequiredTooltip(t, adminLocked, {
                                  actionLabel: t("presets.editBtn"),
                                  fallbackTitle: t("presets.editBtn"),
                                })}
                                aria-label={t("presets.editBtn")}
                                onClick={() => openEditModal(rule)}
                              >
                                <EditIcon width={15} height={15} />
                              </button>
                              <button
                                type="button"
                                className="rule-icon-btn is-danger"
                                disabled={writeDisabled}
                                title={getAdminRequiredTooltip(t, adminLocked, {
                                  actionLabel: t("presets.deleteBtn"),
                                  fallbackTitle: t("presets.deleteBtn"),
                                })}
                                aria-label={t("presets.deleteBtn")}
                                onClick={() => setPendingDelete(rule)}
                              >
                                <TrashIcon width={15} height={15} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="inline-hint" style={{ marginTop: 10 }}>
              {t("automation.rulesPriorityHint")}
            </div>
          </>
        )}
      </section>

      {/* Add / Edit Network Rule Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        preventClose={saving}
        cardClassName="is-compact"
        title={
          editingRule
            ? t("automation.modalEditTitle")
            : t("automation.modalAddTitle")
        }
        headerActions={
          <Button
            size="sm"
            disabled={saving}
            onClick={() => setModalOpen(false)}
          >
            {t("common.close")}
          </Button>
        }
      >
        <form
          className="modal-form"
          onSubmit={(ev) => void handleSubmitRuleModal(ev)}
        >
          <div className="modal-body">
            <div className="form-grid">
              <div className="field span-2">
                <label className="field-label">
                  {t("automation.conditionTypeLabel")}
                </label>
                <CustomSelect
                  fullWidth
                  value={condType}
                  onChange={handleConditionTypeChange}
                  options={conditionTypeOptions}
                />
              </div>

              {condType === "wifi_ssid" && (
                <div className="field span-2">
                  <label className="field-label">
                    {t("automation.ssidLabel")}
                  </label>
                  <div className="automation-ssid-input-row">
                    <input
                      className="input mono"
                      type="text"
                      required
                      value={valueInput}
                      onChange={(e) => setValueInput(e.target.value)}
                      placeholder={t("automation.ssidPlaceholder")}
                    />
                  </div>
                  {connectedSsids.length > 0 && (
                    <div className="automation-chip-list">
                      <span className="inline-hint">
                        {t("automation.fillChipHint")}
                      </span>
                      {connectedSsids.map((ssid) => (
                        <Button
                          key={ssid}
                          size="sm"
                          disabled={saving}
                          onClick={() => setValueInput(ssid)}
                        >
                          {ssid}
                        </Button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {condType === "default_gateway" && (
                <div className="field span-2">
                  <label className="field-label">
                    {t("automation.gatewayLabel")}
                  </label>
                  <div className="automation-ssid-input-row">
                    <input
                      className="input mono"
                      type="text"
                      required
                      value={valueInput}
                      onChange={(e) => setValueInput(e.target.value)}
                      placeholder={t("automation.gatewayPlaceholder")}
                    />
                  </div>
                  {activeGateways.length > 0 && (
                    <div className="automation-chip-list">
                      <span className="inline-hint">
                        {t("automation.fillChipHint")}
                      </span>
                      {activeGateways.map((gw) => (
                        <Button
                          key={gw}
                          size="sm"
                          disabled={saving}
                          onClick={() => setValueInput(gw)}
                        >
                          <span className="mono">{gw}</span>
                        </Button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {condType === "local_subnet" && (
                <div className="field span-2">
                  <label className="field-label">
                    {t("automation.subnetLabel")}
                  </label>
                  <div className="automation-ssid-input-row">
                    <input
                      className="input mono"
                      type="text"
                      required
                      value={valueInput}
                      onChange={(e) => setValueInput(e.target.value)}
                      placeholder={t("automation.subnetPlaceholder")}
                    />
                  </div>
                  {activeCidrs.length > 0 && (
                    <div className="automation-chip-list">
                      <span className="inline-hint">
                        {t("automation.fillChipHint")}
                      </span>
                      {activeCidrs.map((cidr) => (
                        <Button
                          key={cidr}
                          size="sm"
                          disabled={saving}
                          onClick={() => setValueInput(cidr)}
                        >
                          <span className="mono">{cidr}</span>
                        </Button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {condType === "adapter" && (
                <>
                  <div className="field span-2">
                    <label className="field-label">
                      {t("automation.adapterLabel")}
                    </label>
                    <div className="automation-ssid-input-row">
                      <input
                        className="input"
                        type="text"
                        required
                        value={valueInput}
                        onChange={(e) => setValueInput(e.target.value)}
                        placeholder={t("automation.adapterPlaceholder")}
                      />
                    </div>
                    {activeAdapters.length > 0 && (
                      <div className="automation-chip-list">
                        <span className="inline-hint">
                          {t("automation.fillChipHint")}
                        </span>
                        {activeAdapters.map((ad, idx) => (
                          <Button
                            key={`${ad.friendly_name}-${idx}`}
                            size="sm"
                            disabled={saving}
                            onClick={() => setValueInput(ad.friendly_name)}
                          >
                            <span>
                              {ad.friendly_name}
                              {ad.is_vpn_like
                                ? ` (${t("automation.ctxVpnTag")})`
                                : ""}
                            </span>
                          </Button>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="field span-2">
                    <label className="field-label">
                      {t("automation.adapterMatchModeLabel")}
                    </label>
                    <SegmentedControl<AdapterMatchMode>
                      size="sm"
                      value={adapterMatchMode}
                      onChange={setAdapterMatchMode}
                      ariaLabel={t("automation.adapterMatchModeLabel")}
                      options={[
                        {
                          value: "contains",
                          label: t("automation.matchContains"),
                        },
                        { value: "exact", label: t("automation.matchExact") },
                      ]}
                    />
                  </div>
                </>
              )}

              {condType === "dns_suffix" && (
                <div className="field span-2">
                  <label className="field-label">
                    {t("automation.dnsSuffixLabel")}
                  </label>
                  <div className="automation-ssid-input-row">
                    <input
                      className="input mono"
                      type="text"
                      required
                      value={valueInput}
                      onChange={(e) => setValueInput(e.target.value)}
                      placeholder={t("automation.dnsSuffixPlaceholder")}
                    />
                  </div>
                  {activeDnsSuffixes.length > 0 && (
                    <div className="automation-chip-list">
                      <span className="inline-hint">
                        {t("automation.fillChipHint")}
                      </span>
                      {activeDnsSuffixes.map((suffix) => (
                        <Button
                          key={suffix}
                          size="sm"
                          disabled={saving}
                          onClick={() => setValueInput(suffix)}
                        >
                          <span className="mono">{suffix}</span>
                        </Button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {condType === "network_category" && (
                <div className="field span-2">
                  <label className="field-label">
                    {t("automation.categoryLabel")}
                  </label>
                  <SegmentedControl<NetworkProfileCategory>
                    size="sm"
                    value={categoryInput}
                    onChange={setCategoryInput}
                    ariaLabel={t("automation.categoryLabel")}
                    options={[
                      {
                        value: "public",
                        label: t("automation.categoryPublic"),
                      },
                      {
                        value: "private",
                        label: t("automation.categoryPrivate"),
                      },
                      {
                        value: "domain",
                        label: t("automation.categoryDomain"),
                      },
                    ]}
                  />
                </div>
              )}

              <div className="field span-2">
                <label className="field-label">
                  {t("automation.ruleNameLabel")}
                </label>
                <input
                  className="input"
                  type="text"
                  value={ruleNameInput}
                  onChange={(e) => setRuleNameInput(e.target.value)}
                  placeholder={t("automation.ruleNamePlaceholder")}
                />
              </div>

              <div className="field span-2">
                <label className="field-label">
                  {t("automation.targetPresetLabel")}
                </label>
                <CustomSelect
                  fullWidth
                  value={targetPresetId}
                  onChange={setTargetPresetId}
                  options={presetOptions}
                />
              </div>

              <div className="span-2 switch-row">
                <div>
                  <div className="switch-title">
                    {t("automation.trustedForLanTitle")}
                  </div>
                  <div className="switch-desc">
                    {t("automation.trustedForLanDesc")}
                  </div>
                </div>
                <ToggleSwitch
                  checked={trustedForLan}
                  onChange={setTrustedForLan}
                  ariaLabel={t("automation.trustedForLanTitle")}
                />
              </div>

              <div className="span-2 switch-row">
                <div>
                  <div className="switch-title">
                    {t("automation.ruleEnabledTitle")}
                  </div>
                  <div className="switch-desc">
                    {t("automation.ruleEnabledDesc")}
                  </div>
                </div>
                <ToggleSwitch
                  checked={ruleEnabled}
                  onChange={setRuleEnabled}
                  ariaLabel={t("automation.ruleEnabledTitle")}
                />
              </div>
            </div>
          </div>

          <div className="modal-footer">
            {modalError && (
              <div
                className="inline-hint danger selectable"
                style={{ flex: "1 0 100%", marginTop: 0 }}
              >
                {modalError}
              </div>
            )}
            <Button disabled={saving} onClick={() => setModalOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="primary" disabled={writeDisabled}>
              {saving ? t("automation.savingBtn") : t("automation.saveRuleBtn")}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation Modal */}
      <Modal
        open={Boolean(pendingDelete)}
        onClose={() => setPendingDelete(null)}
        preventClose={saving}
        cardClassName="is-compact"
        title={t("automation.confirmDeleteTitle")}
        bodyClassName="modal-body-pad"
        footer={
          <>
            <Button disabled={saving} onClick={() => setPendingDelete(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={writeDisabled}
              onClick={() => void handleConfirmDelete()}
            >
              {t("presets.deleteBtn")}
            </Button>
          </>
        }
      >
        {pendingDelete &&
          t("automation.confirmDeleteDesc", {
            ssid: getConditionLabelForConfirm(pendingDelete, t),
          })}
      </Modal>
    </>
  );
}
