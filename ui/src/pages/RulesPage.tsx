import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type FormEvent,
} from "react";
import { api } from "../api";
import {
  buildCustomProxyGroupOptions,
  canSeedRuleTargetAsGroupMember,
  collectCustomProxyGroupReferenceInfo,
  collectCustomProxyGroupReservedNames,
  formatCustomProxyGroupCountSummary,
  suggestCustomProxyGroupName,
} from "../customProxyGroupHelpers";
import type { TranslationKey } from "../i18n";
import {
  getAdminReadOnlyTooltip,
  getAdminRequiredTooltip,
  isStandardUserAdminLocked,
} from "../adminTooltip";
import {
  buildBatchRulesFromDraft,
  buildExistingRuleTargetKeySet,
  canAddMorePickerTargets,
  countActiveAdvancedRuleOptions,
  createTargetPickTracker,
  deriveTargetDisplayName,
  detectCliTargetHint,
  insertMultilineProcessPaste,
  normalizeTargetKey,
  parseBatchManualTargets,
  resolveInboundAuthPayload,
  resolveRuleFormTargets,
  shouldAutofillRuleName,
  type BatchRuleTarget,
  type TargetPickTracker,
} from "../ruleFormHelpers";
import {
  looksInspectableRuleTargetPath,
  stripOuterQuotesIfLocalFilePath,
  type RuleMutationCoordinator,
} from "../ruleMutationCoordinator";
import {
  formatPresetConflictError,
  getStatusPresetToken,
  isPresetChangedConflict,
} from "../presetConflict";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  MAX_BATCH_RULES,
  MAX_CUSTOM_LISTENERS,
  MAX_SPLIT_LANES_PER_RULE,
  PASSWORD_MASK,
  crossProfileNodeMihomoName,
  customProxyMihomoName,
  formatCrossProfileTargetDisplay,
  formatProxyProtocolLabel,
  isCrossProfileMihomoName,
  parseCrossProfileNodeMihomoName,
  parseCrossProfileProviderNodeMihomoName,
  parseCustomProxyMihomoName,
  type AppRule,
  type AppSplitLaneRule,
  type CustomListenerConfig,
  type CustomListenerRuntimeStatus,
  type CustomProxyGroupConfig,
  type CustomProxyGroupType,
  type EngineStatus,
  type FlowTargetCriteria,
  type InboundListenScope,
  type InboundListenerProtocol,
  type InstalledAppInfo,
  type Locale,
  type MatchMode,
  type MihomoConfig,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type PresetConcurrencyToken,
  type ProcessFilterCombineMode,
  type ProfileBindableNodesEntry,
  type ProxyServerConfig,
  type ResolvedRuleTarget,
  type RuleAction,
  type RunningProcessInfo,
  type RunningProcessInstance,
  type SplitLaneCombineMode,
  type WslProxyConfig,
} from "../types";
import {
  getRuleQuicUnsupportedReason,
  resolveFinalAllowQuicForRuleSave,
} from "../connectionDiagnostics";
import {
  evaluateAppendTargetToScope,
  type PendingRuleCreateJump,
  type PendingRuleEditJump,
  type PendingSplitLaneJump,
} from "../lineageHelpers";
import {
  MAX_PROCESS_FILTER_CWD_PREFIXES,
  MAX_PROCESS_FILTER_PATTERNS,
  MAX_PROCESS_FILTER_PATTERN_CHARS,
  buildAndValidateProcessFilter,
  computeEffectiveProcessFilter,
  formatProcessFilterSummary,
  hasActiveProcessFilter,
  normalizeCwdPrefixInput,
  normalizeProcessFilterArrays,
  resolvePickerProcessAction,
  suggestProcessFilterFromInstance,
  type ProcessFilterValidationErrorCode,
} from "../processFilterHelpers";
import {
  SPLIT_LANE_DOMAIN_PRESETS,
  SPLIT_LANE_QUICK_PROCESSES,
  canAddSplitLane,
  formatFlowTargetScopeSummary,
  formatSplitLaneTargetLabel,
  formatSplitLanesTooltip,
  hasActiveFlowTargetScope,
  canRuleUseSplitLanes,
  parseAndValidateFlowTargetScope,
  parseSplitLaneTokens,
  reorderSplitLanes,
  resolveSplitLanesForRuleSave,
  shouldShowKillSwitchSplitWarning,
  type FlowTargetScopeValidationError,
  type SplitLanePresetId,
  type SplitLaneValidationError,
} from "../splitLaneHelpers";
import {
  AlertIcon,
  CheckCircleIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  CpuIcon,
  DownloadIcon,
  EditIcon,
  FileIcon,
  FolderIcon,
  GlobeIcon,
  InfoIcon,
  LayersIcon,
  LockIcon,
  PlusIcon,
  RefreshIcon,
  RouteIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  TrashIcon,
  UnlockIcon,
  ZapIcon,
} from "../components/Icons";
import {
  buildSplitLaneDraftNameForDomain,
  buildAndValidateExitGuardConfig,
  countryCodeToFlagEmoji,
  createDefaultExitGuardDraft,
  EXIT_GUARD_AI_SERVICES,
  EXIT_GUARD_ALLOWED_INTERVALS,
  EXIT_GUARD_COMMON_COUNTRIES,
  getExitGuardPhaseBadgeMeta,
  isExitGuardDriftTriggered,
  type ExitGuardDraft,
} from "../exitGuardHelpers";
import {
  CustomProxyGroupModal,
  type CustomProxyGroupModalDraft,
} from "../components/CustomProxyGroupModal";
import { RuleAppIcon } from "../components/RuleAppIcon";
import { RuleExitProbeBadge } from "../components/RuleExitProbeBadge";
import { ShimsTabPanel } from "../components/ShimsTabPanel";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  HelpTooltip,
  Modal,
  PageHeader,
  SearchInput,
  SegmentedControl,
  SettingRow,
  SubTabBar,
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

function formatPickerAliases(aliases: string[] | undefined, query: string): string | null {
  if (!aliases || aliases.length === 0) return null;
  const q = query.trim().toLowerCase();
  const ordered = q
    ? [...aliases].sort((a, b) => {
        const aHit = a.toLowerCase().includes(q) ? 0 : 1;
        const bHit = b.toLowerCase().includes(q) ? 0 : 1;
        return aHit - bHit;
      })
    : aliases;
  const maxShown = 3;
  const head = ordered.slice(0, maxShown).join(" / ");
  const extra = ordered.length - maxShown;
  return extra > 0 ? `${head} (+${extra})` : head;
}

export type RulesSubTab = "apps" | "shims" | "inbounds";

interface RulesPageProps {
  status: EngineStatus | null;
  rulesSubTab?: RulesSubTab;
  onSubTabChange?: (tab: RulesSubTab) => void;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  isElevated: boolean | null;
  relaunchingAdmin: boolean;
  onRelaunchAsAdmin: () => void;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  profiles?: MihomoProfile[];
  profileBindableNodes?: ProfileBindableNodesEntry[];
  openNewRuleSignal: number;
  onConsumeOpenNewRule: () => void;
  pendingSplitLaneJump?: PendingSplitLaneJump | null;
  onConsumePendingSplitLaneJump?: () => void;
  pendingRuleCreateJump?: PendingRuleCreateJump | null;
  onConsumePendingRuleCreateJump?: () => void;
  pendingRuleEditJump?: PendingRuleEditJump | null;
  onConsumePendingRuleEditJump?: () => void;
  onProbeRuleExit?: (ruleId: string) => Promise<void>;
  onAcceptRuleExitBaseline?: (ruleId: string) => Promise<void>;
  onPauseRuleExitGuard?: (ruleId: string, durationMinutes: number) => Promise<void>;
  locale?: Locale;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onRefreshMihomoProxies?: (force?: boolean) => Promise<void>;
  onProxyMutated?: () => void;
  onSaveMihomoPatch?: (patch: Partial<MihomoConfig>) => Promise<boolean>;
  mihomoPending?: boolean;
  ruleCoordinator: RuleMutationCoordinator;
  pendingRuleOps: Record<string, boolean>;
  onScrollTop: () => void;
  onError: (msg: string | null) => void;
}

type BlockProtectionState =
  | "dynamic_process_name"
  | "disabled"
  | "wfp_unsynced"
  | "wfp_persistent"
  | "service_fallback";

function resolveBlockProtectionState(
  rule: AppRule,
  status: EngineStatus | null,
): BlockProtectionState {
  if (
    rule.match_mode === "process_name" ||
    hasActiveProcessFilter(rule.process_filter) ||
    hasActiveFlowTargetScope(rule.target_scope)
  ) {
    return "dynamic_process_name";
  }
  if (!rule.enabled) {
    return "disabled";
  }
  if (Boolean(status?.wfp_error)) {
    return "wfp_unsynced";
  }
  if (Boolean(status?.wfp_active) && (status?.persistent_kill_switch_rules ?? 0) > 0) {
    return "wfp_persistent";
  }
  return "service_fallback";
}

export function RulesPage({
  status,
  rulesSubTab = "apps",
  onSubTabChange = () => {},
  serviceOffline,
  adminUnavailable,
  isElevated,
  relaunchingAdmin,
  onRelaunchAsAdmin,
  mihomoProxiesSnap,
  profiles = [],
  profileBindableNodes = [],
  openNewRuleSignal,
  onConsumeOpenNewRule,
  pendingSplitLaneJump = null,
  onConsumePendingSplitLaneJump,
  pendingRuleCreateJump = null,
  onConsumePendingRuleCreateJump,
  pendingRuleEditJump = null,
  onConsumePendingRuleEditJump,
  onProbeRuleExit,
  onAcceptRuleExitBaseline,
  onPauseRuleExitGuard,
  locale = "zh-CN",
  t,
  onRefreshStatus,
  onRefreshMihomoProxies,
  onProxyMutated,
  onSaveMihomoPatch = async () => false,
  mihomoPending = false,
  ruleCoordinator,
  pendingRuleOps,
  onScrollTop,
  onError,
}: RulesPageProps) {
  const adminLocked = isStandardUserAdminLocked(serviceOffline, isElevated);
  const adminTip = getAdminRequiredTooltip(t, adminLocked);
  const adminReadOnlyTip = getAdminReadOnlyTooltip(t, adminLocked);
  const adminUac = adminLocked && !serviceOffline;
  const adminActionDisabled = (extra = false) =>
    extra || (adminUac ? relaunchingAdmin : adminUnavailable);
  const processReqSeqRef = useRef(0);
  const installedReqSeqRef = useRef(0);
  const inspectPathReqSeqRef = useRef(0);
  const ruleFormEpochRef = useRef(0);
  const mountedRef = useRef(true);
  const targetPickTrackerRef = useRef<TargetPickTracker | null>(null);
  const directBypassGroupRef = useRef<HTMLDivElement | null>(null);
  const wslGroupRef = useRef<HTMLDivElement | null>(null);
  const lanTargetsTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const wslSavedNoticeTimerRef = useRef<number | null>(null);
  const ignoreStaleDirectBypassKeyRef = useRef<string | null>(null);
  const targetMenuAnchorRef = useRef<HTMLDivElement | null>(null);
  const targetPatternInputRef = useRef<HTMLInputElement | null>(null);
  const formPresetTokenRef = useRef<PresetConcurrencyToken | undefined>(undefined);

  const [showRuleForm, setShowRuleForm] = useState(false);
  const [ruleFormTab, setRuleFormTab] = useState<"basic" | "advanced">("basic");
  const [ruleFormError, setRuleFormError] = useState<string | null>(null);
  const [batchTargets, setBatchTargets] = useState<BatchRuleTarget[]>([]);
  const [pickerDraftTargets, setPickerDraftTargets] = useState<BatchRuleTarget[]>([]);
  const [pickerSelectionMode, setPickerSelectionMode] = useState<"multi" | "single">("multi");
  const [ruleId, setRuleId] = useState<string>(() => crypto.randomUUID());
  const [editingRule, setEditingRule] = useState(false);
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleName, setRuleName] = useState("");
  const [matchMode, setMatchMode] = useState<MatchMode>("executable_path");
  const [pattern, setPattern] = useState("");
  const [actionType, setActionType] = useState<"proxy" | "direct" | "block">("proxy");
  const [ruleTargetSource, setRuleTargetSource] = useState("");
  const [ruleMihomoTarget, setRuleMihomoTarget] = useState("");
  const [includeChildren, setIncludeChildren] = useState(true);
  const [killSwitch, setKillSwitch] = useState(false);
  const [allowQuic, setAllowQuic] = useState(false);
  const [bypassTailscale, setBypassTailscale] = useState(false);
  const [bypassLanDirect, setBypassLanDirect] = useState(false);
  const [pfOpen, setPfOpen] = useState(false);
  const [pfCmdPatterns, setPfCmdPatterns] = useState<string[]>([]);
  const [pfCmdInput, setPfCmdInput] = useState("");
  const [pfCwdPrefixes, setPfCwdPrefixes] = useState<string[]>([]);
  const [pfCwdInput, setPfCwdInput] = useState("");
  const [pfCombineMode, setPfCombineMode] = useState<ProcessFilterCombineMode>("all");
  const [pfFormError, setPfFormError] = useState<string | null>(null);
  const [expandedPickerExes, setExpandedPickerExes] = useState<Record<string, boolean>>({});
  const [pickerForFilterOnly, setPickerForFilterOnly] = useState(false);

  const effectiveProcessFilter = useMemo(
    () =>
      computeEffectiveProcessFilter({
        cmdlinePatterns: pfCmdPatterns,
        cmdlineInput: pfCmdInput,
        cwdPrefixes: pfCwdPrefixes,
        cwdInput: pfCwdInput,
        combineMode: pfCombineMode,
      }),
    [pfCmdPatterns, pfCmdInput, pfCwdPrefixes, pfCwdInput, pfCombineMode],
  );
  const isRuleFormProcessFilterActive =
    matchMode !== "package_family" && effectiveProcessFilter.isActive;
  const [splitLanes, setSplitLanes] = useState<AppSplitLaneRule[]>([]);
  const [showSplitLanes, setShowSplitLanes] = useState(false);
  const [editingSplitLaneId, setEditingSplitLaneId] = useState<string | null>(null);
  const [splitLaneIsNew, setSplitLaneIsNew] = useState(false);
  const [splitLaneName, setSplitLaneName] = useState("");
  const [splitLaneEnabled, setSplitLaneEnabled] = useState(true);
  const [splitLaneChildProcsText, setSplitLaneChildProcsText] = useState("");
  const [splitLaneDomainsText, setSplitLaneDomainsText] = useState("");
  const [splitLanePresets, setSplitLanePresets] = useState<string[]>([]);
  const [splitLaneIpTargetsText, setSplitLaneIpTargetsText] = useState("");
  const [splitLanePortsText, setSplitLanePortsText] = useState("");
  const [splitLanePreviewPresetId, setSplitLanePreviewPresetId] = useState<string | null>(null);
  const [splitLaneCombineMode, setSplitLaneCombineMode] = useState<SplitLaneCombineMode>("any");
  const [splitLaneTargetType, setSplitLaneTargetType] = useState<"builtin_auto" | "proxy" | "direct" | "block">("builtin_auto");
  const [splitLaneTargetSource, setSplitLaneTargetSource] = useState("");
  const [splitLaneProxyTarget, setSplitLaneProxyTarget] = useState("");
  const [splitLaneFormError, setSplitLaneFormError] = useState<string | null>(null);
  const [targetScopeMode, setTargetScopeMode] = useState<"all" | "matched">("all");
  const [targetScopeHostsText, setTargetScopeHostsText] = useState("");
  const [targetScopePresets, setTargetScopePresets] = useState<string[]>([]);
  const [targetScopePortsText, setTargetScopePortsText] = useState("");
  const [targetScopeFormError, setTargetScopeFormError] = useState<string | null>(null);
  const [targetScopeAppendWarn, setTargetScopeAppendWarn] = useState<string | null>(null);
  const isTargetScopeActive =
    (actionType === "proxy" || actionType === "block") &&
    targetScopeMode === "matched";
  const [exitGuardDraft, setExitGuardDraft] = useState<ExitGuardDraft>(() =>
    createDefaultExitGuardDraft(null),
  );
  const [showExitGuard, setShowExitGuard] = useState(false);
  const [exitGuardFallbackSource, setExitGuardFallbackSource] = useState("");
  const [exitGuardFormError, setExitGuardFormError] = useState<string | null>(null);
  const [probingRuleIds, setProbingRuleIds] = useState<Record<string, boolean>>({});
  const [probeCooldownUntil, setProbeCooldownUntil] = useState<Record<string, number>>({});
  const [guardActionPending, setGuardActionPending] = useState<Record<string, boolean>>({});
  const [sysUpdaterQuickPending, setSysUpdaterQuickPending] = useState(false);
  const [wslConfigOpen, setWslConfigOpen] = useState(false);
  const [wslSaving, setWslSaving] = useState(false);
  const [wslRefreshing, setWslRefreshing] = useState(false);
  const [wslCopied, setWslCopied] = useState(false);
  const [wslError, setWslError] = useState<string | null>(null);
  const [wslModalError, setWslModalError] = useState<string | null>(null);
  const [wslSavedNotice, setWslSavedNotice] = useState<string | null>(null);
  const [wslDraft, setWslDraft] = useState<WslProxyConfig | null>(null);
  const [wslPortInput, setWslPortInput] = useState("7898");

  // Shared Direct Bypass Policy state (Modal)
  const [directBypassModalOpen, setDirectBypassModalOpen] = useState(false);
  const [customGroupModalOpen, setCustomGroupModalOpen] = useState(false);
  const [customGroupModalEditing, setCustomGroupModalEditing] =
    useState<CustomProxyGroupConfig | null>(null);
  const [customGroupModalDraft, setCustomGroupModalDraft] =
    useState<CustomProxyGroupModalDraft | null>(null);
  const [lanTargetsText, setLanTargetsText] = useState("");
  const [excludeDefaultGateway, setExcludeDefaultGateway] = useState(true);
  const [allowDuringKillSwitch, setAllowDuringKillSwitch] = useState(false);
  const [directBypassDirty, setDirectBypassDirty] = useState(false);
  const [directBypassSaving, setDirectBypassSaving] = useState(false);
  const [directBypassSavedNotice, setDirectBypassSavedNotice] = useState<string | null>(null);
  const [directBypassError, setDirectBypassError] = useState<string | null>(null);

  // Main Mixed Port modal & copy state
  const [mixedModalOpen, setMixedModalOpen] = useState(false);
  const [mixedPortInput, setMixedPortInput] = useState("7897");
  const [mixedAllowLanDraft, setMixedAllowLanDraft] = useState(false);
  const [mixedCopyLanNote, setMixedCopyLanNote] = useState<string | null>(null);
  const mixedCopyLanNoteTimerRef = useRef<number | null>(null);
  const [mixedModalError, setMixedModalError] = useState<string | null>(null);
  const [mixedUrlCopied, setMixedUrlCopied] = useState(false);
  const [mixedEnvCopied, setMixedEnvCopied] = useState(false);
  const [mixedSavedNotice, setMixedSavedNotice] = useState<string | null>(null);
  const mixedSavedNoticeTimerRef = useRef<number | null>(null);

  // Custom Inbound Listeners state
  const [inboundModalOpen, setInboundModalOpen] = useState(false);
  const [editingInboundId, setEditingInboundId] = useState<string | null>(null);
  const [editingInboundHasAuth, setEditingInboundHasAuth] = useState(false);
  const [inboundName, setInboundName] = useState("");
  const [inboundProtocol, setInboundProtocol] = useState<InboundListenerProtocol>("mixed");
  const [inboundPortInput, setInboundPortInput] = useState("7899");
  const [inboundScope, setInboundScope] = useState<InboundListenScope>("loopback");
  const [inboundUdp, setInboundUdp] = useState(true);
  const [inboundUsername, setInboundUsername] = useState("");
  const [inboundPassword, setInboundPassword] = useState("");
  const [inboundTarget, setInboundTarget] = useState("");
  const [inboundBypassLan, setInboundBypassLan] = useState(true);
  const [inboundFailClosed, setInboundFailClosed] = useState(false);
  const [inboundEnabledDraft, setInboundEnabledDraft] = useState(true);
  const [inboundModalError, setInboundModalError] = useState<string | null>(null);
  const [inboundSaving, setInboundSaving] = useState(false);
  const [inboundRowPendingId, setInboundRowPendingId] = useState<string | null>(null);
  const [inboundListError, setInboundListError] = useState<string | null>(null);
  const [inboundSavedNotice, setInboundSavedNotice] = useState<string | null>(null);
  const [inboundCopiedId, setInboundCopiedId] = useState<string | null>(null);
  const [inboundCopyLanNote, setInboundCopyLanNote] = useState<string | null>(null);
  const [deleteInboundTarget, setDeleteInboundTarget] = useState<CustomListenerConfig | null>(null);
  const [inboundDeleting, setInboundDeleting] = useState(false);
  const [shimsCount, setShimsCount] = useState<number | undefined>(undefined);
  const inboundSavedNoticeTimerRef = useRef<number | null>(null);
  const inboundCopyLanNoteTimerRef = useRef<number | null>(null);

  // App / Process picker modal state
  const [showProcessPicker, setShowProcessPicker] = useState(false);
  const [pickerTab, setPickerTab] = useState<"installed" | "processes">("installed");
  const [installedApps, setInstalledApps] = useState<InstalledAppInfo[]>([]);
  const [installedAppsLoading, setInstalledAppsLoading] = useState(false);
  const [installedAppsError, setInstalledAppsError] = useState<string | null>(null);
  const [installedAppsLoaded, setInstalledAppsLoaded] = useState(false);
  const [installedSearch, setInstalledSearch] = useState("");
  const [installedKindFilter, setInstalledKindFilter] = useState<"all" | "msix" | "desktop">("all");
  const [showHiddenMsix, setShowHiddenMsix] = useState(false);
  const [processList, setProcessList] = useState<RunningProcessInfo[]>([]);
  const [processPickerLoading, setProcessPickerLoading] = useState(false);
  const [processPickerError, setProcessPickerError] = useState<string | null>(null);
  const [processesLoaded, setProcessesLoaded] = useState(false);
  const [processSearch, setProcessSearch] = useState("");
  const [inspectedTargetState, setInspectedTargetState] = useState<{
    sourcePattern: string;
    sourceMatchMode: MatchMode;
    target: ResolvedRuleTarget;
  } | null>(null);
  const [resolvedFileNotice, setResolvedFileNotice] = useState<string | null>(null);
  const [showManualTargetEditor, setShowManualTargetEditor] = useState(false);
  const [showTargetMenu, setShowTargetMenu] = useState(false);
  const [showAdvancedNet, setShowAdvancedNet] = useState(false);
  const [targetMissingError, setTargetMissingError] = useState(false);
  const [targetPicking, setTargetPicking] = useState(false);
  const [formSubmitting, setFormSubmitting] = useState(false);
  const ruleSaving = formSubmitting || Boolean(pendingRuleOps[ruleId]);

  if (!targetPickTrackerRef.current) {
    targetPickTrackerRef.current = createTargetPickTracker((picking) => {
      if (mountedRef.current) {
        setTargetPicking(picking);
      }
    });
  }
  const targetPickTracker = targetPickTrackerRef.current;

  const ruleNameRef = useRef(ruleName);
  ruleNameRef.current = ruleName;
  const ruleNameManuallyEditedRef = useRef(false);
  const patternRef = useRef(pattern);
  patternRef.current = pattern;
  const installedAppsRef = useRef(installedApps);
  installedAppsRef.current = installedApps;

  const inspectedTargetSuggestion =
    inspectedTargetState &&
    inspectedTargetState.sourcePattern === pattern &&
    inspectedTargetState.sourceMatchMode === matchMode
      ? inspectedTargetState.target
      : null;

  const rules = status?.config.rules ?? [];
  const proxies = status?.config.proxies ?? [];
  const hasActiveProfile = Boolean(status?.mihomo?.has_profile);
  const ruleEditorOpen = showRuleForm || editingRule;
  const resolvedFormTargets = useMemo(
    () =>
      resolveRuleFormTargets({
        editingRule,
        batchTargets,
        matchMode,
        pattern,
        ruleName,
      }),
    [editingRule, batchTargets, matchMode, pattern, ruleName],
  );
  const isBatchMode = resolvedFormTargets.isBatch;
  const hasBatchCard = !editingRule && batchTargets.length > 1;
  const pickerMultiSelect =
    !editingRule && !pickerForFilterOnly && pickerSelectionMode === "multi";
  const existingRuleTargetKeySet = useMemo(
    () => buildExistingRuleTargetKeySet(rules),
    [rules],
  );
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

  const defaultWslConfig: WslProxyConfig = {
    enabled: false,
    mode: "port",
    target_override: null,
    fallback_proxy_id: null,
    proxy_dns: true,
    bypass_lan: true,
    port_enabled: true,
    port: 7898,
  };
  const savedWslConfig = status?.config.wsl_proxy ?? defaultWslConfig;
  const wslStatus = status?.wsl_status;
  const wslConfig = wslConfigOpen ? (wslDraft ?? savedWslConfig) : savedWslConfig;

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

  const wslCoreStopped = Boolean(
    !serviceOffline && status?.mihomo && !status.mihomo.running,
  );

  const wslEffectiveLabel = (() => {
    if (!savedWslConfig.enabled) {
      return t("rules.wslStateDisabled");
    }
    if (serviceOffline) {
      return t("rules.wslStateCoreStopped");
    }
    if (wslCoreStopped) {
      return t("rules.wslStateCoreStopped");
    }
    if (wslStatus?.active_port) {
      return t("rules.wslStatePortOnly", { port: wslStatus.active_port });
    }
    return t("rules.wslStateWaiting");
  })();

  const wslEffectiveTone = !savedWslConfig.enabled
    ? "neutral"
    : serviceOffline
      ? "neutral"
      : wslCoreStopped
        ? "warn"
        : wslStatus?.active_port
          ? "accent"
          : "warn";

  const wslAdapterCidrs = (wslStatus?.adapters ?? []).map((a) => a.subnet_cidr);
  const wslEnvPort = wslStatus?.active_port ?? savedWslConfig.port;
  const wslEnvSnippet =
    wslStatus?.detected_network_mode === "mirrored"
      ? `export http_proxy=http://127.0.0.1:${wslEnvPort} https_proxy=http://127.0.0.1:${wslEnvPort} all_proxy=socks5h://127.0.0.1:${wslEnvPort}`
      : `HOST_IP=$(ip -4 route show default | awk '$2=="via" {print $3; exit}') && [ -n "\${HOST_IP}" ] && export http_proxy=http://\${HOST_IP}:${wslEnvPort} https_proxy=http://\${HOST_IP}:${wslEnvPort} all_proxy=socks5h://\${HOST_IP}:${wslEnvPort}`;

  const wslDescription = (() => {
    if (!wslStatus?.wsl_installed) return t("rules.wslDescNoWsl");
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

  const customProxyGroups = status?.config.custom_proxy_groups ?? [];
  const customGroupTargetOpts = useMemo(
    () =>
      buildCustomProxyGroupOptions(
        customProxyGroups,
        t("rules.customGroupOptGroup"),
        mihomoProxiesSnap?.groups,
      ),
    [customProxyGroups, mihomoProxiesSnap?.groups, t],
  );

  const wslTargetOptions = useMemo<SelectOption[]>(() => {
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) =>
        !g.hidden &&
        g.name !== "GLOBAL" &&
        !customGroupTargetOpts.nameSet.has(g.name),
    );
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n),
    );
    const options: SelectOption[] = [
      { value: "", label: t("rules.wslFollowRules") },
      ...customGroupTargetOpts.options,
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
  }, [customGroupTargetOpts, mihomoProxiesSnap, proxies, savedWslConfig.target_override, t]);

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

  const cliTargetHint = useMemo(
    () => detectCliTargetHint(matchMode, pattern),
    [matchMode, pattern],
  );

  const closeWslModal = () => {
    setWslConfigOpen(false);
    setWslModalError(null);
  };

  const saveWslConfig = async (
    next: WslProxyConfig,
    options?: { close?: boolean; notice?: boolean; source?: "card" | "modal" },
  ) => {
    const source = options?.source ?? "card";
    if (adminUnavailable || wslSaving) return;
    if (!Number.isInteger(next.port) || next.port < 1 || next.port > 65535) {
      const msg = t("rules.wslErrPort");
      if (source === "modal") {
        setWslModalError(msg);
      } else {
        setWslError(msg);
      }
      return;
    }
    if (source === "modal") {
      setWslModalError(null);
    } else {
      setWslError(null);
    }
    setWslSavedNotice(null);
    if (wslSavedNoticeTimerRef.current !== null) {
      window.clearTimeout(wslSavedNoticeTimerRef.current);
      wslSavedNoticeTimerRef.current = null;
    }
    setWslSaving(true);
    try {
      await api.saveWslProxyConfig(next);
      await onRefreshStatus(true);
      setWslDraft(next);
      setWslError(null);
      setWslModalError(null);
      if (options?.close) setWslConfigOpen(false);
      if (options?.notice !== false) {
        setWslSavedNotice(t("rules.wslSaved"));
        wslSavedNoticeTimerRef.current = window.setTimeout(() => {
          setWslSavedNotice(null);
          wslSavedNoticeTimerRef.current = null;
        }, 3000);
      }
    } catch (err) {
      const msg = String(err);
      if (source === "modal") {
        setWslModalError(msg);
      } else {
        setWslError(msg);
      }
      await onRefreshStatus(true);
    } finally {
      setWslSaving(false);
    }
  };

  const handleToggleWsl = () => {
    void saveWslConfig(
      {
        ...savedWslConfig,
        enabled: !savedWslConfig.enabled,
        mode: "port",
        port_enabled: true,
      },
      { notice: false, source: "card" },
    );
  };

  const handleSaveWslModal = () => {
    const parsedPort = Number(wslPortInput.trim());
    if (
      !Number.isInteger(parsedPort) ||
      parsedPort < 1 ||
      parsedPort > 65535
    ) {
      setWslModalError(t("rules.wslErrPort"));
      return;
    }
    void saveWslConfig(
      {
        ...wslConfig,
        mode: "port",
        port_enabled: true,
        port: parsedPort,
      },
      { close: true, source: "modal" },
    );
  };

  const handleRefreshWsl = async () => {
    if (adminUnavailable || wslRefreshing) return;
    setWslRefreshing(true);
    setWslModalError(null);
    try {
      await api.refreshWslStatus();
      await onRefreshStatus(true);
    } catch (err) {
      setWslModalError(String(err));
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
    onSubTabChange("inbounds");
    window.setTimeout(() => {
      wslGroupRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 60);
  };

  // --- Main Mixed Port helpers ---
  const mainMixedEnabled = Boolean(status?.mihomo?.config.mixed_port_enabled);
  const mainMixedPort = status?.mihomo?.config.mixed_port ?? 7897;
  const mainMixedAllowLan = Boolean(status?.mihomo?.config.mixed_allow_lan);
  const mainMixedCoreRunning = Boolean(
    !serviceOffline && status?.mihomo && status.mihomo.running,
  );
  const mainMixedLanGuardActive = Boolean(
    mainMixedCoreRunning && status?.mihomo?.lan_guard_active,
  );
  const mainMixedLanGuardReason = status?.mihomo?.lan_guard_reason ?? null;
  const mainMixedLanGuardReasonText = mainMixedLanGuardReason
    ? t(
        mainMixedLanGuardReason === "public_network"
          ? "automation.lanGuardReasonShortPublic"
          : mainMixedLanGuardReason === "category_unavailable"
            ? "automation.lanGuardReasonShortUnavailable"
            : mainMixedLanGuardReason === "untrusted_network"
              ? "automation.lanGuardReasonShortUntrusted"
              : "automation.lanGuardReasonShortInitializing",
      )
    : t("automation.lanGuardReasonShortInitializing");
  const mainMixedRuntimeActivePort =
    mainMixedCoreRunning && (status?.mihomo?.mixed_port ?? 0) > 0
      ? (status?.mihomo?.mixed_port ?? null)
      : null;
  const mainMixedRuntimePort = mainMixedRuntimeActivePort ?? mainMixedPort;
  const mainMixedRuntimeListening = mainMixedRuntimeActivePort !== null;
  const mainMixedRuntimeAddr = mainMixedRuntimeListening
    ? status?.mihomo?.mixed_listen_addr?.trim() ||
      `${mainMixedAllowLan && !mainMixedLanGuardActive ? "0.0.0.0" : "127.0.0.1"}:${mainMixedRuntimeActivePort}`
    : null;
  const mainMixedRuntimeIsLan = Boolean(
    mainMixedRuntimeAddr?.startsWith("0.0.0.0:"),
  );
  const mainMixedExpectedAddr = mainMixedEnabled
    ? `${mainMixedAllowLan && !mainMixedLanGuardActive ? "0.0.0.0" : "127.0.0.1"}:${mainMixedPort}`
    : null;
  const mainMixedClampedByGuard = Boolean(
    mainMixedAllowLan && mainMixedLanGuardActive && !mainMixedRuntimeIsLan,
  );
  const mainMixedAddrLabel =
    mainMixedRuntimeAddr ??
    `${mainMixedAllowLan && !mainMixedLanGuardActive ? "0.0.0.0" : "127.0.0.1"}:${mainMixedPort}`;
  const mainMixedConfigSyncing = Boolean(
    mainMixedRuntimeListening &&
      (!mainMixedEnabled || mainMixedRuntimeAddr !== mainMixedExpectedAddr),
  );
  const mainMixedStaleLanExposure = Boolean(
    mainMixedConfigSyncing &&
      mainMixedRuntimeIsLan &&
      (!mainMixedEnabled || !mainMixedAllowLan || mainMixedLanGuardActive),
  );
  const mainMixedNotListening = Boolean(
    mainMixedCoreRunning && mainMixedEnabled && !mainMixedRuntimeListening,
  );
  const mainMixedFirewallWarn = Boolean(
    mainMixedCoreRunning &&
      mainMixedEnabled &&
      mainMixedAllowLan &&
      !mainMixedLanGuardActive &&
      !mainMixedConfigSyncing &&
      !mainMixedNotListening &&
      status?.mihomo?.mixed_firewall_rule_synced === false,
  );
  const mainMixedToggleLocked =
    mainMixedAllowLan && !mainMixedEnabled && adminUnavailable;
  const mainMixedPortLocked = mainMixedAllowLan && adminUnavailable;
  const mainMixedUrl = `http://127.0.0.1:${mainMixedRuntimePort}`;
  const mainMixedEnvSnippet = `export http_proxy=http://127.0.0.1:${mainMixedRuntimePort} https_proxy=http://127.0.0.1:${mainMixedRuntimePort} all_proxy=socks5h://127.0.0.1:${mainMixedRuntimePort}`;

  const mainMixedStateLabel = mainMixedConfigSyncing
    ? t("rules.mixedStateDriftListening")
    : mainMixedNotListening
      ? t("rules.mixedStateNotListening")
      : !mainMixedEnabled
        ? t("rules.mixedStateDisabled")
        : mainMixedCoreRunning
          ? t("rules.mixedStateEnabled")
          : t("rules.mixedStateCoreStopped");
  const mainMixedStateTone = mainMixedStaleLanExposure
    ? "danger"
    : mainMixedConfigSyncing || mainMixedNotListening
      ? "warn"
      : !mainMixedEnabled
        ? "neutral"
        : mainMixedCoreRunning
          ? "accent"
          : "warn";

  const handleCopyMixedUrl = async () => {
    try {
      await navigator.clipboard.writeText(mainMixedUrl);
      setMixedUrlCopied(true);
      window.setTimeout(() => setMixedUrlCopied(false), 1600);
      if (mainMixedAllowLan) {
        setMixedCopyLanNote(t("rules.mixedCopyLanNote", { url: mainMixedUrl }));
        if (mixedCopyLanNoteTimerRef.current !== null) {
          window.clearTimeout(mixedCopyLanNoteTimerRef.current);
        }
        mixedCopyLanNoteTimerRef.current = window.setTimeout(() => {
          setMixedCopyLanNote(null);
          mixedCopyLanNoteTimerRef.current = null;
        }, 4000);
      }
    } catch {
      // Clipboard unavailable
    }
  };

  const handleCopyMixedEnv = async () => {
    try {
      await navigator.clipboard.writeText(mainMixedEnvSnippet);
      setMixedEnvCopied(true);
      window.setTimeout(() => setMixedEnvCopied(false), 1600);
    } catch {
      // Clipboard unavailable
    }
  };

  const handleOpenMixedModal = () => {
    setMixedPortInput(String(mainMixedPort));
    setMixedAllowLanDraft(mainMixedAllowLan);
    setMixedModalError(null);
    setMixedModalOpen(true);
  };

  const handleSaveMixedPort = async () => {
    const parsed = Number(mixedPortInput.trim());
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
      setMixedModalError(t("rules.mixedPortErr"));
      return;
    }
    const patch: Partial<MihomoConfig> = {};
    if (parsed !== mainMixedPort) {
      patch.mixed_port = parsed;
    }
    if (mixedAllowLanDraft !== mainMixedAllowLan) {
      patch.mixed_allow_lan = mixedAllowLanDraft;
    }
    setMixedModalError(null);
    if (Object.keys(patch).length === 0) {
      setMixedModalOpen(false);
      return;
    }
    const ok = await onSaveMihomoPatch(patch);
    if (ok) {
      setMixedModalOpen(false);
      setMixedSavedNotice(t("rules.mixedSaved"));
      if (mixedSavedNoticeTimerRef.current !== null) {
        window.clearTimeout(mixedSavedNoticeTimerRef.current);
      }
      mixedSavedNoticeTimerRef.current = window.setTimeout(() => {
        setMixedSavedNotice(null);
        mixedSavedNoticeTimerRef.current = null;
      }, 3000);
    }
  };

  // --- Custom Inbound Listeners helpers ---
  const customListeners = status?.config.custom_listeners ?? [];
  const customListenerAuthIdSet = useMemo(
    () =>
      new Set(
        (status?.custom_listener_auth_ids ?? []).map((id) => id.toLowerCase()),
      ),
    [status?.custom_listener_auth_ids],
  );
  const customListenerRuntimeMap = useMemo(() => {
    const map = new Map<string, CustomListenerRuntimeStatus>();
    for (const rt of status?.mihomo?.custom_listeners_runtime ?? []) {
      map.set(rt.id.toLowerCase(), rt);
    }
    return map;
  }, [status?.mihomo?.custom_listeners_runtime]);

  const listenerHasAuth = (entry: CustomListenerConfig): boolean =>
    Boolean(
      (entry.username?.trim() && entry.password) ||
        customListenerAuthIdSet.has(entry.id.toLowerCase()),
    );

  const listenerHasIncompleteAuth = (entry: CustomListenerConfig): boolean =>
    Boolean(
      entry.username?.trim() &&
        !entry.password &&
        !customListenerAuthIdSet.has(entry.id.toLowerCase()),
    );

  const inboundTargetOptions = useMemo<SelectOption[]>(() => {
    const groups = (mihomoProxiesSnap?.groups ?? []).filter(
      (g) =>
        !g.hidden &&
        g.name !== "GLOBAL" &&
        !customGroupTargetOpts.nameSet.has(g.name),
    );
    const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
      (n) => !parseCustomProxyMihomoName(n),
    );
    const options: SelectOption[] = [
      { value: "", label: t("rules.inboundFollowMode") },
      ...customGroupTargetOpts.options,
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
      { value: "GLOBAL", group: t("rules.mihomoGroupOptGroup"), label: "GLOBAL" },
      { value: "DIRECT", group: t("rules.mihomoGroupOptGroup"), label: "DIRECT" },
      { value: "REJECT", group: t("rules.mihomoGroupOptGroup"), label: "REJECT" },
      ...bindableNodes.map((nodeName) => {
        const node = mihomoProxiesSnap?.nodes[nodeName];
        return {
          value: nodeName,
          group: t("rules.mihomoNodeOptGroup"),
          label: node ? `${nodeName} (${node.proxy_type})` : nodeName,
        };
      }),
    ];
    const trimmed = inboundTarget.trim();
    if (trimmed && !options.some((o) => o.value === trimmed)) {
      options.push({ value: trimmed, label: trimmed });
    }
    return options;
  }, [customGroupTargetOpts, inboundTarget, mihomoProxiesSnap, proxies, t]);

  const formatInboundTargetLabel = (targetOverride?: string | null): string => {
    const trimmed = targetOverride?.trim();
    if (!trimmed) return t("rules.inboundFollowMode");
    const customId = parseCustomProxyMihomoName(trimmed);
    if (customId) {
      const proxy = proxiesMap.get(customId.toLowerCase());
      return proxy?.name ?? t("rules.unknownProxy");
    }
    return trimmed;
  };

  const formatInboundProtocolLabel = (proto: InboundListenerProtocol): string => {
    if (proto === "socks5") return t("rules.inboundProtoSocks5");
    if (proto === "http") return t("rules.inboundProtoHttp");
    return t("rules.inboundProtoMixed");
  };

  const buildInboundCopyUrl = (entry: CustomListenerConfig): string => {
    const scheme = entry.protocol === "socks5" ? "socks5h" : "http";
    return `${scheme}://127.0.0.1:${entry.port}`;
  };

  const suggestNextInboundPort = (): number => {
    const used = new Set<number>();
    if (mainMixedEnabled && mainMixedPort > 0) used.add(mainMixedPort);
    if (savedWslConfig.enabled && savedWslConfig.port_enabled && savedWslConfig.port > 0) {
      used.add(savedWslConfig.port);
    }
    for (const item of customListeners) {
      used.add(item.port);
    }
    let candidate = 7899;
    while (used.has(candidate) && candidate < 65535) {
      candidate += 1;
    }
    return candidate;
  };

  const showInboundSavedToast = () => {
    setInboundSavedNotice(t("rules.inboundSaved"));
    if (inboundSavedNoticeTimerRef.current !== null) {
      window.clearTimeout(inboundSavedNoticeTimerRef.current);
    }
    inboundSavedNoticeTimerRef.current = window.setTimeout(() => {
      setInboundSavedNotice(null);
      inboundSavedNoticeTimerRef.current = null;
    }, 3000);
  };

  const handleOpenAddInbound = () => {
    if (adminUnavailable || customListeners.length >= MAX_CUSTOM_LISTENERS) return;
    setEditingInboundId(null);
    setEditingInboundHasAuth(false);
    setInboundName("");
    setInboundProtocol("mixed");
    setInboundPortInput(String(suggestNextInboundPort()));
    setInboundScope("loopback");
    setInboundUdp(true);
    setInboundUsername("");
    setInboundPassword("");
    setInboundTarget("");
    setInboundBypassLan(true);
    setInboundFailClosed(false);
    setInboundEnabledDraft(true);
    setInboundModalError(null);
    setInboundModalOpen(true);
  };

  const handleOpenEditInbound = (entry: CustomListenerConfig) => {
    if (adminUnavailable) return;
    const hasAuth = listenerHasAuth(entry);
    setEditingInboundId(entry.id);
    setEditingInboundHasAuth(hasAuth);
    setInboundName(entry.name);
    setInboundProtocol(entry.protocol);
    setInboundPortInput(String(entry.port));
    setInboundScope(entry.listen_scope);
    setInboundUdp(entry.protocol === "http" ? false : entry.udp);
    setInboundUsername(
      entry.username && entry.username.length > 0
        ? entry.username
        : hasAuth
          ? PASSWORD_MASK
          : "",
    );
    setInboundPassword(
      entry.password && entry.password.length > 0
        ? entry.password
        : hasAuth
          ? PASSWORD_MASK
          : "",
    );
    setInboundTarget(entry.target_override ?? "");
    setInboundBypassLan(entry.bypass_lan);
    setInboundFailClosed(entry.fail_closed);
    setInboundEnabledDraft(entry.enabled);
    setInboundModalError(null);
    setInboundModalOpen(true);
  };

  const closeInboundModal = () => {
    if (inboundSaving) return;
    setInboundModalOpen(false);
    setInboundModalError(null);
  };

  const handleCopyInboundUrl = async (entry: CustomListenerConfig) => {
    const url = buildInboundCopyUrl(entry);
    try {
      await navigator.clipboard.writeText(url);
      setInboundCopiedId(entry.id);
      window.setTimeout(() => {
        setInboundCopiedId((prev) => (prev === entry.id ? null : prev));
      }, 1600);
      if (entry.listen_scope === "lan") {
        setInboundCopyLanNote(t("rules.inboundCopyUrlLanNote", { url }));
        if (inboundCopyLanNoteTimerRef.current !== null) {
          window.clearTimeout(inboundCopyLanNoteTimerRef.current);
        }
        inboundCopyLanNoteTimerRef.current = window.setTimeout(() => {
          setInboundCopyLanNote(null);
          inboundCopyLanNoteTimerRef.current = null;
        }, 4200);
      }
    } catch {
      // Clipboard unavailable
    }
  };

  const preservingExistingAuth = Boolean(
    editingInboundId &&
      customListenerAuthIdSet.has(editingInboundId.toLowerCase()),
  );
  const resolvedDraftAuth = resolveInboundAuthPayload(
    inboundUsername,
    inboundPassword,
    preservingExistingAuth,
    PASSWORD_MASK,
  );
  const inboundHasDraftAuth = Boolean(
    resolvedDraftAuth.username && resolvedDraftAuth.password,
  );

  const handleSaveInboundModal = async () => {
    if (adminUnavailable || inboundSaving) return;
    setInboundModalError(null);
    const trimmedName = inboundName.trim();
    if (!trimmedName) {
      setInboundModalError(t("rules.inboundErrNameRequired"));
      return;
    }
    if (Array.from(trimmedName).length > 64) {
      setInboundModalError(t("rules.inboundErrNameTooLong"));
      return;
    }
    const parsedPort = Number(inboundPortInput.trim());
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setInboundModalError(t("rules.inboundErrPortRange"));
      return;
    }
    if (inboundEnabledDraft) {
      if (mainMixedEnabled && mainMixedPort === parsedPort) {
        setInboundModalError(t("rules.inboundErrPortMixed", { port: parsedPort }));
        return;
      }
      if (
        savedWslConfig.enabled &&
        savedWslConfig.port_enabled &&
        savedWslConfig.port === parsedPort
      ) {
        setInboundModalError(t("rules.inboundErrPortWsl", { port: parsedPort }));
        return;
      }
      if (
        customListeners.some(
          (item) =>
            item.enabled &&
            item.id !== editingInboundId &&
            item.port === parsedPort,
        )
      ) {
        setInboundModalError(t("rules.inboundErrPortDup", { port: parsedPort }));
        return;
      }
    }

    const hasUser = Boolean(resolvedDraftAuth.username);
    const hasPass = Boolean(resolvedDraftAuth.password);
    if (!hasUser && hasPass) {
      setInboundModalError(t("rules.inboundErrAuthPassNoUser"));
      return;
    }
    if (hasUser && !hasPass && !preservingExistingAuth && inboundEnabledDraft) {
      setInboundModalError(t("rules.inboundErrAuthPair"));
      return;
    }
    if (!editingInboundId && customListeners.length >= MAX_CUSTOM_LISTENERS) {
      setInboundModalError(t("rules.inboundErrLimit", { max: MAX_CUSTOM_LISTENERS }));
      return;
    }

    const nextItem: CustomListenerConfig = {
      id: editingInboundId ?? crypto.randomUUID(),
      name: trimmedName,
      enabled: inboundEnabledDraft,
      protocol: inboundProtocol,
      port: parsedPort,
      listen_scope: inboundScope,
      udp: inboundProtocol === "http" ? false : inboundUdp,
      username: resolvedDraftAuth.username,
      password: resolvedDraftAuth.password,
      target_override: inboundTarget.trim() ? inboundTarget.trim() : null,
      bypass_lan: inboundBypassLan,
      fail_closed: inboundFailClosed,
    };

    const nextList = editingInboundId
      ? customListeners.map((item) =>
          item.id === editingInboundId ? nextItem : item,
        )
      : [...customListeners, nextItem];

    setInboundSaving(true);
    setInboundListError(null);
    try {
      await api.saveCustomListeners(nextList);
      await onRefreshStatus(true);
      setInboundModalOpen(false);
      showInboundSavedToast();
    } catch (err) {
      setInboundModalError(String(err));
      await onRefreshStatus(true);
    } finally {
      setInboundSaving(false);
    }
  };

  const handleToggleInbound = async (entry: CustomListenerConfig) => {
    if (adminUnavailable || inboundRowPendingId || inboundSaving) return;
    setInboundListError(null);
    setInboundRowPendingId(entry.id);
    const nextList = customListeners.map((item) =>
      item.id === entry.id ? { ...item, enabled: !item.enabled } : item,
    );
    try {
      await api.saveCustomListeners(nextList);
      await onRefreshStatus(true);
    } catch (err) {
      setInboundListError(String(err));
      await onRefreshStatus(true);
    } finally {
      setInboundRowPendingId(null);
    }
  };

  const handleConfirmDeleteInbound = async () => {
    if (!deleteInboundTarget || adminUnavailable || inboundDeleting) return;
    setInboundDeleting(true);
    setInboundListError(null);
    const nextList = customListeners.filter(
      (item) => item.id !== deleteInboundTarget.id,
    );
    try {
      await api.saveCustomListeners(nextList);
      await onRefreshStatus(true);
      setDeleteInboundTarget(null);
      showInboundSavedToast();
    } catch (err) {
      setInboundListError(String(err));
      setDeleteInboundTarget(null);
      await onRefreshStatus(true);
    } finally {
      setInboundDeleting(false);
    }
  };

  const closeAppPicker = () => {
    installedReqSeqRef.current += 1;
    processReqSeqRef.current += 1;
    setInstalledAppsLoading(false);
    setProcessPickerLoading(false);
    setShowProcessPicker(false);
  };

  const resetRuleForm = () => {
    ruleFormEpochRef.current += 1;
    formPresetTokenRef.current = getStatusPresetToken(status);
    setRuleFormTab("basic");
    setRuleFormError(null);
    setBatchTargets([]);
    setPickerDraftTargets([]);
    setPickerSelectionMode("multi");
    setRuleId(crypto.randomUUID());
    setEditingRule(false);
    setRuleEnabled(true);
    ruleNameManuallyEditedRef.current = false;
    setRuleName("");
    setMatchMode("executable_path");
    setPattern("");
    setActionType("proxy");
    setRuleTargetSource("");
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
    setPfOpen(false);
    setPfCmdPatterns([]);
    setPfCmdInput("");
    setPfCwdPrefixes([]);
    setPfCwdInput("");
    setPfCombineMode("all");
    setPfFormError(null);
    setPickerForFilterOnly(false);
    setSplitLanes([]);
    setShowSplitLanes(false);
    setEditingSplitLaneId(null);
    setSplitLaneIsNew(false);
    setSplitLaneChildProcsText("");
    setSplitLaneDomainsText("");
    setSplitLanePresets([]);
    setSplitLaneIpTargetsText("");
    setSplitLanePortsText("");
    setSplitLaneFormError(null);
    setSplitLanePreviewPresetId(null);
    setTargetScopeMode("all");
    setTargetScopeHostsText("");
    setTargetScopePresets([]);
    setTargetScopePortsText("");
    setTargetScopeFormError(null);
    setTargetScopeAppendWarn(null);
    setExitGuardDraft(createDefaultExitGuardDraft(null));
    setShowExitGuard(false);
    setExitGuardFallbackSource("");
    setExitGuardFormError(null);
    inspectPathReqSeqRef.current += 1;
    targetPickTracker.invalidate();
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
    setShowManualTargetEditor(false);
    setShowTargetMenu(false);
    setShowAdvancedNet(false);
    setTargetMissingError(false);
    setCustomGroupModalOpen(false);
    setCustomGroupModalEditing(null);
    setCustomGroupModalDraft(null);
    closeAppPicker();
  };

  const openManualTargetEditor = () => {
    setShowTargetMenu(false);
    setShowManualTargetEditor(true);
    requestAnimationFrame(() => {
      targetPatternInputRef.current?.focus();
    });
  };

  useEffect(() => {
    if (!ruleEditorOpen || adminUnavailable || ruleSaving) {
      setShowTargetMenu(false);
    }
  }, [ruleEditorOpen, adminUnavailable, ruleSaving]);

  useEffect(() => {
    if (!showTargetMenu) return;

    const handleMouseDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (targetMenuAnchorRef.current && targetMenuAnchorRef.current.contains(target)) {
        return;
      }
      setShowTargetMenu(false);
    };

    const handleKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setShowTargetMenu(false);
      }
    };

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [showTargetMenu]);

  useEffect(() => {
    const seq = ++inspectPathReqSeqRef.current;
    setInspectedTargetState(null);
    if (
      !ruleEditorOpen ||
      (matchMode !== "executable_path" && matchMode !== "directory_prefix") ||
      !looksInspectableRuleTargetPath(pattern)
    ) {
      return;
    }

    const expectedPattern = pattern;
    const expectedMatchMode = matchMode;
    const timer = window.setTimeout(() => {
      void (async () => {
        try {
          const res = await api.inspectRuleTargetPath(expectedPattern);
          if (seq !== inspectPathReqSeqRef.current) return;
          if (!res) {
            setInspectedTargetState(null);
            return;
          }
          const nextMode: MatchMode =
            res.kind === "package_family" ? "package_family" : "executable_path";
          const changed =
            nextMode !== expectedMatchMode ||
            res.pattern.trim().toLowerCase() !== expectedPattern.trim().toLowerCase();
          setInspectedTargetState(
            changed
              ? {
                  sourcePattern: expectedPattern,
                  sourceMatchMode: expectedMatchMode,
                  target: res,
                }
              : null,
          );
        } catch {
          if (seq === inspectPathReqSeqRef.current) {
            setInspectedTargetState(null);
          }
        }
      })();
    }, 180);

    return () => {
      window.clearTimeout(timer);
    };
  }, [ruleEditorOpen, matchMode, pattern]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      inspectPathReqSeqRef.current += 1;
      targetPickTracker.invalidate();
      if (wslSavedNoticeTimerRef.current !== null) {
        window.clearTimeout(wslSavedNoticeTimerRef.current);
      }
      if (mixedSavedNoticeTimerRef.current !== null) {
        window.clearTimeout(mixedSavedNoticeTimerRef.current);
      }
      if (mixedCopyLanNoteTimerRef.current !== null) {
        window.clearTimeout(mixedCopyLanNoteTimerRef.current);
      }
      if (inboundSavedNoticeTimerRef.current !== null) {
        window.clearTimeout(inboundSavedNoticeTimerRef.current);
      }
      if (inboundCopyLanNoteTimerRef.current !== null) {
        window.clearTimeout(inboundCopyLanNoteTimerRef.current);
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
      if (!adminUnavailable && !ruleSaving) {
        onSubTabChange("apps");
        resetRuleForm();
        setShowRuleForm(true);
        onScrollTop();
      }
      onConsumeOpenNewRule();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openNewRuleSignal, adminUnavailable, ruleSaving]);

  const proxiesMap = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of proxies) {
      map.set(p.id.toLowerCase(), p);
    }
    return map;
  }, [proxies]);

  const quicUnsupportedReason = useMemo(
    () =>
      actionType === "proxy"
        ? getRuleQuicUnsupportedReason(
            {
              action: { type: "proxy", proxy_id: "" },
              mihomo_target: ruleMihomoTarget,
              split_lanes: splitLanes,
            },
            proxies,
          )
        : null,
    [actionType, ruleMihomoTarget, splitLanes, proxies],
  );
  const quicDisabled = quicUnsupportedReason !== null;

  useEffect(() => {
    if (quicDisabled && allowQuic) {
      setAllowQuic(false);
    }
  }, [quicDisabled, allowQuic]);

  const handleJumpToDirectBypass = () => {
    setDirectBypassError(null);
    setDirectBypassSavedNotice(null);
    setDirectBypassModalOpen(true);
    window.setTimeout(() => {
      lanTargetsTextareaRef.current?.focus({ preventScroll: true });
    }, 60);
  };

  const closeDirectBypassModal = () => {
    if (directBypassSaving) return;
    setDirectBypassModalOpen(false);
    setDirectBypassError(null);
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

  const hiddenMsixCount = useMemo(
    () => installedApps.filter((a) => a.is_hidden_entry).length,
    [installedApps],
  );

  const visibleBaseApps = useMemo(
    () => (showHiddenMsix ? installedApps : installedApps.filter((a) => !a.is_hidden_entry)),
    [installedApps, showHiddenMsix],
  );

  const installedCounts = useMemo(() => {
    let msix = 0;
    let desktop = 0;
    for (const app of visibleBaseApps) {
      if (app.kind === "msix") msix += 1;
      else desktop += 1;
    }
    return { all: visibleBaseApps.length, msix, desktop };
  }, [visibleBaseApps]);

  const filteredInstalledApps = useMemo(() => {
    const q = installedSearch.trim().toLowerCase();
    return visibleBaseApps.filter((app) => {
      if (installedKindFilter !== "all" && app.kind !== installedKindFilter) {
        return false;
      }
      if (!q) return true;
      return (
        app.display_name.toLowerCase().includes(q) ||
        (app.aliases?.some((alias) => alias.toLowerCase().includes(q)) ?? false) ||
        (app.package_family_name?.toLowerCase().includes(q) ?? false) ||
        (app.exe_path?.toLowerCase().includes(q) ?? false) ||
        (app.aumid?.toLowerCase().includes(q) ?? false) ||
        (app.aumids?.some((id) => id.toLowerCase().includes(q)) ?? false)
      );
    });
  }, [visibleBaseApps, installedKindFilter, installedSearch]);

  const hiddenSearchMatchCount = useMemo(() => {
    const q = installedSearch.trim().toLowerCase();
    if (showHiddenMsix || !q) return 0;
    return installedApps.filter((app) => {
      if (!app.is_hidden_entry) return false;
      if (installedKindFilter === "desktop") return false;
      return (
        app.display_name.toLowerCase().includes(q) ||
        (app.aliases?.some((alias) => alias.toLowerCase().includes(q)) ?? false) ||
        (app.package_family_name?.toLowerCase().includes(q) ?? false) ||
        (app.aumid?.toLowerCase().includes(q) ?? false) ||
        (app.aumids?.some((id) => id.toLowerCase().includes(q)) ?? false)
      );
    }).length;
  }, [installedApps, showHiddenMsix, installedSearch, installedKindFilter]);

  const filteredProcesses = useMemo(() => {
    const q = processSearch.trim().toLowerCase();
    if (!q) return processList;
    return processList.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.exe_path.toLowerCase().includes(q) ||
        (p.package_family_name?.toLowerCase().includes(q) ?? false) ||
        (p.pids && p.pids.length > 0
          ? p.pids.some((id) => String(id).includes(q))
          : String(p.pid).includes(q)),
    );
  }, [processList, processSearch]);

  const formatResolvedSourceNotice = (resolved: ResolvedRuleTarget): string | null => {
    switch (resolved.source) {
      case "msix_package_file":
        return t("rules.resolvedNoticeMsixFile", { family: resolved.pattern });
      case "app_exec_alias":
        return t("rules.resolvedNoticeAlias", { family: resolved.pattern });
      case "windows_apps_exe":
        return t("rules.resolvedNoticeWindowsApps", { family: resolved.pattern });
      case "shortcut":
        return resolved.kind === "package_family"
          ? t("rules.resolvedNoticeShortcutPkg", { family: resolved.pattern })
          : t("rules.resolvedNoticeShortcutExe", { path: resolved.pattern });
      default:
        return null;
    }
  };

  const formatResolveSuggestionText = (resolved: ResolvedRuleTarget): string => {
    switch (resolved.source) {
      case "msix_package_file":
        return t("rules.resolveHintMsixFile", { family: resolved.pattern });
      case "app_exec_alias":
        return t("rules.resolveHintAlias", { family: resolved.pattern });
      case "shortcut":
        return resolved.kind === "package_family"
          ? t("rules.resolveHintShortcutPkg", { family: resolved.pattern })
          : t("rules.resolveHintShortcutExe", { path: resolved.pattern });
      case "windows_apps_exe":
        return t("rules.msixDetectedHint", { family: resolved.pattern });
      default:
        return t("rules.resolveHintQuoted");
    }
  };

  const applySingleTargetState = (target: BatchRuleTarget) => {
    setMatchMode(target.matchMode);
    setPattern(target.pattern);
    setTargetMissingError(false);
    setShowTargetMenu(false);
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
    maybeAutofillRuleName(target.name);
  };

  const upsertBatchTarget = (target: BatchRuleTarget, appendInCreate: boolean) => {
    if (!editingRule && appendInCreate && batchTargets.length > 0) {
      setBatchTargets((prev) => {
        if (prev.some((t) => t.key === target.key)) {
          return prev;
        }
        const next = [...prev, target];
        if (next.length > 1) {
          setShowManualTargetEditor(false);
          setPfOpen(false);
        }
        return next;
      });
      setTargetMissingError(false);
      setShowTargetMenu(false);
      setInspectedTargetState(null);
      return;
    }
    setBatchTargets(!editingRule ? [target] : []);
    applySingleTargetState(target);
  };

  const handleRemoveBatchTarget = (key: string) => {
    setBatchTargets((prev) => {
      const next = prev.filter((t) => t.key !== key);
      if (next.length === 1) {
        const only = next[0];
        setMatchMode(only.matchMode);
        setPattern(only.pattern);
        ruleNameManuallyEditedRef.current = false;
        setRuleName(only.name);
      } else if (next.length === 0) {
        setPattern("");
        ruleNameManuallyEditedRef.current = false;
        setRuleName("");
      }
      return next;
    });
  };

  const handleAddManualTargetsToBatch = () => {
    const parsed = parseBatchManualTargets(pattern, matchMode);
    if (parsed.length === 0) return;
    setBatchTargets((prev) => {
      const seen = new Set(prev.map((t) => t.key));
      const next = [...prev];
      for (const item of parsed) {
        if (!seen.has(item.key)) {
          seen.add(item.key);
          next.push(item);
        }
      }
      if (next.length === 1) {
        applySingleTargetState(next[0]);
      } else {
        setShowManualTargetEditor(false);
        setPfOpen(false);
      }
      return next;
    });
    setTargetMissingError(false);
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
  };

  const applyResolvedRuleTarget = (resolved: ResolvedRuleTarget, append = false) => {
    const nextMode: MatchMode =
      resolved.kind === "package_family" ? "package_family" : "executable_path";
    const displayName =
      resolved.suggested_name?.trim() ||
      deriveTargetDisplayName("", nextMode, resolved.pattern) ||
      resolved.pattern;
    const target: BatchRuleTarget = {
      key: normalizeTargetKey(nextMode, resolved.pattern),
      name: displayName,
      matchMode: nextMode,
      pattern: resolved.pattern,
      fallbackPackageFamily: nextMode === "package_family" ? resolved.pattern : null,
    };
    if (!editingRule && append && batchTargets.length >= 1) {
      upsertBatchTarget(target, true);
      setResolvedFileNotice(formatResolvedSourceNotice(resolved));
      return;
    }
    setBatchTargets(!editingRule ? [target] : []);
    setMatchMode(nextMode);
    setPattern(resolved.pattern);
    setTargetMissingError(false);
    setShowTargetMenu(false);
    setInspectedTargetState(null);
    setResolvedFileNotice(formatResolvedSourceNotice(resolved));
    if (resolved.suggested_name) {
      maybeAutofillRuleName(resolved.suggested_name);
    }
  };

  const handlePickExe = async (append = false) => {
    if (adminUnavailable || ruleSaving) return;
    const token = targetPickTracker.begin(ruleFormEpochRef.current);
    if (!token) return;
    onError(null);
    try {
      const resolved = await api.pickRuleTargetFile();
      if (
        !mountedRef.current ||
        !targetPickTracker.isCurrent(token, ruleFormEpochRef.current)
      ) {
        return;
      }
      if (resolved) {
        applyResolvedRuleTarget(resolved, append);
      }
    } catch (err) {
      if (
        !mountedRef.current ||
        !targetPickTracker.isCurrent(token, ruleFormEpochRef.current)
      ) {
        return;
      }
      onError(String(err));
    } finally {
      targetPickTracker.finish(token);
    }
  };

  const handlePickDir = async (append = false) => {
    if (adminUnavailable || ruleSaving) return;
    const token = targetPickTracker.begin(ruleFormEpochRef.current);
    if (!token) return;
    onError(null);
    try {
      const dir = await api.pickDirectory();
      if (
        !mountedRef.current ||
        !targetPickTracker.isCurrent(token, ruleFormEpochRef.current)
      ) {
        return;
      }
      if (dir) {
        const dirName = dir.split(/[/\\]/).filter(Boolean).pop() || "AppDir";
        const target: BatchRuleTarget = {
          key: normalizeTargetKey("directory_prefix", dir),
          name: dirName,
          matchMode: "directory_prefix",
          pattern: dir,
        };
        if (!editingRule && append && batchTargets.length >= 1) {
          upsertBatchTarget(target, true);
          return;
        }
        setBatchTargets(!editingRule ? [target] : []);
        setMatchMode("directory_prefix");
        setPattern(dir);
        setTargetMissingError(false);
        setShowTargetMenu(false);
        setInspectedTargetState(null);
        setResolvedFileNotice(null);
        if (!ruleNameManuallyEditedRef.current && !ruleNameRef.current.trim()) {
          setRuleName(dirName);
        }
      }
    } catch (err) {
      if (
        !mountedRef.current ||
        !targetPickTracker.isCurrent(token, ruleFormEpochRef.current)
      ) {
        return;
      }
      onError(String(err));
    } finally {
      targetPickTracker.finish(token);
    }
  };

  const handleTargetInputPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData("text");
    if (!editingRule && matchMode === "process_name") {
      const next = insertMultilineProcessPaste(
        e.currentTarget.value,
        pasted,
        e.currentTarget.selectionStart,
        e.currentTarget.selectionEnd,
      );
      if (next !== null) {
        e.preventDefault();
        targetPickTracker.invalidate();
        setPattern(next);
        setBatchTargets([]);
        setRuleFormError(null);
        if (next.trim()) {
          setTargetMissingError(false);
        }
        setInspectedTargetState(null);
        setResolvedFileNotice(null);
        return;
      }
    }
    const unquoted = stripOuterQuotesIfLocalFilePath(pasted);
    if (!unquoted) return;
    const input = e.currentTarget;
    const replacesAll =
      input.value.trim() === "" ||
      (input.selectionStart === 0 && input.selectionEnd === input.value.length);
    if (!replacesAll) return;
    e.preventDefault();
    targetPickTracker.invalidate();
    setPattern(unquoted);
    if (unquoted.trim()) {
      setTargetMissingError(false);
    }
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
  };

  const refreshInstalledApps = async () => {
    const seq = ++installedReqSeqRef.current;
    setInstalledAppsLoading(true);
    setInstalledAppsError(null);
    try {
      const items = await api.listInstalledApps();
      if (seq !== installedReqSeqRef.current) return;
      setInstalledApps(items);
      setInstalledAppsLoaded(true);
    } catch (err) {
      if (seq !== installedReqSeqRef.current) return;
      setInstalledAppsError(String(err));
    } finally {
      if (seq === installedReqSeqRef.current) {
        setInstalledAppsLoading(false);
      }
    }
  };

  const refreshProcessList = async () => {
    const seq = ++processReqSeqRef.current;
    setProcessPickerLoading(true);
    setProcessPickerError(null);
    try {
      const items = await api.listRunningProcesses();
      if (seq !== processReqSeqRef.current) return;
      setProcessList(items);
      setProcessesLoaded(true);
    } catch (err) {
      if (seq !== processReqSeqRef.current) return;
      setProcessPickerError(String(err));
    } finally {
      if (seq === processReqSeqRef.current) {
        setProcessPickerLoading(false);
      }
    }
  };

  const handleOpenAppPicker = (mode: "multi" | "replace" = "multi") => {
    const useMulti = !editingRule && mode === "multi";
    if (useMulti && resolvedFormTargets.exceedsMaxBatch) {
      setRuleFormTab("basic");
      setRuleFormError(t("rules.batchMaxExceededErr", { max: MAX_BATCH_RULES }));
      return;
    }
    setInstalledSearch("");
    setProcessSearch("");
    setShowHiddenMsix(false);
    setInstalledAppsLoaded(false);
    setProcessesLoaded(false);
    setProcessPickerLoading(false);
    setInstalledAppsError(null);
    setProcessPickerError(null);
    setPickerTab("installed");
    setPickerForFilterOnly(false);
    setExpandedPickerExes({});
    setInstalledKindFilter(matchMode === "package_family" ? "msix" : "all");
    setPickerSelectionMode(useMulti ? "multi" : "single");
    if (useMulti) {
      setPickerDraftTargets(resolvedFormTargets.targets);
    } else {
      setPickerDraftTargets([]);
    }
    setShowProcessPicker(true);
    void refreshInstalledApps();
  };

  const handleOpenProcessPickerForFilter = () => {
    setInstalledSearch("");
    setProcessSearch("");
    setShowHiddenMsix(false);
    setInstalledAppsLoaded(false);
    setProcessesLoaded(false);
    setProcessPickerLoading(false);
    setInstalledAppsError(null);
    setProcessPickerError(null);
    setPickerTab("processes");
    setPickerForFilterOnly(true);
    setExpandedPickerExes({});
    setShowProcessPicker(true);
    void refreshProcessList();
  };

  const formatProcessFilterError = (
    code: ProcessFilterValidationErrorCode,
    detail?: string,
  ): string => {
    switch (code) {
      case "control_chars":
        return t("rules.pfErrControlChars");
      case "pattern_too_long":
        return t("rules.pfErrPatternTooLong", {
          max: detail ?? MAX_PROCESS_FILTER_PATTERN_CHARS,
        });
      case "too_many_patterns":
        return t("rules.pfErrTooManyPatterns", {
          max: detail ?? MAX_PROCESS_FILTER_PATTERNS,
        });
      case "cwd_traversal":
        return t("rules.pfErrCwdTraversal");
      case "too_many_cwds":
        return t("rules.pfErrTooManyCwds", {
          max: detail ?? MAX_PROCESS_FILTER_CWD_PREFIXES,
        });
      case "cwd_invalid":
      default:
        return t("rules.pfErrCwdInvalid");
    }
  };

  const handleAddPfCmdPattern = () => {
    const trimmed = pfCmdInput.trim();
    if (!trimmed) return;
    const next = [...pfCmdPatterns, trimmed];
    const check = buildAndValidateProcessFilter({
      cmdlinePatterns: next,
      cwdPrefixes: pfCwdPrefixes,
      combineMode: pfCombineMode,
    });
    if (check.errorCode) {
      setPfFormError(formatProcessFilterError(check.errorCode, check.errorDetail));
      return;
    }
    setPfCmdPatterns(check.filter?.cmdline_patterns ?? []);
    setPfCmdInput("");
    setPfFormError(null);
  };

  const handleAddPfCwdPrefix = (rawInput?: string) => {
    const raw = (rawInput ?? pfCwdInput).trim();
    if (!raw) return;
    const norm = normalizeCwdPrefixInput(raw);
    if (norm.error) {
      setPfFormError(
        norm.error === "path_traversal"
          ? t("rules.pfErrCwdTraversal")
          : norm.error === "control_chars"
            ? t("rules.pfErrControlChars")
            : t("rules.pfErrCwdInvalid"),
      );
      return;
    }
    const check = buildAndValidateProcessFilter({
      cmdlinePatterns: pfCmdPatterns,
      cwdPrefixes: [...pfCwdPrefixes, norm.value],
      combineMode: pfCombineMode,
    });
    if (check.errorCode) {
      setPfFormError(formatProcessFilterError(check.errorCode, check.errorDetail));
      return;
    }
    setPfCwdPrefixes(check.filter?.cwd_prefixes ?? []);
    if (rawInput === undefined) {
      setPfCwdInput("");
    }
    setPfFormError(null);
  };

  const handleBrowsePfCwd = async () => {
    if (adminUnavailable || ruleSaving || targetPickTracker.isPicking()) return;
    try {
      const dir = await api.pickDirectory();
      if (dir) {
        handleAddPfCwdPrefix(dir);
      }
    } catch (err) {
      onError(String(err));
    }
  };

  const toBatchTargetFromInstalledApp = (
    app: InstalledAppInfo,
  ): BatchRuleTarget | null => {
    if (app.kind === "msix" && app.package_family_name) {
      return {
        key: normalizeTargetKey("package_family", app.package_family_name),
        name: app.display_name,
        matchMode: "package_family",
        pattern: app.package_family_name,
        fallbackPackageFamily: app.package_family_name,
      };
    }
    if (app.exe_path) {
      return {
        key: normalizeTargetKey("executable_path", app.exe_path),
        name: app.display_name,
        matchMode: "executable_path",
        pattern: app.exe_path,
        fallbackPackageFamily: app.package_family_name,
      };
    }
    return null;
  };

  const toBatchTargetFromProcess = (proc: RunningProcessInfo): BatchRuleTarget => {
    const detectedPfn = proc.package_family_name?.trim() || null;
    if (detectedPfn) {
      return {
        key: normalizeTargetKey("package_family", detectedPfn),
        name: proc.name.replace(/\.exe$/i, "") || proc.name,
        matchMode: "package_family",
        pattern: detectedPfn,
        fallbackPackageFamily: detectedPfn,
      };
    }
    return {
      key: normalizeTargetKey("executable_path", proc.exe_path),
      name: proc.name.replace(/\.exe$/i, "") || proc.name,
      matchMode: "executable_path",
      pattern: proc.exe_path,
      fallbackPackageFamily: proc.package_family_name,
    };
  };

  const handleTogglePickerDraftTarget = (target: BatchRuleTarget) => {
    if (existingRuleTargetKeySet.has(target.key)) {
      return;
    }
    setPickerDraftTargets((prev) => {
      const already = prev.some((t) => t.key === target.key);
      if (already) {
        return prev.filter((t) => t.key !== target.key);
      }
      if (!canAddMorePickerTargets(prev.length, false)) {
        return prev;
      }
      return [...prev, target];
    });
  };

  const handleConfirmMultiPick = () => {
    if (pickerDraftTargets.length === 0) return;
    targetPickTracker.invalidate();
    setTargetMissingError(false);
    setShowTargetMenu(false);
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
    setBatchTargets(pickerDraftTargets);
    if (pickerDraftTargets.length === 1) {
      const only = pickerDraftTargets[0];
      setMatchMode(only.matchMode);
      setPattern(only.pattern);
      ruleNameManuallyEditedRef.current = false;
      setRuleName(only.name);
    } else {
      setShowManualTargetEditor(false);
      setPfOpen(false);
    }
    closeAppPicker();
  };

  const handleSelectProcessInstance = (
    proc: RunningProcessInfo,
    inst: RunningProcessInstance,
  ) => {
    if (!pickerForFilterOnly) {
      const single = toBatchTargetFromProcess(proc);
      setBatchTargets(!editingRule ? [single] : []);
      setMatchMode(single.matchMode);
      setPattern(single.pattern);
      targetPickTracker.invalidate();
      setTargetMissingError(false);
      setShowTargetMenu(false);
      setInspectedTargetState(null);
      setResolvedFileNotice(null);
      maybeAutofillRuleName(single.name);
    }
    const suggested = suggestProcessFilterFromInstance(inst);
    if (suggested.cmdlinePattern) {
      setPfCmdPatterns((prev) => {
        const lower = suggested.cmdlinePattern!.toLowerCase();
        if (prev.some((p) => p.toLowerCase() === lower)) return prev;
        return [...prev, suggested.cmdlinePattern!].slice(0, MAX_PROCESS_FILTER_PATTERNS);
      });
    }
    if (suggested.cwdPrefix) {
      setPfCwdPrefixes((prev) => {
        const lower = suggested.cwdPrefix!.toLowerCase();
        if (prev.some((p) => p.toLowerCase() === lower)) return prev;
        return [...prev, suggested.cwdPrefix!].slice(0, MAX_PROCESS_FILTER_CWD_PREFIXES);
      });
    }
    setPfFormError(null);
    setPfOpen(true);
    setRuleFormTab("advanced");
    setPickerForFilterOnly(false);
    closeAppPicker();
  };

  const handleSwitchPickerTab = (nextTab: "installed" | "processes") => {
    if (pickerForFilterOnly && nextTab === "installed") {
      return;
    }
    setPickerTab(nextTab);
    if (nextTab === "processes" && !processesLoaded && !processPickerLoading) {
      void refreshProcessList();
    } else if (nextTab === "installed" && !installedAppsLoaded && !installedAppsLoading) {
      void refreshInstalledApps();
    }
  };

  const maybeAutofillRuleName = (nextName: string) => {
    if (
      shouldAutofillRuleName({
        currentRuleName: ruleNameRef.current,
        previousPattern: patternRef.current,
        installedApps: installedAppsRef.current,
        manuallyEdited: ruleNameManuallyEditedRef.current,
      })
    ) {
      setRuleName(nextName);
    }
  };

  const handleSelectInstalledApp = (app: InstalledAppInfo) => {
    const target = toBatchTargetFromInstalledApp(app);
    if (!target) return;
    if (pickerMultiSelect) {
      handleTogglePickerDraftTarget(target);
      return;
    }
    setBatchTargets(!editingRule ? [target] : []);
    setMatchMode(target.matchMode);
    setPattern(target.pattern);
    setRuleFormError(null);
    targetPickTracker.invalidate();
    setTargetMissingError(false);
    setShowTargetMenu(false);
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
    maybeAutofillRuleName(app.display_name);
    closeAppPicker();
  };

  const handleSelectProcess = (proc: RunningProcessInfo) => {
    const target = toBatchTargetFromProcess(proc);
    if (pickerMultiSelect) {
      handleTogglePickerDraftTarget(target);
      return;
    }
    setBatchTargets(!editingRule ? [target] : []);
    setMatchMode(target.matchMode);
    setPattern(target.pattern);
    setRuleFormError(null);
    targetPickTracker.invalidate();
    setTargetMissingError(false);
    setShowTargetMenu(false);
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
    maybeAutofillRuleName(target.name);
    closeAppPicker();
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

  const formatTargetScopeError = (err: FlowTargetScopeValidationError): string => {
    switch (err.code) {
      case "empty_scope":
        return t("rules.targetScopeErrEmpty");
      case "invalid_host":
        return t("rules.targetScopeErrInvalidHost", { value: err.value });
      case "max_domains":
        return t("rules.targetScopeErrMaxDomains", { max: err.max });
      case "max_ip_targets":
        return t("rules.targetScopeErrMaxIps", { max: err.max });
      case "invalid_port":
        return t("rules.targetScopeErrInvalidPort", { value: err.value });
      case "max_ports":
        return t("rules.targetScopeErrMaxPorts", { max: err.max });
    }
  };

  const formatSplitLaneError = (err: SplitLaneValidationError): string => {
    switch (err.code) {
      case "max_lanes":
        return t("rules.splitLaneMaxHint", { max: err.max });
      case "empty_name":
        return t("rules.splitLaneErrEmptyName");
      case "name_too_long":
        return t("rules.splitLaneErrNameTooLong");
      case "empty_criteria":
        return t("rules.splitLaneErrEmptyCriteria");
      case "invalid_process":
        return t("rules.splitLaneErrInvalidProcess", { value: err.value });
      case "invalid_domain":
        return t("rules.splitLaneErrInvalidDomain", { value: err.value });
      case "max_patterns":
        return t("rules.splitLaneErrMaxPatterns", { max: err.max });
      case "invalid_ip_target":
        return t("rules.splitLaneErrInvalidIp", { value: err.value });
      case "max_ip_targets":
        return t("rules.splitLaneErrMaxIps", { max: err.max });
      case "invalid_port":
        return t("rules.splitLaneErrInvalidPort", { value: err.value });
      case "max_ports":
        return t("rules.splitLaneErrMaxPorts", { max: err.max });
      case "missing_proxy_target":
        return t("rules.splitLaneErrMissingTarget");
      case "reserved_target":
        return t("rules.splitLaneErrReservedTarget", { value: err.value });
      case "ks_direct_proxy_target":
        return t("rules.splitLaneErrKsDirectProxyTarget");
    }
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    if (
      adminUnavailable ||
      ruleSaving ||
      targetPickTracker.isPicking() ||
      ruleCoordinator.isPending(ruleId)
    ) {
      return;
    }
    onError(null);
    setRuleFormError(null);
    const effectiveBatchTargets = resolvedFormTargets.targets;
    const savingBatch = resolvedFormTargets.isBatch;

    if (resolvedFormTargets.exceedsMaxBatch) {
      const msg = t("rules.batchMaxExceededErr", { max: MAX_BATCH_RULES });
      setRuleFormTab("basic");
      setRuleFormError(msg);
      return;
    }

    if (effectiveBatchTargets.length === 0) {
      setRuleFormTab("basic");
      setTargetMissingError(true);
      setRuleFormError(t("rules.errMissingTarget"));
      if (showManualTargetEditor) {
        targetPatternInputRef.current?.focus();
      }
      return;
    }
    const singleResolvedTarget = !savingBatch ? effectiveBatchTargets[0] : null;
    const effectiveSinglePattern = singleResolvedTarget
      ? singleResolvedTarget.pattern
      : pattern.trim();
    const effectiveSingleMatchMode = singleResolvedTarget
      ? singleResolvedTarget.matchMode
      : matchMode;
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
    if (action.type === "proxy" && ruleTargetSource && !mihomoTarget) {
      setRuleFormTab("basic");
      setRuleFormError(t("rules.errSelectCrossProfileNode"));
      return;
    }
    let finalTargetScope: FlowTargetCriteria | undefined = undefined;
    if (isTargetScopeActive) {
      const scopeRes = parseAndValidateFlowTargetScope({
        hostsText: targetScopeHostsText,
        domainPresets: targetScopePresets,
        portsText: targetScopePortsText,
      });
      if (!scopeRes.ok) {
        const msg = formatTargetScopeError(scopeRes.error);
        setRuleFormTab("basic");
        setTargetScopeFormError(msg);
        setRuleFormError(msg);
        return;
      }
      setTargetScopeFormError(null);
      finalTargetScope = scopeRes.scope;
    } else {
      setTargetScopeFormError(null);
    }

    const finalKillSwitch =
      actionType === "direct" || isTargetScopeActive
        ? false
        : actionType === "block"
          ? true
          : killSwitch;
    if (
      action.type === "proxy" &&
      finalKillSwitch &&
      mihomoTarget &&
      ["DIRECT", "PASS", "COMPATIBLE"].includes(mihomoTarget.trim().toUpperCase())
    ) {
      setRuleFormTab("basic");
      setRuleFormError(t("rules.errKillSwitchDirectTarget"));
      return;
    }

    const finalBypassTailscale =
      actionType === "proxy" ? bypassTailscale : false;
    const finalBypassLanDirect =
      actionType === "proxy" ? bypassLanDirect : false;
    let finalSplitLanes: AppSplitLaneRule[] = [];
    if (actionType === "proxy" && !isTargetScopeActive) {
      const liveExistingLane = editingSplitLaneId
        ? splitLanes.find((l) => l.id === editingSplitLaneId)
        : undefined;
      const splitRes = resolveSplitLanesForRuleSave(
        splitLanes,
        editingSplitLaneId
          ? {
              id: editingSplitLaneId,
              name: splitLaneName,
              enabled: liveExistingLane ? liveExistingLane.enabled : splitLaneEnabled,
              childProcessesText: splitLaneChildProcsText,
              domainsText: splitLaneDomainsText,
              domainPresets: splitLanePresets,
              ipTargetsText: splitLaneIpTargetsText,
              portsText: splitLanePortsText,
              combineMode: splitLaneCombineMode,
              targetType: splitLaneTargetType,
              proxyTarget: splitLaneProxyTarget,
            }
          : null,
        { parentKillSwitch: finalKillSwitch, preserveExistingEnabled: true },
      );
      if (!splitRes.ok) {
        const errMsg = formatSplitLaneError(splitRes.error);
        setRuleFormTab("advanced");
        setShowSplitLanes(true);
        setSplitLaneFormError(errMsg);
        setRuleFormError(errMsg);
        return;
      }
      finalSplitLanes = splitRes.lanes;
      if (splitRes.committedDraft) {
        setSplitLanes(splitRes.lanes);
        setEditingSplitLaneId(null);
        setSplitLaneIsNew(false);
        setSplitLaneFormError(null);
        setSplitLanePreviewPresetId(null);
      }
    }
    const finalAllowQuic = resolveFinalAllowQuicForRuleSave({
      actionType,
      allowQuic,
      mihomoTarget,
      splitLanes: finalSplitLanes,
      proxies,
    });

    let finalExitGuard: AppRule["exit_guard"] = undefined;
    if (actionType === "proxy") {
      const egRes = buildAndValidateExitGuardConfig(
        exitGuardDraft,
        finalKillSwitch,
      );
      if (egRes.errorKey) {
        const msg = egRes.errorDetail
          ? `${t(egRes.errorKey as TranslationKey)} (${egRes.errorDetail})`
          : t(egRes.errorKey as TranslationKey);
        setRuleFormTab("advanced");
        setShowExitGuard(true);
        setExitGuardFormError(msg);
        setRuleFormError(msg);
        return;
      }
      setExitGuardFormError(null);
      finalExitGuard = egRes.config ?? undefined;
    }

    if (savingBatch && effectiveProcessFilter.activeCount > 0) {
      const msg = t("rules.batchProcessFilterConflictErr");
      setRuleFormTab("advanced");
      setPfOpen(true);
      setRuleFormError(msg);
      return;
    }

    let finalProcessFilter: AppRule["process_filter"] = undefined;
    if (!savingBatch && effectiveSingleMatchMode !== "package_family") {
      const pfRes = buildAndValidateProcessFilter({
        cmdlinePatterns: effectiveProcessFilter.cmdlinePatterns,
        cwdPrefixes: effectiveProcessFilter.cwdPrefixes,
        combineMode: effectiveProcessFilter.combineMode,
      });
      if (pfRes.errorCode) {
        const msg = formatProcessFilterError(pfRes.errorCode, pfRes.errorDetail);
        setRuleFormTab("advanced");
        setPfOpen(true);
        setPfFormError(msg);
        setRuleFormError(msg);
        return;
      }
      setPfFormError(null);
      finalProcessFilter = pfRes.filter ?? undefined;
    }

    const saveEpoch = ruleFormEpochRef.current;

    if (savingBatch) {
      const batchRules = buildBatchRulesFromDraft({
        targets: effectiveBatchTargets,
        templateRule: {
          enabled: true,
          include_children: includeChildren,
          kill_switch: finalKillSwitch,
          action,
          mihomo_target: mihomoTarget,
          allow_quic: finalAllowQuic,
          bypass_tailscale: finalBypassTailscale,
          bypass_lan_direct: finalBypassLanDirect,
          ...(finalSplitLanes.length > 0 ? { split_lanes: finalSplitLanes } : {}),
          ...(finalExitGuard ? { exit_guard: finalExitGuard } : {}),
          ...(finalTargetScope ? { target_scope: finalTargetScope } : {}),
        },
        nextId: () => crypto.randomUUID(),
      });
      setFormSubmitting(true);
      try {
        const outcome = await ruleCoordinator.saveBatchFormRules({
          rules: batchRules,
          presetToken: formPresetTokenRef.current ?? getStatusPresetToken(status),
          shouldCommit: () => mountedRef.current,
          shouldUpdateUi: () =>
            mountedRef.current && ruleFormEpochRef.current === saveEpoch,
          onSuccess: () => {
            resetRuleForm();
            setShowRuleForm(false);
          },
          onError: (err) => {
            if (mountedRef.current && ruleFormEpochRef.current === saveEpoch) {
              setRuleFormError(
                isPresetChangedConflict(err)
                  ? formatPresetConflictError(err, t)
                  : String(err),
              );
            }
          },
        });
        if (outcome.status === "error" && isPresetChangedConflict(outcome.error)) {
          await onRefreshStatus(true);
        }
      } finally {
        if (mountedRef.current) {
          setFormSubmitting(false);
        }
      }
      return;
    }

    const effectiveCustomRuleName =
      ruleName.trim() ||
      (resolvedFormTargets.normalizedSingleFromDelimited
        ? (singleResolvedTarget?.name ?? "")
        : "");

    const draftRule: AppRule = {
      id: ruleId,
      name: effectiveCustomRuleName || effectiveSinglePattern,
      enabled: editingRule ? ruleEnabled : true,
      match_mode: effectiveSingleMatchMode,
      pattern: effectiveSinglePattern,
      include_children: includeChildren,
      kill_switch: finalKillSwitch,
      action,
      mihomo_target: mihomoTarget,
      allow_quic: finalAllowQuic,
      bypass_tailscale: finalBypassTailscale,
      bypass_lan_direct: finalBypassLanDirect,
      ...(finalSplitLanes.length > 0 ? { split_lanes: finalSplitLanes } : {}),
      ...(finalExitGuard ? { exit_guard: finalExitGuard } : {}),
      ...(finalProcessFilter ? { process_filter: finalProcessFilter } : {}),
      ...(finalTargetScope ? { target_scope: finalTargetScope } : {}),
    };

    setFormSubmitting(true);
    try {
      const outcome = await ruleCoordinator.saveFormRule({
        rule: draftRule,
        customRuleName: effectiveCustomRuleName,
        presetToken: formPresetTokenRef.current ?? getStatusPresetToken(status),
        shouldCommit: () => mountedRef.current,
        shouldUpdateUi: () =>
          mountedRef.current && ruleFormEpochRef.current === saveEpoch,
        onResolved: ({ matchMode: nextMode, pattern: nextPattern, resolved }) => {
          setMatchMode(nextMode);
          setPattern(nextPattern);
          setInspectedTargetState(null);
          if (resolved) {
            setResolvedFileNotice(formatResolvedSourceNotice(resolved));
          }
        },
        onSuccess: () => {
          resetRuleForm();
          setShowRuleForm(false);
        },
        onError: (err) => {
          if (mountedRef.current && ruleFormEpochRef.current === saveEpoch) {
            setRuleFormError(
              isPresetChangedConflict(err)
                ? formatPresetConflictError(err, t)
                : String(err),
            );
          }
        },
      });
      if (outcome.status === "error" && isPresetChangedConflict(outcome.error)) {
        await onRefreshStatus(true);
      }
    } finally {
      if (mountedRef.current) {
        setFormSubmitting(false);
      }
    }
  };

  const handleEditRule = (rule: AppRule) => {
    if (adminUnavailable || ruleSaving || ruleCoordinator.isPending(rule.id)) return;
    ruleFormEpochRef.current += 1;
    formPresetTokenRef.current = getStatusPresetToken(status);
    targetPickTracker.invalidate();
    setRuleFormTab("basic");
    setRuleFormError(null);
    setBatchTargets([]);
    setPickerDraftTargets([]);
    setPickerSelectionMode("multi");
    setInspectedTargetState(null);
    setResolvedFileNotice(null);
    setShowManualTargetEditor(false);
    setShowTargetMenu(false);
    setShowAdvancedNet(false);
    setTargetMissingError(false);
    setRuleId(rule.id);
    setEditingRule(true);
    setShowRuleForm(true);
    setRuleEnabled(rule.enabled);
    ruleNameManuallyEditedRef.current = false;
    setRuleName(rule.name);
    setMatchMode(rule.match_mode);
    setPattern(rule.pattern);
    setIncludeChildren(rule.include_children);
    setKillSwitch(rule.kill_switch);
    const existingScope = rule.target_scope;
    if (hasActiveFlowTargetScope(existingScope)) {
      setTargetScopeMode("matched");
      setTargetScopeHostsText(
        [
          ...(existingScope?.domains ?? []),
          ...(existingScope?.ip_targets ?? []),
        ].join("\n"),
      );
      setTargetScopePresets(existingScope?.domain_presets ?? []);
      setTargetScopePortsText((existingScope?.ports ?? []).join(", "));
    } else {
      setTargetScopeMode("all");
      setTargetScopeHostsText("");
      setTargetScopePresets([]);
      setTargetScopePortsText("");
    }
    setTargetScopeFormError(null);
    setTargetScopeAppendWarn(null);
    const existingPf = rule.process_filter
      ? normalizeProcessFilterArrays(rule.process_filter)
      : null;
    setPfCmdPatterns(existingPf?.cmdline_patterns ?? []);
    setPfCmdInput("");
    setPfCwdPrefixes(existingPf?.cwd_prefixes ?? []);
    setPfCwdInput("");
    setPfCombineMode(existingPf?.combine_mode ?? "all");
    setPfOpen(hasActiveProcessFilter(existingPf));
    setPfFormError(null);
    if (rule.action.type === "proxy") {
      setActionType("proxy");
      if (rule.action.proxy_id !== BUILTIN_MIHOMO_PROXY_ID) {
        setRuleTargetSource("");
        setRuleMihomoTarget(customProxyMihomoName(rule.action.proxy_id));
      } else {
        const xp = parseCrossProfileNodeMihomoName(rule.mihomo_target);
        if (xp) {
          setRuleTargetSource(xp.profileId);
          setRuleMihomoTarget(rule.mihomo_target ?? "");
        } else {
          setRuleTargetSource("");
          setRuleMihomoTarget(rule.mihomo_target ?? "");
        }
      }
      setAllowQuic(Boolean(rule.allow_quic));
      setBypassTailscale(Boolean(rule.bypass_tailscale));
      setBypassLanDirect(Boolean(rule.bypass_lan_direct));
      const existingSplitLanes = rule.split_lanes ?? [];
      setSplitLanes(existingSplitLanes);
      setShowSplitLanes(existingSplitLanes.length > 0);
      setEditingSplitLaneId(null);
      setSplitLaneIsNew(false);
      setSplitLaneFormError(null);
      setSplitLanePreviewPresetId(null);
      const egDraft = createDefaultExitGuardDraft(rule.exit_guard ?? null);
      setExitGuardDraft(egDraft);
      setShowExitGuard(Boolean(rule.exit_guard?.enabled));
      const fbXp = parseCrossProfileNodeMihomoName(egDraft.fallbackTarget);
      setExitGuardFallbackSource(fbXp ? fbXp.profileId : "");
      setExitGuardFormError(null);
    } else {
      setActionType(rule.action.type);
      setRuleTargetSource("");
      setRuleMihomoTarget("");
      setAllowQuic(false);
      setBypassTailscale(false);
      setBypassLanDirect(false);
      setSplitLanes([]);
      setShowSplitLanes(false);
      setEditingSplitLaneId(null);
      setSplitLaneIsNew(false);
      setSplitLaneFormError(null);
      setSplitLanePreviewPresetId(null);
      setExitGuardDraft(createDefaultExitGuardDraft(null));
      setShowExitGuard(false);
      setExitGuardFallbackSource("");
      setExitGuardFormError(null);
    }
  };

  // Closed-Loop Synergy: jump from TrafficStats / Lineage / Connection Detail -> pre-filled Split-Lane draft
  useEffect(() => {
    if (!pendingSplitLaneJump || adminUnavailable) return;
    const targetRule = (status?.config?.rules ?? []).find(
      (r) =>
        r.id === pendingSplitLaneJump.ruleId &&
        canRuleUseSplitLanes(r),
    );
    if (!targetRule) {
      onConsumePendingSplitLaneJump?.();
      return;
    }
    const domain = pendingSplitLaneJump.domain?.trim() ?? "";
    const ipTarget = pendingSplitLaneJump.ipTarget?.trim() ?? "";
    const portText =
      pendingSplitLaneJump.port && pendingSplitLaneJump.port > 0
        ? String(pendingSplitLaneJump.port)
        : "";
    const childProcess = pendingSplitLaneJump.childProcess?.trim() ?? "";
    handleEditRule(targetRule);
    setRuleFormTab("advanced");
    setShowSplitLanes(true);
    setEditingSplitLaneId(crypto.randomUUID());
    setSplitLaneIsNew(true);
    setSplitLaneName(
      domain
        ? buildSplitLaneDraftNameForDomain(domain)
        : ipTarget
          ? `${ipTarget}${portText ? `:${portText}` : ""}`.slice(0, 48)
          : childProcess
            ? childProcess.replace(/\.exe$/i, "")
            : "",
    );
    setSplitLaneEnabled(true);
    setSplitLaneChildProcsText(childProcess);
    setSplitLaneDomainsText(domain);
    setSplitLaneIpTargetsText(ipTarget);
    setSplitLanePortsText(portText);
    setSplitLanePresets([]);
    setSplitLanePreviewPresetId(null);
    setSplitLaneCombineMode("any");
    setSplitLaneTargetType("builtin_auto");
    setSplitLaneTargetSource("");
    setSplitLaneProxyTarget("");
    setSplitLaneFormError(null);
    onConsumePendingSplitLaneJump?.();
  }, [pendingSplitLaneJump?.seq]);

  // Closed-Loop Synergy: jump from Lineage / Connection Detail -> pre-filled Create Rule draft
  useEffect(() => {
    if (!pendingRuleCreateJump || adminUnavailable) return;
    onSubTabChange("apps");
    resetRuleForm();
    setShowRuleForm(true);
    const exePath = pendingRuleCreateJump.exePath?.trim() ?? "";
    const procName = pendingRuleCreateJump.processName?.trim() ?? "";
    if (exePath) {
      setMatchMode("executable_path");
      setPattern(exePath);
    } else if (procName) {
      setMatchMode("process_name");
      setPattern(procName);
    }
    setRuleName(
      procName.replace(/\.exe$/i, "") ||
        exePath.replace(/\//g, "\\").split("\\").pop()?.replace(/\.exe$/i, "") ||
        "",
    );
    if (pendingRuleCreateJump.isSharedRuntime) {
      setPfOpen(true);
      setPfCmdPatterns(
        pendingRuleCreateJump.suggestedPattern
          ? [pendingRuleCreateJump.suggestedPattern]
          : [],
      );
      setPfCwdPrefixes(
        pendingRuleCreateJump.suggestedCwd
          ? [pendingRuleCreateJump.suggestedCwd]
          : [],
      );
    }
    if (pendingRuleCreateJump.targetScopeHost?.trim()) {
      setTargetScopeMode("matched");
      setTargetScopeHostsText(pendingRuleCreateJump.targetScopeHost.trim());
      setTargetScopePortsText(
        pendingRuleCreateJump.targetScopePort &&
          pendingRuleCreateJump.targetScopePort > 0
          ? String(pendingRuleCreateJump.targetScopePort)
          : "",
      );
      setTargetScopePresets([]);
      setKillSwitch(false);
      setTargetScopeFormError(null);
    }
    onScrollTop();
    onConsumePendingRuleCreateJump?.();
  }, [pendingRuleCreateJump?.seq]);

  // Closed-Loop Synergy: jump from Connection Detail Diagnosis -> edit existing rule
  useEffect(() => {
    if (!pendingRuleEditJump || adminUnavailable) return;
    const targetRule = (status?.config?.rules ?? []).find(
      (r) => r.id === pendingRuleEditJump.ruleId,
    );
    if (!targetRule) {
      onConsumePendingRuleEditJump?.();
      return;
    }
    onSubTabChange("apps");
    handleEditRule(targetRule);
    if (pendingRuleEditJump.appendTargetScopeHost?.trim()) {
      const evalRes = evaluateAppendTargetToScope(
        targetRule.target_scope,
        pendingRuleEditJump.appendTargetScopeHost.trim(),
        pendingRuleEditJump.appendTargetScopePort,
      );
      setRuleFormTab("basic");
      setTargetScopeFormError(null);
      if (evalRes.status === "exact") {
        const existingScope = targetRule.target_scope;
        const existingHosts = [
          ...(existingScope?.domains ?? []),
          ...(existingScope?.ip_targets ?? []),
        ];
        const nextHostLower = evalRes.appendHost.toLowerCase();
        if (!existingHosts.some((h) => h.trim().toLowerCase() === nextHostLower)) {
          existingHosts.push(evalRes.appendHost);
        }
        setTargetScopeMode("matched");
        setTargetScopeHostsText(existingHosts.join("\n"));
        setTargetScopePortsText((existingScope?.ports ?? []).join(", "));
        setTargetScopePresets(existingScope?.domain_presets ?? []);
        setKillSwitch(false);
        setTargetScopeAppendWarn(null);
      } else if (evalRes.status === "semantic_conflict") {
        setTargetScopeAppendWarn(t("rules.targetScopeAppendSemanticWarn"));
      } else {
        setTargetScopeAppendWarn(null);
      }
    } else if (pendingRuleEditJump.section === "split_lanes") {
      setRuleFormTab("advanced");
      setShowSplitLanes(true);
    } else if (pendingRuleEditJump.section === "exit_guard") {
      setRuleFormTab("advanced");
      setShowExitGuard(true);
    } else if (pendingRuleEditJump.section === "process_filter") {
      setRuleFormTab("advanced");
      setPfOpen(true);
    }
    onConsumePendingRuleEditJump?.();
  }, [pendingRuleEditJump?.seq]);

  const exitGuardByRuleId = useMemo(() => {
    const map = new Map<string, NonNullable<EngineStatus["exit_guard_statuses"]>[number]>();
    for (const st of status?.exit_guard_statuses ?? []) {
      map.set(st.rule_id, st);
    }
    return map;
  }, [status?.exit_guard_statuses]);

  const handleManualProbeRule = async (targetRuleId: string) => {
    if (!onProbeRuleExit || adminUnavailable || probingRuleIds[targetRuleId]) return;
    const now = Date.now();
    if ((probeCooldownUntil[targetRuleId] ?? 0) > now) return;
    setProbingRuleIds((prev) => ({ ...prev, [targetRuleId]: true }));
    onError(null);
    try {
      await onProbeRuleExit(targetRuleId);
      setProbeCooldownUntil((prev) => ({ ...prev, [targetRuleId]: Date.now() + 5000 }));
    } catch (e) {
      onError(String(e));
    } finally {
      if (mountedRef.current) {
        setProbingRuleIds((prev) => {
          const next = { ...prev };
          delete next[targetRuleId];
          return next;
        });
      }
    }
  };

  const handleAcceptBaselineAction = async (targetRuleId: string) => {
    if (!onAcceptRuleExitBaseline || adminUnavailable || guardActionPending[targetRuleId]) return;
    setGuardActionPending((prev) => ({ ...prev, [targetRuleId]: true }));
    onError(null);
    try {
      await onAcceptRuleExitBaseline(targetRuleId);
    } catch (e) {
      onError(String(e));
    } finally {
      if (mountedRef.current) {
        setGuardActionPending((prev) => {
          const next = { ...prev };
          delete next[targetRuleId];
          return next;
        });
      }
    }
  };

  const handlePauseGuardAction = async (targetRuleId: string, durationMinutes: number) => {
    if (!onPauseRuleExitGuard || adminUnavailable || guardActionPending[targetRuleId]) return;
    setGuardActionPending((prev) => ({ ...prev, [targetRuleId]: true }));
    onError(null);
    try {
      await onPauseRuleExitGuard(targetRuleId, durationMinutes);
    } catch (e) {
      onError(String(e));
    } finally {
      if (mountedRef.current) {
        setGuardActionPending((prev) => {
          const next = { ...prev };
          delete next[targetRuleId];
          return next;
        });
      }
    }
  };

  const updateRuleRealtime = (rule: AppRule, patch: Partial<AppRule>) => {
    if (adminUnavailable || ruleCoordinator.isPending(rule.id)) return;
    onError(null);
    void ruleCoordinator.updateRuleRealtime(rule, patch, {
      onAppliedToForm: (updated, appliedPatch) => {
        if (mountedRef.current && editingRule && ruleId === rule.id) {
          if ("enabled" in appliedPatch && appliedPatch.enabled !== undefined) {
            setRuleEnabled(updated.enabled);
          }
          if ("kill_switch" in appliedPatch && appliedPatch.kill_switch !== undefined) {
            setKillSwitch(updated.kill_switch);
          }
        }
      },
    });
  };

  const handleToggleRule = (rule: AppRule) => {
    updateRuleRealtime(rule, { enabled: !rule.enabled });
  };

  const handleToggleKillSwitch = (rule: AppRule) => {
    if (rule.action.type !== "proxy") return;
    updateRuleRealtime(rule, { kill_switch: !rule.kill_switch });
  };

  const handleDeleteRule = async (id: string) => {
    if (adminUnavailable || ruleCoordinator.isPending(id)) return;
    onError(null);
    await ruleCoordinator.deleteRule(id, {
      onDeleted: () => {
        if (mountedRef.current && editingRule && ruleId === id) {
          resetRuleForm();
          setShowRuleForm(false);
        }
      },
    });
  };

  const totalRulesCount = status?.rules_count ?? rules.length;
  const enabledRulesCount =
    status?.enabled_rules_count ?? rules.filter((r) => r.enabled).length;
  const hasTrackedPids = Boolean(status && (status.diagnostics || status.user_scoped));
  const rulesHeaderSubtitle = hasTrackedPids
    ? t("rules.headerSummary", {
        total: totalRulesCount,
        enabled: enabledRulesCount,
        pids: status?.active_tracked_pids ?? 0,
      })
    : t("rules.headerSummaryNoPid", {
        total: totalRulesCount,
        enabled: enabledRulesCount,
      });

  const directBypassRestricted =
    isElevated === false || Boolean(status?.user_scoped);
  const inboundsHeaderSubtitle = t("rules.inboundsHeaderSummary", {
    mixed: mainMixedEnabled ? `:${mainMixedRuntimePort}` : t("rules.mixedStateDisabled"),
    wsl: savedWslConfig.enabled ? `:${wslEnvPort}` : t("rules.mixedStateDisabled"),
    custom: customListeners.length,
    max: MAX_CUSTOM_LISTENERS,
  });
  const activeInboundsCount =
    (mainMixedEnabled ? 1 : 0) +
    (savedWslConfig.enabled ? 1 : 0) +
    customListeners.filter((c) => c.enabled).length;
  const inboundAddUac =
    adminUac && !inboundSaving && customListeners.length < MAX_CUSTOM_LISTENERS;
  const inboundAddDisabled =
    customListeners.length >= MAX_CUSTOM_LISTENERS ||
    adminActionDisabled(inboundSaving);
  const inboundAddTitle = adminLocked
    ? adminTip
    : customListeners.length >= MAX_CUSTOM_LISTENERS
      ? t("rules.inboundLimitReachedTip", { max: MAX_CUSTOM_LISTENERS })
      : undefined;

  useEffect(() => {
    let active = true;
    api
      .getShimsSnapshot()
      .then((snap) => {
        if (active) setShimsCount(snap.manifest.shims.length);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  return (
    <>
      <PageHeader
        title={t("rules.title")}
        subtitle={
          rulesSubTab === "apps"
            ? rulesHeaderSubtitle
            : rulesSubTab === "shims"
              ? t("shims.headerSubtitle")
              : inboundsHeaderSubtitle
        }
        actions={
          rulesSubTab === "apps" ? (
            <Button
              size="sm"
              variant="primary"
              disabled={adminActionDisabled(ruleSaving)}
              uacLocked={adminUac && !ruleSaving}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={() => {
                if (ruleEditorOpen && !editingRule) {
                  resetRuleForm();
                  setShowRuleForm(false);
                } else {
                  resetRuleForm();
                  setShowRuleForm(true);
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
          ) : rulesSubTab === "inbounds" ? (
            <Button
              size="sm"
              variant="primary"
              disabled={inboundAddDisabled}
              uacLocked={inboundAddUac}
              onUacElevate={onRelaunchAsAdmin}
              title={inboundAddTitle}
              onClick={handleOpenAddInbound}
            >
              <PlusIcon />
              <span>{t("rules.inboundAddBtn")}</span>
            </Button>
          ) : undefined
        }
      />

      <SubTabBar<RulesSubTab>
        value={rulesSubTab}
        onChange={onSubTabChange}
        tabs={[
          {
            value: "apps",
            label: t("rules.tabApps"),
            count: totalRulesCount,
          },
          {
            value: "shims",
            label: t("rules.tabShims"),
            count: shimsCount,
          },
          {
            value: "inbounds",
            label: t("rules.tabInbounds"),
            count: activeInboundsCount,
          },
        ]}
      />

      {rulesSubTab === "shims" && (
        <ShimsTabPanel
          status={status}
          mihomoProxiesSnap={mihomoProxiesSnap}
          profileBindableNodes={profileBindableNodes}
          t={t}
          onError={onError}
          onScrollTop={onScrollTop}
          onCountChange={setShimsCount}
        />
      )}

      {rulesSubTab === "apps" && (
      <>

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
              disabled={adminActionDisabled(sysUpdaterQuickPending)}
              uacLocked={adminUac && !sysUpdaterQuickPending}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={() => void handleEnableSystemUpdaterQuick()}
            >
              <span>{t("rules.msixUpdaterBannerBtn")}</span>
            </Button>
          }
        />
      )}

      {ruleEditorOpen && (() => {
        const trimmedPattern = pattern.trim();
        const hasTarget = trimmedPattern.length > 0;
        const formDisabled = adminUnavailable || ruleSaving;
        const targetDisplayName = deriveTargetDisplayName(ruleName, matchMode, pattern);
        const previewIconTone =
          actionType === "proxy" ? "info" : actionType === "block" ? "danger" : "accent";

        const groups = (mihomoProxiesSnap?.groups ?? []).filter(
          (g) =>
            !g.hidden &&
            g.name !== "GLOBAL" &&
            !customGroupTargetOpts.nameSet.has(g.name),
        );
        const bindableNodes = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
          (n) => !parseCustomProxyMihomoName(n) && !isCrossProfileMihomoName(n),
        );
        const customTargetNames = proxies.map((p) => customProxyMihomoName(p.id));
        const activeProfileId = status?.mihomo?.active_profile_id ?? null;
        const showTargetSourcePicker =
          profileBindableNodes.length >= 2 || ruleTargetSource !== "";
        const targetSourceOptions: SelectOption[] = [
          { value: "", label: t("rules.targetSourceActive") },
          ...profileBindableNodes.map((entry) => {
            const tags: string[] = [];
            if (activeProfileId && entry.profile_id.toLowerCase() === activeProfileId.toLowerCase()) {
              tags.push(t("rules.targetSourceCurrentTag"));
            }
            tags.push(t("rules.targetSourceNodeCount", { count: entry.nodes.length }));
            return {
              value: entry.profile_id,
              label: `${entry.profile_name} (${tags.join(" · ")})`,
            };
          }),
          ...(ruleTargetSource &&
          !profileBindableNodes.some(
            (e) => e.profile_id.toLowerCase() === ruleTargetSource.toLowerCase(),
          )
            ? [
                {
                  value: ruleTargetSource,
                  label: t("rules.unknownProfile"),
                },
              ]
            : []),
        ];
        const selectedSourceEntry = ruleTargetSource
          ? profileBindableNodes.find(
              (e) => e.profile_id.toLowerCase() === ruleTargetSource.toLowerCase(),
            )
          : undefined;
        const hasSavedTarget = ruleMihomoTarget.trim().length > 0;
        const savedTarget = hasSavedTarget ? ruleMihomoTarget : "";
        const customSavedId = parseCustomProxyMihomoName(savedTarget);
        const xpSaved = parseCrossProfileNodeMihomoName(savedTarget);

        let targetOptions: SelectOption[];
        if (ruleTargetSource !== "") {
          const isSourceActive = Boolean(
            activeProfileId &&
              ruleTargetSource.toLowerCase() === activeProfileId.toLowerCase(),
          );
          const sourceNodeOpts: SelectOption[] = [];
          const sourceKnownValues = new Set<string>();
          for (const node of selectedSourceEntry?.nodes ?? []) {
            const encoded = crossProfileNodeMihomoName(
              selectedSourceEntry!.profile_id,
              node.name,
            );
            if (!encoded) continue;
            sourceKnownValues.add(encoded);
            const liveNode = isSourceActive
              ? mihomoProxiesSnap?.nodes[node.name]
              : undefined;
            const typeText = node.proxy_type || liveNode?.proxy_type || "";
            const delayText =
              typeof liveNode?.delay_ms === "number" && liveNode.delay_ms > 0
                ? ` · ${liveNode.delay_ms}ms`
                : "";
            const suffix = typeText ? ` (${typeText}${delayText})` : "";
            sourceNodeOpts.push({
              value: encoded,
              group: selectedSourceEntry?.profile_name,
              label: `${node.name}${suffix}`,
            });
          }
          const hasMissingXpSaved =
            hasSavedTarget && !sourceKnownValues.has(savedTarget);
          targetOptions = [
            ...sourceNodeOpts,
            ...(hasMissingXpSaved
              ? [
                  {
                    value: savedTarget,
                    label: xpSaved
                      ? t("rules.crossProfileTargetStaleOpt", {
                          name: xpSaved.nodeName,
                        })
                      : savedTarget,
                  },
                ]
              : []),
          ];
        } else {
          const knownNames = new Set<string>([
            ...customGroupTargetOpts.nameSet,
            ...customTargetNames,
            ...groups.map((g) => g.name),
            ...bindableNodes,
            "GLOBAL",
            "DIRECT",
            "REJECT",
          ]);
          const hasMissingSaved = hasSavedTarget && !knownNames.has(savedTarget);
          const allowDirectTargetOption =
            !killSwitch || savedTarget.trim().toUpperCase() === "DIRECT";

          targetOptions = [
            { value: "", label: t("rules.mihomoTargetAuto") },
            ...customGroupTargetOpts.options,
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
        }

        const activeAdvNetTags: string[] = [];
        if (actionType === "proxy") {
          if (!quicDisabled && allowQuic) activeAdvNetTags.push(t("rules.advNetTagQuic"));
          if (bypassTailscale) activeAdvNetTags.push(t("rules.advNetTagTailscale"));
          if (bypassLanDirect) activeAdvNetTags.push(t("rules.advNetTagLan"));
        }

        const renderTargetDropdownMenu = (alignRight: boolean, append = false) => (
          <div
            className={`rule-split-menu${alignRight ? " is-align-right" : ""}`}
            role="menu"
          >
            <button
              type="button"
              role="menuitem"
              className="rule-split-menu-item"
              disabled={formDisabled || targetPicking}
              onClick={() => {
                setShowTargetMenu(false);
                void handlePickExe(append);
              }}
            >
              <FileIcon width={14} height={14} />
              <span>{t("rules.pickFromFileMenu")}</span>
            </button>
            <button
              type="button"
              role="menuitem"
              className="rule-split-menu-item"
              disabled={formDisabled || targetPicking}
              onClick={() => {
                setShowTargetMenu(false);
                void handlePickDir(append);
              }}
            >
              <FolderIcon width={14} height={14} />
              <span>{t("rules.pickFromDirMenu")}</span>
            </button>
            {!append && (
              <button
                type="button"
                role="menuitem"
                className="rule-split-menu-item"
                disabled={formDisabled}
                onClick={openManualTargetEditor}
              >
                <EditIcon width={14} height={14} />
                <span>{t("rules.manualTargetMenu")}</span>
              </button>
            )}
          </div>
        );

        const advancedActiveCount = countActiveAdvancedRuleOptions({
          actionType,
          allowQuic: !quicDisabled && allowQuic,
          bypassTailscale,
          bypassLanDirect,
          splitLanesCount: splitLanes.length,
          exitGuardEnabled: exitGuardDraft.enabled,
          processFilterActiveCount: effectiveProcessFilter.activeCount,
          isBatchMode,
          matchMode,
        });
        const hasAnyAdvancedSection =
          actionType === "proxy" || (!isBatchMode && matchMode !== "package_family");
        const manualBatchPreview =
          !editingRule &&
          batchTargets.length <= 1 &&
          matchMode === "process_name" &&
          /[\r\n;；,，]/.test(pattern)
            ? resolvedFormTargets.targets
            : [];
        const effectiveBatchCount = resolvedFormTargets.isBatch
          ? resolvedFormTargets.targets.length
          : 0;
        const submitIsBatch = resolvedFormTargets.isBatch;
        const hasBatchIgnoredProcessFilter =
          isBatchMode && effectiveProcessFilter.activeCount > 0;
        const handleClearProcessFilterForBatch = () => {
          setPfCmdPatterns([]);
          setPfCmdInput("");
          setPfCwdPrefixes([]);
          setPfCwdInput("");
          setPfFormError(null);
          setRuleFormError(null);
        };
        const batchHasProcessName =
          !editingRule &&
          resolvedFormTargets.targets.some((item) => item.matchMode === "process_name");
        const closeRuleEditor = () => {
          resetRuleForm();
          setShowRuleForm(false);
        };
        const renderProcessFilterPanel = () => {
          if (isBatchMode || matchMode === "package_family") return null;
          const activeCount = effectiveProcessFilter.activeCount;
          const hasBothPfCategories = effectiveProcessFilter.hasBothCategories;
          return (
            <div className="rule-adv-net">
              <button
                type="button"
                className="rule-adv-net-toggle"
                aria-expanded={pfOpen}
                disabled={formDisabled}
                onClick={() => setPfOpen((v) => !v)}
              >
                <span className="rule-adv-net-left">
                  <ChevronRightIcon
                    width={14}
                    height={14}
                    className={`rule-adv-net-chevron${pfOpen ? " is-open" : ""}`}
                  />
                  <span className="rule-adv-net-title">{t("rules.pfTitle")}</span>
                  <span className="rule-adv-net-sub">{t("rules.pfSub")}</span>
                </span>
                <span className="rule-adv-net-badges">
                  {activeCount > 0 && (
                    <>
                      <Badge tone="accent">
                        {t("rules.pfBadgeActive", { count: activeCount })}
                      </Badge>
                      <Badge tone="warn">{t("rules.pfBadgeRuntimeOnly")}</Badge>
                    </>
                  )}
                </span>
              </button>
              {pfOpen && (
                <div className="rule-adv-net-body rule-pf-body">
                  <div className="rule-pf-group">
                    <span className="rule-pf-label">{t("rules.pfCmdLabel")}</span>
                    <div className="rule-pf-input-row">
                      <input
                        type="text"
                        className="input mono"
                        value={pfCmdInput}
                        disabled={formDisabled}
                        placeholder={t("rules.pfCmdPlaceholder")}
                        onChange={(e) => {
                          setPfCmdInput(e.target.value);
                          setPfFormError(null);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            handleAddPfCmdPattern();
                          }
                        }}
                      />
                      <Button
                        disabled={formDisabled || !pfCmdInput.trim()}
                        onClick={handleAddPfCmdPattern}
                      >
                        {t("rules.pfCmdAdd")}
                      </Button>
                      <Button
                        disabled={formDisabled}
                        onClick={handleOpenProcessPickerForFilter}
                      >
                        {t("rules.pfCmdPickBtn")}
                      </Button>
                    </div>
                    {pfCmdPatterns.length > 0 ? (
                      <div className="rule-pf-chips">
                        {pfCmdPatterns.map((pat) => (
                          <span key={pat} className="rule-pf-chip mono" title={pat}>
                            <span className="rule-pf-chip-text">{pat}</span>
                            <button
                              type="button"
                              className="rule-pf-chip-remove"
                              disabled={formDisabled}
                              aria-label={`Remove ${pat}`}
                              onClick={() =>
                                setPfCmdPatterns((prev) => prev.filter((p) => p !== pat))
                              }
                            >
                              ×
                            </button>
                          </span>
                        ))}
                      </div>
                    ) : (
                      <span className="rule-adv-net-sub">{t("rules.pfCmdEmpty")}</span>
                    )}
                  </div>

                  <div className="rule-pf-group">
                    <span className="rule-pf-label">{t("rules.pfCwdLabel")}</span>
                    <div className="rule-pf-input-row">
                      <input
                        type="text"
                        className="input mono"
                        value={pfCwdInput}
                        disabled={formDisabled}
                        placeholder={t("rules.pfCwdPlaceholder")}
                        onChange={(e) => {
                          setPfCwdInput(e.target.value);
                          setPfFormError(null);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            handleAddPfCwdPrefix();
                          }
                        }}
                      />
                      <Button
                        disabled={formDisabled || !pfCwdInput.trim()}
                        onClick={() => handleAddPfCwdPrefix()}
                      >
                        {t("rules.pfCmdAdd")}
                      </Button>
                      <Button
                        disabled={formDisabled}
                        onClick={handleBrowsePfCwd}
                      >
                        {t("rules.pfCwdBrowse")}
                      </Button>
                    </div>
                    {pfCwdPrefixes.length > 0 ? (
                      <div className="rule-pf-chips">
                        {pfCwdPrefixes.map((cwd) => (
                          <span key={cwd} className="rule-pf-chip mono" title={cwd}>
                            <span className="rule-pf-chip-text">{cwd}</span>
                            <button
                              type="button"
                              className="rule-pf-chip-remove"
                              disabled={formDisabled}
                              aria-label={`Remove ${cwd}`}
                              onClick={() =>
                                setPfCwdPrefixes((prev) => prev.filter((c) => c !== cwd))
                              }
                            >
                              ×
                            </button>
                          </span>
                        ))}
                      </div>
                    ) : (
                      <span className="rule-adv-net-sub">{t("rules.pfCwdEmpty")}</span>
                    )}
                  </div>

                  {hasBothPfCategories && (
                    <div className="rule-pf-group">
                      <span className="rule-pf-label">{t("rules.pfCombineLabel")}</span>
                      <SegmentedControl<ProcessFilterCombineMode>
                        size="sm"
                        ariaLabel={t("rules.pfCombineLabel")}
                        disabled={formDisabled}
                        value={pfCombineMode}
                        onChange={setPfCombineMode}
                        options={[
                          { value: "all", label: t("rules.pfCombineAll") },
                          { value: "any", label: t("rules.pfCombineAny") },
                        ]}
                      />
                    </div>
                  )}

                  {pfFormError && <div className="inline-hint danger">{pfFormError}</div>}

                  {activeCount > 0 && (
                    <div className="inline-hint warn">{t("rules.pfRuntimeOnlyHint")}</div>
                  )}
                </div>
              )}
            </div>
          );
        };

        return (
          <Modal
            open={ruleEditorOpen}
            onClose={closeRuleEditor}
            preventClose={
              ruleSaving ||
              showProcessPicker ||
              directBypassModalOpen ||
              customGroupModalOpen
            }
            size="lg"
            cardClassName="rule-editor-modal"
            bodyClassName="rule-editor-modal-body"
            ariaLabel={editingRule ? t("rules.formEditTitle") : t("rules.formCreateTitle")}
            title={editingRule ? t("rules.formEditTitle") : t("rules.formCreateTitle")}
            subtitle={!editingRule ? t("rules.formCreateSubtitle") : undefined}
            headerActions={
              <Button
                size="sm"
                disabled={ruleSaving}
                onClick={closeRuleEditor}
              >
                {t("common.cancel")}
              </Button>
            }
            footer={
              <>
                <div className="rule-editor-footer-hint">
                  {submitIsBatch
                    ? t("rules.batchSplitSummary", { count: effectiveBatchCount })
                    : null}
                </div>
                <div className="modal-footer-actions">
                  <Button disabled={ruleSaving} onClick={closeRuleEditor}>
                    {t("common.cancel")}
                  </Button>
                  <Button
                    type="submit"
                    form="rule-editor-form"
                    variant="primary"
                    disabled={formDisabled || targetPicking}
                  >
                    {submitIsBatch
                      ? t("rules.batchSaveAndCreate", { count: effectiveBatchCount })
                      : t("rules.saveAndApply")}
                  </Button>
                </div>
              </>
            }
          >
            <div className="rule-editor-tabs-bar">
              <SubTabBar<"basic" | "advanced">
                compact
                value={ruleFormTab}
                onChange={setRuleFormTab}
                ariaLabel={editingRule ? t("rules.formEditTitle") : t("rules.formCreateTitle")}
                tabs={[
                  { value: "basic", label: t("rules.editorTabBasic") },
                  {
                    value: "advanced",
                    label: t("rules.editorTabAdvanced"),
                    ...(advancedActiveCount > 0 ? { count: advancedActiveCount } : {}),
                  },
                ]}
              />
            </div>

            <form
              id="rule-editor-form"
              className="rule-editor-form"
              onSubmit={(e) => void handleSaveRule(e)}
            >
              {ruleFormTab === "basic" && (
                <>
                  <section className="rule-form-section">
                    <div className="rule-form-section-title">{t("rules.stepTargetTitle")}</div>

                    {hasBatchCard && (
                      <div className="rule-batch-card">
                        <div className="rule-batch-head">
                          <span className="rule-batch-title">
                            {t("rules.batchSelectedTitle", { count: batchTargets.length })}
                          </span>
                          <div className="rule-batch-actions">
                            <div
                              ref={targetMenuAnchorRef}
                              className="rule-split-wrap is-compact"
                            >
                              <button
                                type="button"
                                className="btn is-sm rule-split-btn rule-split-main"
                                disabled={formDisabled}
                                onClick={() => {
                                  setShowTargetMenu(false);
                                  handleOpenAppPicker("multi");
                                }}
                              >
                                <PlusIcon width={13} height={13} />
                                <span>{t("rules.batchAddMoreBtn")}</span>
                              </button>
                              <button
                                type="button"
                                className="btn is-sm rule-split-btn rule-split-caret"
                                aria-haspopup="menu"
                                aria-expanded={showTargetMenu}
                                aria-label={t("rules.pickMoreMenuAria")}
                                disabled={formDisabled}
                                onClick={() => setShowTargetMenu((v) => !v)}
                              >
                                <ChevronDownIcon width={13} height={13} />
                              </button>
                              {showTargetMenu && renderTargetDropdownMenu(true, true)}
                            </div>
                            <Button
                              size="sm"
                              disabled={formDisabled}
                              onClick={() => {
                                setBatchTargets([]);
                                setPattern("");
                                ruleNameManuallyEditedRef.current = false;
                                setRuleName("");
                              }}
                            >
                              {t("rules.batchClearAllBtn")}
                            </Button>
                          </div>
                        </div>
                        <div className="rule-batch-list">
                          {batchTargets.map((item) => {
                            const exists = existingRuleTargetKeySet.has(item.key);
                            return (
                              <div key={item.key} className="rule-batch-item">
                                <RuleAppIcon
                                  lazy
                                  matchMode={item.matchMode}
                                  pattern={item.pattern}
                                  iconTone={previewIconTone}
                                  fallbackPackageFamily={item.fallbackPackageFamily}
                                />
                                <div className="rule-batch-item-main">
                                  <div className="rule-batch-item-head">
                                    <span className="rule-batch-item-name" title={item.name}>
                                      {item.name}
                                    </span>
                                    <Badge tone="info" className="rule-type-badge">
                                      {t(`mode.${item.matchMode}`)}
                                    </Badge>
                                    {exists && (
                                      <Badge tone="warn">
                                        {t("rules.batchAlreadyExistsBadge")}
                                      </Badge>
                                    )}
                                  </div>
                                  <div
                                    className="rule-batch-item-pattern mono"
                                    title={item.pattern}
                                  >
                                    {item.pattern}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  className="rule-batch-remove"
                                  disabled={formDisabled}
                                  aria-label={`Remove ${item.name}`}
                                  onClick={() => handleRemoveBatchTarget(item.key)}
                                >
                                  ×
                                </button>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {!hasBatchCard && !hasTarget && !showManualTargetEditor && (
                      <div
                        className={`rule-target-empty-box${targetMissingError ? " is-error" : ""}`}
                      >
                        <div
                          ref={targetMenuAnchorRef}
                          className="rule-split-wrap is-primary-entry"
                        >
                          <button
                            type="button"
                            className="btn is-primary rule-split-btn rule-split-main"
                            disabled={formDisabled}
                            onClick={() => {
                              setShowTargetMenu(false);
                              handleOpenAppPicker("multi");
                            }}
                          >
                            <CpuIcon />
                            <span>{t("rules.pickAppPrimary")}</span>
                          </button>
                          <button
                            type="button"
                            className="btn is-primary rule-split-btn rule-split-caret"
                            aria-haspopup="menu"
                            aria-expanded={showTargetMenu}
                            aria-label={t("rules.pickMoreMenuAria")}
                            disabled={formDisabled}
                            onClick={() => setShowTargetMenu((v) => !v)}
                          >
                            <ChevronDownIcon width={14} height={14} />
                          </button>
                          {showTargetMenu && renderTargetDropdownMenu(false)}
                        </div>
                        <div className="rule-target-empty-hint">{t("rules.targetEmptyHint")}</div>
                        {targetMissingError && (
                          <div className="inline-hint danger rule-target-missing-hint">
                            {t("rules.errMissingTarget")}
                          </div>
                        )}
                      </div>
                    )}

                    {!hasBatchCard && hasTarget && (
                      <div className="rule-target-preview-card">
                        <RuleAppIcon
                          matchMode={matchMode}
                          pattern={pattern}
                          iconTone={previewIconTone}
                        />
                        <div className="rule-target-preview-main">
                          <div className="rule-target-preview-head">
                            <span
                              className="rule-target-preview-name"
                              title={targetDisplayName}
                            >
                              {targetDisplayName}
                            </span>
                            <Badge tone="info" className="rule-type-badge">
                              {t(`mode.${matchMode}`)}
                            </Badge>
                          </div>
                          <div
                            className="rule-target-preview-pattern mono"
                            title={trimmedPattern}
                          >
                            {trimmedPattern}
                          </div>
                        </div>
                        <div className="rule-target-preview-actions">
                          {!editingRule && (
                            <Button
                              size="sm"
                              disabled={formDisabled}
                              onClick={() => handleOpenAppPicker("multi")}
                            >
                              <PlusIcon width={13} height={13} />
                              <span>{t("rules.batchAddMoreBtn")}</span>
                            </Button>
                          )}
                          <div
                            ref={targetMenuAnchorRef}
                            className="rule-split-wrap is-compact"
                          >
                            <button
                              type="button"
                              className="btn is-sm rule-split-btn rule-split-main"
                              disabled={formDisabled}
                              onClick={() => {
                                setShowTargetMenu(false);
                                handleOpenAppPicker("replace");
                              }}
                            >
                              <span>{t("rules.changeAppBtn")}</span>
                            </button>
                            <button
                              type="button"
                              className="btn is-sm rule-split-btn rule-split-caret"
                              aria-haspopup="menu"
                              aria-expanded={showTargetMenu}
                              aria-label={t("rules.pickMoreMenuAria")}
                              disabled={formDisabled}
                              onClick={() => setShowTargetMenu((v) => !v)}
                            >
                              <ChevronDownIcon width={13} height={13} />
                            </button>
                            {showTargetMenu && renderTargetDropdownMenu(true)}
                          </div>
                          <Button
                            size="sm"
                            disabled={formDisabled}
                            title={t("rules.adjustTargetTitle")}
                            onClick={() => setShowManualTargetEditor((v) => !v)}
                          >
                            {showManualTargetEditor
                              ? t("rules.collapseAdvancedFields")
                              : t("rules.adjustTargetBtn")}
                          </Button>
                        </div>
                      </div>
                    )}

                    {!hasBatchCard && showManualTargetEditor && (
                      <div
                        className={`rule-target-advanced-panel${
                          targetMissingError && !hasTarget ? " is-error" : ""
                        }`}
                      >
                        <div className="rule-target-advanced-head">
                          <span className="rule-target-advanced-title">
                            {t("rules.manualEditorTitle")}
                          </span>
                          <Button
                            size="sm"
                            disabled={formDisabled}
                            onClick={() => setShowManualTargetEditor(false)}
                          >
                            {t("rules.collapseAdvancedFields")}
                          </Button>
                        </div>
                        <div className="rule-target-advanced-grid">
                          <div className="field">
                            <label>{t("rules.nameLabel")}</label>
                            <input
                              className="input"
                              type="text"
                              disabled={formDisabled}
                              value={ruleName}
                              onChange={(e) => {
                                ruleNameManuallyEditedRef.current = true;
                                setRuleName(e.target.value);
                              }}
                              placeholder={t("rules.namePlaceholder")}
                            />
                          </div>
                          <div className="field">
                            <label>{t("rules.matchModeLabel")}</label>
                            <CustomSelect<MatchMode>
                              fullWidth
                              disabled={formDisabled}
                              value={matchMode}
                              onChange={(next) => {
                                targetPickTracker.invalidate();
                                setMatchMode(next);
                                setInspectedTargetState(null);
                                setResolvedFileNotice(null);
                              }}
                              options={[
                                { value: "executable_path", label: t("rules.matchModeExe") },
                                { value: "directory_prefix", label: t("rules.matchModeDir") },
                                { value: "process_name", label: t("rules.matchModeProc") },
                                { value: "package_family", label: t("rules.matchModePkg") },
                              ]}
                            />
                          </div>
                        </div>
                        <div className="field">
                          <label>
                            {matchMode === "package_family"
                              ? t("rules.targetLabelPkg")
                              : t("rules.targetLabel")}
                          </label>
                          <div className="rule-manual-target-row">
                            <input
                              ref={targetPatternInputRef}
                              className="input mono"
                              type="text"
                              disabled={formDisabled}
                              value={pattern}
                              onChange={(e) => {
                                targetPickTracker.invalidate();
                                setPattern(e.target.value);
                                if (!editingRule) {
                                  setBatchTargets([]);
                                }
                                if (e.target.value.trim()) {
                                  setTargetMissingError(false);
                                }
                                setInspectedTargetState(null);
                                setResolvedFileNotice(null);
                              }}
                              onPaste={handleTargetInputPaste}
                              placeholder={
                                matchMode === "package_family"
                                  ? t("rules.targetPlaceholderPkg")
                                  : t("rules.targetPlaceholder")
                              }
                            />
                            {!editingRule && manualBatchPreview.length > 1 && (
                              <Button
                                disabled={formDisabled}
                                onClick={handleAddManualTargetsToBatch}
                              >
                                {t("rules.batchAddMoreBtn")} ({manualBatchPreview.length})
                              </Button>
                            )}
                          </div>
                          {!editingRule && matchMode === "process_name" && (
                            <div className="setting-hint-muted">
                              {t("rules.batchManualMultiHint")}
                            </div>
                          )}
                        </div>
                        {targetMissingError && !hasTarget && (
                          <div className="inline-hint danger rule-target-missing-hint">
                            {t("rules.errMissingTarget")}
                          </div>
                        )}
                      </div>
                    )}

                    {!isBatchMode && (inspectedTargetSuggestion ? (
                      <div
                        className="inline-hint"
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                        }}
                      >
                        <span>
                          <AlertIcon style={{ verticalAlign: "middle", marginRight: 6 }} />
                          {formatResolveSuggestionText(inspectedTargetSuggestion)}
                        </span>
                        <Button
                          size="sm"
                          disabled={formDisabled}
                          onClick={() => {
                            targetPickTracker.invalidate();
                            applyResolvedRuleTarget(inspectedTargetSuggestion);
                          }}
                        >
                          {inspectedTargetSuggestion.kind === "package_family"
                            ? t("rules.resolveApplyPkgBtn")
                            : t("rules.resolveApplyTargetBtn")}
                        </Button>
                      </div>
                    ) : (
                      resolvedFileNotice && (
                        <div className="inline-hint">
                          <CheckCircleIcon style={{ verticalAlign: "middle", marginRight: 6 }} />
                          <span>{resolvedFileNotice}</span>
                        </div>
                      )
                    ))}

                    {!isBatchMode && wslPatternHint && (
                      <div className="inline-hint warn wsl-inline-callout">
                        <span className="wsl-inline-callout-text">
                          <InfoIcon width={14} height={14} />
                          <span>{t("rules.wslAntiFootgunHint")}</span>
                        </span>
                        <Button size="sm" onClick={handleJumpToWsl}>
                          {t("rules.wslAntiFootgunBtn")}
                        </Button>
                      </div>
                    )}

                    {!isBatchMode && !wslPatternHint && cliTargetHint && (
                      <div className="inline-hint warn wsl-inline-callout">
                        <span className="wsl-inline-callout-text">
                          <InfoIcon width={14} height={14} />
                          <span>
                            {t(
                              cliTargetHint === "script_wrapper"
                                ? "rules.cliScriptWrapperHint"
                                : cliTargetHint === "shared_runtime"
                                  ? "rules.cliSharedRuntimeHint"
                                  : "rules.cliNpmPackageHint",
                            )}
                          </span>
                        </span>
                        {cliTargetHint === "shared_runtime" && matchMode !== "package_family" && (
                          <Button
                            size="sm"
                            onClick={() => {
                              setRuleFormTab("advanced");
                              setPfOpen(true);
                            }}
                          >
                            {t("rules.cliSharedRuntimeFilterBtn")}
                          </Button>
                        )}
                      </div>
                    )}

                    {hasBatchIgnoredProcessFilter && (
                      <div className="inline-hint warn wsl-inline-callout">
                        <span className="wsl-inline-callout-text">
                          <AlertIcon width={14} height={14} />
                          <span>
                            {t("rules.batchProcessFilterConflictWarn", {
                              count: effectiveProcessFilter.activeCount,
                            })}
                          </span>
                        </span>
                        <Button
                          size="sm"
                          disabled={formDisabled}
                          onClick={handleClearProcessFilterForBatch}
                        >
                          {t("rules.batchClearProcessFilterBtn")}
                        </Button>
                      </div>
                    )}

                    {!isBatchMode &&
                      matchMode !== "package_family" &&
                      cliTargetHint !== "shared_runtime" &&
                      effectiveProcessFilter.activeCount > 0 && (
                        <div className="inline-hint wsl-inline-callout">
                          <span className="wsl-inline-callout-text">
                            <InfoIcon width={14} height={14} />
                            <span>
                              {t("rules.pfTitle")} ·{" "}
                              {t("rules.pfBadgeActive", {
                                count: effectiveProcessFilter.activeCount,
                              })}
                            </span>
                          </span>
                          <Button
                            size="sm"
                            onClick={() => {
                              setRuleFormTab("advanced");
                              setPfOpen(true);
                            }}
                          >
                            {t("rules.pfJumpAdvancedBtn")}
                          </Button>
                        </div>
                      )}
                  </section>

                  <section className="rule-form-section">
                    <div className="rule-form-section-title">{t("rules.stepActionTitle")}</div>
                    <SegmentedControl<"proxy" | "block" | "direct">
                      className="rule-action-segmented"
                      role="radiogroup"
                      ariaLabel={t("rules.actionLabel")}
                      disabled={formDisabled}
                      value={actionType}
                      onChange={setActionType}
                      options={[
                        {
                          value: "proxy",
                          label: t("rules.actionProxySeg"),
                          title: t("rules.actionProxyOpt"),
                        },
                        {
                          value: "block",
                          label: t("rules.actionBlockSeg"),
                          title: t("rules.actionBlockOpt"),
                        },
                        {
                          value: "direct",
                          label: t("rules.actionDirectSeg"),
                          title: t("rules.actionDirectOpt"),
                        },
                      ]}
                    />

                    {actionType === "proxy" && (
                      <>
                        <div className={showTargetSourcePicker ? "rule-outbound-grid" : ""}>
                          {showTargetSourcePicker && (
                            <div className="field">
                              <label>{t("rules.targetSourceLabel")}</label>
                              <CustomSelect
                                fullWidth
                                disabled={formDisabled}
                                value={ruleTargetSource}
                                onChange={(nextSource) => {
                                  setRuleTargetSource(nextSource);
                                  setRuleMihomoTarget("");
                                }}
                                options={targetSourceOptions}
                              />
                            </div>
                          )}
                          <div className="field">
                            <div className="rule-target-label-row">
                              <label>{t("rules.proxyTargetLabel")}</label>
                              <button
                                type="button"
                                className="rule-multi-node-trigger"
                                disabled={formDisabled || serviceOffline}
                                title={t("rules.multiNodeBtnTip")}
                                onClick={() => {
                                  const baseLabel = isBatchMode
                                    ? t("rules.customGroupBatchFallbackName")
                                    : deriveTargetDisplayName(ruleName, matchMode, pattern);
                                  const reserved =
                                    collectCustomProxyGroupReservedNames({
                                      customProxyGroups,
                                      customGroupStatuses:
                                        status?.mihomo
                                          ?.custom_proxy_group_statuses,
                                      mihomoProxiesSnap,
                                      activeProfileId:
                                        status?.mihomo?.active_profile_id ??
                                        null,
                                      profileBindableNodes,
                                    });
                                  const suggestedName = suggestCustomProxyGroupName({
                                    baseName: baseLabel,
                                    fallbackName: t("rules.customGroupFallbackName"),
                                    suffix: t("rules.customGroupDefaultSuffix"),
                                    existingGroups: customProxyGroups,
                                    reservedNames: reserved.allTakenNamesCi,
                                  });
                                  const seededMembers =
                                    canSeedRuleTargetAsGroupMember(
                                      ruleMihomoTarget,
                                      customGroupTargetOpts.nameSet,
                                    )
                                      ? [ruleMihomoTarget]
                                      : [];
                                  setCustomGroupModalEditing(null);
                                  setCustomGroupModalDraft({
                                    name: suggestedName,
                                    groupType: "fallback",
                                    members: seededMembers,
                                  });
                                  setCustomGroupModalOpen(true);
                                }}
                              >
                                <LayersIcon width={13} height={13} />
                                <span>{t("rules.multiNodeBtn")}</span>
                              </button>
                            </div>
                            <CustomSelect
                              fullWidth
                              searchable
                              searchPlaceholder={t("rules.proxyTargetSearchPlaceholder")}
                              emptySearchText={
                                ruleTargetSource && (selectedSourceEntry?.nodes.length ?? 0) === 0
                                  ? t("rules.crossProfileEmptyNodes")
                                  : t("rules.proxyTargetSearchEmpty")
                              }
                              placeholder={
                                ruleTargetSource
                                  ? t("rules.crossProfileNodePlaceholder")
                                  : ""
                              }
                              disabled={formDisabled}
                              value={ruleMihomoTarget}
                              onChange={setRuleMihomoTarget}
                              options={targetOptions}
                            />
                            {ruleTargetSource === "" &&
                              (() => {
                                const trimmedTarget = ruleMihomoTarget.trim();
                                const matchedGroup = trimmedTarget
                                  ? customProxyGroups.find((g) => g.name === trimmedTarget)
                                  : undefined;
                                if (!matchedGroup) return null;
                                const refInfo = collectCustomProxyGroupReferenceInfo({
                                  groupId: matchedGroup.id,
                                  groupName: matchedGroup.name,
                                  config: status?.config,
                                  mihomoCustomRules: status?.mihomo?.config?.custom_rules,
                                  backendRefs: status?.custom_proxy_group_refs,
                                  excludeRuleId: editingRule ? ruleId : null,
                                  excludeGroupId: matchedGroup.id,
                                });
                                const rt = (
                                  status?.mihomo?.custom_proxy_group_statuses ?? []
                                ).find(
                                  (s) =>
                                    s.id.toLowerCase() ===
                                    matchedGroup.id.toLowerCase(),
                                );
                                const liveGroup = mihomoProxiesSnap?.groups.find(
                                  (g) => g.name === matchedGroup.name,
                                );
                                const isPriv = (
                                  status?.privileged_custom_proxy_group_ids ?? []
                                ).some(
                                  (id) =>
                                    id.toLowerCase() ===
                                    matchedGroup.id.toLowerCase(),
                                );
                                const editGroupLocked =
                                  serviceOffline ||
                                  (isPriv
                                    ? adminUac
                                      ? relaunchingAdmin
                                      : adminUnavailable
                                    : false);
                                const modeLabel =
                                  matchedGroup.group_type === "fallback"
                                    ? t("customGroups.typeFallback")
                                    : matchedGroup.group_type === "url_test"
                                      ? t("customGroups.typeUrlTest")
                                      : matchedGroup.group_type === "load_balance"
                                        ? t("customGroups.typeLoadBalance")
                                        : t("customGroups.typeSelect");
                                const countSummary =
                                  formatCustomProxyGroupCountSummary({
                                    group: matchedGroup,
                                    runtimeStatus: rt,
                                    t,
                                  });
                                const resolveNodeName = (target: string) => {
                                  const cid = parseCustomProxyMihomoName(target);
                                  if (cid) {
                                    return (
                                      proxies.find(
                                        (p) => p.id.toLowerCase() === cid.toLowerCase(),
                                      )?.name ?? target
                                    );
                                  }
                                  if (
                                    parseCrossProfileNodeMihomoName(target) ||
                                    parseCrossProfileProviderNodeMihomoName(target)
                                  ) {
                                    return (
                                      formatCrossProfileTargetDisplay(target, profiles) ??
                                      target
                                    );
                                  }
                                  return target;
                                };
                                return (
                                  <div className="rule-selected-group-strip">
                                    <div className="rule-selected-group-meta">
                                      <Badge tone="info">{modeLabel}</Badge>
                                      <span>{countSummary}</span>
                                      {liveGroup?.now && (
                                        <span className="rule-selected-group-now">
                                          {t("customGroups.activeNow", {
                                            name: resolveNodeName(liveGroup.now),
                                          })}
                                        </span>
                                      )}
                                      {rt?.state === "degraded" && (
                                        <Badge tone="warn">
                                          {t("customGroups.degradedBadge")}
                                        </Badge>
                                      )}
                                      {rt?.state === "broken" && (
                                        <Badge tone="danger">
                                          {t("customGroups.brokenBadge")}
                                        </Badge>
                                      )}
                                      {refInfo.otherCount > 0 && (
                                        <Badge tone="neutral">
                                          {t("rules.customGroupSharedBadge", {
                                            count: refInfo.totalCount,
                                          })}
                                        </Badge>
                                      )}
                                    </div>
                                    <button
                                      type="button"
                                      className="custom-group-inline-link-btn"
                                      disabled={editGroupLocked}
                                      title={
                                        adminLocked && isPriv
                                          ? t("customGroups.privilegedTip")
                                          : t("rules.editGroupNodesBtn")
                                      }
                                      onClick={() => {
                                        if (adminUac && isPriv) {
                                          onRelaunchAsAdmin();
                                          return;
                                        }
                                        setCustomGroupModalEditing(matchedGroup);
                                        setCustomGroupModalDraft(null);
                                        setCustomGroupModalOpen(true);
                                      }}
                                    >
                                      {t("rules.editGroupNodesBtn")}
                                    </button>
                                  </div>
                                );
                              })()}
                          </div>
                        </div>
                        {ruleTargetSource !== "" && (
                          <div className="inline-hint">
                            {t("rules.crossProfilePinnedHint")}
                          </div>
                        )}
                        {!serviceOffline && status?.mihomo && !status.mihomo.running && (
                          <div className="inline-hint warn">
                            {t("rules.coreNotRunningHint")}
                          </div>
                        )}
                        {!serviceOffline &&
                          status?.mihomo &&
                          !status.mihomo.has_profile &&
                          ruleTargetSource === "" &&
                          ruleMihomoTarget.trim() === "" && (
                            <div className="inline-hint warn">
                              {t("rules.noProfileAutoWarn")}
                            </div>
                          )}
                      </>
                    )}
                    {(actionType === "proxy" || actionType === "block") && (
                      <div className="field">
                        <label>{t("rules.targetScopeLabel")}</label>
                        <SegmentedControl<"all" | "matched">
                          role="radiogroup"
                          ariaLabel={t("rules.targetScopeLabel")}
                          disabled={formDisabled}
                          value={targetScopeMode}
                          onChange={(nextMode) => {
                            setTargetScopeMode(nextMode);
                            setTargetScopeFormError(null);
                            if (nextMode === "matched") {
                              setKillSwitch(false);
                            }
                          }}
                          options={[
                            {
                              value: "all",
                              label: t("rules.targetScopeAll"),
                            },
                            {
                              value: "matched",
                              label: t("rules.targetScopeMatched"),
                            },
                          ]}
                        />
                        {targetScopeMode === "matched" && (
                          <div className="rule-target-scope-panel">
                            <div className="rule-target-scope-layout">
                              <div className="field rule-target-scope-hosts-field">
                                <label>{t("rules.targetScopeHostsLabel")}</label>
                                <textarea
                                  className="input mono rule-target-scope-hosts-textarea"
                                  rows={5}
                                  disabled={formDisabled}
                                  value={targetScopeHostsText}
                                  placeholder={t("rules.targetScopeHostsPlaceholder")}
                                  onChange={(ev) => {
                                    setTargetScopeHostsText(ev.target.value);
                                    setTargetScopeFormError(null);
                                  }}
                                />
                              </div>
                              <div className="inline-hint rule-target-scope-hosts-hint">
                                {t("rules.targetScopeHostsHint")}
                              </div>
                              <div className="rule-target-scope-right-col">
                                <div className="field">
                                  <label>{t("rules.targetScopePresetsLabel")}</label>
                                  <div className="rule-target-scope-presets">
                                    {SPLIT_LANE_DOMAIN_PRESETS.map((preset) => {
                                      const active = targetScopePresets.includes(preset.id);
                                      const presetLabel =
                                        preset.id === "dev_packages"
                                          ? t("rules.splitLanePresetDevPackages")
                                          : preset.id === "github_assets"
                                            ? t("rules.splitLanePresetGithubAssets")
                                            : preset.id === "ai_model_hubs"
                                              ? t("rules.splitLanePresetAiModelHubs")
                                              : t("rules.splitLanePresetIdeExtensions");
                                      return (
                                        <button
                                          key={preset.id}
                                          type="button"
                                          className={`rule-target-scope-chip${active ? " is-active" : ""}`}
                                          disabled={formDisabled}
                                          onClick={() => {
                                            setTargetScopePresets((cur) =>
                                              cur.includes(preset.id)
                                                ? cur.filter((id) => id !== preset.id)
                                                : [...cur, preset.id],
                                            );
                                            setTargetScopeFormError(null);
                                          }}
                                        >
                                          {presetLabel}
                                        </button>
                                      );
                                    })}
                                  </div>
                                </div>
                                <div className="field">
                                  <label>{t("rules.targetScopePortsLabel")}</label>
                                  <input
                                    type="text"
                                    className="input mono"
                                    disabled={formDisabled}
                                    value={targetScopePortsText}
                                    placeholder={t("rules.targetScopePortsPlaceholder")}
                                    onChange={(ev) => {
                                      setTargetScopePortsText(ev.target.value);
                                      setTargetScopeFormError(null);
                                    }}
                                  />
                                </div>
                              </div>
                              <div className="inline-hint rule-target-scope-ports-hint">
                                {t("rules.targetScopePortsHint")}
                              </div>
                            </div>
                            {targetScopeAppendWarn && (
                              <div className="inline-hint warn">
                                {targetScopeAppendWarn}
                              </div>
                            )}
                            {targetScopeFormError && (
                              <div className="inline-hint danger">
                                {targetScopeFormError}
                              </div>
                            )}
                            <div className="inline-hint">
                              {t("rules.targetScopeUnmatchedHint")}
                            </div>
                            {!editingRule &&
                              !isBatchMode &&
                              pattern.trim().length > 0 &&
                              (status?.config?.rules ?? []).some((r) => {
                                if (!r.enabled || hasActiveProcessFilter(r.process_filter)) {
                                  return false;
                                }
                                if (r.match_mode !== matchMode) return false;
                                const norm = (raw: string) => {
                                  const s = raw.trim().replace(/\//g, "\\").toLowerCase();
                                  if (matchMode === "process_name") {
                                    const i = s.lastIndexOf("\\");
                                    return i >= 0 ? s.slice(i + 1) : s;
                                  }
                                  return s;
                                };
                                return norm(r.pattern) === norm(pattern);
                              }) && (
                                <div className="inline-hint warn">
                                  {t("rules.targetScopeShadowedRuleWarn")}
                                </div>
                              )}
                            {(targetScopePresets.length > 0 ||
                              /[a-z]/i.test(
                                targetScopeHostsText
                                  .split(/[\r\n,;，；]+/)
                                  .filter((s) => !/^[0-9a-fA-F:.\-/\*\s]*$/.test(s))
                                  .join(""),
                              )) &&
                              status?.mihomo?.config?.dns?.scope === "off" && (
                                <div className="inline-hint warn">
                                  {t("rules.targetScopeDnsOffWarn")}
                                </div>
                              )}
                          </div>
                        )}
                      </div>
                    )}
                  </section>

                  <section className="rule-form-section">
                    <div className="rule-form-section-title">
                      {t("rules.stepProtectionTitle")}
                    </div>
                    <div className="rule-core-toggles-grid">
                      <div className="rule-core-toggle-card">
                        <div className="rule-core-toggle-label">
                          <CpuIcon width={14} height={14} />
                          <span>{t("rules.includeChildrenTitle")}</span>
                          <HelpTooltip
                            title={t("rules.includeChildrenTitle")}
                            description={t("rules.includeChildrenDesc")}
                          />
                        </div>
                        <ToggleSwitch
                          size="sm"
                          checked={includeChildren}
                          disabled={formDisabled}
                          onChange={setIncludeChildren}
                          ariaLabel={t("rules.includeChildrenAria")}
                        />
                      </div>
                      {actionType !== "direct" && (
                        <div className="rule-core-toggle-card">
                          <div className="rule-core-toggle-label">
                            <ShieldIcon width={14} height={14} />
                            <span>{t("rules.killSwitchTitle")}</span>
                            <HelpTooltip
                              title={t("rules.killSwitchTitle")}
                              description={
                                actionType === "block"
                                  ? matchMode === "process_name" ||
                                    isRuleFormProcessFilterActive ||
                                    batchHasProcessName
                                    ? t("rules.blockViaServiceTip")
                                    : t("rules.killSwitchBlockAlwaysTip")
                                  : t("rules.killSwitchDesc")
                              }
                            />
                          </div>
                          <ToggleSwitch
                            size="sm"
                            checked={
                              isTargetScopeActive
                                ? false
                                : actionType === "block"
                                  ? true
                                  : killSwitch
                            }
                            disabled={
                              formDisabled ||
                              actionType === "block" ||
                              isTargetScopeActive
                            }
                            onChange={setKillSwitch}
                            ariaLabel={t("rules.killSwitchAria")}
                          />
                        </div>
                      )}
                    </div>

                    {isTargetScopeActive && (
                      <div className="inline-hint">
                        {t("rules.targetScopeKillSwitchDisabledHint")}
                      </div>
                    )}

                    {actionType !== "direct" &&
                      killSwitch &&
                      (matchMode === "process_name" ||
                        isRuleFormProcessFilterActive ||
                        batchHasProcessName) && (
                        <div className="inline-hint warn">
                          {matchMode === "process_name" || batchHasProcessName
                            ? t("rules.processNameHint")
                            : t("rules.pfRuntimeOnlyHint")}
                        </div>
                      )}
                  </section>
                </>
              )}

              {ruleFormTab === "advanced" && (
                <section className="rule-form-section">
                  {!hasAnyAdvancedSection && (
                    <EmptyState description={t("rules.advancedNoneForAction")} />
                  )}

                  {actionType === "proxy" && (
                <>
                  <div className="rule-adv-net">
                    <button
                      type="button"
                      className="rule-adv-net-toggle"
                      aria-expanded={showAdvancedNet}
                      disabled={formDisabled}
                      onClick={() => setShowAdvancedNet((v) => !v)}
                    >
                      <span className="rule-adv-net-left">
                        <ChevronRightIcon
                          width={14}
                          height={14}
                          className={`rule-adv-net-chevron${
                            showAdvancedNet ? " is-open" : ""
                          }`}
                        />
                        <span className="rule-adv-net-title">
                          {t("rules.advNetTitle")}
                        </span>
                        <span className="rule-adv-net-sub">
                          {t("rules.advNetSubtitle")}
                        </span>
                      </span>
                      <span className="rule-adv-net-badges">
                        <Badge tone={activeAdvNetTags.length > 0 ? "info" : "neutral"}>
                          {activeAdvNetTags.length > 0
                            ? t("rules.advNetEnabledSummary", {
                                items: activeAdvNetTags.join(" · "),
                              })
                            : t("rules.advNetDefault")}
                        </Badge>
                        {!showAdvancedNet && quicDisabled && (
                          <Badge
                            tone="warn"
                            title={
                              quicUnsupportedReason === "http"
                                ? t("rules.allowQuicHttpHint")
                                : t("rules.allowQuicUdpDisabledHint")
                            }
                          >
                            {t("rules.advNetQuicUnavailableBadge")}
                          </Badge>
                        )}
                        {!showAdvancedNet &&
                          bypassLanDirect &&
                          savedLanTargetsCount === 0 && (
                            <Badge tone="warn">{t("rules.advNetLanEmptyBadge")}</Badge>
                          )}
                      </span>
                    </button>

                    {showAdvancedNet && (
                      <div className="rule-adv-net-body">
                        <SettingRow
                          icon={<ZapIcon />}
                          iconTone={
                            quicDisabled ? "neutral" : allowQuic ? "info" : "neutral"
                          }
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
                              disabled={formDisabled || quicDisabled}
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
                              disabled={formDisabled}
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
                              disabled={formDisabled}
                              onChange={setBypassLanDirect}
                              ariaLabel={t("rules.bypassLanAria")}
                            />
                          }
                        />
                      </div>
                    )}
                  </div>

                  {bypassLanDirect && savedLanTargetsCount === 0 && (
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

                  {(() => {
                    const activeSplitCount = splitLanes.filter((l) => l.enabled).length;
                    const splitPresetLabel = (id: SplitLanePresetId): string => {
                      switch (id) {
                        case "dev_packages":
                          return t("rules.splitLanePresetDevPackages");
                        case "github_assets":
                          return t("rules.splitLanePresetGithubAssets");
                        case "ai_model_hubs":
                          return t("rules.splitLanePresetAiModelHubs");
                        case "ide_extensions":
                          return t("rules.splitLanePresetIdeExtensions");
                      }
                    };
                    const openAddSplitLane = () => {
                      if (!canAddSplitLane(splitLanes.length) || formDisabled) return;
                      setShowSplitLanes(true);
                      setEditingSplitLaneId(crypto.randomUUID());
                      setSplitLaneIsNew(true);
                      setSplitLaneName("");
                      setSplitLaneEnabled(true);
                      setSplitLaneChildProcsText("");
                      setSplitLaneDomainsText("");
                      setSplitLanePresets([]);
                      setSplitLaneIpTargetsText("");
                      setSplitLanePortsText("");
                      setSplitLanePreviewPresetId(null);
                      setSplitLaneCombineMode("any");
                      setSplitLaneTargetType("builtin_auto");
                      setSplitLaneTargetSource("");
                      setSplitLaneProxyTarget("");
                      setSplitLaneFormError(null);
                    };
                    const openEditSplitLane = (lane: AppSplitLaneRule) => {
                      if (formDisabled) return;
                      setShowSplitLanes(true);
                      setEditingSplitLaneId(lane.id);
                      setSplitLaneIsNew(false);
                      setSplitLaneName(lane.name);
                      setSplitLaneEnabled(lane.enabled);
                      setSplitLaneChildProcsText((lane.criteria.child_processes ?? []).join(", "));
                      setSplitLaneDomainsText((lane.criteria.domains ?? []).join("\n"));
                      setSplitLanePresets(lane.criteria.domain_presets ?? []);
                      setSplitLaneIpTargetsText((lane.criteria.ip_targets ?? []).join(", "));
                      setSplitLanePortsText((lane.criteria.ports ?? []).join(", "));
                      setSplitLanePreviewPresetId(null);
                      setSplitLaneCombineMode(lane.criteria.combine_mode ?? "any");
                      setSplitLaneTargetType(lane.target.type);
                      if (lane.target.type === "proxy") {
                        const xp = parseCrossProfileNodeMihomoName(lane.target.mihomo_target);
                        setSplitLaneTargetSource(xp ? xp.profileId : "");
                        setSplitLaneProxyTarget(lane.target.mihomo_target);
                      } else {
                        setSplitLaneTargetSource("");
                        setSplitLaneProxyTarget("");
                      }
                      setSplitLaneFormError(null);
                    };
                    const cancelSplitLaneEditor = () => {
                      setEditingSplitLaneId(null);
                      setSplitLaneIsNew(false);
                      setSplitLaneFormError(null);
                      setSplitLanePreviewPresetId(null);
                    };
                    const commitSplitLaneEditor = () => {
                      if (!editingSplitLaneId) return;
                      const liveExistingLane = splitLanes.find(
                        (l) => l.id === editingSplitLaneId,
                      );
                      const res = resolveSplitLanesForRuleSave(
                        splitLanes,
                        {
                          id: editingSplitLaneId,
                          name: splitLaneName,
                          enabled: liveExistingLane
                            ? liveExistingLane.enabled
                            : splitLaneEnabled,
                          childProcessesText: splitLaneChildProcsText,
                          domainsText: splitLaneDomainsText,
                          domainPresets: splitLanePresets,
                          ipTargetsText: splitLaneIpTargetsText,
                          portsText: splitLanePortsText,
                          combineMode: splitLaneCombineMode,
                          targetType: splitLaneTargetType,
                          proxyTarget: splitLaneProxyTarget,
                        },
                        { parentKillSwitch: killSwitch, preserveExistingEnabled: true },
                      );
                      if (!res.ok) {
                        setSplitLaneFormError(formatSplitLaneError(res.error));
                        return;
                      }
                      setSplitLanes(res.lanes);
                      cancelSplitLaneEditor();
                    };
                    const toggleQuickProcess = (proc: string) => {
                      const current = parseSplitLaneTokens(splitLaneChildProcsText);
                      const next = current.includes(proc)
                        ? current.filter((p) => p !== proc)
                        : [...current, proc];
                      setSplitLaneChildProcsText(next.join(", "));
                    };
                    const selectedSplitProcs = new Set(
                      parseSplitLaneTokens(splitLaneChildProcsText),
                    );
                    const splitShowSourcePicker =
                      profileBindableNodes.length >= 2 || splitLaneTargetSource !== "";
                    const splitSourceOptions: SelectOption[] = [
                      { value: "", label: t("rules.targetSourceActive") },
                      ...profileBindableNodes.map((entry) => ({
                        value: entry.profile_id,
                        label: `${entry.profile_name} (${t("rules.targetSourceNodeCount", { count: entry.nodes.length })})`,
                      })),
                      ...(splitLaneTargetSource &&
                      !profileBindableNodes.some(
                        (e) =>
                          e.profile_id.toLowerCase() ===
                          splitLaneTargetSource.toLowerCase(),
                      )
                        ? [{ value: splitLaneTargetSource, label: t("rules.unknownProfile") }]
                        : []),
                    ];
                    const splitSelectedSourceEntry = splitLaneTargetSource
                      ? profileBindableNodes.find(
                          (e) =>
                            e.profile_id.toLowerCase() ===
                            splitLaneTargetSource.toLowerCase(),
                        )
                      : undefined;
                    let splitProxyOptions: SelectOption[];
                    if (splitLaneTargetSource !== "") {
                      const opts: SelectOption[] = [];
                      const known = new Set<string>();
                      for (const node of splitSelectedSourceEntry?.nodes ?? []) {
                        const encoded = crossProfileNodeMihomoName(
                          splitSelectedSourceEntry!.profile_id,
                          node.name,
                        );
                        if (!encoded) continue;
                        known.add(encoded);
                        opts.push({
                          value: encoded,
                          group: splitSelectedSourceEntry?.profile_name,
                          label: node.proxy_type
                            ? `${node.name} (${node.proxy_type})`
                            : node.name,
                        });
                      }
                      if (
                        splitLaneProxyTarget.trim() &&
                        !known.has(splitLaneProxyTarget)
                      ) {
                        const xp = parseCrossProfileNodeMihomoName(splitLaneProxyTarget);
                        opts.push({
                          value: splitLaneProxyTarget,
                          label: xp
                            ? t("rules.crossProfileTargetStaleOpt", {
                                name: xp.nodeName,
                              })
                            : splitLaneProxyTarget,
                        });
                      }
                      splitProxyOptions = opts;
                    } else {
                      const opts: SelectOption[] = [
                        ...customGroupTargetOpts.options,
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
                        {
                          value: "GLOBAL",
                          group: t("rules.mihomoGroupOptGroup"),
                          label: "GLOBAL",
                        },
                        {
                          value: "REJECT",
                          group: t("rules.mihomoGroupOptGroup"),
                          label: "REJECT",
                        },
                        ...bindableNodes.map((nodeName) => {
                          const node = mihomoProxiesSnap?.nodes[nodeName];
                          return {
                            value: nodeName,
                            group: t("rules.mihomoNodeOptGroup"),
                            label: node
                              ? `${nodeName} (${node.proxy_type})`
                              : nodeName,
                          };
                        }),
                      ];
                      if (
                        splitLaneProxyTarget.trim() &&
                        !opts.some((o) => o.value === splitLaneProxyTarget)
                      ) {
                        opts.push({
                          value: splitLaneProxyTarget,
                          label: t("rules.mihomoTargetStaleOpt", {
                            name: splitLaneProxyTarget,
                          }),
                        });
                      }
                      splitProxyOptions = opts;
                    }
                    const splitTargetLabels = {
                      builtinAuto: t("rules.splitLaneTargetBuiltinAuto"),
                      direct: t("rules.splitLaneTargetDirect"),
                      block: t("rules.splitLaneTargetBlock"),
                      unknownProxy: t("rules.unknownProxy"),
                      proxiesById: proxiesMap,
                      profiles,
                    };

                    if (isTargetScopeActive) {
                      return (
                        <div className="rule-adv-net rule-split-lane-panel">
                          <div className="rule-adv-net-body" style={{ padding: "12px 14px" }}>
                            <div className="inline-hint">
                              {t("rules.targetScopeSplitLaneDisabledHint")}
                            </div>
                          </div>
                        </div>
                      );
                    }

                    return (
                      <div className="rule-adv-net rule-split-lane-panel">
                        <button
                          type="button"
                          className="rule-adv-net-toggle"
                          aria-expanded={showSplitLanes}
                          disabled={formDisabled}
                          title={adminReadOnlyTip}
                          onClick={() => setShowSplitLanes((v) => !v)}
                        >
                          <span className="rule-adv-net-left">
                            <ChevronRightIcon
                              width={14}
                              height={14}
                              className={`rule-adv-net-chevron${
                                showSplitLanes ? " is-open" : ""
                              }`}
                            />
                            <span className="rule-adv-net-title">
                              {t("rules.splitLaneTitle")}
                            </span>
                            <span className="rule-adv-net-sub">
                              {t("rules.splitLaneSubtitle")}
                            </span>
                          </span>
                          <span className="rule-adv-net-badges">
                            <Badge tone={activeSplitCount > 0 ? "info" : "neutral"}>
                              {splitLanes.length > 0
                                ? t("rules.splitLaneSummaryCount", {
                                    active: activeSplitCount,
                                    total: splitLanes.length,
                                  })
                                : t("rules.splitLaneSummaryNone")}
                            </Badge>
                          </span>
                        </button>

                        {showSplitLanes && (
                          <div className="rule-adv-net-body rule-split-lane-body">
                            {splitLanes.length === 0 && !editingSplitLaneId && (
                              <div className="rule-split-lane-empty">
                                {t("rules.splitLaneEmptyHint")}
                              </div>
                            )}

                            {splitLanes.length > 0 && (
                              <div className="rule-split-lane-list">
                                {splitLanes.map((lane, idx) => {
                                  const tgtLabel = formatSplitLaneTargetLabel(
                                    lane.target,
                                    splitTargetLabels,
                                  );
                                  const laneDirectBlocked =
                                    status?.mihomo?.direct_blocked_rules?.find(
                                      (b) => b.rule_id === lane.id,
                                    );
                                  const laneStale =
                                    status?.mihomo?.stale_rule_bindings?.includes(
                                      lane.id,
                                    );
                                  const criteriaBits: string[] = [];
                                  if ((lane.criteria.child_processes?.length ?? 0) > 0) {
                                    criteriaBits.push(
                                      lane.criteria.child_processes!.slice(0, 3).join(", ") +
                                        (lane.criteria.child_processes!.length > 3
                                          ? ` +${lane.criteria.child_processes!.length - 3}`
                                          : ""),
                                    );
                                  }
                                  if ((lane.criteria.domain_presets?.length ?? 0) > 0) {
                                    criteriaBits.push(
                                      lane.criteria.domain_presets!
                                        .map((pid) =>
                                          splitPresetLabel(pid as SplitLanePresetId),
                                        )
                                        .join(", "),
                                    );
                                  }
                                  if ((lane.criteria.domains?.length ?? 0) > 0) {
                                    criteriaBits.push(
                                      lane.criteria.domains!.slice(0, 2).join(", ") +
                                        (lane.criteria.domains!.length > 2
                                          ? ` +${lane.criteria.domains!.length - 2}`
                                          : ""),
                                    );
                                  }
                                  if ((lane.criteria.ip_targets?.length ?? 0) > 0) {
                                    criteriaBits.push(
                                      lane.criteria.ip_targets!.slice(0, 2).join(", ") +
                                        (lane.criteria.ip_targets!.length > 2
                                          ? ` +${lane.criteria.ip_targets!.length - 2}`
                                          : ""),
                                    );
                                  }
                                  if ((lane.criteria.ports?.length ?? 0) > 0) {
                                    criteriaBits.push(
                                      `:${lane.criteria.ports!.slice(0, 3).join(",")}` +
                                        (lane.criteria.ports!.length > 3
                                          ? ` +${lane.criteria.ports!.length - 3}`
                                          : ""),
                                    );
                                  }
                                  return (
                                    <div
                                      key={lane.id}
                                      className={`rule-split-lane-row${
                                        lane.enabled ? "" : " is-disabled"
                                      }`}
                                    >
                                      <div className="rule-split-lane-row-main">
                                        <div className="rule-split-lane-row-top">
                                          <span className="rule-split-lane-idx mono">
                                            #{idx + 1}
                                          </span>
                                          <span className="rule-split-lane-name">
                                            {lane.name}
                                          </span>
                                          <Badge
                                            tone={
                                              lane.target.type === "block"
                                                ? "danger"
                                                : lane.target.type === "direct"
                                                  ? "accent"
                                                  : lane.target.type === "proxy"
                                                    ? "info"
                                                    : "neutral"
                                            }
                                          >
                                            {tgtLabel}
                                          </Badge>
                                          {laneDirectBlocked && (
                                            <Badge
                                              tone="danger"
                                              title={laneDirectBlocked.detail}
                                            >
                                              {t("rules.directBlockedBadge")}
                                            </Badge>
                                          )}
                                          {laneStale && !laneDirectBlocked && (
                                            <Badge tone="warn">
                                              {t("rules.mihomoTargetStaleBadge")}
                                            </Badge>
                                          )}
                                        </div>
                                        <div className="rule-split-lane-row-meta mono">
                                          {criteriaBits.join(" · ")}
                                          {(lane.criteria.child_processes?.length ?? 0) > 0 &&
                                            ((lane.criteria.domains?.length ?? 0) > 0 ||
                                              (lane.criteria.domain_presets?.length ?? 0) >
                                                0) && (
                                              <span className="rule-split-lane-mode-tag">
                                                {lane.criteria.combine_mode === "all"
                                                  ? "AND"
                                                  : "OR"}
                                              </span>
                                            )}
                                        </div>
                                      </div>
                                      <div className="rule-split-lane-row-actions">
                                        <ToggleSwitch
                                          size="sm"
                                          checked={lane.enabled}
                                          disabled={formDisabled}
                                          title={adminReadOnlyTip}
                                          ariaLabel={lane.name}
                                          onChange={(checked) => {
                                            setSplitLanes((prev) =>
                                              prev.map((item) =>
                                                item.id === lane.id
                                                  ? { ...item, enabled: checked }
                                                  : item,
                                              ),
                                            );
                                            if (editingSplitLaneId === lane.id) {
                                              setSplitLaneEnabled(checked);
                                            }
                                          }}
                                        />
                                        <Button
                                          size="sm"
                                          variant="ghost"
                                          disabled={formDisabled || idx === 0}
                                          title={getAdminReadOnlyTooltip(t, adminLocked, {
                                            actionLabel: t("rules.splitLaneMoveUp"),
                                            fallbackTitle: t("rules.splitLaneMoveUp"),
                                          })}
                                          onClick={() =>
                                            setSplitLanes((prev) =>
                                              reorderSplitLanes(prev, idx, idx - 1),
                                            )
                                          }
                                        >
                                          ↑
                                        </Button>
                                        <Button
                                          size="sm"
                                          variant="ghost"
                                          disabled={
                                            formDisabled || idx === splitLanes.length - 1
                                          }
                                          title={getAdminReadOnlyTooltip(t, adminLocked, {
                                            actionLabel: t("rules.splitLaneMoveDown"),
                                            fallbackTitle: t("rules.splitLaneMoveDown"),
                                          })}
                                          onClick={() =>
                                            setSplitLanes((prev) =>
                                              reorderSplitLanes(prev, idx, idx + 1),
                                            )
                                          }
                                        >
                                          ↓
                                        </Button>
                                        <Button
                                          size="sm"
                                          variant="ghost"
                                          disabled={formDisabled}
                                          title={getAdminReadOnlyTooltip(t, adminLocked, {
                                            actionLabel: t("rules.splitLaneEditBtn"),
                                            fallbackTitle: t("rules.splitLaneEditBtn"),
                                          })}
                                          onClick={() => openEditSplitLane(lane)}
                                        >
                                          <EditIcon width={13} height={13} />
                                        </Button>
                                        <Button
                                          size="sm"
                                          variant="ghost"
                                          disabled={formDisabled}
                                          title={getAdminReadOnlyTooltip(t, adminLocked, {
                                            actionLabel: t("rules.splitLaneDeleteBtn"),
                                            fallbackTitle: t("rules.splitLaneDeleteBtn"),
                                          })}
                                          onClick={() => {
                                            setSplitLanes((prev) =>
                                              prev.filter((item) => item.id !== lane.id),
                                            );
                                            if (editingSplitLaneId === lane.id) {
                                              cancelSplitLaneEditor();
                                            }
                                          }}
                                        >
                                          <TrashIcon width={13} height={13} />
                                        </Button>
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            )}

                            {editingSplitLaneId ? (
                              <div className="rule-split-lane-editor">
                                <div className="rule-split-lane-editor-title">
                                  {splitLaneIsNew
                                    ? t("rules.splitLaneEditorAddTitle")
                                    : t("rules.splitLaneEditorEditTitle")}
                                </div>

                                <div className="field">
                                  <label>{t("rules.splitLaneNameLabel")}</label>
                                  <input
                                    type="text"
                                    className="input"
                                    maxLength={64}
                                    disabled={formDisabled}
                                    value={splitLaneName}
                                    placeholder={t("rules.splitLaneNamePlaceholder")}
                                    onChange={(ev) => setSplitLaneName(ev.target.value)}
                                  />
                                </div>

                                <div className="field">
                                  <label>{t("rules.splitLaneChildProcsLabel")}</label>
                                  <input
                                    type="text"
                                    className="input mono"
                                    disabled={formDisabled}
                                    value={splitLaneChildProcsText}
                                    placeholder={t("rules.splitLaneChildProcsPlaceholder")}
                                    onChange={(ev) =>
                                      setSplitLaneChildProcsText(ev.target.value)
                                    }
                                  />
                                  <div className="rule-split-lane-chips">
                                    {SPLIT_LANE_QUICK_PROCESSES.map((proc) => {
                                      const active = selectedSplitProcs.has(proc);
                                      return (
                                        <button
                                          key={proc}
                                          type="button"
                                          disabled={formDisabled}
                                          className={`rule-split-lane-chip mono${
                                            active ? " is-active" : ""
                                          }`}
                                          onClick={() => toggleQuickProcess(proc)}
                                        >
                                          {active ? "✓ " : "+ "}
                                          {proc}
                                        </button>
                                      );
                                    })}
                                  </div>
                                  <div className="inline-hint">
                                    {t("rules.splitLaneChildProcsHint")}
                                  </div>
                                </div>

                                <div className="field">
                                  <label>{t("rules.splitLanePresetsLabel")}</label>
                                  <div className="rule-split-lane-presets">
                                    {SPLIT_LANE_DOMAIN_PRESETS.map((preset) => {
                                      const checked = splitLanePresets.includes(preset.id);
                                      const previewOpen =
                                        splitLanePreviewPresetId === preset.id;
                                      return (
                                        <div
                                          key={preset.id}
                                          className="rule-split-lane-preset-item"
                                        >
                                          <div className="rule-split-lane-preset-row">
                                            <label
                                              className="rule-split-lane-preset-check"
                                              title={preset.patterns.join("\n")}
                                            >
                                              <input
                                                type="checkbox"
                                                disabled={formDisabled}
                                                checked={checked}
                                                onChange={(ev) => {
                                                  setSplitLanePresets((prev) =>
                                                    ev.target.checked
                                                      ? Array.from(
                                                          new Set([...prev, preset.id]),
                                                        )
                                                      : prev.filter(
                                                          (id) => id !== preset.id,
                                                        ),
                                                  );
                                                }}
                                              />
                                              <span>
                                                {splitPresetLabel(preset.id)} (
                                                {preset.patterns.length})
                                              </span>
                                            </label>
                                            <button
                                              type="button"
                                              className="rule-split-lane-preset-preview-btn"
                                              onClick={() =>
                                                setSplitLanePreviewPresetId((cur) =>
                                                  cur === preset.id ? null : preset.id,
                                                )
                                              }
                                            >
                                              {t("rules.splitLanePresetPreviewBtn")}
                                            </button>
                                          </div>
                                          {previewOpen && (
                                            <div className="rule-split-lane-preset-domains mono">
                                              {preset.patterns.join(", ")}
                                            </div>
                                          )}
                                        </div>
                                      );
                                    })}
                                  </div>
                                </div>

                                <div className="field">
                                  <label>{t("rules.splitLaneDomainsLabel")}</label>
                                  <textarea
                                    className="input mono"
                                    rows={3}
                                    disabled={formDisabled}
                                    value={splitLaneDomainsText}
                                    placeholder={t("rules.splitLaneDomainsPlaceholder")}
                                    onChange={(ev) =>
                                      setSplitLaneDomainsText(ev.target.value)
                                    }
                                  />
                                  <div className="inline-hint">
                                    {t("rules.splitLaneDomainsHint")}
                                  </div>
                                </div>

                                <div className="rule-target-scope-grid">
                                  <div className="field">
                                    <label>{t("rules.splitLaneIpTargetsLabel")}</label>
                                    <input
                                      type="text"
                                      className="input mono"
                                      disabled={formDisabled}
                                      value={splitLaneIpTargetsText}
                                      placeholder={t("rules.splitLaneIpTargetsPlaceholder")}
                                      onChange={(ev) => {
                                        setSplitLaneIpTargetsText(ev.target.value);
                                        setSplitLaneFormError(null);
                                      }}
                                    />
                                    <div className="inline-hint">
                                      {t("rules.splitLaneIpTargetsHint")}
                                    </div>
                                  </div>
                                  <div className="field">
                                    <label>{t("rules.splitLanePortsLabel")}</label>
                                    <input
                                      type="text"
                                      className="input mono"
                                      disabled={formDisabled}
                                      value={splitLanePortsText}
                                      placeholder={t("rules.splitLanePortsPlaceholder")}
                                      onChange={(ev) => {
                                        setSplitLanePortsText(ev.target.value);
                                        setSplitLaneFormError(null);
                                      }}
                                    />
                                    <div className="inline-hint">
                                      {t("rules.splitLanePortsHint")}
                                    </div>
                                  </div>
                                </div>

                                <div className="field">
                                  <label>{t("rules.splitLaneCombineLabel")}</label>
                                  <SegmentedControl<SplitLaneCombineMode>
                                    role="radiogroup"
                                    ariaLabel={t("rules.splitLaneCombineLabel")}
                                    disabled={formDisabled}
                                    value={splitLaneCombineMode}
                                    onChange={setSplitLaneCombineMode}
                                    options={[
                                      {
                                        value: "any",
                                        label: t("rules.splitLaneCombineAny"),
                                      },
                                      {
                                        value: "all",
                                        label: t("rules.splitLaneCombineAll"),
                                      },
                                    ]}
                                  />
                                  <div className="inline-hint">
                                    {t("rules.splitLaneCombineHint")}
                                  </div>
                                </div>

                                <div className="field">
                                  <label>{t("rules.splitLaneTargetLabel")}</label>
                                  <CustomSelect
                                    fullWidth
                                    disabled={formDisabled}
                                    value={splitLaneTargetType}
                                    onChange={(val) => {
                                      setSplitLaneTargetType(
                                        val as
                                          | "builtin_auto"
                                          | "proxy"
                                          | "direct"
                                          | "block",
                                      );
                                      setSplitLaneFormError(null);
                                    }}
                                    options={[
                                      {
                                        value: "builtin_auto",
                                        label: t("rules.splitLaneTargetBuiltinAuto"),
                                      },
                                      {
                                        value: "proxy",
                                        label: t("rules.splitLaneTargetProxy"),
                                      },
                                      {
                                        value: "direct",
                                        label: t("rules.splitLaneTargetDirect"),
                                      },
                                      {
                                        value: "block",
                                        label: t("rules.splitLaneTargetBlock"),
                                      },
                                    ]}
                                  />
                                </div>

                                {splitLaneTargetType === "proxy" && (
                                  <>
                                    {splitShowSourcePicker && (
                                      <div className="field">
                                        <label>
                                          {t("rules.splitLaneTargetSourceLabel")}
                                        </label>
                                        <CustomSelect
                                          fullWidth
                                          disabled={formDisabled}
                                          value={splitLaneTargetSource}
                                          onChange={(nextSource) => {
                                            setSplitLaneTargetSource(nextSource);
                                            setSplitLaneProxyTarget("");
                                          }}
                                          options={splitSourceOptions}
                                        />
                                      </div>
                                    )}
                                    <div className="field">
                                      <label>
                                        {t("rules.splitLaneTargetSelectLabel")}
                                      </label>
                                      <CustomSelect
                                        fullWidth
                                        searchable
                                        searchPlaceholder={t(
                                          "rules.proxyTargetSearchPlaceholder",
                                        )}
                                        emptySearchText={t("rules.proxyTargetSearchEmpty")}
                                        placeholder={t(
                                          "rules.splitLaneTargetSelectLabel",
                                        )}
                                        disabled={formDisabled}
                                        value={splitLaneProxyTarget}
                                        onChange={setSplitLaneProxyTarget}
                                        options={splitProxyOptions}
                                      />
                                    </div>
                                  </>
                                )}

                                {shouldShowKillSwitchSplitWarning(
                                  killSwitch,
                                  splitLaneTargetType,
                                ) && (
                                  <div className="inline-hint warn">
                                    <AlertIcon
                                      width={14}
                                      height={14}
                                      style={{ verticalAlign: "middle", marginRight: 6 }}
                                    />
                                    {t("rules.splitLaneKsSecondaryWarn")}
                                  </div>
                                )}

                                {splitLaneFormError && (
                                  <div className="inline-hint danger">
                                    {splitLaneFormError}
                                  </div>
                                )}

                                <div className="rule-split-lane-editor-actions">
                                  <Button
                                    size="sm"
                                    variant="primary"
                                    disabled={formDisabled}
                                    onClick={commitSplitLaneEditor}
                                  >
                                    {t("rules.splitLaneSaveItemBtn")}
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    onClick={cancelSplitLaneEditor}
                                  >
                                    {t("rules.splitLaneCancelItemBtn")}
                                  </Button>
                                </div>
                              </div>
                            ) : (
                              <div className="rule-split-lane-footer">
                                <Button
                                  size="sm"
                                  disabled={
                                    formDisabled || !canAddSplitLane(splitLanes.length)
                                  }
                                  title={
                                    adminTip ??
                                    (!canAddSplitLane(splitLanes.length)
                                      ? t("rules.splitLaneMaxHint", {
                                          max: MAX_SPLIT_LANES_PER_RULE,
                                        })
                                      : undefined)
                                  }
                                  onClick={openAddSplitLane}
                                >
                                  <PlusIcon width={13} height={13} />
                                  <span>{t("rules.splitLaneAddBtn")}</span>
                                </Button>
                                {!canAddSplitLane(splitLanes.length) && (
                                  <span className="rule-adv-net-sub">
                                    {t("rules.splitLaneMaxHint", {
                                      max: MAX_SPLIT_LANES_PER_RULE,
                                    })}
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })()}

                  {/* Collapsible AI Exit Guard section */}
                  {(() => {
                    const otherProfileEntries = profileBindableNodes.filter(
                      (entry) =>
                        entry.profile_id !== activeProfileId && entry.nodes.length > 0,
                    );
                    const fbSelectedSourceEntry = exitGuardFallbackSource
                      ? profileBindableNodes.find(
                          (entry) => entry.profile_id === exitGuardFallbackSource,
                        )
                      : undefined;
                    const fbShowSourcePicker =
                      otherProfileEntries.length > 0 || Boolean(fbSelectedSourceEntry);
                    const fbSourceOptions: SelectOption[] = [
                      {
                        value: "",
                        label: t("rules.targetSourceActive"),
                      },
                      ...otherProfileEntries.map((entry) => ({
                        value: entry.profile_id,
                        label: `${entry.profile_name} (${t("rules.targetSourceNodeCount", {
                          count: entry.nodes.length,
                        })})`,
                      })),
                    ];
                    let fbProxyOptions: SelectOption[];
                    if (exitGuardFallbackSource) {
                      const known = new Set<string>();
                      const opts: SelectOption[] = [];
                      for (const node of fbSelectedSourceEntry?.nodes ?? []) {
                        const encoded = crossProfileNodeMihomoName(
                          fbSelectedSourceEntry!.profile_id,
                          node.name,
                        );
                        if (!encoded) continue;
                        known.add(encoded);
                        opts.push({
                          value: encoded,
                          group: fbSelectedSourceEntry?.profile_name,
                          label: node.proxy_type
                            ? `${node.name} (${node.proxy_type})`
                            : node.name,
                        });
                      }
                      if (
                        exitGuardDraft.fallbackTarget.trim() &&
                        !known.has(exitGuardDraft.fallbackTarget)
                      ) {
                        const xp = parseCrossProfileNodeMihomoName(
                          exitGuardDraft.fallbackTarget,
                        );
                        opts.push({
                          value: exitGuardDraft.fallbackTarget,
                          label: xp
                            ? t("rules.crossProfileTargetStaleOpt", { name: xp.nodeName })
                            : exitGuardDraft.fallbackTarget,
                        });
                      }
                      fbProxyOptions = opts;
                    } else {
                      const opts: SelectOption[] = [
                        ...customGroupTargetOpts.options,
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
                        ...bindableNodes.map((nodeName) => {
                          const node = mihomoProxiesSnap?.nodes[nodeName];
                          return {
                            value: nodeName,
                            group: t("rules.mihomoNodeOptGroup"),
                            label: node
                              ? `${nodeName} (${node.proxy_type})`
                              : nodeName,
                          };
                        }),
                      ];
                      if (
                        exitGuardDraft.fallbackTarget.trim() &&
                        !opts.some((o) => o.value === exitGuardDraft.fallbackTarget)
                      ) {
                        opts.push({
                          value: exitGuardDraft.fallbackTarget,
                          label: t("rules.mihomoTargetStaleOpt", {
                            name: exitGuardDraft.fallbackTarget,
                          }),
                        });
                      }
                      fbProxyOptions = opts;
                    }

                    const toggleAiService = (svc: string) => {
                      setExitGuardDraft((prev) => {
                        const has = prev.requiredAiServices.includes(svc);
                        return {
                          ...prev,
                          requiredAiServices: has
                            ? prev.requiredAiServices.filter((s) => s !== svc)
                            : [...prev.requiredAiServices, svc],
                        };
                      });
                    };

                    const toggleQuickCountry = (cc: string) => {
                      setExitGuardDraft((prev) => {
                        const cur = prev.allowedCountriesText
                          .split(/[\s,，;；]+/)
                          .map((s) => s.trim().toUpperCase())
                          .filter(Boolean);
                        const next = cur.includes(cc)
                          ? cur.filter((c) => c !== cc)
                          : [...cur, cc];
                        return { ...prev, allowedCountriesText: next.join(", ") };
                      });
                    };

                    return (
                      <div className="rule-adv-net rule-exit-guard-panel">
                        <button
                          type="button"
                          className="rule-adv-net-toggle"
                          aria-expanded={showExitGuard}
                          disabled={formDisabled}
                          title={adminReadOnlyTip}
                          onClick={() => setShowExitGuard((v) => !v)}
                        >
                          <span className="rule-adv-net-left">
                            <ChevronRightIcon
                              width={14}
                              height={14}
                              className={`rule-adv-net-chevron${showExitGuard ? " is-open" : ""}`}
                            />
                            <span className="rule-adv-net-title">
                              {t("exitGuard.sectionTitle")}
                            </span>
                            <span className="rule-adv-net-sub">
                              {t("exitGuard.sectionSubtitle")}
                            </span>
                          </span>
                          <span className="rule-adv-net-badges">
                            <Badge tone={exitGuardDraft.enabled ? "accent" : "neutral"}>
                              {exitGuardDraft.enabled
                                ? t("rules.summaryStateEnabled")
                                : t("rules.summaryStateDisabled")}
                            </Badge>
                          </span>
                        </button>

                        {showExitGuard && (
                          <div className="rule-adv-net-body rule-exit-guard-body">
                            <div className="rule-adv-net-sub">
                              {t("exitGuard.sectionHint")}
                            </div>

                            <label
                              className="rule-eg-toggle-row"
                              title={adminReadOnlyTip}
                            >
                              <div className="rule-eg-toggle-copy">
                                <span className="rule-eg-toggle-title">
                                  {t("exitGuard.enableLabel")}
                                </span>
                                <span className="rule-adv-net-sub">
                                  {t("exitGuard.enableDesc")}
                                </span>
                              </div>
                              <ToggleSwitch
                                size="sm"
                                checked={exitGuardDraft.enabled}
                                disabled={formDisabled}
                                onChange={(checked) =>
                                  setExitGuardDraft((prev) => ({
                                    ...prev,
                                    enabled: checked,
                                  }))
                                }
                                ariaLabel={t("exitGuard.enableLabel")}
                              />
                            </label>

                            <div className="field">
                              <label>{t("exitGuard.allowedCountriesLabel")}</label>
                              <input
                                type="text"
                                className="input mono"
                                disabled={formDisabled}
                                title={adminReadOnlyTip}
                                placeholder={t("exitGuard.allowedCountriesPlaceholder")}
                                value={exitGuardDraft.allowedCountriesText}
                                onChange={(e) => {
                                  setExitGuardDraft((prev) => ({
                                    ...prev,
                                    allowedCountriesText: e.target.value,
                                  }));
                                  setExitGuardFormError(null);
                                }}
                              />
                              <div className="rule-eg-chip-row">
                                {EXIT_GUARD_COMMON_COUNTRIES.map((cc) => {
                                  const active = exitGuardDraft.allowedCountriesText
                                    .toUpperCase()
                                    .split(/[\s,，;；]+/)
                                    .includes(cc);
                                  return (
                                    <button
                                      key={cc}
                                      type="button"
                                      disabled={formDisabled}
                                      title={adminReadOnlyTip}
                                      className={`rule-eg-chip${active ? " is-active" : ""}`}
                                      onClick={() => toggleQuickCountry(cc)}
                                    >
                                      <span>{countryCodeToFlagEmoji(cc)}</span>
                                      <span>{cc}</span>
                                    </button>
                                  );
                                })}
                              </div>
                            </div>

                            <div className="field">
                              <label>{t("exitGuard.requiredAiLabel")}</label>
                              <div className="rule-eg-chip-row">
                                {EXIT_GUARD_AI_SERVICES.map((svc) => {
                                  const active = exitGuardDraft.requiredAiServices.includes(svc);
                                  const label =
                                    svc === "chatgpt"
                                      ? "ChatGPT"
                                      : svc === "claude"
                                        ? "Claude"
                                        : "Gemini";
                                  return (
                                    <button
                                      key={svc}
                                      type="button"
                                      disabled={formDisabled}
                                      title={adminReadOnlyTip}
                                      className={`rule-eg-chip${active ? " is-active" : ""}`}
                                      onClick={() => toggleAiService(svc)}
                                    >
                                      {label}
                                    </button>
                                  );
                                })}
                              </div>
                            </div>

                            <div className="rule-eg-grid-2">
                              <div className="field">
                                <label>{t("exitGuard.maxRiskLabel")}</label>
                                <input
                                  type="number"
                                  min={0}
                                  max={100}
                                  className="input mono"
                                  disabled={formDisabled}
                                  title={adminReadOnlyTip}
                                  placeholder={t("exitGuard.maxRiskPlaceholder")}
                                  value={exitGuardDraft.maxRiskScoreText}
                                  onChange={(e) => {
                                    setExitGuardDraft((prev) => ({
                                      ...prev,
                                      maxRiskScoreText: e.target.value,
                                    }));
                                    setExitGuardFormError(null);
                                  }}
                                />
                              </div>

                              <div className="field">
                                <label>{t("exitGuard.driftModeLabel")}</label>
                                <SegmentedControl<"off" | "country" | "exact_ip">
                                  disabled={formDisabled}
                                  ariaLabel={t("exitGuard.driftModeLabel")}
                                  value={exitGuardDraft.driftMode}
                                  onChange={(mode) =>
                                    setExitGuardDraft((prev) => ({
                                      ...prev,
                                      driftMode: mode,
                                    }))
                                  }
                                  options={[
                                    { value: "off", label: t("exitGuard.driftOff") },
                                    { value: "country", label: t("exitGuard.driftCountry") },
                                    { value: "exact_ip", label: t("exitGuard.driftExactIp") },
                                  ]}
                                />
                                {exitGuardDraft.driftMode !== "off" && (
                                  <div className="rule-adv-net-sub">
                                    {exitGuardDraft.pinnedIp || exitGuardDraft.pinnedCountryCode
                                      ? `${t("exitGuard.baselinePinned")}: ${[
                                          exitGuardDraft.pinnedCountryCode,
                                          exitGuardDraft.pinnedIp,
                                        ]
                                          .filter(Boolean)
                                          .join(" · ")}`
                                      : t("exitGuard.baselinePending")}
                                  </div>
                                )}
                              </div>
                            </div>

                            <label className="rule-eg-check-row" title={adminReadOnlyTip}>
                              <input
                                type="checkbox"
                                disabled={formDisabled}
                                checked={exitGuardDraft.rejectDatacenter}
                                onChange={(e) =>
                                  setExitGuardDraft((prev) => ({
                                    ...prev,
                                    rejectDatacenter: e.target.checked,
                                  }))
                                }
                              />
                              <span>
                                <strong>{t("exitGuard.rejectDatacenterLabel")}</strong>
                                <span className="rule-adv-net-sub" style={{ display: "block" }}>
                                  {t("exitGuard.rejectDatacenterDesc")}
                                </span>
                              </span>
                            </label>

                            <div className="rule-eg-grid-2">
                              <div className="field">
                                <label>{t("exitGuard.intervalLabel")}</label>
                                <SegmentedControl<string>
                                  disabled={formDisabled}
                                  ariaLabel={t("exitGuard.intervalLabel")}
                                  value={String(exitGuardDraft.checkIntervalMinutes)}
                                  onChange={(v) =>
                                    setExitGuardDraft((prev) => ({
                                      ...prev,
                                      checkIntervalMinutes: Number(v) || 10,
                                    }))
                                  }
                                  options={EXIT_GUARD_ALLOWED_INTERVALS.map((n) => ({
                                    value: String(n),
                                    label: t("exitGuard.intervalUnit", { n }),
                                  }))}
                                />
                              </div>

                              <div className="field">
                                <label>{t("exitGuard.errorThresholdLabel")}</label>
                                <CustomSelect
                                  fullWidth
                                  disabled={formDisabled}
                                  value={String(exitGuardDraft.probeErrorThreshold)}
                                  onChange={(v) =>
                                    setExitGuardDraft((prev) => ({
                                      ...prev,
                                      probeErrorThreshold: Number(v) || 2,
                                    }))
                                  }
                                  options={[1, 2, 3, 4, 5].map((n) => ({
                                    value: String(n),
                                    label: t("exitGuard.errorThresholdHint", { n }),
                                  }))}
                                />
                              </div>
                            </div>

                            <div className="field">
                              <label>{t("exitGuard.actionLabel")}</label>
                              <SegmentedControl<"alert_only" | "block" | "failover">
                                disabled={formDisabled}
                                ariaLabel={t("exitGuard.actionLabel")}
                                value={exitGuardDraft.actionType}
                                onChange={(act) => {
                                  setExitGuardDraft((prev) => ({
                                    ...prev,
                                    actionType: act,
                                  }));
                                  setExitGuardFormError(null);
                                }}
                                options={[
                                  {
                                    value: "alert_only",
                                    label: t("exitGuard.actionAlertOnly"),
                                  },
                                  { value: "block", label: t("exitGuard.actionBlock") },
                                  {
                                    value: "failover",
                                    label: t("exitGuard.actionFailover"),
                                  },
                                ]}
                              />
                            </div>

                            {exitGuardDraft.actionType === "failover" && (
                              <div className="rule-eg-failover-box">
                                {fbShowSourcePicker && (
                                  <div className="field">
                                    <label>{t("rules.splitLaneTargetSourceLabel")}</label>
                                    <CustomSelect
                                      fullWidth
                                      disabled={formDisabled}
                                      value={exitGuardFallbackSource}
                                      onChange={(nextSource) => {
                                        setExitGuardFallbackSource(nextSource);
                                        setExitGuardDraft((prev) => ({
                                          ...prev,
                                          fallbackTarget: "",
                                        }));
                                      }}
                                      options={fbSourceOptions}
                                    />
                                  </div>
                                )}
                                <div className="field">
                                  <label>{t("exitGuard.fallbackTargetLabel")}</label>
                                  <CustomSelect
                                    fullWidth
                                    searchable
                                    searchPlaceholder={t("rules.proxyTargetSearchPlaceholder")}
                                    emptySearchText={t("rules.proxyTargetSearchEmpty")}
                                    placeholder={t("exitGuard.fallbackTargetPlaceholder")}
                                    disabled={formDisabled}
                                    value={exitGuardDraft.fallbackTarget}
                                    onChange={(val) => {
                                      setExitGuardDraft((prev) => ({
                                        ...prev,
                                        fallbackTarget: val,
                                      }));
                                      setExitGuardFormError(null);
                                    }}
                                    options={fbProxyOptions}
                                  />
                                </div>
                                <label className="rule-eg-check-row" title={adminReadOnlyTip}>
                                  <input
                                    type="checkbox"
                                    disabled={formDisabled}
                                    checked={exitGuardDraft.blockIfFallbackFails}
                                    onChange={(e) =>
                                      setExitGuardDraft((prev) => ({
                                        ...prev,
                                        blockIfFallbackFails: e.target.checked,
                                      }))
                                    }
                                  />
                                  <span>{t("exitGuard.blockIfFallbackFailsLabel")}</span>
                                </label>
                              </div>
                            )}

                            {exitGuardDraft.actionType !== "alert_only" && (
                              <label className="rule-eg-check-row" title={adminReadOnlyTip}>
                                <input
                                  type="checkbox"
                                  disabled={formDisabled}
                                  checked={exitGuardDraft.blockUntilVerified}
                                  onChange={(e) =>
                                    setExitGuardDraft((prev) => ({
                                      ...prev,
                                      blockUntilVerified: e.target.checked,
                                    }))
                                  }
                                />
                                <span>{t("exitGuard.blockUntilVerifiedLabel")}</span>
                              </label>
                            )}

                            {exitGuardFormError && (
                              <div className="inline-hint danger">{exitGuardFormError}</div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })()}
                </>
              )}

                  {renderProcessFilterPanel()}

                  {hasBatchIgnoredProcessFilter && (
                    <div className="inline-hint warn wsl-inline-callout">
                      <span className="wsl-inline-callout-text">
                        <AlertIcon width={14} height={14} />
                        <span>
                          {t("rules.batchProcessFilterConflictWarn", {
                            count: effectiveProcessFilter.activeCount,
                          })}
                        </span>
                      </span>
                      <Button
                        size="sm"
                        disabled={formDisabled}
                        onClick={handleClearProcessFilterForBatch}
                      >
                        {t("rules.batchClearProcessFilterBtn")}
                      </Button>
                    </div>
                  )}

                  {isBatchMode && !hasBatchIgnoredProcessFilter && (
                    <div className="inline-hint">
                      <InfoIcon
                        width={14}
                        height={14}
                        style={{ verticalAlign: "middle", marginRight: 6 }}
                      />
                      {t("rules.advancedBatchPfNote")}
                    </div>
                  )}
                </section>
              )}
            </form>

            {ruleFormError && (
              <div className="rule-editor-error-bar" role="alert">
                <AlertIcon width={14} height={14} />
                <span className="selectable">{ruleFormError}</span>
                <button
                  type="button"
                  className="rule-batch-remove"
                  aria-label={t("common.close")}
                  onClick={() => setRuleFormError(null)}
                >
                  ×
                </button>
              </div>
            )}
          </Modal>
        );
      })()}

      <div className="setting-card rules-list-card">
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
                    showUacShield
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
                    disabled={adminActionDisabled()}
                    uacLocked={adminUac}
                    onUacElevate={onRelaunchAsAdmin}
                    title={adminTip}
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
                  <th className="col-app">{t("rules.colApp")}</th>
                  <th className="col-type">{t("rules.colType")}</th>
                  <th className="col-outbound">{t("rules.colOutbound")}</th>
                  <th className="col-kill-switch">{t("rules.colKillSwitch")}</th>
                  <th className="col-enabled">{t("rules.colEnabled")}</th>
                  <th className="col-actions" aria-label={t("rules.colActions")} />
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
                  const crossProfileTarget =
                    r.action.type === "proxy" && !customTargetId
                      ? parseCrossProfileNodeMihomoName(r.mihomo_target)
                      : null;
                  const crossProfileObj = crossProfileTarget
                    ? profiles.find(
                        (p) =>
                          p.id.toLowerCase() ===
                          crossProfileTarget.profileId.toLowerCase(),
                      )
                    : undefined;
                  const proxyLabel =
                    r.action.type !== "proxy"
                      ? "—"
                      : customTargetId
                        ? t("rules.customProxyShort")
                        : crossProfileTarget
                          ? t("rules.crossProfileShort", {
                              profile:
                                crossProfileObj?.name ??
                                t("rules.unknownProfile"),
                            })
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
                  const blockProtection =
                    r.action.type === "block"
                      ? resolveBlockProtectionState(r, status)
                      : null;
                  const blockUnsyncedTitle = status?.wfp_error
                    ? `${t("rules.killSwitchBlockUnsyncedTip")} (${status.wfp_error})`
                    : t("rules.killSwitchBlockUnsyncedTip");
                  const killSwitchTitle =
                    blockProtection !== null
                      ? blockProtection === "disabled"
                        ? t("rules.killSwitchRuleDisabledTip")
                        : blockProtection === "dynamic_process_name"
                          ? r.enabled
                            ? t("rules.blockViaServiceTip")
                            : t("rules.killSwitchRuleDisabledTip")
                          : blockProtection === "wfp_unsynced"
                            ? blockUnsyncedTitle
                            : blockProtection === "wfp_persistent"
                              ? t("rules.killSwitchBlockAlwaysTip")
                              : t("rules.blockViaWfpInactiveTip")
                      : r.action.type === "direct"
                        ? t("rules.killSwitchDirectNA")
                        : !r.enabled
                          ? t("rules.killSwitchRuleDisabledTip")
                          : r.kill_switch
                            ? r.match_mode === "process_name" ||
                                hasActiveProcessFilter(r.process_filter)
                              ? t("rules.killSwitchDynamicTip")
                              : t("rules.killSwitchPersistentTip")
                            : t("rules.killSwitchOffTip");

                  return (
                    <tr
                      key={r.id}
                      data-lane={r.action.type}
                      className={`rule-row ${r.enabled ? "" : "is-disabled"}`}
                    >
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
                              {hasActiveProcessFilter(r.process_filter) && (() => {
                                const pfNorm = normalizeProcessFilterArrays(r.process_filter);
                                return (
                                  <span
                                    className="rule-pf-row-badges"
                                    title={formatProcessFilterSummary(pfNorm)}
                                  >
                                    {pfNorm.cmdline_patterns.length > 0 && (
                                      <span className="rule-pf-row-badge">
                                        {t("rules.pfBadgeCmd", {
                                          count: pfNorm.cmdline_patterns.length,
                                        })}
                                      </span>
                                    )}
                                    {pfNorm.cwd_prefixes.length > 0 && (
                                      <span className="rule-pf-row-badge">
                                        {t("rules.pfBadgeCwd", {
                                          count: pfNorm.cwd_prefixes.length,
                                        })}
                                      </span>
                                    )}
                                  </span>
                                );
                              })()}
                              {hasActiveFlowTargetScope(r.target_scope) && (
                                <span
                                  className="rule-scope-row-badge"
                                  title={formatFlowTargetScopeSummary(r.target_scope, {
                                    presetLabel: (pid) =>
                                      pid === "dev_packages"
                                        ? t("rules.splitLanePresetDevPackages")
                                        : pid === "github_assets"
                                          ? t("rules.splitLanePresetGithubAssets")
                                          : pid === "ai_model_hubs"
                                            ? t("rules.splitLanePresetAiModelHubs")
                                            : pid === "ide_extensions"
                                              ? t("rules.splitLanePresetIdeExtensions")
                                              : pid,
                                  })}
                                >
                                  {t("rules.targetScopeBadge")}
                                </span>
                              )}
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
                        <div className="rule-meta-cell">
                          <span className="rule-meta-primary">
                            {t(`mode.${r.match_mode}`)}
                          </span>
                          <span className="rule-meta-sub">
                            {r.include_children
                              ? t("rules.withChildren")
                              : t("rules.selfOnly")}
                          </span>
                        </div>
                      </td>
                      <td className="col-outbound">
                        {(() => {
                          if (r.action.type !== "proxy") {
                            return (
                              <div className="rule-meta-cell">
                                <span className="rule-meta-primary rule-outbound-inline">
                                  <span className={`rule-action-dot ${r.action.type}`} />
                                  <span>{actionShortLabel}</span>
                                </span>
                                {blockProtection !== null && (() => {
                                  const label =
                                    blockProtection === "wfp_unsynced"
                                      ? t("rules.blockViaWfpUnsynced")
                                      : blockProtection === "wfp_persistent" ||
                                          blockProtection === "disabled"
                                        ? t("rules.blockViaWfp")
                                        : t("rules.blockViaService");
                                  const tip =
                                    blockProtection === "dynamic_process_name"
                                      ? t("rules.blockViaServiceTip")
                                      : blockProtection === "disabled"
                                        ? t("rules.killSwitchRuleDisabledTip")
                                        : blockProtection === "wfp_unsynced"
                                          ? blockUnsyncedTitle
                                          : blockProtection === "wfp_persistent"
                                            ? t("rules.killSwitchBlockAlwaysTip")
                                            : t("rules.blockViaWfpInactiveTip");
                                  return (
                                    <span className="rule-meta-sub" title={tip}>
                                      {label}
                                    </span>
                                  );
                                })()}
                              </div>
                            );
                          }
                          const boundTarget = customTargetId
                            ? (customProxyObj?.name ?? t("rules.unknownProxy"))
                            : crossProfileTarget
                              ? crossProfileTarget.nodeName
                              : r.mihomo_target
                                ? r.mihomo_target
                                : t("rules.mihomoTargetAutoShort");
                          const targetTitle = `${proxyLabel} · ${boundTarget}`;
                          const isStaleBinding = Boolean(
                            (customTargetId && !customProxyObj) ||
                              (crossProfileTarget && !crossProfileObj) ||
                              (r.mihomo_target &&
                                status?.mihomo?.stale_rule_bindings?.includes(r.id)),
                          );
                          const directBlockInfo =
                            status?.mihomo?.direct_blocked_rules?.find(
                              (item) => item.rule_id === r.id,
                            );
                          return (
                            <div className="rule-meta-cell">
                              <span
                                className="rule-meta-primary"
                                title={targetTitle}
                              >
                                {proxyLabel}
                              </span>
                              <div className="rule-proxy-sub-row">
                                <span className="rule-meta-sub" title={boundTarget}>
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
                                {(r.split_lanes?.length ?? 0) > 0 && (() => {
                                  const lanes = r.split_lanes ?? [];
                                  const activeCount = lanes.filter((l) => l.enabled).length;
                                  const splitTip = formatSplitLanesTooltip(lanes, {
                                    builtinAuto: t("rules.splitLaneTargetBuiltinAuto"),
                                    direct: t("rules.splitLaneTargetDirect"),
                                    block: t("rules.splitLaneTargetBlock"),
                                    unknownProxy: t("rules.unknownProxy"),
                                    disabledSuffix: t("rules.splitLaneDisabledShort"),
                                    proxiesById: proxiesMap,
                                    profiles,
                                  });
                                  const hasSplitIssue = lanes.some((l) => {
                                    if (!l.enabled) return false;
                                    if (
                                      status?.mihomo?.stale_rule_bindings?.includes(l.id) ||
                                      status?.mihomo?.direct_blocked_rules?.some(
                                        (b) => b.rule_id === l.id,
                                      )
                                    ) {
                                      return true;
                                    }
                                    if (l.target.type === "proxy") {
                                      const cid = parseCustomProxyMihomoName(
                                        l.target.mihomo_target,
                                      );
                                      if (cid && !proxiesMap.get(cid.toLowerCase())) {
                                        return true;
                                      }
                                      const xp = parseCrossProfileNodeMihomoName(
                                        l.target.mihomo_target,
                                      );
                                      if (
                                        xp &&
                                        !profiles.some(
                                          (p) =>
                                            p.id.toLowerCase() ===
                                            xp.profileId.toLowerCase(),
                                        )
                                      ) {
                                        return true;
                                      }
                                    }
                                    return false;
                                  });
                                  return (
                                    <>
                                      <Badge
                                        tone={activeCount > 0 ? "info" : "neutral"}
                                        className="rule-feature-badge"
                                        title={splitTip}
                                      >
                                        {t("rules.splitLaneBadge", {
                                          count:
                                            activeCount === lanes.length
                                              ? activeCount
                                              : `${activeCount}/${lanes.length}`,
                                        })}
                                      </Badge>
                                      {hasSplitIssue && (
                                        <Badge
                                          tone="warn"
                                          className="rule-stale-badge"
                                          title={t("rules.splitLaneStaleTip")}
                                        >
                                          {t("rules.splitLaneStaleBadge")}
                                        </Badge>
                                      )}
                                    </>
                                  );
                                })()}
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
                                    title={
                                      crossProfileTarget
                                        ? t("rules.crossProfileTargetStaleTip")
                                        : t("rules.mihomoTargetStaleTip")
                                    }
                                  >
                                    {t("rules.mihomoTargetStaleBadge")}
                                  </Badge>
                                )}
                                {r.enabled && (() => {
                                  const egStatus = exitGuardByRuleId.get(r.id);
                                  const egEnabled = Boolean(r.exit_guard?.enabled);
                                  const isProbing = Boolean(probingRuleIds[r.id]);
                                  const inCooldown =
                                    (probeCooldownUntil[r.id] ?? 0) > Date.now();
                                  const isPendingAction = Boolean(guardActionPending[r.id]);
                                  const probe = egStatus?.last_probe ?? null;
                                  const phaseMeta = egStatus
                                    ? getExitGuardPhaseBadgeMeta(egStatus.phase)
                                    : null;
                                  const showQuickActions =
                                    egEnabled &&
                                    egStatus &&
                                    (egStatus.phase === "tripped_block" ||
                                      egStatus.phase === "failover_active" ||
                                      egStatus.phase === "alert" ||
                                      egStatus.phase === "paused");
                                  const driftTriggered = isExitGuardDriftTriggered(r, egStatus);

                                  return (
                                    <div className="rule-exit-guard-inline">
                                      {egEnabled && phaseMeta && (
                                        <Badge
                                          tone={phaseMeta.tone}
                                          className="rule-feature-badge"
                                          title={egStatus?.reason || undefined}
                                        >
                                          {t(phaseMeta.labelKey as TranslationKey)}
                                          {egStatus?.phase === "failover_active" &&
                                          egStatus.active_target
                                            ? ` → ${egStatus.active_target}`
                                            : ""}
                                        </Badge>
                                      )}

                                      {probe && (
                                        <RuleExitProbeBadge
                                          probe={probe}
                                          locale={locale}
                                          t={t}
                                        />
                                      )}

                                      {onProbeRuleExit && (
                                        <button
                                          type="button"
                                          className="rule-eg-mini-btn"
                                          disabled={
                                            adminUnavailable || isProbing || inCooldown
                                          }
                                          title={getAdminReadOnlyTooltip(
                                            t,
                                            adminLocked,
                                            { fallbackTitle: t("exitGuard.probeBtn") },
                                          )}
                                          onClick={() => void handleManualProbeRule(r.id)}
                                        >
                                          <RefreshIcon
                                            width={11}
                                            height={11}
                                            className={isProbing ? "dash-spin" : undefined}
                                          />
                                          <span>
                                            {isProbing
                                              ? t("exitGuard.probing")
                                              : t("exitGuard.probeBtn")}
                                          </span>
                                        </button>
                                      )}

                                      {showQuickActions && (
                                        <span className="rule-eg-quick-actions">
                                          {driftTriggered && onAcceptRuleExitBaseline && (
                                            <button
                                              type="button"
                                              className="rule-eg-mini-btn is-accent"
                                              disabled={adminUnavailable || isPendingAction}
                                              title={adminReadOnlyTip}
                                              onClick={() =>
                                                void handleAcceptBaselineAction(r.id)
                                              }
                                            >
                                              {t("exitGuard.acceptBaseline")}
                                            </button>
                                          )}
                                          {onPauseRuleExitGuard &&
                                            (egStatus?.phase === "paused" ? (
                                              <button
                                                type="button"
                                                className="rule-eg-mini-btn is-accent"
                                                disabled={adminUnavailable || isPendingAction}
                                                title={adminReadOnlyTip}
                                                onClick={() =>
                                                  void handlePauseGuardAction(r.id, 0)
                                                }
                                              >
                                                {t("exitGuard.resumeGuard")}
                                              </button>
                                            ) : (
                                              <button
                                                type="button"
                                                className="rule-eg-mini-btn"
                                                disabled={adminUnavailable || isPendingAction}
                                                title={adminReadOnlyTip}
                                                onClick={() =>
                                                  void handlePauseGuardAction(r.id, 30)
                                                }
                                              >
                                                {t("exitGuard.pause30m")}
                                              </button>
                                            ))}
                                        </span>
                                      )}
                                    </div>
                                  );
                                })()}
                              </div>
                            </div>
                          );
                        })()}
                      </td>
                      <td className="col-kill-switch">
                        <div className="rule-kill-switch-cell">
                          <button
                            type="button"
                            className={`rule-lock-btn ${killSwitchChecked ? "is-on" : ""} ${r.action.type === "block" ? "is-block" : ""}`}
                            aria-pressed={killSwitchChecked}
                            aria-label={t("rules.killSwitchToggleAria", {
                              name: r.name,
                            })}
                            title={killSwitchTitle}
                            disabled={killSwitchDisabled}
                            onClick={() => handleToggleKillSwitch(r)}
                          >
                            {killSwitchChecked ? (
                              <LockIcon width={15} height={15} />
                            ) : (
                              <UnlockIcon width={15} height={15} />
                            )}
                          </button>
                          {status?.wfp_error &&
                            r.enabled &&
                            r.match_mode !== "process_name" &&
                            !hasActiveProcessFilter(r.process_filter) &&
                            (r.kill_switch || r.action.type === "block") && (
                              <Badge tone="danger" title={status.wfp_error}>
                                {t("rules.wfpUnsynced")}
                              </Badge>
                            )}
                        </div>
                      </td>
                      <td className="col-enabled">
                        <div className="rule-switch-cell">
                          <ToggleSwitch
                            size="sm"
                            checked={r.enabled}
                            disabled={adminActionDisabled(isPending)}
                            uacLocked={adminUac && !isPending}
                            onUacElevate={onRelaunchAsAdmin}
                            title={adminTip}
                            onChange={() => handleToggleRule(r)}
                            ariaLabel={t("rules.enableAria", { name: r.name })}
                          />
                        </div>
                      </td>
                      <td className="col-actions">
                        <div className="rule-actions-cell">
                          <Button
                            variant="ghost"
                            size="sm"
                            iconOnly
                            className="rule-icon-btn"
                            disabled={adminActionDisabled(isPending || ruleSaving)}
                            uacLocked={adminUac && !isPending && !ruleSaving}
                            onUacElevate={onRelaunchAsAdmin}
                            title={getAdminRequiredTooltip(t, adminLocked, {
                              actionLabel: t("rules.editTitle"),
                              fallbackTitle: t("rules.editTitle"),
                            })}
                            aria-label={t("rules.editTitle")}
                            onClick={() => handleEditRule(r)}
                          >
                            <EditIcon width={15} height={15} />
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            iconOnly
                            className="rule-icon-btn is-danger"
                            disabled={adminActionDisabled(isPending || ruleSaving)}
                            uacLocked={adminUac && !isPending && !ruleSaving}
                            onUacElevate={onRelaunchAsAdmin}
                            title={getAdminRequiredTooltip(t, adminLocked, {
                              actionLabel: t("rules.deleteTitle"),
                              fallbackTitle: t("rules.deleteTitle"),
                            })}
                            aria-label={t("rules.deleteTitle")}
                            onClick={() => void handleDeleteRule(r.id)}
                          >
                            <TrashIcon width={15} height={15} />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="rules-section-label">{t("rules.otherChannelsSection")}</div>
      <div className="setting-card rules-other-card">
        <div ref={directBypassGroupRef} className="direct-bypass-anchor rules-other-item">
          <SettingRow
            icon={<RouteIcon />}
            iconTone={
              directBypassRestricted
                ? "neutral"
                : savedLanTargetsCount > 0 || savedAllowDuringKs
                  ? "info"
                  : "neutral"
            }
            title={
              <span className="rules-other-row-title">
                <span>{t("rules.directBypassGroupTitle")}</span>
                {directBypassRestricted ? (
                  <Badge tone="neutral">
                    {t("rules.directBypassAdminOnlyBadge")}
                  </Badge>
                ) : (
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
                )}
              </span>
            }
            description={t("rules.directBypassSummaryDesc")}
            control={
              <Button
                size="sm"
                disabled={
                  adminLocked
                    ? relaunchingAdmin
                    : adminUnavailable || directBypassRestricted
                }
                uacLocked={adminUac}
                onUacElevate={onRelaunchAsAdmin}
                title={getAdminRequiredTooltip(
                  t,
                  adminLocked || (!serviceOffline && directBypassRestricted),
                )}
                onClick={handleJumpToDirectBypass}
              >
                <SettingsIcon />
                <span>{t("rules.directBypassConfigBtn")}</span>
              </Button>
            }
          />
        </div>
      </div>
      </>
      )}

      {rulesSubTab === "inbounds" && (
        <>
          <div className="rules-section-label">
            {t("rules.inboundsSystemSection")}
          </div>
          <div className="setting-card rules-other-card">
            {/* Block 1: Main Mixed Port */}
            <div className="rules-other-item">
              <SettingRow
                icon={<GlobeIcon />}
                iconTone={
                  mainMixedStaleLanExposure
                    ? "danger"
                    : mainMixedConfigSyncing ||
                        mainMixedNotListening ||
                        mainMixedFirewallWarn ||
                        (mainMixedEnabled && !mainMixedCoreRunning)
                      ? "warn"
                      : mainMixedEnabled
                        ? "accent"
                        : "neutral"
                }
                title={
                  <span className="rules-other-row-title">
                    <span>{t("rules.mixedTitle")}</span>
                    <Badge tone="neutral" mono>
                      {mainMixedAddrLabel}
                    </Badge>
                    {(mainMixedAllowLan || mainMixedRuntimeIsLan) && (
                      <Badge tone={mainMixedStaleLanExposure ? "danger" : "warn"}>
                        {t("rules.inboundScopeLan")}
                      </Badge>
                    )}
                    {mainMixedClampedByGuard && (
                      <Badge tone="warn" title={mainMixedLanGuardReasonText}>
                        {t("automation.lanGuardActiveBadge")}
                      </Badge>
                    )}
                    <Badge tone={mainMixedStateTone}>{mainMixedStateLabel}</Badge>
                  </span>
                }
                description={
                  <>
                    <div>{t("rules.mixedDesc")}</div>
                    {mainMixedClampedByGuard && (
                      <div className="setting-hint-warn">
                        {t("automation.lanGuardClampedHint", {
                          reason: mainMixedLanGuardReasonText,
                        })}
                      </div>
                    )}
                    {mainMixedConfigSyncing && mainMixedRuntimeAddr && (
                      <div className="setting-hint-warn">
                        {t(
                          mainMixedStaleLanExposure
                            ? "rules.mixedDriftLanWarn"
                            : "rules.mixedDriftGenericWarn",
                          { addr: mainMixedRuntimeAddr },
                        )}
                      </div>
                    )}
                    {mainMixedFirewallWarn && (
                      <div className="setting-hint-warn">
                        {t("rules.mixedWarnFirewall")}
                      </div>
                    )}
                    {mainMixedFirewallWarn && status?.mihomo?.mixed_firewall_error && (
                      <div className="setting-hint-muted">
                        {status.mihomo.mixed_firewall_error}
                      </div>
                    )}
                  </>
                }
                control={
                  <div className="inbound-row-controls">
                    <Button
                      size="sm"
                      disabled={serviceOffline || !status}
                      title={mainMixedUrl}
                      onClick={() => void handleCopyMixedUrl()}
                    >
                      {mixedUrlCopied ? (
                        <CheckIcon width={14} height={14} />
                      ) : (
                        <CopyIcon width={14} height={14} />
                      )}
                      <span>
                        {mixedUrlCopied
                          ? t("rules.mixedCopied")
                          : t("rules.mixedCopyUrlBtn")}
                      </span>
                    </Button>
                    <Button
                      size="sm"
                      disabled={serviceOffline || !status}
                      onClick={handleOpenMixedModal}
                    >
                      <SettingsIcon />
                      <span>{t("rules.mixedConfigBtn")}</span>
                    </Button>
                    <ToggleSwitch
                      checked={mainMixedEnabled}
                      disabled={
                        serviceOffline ||
                        !status ||
                        mihomoPending ||
                        (mainMixedToggleLocked && !(adminUac && !relaunchingAdmin))
                      }
                      uacLocked={adminUac && mainMixedToggleLocked && Boolean(status) && !mihomoPending}
                      onUacElevate={onRelaunchAsAdmin}
                      title={
                        adminLocked && mainMixedToggleLocked
                          ? t("settings.mihomoMixedPortLanAdminTip")
                          : undefined
                      }
                      onChange={(next) => {
                        if (!next) {
                          void onSaveMihomoPatch({ mixed_port_enabled: false });
                        } else if (mainMixedAllowLan) {
                          void onSaveMihomoPatch({ mixed_port_enabled: true });
                        } else {
                          void onSaveMihomoPatch({
                            mixed_port_enabled: true,
                            mixed_port: mainMixedPort,
                          });
                        }
                      }}
                      ariaLabel={t("rules.mixedTitle")}
                    />
                  </div>
                }
              />
              {mixedCopyLanNote && (
                <div className="inline-hint wsl-saved-notice">
                  <InfoIcon width={14} height={14} />
                  <span>{mixedCopyLanNote}</span>
                </div>
              )}
              {mixedSavedNotice && (
                <div className="inline-hint wsl-saved-notice">
                  <CheckCircleIcon width={14} height={14} />
                  <span>{mixedSavedNotice}</span>
                </div>
              )}
            </div>

            {/* Block 2: WSL 2 Mixed Proxy */}
            <div ref={wslGroupRef} className="wsl-anchor rules-other-item">
              <SettingRow
                icon={<CpuIcon />}
                iconTone={savedWslConfig.enabled ? "accent" : "neutral"}
                title={
                  <span className="rules-other-row-title">
                    <span>{t("rules.wslTitle")}</span>
                    <Badge
                      tone={
                        wslStatus?.detected_network_mode === "mirrored"
                          ? "info"
                          : "neutral"
                      }
                    >
                      {wslNetworkBadge}
                    </Badge>
                    <Badge tone={wslEffectiveTone}>{wslEffectiveLabel}</Badge>
                  </span>
                }
                description={
                  <>
                    <div>{wslDescription}</div>
                    {wslCoreStopped && savedWslConfig.enabled && (
                      <div className="setting-hint-warn">
                        {t("rules.wslWarnMihomo")}
                      </div>
                    )}
                    {wslStatus?.target_stale && (
                      <div className="setting-hint-warn">
                        {t("rules.wslWarnStale")}
                      </div>
                    )}
                    {!serviceOffline &&
                      !wslCoreStopped &&
                      savedWslConfig.enabled &&
                      (wslStatus?.adapters.length ?? 0) > 0 &&
                      !wslStatus?.firewall_rule_synced && (
                        <div className="setting-hint-warn">
                          {t("rules.wslWarnFirewall")}
                        </div>
                      )}
                    {wslStatus?.last_error && (
                      <div className="setting-hint-muted">
                        {t("rules.wslLastError", { error: wslStatus.last_error })}
                      </div>
                    )}
                  </>
                }
                control={
                  <div className="wsl-row-controls">
                    <CustomSelect
                      size="sm"
                      className="wsl-target-select"
                      value={savedWslConfig.target_override ?? ""}
                      onChange={(value) =>
                        void saveWslConfig(
                          {
                            ...savedWslConfig,
                            mode: "port",
                            port_enabled: true,
                            target_override: value ? value : null,
                          },
                          { notice: false, source: "card" },
                        )
                      }
                      options={wslTargetOptions}
                      disabled={adminActionDisabled()}
                      uacLocked={adminUac}
                      onUacElevate={onRelaunchAsAdmin}
                      title={adminTip}
                    />
                    <Button
                      size="sm"
                      disabled={serviceOffline || !status}
                      title={wslEnvSnippet}
                      onClick={() => void handleCopyWslEnv()}
                    >
                      {wslCopied ? (
                        <CheckIcon width={14} height={14} />
                      ) : (
                        <CopyIcon width={14} height={14} />
                      )}
                      <span>
                        {wslCopied
                          ? t("rules.wslCopied")
                          : t("rules.wslCopyShortBtn")}
                      </span>
                    </Button>
                    <Button
                      size="sm"
                      disabled={serviceOffline || !status}
                      onClick={() => {
                        setWslDraft(savedWslConfig);
                        setWslPortInput(String(savedWslConfig.port));
                        setWslModalError(null);
                        setWslSavedNotice(null);
                        setWslConfigOpen(true);
                      }}
                    >
                      <SettingsIcon />
                      <span>{t("rules.wslConfigBtn")}</span>
                    </Button>
                    <ToggleSwitch
                      checked={savedWslConfig.enabled}
                      disabled={adminActionDisabled(wslSaving)}
                      uacLocked={adminUac && !wslSaving}
                      onUacElevate={onRelaunchAsAdmin}
                      title={adminTip}
                      onChange={handleToggleWsl}
                      ariaLabel={t("rules.wslTitle")}
                    />
                  </div>
                }
              />
              {wslSavedNotice && (
                <div className="inline-hint wsl-saved-notice">
                  <CheckCircleIcon width={14} height={14} />
                  <span>{wslSavedNotice}</span>
                </div>
              )}
              {wslError && (
                <div className="inline-hint danger selectable wsl-saved-notice">
                  {wslError}
                </div>
              )}
            </div>
          </div>

          {/* Block 3: Custom Inbound Listeners */}
          <div className="inbound-section-head">
            <div className="inbound-section-title-wrap">
              <span className="rules-section-label inbound-section-label">
                {t("rules.inboundsCustomSection")}
              </span>
              <Badge tone="neutral" mono>
                {customListeners.length}/{MAX_CUSTOM_LISTENERS}
              </Badge>
            </div>
            <Button
              size="sm"
              disabled={inboundAddDisabled}
              uacLocked={inboundAddUac}
              onUacElevate={onRelaunchAsAdmin}
              title={inboundAddTitle}
              onClick={handleOpenAddInbound}
            >
              <PlusIcon />
              <span>{t("rules.inboundAddBtn")}</span>
            </Button>
          </div>

          {inboundSavedNotice && (
            <div className="inline-hint inbound-section-notice">
              <CheckCircleIcon width={14} height={14} />
              <span>{inboundSavedNotice}</span>
            </div>
          )}
          {inboundCopyLanNote && (
            <div className="inline-hint inbound-section-notice">
              <InfoIcon width={14} height={14} />
              <span>{inboundCopyLanNote}</span>
            </div>
          )}
          {inboundListError && (
            <div className="inline-hint danger selectable inbound-section-notice">
              {inboundListError}
            </div>
          )}

          <div className="setting-card rules-other-card">
            {customListeners.length === 0 ? (
              <EmptyState
                icon={<ServerIcon width={24} height={24} />}
                title={t("rules.inboundEmptyTitle")}
                description={t("rules.inboundEmptyDesc")}
                actions={
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={inboundAddDisabled}
                    uacLocked={inboundAddUac}
                    onUacElevate={onRelaunchAsAdmin}
                    title={inboundAddTitle}
                    onClick={handleOpenAddInbound}
                  >
                    <PlusIcon />
                    <span>{t("rules.inboundAddBtn")}</span>
                  </Button>
                }
              />
            ) : (
              customListeners.map((entry) => {
                const rt = customListenerRuntimeMap.get(entry.id.toLowerCase());
                const isLan = entry.listen_scope === "lan";
                const suppressedByGuard = Boolean(
                  entry.enabled && isLan && rt?.lan_suppressed_by_guard,
                );
                const listenIp = isLan && !suppressedByGuard ? "0.0.0.0" : "127.0.0.1";
                const addrLabel = rt?.listen_addr ?? `${listenIp}:${entry.port}`;
                const hasAuth = listenerHasAuth(entry);
                const hasIncompleteAuth = listenerHasIncompleteAuth(entry);
                const firewallWarn = Boolean(
                  entry.enabled &&
                    isLan &&
                    !suppressedByGuard &&
                    !serviceOffline &&
                    status?.mihomo?.running &&
                    rt?.firewall_rule_synced === false,
                );
                const hasWarn = Boolean(
                  hasIncompleteAuth ||
                    (entry.enabled &&
                      (rt?.target_stale ||
                        rt?.blocked_by_fail_closed ||
                        firewallWarn ||
                        rt?.last_error)),
                );
                const iconTone = rt?.last_error
                  ? "danger"
                  : !entry.enabled
                    ? hasIncompleteAuth
                      ? "warn"
                      : "neutral"
                    : rt?.blocked_by_fail_closed
                      ? "danger"
                      : hasWarn
                        ? "warn"
                        : rt?.listening
                          ? "accent"
                          : "neutral";
                const rowPending = inboundRowPendingId === entry.id;
                const targetLabel = formatInboundTargetLabel(entry.target_override);
                const copyUrl = buildInboundCopyUrl(entry);

                return (
                  <div key={entry.id} className="rules-other-item">
                    <SettingRow
                      icon={<ServerIcon />}
                      iconTone={iconTone}
                      title={
                        <span className="rules-other-row-title">
                          <span>{entry.name}</span>
                          <Badge tone="info">
                            {formatInboundProtocolLabel(entry.protocol)}
                          </Badge>
                          <Badge tone="neutral" mono>
                            {addrLabel}
                          </Badge>
                          <Badge tone={isLan ? "warn" : "neutral"}>
                            {isLan
                              ? t("rules.inboundScopeLan")
                              : t("rules.inboundScopeLoopback")}
                          </Badge>
                          {suppressedByGuard && (
                            <Badge tone="warn" title={mainMixedLanGuardReasonText}>
                              {t("automation.lanGuardActiveBadge")}
                            </Badge>
                          )}
                          {hasAuth && (
                            <Badge tone="accent" className="inbound-auth-badge">
                              <LockIcon width={11} height={11} />
                              <span>{t("rules.inboundAuthBadge")}</span>
                            </Badge>
                          )}
                          {hasIncompleteAuth && (
                            <Badge tone="warn">
                              {t("rules.inboundAuthIncompleteBadge")}
                            </Badge>
                          )}
                          <Badge tone="neutral">{targetLabel}</Badge>
                          {entry.fail_closed && (
                            <Badge tone="warn">
                              {t("rules.inboundFailClosedBadge")}
                            </Badge>
                          )}
                          {!entry.enabled ? (
                            <Badge tone="neutral">
                              {t("rules.inboundDisabledBadge")}
                            </Badge>
                          ) : rt?.listening ? (
                            <Badge tone="accent">
                              {t("rules.inboundListeningBadge")}
                            </Badge>
                          ) : (
                            <Badge tone="neutral">
                              {t("rules.inboundStoppedBadge")}
                            </Badge>
                          )}
                          {entry.enabled && rt?.target_stale && (
                            <Badge tone="warn">
                              {t("rules.inboundStaleBadge")}
                            </Badge>
                          )}
                          {entry.enabled && rt?.blocked_by_fail_closed && (
                            <Badge tone="danger">
                              {t("rules.inboundBlockedBadge")}
                            </Badge>
                          )}
                          {firewallWarn && (
                            <Badge tone="warn">
                              {t("rules.inboundFirewallBadge")}
                            </Badge>
                          )}
                        </span>
                      }
                      description={
                        <>
                          {suppressedByGuard && (
                            <div className="setting-hint-warn">
                              {t("automation.lanGuardClampedHint", {
                                reason: mainMixedLanGuardReasonText,
                              })}
                            </div>
                          )}
                          {hasIncompleteAuth && (
                            <div className="setting-hint-warn">
                              {t("rules.inboundAuthIncompleteHint")}
                            </div>
                          )}
                          {firewallWarn && (
                            <div className="setting-hint-warn">
                              {t("rules.inboundFirewallWarn")}
                            </div>
                          )}
                          {rt?.last_error && (
                            <div className="setting-hint-warn">
                              {t("rules.inboundLastError", {
                                error: rt.last_error,
                              })}
                            </div>
                          )}
                        </>
                      }
                      control={
                        <div className="inbound-row-controls">
                          <button
                            type="button"
                            className="rule-icon-btn"
                            title={`${t("rules.inboundCopyUrlBtn")} (${copyUrl})`}
                            aria-label={t("rules.inboundCopyUrlBtn")}
                            onClick={() => void handleCopyInboundUrl(entry)}
                          >
                            {inboundCopiedId === entry.id ? (
                              <CheckIcon width={15} height={15} />
                            ) : (
                              <CopyIcon width={15} height={15} />
                            )}
                          </button>
                          <Button
                            variant="ghost"
                            size="sm"
                            iconOnly
                            className="rule-icon-btn"
                            disabled={adminActionDisabled(inboundSaving || rowPending)}
                            uacLocked={adminUac && !inboundSaving && !rowPending}
                            onUacElevate={onRelaunchAsAdmin}
                            title={getAdminRequiredTooltip(t, adminLocked, {
                              actionLabel: t("rules.inboundEditBtn"),
                              fallbackTitle: t("rules.inboundEditBtn"),
                            })}
                            aria-label={t("rules.inboundEditBtn")}
                            onClick={() => handleOpenEditInbound(entry)}
                          >
                            <EditIcon width={15} height={15} />
                          </Button>
                          <ToggleSwitch
                            size="sm"
                            checked={entry.enabled}
                            disabled={adminActionDisabled(inboundSaving || rowPending)}
                            uacLocked={adminUac && !inboundSaving && !rowPending}
                            onUacElevate={onRelaunchAsAdmin}
                            title={adminTip}
                            onChange={() => void handleToggleInbound(entry)}
                            ariaLabel={t("rules.inboundToggleAria", {
                              name: entry.name,
                            })}
                          />
                          <Button
                            variant="ghost"
                            size="sm"
                            iconOnly
                            className="rule-icon-btn is-danger"
                            disabled={adminActionDisabled(inboundSaving || rowPending)}
                            uacLocked={adminUac && !inboundSaving && !rowPending}
                            onUacElevate={onRelaunchAsAdmin}
                            title={getAdminRequiredTooltip(t, adminLocked, {
                              actionLabel: t("rules.inboundDeleteBtn"),
                              fallbackTitle: t("rules.inboundDeleteBtn"),
                            })}
                            aria-label={t("rules.inboundDeleteBtn")}
                            onClick={() => setDeleteInboundTarget(entry)}
                          >
                            <TrashIcon width={15} height={15} />
                          </Button>
                        </div>
                      }
                    />
                  </div>
                );
              })
            )}
          </div>
        </>
      )}

      {/* Shared Direct Bypass Policy Modal */}
      <Modal
        open={directBypassModalOpen && !directBypassRestricted}
        onClose={closeDirectBypassModal}
        preventClose={directBypassSaving}
        size="md"
        ariaLabel={t("rules.directBypassGroupTitle")}
        headerLead={
          <div className="row-icon tone-info">
            <RouteIcon />
          </div>
        }
        title={t("rules.directBypassGroupTitle")}
        subtitle={t("rules.directBypassModalSubtitle")}
        bodyClassName="modal-body"
        footer={
          <div className="direct-bypass-modal-footer">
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
                disabled={directBypassSaving}
                onClick={closeDirectBypassModal}
              >
                {t("common.close")}
              </Button>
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
        }
      >
        <div className="direct-bypass-modal-body">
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
        </div>
      </Modal>

      {/* Main Mixed Port Modal */}
      <Modal
        open={mixedModalOpen}
        onClose={() => {
          if (!mihomoPending) setMixedModalOpen(false);
        }}
        preventClose={mihomoPending}
        size="md"
        ariaLabel={t("rules.mixedTitle")}
        headerLead={
          <div className="row-icon tone-accent">
            <GlobeIcon />
          </div>
        }
        title={t("rules.mixedTitle")}
        subtitle={t("rules.mixedModalSubtitle")}
        bodyClassName="modal-body"
        footer={
          <>
            <Button
              disabled={mihomoPending}
              onClick={() => setMixedModalOpen(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              variant="primary"
              disabled={serviceOffline || !status || mihomoPending}
              onClick={() => void handleSaveMixedPort()}
            >
              {mihomoPending ? t("rules.mixedSaving") : t("rules.mixedSaveBtn")}
            </Button>
          </>
        }
      >
        <div className="form-toggles wsl-modal-toggles">
          <SettingRow
            icon={<ServerIcon />}
            iconTone={mainMixedEnabled ? "accent" : "info"}
            title={t("rules.mixedPortLabel")}
            description={t("rules.mixedDesc")}
            control={
              <input
                className="input is-sm mono wsl-port-input"
                type="text"
                inputMode="numeric"
                value={mixedPortInput}
                disabled={
                  serviceOffline || !status || mihomoPending || mainMixedPortLocked
                }
                title={
                  adminLocked && mainMixedPortLocked
                    ? t("settings.mihomoMixedPortLanAdminTip")
                    : undefined
                }
                onChange={(e) => {
                  setMixedPortInput(e.target.value);
                  setMixedModalError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void handleSaveMixedPort();
                  }
                }}
                aria-label={t("rules.mixedPortLabel")}
              />
            }
          />
          <SettingRow
            icon={<GlobeIcon />}
            iconTone={mixedAllowLanDraft ? "warn" : "neutral"}
            title={t("rules.mixedAllowLanTitle")}
            description={
              <>
                <div>{t("rules.mixedAllowLanDesc")}</div>
                {adminUnavailable && (
                  <div className="setting-hint-muted">
                    {t("rules.mixedAllowLanAdminHint")}
                  </div>
                )}
              </>
            }
            control={
              <ToggleSwitch
                size="sm"
                checked={mixedAllowLanDraft}
                disabled={adminActionDisabled(mihomoPending)}
                uacLocked={adminUac && !mihomoPending}
                onUacElevate={onRelaunchAsAdmin}
                title={adminTip}
                onChange={(next) => {
                  setMixedAllowLanDraft(next);
                  setMixedModalError(null);
                }}
                ariaLabel={t("rules.mixedAllowLanTitle")}
              />
            }
          />
        </div>

        {mixedAllowLanDraft && (
          <Banner
            tone="warn"
            compact
            icon={<AlertIcon />}
            title={t("rules.mixedLanNoAuthWarnTitle")}
            description={t("rules.mixedLanNoAuthWarnDesc")}
          />
        )}

        <div className="field">
          <label>{t("rules.mixedEnvLabel")}</label>
          <div className="input-row">
            <input className="input mono" readOnly value={mainMixedEnvSnippet} />
            <Button onClick={() => void handleCopyMixedEnv()}>
              {mixedEnvCopied
                ? t("rules.mixedCopied")
                : t("rules.mixedCopyEnvBtn")}
            </Button>
          </div>
          <div className="setting-hint-muted">{t("rules.mixedEnvHint")}</div>
        </div>

        {mixedModalError && (
          <div className="inline-hint danger selectable">{mixedModalError}</div>
        )}
      </Modal>

      {/* Custom Inbound Listener Editor Modal */}
      <Modal
        open={inboundModalOpen}
        onClose={closeInboundModal}
        preventClose={inboundSaving}
        size="md"
        ariaLabel={
          editingInboundId
            ? t("rules.inboundModalEditTitle")
            : t("rules.inboundModalAddTitle")
        }
        headerLead={
          <div className="row-icon tone-info">
            <ServerIcon />
          </div>
        }
        title={
          editingInboundId
            ? t("rules.inboundModalEditTitle")
            : t("rules.inboundModalAddTitle")
        }
        subtitle={t("rules.inboundModalSubtitle")}
        bodyClassName="modal-body"
        footer={
          <>
            <Button disabled={inboundSaving} onClick={closeInboundModal}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="primary"
              disabled={adminUnavailable || inboundSaving}
              onClick={() => void handleSaveInboundModal()}
            >
              {inboundSaving
                ? t("rules.inboundSaving")
                : t("rules.inboundSaveBtn")}
            </Button>
          </>
        }
      >
        <div className="inbound-form-grid">
          <div className="field inbound-form-span2">
            <label>{t("rules.inboundNameLabel")}</label>
            <input
              className="input"
              type="text"
              maxLength={64}
              value={inboundName}
              disabled={adminUnavailable || inboundSaving}
              placeholder={t("rules.inboundNamePlaceholder")}
              onChange={(e) => {
                setInboundName(e.target.value);
                setInboundModalError(null);
              }}
            />
          </div>

          <div className="field">
            <label>{t("rules.inboundProtocolLabel")}</label>
            <CustomSelect<InboundListenerProtocol>
              fullWidth
              value={inboundProtocol}
              disabled={adminUnavailable || inboundSaving}
              onChange={(next) => {
                setInboundProtocol(next);
                if (next === "http") {
                  setInboundUdp(false);
                }
                setInboundModalError(null);
              }}
              options={[
                { value: "mixed", label: t("rules.inboundProtoMixed") },
                { value: "socks5", label: t("rules.inboundProtoSocks5") },
                { value: "http", label: t("rules.inboundProtoHttp") },
              ]}
            />
          </div>

          <div className="field">
            <label>{t("rules.inboundPortLabel")}</label>
            <input
              className="input mono"
              type="text"
              inputMode="numeric"
              value={inboundPortInput}
              disabled={adminUnavailable || inboundSaving}
              onChange={(e) => {
                setInboundPortInput(e.target.value);
                setInboundModalError(null);
              }}
            />
          </div>

          <div className="field inbound-form-span2">
            <label>{t("rules.inboundScopeLabel")}</label>
            <SegmentedControl<InboundListenScope>
              role="radiogroup"
              ariaLabel={t("rules.inboundScopeLabel")}
              disabled={adminUnavailable || inboundSaving}
              value={inboundScope}
              onChange={(next) => {
                setInboundScope(next);
                setInboundModalError(null);
              }}
              options={[
                {
                  value: "loopback",
                  label: t("rules.inboundScopeLoopbackOpt"),
                },
                {
                  value: "lan",
                  label: t("rules.inboundScopeLanOpt"),
                },
              ]}
            />
          </div>
        </div>

        {inboundScope === "lan" && !inboundHasDraftAuth && (
          <Banner
            tone="warn"
            compact
            icon={<AlertIcon />}
            title={t("rules.inboundLanNoAuthWarnTitle")}
            description={t("rules.inboundLanNoAuthWarnDesc")}
          />
        )}

        <div className="inbound-auth-section">
          <div className="inbound-auth-label">
            {t("rules.inboundAuthSectionLabel")}
          </div>
          <div className="inbound-form-grid">
            <div className="field">
              <label>{t("rules.inboundUsernameLabel")}</label>
              <input
                className="input"
                type="text"
                autoComplete="off"
                value={inboundUsername}
                disabled={adminUnavailable || inboundSaving}
                placeholder={
                  editingInboundHasAuth
                    ? t("rules.inboundUsernameAuthSetPlaceholder")
                    : t("rules.inboundUsernamePlaceholder")
                }
                onChange={(e) => {
                  const next = e.target.value;
                  setInboundUsername(next);
                  if (editingInboundHasAuth && inboundPassword === PASSWORD_MASK && next === "") {
                    setInboundPassword("");
                  }
                  setInboundModalError(null);
                }}
              />
            </div>
            <div className="field">
              <label>{t("rules.inboundPasswordLabel")}</label>
              <input
                className="input"
                type="password"
                autoComplete="new-password"
                value={inboundPassword}
                disabled={adminUnavailable || inboundSaving}
                placeholder={
                  editingInboundHasAuth
                    ? t("rules.inboundPasswordAuthSetPlaceholder")
                    : t("rules.inboundPasswordPlaceholder")
                }
                onChange={(e) => {
                  const next = e.target.value;
                  setInboundPassword(next);
                  if (editingInboundHasAuth && inboundUsername === PASSWORD_MASK && next === "") {
                    setInboundUsername("");
                  }
                  setInboundModalError(null);
                }}
              />
            </div>
          </div>
          <div className="setting-hint-muted">{t("rules.inboundAuthHint")}</div>
        </div>

        <div className="field">
          <label>{t("rules.inboundTargetLabel")}</label>
          <CustomSelect
            fullWidth
            searchable
            searchPlaceholder={t("rules.proxyTargetSearchPlaceholder")}
            emptySearchText={t("rules.proxyTargetSearchEmpty")}
            disabled={adminUnavailable || inboundSaving}
            value={inboundTarget}
            onChange={(next) => {
              setInboundTarget(next);
              setInboundModalError(null);
            }}
            options={inboundTargetOptions}
          />
        </div>

        <div className="form-toggles wsl-modal-toggles">
          <SettingRow
            icon={<ZapIcon />}
            iconTone={
              inboundProtocol === "http"
                ? "neutral"
                : inboundUdp
                  ? "info"
                  : "neutral"
            }
            title={t("rules.inboundUdpTitle")}
            description={
              inboundProtocol === "http"
                ? t("rules.inboundUdpHttpNote")
                : t("rules.inboundUdpDesc")
            }
            control={
              <ToggleSwitch
                size="sm"
                checked={inboundProtocol === "http" ? false : inboundUdp}
                disabled={
                  adminUnavailable || inboundSaving || inboundProtocol === "http"
                }
                onChange={setInboundUdp}
                ariaLabel={t("rules.inboundUdpTitle")}
              />
            }
          />
          <SettingRow
            icon={<RouteIcon />}
            iconTone={inboundBypassLan ? "info" : "neutral"}
            title={t("rules.inboundBypassLanTitle")}
            description={t("rules.inboundBypassLanDesc")}
            control={
              <ToggleSwitch
                size="sm"
                checked={inboundBypassLan}
                disabled={adminUnavailable || inboundSaving}
                onChange={setInboundBypassLan}
                ariaLabel={t("rules.inboundBypassLanTitle")}
              />
            }
          />
          <SettingRow
            icon={<ShieldIcon />}
            iconTone={inboundFailClosed ? "warn" : "neutral"}
            title={t("rules.inboundFailClosedTitle")}
            description={t("rules.inboundFailClosedDesc")}
            control={
              <ToggleSwitch
                size="sm"
                checked={inboundFailClosed}
                disabled={adminUnavailable || inboundSaving}
                onChange={setInboundFailClosed}
                ariaLabel={t("rules.inboundFailClosedTitle")}
              />
            }
          />
        </div>

        {inboundModalError && (
          <div className="inline-hint danger selectable">
            {inboundModalError}
          </div>
        )}
      </Modal>

      {/* Delete Custom Inbound Confirmation Modal */}
      <Modal
        open={Boolean(deleteInboundTarget)}
        onClose={() => {
          if (!inboundDeleting) setDeleteInboundTarget(null);
        }}
        preventClose={inboundDeleting}
        cardClassName="is-compact"
        ariaLabel={t("rules.inboundDeleteTitle")}
        headerLead={
          <div className="row-icon tone-danger">
            <TrashIcon />
          </div>
        }
        title={t("rules.inboundDeleteTitle")}
        bodyClassName="modal-body"
        footer={
          <>
            <Button
              disabled={inboundDeleting}
              onClick={() => setDeleteInboundTarget(null)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              variant="danger"
              disabled={adminUnavailable || inboundDeleting}
              onClick={() => void handleConfirmDeleteInbound()}
            >
              {inboundDeleting
                ? t("rules.inboundDeleting")
                : t("rules.inboundDeleteConfirmBtn")}
            </Button>
          </>
        }
      >
        <p className="inbound-delete-desc">
          {t("rules.inboundDeleteDesc", {
            name: deleteInboundTarget?.name ?? "",
          })}
        </p>
      </Modal>

      <Modal
        open={wslConfigOpen}
        onClose={closeWslModal}
        preventClose={wslSaving}
        size="md"
        ariaLabel={t("rules.wslTitle")}
        headerLead={
          <div className="row-icon tone-accent">
            <CpuIcon />
          </div>
        }
        title={t("rules.wslTitle")}
        subtitle={t("rules.wslModalSubtitle")}
        bodyClassName="modal-body"
        footer={
          <>
            <Button disabled={wslSaving} onClick={closeWslModal}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="primary"
              disabled={adminActionDisabled(wslSaving)}
              uacLocked={adminUac && !wslSaving}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={handleSaveWslModal}
            >
              {wslSaving ? t("rules.wslSaving") : t("rules.wslSaveBtn")}
            </Button>
          </>
        }
      >
        <div className="form-toggles wsl-modal-toggles">
          <SettingRow
            icon={<ServerIcon />}
            iconTone={wslConfig.enabled ? "accent" : "info"}
            title={t("rules.wslPortTitle")}
            description={t("rules.wslPortDesc")}
            control={
              <input
                className="input is-sm mono wsl-port-input"
                type="text"
                inputMode="numeric"
                value={wslPortInput}
                disabled={adminUnavailable || wslSaving}
                title={adminReadOnlyTip}
                onChange={(e) => setWslPortInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleSaveWslModal();
                  }
                }}
                aria-label={t("rules.wslPortLabel")}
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
                size="sm"
                checked={wslConfig.bypass_lan}
                disabled={adminActionDisabled(wslSaving)}
                uacLocked={adminUac && !wslSaving}
                onUacElevate={onRelaunchAsAdmin}
                title={adminTip}
                onChange={(bypass_lan) => setWslDraft({ ...wslConfig, bypass_lan })}
                ariaLabel={t("rules.wslBypassLanTitle")}
              />
            }
          />
        </div>

        <div className="field">
          <div className="wsl-section-head">
            <label>{t("rules.wslAdaptersTitle")}</label>
            <Button
              size="sm"
              disabled={adminActionDisabled(wslRefreshing)}
              uacLocked={adminUac && !wslRefreshing}
              onUacElevate={onRelaunchAsAdmin}
              title={adminTip}
              onClick={() => void handleRefreshWsl()}
            >
              <RefreshIcon />
              <span>{t("rules.wslRefreshBtn")}</span>
            </Button>
          </div>
          {wslStatus?.adapters && wslStatus.adapters.length > 0 ? (
            <div className="wsl-badge-list">
              {wslStatus.adapters.map((adapter) => (
                <Badge key={`${adapter.if_idx}-${adapter.host_ip}`} tone="neutral" mono>
                  {adapter.name} · {adapter.host_ip} · {adapter.subnet_cidr}
                </Badge>
              ))}
            </div>
          ) : (
            <div className="setting-hint-muted">{t("rules.wslNoAdapters")}</div>
          )}
        </div>

        <div className="field">
          <label>{t("rules.wslEnvTitle")}</label>
          <div className="input-row">
            <input className="input mono" readOnly value={wslEnvSnippet} />
            <Button onClick={() => void handleCopyWslEnv()}>
              {wslCopied ? t("rules.wslCopied") : t("rules.wslCopyEnvBtn")}
            </Button>
          </div>
          <div className="setting-hint-muted">{t("rules.wslEnvHint")}</div>
          <div className="inline-hint wsl-modal-toggles">{t("rules.wslMirroredTip")}</div>
        </div>

        {wslModalError && (
          <div className="inline-hint danger selectable">{wslModalError}</div>
        )}
      </Modal>

      <Modal
        open={showProcessPicker}
        onClose={closeAppPicker}
        ariaLabel={t("rules.appPickerTitle")}
        title={t("rules.appPickerTitle")}
        subtitle={
          pickerTab === "installed"
            ? t("rules.appPickerSubtitleInstalled")
            : t("rules.procPickerSubtitle")
        }
        headerActions={
          <>
            <Button
              size="sm"
              disabled={
                pickerTab === "installed" ? installedAppsLoading : processPickerLoading
              }
              onClick={() =>
                void (pickerTab === "installed"
                  ? refreshInstalledApps()
                  : refreshProcessList())
              }
            >
              <RefreshIcon />
              <span>{t("rules.procPickerRefresh")}</span>
            </Button>
            <Button size="sm" onClick={closeAppPicker}>
              {t("common.close")}
            </Button>
          </>
        }
        footer={
          pickerMultiSelect ? (
            <>
              <div className="picker-footer-summary">
                <span>
                  {pickerDraftTargets.length > 0
                    ? t("rules.pickerSelectedCount", {
                        count: pickerDraftTargets.length,
                      })
                    : t("rules.pickerMultiHint")}
                </span>
                {pickerDraftTargets.length >= MAX_BATCH_RULES && (
                  <Badge tone="warn">
                    {t("rules.pickerMaxReachedTip", { max: MAX_BATCH_RULES })}
                  </Badge>
                )}
                {pickerDraftTargets.length > 0 && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setPickerDraftTargets([])}
                  >
                    {t("rules.pickerClearSelection")}
                  </Button>
                )}
              </div>
              <div className="modal-footer-actions">
                <Button onClick={closeAppPicker}>{t("common.cancel")}</Button>
                <Button
                  variant="primary"
                  disabled={pickerDraftTargets.length === 0}
                  onClick={handleConfirmMultiPick}
                >
                  {t("rules.pickerConfirmCount", {
                    count: pickerDraftTargets.length,
                  })}
                </Button>
              </div>
            </>
          ) : undefined
        }
      >
        <div className="modal-toolbar picker-toolbar">
          <SubTabBar<"installed" | "processes">
            compact
            value={pickerTab}
            onChange={handleSwitchPickerTab}
            ariaLabel={t("rules.appPickerTitle")}
            tabs={
              pickerForFilterOnly
                ? [{ value: "processes", label: t("rules.appPickerTabProcesses") }]
                : [
                    { value: "installed", label: t("rules.appPickerTabInstalled") },
                    { value: "processes", label: t("rules.appPickerTabProcesses") },
                  ]
            }
            extra={
              pickerTab === "installed" ? (
                <SegmentedControl<"all" | "msix" | "desktop">
                  size="xs"
                  tone="surface"
                  value={installedKindFilter}
                  onChange={setInstalledKindFilter}
                  options={[
                    {
                      value: "all",
                      label: t("rules.appPickerFilterAll", {
                        count: installedCounts.all,
                      }),
                    },
                    {
                      value: "msix",
                      label: t("rules.appPickerFilterMsix", {
                        count: installedCounts.msix,
                      }),
                    },
                    {
                      value: "desktop",
                      label: t("rules.appPickerFilterDesktop", {
                        count: installedCounts.desktop,
                      }),
                    },
                  ]}
                />
              ) : undefined
            }
          />

          <SearchInput
            className="modal-search-box"
            autoFocus
            value={pickerTab === "installed" ? installedSearch : processSearch}
            onChange={pickerTab === "installed" ? setInstalledSearch : setProcessSearch}
            placeholder={
              pickerTab === "installed"
                ? t("rules.appPickerSearch")
                : t("rules.procPickerSearch")
            }
          />

          {pickerTab === "installed" && hiddenMsixCount > 0 && (
            <label className="picker-hidden-toggle">
              <input
                type="checkbox"
                checked={showHiddenMsix}
                onChange={(e) => setShowHiddenMsix(e.target.checked)}
              />
              <span>
                {t("rules.appPickerShowHiddenToggle", { count: hiddenMsixCount })}
              </span>
            </label>
          )}
        </div>

        {pickerTab === "installed" ? (
          <>
            {installedAppsError && (
              <div className="inline-hint warn selectable" style={{ margin: "10px 18px 0" }}>
                {installedAppsError}
              </div>
            )}

            <div className="process-picker-list">
              {installedAppsLoading ? (
                <EmptyState description={t("rules.appPickerLoading")} />
              ) : filteredInstalledApps.length === 0 ? (
                <>
                  <EmptyState description={t("rules.appPickerEmpty")} />
                  {hiddenSearchMatchCount > 0 && (
                    <div className="picker-hidden-hint">
                      <span>
                        {t("rules.appPickerHiddenMatchHint", {
                          count: hiddenSearchMatchCount,
                        })}
                      </span>
                      <Button size="sm" onClick={() => setShowHiddenMsix(true)}>
                        {t("rules.appPickerShowHiddenBtn")}
                      </Button>
                    </div>
                  )}
                </>
              ) : (
                <>
                  {filteredInstalledApps.map((app) => {
                    const isMsix = app.kind === "msix" && Boolean(app.package_family_name);
                    const subtitle = isMsix
                      ? (app.package_family_name ?? "")
                      : (app.exe_path ?? "");
                    const aliasText = formatPickerAliases(app.aliases, installedSearch);
                    const isSharedExe = !isMsix && Boolean(aliasText);
                    const fullAliasTitle =
                      app.aliases && app.aliases.length > 0 ? app.aliases.join(" / ") : undefined;
                    const batchTarget = toBatchTargetFromInstalledApp(app);
                    const alreadyExists =
                      pickerMultiSelect &&
                      Boolean(batchTarget && existingRuleTargetKeySet.has(batchTarget.key));
                    const isSelected =
                      pickerMultiSelect &&
                      Boolean(
                        batchTarget &&
                          pickerDraftTargets.some((t) => t.key === batchTarget.key),
                      );
                    const maxReached =
                      pickerMultiSelect &&
                      !canAddMorePickerTargets(pickerDraftTargets.length, isSelected);
                    const itemDisabled = alreadyExists || maxReached;
                    return (
                      <button
                        key={app.id}
                        type="button"
                        disabled={itemDisabled}
                        aria-pressed={pickerMultiSelect ? isSelected : undefined}
                        title={
                          alreadyExists
                            ? t("rules.pickerAlreadyExistsTip")
                            : maxReached
                              ? t("rules.pickerMaxReachedTip", { max: MAX_BATCH_RULES })
                              : undefined
                        }
                        className={`process-picker-item${
                          isSelected ? " is-selected" : ""
                        }${alreadyExists ? " is-existing" : ""}${
                          itemDisabled ? " is-disabled" : ""
                        }`}
                        onClick={() => handleSelectInstalledApp(app)}
                      >
                        {pickerMultiSelect && (
                          <span
                            className={`process-picker-check${
                              isSelected ? " is-checked" : ""
                            }${alreadyExists ? " is-disabled" : ""}`}
                            aria-hidden="true"
                          >
                            {isSelected && <CheckIcon width={11} height={11} />}
                          </span>
                        )}
                        <RuleAppIcon
                          lazy
                          matchMode={isMsix ? "package_family" : "executable_path"}
                          pattern={subtitle}
                          iconTone={isMsix ? "accent" : "info"}
                          fallbackPackageFamily={app.package_family_name}
                        />
                        <div className="process-picker-main">
                          <div className="process-picker-head">
                            <span className="process-picker-name">{app.display_name}</span>
                            <Badge tone={isMsix ? "accent" : "neutral"}>
                              {isMsix ? "MSIX" : t("rules.appPickerDesktopBadge")}
                            </Badge>
                            {alreadyExists && (
                              <Badge tone="neutral">
                                {t("rules.pickerAlreadyExistsBadge")}
                              </Badge>
                            )}
                            {isSharedExe && (
                              <Badge tone="warn">
                                {t("rules.appPickerSharedExeBadge")}
                              </Badge>
                            )}
                            {app.is_hidden_entry && (
                              <Badge tone="neutral">
                                {t("rules.appPickerHiddenBadge")}
                              </Badge>
                            )}
                          </div>
                          <div className="process-picker-path mono" title={subtitle}>
                            {subtitle}
                          </div>
                          {aliasText && (
                            <div
                              className={`process-picker-aliases ${isSharedExe ? "is-shared-exe" : ""}`}
                              title={fullAliasTitle}
                            >
                              {isSharedExe
                                ? t("rules.appPickerSharedExeHint", { aliases: aliasText })
                                : t("rules.appPickerSharedPkgHint", { aliases: aliasText })}
                            </div>
                          )}
                        </div>
                      </button>
                    );
                  })}
                  {hiddenSearchMatchCount > 0 && (
                    <div className="picker-hidden-hint">
                      <span>
                        {t("rules.appPickerHiddenMatchHint", {
                          count: hiddenSearchMatchCount,
                        })}
                      </span>
                      <Button size="sm" onClick={() => setShowHiddenMsix(true)}>
                        {t("rules.appPickerShowHiddenBtn")}
                      </Button>
                    </div>
                  )}
                </>
              )}
            </div>
          </>
        ) : (
          <>
            {processPickerError && (
              <div className="inline-hint warn selectable" style={{ margin: "10px 18px 0" }}>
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
                  const instances = proc.instances ?? [];
                  const hasInstances = instances.length > 0;
                  const isExpanded = Boolean(expandedPickerExes[proc.exe_path]);
                  const rowAction = resolvePickerProcessAction(
                    pickerForFilterOnly,
                    instances.length,
                  );
                  const procBatchTarget = toBatchTargetFromProcess(proc);
                  const alreadyExists =
                    pickerMultiSelect &&
                    existingRuleTargetKeySet.has(procBatchTarget.key);
                  const isSelected =
                    pickerMultiSelect &&
                    pickerDraftTargets.some((t) => t.key === procBatchTarget.key);
                  const maxReached =
                    pickerMultiSelect &&
                    !canAddMorePickerTargets(pickerDraftTargets.length, isSelected);
                  const rowDisabled =
                    rowAction === "disabled_no_instances" || alreadyExists || maxReached;
                  return (
                    <div key={proc.exe_path} className="process-picker-group">
                      <div className="process-picker-row">
                        <button
                          type="button"
                          aria-pressed={pickerMultiSelect ? isSelected : undefined}
                          className={`process-picker-item${
                            isSelected ? " is-selected" : ""
                          }${alreadyExists ? " is-existing" : ""}${
                            rowDisabled ? " is-disabled" : ""
                          }`}
                          disabled={rowDisabled}
                          title={
                            alreadyExists
                              ? t("rules.pickerAlreadyExistsTip")
                              : maxReached
                                ? t("rules.pickerMaxReachedTip", { max: MAX_BATCH_RULES })
                                : rowAction === "disabled_no_instances"
                                  ? t("rules.procPickerNoInstancesHint")
                                  : undefined
                          }
                          onClick={() => {
                            if (rowDisabled) {
                              return;
                            }
                            if (rowAction === "toggle_instances") {
                              setExpandedPickerExes((prev) => ({
                                ...prev,
                                [proc.exe_path]: !prev[proc.exe_path],
                              }));
                            } else {
                              handleSelectProcess(proc);
                            }
                          }}
                        >
                          {pickerMultiSelect && (
                            <span
                              className={`process-picker-check${
                                isSelected ? " is-checked" : ""
                              }${alreadyExists ? " is-disabled" : ""}`}
                              aria-hidden="true"
                            >
                              {isSelected && <CheckIcon width={11} height={11} />}
                            </span>
                          )}
                          <RuleAppIcon
                            lazy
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
                              {alreadyExists && (
                                <Badge tone="neutral">
                                  {t("rules.pickerAlreadyExistsBadge")}
                                </Badge>
                              )}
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
                        {hasInstances && (
                          <button
                            type="button"
                            className="process-picker-expand-btn"
                            aria-expanded={isExpanded}
                            onClick={() =>
                              setExpandedPickerExes((prev) => ({
                                ...prev,
                                [proc.exe_path]: !prev[proc.exe_path],
                              }))
                            }
                          >
                            {isExpanded
                              ? t("rules.procPickerCollapseInstances")
                              : t("rules.procPickerExpandInstances", {
                                  count: instances.length,
                                })}
                          </button>
                        )}
                      </div>
                      {hasInstances && isExpanded && (
                        <div className="process-picker-instances">
                          {instances.map((inst) => (
                            <button
                              key={inst.pid}
                              type="button"
                              className="process-picker-instance-item"
                              onClick={() => handleSelectProcessInstance(proc, inst)}
                            >
                              <div className="process-picker-instance-head">
                                <Badge tone="neutral" mono>
                                  PID {inst.pid}
                                </Badge>
                                <Badge tone="accent">{t("rules.procPickerUseInstance")}</Badge>
                              </div>
                              <div className="process-picker-instance-cmd mono">
                                {inst.cmdline_preview ?? t("rules.procPickerNoCmdline")}
                              </div>
                              <div className="process-picker-instance-cwd mono">
                                {inst.cwd ?? t("rules.procPickerNoCwd")}
                              </div>
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </>
        )}
      </Modal>

      {customGroupModalOpen && (
        <CustomProxyGroupModal
          open={true}
          onClose={() => {
            setCustomGroupModalOpen(false);
            setCustomGroupModalEditing(null);
            setCustomGroupModalDraft(null);
          }}
          entryMode="quick"
          editingGroup={customGroupModalEditing}
          initialDraft={customGroupModalDraft}
          referenceInfo={
            customGroupModalEditing
              ? collectCustomProxyGroupReferenceInfo({
                  groupId: customGroupModalEditing.id,
                  groupName: customGroupModalEditing.name,
                  config: status?.config,
                  mihomoCustomRules: status?.mihomo?.config?.custom_rules,
                  backendRefs: status?.custom_proxy_group_refs,
                  excludeRuleId: editingRule ? ruleId : null,
                  excludeGroupId: customGroupModalEditing.id,
                })
              : null
          }
          allowDuplicateAsNew={true}
          status={status}
          serviceOffline={serviceOffline}
          mihomoProxiesSnap={mihomoProxiesSnap}
          mihomoProfiles={profiles}
          profileBindableNodes={profileBindableNodes}
          t={t}
          onSaved={async (savedGroup) => {
            onProxyMutated?.();
            await onRefreshStatus(true);
            if (status?.mihomo?.running) {
              await onRefreshMihomoProxies?.(true);
            }
            setRuleTargetSource("");
            setRuleMihomoTarget(savedGroup.name);
          }}
        />
      )}
    </>
  );
}
