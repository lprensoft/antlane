import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  DEFAULT_EXCLUDE_INFO_FILTER,
  MAX_CUSTOM_GROUP_MANUAL_MEMBERS,
  MAX_CUSTOM_GROUP_SOURCES,
  REGION_FILTER_PRESETS,
  applyBatchAdditionsWithLimit,
  buildCustomGroupMemberCatalog,
  buildSourcesPreviewCacheKey,
  collectCustomProxyGroupReservedNames,
  mergeIncludeFilterPreset,
  previewDynamicSources,
  resolveAuthoritativeBackendPreview,
  suggestCustomProxyGroupName,
} from "../customProxyGroupHelpers";
import {
  formatCrossProfileTargetDisplay,
  parseCrossProfileNodeMihomoName,
  parseCrossProfileProviderNodeMihomoName,
  parseCustomProxyMihomoName,
  type CustomProxyGroupConfig,
  type CustomProxyGroupSource,
  type CustomProxyGroupSourcesPreview,
  type CustomProxyGroupType,
  type EngineStatus,
  type LoadBalanceStrategy,
  type MihomoProfile,
  type MihomoProxiesSnapshot,
  type ProfileBindableNodesEntry,
} from "../types";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  LayersIcon,
  PlusIcon,
  XIcon,
} from "./Icons";
import {
  Badge,
  Button,
  CustomSelect,
  Modal,
  SegmentedControl,
} from "./ui";

export interface CustomProxyGroupModalDraft {
  name?: string;
  groupType?: CustomProxyGroupType;
  members?: string[];
}

export interface CustomProxyGroupModalProps {
  open: boolean;
  onClose: () => void;
  entryMode: "quick" | "full";
  editingGroup: CustomProxyGroupConfig | null;
  initialDraft?: CustomProxyGroupModalDraft | null;
  referenceInfo?: {
    totalCount: number;
    otherCount: number;
    otherPresetCount?: number;
  } | null;
  allowDuplicateAsNew?: boolean;
  status: EngineStatus | null;
  serviceOffline: boolean;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  mihomoProfiles: MihomoProfile[];
  profileBindableNodes: ProfileBindableNodesEntry[];
  t: (key: TranslationKey, vars?: Record<string, string | number>) => string;
  onSaved: (saved: CustomProxyGroupConfig) => void | Promise<void>;
}

const MODAL_FORM_ID = "custom-proxy-group-modal-form";

/**
 * Shared create/edit dialog for custom proxy groups, reused by both the Rules page
 * ("Multi-node" quick entry) and the Proxies page ("Custom Proxy Groups" management).
 */
export function CustomProxyGroupModal({
  open,
  onClose,
  entryMode,
  editingGroup,
  initialDraft,
  referenceInfo,
  allowDuplicateAsNew = false,
  status,
  serviceOffline,
  mihomoProxiesSnap,
  mihomoProfiles,
  profileBindableNodes,
  t,
  onSaved,
}: CustomProxyGroupModalProps) {
  const [groupId, setGroupId] = useState<string>(() => crypto.randomUUID());
  const [groupName, setGroupName] = useState("");
  const [groupType, setGroupType] = useState<CustomProxyGroupType>("fallback");
  const [groupMembers, setGroupMembers] = useState<string[]>([]);
  const [groupSources, setGroupSources] = useState<CustomProxyGroupSource[]>([]);
  const [memberSearch, setMemberSearch] = useState("");
  const [sourceFilterKey, setSourceFilterKey] = useState("all");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showSourcePicker, setShowSourcePicker] = useState(false);
  const [pendingSourceIds, setPendingSourceIds] = useState<string[]>([]);
  const [showSourcePreviewNodes, setShowSourcePreviewNodes] = useState(false);
  const [backendSourcesPreview, setBackendSourcesPreview] = useState<{
    key: string;
    data: CustomProxyGroupSourcesPreview;
  } | null>(null);
  const previewReqSeqRef = useRef(0);
  const [groupInterval, setGroupInterval] = useState("300");
  const [groupTolerance, setGroupTolerance] = useState("50");
  const [groupStrategy, setGroupStrategy] =
    useState<LoadBalanceStrategy>("consistent_hashing");
  const [savingGroup, setSavingGroup] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [duplicatingAsNew, setDuplicatingAsNew] = useState(false);
  const [stickyActivePinned, setStickyActivePinned] = useState(false);
  const nameInputRef = useRef<HTMLInputElement | null>(null);

  const proxies = status?.config.proxies ?? [];
  const customProxyGroups = status?.config.custom_proxy_groups ?? [];
  const activeProfileId = status?.mihomo?.active_profile_id ?? null;

  const isEditing = Boolean(editingGroup) && !duplicatingAsNew;
  const renameLocked = Boolean(
    isEditing && referenceInfo && referenceInfo.totalCount > 0,
  );
  const hasOtherReferences = Boolean(
    isEditing && referenceInfo && referenceInfo.otherCount > 0,
  );

  // Re-initialize form cleanly whenever modal opens or target editing group changes.
  useEffect(() => {
    if (!open) return;
    setFormError(null);
    setMemberSearch("");
    setSourceFilterKey("all");
    setShowSourcePicker(false);
    setPendingSourceIds([]);
    setShowSourcePreviewNodes(false);
    setBackendSourcesPreview(null);
    setDuplicatingAsNew(false);
    previewReqSeqRef.current += 1;

    const activePidLower = activeProfileId?.trim().toLowerCase() || null;
    const pinnedActivePrefix = activePidLower
      ? `antlane-xp-n-${activePidLower.replace(/-/g, "")}-`
      : null;
    const hasPinnedActive = (list: readonly string[]) =>
      Boolean(
        pinnedActivePrefix &&
          list.some((m) =>
            m.trim().toLowerCase().startsWith(pinnedActivePrefix),
          ),
      );

    if (editingGroup) {
      const normalizedSources: CustomProxyGroupSource[] = (
        editingGroup.sources ?? []
      ).map((s) => ({
        profile_id: s.profile_id ?? null,
        include_filter: s.include_filter ?? null,
        exclude_filter: s.exclude_filter ?? null,
        include_providers: s.include_providers ?? true,
      }));
      const iv = editingGroup.interval_secs ?? 300;
      const tol = editingGroup.tolerance_ms ?? 50;
      setGroupId(editingGroup.id);
      setGroupName(editingGroup.name);
      setGroupType(editingGroup.group_type);
      setGroupMembers([...editingGroup.members]);
      setStickyActivePinned(hasPinnedActive(editingGroup.members));
      setGroupSources(normalizedSources);
      setGroupInterval(String(iv));
      setGroupTolerance(String(tol));
      setGroupStrategy(editingGroup.strategy ?? "consistent_hashing");
      setShowAdvanced(
        entryMode === "full"
          ? normalizedSources.length > 0
          : normalizedSources.length > 0 || iv !== 300 || tol !== 50,
      );
    } else {
      const initialMembers = Array.from(
        new Set(
          (initialDraft?.members ?? []).filter((m) => m.trim().length > 0),
        ),
      ).slice(0, MAX_CUSTOM_GROUP_MANUAL_MEMBERS);
      setGroupId(crypto.randomUUID());
      setGroupName(initialDraft?.name ?? "");
      setGroupType(
        initialDraft?.groupType ?? (entryMode === "quick" ? "fallback" : "select"),
      );
      setGroupMembers(initialMembers);
      setStickyActivePinned(hasPinnedActive(initialMembers));
      if (initialMembers.length > 0) {
        const pinnedIds = new Set<string>();
        for (const m of initialMembers) {
          const xp = parseCrossProfileNodeMihomoName(m);
          if (xp) pinnedIds.add(xp.profileId.toLowerCase());
        }
        if (
          pinnedIds.size === 1 &&
          initialMembers.every((m) => Boolean(parseCrossProfileNodeMihomoName(m)))
        ) {
          const [onlyPid] = Array.from(pinnedIds);
          setSourceFilterKey(`profile:${onlyPid}`);
        }
      }
      setGroupSources([]);
      setGroupInterval("300");
      setGroupTolerance("50");
      setGroupStrategy("consistent_hashing");
      setShowAdvanced(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, editingGroup?.id, entryMode]);

  const loadBalanceStrategyDesc = useCallback(
    (strategy: LoadBalanceStrategy): string => {
      switch (strategy) {
        case "round_robin":
          return t("customGroups.strategyDescRoundRobin");
        case "sticky_sessions":
          return t("customGroups.strategyDescStickySessions");
        default:
          return t("customGroups.strategyDescConsistentHashing");
      }
    },
    [t],
  );

  const resolveMemberLabel = useCallback(
    (target: string): string => {
      const cid = parseCustomProxyMihomoName(target);
      if (cid) {
        const found = proxies.find(
          (item) => item.id.toLowerCase() === cid.toLowerCase(),
        );
        return found?.name ?? target;
      }
      if (
        parseCrossProfileNodeMihomoName(target) ||
        parseCrossProfileProviderNodeMihomoName(target)
      ) {
        return formatCrossProfileTargetDisplay(target, mihomoProfiles) ?? target;
      }
      return target;
    },
    [proxies, mihomoProfiles],
  );

  const reservedNames = useMemo(() => {
    if (!open) {
      return {
        customGroupNamesCi: new Set<string>(),
        subscriptionNamesCi: new Set<string>(),
        allTakenNamesCi: new Set<string>(),
      };
    }
    return collectCustomProxyGroupReservedNames({
      customProxyGroups,
      customGroupStatuses: status?.mihomo?.custom_proxy_group_statuses,
      excludeGroupId: isEditing ? groupId : null,
      mihomoProxiesSnap,
      activeProfileId,
      profileBindableNodes,
    });
  }, [
    open,
    customProxyGroups,
    status?.mihomo?.custom_proxy_group_statuses,
    isEditing,
    groupId,
    mihomoProxiesSnap,
    activeProfileId,
    profileBindableNodes,
  ]);

  const memberCatalog = useMemo(() => {
    if (!open) {
      return { items: [], filters: [] };
    }
    return buildCustomGroupMemberCatalog({
      proxies,
      customProxyGroups,
      excludeGroupId: isEditing ? groupId : null,
      excludeGroupName: isEditing ? editingGroup?.name ?? null : null,
      activeProfileId,
      activeProfileLabel: t("customGroups.sourceActiveProfile"),
      activePinnedTag: t("customGroups.sourcePinnedTag"),
      dedicatedGroupLabel: t("proxies.dialerProxySelfGroup"),
      groupsGroupLabel: t("proxies.dialerProxyCustomGroupsGroup"),
      allFilterLabel: t("customGroups.sourceFilterAll"),
      selectedMembers: groupMembers,
      keepActivePinnedEntries: stickyActivePinned,
      mihomoProxiesSnap,
      profileBindableNodes,
    });
  }, [
    open,
    proxies,
    customProxyGroups,
    isEditing,
    groupId,
    editingGroup?.name,
    activeProfileId,
    groupMembers,
    stickyActivePinned,
    mihomoProxiesSnap,
    profileBindableNodes,
    t,
  ]);

  const effectiveSourceFilterKey = useMemo(() => {
    if (
      sourceFilterKey === "all" ||
      memberCatalog.filters.some((f) => f.key === sourceFilterKey)
    ) {
      return sourceFilterKey;
    }
    return "all";
  }, [memberCatalog.filters, sourceFilterKey]);

  const filteredCatalogItems = useMemo(() => {
    const q = memberSearch.trim().toLowerCase();
    return memberCatalog.items.filter((item) => {
      if (
        effectiveSourceFilterKey !== "all" &&
        item.sourceKey !== effectiveSourceFilterKey
      ) {
        return false;
      }
      if (!q) return true;
      return (
        item.label.toLowerCase().includes(q) ||
        (item.sublabel?.toLowerCase().includes(q) ?? false) ||
        item.sourceLabel.toLowerCase().includes(q)
      );
    });
  }, [memberCatalog.items, effectiveSourceFilterKey, memberSearch]);

  const selectedMemberSet = useMemo(
    () => new Set(groupMembers),
    [groupMembers],
  );
  const atMemberLimit = groupMembers.length >= MAX_CUSTOM_GROUP_MANUAL_MEMBERS;

  const localSourcesPreview = useMemo(() => {
    if (!open || groupSources.length === 0) {
      return {
        perSource: [],
        totalUniqueDynamic: 0,
        rawDynamicMatchCount: 0,
        totalUniqueCombined: 0,
        totalProviderCount: 0,
        totalProviderPreviewCount: 0,
        combinedDisplayNodes: [],
        truncated: false,
        membersTruncated: false,
        providersTruncated: false,
        hasErrors: false,
      };
    }
    return previewDynamicSources({
      sources: groupSources,
      staticMembers: groupMembers,
      activeProfileId,
      activeProfileLabel: t("customGroups.sourceActiveProfile"),
      profileBindableNodes,
      mihomoProxiesSnap,
      profiles: mihomoProfiles,
    });
  }, [
    open,
    groupSources,
    groupMembers,
    activeProfileId,
    profileBindableNodes,
    mihomoProxiesSnap,
    mihomoProfiles,
    t,
  ]);

  const normalizedGroupSourcesKey = useMemo(
    () =>
      JSON.stringify(
        groupSources.map((s) => ({
          profile_id: s.profile_id || null,
          include_filter: s.include_filter?.trim() || null,
          exclude_filter: s.exclude_filter?.trim() || null,
          include_providers: s.include_providers ?? true,
        })),
      ),
    [groupSources],
  );

  const previewRequestKey = useMemo(
    () =>
      buildSourcesPreviewCacheKey({
        members: groupMembers,
        sources: groupSources,
        activeProfileId,
        activeProfileUpdatedAtMs:
          status?.mihomo?.active_profile_updated_at_ms ?? null,
        runtimeConfigGeneration:
          status?.mihomo?.runtime_config_generation ?? null,
        profileBindableNodes,
        activeBindableNodes: mihomoProxiesSnap?.bindable_nodes ?? [],
      }),
    [
      groupMembers,
      groupSources,
      activeProfileId,
      status?.mihomo?.active_profile_updated_at_ms,
      status?.mihomo?.runtime_config_generation,
      profileBindableNodes,
      mihomoProxiesSnap?.bindable_nodes,
    ],
  );

  useEffect(() => {
    previewReqSeqRef.current += 1;
    setBackendSourcesPreview(null);
    if (!open || groupSources.length === 0 || serviceOffline) {
      return;
    }
    const seq = previewReqSeqRef.current;
    const reqKey = previewRequestKey;
    const payloadSources: CustomProxyGroupSource[] = JSON.parse(
      normalizedGroupSourcesKey,
    );
    const membersSnapshot = [...groupMembers];
    const timer = window.setTimeout(() => {
      api
        .previewCustomProxyGroupSources(membersSnapshot, payloadSources)
        .then((res) => {
          if (previewReqSeqRef.current === seq) {
            setBackendSourcesPreview({ key: reqKey, data: res });
          }
        })
        .catch(() => {
          if (previewReqSeqRef.current === seq) {
            setBackendSourcesPreview(null);
          }
        });
    }, 200);
    return () => window.clearTimeout(timer);
  }, [
    open,
    groupSources.length,
    normalizedGroupSourcesKey,
    groupMembers,
    previewRequestKey,
    serviceOffline,
  ]);

  const activeBackendSourcesPreview = useMemo(
    () =>
      resolveAuthoritativeBackendPreview(
        backendSourcesPreview,
        previewRequestKey,
      ),
    [backendSourcesPreview, previewRequestKey],
  );

  const sourcesPreview = useMemo(() => {
    if (
      activeBackendSourcesPreview &&
      activeBackendSourcesPreview.per_source.length === groupSources.length
    ) {
      return {
        perSource: activeBackendSourcesPreview.per_source.map((entry, index) => ({
          index,
          profileId: entry.profile_id ?? null,
          sourceLabel: entry.source_label,
          matchedCount: entry.matched_count,
          matchedNodes: entry.matched_nodes,
          displayNodes: entry.matched_nodes,
          includeError: entry.include_error ?? null,
          excludeError: entry.exclude_error ?? null,
          missingProfile: entry.missing_profile,
          includeProviders: entry.include_providers ?? true,
          providerCount: entry.provider_count ?? 0,
          providerNames: entry.provider_names ?? [],
          providerPreviewMatchedCount: entry.provider_preview_matched_count ?? 0,
          providerPreviewNodes: entry.provider_preview_nodes ?? [],
          providerWarnings: entry.provider_warnings ?? [],
        })),
        totalUniqueDynamic: activeBackendSourcesPreview.total_dynamic_count,
        rawDynamicMatchCount:
          activeBackendSourcesPreview.raw_dynamic_match_count ??
          activeBackendSourcesPreview.total_dynamic_count,
        totalUniqueCombined: activeBackendSourcesPreview.total_combined_count,
        totalProviderCount: activeBackendSourcesPreview.total_provider_count ?? 0,
        totalProviderPreviewCount:
          activeBackendSourcesPreview.total_provider_preview_count ?? 0,
        combinedDisplayNodes: activeBackendSourcesPreview.all_dynamic_nodes,
        truncated: activeBackendSourcesPreview.truncated,
        membersTruncated:
          activeBackendSourcesPreview.members_truncated ??
          activeBackendSourcesPreview.truncated,
        providersTruncated:
          activeBackendSourcesPreview.providers_truncated ?? false,
        hasErrors: activeBackendSourcesPreview.has_errors,
      };
    }
    return localSourcesPreview;
  }, [activeBackendSourcesPreview, groupSources.length, localSourcesPreview]);

  const remainingSourceSlots = Math.max(
    0,
    MAX_CUSTOM_GROUP_SOURCES - groupSources.length,
  );
  const atSourceLimit = pendingSourceIds.length >= remainingSourceSlots;

  const availableSourceChoices = useMemo(() => {
    const existingKeys = new Set(
      groupSources.map((s) =>
        s.profile_id ? s.profile_id.toLowerCase() : "__active__",
      ),
    );
    const providerCountByProfileId = new Map<string, number>();
    for (const entry of profileBindableNodes) {
      providerCountByProfileId.set(
        entry.profile_id.toLowerCase(),
        entry.provider_count ?? 0,
      );
    }
    const choices: Array<{
      key: string;
      profileId: string | null;
      label: string;
      providerCount: number;
    }> = [];
    if (!existingKeys.has("__active__")) {
      const activeLower = activeProfileId?.toLowerCase();
      choices.push({
        key: "__active__",
        profileId: null,
        label: t("customGroups.sourceActiveProfile"),
        providerCount: activeLower
          ? (providerCountByProfileId.get(activeLower) ?? 0)
          : 0,
      });
    }
    for (const p of mihomoProfiles) {
      const k = p.id.toLowerCase();
      if (existingKeys.has(k)) continue;
      choices.push({
        key: p.id,
        profileId: p.id,
        label: p.name,
        providerCount: providerCountByProfileId.get(k) ?? 0,
      });
    }
    return choices;
  }, [groupSources, mihomoProfiles, profileBindableNodes, activeProfileId, t]);

  const handleToggleMember = (value: string, checked: boolean) => {
    setFormError(null);
    if (checked) {
      setGroupMembers((prev) => {
        if (prev.includes(value)) return prev;
        if (prev.length >= MAX_CUSTOM_GROUP_MANUAL_MEMBERS) return prev;
        return [...prev, value];
      });
    } else {
      setGroupMembers((prev) => prev.filter((item) => item !== value));
    }
  };

  const handleMoveGroupMember = (idx: number, delta: -1 | 1) => {
    setGroupMembers((prev) => {
      const target = idx + delta;
      if (target < 0 || target >= prev.length) return prev;
      const next = [...prev];
      const [moved] = next.splice(idx, 1);
      next.splice(target, 0, moved);
      return next;
    });
  };

  const handleApplyRegionPresetGlobal = (pattern: string) => {
    if (groupSources.length === 0) {
      setGroupSources([
        {
          profile_id: null,
          include_filter: pattern,
          exclude_filter: DEFAULT_EXCLUDE_INFO_FILTER,
          include_providers: true,
        },
      ]);
      return;
    }
    setGroupSources((prev) =>
      prev.map((src) => ({
        ...src,
        include_filter: mergeIncludeFilterPreset(
          src.include_filter ?? "",
          pattern,
        ),
      })),
    );
  };

  const buildValidatedPayload = (
    override?: { id: string; name: string },
  ): CustomProxyGroupConfig | null => {
    const trimmedName = (override?.name ?? groupName).trim();
    if (!trimmedName) {
      setFormError(t("customGroups.nameRequiredErr"));
      return null;
    }
    const lowerName = trimmedName.toLowerCase();
    const isUnchangedExistingName = Boolean(
      !override &&
        isEditing &&
        editingGroup &&
        lowerName === editingGroup.name.trim().toLowerCase(),
    );
    if (!isUnchangedExistingName || !renameLocked) {
      if (reservedNames.customGroupNamesCi.has(lowerName)) {
        setFormError(t("customGroups.duplicateNameErr", { name: trimmedName }));
        return null;
      }
      if (
        !isUnchangedExistingName &&
        reservedNames.subscriptionNamesCi.has(lowerName)
      ) {
        setFormError(
          t("customGroups.nameConflictSubscriptionErr", { name: trimmedName }),
        );
        return null;
      }
    }
    if (groupMembers.length === 0 && groupSources.length === 0) {
      setFormError(t("customGroups.sourcesRequiredErr"));
      return null;
    }
    if (groupSources.length > MAX_CUSTOM_GROUP_SOURCES) {
      setFormError(t("customGroups.sourcesLimitErr"));
      return null;
    }
    if (activeBackendSourcesPreview?.has_errors) {
      setFormError(t("customGroups.sourceRegexInvalidErr"));
      return null;
    }
    let intervalSecs: number | null = null;
    let toleranceMs: number | null = null;
    if (
      groupType === "fallback" ||
      groupType === "url_test" ||
      groupType === "load_balance"
    ) {
      const iv = Number(groupInterval.trim());
      if (!Number.isInteger(iv) || iv < 60 || iv > 3600) {
        setShowAdvanced(true);
        setFormError(t("customGroups.intervalRangeErr"));
        return null;
      }
      intervalSecs = iv;
    }
    if (groupType === "url_test") {
      const tol = Number(groupTolerance.trim());
      if (!Number.isInteger(tol) || tol < 0 || tol > 1000) {
        setShowAdvanced(true);
        setFormError(t("customGroups.toleranceRangeErr"));
        return null;
      }
      toleranceMs = tol;
    }
    const normalizedSources: CustomProxyGroupSource[] = groupSources.map(
      (s) => ({
        profile_id: s.profile_id || null,
        include_filter: s.include_filter?.trim() || null,
        exclude_filter: s.exclude_filter?.trim() || null,
        include_providers: s.include_providers ?? true,
      }),
    );
    return {
      id: override?.id ?? groupId,
      name: trimmedName,
      group_type: groupType,
      members: groupMembers,
      sources: normalizedSources,
      interval_secs: intervalSecs,
      tolerance_ms: toleranceMs,
      strategy: groupType === "load_balance" ? groupStrategy : null,
    };
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (savingGroup || serviceOffline) return;
    setFormError(null);
    const payload = buildValidatedPayload();
    if (!payload) return;
    setSavingGroup(true);
    try {
      await api.saveCustomProxyGroup(payload);
      await onSaved(payload);
      onClose();
    } catch (err) {
      setFormError(String(err));
    } finally {
      setSavingGroup(false);
    }
  };

  const handleDuplicateAsNew = () => {
    if (!editingGroup || savingGroup || serviceOffline) return;
    setFormError(null);
    const dupReserved = new Set(reservedNames.allTakenNamesCi);
    dupReserved.add(editingGroup.name.trim().toLowerCase());
    const suggestedName = suggestCustomProxyGroupName({
      baseName: editingGroup.name,
      fallbackName: t("rules.customGroupFallbackName"),
      suffix: "",
      existingGroups: customProxyGroups,
      reservedNames: dupReserved,
    });
    setGroupId(crypto.randomUUID());
    setGroupName(suggestedName);
    setDuplicatingAsNew(true);
    window.requestAnimationFrame(() => {
      nameInputRef.current?.focus();
      nameInputRef.current?.select();
    });
  };

  const parsedIntervalNum = Number(groupInterval.trim());
  const parsedToleranceNum = Number(groupTolerance.trim());
  const hasCustomTiming =
    (groupType !== "select" &&
      Number.isFinite(parsedIntervalNum) &&
      parsedIntervalNum !== 300) ||
    (groupType === "url_test" &&
      Number.isFinite(parsedToleranceNum) &&
      parsedToleranceNum !== 50);

  const modalTitle = isEditing
    ? t("customGroups.editTitle")
    : entryMode === "quick"
      ? t("customGroups.quickCreateTitle")
      : t("customGroups.createTitle");
  const modalSubtitle =
    !isEditing && entryMode === "quick"
      ? t("customGroups.quickCreateSubtitle")
      : undefined;

  if (!open) {
    return null;
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      preventClose={savingGroup}
      size="lg"
      cardClassName="custom-group-modal"
      bodyClassName="modal-body custom-group-modal-body"
      headerLead={
        <div className="row-icon tone-accent">
          <LayersIcon />
        </div>
      }
      title={modalTitle}
      subtitle={modalSubtitle}
      ariaLabel={modalTitle}
      headerActions={
        <Button
          size="sm"
          variant="ghost"
          iconOnly
          disabled={savingGroup}
          aria-label={t("customGroups.cancelBtn")}
          onClick={onClose}
        >
          <XIcon width={15} height={15} />
        </Button>
      }
      footer={
        <div className="modal-footer-split">
          <div>
            {isEditing && allowDuplicateAsNew && hasOtherReferences && (
              <Button
                disabled={savingGroup || serviceOffline}
                onClick={() => void handleDuplicateAsNew()}
              >
                {t("customGroups.duplicateAsNewBtn")}
              </Button>
            )}
          </div>
          <div className="modal-footer-actions">
            <Button disabled={savingGroup} onClick={onClose}>
              {t("customGroups.cancelBtn")}
            </Button>
            <Button
              type="submit"
              form={MODAL_FORM_ID}
              variant="primary"
              disabled={savingGroup || serviceOffline}
            >
              {entryMode === "quick" && !isEditing
                ? t("customGroups.createAndSelectBtn")
                : t("customGroups.saveBtn")}
            </Button>
          </div>
        </div>
      }
    >
      <form
        id={MODAL_FORM_ID}
        className="custom-group-modal-form"
        onSubmit={handleSubmit}
      >
        {duplicatingAsNew && editingGroup && (
          <div className="inline-hint">
            {t("customGroups.duplicateModeNotice", {
              name: editingGroup.name,
            })}
          </div>
        )}

        {hasOtherReferences && referenceInfo && (
          <div className="inline-hint warn">
            {(referenceInfo.otherPresetCount ?? 0) > 0
              ? t("customGroups.sharedEditNoticeWithPresets", {
                  count: referenceInfo.otherCount,
                  presets: referenceInfo.otherPresetCount ?? 0,
                })
              : t("customGroups.sharedEditNotice", {
                  count: referenceInfo.otherCount,
                })}
          </div>
        )}

        <div className="custom-group-form-grid">
          <div className="field">
            <label htmlFor="custom-group-name">
              {t("customGroups.nameLabel")}
            </label>
            <input
              ref={nameInputRef}
              id="custom-group-name"
              className="input"
              type="text"
              value={groupName}
              disabled={savingGroup || renameLocked}
              onChange={(e) => {
                setGroupName(e.target.value);
                setFormError(null);
              }}
              placeholder={t("customGroups.namePlaceholder")}
              maxLength={120}
            />
            {renameLocked && (
              <span className="inline-hint">
                {t("customGroups.referencedRenameLockedHint")}
              </span>
            )}
          </div>
          <div className="field">
            <label>{t("customGroups.typeLabel")}</label>
            <SegmentedControl<CustomProxyGroupType>
              className="custom-group-type-segmented"
              value={groupType}
              disabled={savingGroup}
              onChange={(next) => {
                setGroupType(next);
                setFormError(null);
              }}
              options={[
                { value: "select", label: t("customGroups.typeSelect") },
                { value: "fallback", label: t("customGroups.typeFallback") },
                { value: "url_test", label: t("customGroups.typeUrlTest") },
                {
                  value: "load_balance",
                  label: t("customGroups.typeLoadBalance"),
                },
              ]}
            />
          </div>
        </div>

        {groupType === "load_balance" && (
          <div className="field">
            <label>{t("customGroups.strategyLabel")}</label>
            <CustomSelect<LoadBalanceStrategy>
              fullWidth
              disabled={savingGroup}
              value={groupStrategy}
              onChange={setGroupStrategy}
              options={[
                {
                  value: "consistent_hashing",
                  label: t("customGroups.strategyConsistentHashing"),
                },
                {
                  value: "round_robin",
                  label: t("customGroups.strategyRoundRobin"),
                },
                {
                  value: "sticky_sessions",
                  label: t("customGroups.strategyStickySessions"),
                },
              ]}
            />
            <span className="inline-hint">
              {loadBalanceStrategyDesc(groupStrategy)}
            </span>
          </div>
        )}

        <div className="custom-group-picker-panel">
          <div className="custom-group-section-head">
            <div className="custom-group-section-title-group">
              <label>{t("customGroups.membersLabel")}</label>
              <span className="custom-group-section-quota">
                {groupMembers.length} / {MAX_CUSTOM_GROUP_MANUAL_MEMBERS}
              </span>
            </div>
            {groupMembers.length > 0 && (
              <button
                type="button"
                className="custom-group-inline-link-btn"
                disabled={savingGroup}
                onClick={() => setGroupMembers([])}
              >
                {t("customGroups.clearSelectedMembers")}
              </button>
            )}
          </div>

          <input
            className="input"
            type="text"
            disabled={savingGroup}
            value={memberSearch}
            onChange={(e) => setMemberSearch(e.target.value)}
            placeholder={t("customGroups.memberSearchPlaceholder")}
          />

          {memberCatalog.filters.length > 2 && (
            <div className="custom-group-source-filter-bar">
              {memberCatalog.filters.map((filter) => {
                const active = effectiveSourceFilterKey === filter.key;
                return (
                  <button
                    key={filter.key}
                    type="button"
                    className={`custom-group-source-filter-chip${active ? " is-active" : ""}`}
                    onClick={() => setSourceFilterKey(filter.key)}
                  >
                    <span>{filter.label}</span>
                    <span className="custom-group-source-filter-count">
                      {filter.count}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {filteredCatalogItems.length === 0 ? (
            <div className="custom-group-empty-members">
              {t("customGroups.memberSearchEmpty")}
            </div>
          ) : (
            <div className="custom-group-check-grid is-modal">
              {filteredCatalogItems.map((item) => {
                const checked = selectedMemberSet.has(item.value);
                const checkboxDisabled =
                  savingGroup || (!checked && atMemberLimit);
                const titleText = item.sublabel
                  ? `${item.sourceLabel} / ${item.label} (${item.sublabel})`
                  : `${item.sourceLabel} / ${item.label}`;
                return (
                  <label
                    key={item.value}
                    className={`custom-group-check-item${checked ? " is-checked" : ""}`}
                    title={titleText}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={checkboxDisabled}
                      onChange={(e) =>
                        handleToggleMember(item.value, e.target.checked)
                      }
                    />
                    <span className="custom-group-check-item-text">
                      <span className="custom-group-check-item-name">
                        {item.label}
                      </span>
                      {(item.sublabel ||
                        (effectiveSourceFilterKey === "all" && item.isPinned)) && (
                        <span className="custom-group-check-item-meta">
                          {effectiveSourceFilterKey === "all" && item.isPinned
                            ? [item.sourceLabel, item.sublabel]
                                .filter(Boolean)
                                .join(" · ")
                            : item.sublabel}
                        </span>
                      )}
                    </span>
                  </label>
                );
              })}
            </div>
          )}

          {atMemberLimit && (
            <span className="inline-hint warn">
              {t("customGroups.membersRemainingHint", {
                remaining: 0,
                max: MAX_CUSTOM_GROUP_MANUAL_MEMBERS,
              })}
            </span>
          )}

          {groupMembers.length > 0 ? (
            <div className="custom-group-selected-section">
              <div className="custom-group-section-head">
                <span className="custom-group-section-quota">
                  {t("customGroups.selectedMembersLabel", {
                    count: groupMembers.length,
                  })}
                </span>
              </div>
              <div className="custom-group-member-list is-scrollable">
                {groupMembers.map((member, idx) => (
                  <div key={member} className="custom-group-member-row">
                    <span className="custom-group-member-index">{idx + 1}</span>
                    <span
                      className="custom-group-member-label"
                      title={resolveMemberLabel(member)}
                    >
                      {resolveMemberLabel(member)}
                    </span>
                    <div className="custom-group-member-actions">
                      <button
                        type="button"
                        className="rule-icon-btn"
                        disabled={savingGroup || idx === 0}
                        title={t("customGroups.moveUp")}
                        aria-label={t("customGroups.moveUp")}
                        onClick={() => handleMoveGroupMember(idx, -1)}
                      >
                        <ArrowUpIcon width={14} height={14} />
                      </button>
                      <button
                        type="button"
                        className="rule-icon-btn"
                        disabled={savingGroup || idx === groupMembers.length - 1}
                        title={t("customGroups.moveDown")}
                        aria-label={t("customGroups.moveDown")}
                        onClick={() => handleMoveGroupMember(idx, 1)}
                      >
                        <ArrowDownIcon width={14} height={14} />
                      </button>
                      <button
                        type="button"
                        className="rule-icon-btn is-danger"
                        disabled={savingGroup}
                        title={t("customGroups.removeMember")}
                        aria-label={t("customGroups.removeMember")}
                        onClick={() =>
                          setGroupMembers((prev) =>
                            prev.filter((_, i) => i !== idx),
                          )
                        }
                      >
                        <XIcon width={14} height={14} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : groupSources.length === 0 ? (
            <div className="custom-group-empty-members">
              {t("customGroups.emptyMembers")}
            </div>
          ) : null}
        </div>

        <div className="rule-adv-net custom-group-adv-panel">
          <button
            type="button"
            className="rule-adv-net-toggle"
            aria-expanded={showAdvanced}
            onClick={() => setShowAdvanced((v) => !v)}
          >
            <span className="rule-adv-net-left">
              {showAdvanced ? (
                <ChevronDownIcon width={14} height={14} />
              ) : (
                <ChevronRightIcon width={14} height={14} />
              )}
              <span>{t("customGroups.advancedSectionTitle")}</span>
            </span>
            <span className="rule-adv-net-badges">
              {groupSources.length > 0 && (
                <Badge tone="info">
                  {t("customGroups.sourceCount", { count: groupSources.length })}
                </Badge>
              )}
              {hasCustomTiming && (
                <Badge tone="neutral">
                  {groupType === "url_test"
                    ? `${groupInterval}s / ${groupTolerance}ms`
                    : `${groupInterval}s`}
                </Badge>
              )}
            </span>
          </button>

          {showAdvanced && (
            <div className="rule-adv-net-body custom-group-adv-body">
              <div className="custom-group-sources-section">
                <div className="custom-group-section-head">
                  <div className="custom-group-section-title-group">
                    <label>{t("customGroups.sourcesLabel")}</label>
                    <span className="custom-group-section-quota">
                      {pendingSourceIds.length > 0
                        ? t("customGroups.sourcesRemainingHintWithPending", {
                            remaining: Math.max(
                              0,
                              remainingSourceSlots - pendingSourceIds.length,
                            ),
                            pending: pendingSourceIds.length,
                            max: MAX_CUSTOM_GROUP_SOURCES,
                          })
                        : t("customGroups.sourcesRemainingHint", {
                            remaining: remainingSourceSlots,
                            max: MAX_CUSTOM_GROUP_SOURCES,
                          })}
                    </span>
                  </div>
                  <div className="custom-group-section-actions">
                    <Button
                      size="sm"
                      disabled={
                        savingGroup ||
                        (remainingSourceSlots === 0 &&
                          pendingSourceIds.length === 0) ||
                        (availableSourceChoices.length === 0 &&
                          !showSourcePicker)
                      }
                      onClick={() => setShowSourcePicker((v) => !v)}
                    >
                      <PlusIcon width={13} height={13} />
                      <span>
                        {!showSourcePicker && pendingSourceIds.length > 0
                          ? t("customGroups.addSourceBtnWithCount", {
                              count: pendingSourceIds.length,
                            })
                          : t("customGroups.addSourceBtn")}
                      </span>
                    </Button>
                  </div>
                </div>
                <p className="custom-group-section-desc">
                  {t("customGroups.sourcesHint")}
                </p>

                <div className="custom-group-preset-bar">
                  <span className="custom-group-preset-label">
                    {t("customGroups.presetQuickLabel")}
                  </span>
                  {REGION_FILTER_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      className="custom-group-preset-chip"
                      disabled={savingGroup}
                      onClick={() =>
                        handleApplyRegionPresetGlobal(preset.pattern)
                      }
                    >
                      {t(preset.labelKey)}
                    </button>
                  ))}
                </div>

                {showSourcePicker && (
                  <div className="custom-group-source-picker">
                    {availableSourceChoices.length === 0 ? (
                      <span className="inline-hint">
                        {t("customGroups.sourceAllPicked")}
                      </span>
                    ) : (
                      <>
                        <div className="custom-group-check-grid">
                          {availableSourceChoices.map((choice) => {
                            const checked = pendingSourceIds.includes(
                              choice.key,
                            );
                            const checkboxDisabled = !checked && atSourceLimit;
                            return (
                              <label
                                key={choice.key}
                                className="custom-group-check-item"
                              >
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  disabled={checkboxDisabled}
                                  onChange={(e) => {
                                    setPendingSourceIds((prev) =>
                                      e.target.checked
                                        ? prev.length < remainingSourceSlots
                                          ? [...prev, choice.key]
                                          : prev
                                        : prev.filter((id) => id !== choice.key),
                                    );
                                  }}
                                />
                                <span title={choice.label}>
                                  {choice.label}
                                  {choice.providerCount > 0
                                    ? ` (${t("customGroups.sourcePickerProviderHint", {
                                        count: choice.providerCount,
                                      })})`
                                    : ""}
                                </span>
                              </label>
                            );
                          })}
                        </div>
                        <div className="custom-group-form-actions">
                          <Button
                            size="sm"
                            onClick={() => {
                              setPendingSourceIds([]);
                              setShowSourcePicker(false);
                            }}
                          >
                            {t("customGroups.cancelBtn")}
                          </Button>
                          <Button
                            size="sm"
                            variant="primary"
                            disabled={
                              pendingSourceIds.length === 0 ||
                              remainingSourceSlots === 0
                            }
                            onClick={() => {
                              const existingKeys = groupSources.map((s) =>
                                s.profile_id
                                  ? s.profile_id.toLowerCase()
                                  : "__active__",
                              );
                              const { added, overflow } =
                                applyBatchAdditionsWithLimit(
                                  existingKeys,
                                  pendingSourceIds,
                                  MAX_CUSTOM_GROUP_SOURCES,
                                );
                              if (added.length > 0) {
                                const toAdd: CustomProxyGroupSource[] =
                                  added.map((key) => ({
                                    profile_id:
                                      key === "__active__" ? null : key,
                                    include_filter: null,
                                    exclude_filter: DEFAULT_EXCLUDE_INFO_FILTER,
                                    include_providers: true,
                                  }));
                                setGroupSources((prev) => [...prev, ...toAdd]);
                              }
                              if (overflow.length > 0) {
                                setPendingSourceIds(overflow);
                                setFormError(
                                  t("customGroups.batchSourcesOverflowErr", {
                                    max: MAX_CUSTOM_GROUP_SOURCES,
                                    count: overflow.length,
                                  }),
                                );
                              } else {
                                setPendingSourceIds([]);
                                setShowSourcePicker(false);
                              }
                            }}
                          >
                            {t("customGroups.addSelectedSourcesBtn", {
                              count: pendingSourceIds.length,
                            })}
                          </Button>
                        </div>
                      </>
                    )}
                  </div>
                )}

                {groupSources.length > 0 && (
                  <div className="custom-group-source-list">
                    {groupSources.map((src, idx) => {
                      const prev = sourcesPreview.perSource[idx];
                      const srcStaticCount = prev?.matchedCount ?? 0;
                      const srcProvCount = prev?.providerCount ?? 0;
                      const badgeTone =
                        prev?.includeError || prev?.excludeError
                          ? "danger"
                          : prev?.missingProfile ||
                              (srcStaticCount === 0 && srcProvCount === 0)
                            ? "warn"
                            : "accent";
                      const badgeText = prev?.missingProfile
                        ? t("customGroups.sourceMissingProfile")
                        : srcProvCount > 0 && srcStaticCount > 0
                          ? t("customGroups.sourceStaticAndProviderCount", {
                              nodes: srcStaticCount,
                              providers: srcProvCount,
                            })
                          : srcProvCount > 0
                            ? t("customGroups.sourceProviderCount", {
                                count: srcProvCount,
                              })
                            : t("customGroups.sourceMatchedCount", {
                                count: srcStaticCount,
                              });
                      return (
                        <div
                          key={`${src.profile_id ?? "__active__"}-${idx}`}
                          className="custom-group-source-card"
                        >
                          <div className="custom-group-source-head">
                            <div className="custom-group-source-head-left">
                              <Badge tone="info">
                                {prev?.sourceLabel ??
                                  t("customGroups.sourceActiveProfile")}
                              </Badge>
                              <Badge tone={badgeTone}>{badgeText}</Badge>
                            </div>
                            <button
                              type="button"
                              className="rule-icon-btn is-danger"
                              title={t("customGroups.sourceRemoveBtn")}
                              aria-label={t("customGroups.sourceRemoveBtn")}
                              onClick={() =>
                                setGroupSources((p) =>
                                  p.filter((_, i) => i !== idx),
                                )
                              }
                            >
                              <XIcon width={14} height={14} />
                            </button>
                          </div>
                          <label className="custom-group-source-provider-toggle">
                            <input
                              type="checkbox"
                              checked={src.include_providers ?? true}
                              onChange={(e) =>
                                setGroupSources((p) =>
                                  p.map((item, i) =>
                                    i === idx
                                      ? {
                                          ...item,
                                          include_providers: e.target.checked,
                                        }
                                      : item,
                                  ),
                                )
                              }
                            />
                            <span>
                              {t("customGroups.sourceIncludeProviders")}
                            </span>
                          </label>
                          <div className="custom-group-form-grid">
                            <div className="field">
                              <label>
                                {t("customGroups.sourceIncludeLabel")}
                              </label>
                              <input
                                className="input mono"
                                type="text"
                                value={src.include_filter ?? ""}
                                maxLength={512}
                                placeholder={t(
                                  "customGroups.sourceIncludePlaceholder",
                                )}
                                onChange={(e) =>
                                  setGroupSources((p) =>
                                    p.map((item, i) =>
                                      i === idx
                                        ? {
                                            ...item,
                                            include_filter: e.target.value,
                                          }
                                        : item,
                                    ),
                                  )
                                }
                              />
                              {prev?.includeError && (
                                <span className="custom-group-source-error">
                                  {t("customGroups.sourceRegexErr", {
                                    error: prev.includeError,
                                  })}
                                </span>
                              )}
                            </div>
                            <div className="field">
                              <div className="custom-group-filter-label-row">
                                <label>
                                  {t("customGroups.sourceExcludeLabel")}
                                </label>
                                <button
                                  type="button"
                                  className="custom-group-inline-link-btn"
                                  onClick={() =>
                                    setGroupSources((p) =>
                                      p.map((item, i) =>
                                        i === idx
                                          ? {
                                              ...item,
                                              exclude_filter:
                                                DEFAULT_EXCLUDE_INFO_FILTER,
                                            }
                                          : item,
                                      ),
                                    )
                                  }
                                >
                                  {t("customGroups.sourceApplyExcludeDefault")}
                                </button>
                              </div>
                              <input
                                className="input mono"
                                type="text"
                                value={src.exclude_filter ?? ""}
                                maxLength={512}
                                placeholder={t(
                                  "customGroups.sourceExcludePlaceholder",
                                )}
                                onChange={(e) =>
                                  setGroupSources((p) =>
                                    p.map((item, i) =>
                                      i === idx
                                        ? {
                                            ...item,
                                            exclude_filter: e.target.value,
                                          }
                                        : item,
                                    ),
                                  )
                                }
                              />
                              {prev?.excludeError && (
                                <span className="custom-group-source-error">
                                  {t("customGroups.sourceRegexErr", {
                                    error: prev.excludeError,
                                  })}
                                </span>
                              )}
                            </div>
                          </div>
                          <div className="custom-group-preset-bar">
                            {REGION_FILTER_PRESETS.map((preset) => (
                              <button
                                key={preset.id}
                                type="button"
                                className="custom-group-preset-chip"
                                onClick={() =>
                                  setGroupSources((p) =>
                                    p.map((item, i) =>
                                      i === idx
                                        ? {
                                            ...item,
                                            include_filter:
                                              mergeIncludeFilterPreset(
                                                item.include_filter ?? "",
                                                preset.pattern,
                                              ),
                                          }
                                        : item,
                                    ),
                                  )
                                }
                              >
                                {t(preset.labelKey)}
                              </button>
                            ))}
                          </div>
                          {prev?.providerWarnings &&
                            prev.providerWarnings.length > 0 && (
                              <span className="custom-group-source-error">
                                {prev.providerWarnings.join("；")}
                              </span>
                            )}
                        </div>
                      );
                    })}

                    <div
                      className={`custom-group-preview-bar ${
                        sourcesPreview.hasErrors ||
                        (sourcesPreview.totalUniqueDynamic === 0 &&
                          sourcesPreview.totalProviderCount === 0) ||
                        sourcesPreview.truncated
                          ? "is-warn"
                          : ""
                      }`}
                    >
                      <div className="custom-group-preview-head">
                        <span>
                          {sourcesPreview.totalUniqueDynamic > 0
                            ? (() => {
                                const detail = sourcesPreview.perSource
                                  .map(
                                    (s) =>
                                      `${s.sourceLabel}: ${
                                        s.providerCount > 0 && s.matchedCount > 0
                                          ? t(
                                              "customGroups.sourceStaticAndProviderCount",
                                              {
                                                nodes: s.matchedCount,
                                                providers: s.providerCount,
                                              },
                                            )
                                          : s.providerCount > 0
                                            ? t("customGroups.sourceProviderCount", {
                                                count: s.providerCount,
                                              })
                                            : t("customGroups.sourceMatchedCount", {
                                                count: s.matchedCount,
                                              })
                                      }`,
                                  )
                                  .join("、");
                                return sourcesPreview.rawDynamicMatchCount >
                                  sourcesPreview.totalUniqueDynamic
                                  ? t("customGroups.sourcePreviewSummaryDedup", {
                                      raw: sourcesPreview.rawDynamicMatchCount,
                                      added: sourcesPreview.totalUniqueDynamic,
                                      detail,
                                    })
                                  : t("customGroups.sourcePreviewSummary", {
                                      total: sourcesPreview.totalUniqueDynamic,
                                      detail,
                                    });
                              })()
                            : sourcesPreview.rawDynamicMatchCount > 0
                              ? t("customGroups.sourcePreviewAllOverlap", {
                                  raw: sourcesPreview.rawDynamicMatchCount,
                                })
                              : sourcesPreview.totalProviderCount > 0
                                ? t("customGroups.sourcePreviewProvidersSummary", {
                                    count: sourcesPreview.totalProviderCount,
                                  })
                                : t("customGroups.sourcePreviewSummaryEmpty")}
                          {sourcesPreview.totalUniqueDynamic > 0 &&
                          sourcesPreview.totalProviderCount > 0
                            ? ` · ${t("customGroups.sourcePreviewProvidersSummary", {
                                count: sourcesPreview.totalProviderCount,
                              })}`
                            : ""}
                          {groupMembers.length > 0 &&
                          sourcesPreview.totalUniqueDynamic > 0
                            ? ` · ${t("customGroups.sourcePreviewCombined", {
                                count: sourcesPreview.totalUniqueCombined,
                              })}`
                            : ""}
                        </span>
                        {(sourcesPreview.combinedDisplayNodes.length > 0 ||
                          sourcesPreview.totalProviderPreviewCount > 0) && (
                          <button
                            type="button"
                            className="custom-group-inline-link-btn"
                            onClick={() =>
                              setShowSourcePreviewNodes((v) => !v)
                            }
                          >
                            {showSourcePreviewNodes
                              ? t("customGroups.sourcePreviewCollapse")
                              : t("customGroups.sourcePreviewToggle")}
                          </button>
                        )}
                      </div>
                      {sourcesPreview.membersTruncated && (
                        <span className="custom-group-source-error">
                          {t("customGroups.sourcePreviewTruncated")}
                        </span>
                      )}
                      {sourcesPreview.providersTruncated && (
                        <span className="custom-group-source-error">
                          {t("customGroups.sourcePreviewProvidersTruncated")}
                        </span>
                      )}
                      {showSourcePreviewNodes &&
                        (sourcesPreview.combinedDisplayNodes.length > 0 ||
                          sourcesPreview.totalProviderPreviewCount > 0) && (
                          <>
                            {sourcesPreview.combinedDisplayNodes.length > 0 && (
                              <div className="custom-group-preview-nodes">
                                {sourcesPreview.combinedDisplayNodes.map(
                                  (dn) => (
                                    <span
                                      key={dn}
                                      className="custom-group-preview-node-tag"
                                      title={dn}
                                    >
                                      {dn}
                                    </span>
                                  ),
                                )}
                              </div>
                            )}
                            {sourcesPreview.totalProviderPreviewCount > 0 && (
                              <div className="custom-group-preview-provider-section">
                                <span className="custom-group-preview-provider-heading">
                                  {t(
                                    "customGroups.sourcePreviewProviderNodesHeading",
                                    {
                                      count:
                                        sourcesPreview.totalProviderPreviewCount,
                                    },
                                  )}
                                </span>
                                <div className="custom-group-preview-nodes">
                                  {sourcesPreview.perSource
                                    .flatMap((s) => s.providerPreviewNodes)
                                    .map((pn, pIdx) => (
                                      <span
                                        key={`${pn}-${pIdx}`}
                                        className="custom-group-preview-node-tag"
                                        title={pn}
                                      >
                                        {pn}
                                      </span>
                                    ))}
                                </div>
                              </div>
                            )}
                          </>
                        )}
                    </div>
                  </div>
                )}
              </div>

              {(groupType === "fallback" ||
                groupType === "url_test" ||
                groupType === "load_balance") && (
                <div className="custom-group-form-grid">
                  <div className="field">
                    <label htmlFor="custom-group-interval">
                      {t("customGroups.intervalLabel")}
                    </label>
                    <input
                      id="custom-group-interval"
                      className="input mono"
                      type="number"
                      min={60}
                      max={3600}
                      value={groupInterval}
                      onChange={(e) => setGroupInterval(e.target.value)}
                    />
                    <span className="inline-hint">
                      {t("customGroups.intervalDesc")}
                    </span>
                  </div>
                  {groupType === "url_test" && (
                    <div className="field">
                      <label htmlFor="custom-group-tolerance">
                        {t("customGroups.toleranceLabel")}
                      </label>
                      <input
                        id="custom-group-tolerance"
                        className="input mono"
                        type="number"
                        min={0}
                        max={1000}
                        value={groupTolerance}
                        onChange={(e) => setGroupTolerance(e.target.value)}
                      />
                      <span className="inline-hint">
                        {t("customGroups.toleranceDesc")}
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {formError && <div className="inline-hint danger">{formError}</div>}
      </form>
    </Modal>
  );
}
