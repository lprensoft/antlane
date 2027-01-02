import {
  crossProfileNodeMihomoName,
  customProxyMihomoName,
  formatCrossProfileProviderDisplay,
  formatProxyProtocolLabel,
  isCrossProfileMihomoName,
  parseCustomProxyMihomoName,
  type CustomProxyGroupConfig,
  type CustomProxyGroupReferenceSummary,
  type CustomProxyGroupRuntimeStatus,
  type CustomProxyGroupSource,
  type CustomProxyGroupSourcesPreview,
  type CustomProxyGroupType,
  type EngineStatus,
  type MihomoProxiesSnapshot,
  type ProfileBindableNodesEntry,
  type ProxyServerConfig,
} from "./types";

export { formatCrossProfileProviderDisplay };

export const MAX_CUSTOM_GROUP_EXPANDED_MEMBERS = 256;
export const MAX_CUSTOM_GROUP_SOURCES = 16;
export const MAX_CUSTOM_GROUP_MANUAL_MEMBERS = 64;
export const MAX_CUSTOM_GROUP_PROVIDERS = 32;

export const DEFAULT_EXCLUDE_INFO_FILTER =
  "官网|套餐|流量|到期|重置|剩余|过期|有效|网址|订阅";

export interface RegionFilterPreset {
  id: string;
  labelKey:
    | "customGroups.presetHk"
    | "customGroups.presetTw"
    | "customGroups.presetJp"
    | "customGroups.presetSg"
    | "customGroups.presetUs"
    | "customGroups.presetUk"
    | "customGroups.presetDe"
    | "customGroups.presetKr"
    | "customGroups.presetResidential";
  pattern: string;
}

export const REGION_FILTER_PRESETS: RegionFilterPreset[] = [
  {
    id: "hk",
    labelKey: "customGroups.presetHk",
    pattern: "(?i)🇭🇰|香港|港|hong ?kong|(^|[^a-z])hkg?([^a-z]|$)",
  },
  {
    id: "tw",
    labelKey: "customGroups.presetTw",
    pattern: "(?i)🇹🇼|台|臺|taiwan|taipei|(^|[^a-z])tw([^a-z]|$)",
  },
  {
    id: "jp",
    labelKey: "customGroups.presetJp",
    pattern: "(?i)🇯🇵|日本|japan|tokyo|osaka|(^|[^a-z])jpn?([^a-z]|$)",
  },
  {
    id: "sg",
    labelKey: "customGroups.presetSg",
    pattern: "(?i)🇸🇬|新加坡|狮城|獅城|singapore|(^|[^a-z])sgp?([^a-z]|$)",
  },
  {
    id: "us",
    labelKey: "customGroups.presetUs",
    pattern:
      "(?i)🇺🇸|美国|美國|美西|美东|美東|united ?states|america|(^|[^a-z])usa?([^a-z]|$)",
  },
  {
    id: "uk",
    labelKey: "customGroups.presetUk",
    pattern:
      "(?i)🇬🇧|英国|英國|伦敦|倫敦|united ?kingdom|britain|london|(^|[^a-z])(uk|gb|gbr)([^a-z]|$)",
  },
  {
    id: "de",
    labelKey: "customGroups.presetDe",
    pattern:
      "(?i)🇩🇪|德国|德國|法兰克福|法蘭克福|germany|frankfurt|(^|[^a-z])(de|deu)([^a-z]|$)",
  },
  {
    id: "kr",
    labelKey: "customGroups.presetKr",
    pattern: "(?i)🇰🇷|韩国|韓國|首尔|首爾|korea|seoul|(^|[^a-z])(kr|kor)([^a-z]|$)",
  },
  {
    id: "residential",
    labelKey: "customGroups.presetResidential",
    pattern:
      "(?i)家宽|家寬|住宅|原生|双isp|雙isp|residential|home ?ip|(^|[^a-z])isp([^a-z]|$)",
  },
];

export interface CompiledPreviewRegex {
  regex: RegExp | null;
  error: string | null;
}

const LEADING_INLINE_FLAGS_RE = /^\(\?([imsU-]+)\)/;

/**
 * Compiles an RE2-compatible regex pattern for client-side live preview.
 * JS `new RegExp` rejects inline flags such as `(?i)`, so leading inline flags
 * are lifted into the RegExp constructor's flag argument.
 */
export function compilePreviewRegex(pattern: string): CompiledPreviewRegex {
  const trimmed = pattern.trim();
  if (!trimmed) {
    return { regex: null, error: null };
  }
  let body = trimmed;
  const flagSet = new Set<string>();
  const match = LEADING_INLINE_FLAGS_RE.exec(body);
  if (match) {
    const rawFlags = match[1];
    body = body.slice(match[0].length);
    let enabled = true;
    for (const ch of rawFlags) {
      if (ch === "-") {
        enabled = false;
        continue;
      }
      if (ch === "i" || ch === "m" || ch === "s") {
        if (enabled) flagSet.add(ch);
        else flagSet.delete(ch);
      }
    }
  }
  if (/\\[pP]\{/.test(body)) {
    flagSet.add("u");
    body = body.replace(
      /(\\[pP]\{)(Han|Hiragana|Katakana|Hangul|Latin|Cyrillic|Greek|Arabic|Hebrew|Thai)(\})/g,
      "$1Script=$2$3",
    );
  }
  const flags = Array.from(flagSet).join("");
  try {
    return { regex: new RegExp(body, flags), error: null };
  } catch (err) {
    return {
      regex: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function stripLeadingCaseInsensitiveFlag(pattern: string): string {
  return pattern.trim().replace(/^\(\?i\)/, "");
}

export function mergeIncludeFilterPreset(
  current: string,
  presetPattern: string,
): string {
  const curTrim = current.trim();
  const presetTrim = presetPattern.trim();
  if (!curTrim) return presetTrim;
  const presetBody = stripLeadingCaseInsensitiveFlag(presetTrim);
  const hasInlineI = /^\(\?i\)/.test(curTrim) || /^\(\?i\)/.test(presetTrim);
  const curBody = stripLeadingCaseInsensitiveFlag(curTrim);
  if (curBody.includes(presetBody)) {
    return curTrim;
  }
  const merged = `${curBody}|${presetBody}`;
  return hasInlineI ? `(?i)${merged}` : merged;
}

export interface SourcePreviewResult {
  index: number;
  profileId: string | null;
  sourceLabel: string;
  matchedCount: number;
  matchedNodes: string[];
  displayNodes: string[];
  includeError: string | null;
  excludeError: string | null;
  missingProfile: boolean;
  includeProviders: boolean;
  providerCount: number;
  providerNames: string[];
  providerPreviewMatchedCount: number;
  providerPreviewNodes: string[];
  providerWarnings: string[];
}

export interface DynamicSourcesPreview {
  perSource: SourcePreviewResult[];
  /** Count of effective newly added dynamic members (after dedup against manual members & 256 cap). */
  totalUniqueDynamic: number;
  /** Total unique dynamic matches before manual-member dedup & 256 cap. */
  rawDynamicMatchCount: number;
  totalUniqueCombined: number;
  totalProviderCount: number;
  totalProviderPreviewCount: number;
  /** Effective newly added dynamic members only (excludes manual members and truncated overflow). */
  combinedDisplayNodes: string[];
  truncated: boolean;
  membersTruncated: boolean;
  providersTruncated: boolean;
  hasErrors: boolean;
}

export interface PreviewDynamicSourcesParams {
  sources: CustomProxyGroupSource[];
  staticMembers: string[];
  activeProfileId?: string | null;
  activeProfileLabel: string;
  profileBindableNodes: ProfileBindableNodesEntry[];
  mihomoProxiesSnap?: MihomoProxiesSnapshot | null;
  profiles?: Array<{ id: string; name: string }>;
}

export function previewDynamicSources({
  sources,
  staticMembers,
  activeProfileId,
  activeProfileLabel,
  profileBindableNodes,
  mihomoProxiesSnap,
  profiles,
}: PreviewDynamicSourcesParams): DynamicSourcesPreview {
  const activeNodes: string[] = [];
  const seenActive = new Set<string>();
  if (mihomoProxiesSnap?.bindable_nodes?.length) {
    for (const n of mihomoProxiesSnap.bindable_nodes) {
      if (
        !n.trim() ||
        parseCustomProxyMihomoName(n) ||
        isCrossProfileMihomoName(n) ||
        seenActive.has(n)
      ) {
        continue;
      }
      seenActive.add(n);
      activeNodes.push(n);
    }
  } else if (activeProfileId) {
    const entry = profileBindableNodes.find(
      (e) => e.profile_id.toLowerCase() === activeProfileId.toLowerCase(),
    );
    for (const node of entry?.nodes ?? []) {
      if (
        !node.name.trim() ||
        parseCustomProxyMihomoName(node.name) ||
        isCrossProfileMihomoName(node.name) ||
        seenActive.has(node.name)
      ) {
        continue;
      }
      seenActive.add(node.name);
      activeNodes.push(node.name);
    }
  }

  const profileById = new Map<string, ProfileBindableNodesEntry>();
  for (const entry of profileBindableNodes) {
    profileById.set(entry.profile_id.toLowerCase(), entry);
  }
  const profileNameById = new Map<string, string>();
  for (const p of profiles ?? []) {
    profileNameById.set(p.id.toLowerCase(), p.name);
  }
  for (const entry of profileBindableNodes) {
    if (!profileNameById.has(entry.profile_id.toLowerCase())) {
      profileNameById.set(entry.profile_id.toLowerCase(), entry.profile_name);
    }
  }

  const seenCombined = new Set<string>(
    staticMembers.filter((m) => m.trim().length > 0),
  );
  const seenRawDynamic = new Set<string>();
  const effectiveDynamicNodes: string[] = [];
  let membersTruncated = false;
  let providersTruncated = false;
  let hasErrors = false;
  let totalProviderCount = 0;

  const perSource: SourcePreviewResult[] = sources.map((src, index) => {
    const pid = src.profile_id?.trim() || null;
    const includeProviders = src.include_providers ?? true;
    const includeCompiled = compilePreviewRegex(src.include_filter ?? "");
    const excludeCompiled = compilePreviewRegex(src.exclude_filter ?? "");
    if (includeCompiled.error || excludeCompiled.error) {
      hasErrors = true;
    }

    const sourceLabel = pid
      ? (profileNameById.get(pid.toLowerCase()) ?? pid)
      : activeProfileLabel;

    let candidates: string[] | null = null;
    let missingProfile = false;
    let providerCount = 0;
    if (!pid) {
      if (!activeProfileId && activeNodes.length === 0) {
        missingProfile = true;
      } else {
        candidates = activeNodes;
        if (includeProviders && activeProfileId) {
          const entry = profileById.get(activeProfileId.toLowerCase());
          providerCount = entry?.provider_count ?? 0;
        }
      }
    } else {
      const entry = profileById.get(pid.toLowerCase());
      if (!entry) {
        missingProfile = true;
      } else {
        candidates = entry.nodes.map((n) => n.name);
        if (includeProviders) {
          providerCount = entry.provider_count ?? 0;
        }
      }
    }
    if (!includeCompiled.error && !excludeCompiled.error && !missingProfile) {
      const remainingProviderSlots = Math.max(
        0,
        MAX_CUSTOM_GROUP_PROVIDERS - totalProviderCount,
      );
      if (providerCount > remainingProviderSlots) {
        providersTruncated = true;
        providerCount = remainingProviderSlots;
      }
      totalProviderCount += providerCount;
    }

    const matchedNodes: string[] = [];
    const displayNodes: string[] = [];

    if (
      !includeCompiled.error &&
      !excludeCompiled.error &&
      candidates !== null
    ) {
      for (const nodeName of candidates) {
        if (includeCompiled.regex && !includeCompiled.regex.test(nodeName)) {
          continue;
        }
        if (excludeCompiled.regex && excludeCompiled.regex.test(nodeName)) {
          continue;
        }
        matchedNodes.push(nodeName);
        const display = pid ? `${sourceLabel} / ${nodeName}` : nodeName;
        displayNodes.push(display);

        const encodedKey = pid
          ? (crossProfileNodeMihomoName(pid, nodeName) ?? `${pid}::${nodeName}`)
          : nodeName;
        seenRawDynamic.add(encodedKey);
        if (!seenCombined.has(encodedKey)) {
          if (seenCombined.size >= MAX_CUSTOM_GROUP_EXPANDED_MEMBERS) {
            membersTruncated = true;
          } else {
            seenCombined.add(encodedKey);
            effectiveDynamicNodes.push(display);
          }
        }
      }
    }

    return {
      index,
      profileId: pid,
      sourceLabel,
      matchedCount: matchedNodes.length,
      matchedNodes,
      displayNodes,
      includeError: includeCompiled.error,
      excludeError: excludeCompiled.error,
      missingProfile,
      includeProviders,
      providerCount,
      providerNames: [],
      providerPreviewMatchedCount: 0,
      providerPreviewNodes: [],
      providerWarnings: [],
    };
  });

  return {
    perSource,
    totalUniqueDynamic: effectiveDynamicNodes.length,
    rawDynamicMatchCount: seenRawDynamic.size,
    totalUniqueCombined: seenCombined.size,
    totalProviderCount,
    totalProviderPreviewCount: 0,
    combinedDisplayNodes: effectiveDynamicNodes,
    truncated: membersTruncated || providersTruncated,
    membersTruncated,
    providersTruncated,
    hasErrors,
  };
}

export interface SourcesPreviewCacheKeyParams {
  members: readonly string[];
  sources: readonly CustomProxyGroupSource[];
  activeProfileId?: string | null;
  activeProfileUpdatedAtMs?: number | null;
  runtimeConfigGeneration?: number | null;
  profileBindableNodes: readonly ProfileBindableNodesEntry[];
  activeBindableNodes: readonly string[];
}

export function buildSourcesPreviewCacheKey({
  members,
  sources,
  activeProfileId,
  activeProfileUpdatedAtMs,
  runtimeConfigGeneration,
  profileBindableNodes,
  activeBindableNodes,
}: SourcesPreviewCacheKeyParams): string {
  const normalizedSources = sources.map((s) => ({
    profile_id: s.profile_id?.trim() || null,
    include_filter: s.include_filter?.trim() || null,
    exclude_filter: s.exclude_filter?.trim() || null,
    include_providers: s.include_providers ?? true,
  }));
  const profilesSig = profileBindableNodes.map((e) => [
    e.profile_id,
    e.profile_name,
    e.provider_count ?? 0,
    e.nodes.map((n) => n.name),
  ]);
  return JSON.stringify({
    members,
    sources: normalizedSources,
    activeProfileId: activeProfileId ?? null,
    activeProfileUpdatedAtMs: activeProfileUpdatedAtMs ?? null,
    runtimeConfigGeneration: runtimeConfigGeneration ?? null,
    activeBindableNodes,
    profilesSig,
  });
}

export function resolveAuthoritativeBackendPreview(
  cached: { key: string; data: CustomProxyGroupSourcesPreview } | null,
  currentKey: string,
): CustomProxyGroupSourcesPreview | null {
  if (!cached || cached.key !== currentKey) {
    return null;
  }
  return cached.data;
}

export function applyBatchAdditionsWithLimit(
  existing: readonly string[],
  selected: readonly string[],
  maxLimit: number,
): { next: string[]; added: string[]; overflow: string[] } {
  const next = [...existing];
  const seen = new Set(existing);
  const added: string[] = [];
  const overflow: string[] = [];
  for (const item of selected) {
    if (seen.has(item)) continue;
    if (next.length >= maxLimit) {
      overflow.push(item);
      continue;
    }
    seen.add(item);
    next.push(item);
    added.push(item);
  }
  return { next, added, overflow };
}

export interface TargetSelectOption {
  value: string;
  label: string;
  group?: string;
}

export function formatCustomProxyGroupTypeFallback(
  groupType: CustomProxyGroupType,
): string {
  switch (groupType) {
    case "select":
      return "select";
    case "fallback":
      return "fallback";
    case "url_test":
      return "url-test";
    case "load_balance":
      return "load-balance";
  }
}

export function buildCustomProxyGroupOptions(
  customProxyGroups: CustomProxyGroupConfig[] | undefined,
  groupLabel: string,
  liveGroups?: Array<{ name: string; now?: string | null; group_type?: string }>,
): {
  options: TargetSelectOption[];
  nameSet: Set<string>;
} {
  const list = customProxyGroups ?? [];
  const nameSet = new Set<string>();
  const liveByName = new Map<string, { now?: string | null; group_type?: string }>();
  for (const lg of liveGroups ?? []) {
    liveByName.set(lg.name, lg);
  }
  const options: TargetSelectOption[] = [];
  for (const g of list) {
    const trimmed = g.name.trim();
    if (!trimmed || nameSet.has(trimmed)) continue;
    nameSet.add(trimmed);
    const live = liveByName.get(trimmed);
    const suffix = live?.now || formatCustomProxyGroupTypeFallback(g.group_type);
    options.push({
      value: trimmed,
      group: groupLabel,
      label: suffix ? `${trimmed} (${suffix})` : trimmed,
    });
  }
  return { options, nameSet };
}

export function isLiveLoadBalanceGroupType(
  groupType: string | null | undefined,
): boolean {
  return (groupType ?? "").trim().toLowerCase().replace(/[-_\s]/g, "") === "loadbalance";
}

export function buildActiveCustomGroupMap(
  customProxyGroups: readonly CustomProxyGroupConfig[] | undefined,
  statuses: readonly CustomProxyGroupRuntimeStatus[] | undefined,
): Map<string, CustomProxyGroupConfig> {
  const brokenIds = new Set<string>();
  for (const st of statuses ?? []) {
    if (st.state === "broken") {
      brokenIds.add(st.id.toLowerCase());
    }
  }
  const map = new Map<string, CustomProxyGroupConfig>();
  for (const g of customProxyGroups ?? []) {
    if (brokenIds.has(g.id.toLowerCase())) continue;
    map.set(g.name, g);
  }
  return map;
}

export function shouldShowLoadBalanceStrategyBadge(
  liveGroupType: string | null | undefined,
  customGroup: CustomProxyGroupConfig | undefined,
): boolean {
  return Boolean(
    customGroup &&
      customGroup.group_type === "load_balance" &&
      isLiveLoadBalanceGroupType(liveGroupType),
  );
}

const RESERVED_OUTBOUND_NAMES = new Set([
  "direct",
  "reject",
  "reject-drop",
  "pass",
  "compatible",
  "global",
]);

function truncateChars(value: string, maxLen: number): string {
  const chars = Array.from(value);
  if (chars.length <= maxLen) return value;
  return chars.slice(0, maxLen).join("").trim();
}

export interface CustomProxyGroupReservedNames {
  customGroupNamesCi: Set<string>;
  subscriptionNamesCi: Set<string>;
  allTakenNamesCi: Set<string>;
}

/**
 * Collects case-insensitive taken names across existing custom proxy groups,
 * live Mihomo proxy groups (including hidden groups) and nodes, and the active
 * subscription's cached bindable nodes (so collisions are caught even when the
 * built-in core is stopped).
 */
export function collectCustomProxyGroupReservedNames(params: {
  customProxyGroups: readonly CustomProxyGroupConfig[];
  customGroupStatuses?: readonly CustomProxyGroupRuntimeStatus[];
  excludeGroupId?: string | null;
  mihomoProxiesSnap?: MihomoProxiesSnapshot | null;
  activeProfileId?: string | null;
  profileBindableNodes?: readonly ProfileBindableNodesEntry[];
}): CustomProxyGroupReservedNames {
  const excludeLower = params.excludeGroupId?.trim().toLowerCase() || null;
  const customGroupNamesCi = new Set<string>();
  const subscriptionNamesCi = new Set<string>();
  const allTakenNamesCi = new Set<string>();

  const activeCustomGroupNames = new Set(
    Array.from(
      buildActiveCustomGroupMap(
        params.customProxyGroups,
        params.customGroupStatuses,
      ).keys(),
    ).map((n) => n.trim().toLowerCase()),
  );

  for (const g of params.customProxyGroups) {
    if (excludeLower && g.id.toLowerCase() === excludeLower) continue;
    const lower = g.name.trim().toLowerCase();
    if (!lower) continue;
    customGroupNamesCi.add(lower);
    allTakenNamesCi.add(lower);
  }

  for (const lg of params.mihomoProxiesSnap?.groups ?? []) {
    const lower = lg.name.trim().toLowerCase();
    if (!lower || activeCustomGroupNames.has(lower)) continue;
    subscriptionNamesCi.add(lower);
    allTakenNamesCi.add(lower);
  }

  for (const nodeName of Object.keys(params.mihomoProxiesSnap?.nodes ?? {})) {
    const trimmed = nodeName.trim();
    if (
      !trimmed ||
      parseCustomProxyMihomoName(trimmed) ||
      isCrossProfileMihomoName(trimmed)
    ) {
      continue;
    }
    const lower = trimmed.toLowerCase();
    if (activeCustomGroupNames.has(lower)) continue;
    // Skip subscription groups mirrored inside snapshot.nodes when already active custom groups
    subscriptionNamesCi.add(lower);
    allTakenNamesCi.add(lower);
  }

  for (const bn of params.mihomoProxiesSnap?.bindable_nodes ?? []) {
    const trimmed = bn.trim();
    if (
      !trimmed ||
      parseCustomProxyMihomoName(trimmed) ||
      isCrossProfileMihomoName(trimmed)
    ) {
      continue;
    }
    const lower = trimmed.toLowerCase();
    subscriptionNamesCi.add(lower);
    allTakenNamesCi.add(lower);
  }

  const activeProfileLower = params.activeProfileId?.trim().toLowerCase() || null;
  if (activeProfileLower && params.profileBindableNodes) {
    const activeEntry = params.profileBindableNodes.find(
      (e) => e.profile_id.toLowerCase() === activeProfileLower,
    );
    for (const node of activeEntry?.nodes ?? []) {
      const trimmed = node.name.trim();
      if (
        !trimmed ||
        parseCustomProxyMihomoName(trimmed) ||
        isCrossProfileMihomoName(trimmed)
      ) {
        continue;
      }
      const lower = trimmed.toLowerCase();
      subscriptionNamesCi.add(lower);
      allTakenNamesCi.add(lower);
    }
  }

  return { customGroupNamesCi, subscriptionNamesCi, allTakenNamesCi };
}

/**
 * Generates a valid, non-colliding custom proxy group name from an optional base name
 * (e.g. an app rule display name), rejecting reserved outbound names/prefixes and
 * appending a numeric suffix when a case-insensitive collision already exists against
 * custom groups or any provided subscription node/group reserved names.
 */
export function suggestCustomProxyGroupName(params: {
  baseName?: string;
  fallbackName: string;
  suffix: string;
  existingGroups: readonly Pick<CustomProxyGroupConfig, "name">[];
  reservedNames?: Iterable<string>;
  maxLen?: number;
}): string {
  const maxLen = params.maxLen ?? 120;
  const taken = new Set(
    params.existingGroups.map((g) => g.name.trim().toLowerCase()).filter(Boolean),
  );
  if (params.reservedNames) {
    for (const name of params.reservedNames) {
      const lower = name.trim().toLowerCase();
      if (lower) taken.add(lower);
    }
  }
  const sanitize = (raw: string): string =>
    raw
      .replace(/[\x00-\x1f\x7f-\x9f]/g, " ")
      .replace(/[,，]/g, " ")
      .replace(/\s+/g, " ")
      .trim();

  const isReserved = (name: string): boolean => {
    const lower = name.toLowerCase();
    return (
      !lower ||
      RESERVED_OUTBOUND_NAMES.has(lower) ||
      lower.startsWith("antlane-")
    );
  };

  const cleanFallback = (() => {
    const f = sanitize(params.fallbackName);
    return isReserved(f) ? "Multi-node group" : truncateChars(f, maxLen);
  })();
  const cleanSuffix = params.suffix
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    .replace(/[,，]/g, " ")
    .replace(/\s+/g, " ")
    .trimEnd();
  const rawBase = params.baseName ? sanitize(params.baseName) : "";
  const validBase = rawBase && !isReserved(rawBase) ? rawBase : "";

  let initial: string;
  if (validBase) {
    const suffixChars = Array.from(cleanSuffix).length;
    const baseBudget = Math.max(1, maxLen - suffixChars);
    const trimmedBase = truncateChars(validBase, baseBudget);
    initial = `${trimmedBase}${cleanSuffix}`.trim();
    if (isReserved(initial)) {
      initial = cleanFallback;
    }
  } else {
    initial = cleanFallback;
  }

  const baseCandidate = truncateChars(initial, maxLen);
  if (!taken.has(baseCandidate.toLowerCase())) {
    return baseCandidate;
  }

  for (let i = 2; i < 10000; i += 1) {
    const numSuffix = ` ${i}`;
    const budget = Math.max(1, maxLen - numSuffix.length);
    const candidate = `${truncateChars(baseCandidate, budget)}${numSuffix}`;
    if (!taken.has(candidate.toLowerCase())) {
      return candidate;
    }
  }
  return baseCandidate;
}

/**
 * Returns whether an existing rule target can be safely pre-seeded as a member
 * when opening the multi-node group picker from a rule.
 */
export function canSeedRuleTargetAsGroupMember(
  target: string | null | undefined,
  customGroupNames?: ReadonlySet<string>,
): boolean {
  const trimmed = target?.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (RESERVED_OUTBOUND_NAMES.has(lower)) return false;
  if (customGroupNames) {
    for (const name of customGroupNames) {
      if (name.trim().toLowerCase() === lower) {
        return false;
      }
    }
  }
  return true;
}

function extractCustomRuleTargetBestEffort(rule: string): string | null {
  const parts = rule
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length < 2) return null;
  let idx = parts.length - 1;
  while (idx > 0) {
    const lower = parts[idx].toLowerCase();
    if (lower === "no-resolve" || lower === "src") {
      idx -= 1;
      continue;
    }
    break;
  }
  if (idx < 1) return null;
  return parts[idx];
}

export interface CustomProxyGroupReferenceInfo {
  totalCount: number;
  otherCount: number;
  otherPresetCount: number;
  referencedByCurrentRule: boolean;
}

/**
 * Resolves references to a custom proxy group across all presets and config
 * surfaces. When authoritative `backendRefs` are provided by `EngineStatus`,
 * they are used directly (including inactive presets and enabled-only listeners);
 * otherwise falls back to inspecting the local active config snapshot.
 */
export function collectCustomProxyGroupReferenceInfo(params: {
  groupId?: string | null;
  groupName: string;
  config?: Partial<EngineStatus["config"]> | null;
  mihomoCustomRules?: readonly string[] | null;
  backendRefs?: Record<string, CustomProxyGroupReferenceSummary> | null;
  excludeRuleId?: string | null;
  excludeGroupId?: string | null;
}): CustomProxyGroupReferenceInfo {
  const excludeRuleLower = params.excludeRuleId?.trim().toLowerCase() || null;
  const targetGroupIdLower =
    (params.groupId ?? params.excludeGroupId)?.trim().toLowerCase() || null;

  if (params.backendRefs && targetGroupIdLower) {
    const matchedKey = Object.keys(params.backendRefs).find(
      (k) => k.toLowerCase() === targetGroupIdLower,
    );
    if (matchedKey) {
      const summary = params.backendRefs[matchedKey];
      let currentRuleRefs = 0;
      if (excludeRuleLower && summary.active_rule_ref_counts) {
        const ruleKey = Object.keys(summary.active_rule_ref_counts).find(
          (k) => k.toLowerCase() === excludeRuleLower,
        );
        if (ruleKey) {
          currentRuleRefs = summary.active_rule_ref_counts[ruleKey] ?? 0;
        }
      }
      const totalCount = summary.total_count ?? 0;
      const otherPresetCount = summary.other_preset_count ?? 0;
      return {
        totalCount,
        otherCount: Math.max(0, totalCount - currentRuleRefs),
        otherPresetCount,
        referencedByCurrentRule: currentRuleRefs > 0,
      };
    }
  }

  const lower = params.groupName.trim().toLowerCase();
  if (!lower) {
    return {
      totalCount: 0,
      otherCount: 0,
      otherPresetCount: 0,
      referencedByCurrentRule: false,
    };
  }
  const matches = (value: string | null | undefined): boolean =>
    Boolean(value && value.trim().toLowerCase() === lower);

  const excludeGroupLower = params.excludeGroupId?.trim().toLowerCase() || null;

  let totalCount = 0;
  let otherCount = 0;
  let referencedByCurrentRule = false;

  const cfg = params.config;
  if (cfg) {
    if (
      cfg.default_app_policy?.type === "proxy" &&
      matches(cfg.default_app_policy.mihomo_target)
    ) {
      totalCount += 1;
      otherCount += 1;
    }

    for (const rule of cfg.rules ?? []) {
      const isCurrentRule =
        excludeRuleLower !== null && rule.id.toLowerCase() === excludeRuleLower;
      let ruleRefCount = 0;
      if (matches(rule.mihomo_target)) {
        ruleRefCount += 1;
      }
      for (const lane of rule.split_lanes ?? []) {
        if (lane.target.type === "proxy" && matches(lane.target.mihomo_target)) {
          ruleRefCount += 1;
        }
      }
      if (
        rule.exit_guard?.action?.type === "failover" &&
        matches(rule.exit_guard.action.fallback_target)
      ) {
        ruleRefCount += 1;
      }
      if (ruleRefCount > 0) {
        totalCount += ruleRefCount;
        if (isCurrentRule) {
          referencedByCurrentRule = true;
        } else {
          otherCount += ruleRefCount;
        }
      }
    }

    for (const proxy of cfg.proxies ?? []) {
      if (matches(proxy.dialer_proxy)) {
        totalCount += 1;
        otherCount += 1;
      }
    }

    for (const g of cfg.custom_proxy_groups ?? []) {
      if (excludeGroupLower !== null && g.id.toLowerCase() === excludeGroupLower) {
        continue;
      }
      if (g.members.some((m) => matches(m))) {
        totalCount += 1;
        otherCount += 1;
      }
    }

    for (const listener of cfg.custom_listeners ?? []) {
      if (listener.enabled && matches(listener.target_override)) {
        totalCount += 1;
        otherCount += 1;
      }
    }

    if (matches(cfg.wsl_proxy?.target_override)) {
      totalCount += 1;
      otherCount += 1;
    }

    if (matches(cfg.system_updater?.target_override)) {
      totalCount += 1;
      otherCount += 1;
    }
  }

  for (const rawRule of params.mihomoCustomRules ?? []) {
    const target = extractCustomRuleTargetBestEffort(rawRule);
    if (matches(target)) {
      totalCount += 1;
      otherCount += 1;
    }
  }

  return {
    totalCount,
    otherCount,
    otherPresetCount: 0,
    referencedByCurrentRule,
  };
}

export interface CustomGroupMemberCatalogItem {
  value: string;
  label: string;
  sublabel?: string;
  sourceKey: string;
  sourceLabel: string;
  isPinned?: boolean;
  delayMs?: number | null;
}

export interface CustomGroupSourceFilter {
  key: string;
  label: string;
  count: number;
}

export interface CustomGroupMemberCatalog {
  items: CustomGroupMemberCatalogItem[];
  filters: CustomGroupSourceFilter[];
}

export interface BuildCustomGroupMemberCatalogParams {
  proxies: readonly ProxyServerConfig[];
  customProxyGroups: readonly CustomProxyGroupConfig[];
  excludeGroupId?: string | null;
  excludeGroupName?: string | null;
  activeProfileId?: string | null;
  activeProfileLabel: string;
  activePinnedTag?: string;
  dedicatedGroupLabel: string;
  groupsGroupLabel: string;
  allFilterLabel: string;
  selectedMembers?: readonly string[];
  keepActivePinnedEntries?: boolean;
  mihomoProxiesSnap?: MihomoProxiesSnapshot | null;
  profileBindableNodes: readonly ProfileBindableNodesEntry[];
}

/**
 * Builds a deduplicated, cross-subscription member catalog and non-empty source
 * filter list for the shared custom proxy group multi-node picker modal.
 * Preserves explicit pinned entries (`antlane-xp-n-<activeProfileId>-*`) alongside
 * follow-active raw node names whenever multiple profiles exist or any pinned
 * member from the active profile is already selected.
 */
export function buildCustomGroupMemberCatalog({
  proxies,
  customProxyGroups,
  excludeGroupId,
  excludeGroupName,
  activeProfileId,
  activeProfileLabel,
  activePinnedTag,
  dedicatedGroupLabel,
  groupsGroupLabel,
  allFilterLabel,
  selectedMembers,
  keepActivePinnedEntries,
  mihomoProxiesSnap,
  profileBindableNodes,
}: BuildCustomGroupMemberCatalogParams): CustomGroupMemberCatalog {
  const items: CustomGroupMemberCatalogItem[] = [];
  const seenValues = new Set<string>();
  const filterMeta = new Map<string, { label: string; count: number }>();

  const pushItem = (item: CustomGroupMemberCatalogItem) => {
    if (!item.value || seenValues.has(item.value)) return;
    seenValues.add(item.value);
    items.push(item);
    const existing = filterMeta.get(item.sourceKey);
    if (existing) {
      existing.count += 1;
    } else {
      filterMeta.set(item.sourceKey, { label: item.sourceLabel, count: 1 });
    }
  };

  const activeProfileLower = activeProfileId?.trim().toLowerCase() || null;
  const excludeIdLower = excludeGroupId?.trim().toLowerCase() || null;
  const excludeNameLower = excludeGroupName?.trim().toLowerCase() || null;
  const customGroupNames = new Set(customProxyGroups.map((g) => g.name));

  const pinnedActivePrefix = activeProfileLower
    ? `antlane-xp-n-${activeProfileLower.replace(/-/g, "")}-`
    : null;
  const hasSelectedPinnedActive = Boolean(
    pinnedActivePrefix &&
      selectedMembers?.some((m) =>
        m.trim().toLowerCase().startsWith(pinnedActivePrefix),
      ),
  );
  const includeActivePinnedEntries = Boolean(
    profileBindableNodes.length >= 2 ||
      hasSelectedPinnedActive ||
      keepActivePinnedEntries,
  );

  // 1. Active profile bindable nodes (follow current active subscription)
  const liveBindable = (mihomoProxiesSnap?.bindable_nodes ?? []).filter(
    (n) => !parseCustomProxyMihomoName(n) && !isCrossProfileMihomoName(n),
  );
  if (liveBindable.length > 0) {
    for (const nodeName of liveBindable) {
      const node = mihomoProxiesSnap?.nodes[nodeName];
      const delayMs =
        typeof node?.delay_ms === "number" && node.delay_ms > 0
          ? node.delay_ms
          : null;
      const parts: string[] = [];
      if (node?.proxy_type) parts.push(node.proxy_type);
      if (delayMs !== null) parts.push(`${delayMs}ms`);
      pushItem({
        value: nodeName,
        label: nodeName,
        sublabel: parts.length > 0 ? parts.join(" · ") : undefined,
        sourceKey: "active",
        sourceLabel: activeProfileLabel,
        isPinned: false,
        delayMs,
      });
    }
  } else if (activeProfileLower) {
    const activeEntry = profileBindableNodes.find(
      (e) => e.profile_id.toLowerCase() === activeProfileLower,
    );
    for (const node of activeEntry?.nodes ?? []) {
      if (
        !node.name.trim() ||
        parseCustomProxyMihomoName(node.name) ||
        isCrossProfileMihomoName(node.name)
      ) {
        continue;
      }
      pushItem({
        value: node.name,
        label: node.name,
        sublabel: node.proxy_type || undefined,
        sourceKey: "active",
        sourceLabel: activeProfileLabel,
        isPinned: false,
      });
    }
  }

  // 2. Explicit pinned subscription profile entries (including active profile when multi-profile or selected)
  for (const entry of profileBindableNodes) {
    const isActiveProfile = Boolean(
      activeProfileLower &&
        entry.profile_id.toLowerCase() === activeProfileLower,
    );
    if (isActiveProfile && !includeActivePinnedEntries) {
      continue;
    }
    const sourceKey = `profile:${entry.profile_id.toLowerCase()}`;
    const sourceLabel =
      isActiveProfile && activePinnedTag
        ? `${entry.profile_name} · ${activePinnedTag}`
        : entry.profile_name;
    for (const node of entry.nodes) {
      const xpName = crossProfileNodeMihomoName(entry.profile_id, node.name);
      if (!xpName) continue;
      const liveNode = isActiveProfile
        ? mihomoProxiesSnap?.nodes[node.name]
        : undefined;
      const delayMs =
        typeof liveNode?.delay_ms === "number" && liveNode.delay_ms > 0
          ? liveNode.delay_ms
          : null;
      const parts: string[] = [];
      if (node.proxy_type) parts.push(node.proxy_type);
      if (delayMs !== null) parts.push(`${delayMs}ms`);
      pushItem({
        value: xpName,
        label: node.name,
        sublabel: parts.length > 0 ? parts.join(" · ") : undefined,
        sourceKey,
        sourceLabel,
        isPinned: true,
        delayMs,
      });
    }
  }

  // 3. Dedicated custom proxies
  for (const p of proxies) {
    const val = customProxyMihomoName(p.id);
    pushItem({
      value: val,
      label: p.name,
      sublabel: `${formatProxyProtocolLabel(p)} ${p.host}:${p.port}`,
      sourceKey: "dedicated",
      sourceLabel: dedicatedGroupLabel,
      isPinned: false,
    });
  }

  // 4. Other custom proxy groups + subscription groups
  for (const g of customProxyGroups) {
    if (excludeIdLower && g.id.toLowerCase() === excludeIdLower) continue;
    if (excludeNameLower && g.name.trim().toLowerCase() === excludeNameLower) {
      continue;
    }
    pushItem({
      value: g.name,
      label: g.name,
      sublabel: formatCustomProxyGroupTypeFallback(g.group_type),
      sourceKey: "groups",
      sourceLabel: groupsGroupLabel,
      isPinned: false,
    });
  }
  const subGroups = (mihomoProxiesSnap?.groups ?? []).filter(
    (g) => !g.hidden && g.name !== "GLOBAL" && !customGroupNames.has(g.name),
  );
  for (const g of subGroups) {
    pushItem({
      value: g.name,
      label: g.name,
      sublabel: g.now || g.group_type || undefined,
      sourceKey: "groups",
      sourceLabel: groupsGroupLabel,
      isPinned: false,
    });
  }

  const filters: CustomGroupSourceFilter[] = [
    { key: "all", label: allFilterLabel, count: items.length },
  ];
  for (const [key, meta] of filterMeta.entries()) {
    if (meta.count > 0) {
      filters.push({ key, label: meta.label, count: meta.count });
    }
  }

  return { items, filters };
}

/**
 * Formats member/provider count summary consistently across ProxiesPage and RulesPage,
 * avoiding misleading "0 nodes" text for provider-only dynamic custom groups.
 */
export function formatCustomProxyGroupCountSummary(params: {
  group: Pick<CustomProxyGroupConfig, "members" | "sources">;
  runtimeStatus?: Pick<
    CustomProxyGroupRuntimeStatus,
    "expanded_member_count" | "expanded_provider_count"
  > | null;
  t: (
    key:
      | "customGroups.sourceCount"
      | "customGroups.expandedNodeAndProviderCount"
      | "customGroups.expandedProviderCount"
      | "customGroups.expandedCount"
      | "customGroups.memberCount",
    vars: Record<string, string | number>,
  ) => string;
}): string {
  const { group, runtimeStatus, t } = params;
  const sourceCount = group.sources?.length ?? 0;
  if (sourceCount === 0) {
    return t("customGroups.memberCount", { count: group.members.length });
  }
  const expandedCount = runtimeStatus?.expanded_member_count;
  const expandedProvCount = runtimeStatus?.expanded_provider_count ?? 0;
  const effectiveMemberCount =
    typeof expandedCount === "number" ? expandedCount : group.members.length;
  const expandedSummary =
    expandedProvCount > 0 && effectiveMemberCount > 0
      ? t("customGroups.expandedNodeAndProviderCount", {
          nodes: effectiveMemberCount,
          providers: expandedProvCount,
        })
      : expandedProvCount > 0
        ? t("customGroups.expandedProviderCount", {
            count: expandedProvCount,
          })
        : t("customGroups.expandedCount", {
            count:
              effectiveMemberCount > 0
                ? effectiveMemberCount
                : group.members.length,
          });
  return `${t("customGroups.sourceCount", { count: sourceCount })} · ${expandedSummary}`;
}
