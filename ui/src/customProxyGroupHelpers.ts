import {
  crossProfileNodeMihomoName,
  formatCrossProfileProviderDisplay,
  isCrossProfileMihomoName,
  parseCustomProxyMihomoName,
  type CustomProxyGroupConfig,
  type CustomProxyGroupRuntimeStatus,
  type CustomProxyGroupSource,
  type CustomProxyGroupSourcesPreview,
  type CustomProxyGroupType,
  type MihomoProxiesSnapshot,
  type ProfileBindableNodesEntry,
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
