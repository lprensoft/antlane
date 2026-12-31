import {
  crossProfileNodeMihomoName,
  isCrossProfileMihomoName,
  parseCustomProxyMihomoName,
  type CustomProxyGroupConfig,
  type CustomProxyGroupSource,
  type MihomoProxiesSnapshot,
  type ProfileBindableNodesEntry,
} from "./types";

export const MAX_CUSTOM_GROUP_EXPANDED_MEMBERS = 256;
export const MAX_CUSTOM_GROUP_SOURCES = 16;
export const MAX_CUSTOM_GROUP_MANUAL_MEMBERS = 64;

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
}

export interface DynamicSourcesPreview {
  perSource: SourcePreviewResult[];
  totalUniqueDynamic: number;
  totalUniqueCombined: number;
  combinedDisplayNodes: string[];
  truncated: boolean;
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
  const seenDynamic = new Set<string>();
  const combinedDisplayNodes: string[] = [];
  let truncated = false;
  let hasErrors = false;

  const perSource: SourcePreviewResult[] = sources.map((src, index) => {
    const pid = src.profile_id?.trim() || null;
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
    if (!pid) {
      if (!activeProfileId && activeNodes.length === 0) {
        missingProfile = true;
      } else {
        candidates = activeNodes;
      }
    } else {
      const entry = profileById.get(pid.toLowerCase());
      if (!entry) {
        missingProfile = true;
      } else {
        candidates = entry.nodes.map((n) => n.name);
      }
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
        if (!seenDynamic.has(encodedKey)) {
          seenDynamic.add(encodedKey);
        }
        if (!seenCombined.has(encodedKey)) {
          if (seenCombined.size >= MAX_CUSTOM_GROUP_EXPANDED_MEMBERS) {
            truncated = true;
          } else {
            seenCombined.add(encodedKey);
            combinedDisplayNodes.push(display);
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
    };
  });

  return {
    perSource,
    totalUniqueDynamic: seenDynamic.size,
    totalUniqueCombined: seenCombined.size,
    combinedDisplayNodes,
    truncated,
    hasErrors,
  };
}

export interface TargetSelectOption {
  value: string;
  label: string;
  group?: string;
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
    const suffix = live?.now || g.group_type;
    options.push({
      value: trimmed,
      group: groupLabel,
      label: suffix ? `${trimmed} (${suffix})` : trimmed,
    });
  }
  return { options, nameSet };
}
