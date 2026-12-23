import {
  MAX_SPLIT_LANES_PER_RULE,
  MAX_SPLIT_LANE_PATTERNS,
  SPLIT_DIRECT_LISTENER_NAME,
  formatCrossProfileTargetDisplay,
  parseCustomProxyMihomoName,
  type AppSplitLaneRule,
  type SplitLaneCombineMode,
  type SplitLaneTarget,
} from "./types";

export const SPLIT_LANE_QUICK_PROCESSES = [
  "git.exe",
  "cargo.exe",
  "uv.exe",
  "pip.exe",
  "go.exe",
  "curl.exe",
] as const;

export type SplitLanePresetId =
  | "dev_packages"
  | "github_assets"
  | "ai_model_hubs"
  | "ide_extensions";

export interface SplitLaneDomainPresetMeta {
  id: SplitLanePresetId;
  patterns: readonly string[];
}

export const SPLIT_LANE_DOMAIN_PRESETS: readonly SplitLaneDomainPresetMeta[] = [
  {
    id: "dev_packages",
    patterns: [
      "+.crates.io",
      "+.static.crates.io",
      "+.index.crates.io",
      "+.pypi.org",
      "+.files.pythonhosted.org",
      "+.npmjs.org",
      "+.registry.npmjs.org",
      "+.yarnpkg.com",
      "+.proxy.golang.org",
      "+.sum.golang.org",
      "+.pkg.go.dev",
      "+.rubygems.org",
      "+.repo.maven.apache.org",
      "+.nuget.org",
      "+.api.nuget.org",
      "+.packagist.org",
      "+.docker.io",
      "+.registry-1.docker.io",
      "+.production.cloudflare.docker.com",
      "+.gcr.io",
      "+.ghcr.io",
    ],
  },
  {
    id: "github_assets",
    patterns: [
      "+.objects.githubusercontent.com",
      "+.release-assets.githubusercontent.com",
      "+.codeload.github.com",
      "+.raw.githubusercontent.com",
      "+.github-releases.githubusercontent.com",
      "+.pkg.github.com",
      "+.ghcr.io",
      "+.lfs.github.com",
    ],
  },
  {
    id: "ai_model_hubs",
    patterns: [
      "+.huggingface.co",
      "+.hf.co",
      "+.cdn-lfs.huggingface.co",
      "+.cdn-lfs-us-1.huggingface.co",
      "+.cdn-lfs-eu-1.huggingface.co",
      "+.cas-bridge.xethub.hf.co",
      "+.ollama.com",
      "+.registry.ollama.ai",
      "+.modelscope.cn",
      "+.civitai.com",
    ],
  },
  {
    id: "ide_extensions",
    patterns: [
      "+.marketplace.visualstudio.com",
      "+.gallerycdn.vsassets.io",
      "+.vsassets.io",
      "+.open-vsx.org",
      "+.plugins.jetbrains.com",
      "+.download.jetbrains.com",
      "+.download-cdn.jetbrains.com",
      "+.update.code.visualstudio.com",
      "+.az764295.vo.msecnd.net",
      "+.vscode.download.prss.microsoft.com",
    ],
  },
];

export function findSplitLanePreset(
  id: string,
): SplitLaneDomainPresetMeta | undefined {
  const lower = id.trim().toLowerCase();
  return SPLIT_LANE_DOMAIN_PRESETS.find((p) => p.id === lower);
}

export function parseSplitLaneTokens(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\r\n,;，；]+/)) {
    const trimmed = part.trim().toLowerCase();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function hasControlOrWhitespace(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c <= 0x20 || (c >= 0x7f && c <= 0x9f)) {
      return true;
    }
  }
  return false;
}

export function isValidSplitLaneProcessName(raw: string): boolean {
  const norm = raw.trim().toLowerCase();
  if (!norm || norm.length > 128 || hasControlOrWhitespace(norm)) {
    return false;
  }
  if (
    norm.includes("\\") ||
    norm.includes("/") ||
    norm.includes("..") ||
    norm.includes("*") ||
    norm.includes("?") ||
    norm.includes(",")
  ) {
    return false;
  }
  return true;
}

function isValidDnsLabel(label: string): boolean {
  if (!label || label.length > 63) return false;
  if (label.startsWith("-") || label.endsWith("-")) return false;
  return /^[a-z0-9-]+$/.test(label);
}

function isValidDomainHost(host: string, allowWildcard: boolean): boolean {
  if (!host || host.length > 253) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  const hasWildcard = labels.includes("*");
  if (allowWildcard && hasWildcard && labels.length < 3) return false;
  const tld = labels[labels.length - 1] ?? "";
  if (tld === "*" || !isValidDnsLabel(tld) || /^\d+$/.test(tld)) return false;
  let nonWildcardCount = 1;
  for (let i = 0; i < labels.length - 1; i++) {
    const label = labels[i] ?? "";
    if (allowWildcard && label === "*") {
      continue;
    }
    if (!isValidDnsLabel(label)) return false;
    nonWildcardCount += 1;
  }
  if (allowWildcard && hasWildcard && nonWildcardCount < 2) return false;
  return true;
}

export function normalizeSplitLaneDomainPattern(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 255 || hasControlOrWhitespace(trimmed)) {
    return null;
  }
  if (/[\/\\:?#@,]/.test(trimmed)) {
    return null;
  }
  const cleaned = trimmed.replace(/\.+$/, "");
  if (!cleaned) return null;
  if (cleaned.startsWith("+.")) {
    const suffix = cleaned.slice(2);
    return isValidDomainHost(suffix, false) ? `+.${suffix}` : null;
  }
  if (cleaned.includes("+")) {
    return null;
  }
  if (cleaned.includes("*")) {
    return isValidDomainHost(cleaned, true) ? cleaned : null;
  }
  return isValidDomainHost(cleaned, false) ? cleaned : null;
}

export function isReservedSplitLaneTarget(target: string): boolean {
  const lower = target.trim().toLowerCase();
  return (
    lower === "pass" ||
    lower === "compatible" ||
    lower === SPLIT_DIRECT_LISTENER_NAME ||
    lower === "antlane-sys-updater" ||
    lower === "antlane-wsl" ||
    lower === "antlane-mixed" ||
    lower === "antlane-ks-rules" ||
    lower === "antlane-quic-rules" ||
    lower === "antlane-ks-quic-rules" ||
    lower.startsWith("antlane-wsl-mixed") ||
    lower.startsWith("antlane-in-") ||
    lower.startsWith("antlane-t-") ||
    lower.startsWith("antlane-ks-") ||
    lower.startsWith("antlane-quic-")
  );
}

export type SplitLaneValidationError =
  | { code: "max_lanes"; max: number }
  | { code: "empty_name" }
  | { code: "name_too_long" }
  | { code: "empty_criteria" }
  | { code: "invalid_process"; value: string }
  | { code: "invalid_domain"; value: string }
  | { code: "max_patterns"; max: number }
  | { code: "missing_proxy_target" }
  | { code: "reserved_target"; value: string }
  | { code: "ks_direct_proxy_target" };

export interface SplitLaneDraftInput {
  id: string;
  name: string;
  enabled: boolean;
  childProcessesText: string;
  domainsText: string;
  domainPresets: string[];
  combineMode: SplitLaneCombineMode;
  targetType: "builtin_auto" | "proxy" | "direct";
  proxyTarget: string;
}

export function buildValidatedSplitLane(
  draft: SplitLaneDraftInput,
  options: { parentKillSwitch: boolean },
): { ok: true; lane: AppSplitLaneRule } | { ok: false; error: SplitLaneValidationError } {
  const name = draft.name.trim();
  if (!name) {
    return { ok: false, error: { code: "empty_name" } };
  }
  if (Array.from(name).length > 64) {
    return { ok: false, error: { code: "name_too_long" } };
  }

  const rawProcs = parseSplitLaneTokens(draft.childProcessesText);
  const child_processes: string[] = [];
  for (const proc of rawProcs) {
    if (!isValidSplitLaneProcessName(proc)) {
      return { ok: false, error: { code: "invalid_process", value: proc } };
    }
    child_processes.push(proc);
  }

  const rawDomains = parseSplitLaneTokens(draft.domainsText);
  const domains: string[] = [];
  const seenDomains = new Set<string>();
  for (const dom of rawDomains) {
    const norm = normalizeSplitLaneDomainPattern(dom);
    if (!norm) {
      return { ok: false, error: { code: "invalid_domain", value: dom } };
    }
    if (!seenDomains.has(norm)) {
      seenDomains.add(norm);
      domains.push(norm);
    }
  }

  if (child_processes.length + domains.length > MAX_SPLIT_LANE_PATTERNS) {
    return {
      ok: false,
      error: { code: "max_patterns", max: MAX_SPLIT_LANE_PATTERNS },
    };
  }

  const domain_presets = Array.from(
    new Set(
      draft.domainPresets
        .map((id) => id.trim().toLowerCase())
        .filter((id) => Boolean(findSplitLanePreset(id))),
    ),
  );

  if (
    child_processes.length === 0 &&
    domains.length === 0 &&
    domain_presets.length === 0
  ) {
    return { ok: false, error: { code: "empty_criteria" } };
  }

  let target: SplitLaneTarget;
  if (draft.targetType === "builtin_auto") {
    target = { type: "builtin_auto" };
  } else if (draft.targetType === "direct") {
    target = { type: "direct" };
  } else {
    const trimmedTarget = draft.proxyTarget.trim();
    if (!trimmedTarget) {
      return { ok: false, error: { code: "missing_proxy_target" } };
    }
    if (isReservedSplitLaneTarget(trimmedTarget)) {
      return {
        ok: false,
        error: { code: "reserved_target", value: trimmedTarget },
      };
    }
    if (
      options.parentKillSwitch &&
      ["DIRECT", "PASS", "COMPATIBLE"].includes(trimmedTarget.toUpperCase())
    ) {
      return { ok: false, error: { code: "ks_direct_proxy_target" } };
    }
    target = { type: "proxy", mihomo_target: trimmedTarget };
  }

  return {
    ok: true,
    lane: {
      id: draft.id,
      name,
      enabled: draft.enabled,
      criteria: {
        ...(child_processes.length > 0 ? { child_processes } : {}),
        ...(domains.length > 0 ? { domains } : {}),
        ...(domain_presets.length > 0 ? { domain_presets } : {}),
        combine_mode: draft.combineMode,
      },
      target,
    },
  };
}

export function canAddSplitLane(currentCount: number): boolean {
  return currentCount < MAX_SPLIT_LANES_PER_RULE;
}

export function resolveSplitLanesForRuleSave(
  existingLanes: readonly AppSplitLaneRule[],
  openDraft: SplitLaneDraftInput | null,
  options: { parentKillSwitch: boolean; preserveExistingEnabled?: boolean },
):
  | { ok: true; lanes: AppSplitLaneRule[]; committedDraft: boolean }
  | { ok: false; error: SplitLaneValidationError } {
  const preserveExistingEnabled = options.preserveExistingEnabled ?? true;
  let merged: AppSplitLaneRule[];
  let committedDraft = false;

  if (openDraft) {
    const res = buildValidatedSplitLane(openDraft, options);
    if (!res.ok) {
      return res;
    }
    const existing = existingLanes.find((l) => l.id === res.lane.id);
    if (existing) {
      const mergedLane: AppSplitLaneRule = preserveExistingEnabled
        ? { ...res.lane, enabled: existing.enabled }
        : res.lane;
      merged = existingLanes.map((l) => (l.id === res.lane.id ? mergedLane : l));
    } else if (!canAddSplitLane(existingLanes.length)) {
      return {
        ok: false,
        error: { code: "max_lanes", max: MAX_SPLIT_LANES_PER_RULE },
      };
    } else {
      merged = [...existingLanes, res.lane];
    }
    committedDraft = true;
  } else {
    merged = [...existingLanes];
  }

  if (options.parentKillSwitch) {
    const invalidKsDirect = merged.find(
      (l) =>
        l.target.type === "proxy" &&
        ["DIRECT", "PASS", "COMPATIBLE"].includes(
          l.target.mihomo_target.trim().toUpperCase(),
        ),
    );
    if (invalidKsDirect) {
      return { ok: false, error: { code: "ks_direct_proxy_target" } };
    }
  }

  return { ok: true, lanes: merged, committedDraft };
}

export function reorderSplitLanes(
  lanes: readonly AppSplitLaneRule[],
  fromIndex: number,
  toIndex: number,
): AppSplitLaneRule[] {
  if (
    fromIndex < 0 ||
    toIndex < 0 ||
    fromIndex >= lanes.length ||
    toIndex >= lanes.length ||
    fromIndex === toIndex
  ) {
    return [...lanes];
  }
  const next = [...lanes];
  const [moved] = next.splice(fromIndex, 1);
  if (moved) {
    next.splice(toIndex, 0, moved);
  }
  return next;
}

export function shouldShowKillSwitchSplitWarning(
  parentKillSwitch: boolean,
  targetType: "builtin_auto" | "proxy" | "direct",
): boolean {
  return parentKillSwitch && (targetType === "direct" || targetType === "builtin_auto");
}

export function formatSplitLaneTargetLabel(
  target: SplitLaneTarget,
  labels: {
    builtinAuto: string;
    direct: string;
    unknownProxy: string;
    proxiesById?: Map<string, { name: string }>;
    profiles?: Array<{ id: string; name: string }>;
  },
): string {
  if (target.type === "builtin_auto") {
    return labels.builtinAuto;
  }
  if (target.type === "direct") {
    return labels.direct;
  }
  const raw = target.mihomo_target;
  const customId = parseCustomProxyMihomoName(raw);
  if (customId) {
    return labels.proxiesById?.get(customId.toLowerCase())?.name ?? labels.unknownProxy;
  }
  const xpDisplay = formatCrossProfileTargetDisplay(raw, labels.profiles);
  if (xpDisplay) {
    return xpDisplay;
  }
  return raw;
}

export function formatSplitLanesTooltip(
  lanes: readonly AppSplitLaneRule[],
  labels: {
    builtinAuto: string;
    direct: string;
    unknownProxy: string;
    disabledSuffix: string;
    proxiesById?: Map<string, { name: string }>;
    profiles?: Array<{ id: string; name: string }>;
  },
): string {
  return lanes
    .map((lane) => {
      const tgt = formatSplitLaneTargetLabel(lane.target, labels);
      const suffix = lane.enabled ? "" : ` (${labels.disabledSuffix})`;
      return `${lane.name} → ${tgt}${suffix}`;
    })
    .join("\n");
}
