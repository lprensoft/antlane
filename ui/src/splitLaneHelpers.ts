import {
  MAX_FLOW_IP_TARGETS,
  MAX_FLOW_PORTS,
  MAX_SPLIT_LANES_PER_RULE,
  MAX_SPLIT_LANE_PATTERNS,
  SPLIT_DIRECT_LISTENER_NAME,
  formatCrossProfileTargetDisplay,
  parseCustomProxyMihomoName,
  type AppRule,
  type AppSplitLaneRule,
  type FlowTargetCriteria,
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

function parseStrictIpv4Bytes(raw: string): number[] | null {
  const parts = raw.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const val = Number(part);
    if (!Number.isInteger(val) || val < 0 || val > 255) return null;
    out.push(val);
  }
  return out;
}

function formatIpv4Bytes(bytes: readonly number[]): string {
  return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
}

function parseIpv4ToBigInt(raw: string): bigint | null {
  const bytes = parseStrictIpv4Bytes(raw);
  if (!bytes) return null;
  return (
    (BigInt(bytes[0]) << 24n) |
    (BigInt(bytes[1]) << 16n) |
    (BigInt(bytes[2]) << 8n) |
    BigInt(bytes[3])
  );
}

function parseIpv6ToGroups(raw: string): number[] | null {
  if (!raw || raw.includes("%")) return null;
  const dblIdx = raw.indexOf("::");
  if (dblIdx !== -1 && raw.indexOf("::", dblIdx + 1) !== -1) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(":");
    const groups: number[] = [];
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!part) return null;
      if (part.includes(".")) {
        if (i !== parts.length - 1) return null;
        const v4 = parseStrictIpv4Bytes(part);
        if (!v4) return null;
        groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
        groups.push(parseInt(part, 16));
      }
    }
    return groups;
  };

  if (dblIdx === -1) {
    const groups = parseSide(raw);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseSide(raw.slice(0, dblIdx));
  const right = parseSide(raw.slice(dblIdx + 2));
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function ipv6GroupsToBigInt(groups: readonly number[]): bigint {
  let out = 0n;
  for (const g of groups) {
    out = (out << 16n) | BigInt(g);
  }
  return out;
}

function bigIntToIpv6Groups(val: bigint): number[] {
  const groups = new Array<number>(8);
  let cur = val;
  for (let i = 7; i >= 0; i--) {
    groups[i] = Number(cur & 0xffffn);
    cur >>= 16n;
  }
  return groups;
}

function formatCanonicalIpv6(groups: readonly number[]): string {
  // RFC 5952 compression of longest run of >= 2 zero groups (first tie wins)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

function parseIpv4TrailingWildcardCidr(raw: string): string | null {
  if (!raw.includes("*") || raw.includes("/") || raw.includes("-")) return null;
  const parts = raw.split(".");
  if (parts.length < 2 || parts.length > 4) return null;
  const octets = [0, 0, 0, 0];
  let leadingCount = 0;
  let seenWildcard = false;
  for (const part of parts) {
    if (part === "*") {
      seenWildcard = true;
      continue;
    }
    if (seenWildcard || !/^\d+$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const val = Number(part);
    if (!Number.isInteger(val) || val < 0 || val > 255) return null;
    octets[leadingCount] = val;
    leadingCount += 1;
  }
  if (leadingCount === 0 || !seenWildcard) return null;
  return `${formatIpv4Bytes(octets)}/${leadingCount * 8}`;
}

export function normalizeFlowIpTarget(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || Array.from(trimmed).length > 128 || hasControlOrWhitespace(trimmed)) {
    return null;
  }
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx !== -1) {
    const addrS = trimmed.slice(0, slashIdx);
    const prefixS = trimmed.slice(slashIdx + 1);
    if (!addrS || !prefixS || prefixS.includes("/") || !/^\d+$/.test(prefixS)) {
      return null;
    }
    const prefix = Number(prefixS);
    if (!Number.isInteger(prefix) || prefix <= 0) return null;
    const v4 = parseIpv4ToBigInt(addrS);
    if (v4 !== null) {
      if (prefix > 32) return null;
      const mask = prefix === 32 ? 0xffffffffn : (0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn;
      const net = v4 & mask;
      const bytes = [
        Number((net >> 24n) & 0xffn),
        Number((net >> 16n) & 0xffn),
        Number((net >> 8n) & 0xffn),
        Number(net & 0xffn),
      ];
      return `${formatIpv4Bytes(bytes)}/${prefix}`;
    }
    const v6Groups = parseIpv6ToGroups(addrS);
    if (v6Groups !== null) {
      if (prefix > 128) return null;
      const fullMask = (1n << 128n) - 1n;
      const mask = prefix === 128 ? fullMask : (fullMask << BigInt(128 - prefix)) & fullMask;
      const net = ipv6GroupsToBigInt(v6Groups) & mask;
      return `${formatCanonicalIpv6(bigIntToIpv6Groups(net))}/${prefix}`;
    }
    return null;
  }

  const dashIdx = trimmed.indexOf("-");
  if (dashIdx !== -1) {
    const startS = trimmed.slice(0, dashIdx);
    const endS = trimmed.slice(dashIdx + 1);
    if (!startS || !endS || endS.includes("-")) return null;
    const a4 = parseIpv4ToBigInt(startS);
    const b4 = parseIpv4ToBigInt(endS);
    if (a4 !== null && b4 !== null) {
      if (a4 > b4) return null;
      const normA = formatIpv4Bytes(parseStrictIpv4Bytes(startS)!);
      const normB = formatIpv4Bytes(parseStrictIpv4Bytes(endS)!);
      return a4 === b4 ? normA : `${normA}-${normB}`;
    }
    const a6g = parseIpv6ToGroups(startS);
    const b6g = parseIpv6ToGroups(endS);
    if (a6g !== null && b6g !== null) {
      const a6 = ipv6GroupsToBigInt(a6g);
      const b6 = ipv6GroupsToBigInt(b6g);
      if (a6 > b6) return null;
      const normA = formatCanonicalIpv6(a6g);
      const normB = formatCanonicalIpv6(b6g);
      return a6 === b6 ? normA : `${normA}-${normB}`;
    }
    return null;
  }

  const wildcardCidr = parseIpv4TrailingWildcardCidr(trimmed);
  if (wildcardCidr !== null) return wildcardCidr;
  if (trimmed.includes("*")) return null;

  const v4Bytes = parseStrictIpv4Bytes(trimmed);
  if (v4Bytes !== null) return formatIpv4Bytes(v4Bytes);

  const v6Groups = parseIpv6ToGroups(trimmed);
  if (v6Groups !== null) return formatCanonicalIpv6(v6Groups);

  return null;
}

export function normalizeFlowPortSpec(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || hasControlOrWhitespace(trimmed)) return null;
  const dashIdx = trimmed.indexOf("-");
  if (dashIdx !== -1) {
    const startS = trimmed.slice(0, dashIdx);
    const endS = trimmed.slice(dashIdx + 1);
    if (!startS || !endS || endS.includes("-") || !/^\d+$/.test(startS) || !/^\d+$/.test(endS)) {
      return null;
    }
    const start = Number(startS);
    const end = Number(endS);
    if (
      !Number.isInteger(start) ||
      !Number.isInteger(end) ||
      start < 1 ||
      end < 1 ||
      start > 65535 ||
      end > 65535 ||
      start > end
    ) {
      return null;
    }
    return start === end ? `${start}` : `${start}-${end}`;
  }
  if (!/^\d+$/.test(trimmed)) return null;
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return `${port}`;
}

export type FlowTargetScopeValidationError =
  | { code: "empty_scope" }
  | { code: "invalid_host"; value: string }
  | { code: "max_domains"; max: number }
  | { code: "max_ip_targets"; max: number }
  | { code: "invalid_port"; value: string }
  | { code: "max_ports"; max: number };

export function parseAndValidateFlowTargetScope(input: {
  hostsText: string;
  domainPresets: string[];
  portsText: string;
}):
  | { ok: true; scope: FlowTargetCriteria }
  | { ok: false; error: FlowTargetScopeValidationError } {
  const domains: string[] = [];
  const seenDomains = new Set<string>();
  const ip_targets: string[] = [];
  const seenIps = new Set<string>();

  for (const part of input.hostsText.split(/[\r\n,;，；]+/)) {
    const raw = part.trim();
    if (!raw) continue;
    const normIp = normalizeFlowIpTarget(raw);
    if (normIp !== null) {
      if (!seenIps.has(normIp)) {
        seenIps.add(normIp);
        ip_targets.push(normIp);
      }
      continue;
    }
    const normDom = normalizeSplitLaneDomainPattern(raw);
    if (normDom !== null) {
      if (!seenDomains.has(normDom)) {
        seenDomains.add(normDom);
        domains.push(normDom);
      }
      continue;
    }
    return { ok: false, error: { code: "invalid_host", value: raw } };
  }

  if (domains.length > MAX_SPLIT_LANE_PATTERNS) {
    return { ok: false, error: { code: "max_domains", max: MAX_SPLIT_LANE_PATTERNS } };
  }
  if (ip_targets.length > MAX_FLOW_IP_TARGETS) {
    return { ok: false, error: { code: "max_ip_targets", max: MAX_FLOW_IP_TARGETS } };
  }

  const domain_presets = Array.from(
    new Set(
      input.domainPresets
        .map((id) => id.trim().toLowerCase())
        .filter((id) => Boolean(findSplitLanePreset(id))),
    ),
  );

  const ports: string[] = [];
  const seenPorts = new Set<string>();
  for (const part of input.portsText.split(/[\r\n,;，；]+/)) {
    const raw = part.trim();
    if (!raw) continue;
    const normPort = normalizeFlowPortSpec(raw);
    if (normPort === null) {
      return { ok: false, error: { code: "invalid_port", value: raw } };
    }
    if (!seenPorts.has(normPort)) {
      seenPorts.add(normPort);
      ports.push(normPort);
    }
  }
  if (ports.length > MAX_FLOW_PORTS) {
    return { ok: false, error: { code: "max_ports", max: MAX_FLOW_PORTS } };
  }

  if (
    domains.length === 0 &&
    domain_presets.length === 0 &&
    ip_targets.length === 0 &&
    ports.length === 0
  ) {
    return { ok: false, error: { code: "empty_scope" } };
  }

  return {
    ok: true,
    scope: {
      ...(domains.length > 0 ? { domains } : {}),
      ...(domain_presets.length > 0 ? { domain_presets } : {}),
      ...(ip_targets.length > 0 ? { ip_targets } : {}),
      ...(ports.length > 0 ? { ports } : {}),
    },
  };
}

export function hasActiveFlowTargetScope(scope?: FlowTargetCriteria | null): boolean {
  if (!scope) return false;
  return (
    (scope.domains?.length ?? 0) > 0 ||
    (scope.domain_presets?.length ?? 0) > 0 ||
    (scope.ip_targets?.length ?? 0) > 0 ||
    (scope.ports?.length ?? 0) > 0
  );
}

export function canRuleUseSplitLanes(
  rule: Pick<AppRule, "action" | "target_scope"> | null | undefined,
): boolean {
  return Boolean(
    rule &&
      rule.action.type === "proxy" &&
      !hasActiveFlowTargetScope(rule.target_scope),
  );
}

export function formatFlowTargetScopeSummary(
  scope: FlowTargetCriteria | null | undefined,
  labels?: {
    presetLabel?: (id: string) => string;
  },
): string {
  if (!scope) return "";
  const parts: string[] = [];
  const presets = scope.domain_presets ?? [];
  const domains = scope.domains ?? [];
  const ips = scope.ip_targets ?? [];
  const ports = scope.ports ?? [];
  if (presets.length > 0) {
    parts.push(
      presets
        .map((id) => (labels?.presetLabel ? labels.presetLabel(id) : id))
        .join(", "),
    );
  }
  if (domains.length > 0) {
    parts.push(domains.slice(0, 2).join(", ") + (domains.length > 2 ? ` +${domains.length - 2}` : ""));
  }
  if (ips.length > 0) {
    parts.push(ips.slice(0, 2).join(", ") + (ips.length > 2 ? ` +${ips.length - 2}` : ""));
  }
  if (ports.length > 0) {
    parts.push(`:${ports.slice(0, 3).join(",")}${ports.length > 3 ? ` +${ports.length - 3}` : ""}`);
  }
  return parts.join(" · ");
}

export type SplitLaneValidationError =
  | { code: "max_lanes"; max: number }
  | { code: "empty_name" }
  | { code: "name_too_long" }
  | { code: "empty_criteria" }
  | { code: "invalid_process"; value: string }
  | { code: "invalid_domain"; value: string }
  | { code: "max_patterns"; max: number }
  | { code: "invalid_ip_target"; value: string }
  | { code: "max_ip_targets"; max: number }
  | { code: "invalid_port"; value: string }
  | { code: "max_ports"; max: number }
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
  ipTargetsText?: string;
  portsText?: string;
  combineMode: SplitLaneCombineMode;
  targetType: "builtin_auto" | "proxy" | "direct" | "block";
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

  const ip_targets: string[] = [];
  const seenIps = new Set<string>();
  for (const part of (draft.ipTargetsText ?? "").split(/[\r\n,;，；]+/)) {
    const raw = part.trim();
    if (!raw) continue;
    const norm = normalizeFlowIpTarget(raw);
    if (norm === null) {
      return { ok: false, error: { code: "invalid_ip_target", value: raw } };
    }
    if (!seenIps.has(norm)) {
      seenIps.add(norm);
      ip_targets.push(norm);
    }
  }
  if (ip_targets.length > MAX_FLOW_IP_TARGETS) {
    return { ok: false, error: { code: "max_ip_targets", max: MAX_FLOW_IP_TARGETS } };
  }

  const ports: string[] = [];
  const seenPorts = new Set<string>();
  for (const part of (draft.portsText ?? "").split(/[\r\n,;，；]+/)) {
    const raw = part.trim();
    if (!raw) continue;
    const norm = normalizeFlowPortSpec(raw);
    if (norm === null) {
      return { ok: false, error: { code: "invalid_port", value: raw } };
    }
    if (!seenPorts.has(norm)) {
      seenPorts.add(norm);
      ports.push(norm);
    }
  }
  if (ports.length > MAX_FLOW_PORTS) {
    return { ok: false, error: { code: "max_ports", max: MAX_FLOW_PORTS } };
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
    domain_presets.length === 0 &&
    ip_targets.length === 0 &&
    ports.length === 0
  ) {
    return { ok: false, error: { code: "empty_criteria" } };
  }

  let target: SplitLaneTarget;
  if (draft.targetType === "builtin_auto") {
    target = { type: "builtin_auto" };
  } else if (draft.targetType === "direct") {
    target = { type: "direct" };
  } else if (draft.targetType === "block") {
    target = { type: "block" };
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
        ...(ip_targets.length > 0 ? { ip_targets } : {}),
        ...(ports.length > 0 ? { ports } : {}),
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
  targetType: "builtin_auto" | "proxy" | "direct" | "block",
): boolean {
  return parentKillSwitch && (targetType === "direct" || targetType === "builtin_auto");
}

export interface SplitLaneTargetLabelOptions {
  builtinAuto: string;
  direct: string;
  block?: string;
  unknownProxy: string;
  proxiesById?: Map<string, { name: string }>;
  profiles?: Array<{ id: string; name: string }>;
}

export function formatSplitLaneTargetLabel(
  target: SplitLaneTarget,
  labels: SplitLaneTargetLabelOptions,
): string {
  if (target.type === "builtin_auto") {
    return labels.builtinAuto;
  }
  if (target.type === "direct") {
    return labels.direct;
  }
  if (target.type === "block") {
    return labels.block ?? "Block";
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
  labels: SplitLaneTargetLabelOptions & {
    disabledSuffix: string;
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
