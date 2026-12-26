import {
  customProxyMihomoName,
  parseCustomProxyMihomoName,
  type DiscoveredCliTool,
  type ShimConfig,
  type ShimDoctorReport,
} from "./types";

export const RESERVED_SHIM_NAMES = new Set<string>([
  "antlane",
  "antlane-service",
  "antlane-cli",
  "mihomo",
  "cmd",
  "powershell",
  "pwsh",
  "explorer",
  "svchost",
  "conhost",
  "csrss",
  "wininit",
  "winlogon",
  "lsass",
  "services",
  "smss",
  "system",
  "dwm",
  "taskmgr",
  "regedit",
  "reg",
  "sc",
  "net",
  "netsh",
  "ipconfig",
  "whoami",
  "where",
  "findstr",
  "tasklist",
  "taskkill",
  "wt",
  "notepad",
  "calc",
  "mmc",
  "msiexec",
  "rundll32",
  "wscript",
  "cscript",
  "schtasks",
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

export type ShimNameValidationError =
  | "empty"
  | "has_path"
  | "has_dot"
  | "too_long"
  | "invalid_chars"
  | "reserved";

export function validateShimName(raw: string): {
  normalized: string;
  error: ShimNameValidationError | null;
} {
  const trimmed = raw.trim();
  if (!trimmed) return { normalized: "", error: "empty" };
  if (trimmed.includes("\\") || trimmed.includes("/") || trimmed.includes(":")) {
    return { normalized: trimmed.toLowerCase(), error: "has_path" };
  }
  if (trimmed.includes(".")) {
    return { normalized: trimmed.toLowerCase(), error: "has_dot" };
  }
  const normalized = trimmed.toLowerCase();
  if (normalized.length > 64) {
    return { normalized, error: "too_long" };
  }
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(normalized)) {
    return { normalized, error: "invalid_chars" };
  }
  if (RESERVED_SHIM_NAMES.has(normalized)) {
    return { normalized, error: "reserved" };
  }
  return { normalized, error: null };
}

/**
 * Encodes a unified route dropdown value into `mihomo_target` vs `proxy_selector`
 * for `ShimConfig`. Custom proxies use `antlane-custom-<hex>` in the dropdown
 * and map to `proxy_selector: <uuid>`.
 */
export function encodeShimRouteSelection(selection: string): {
  mihomo_target: string | null;
  proxy_selector: string | null;
} {
  const trimmed = selection.trim();
  if (!trimmed) {
    return { mihomo_target: null, proxy_selector: null };
  }
  const customId = parseCustomProxyMihomoName(trimmed);
  if (customId) {
    return { mihomo_target: null, proxy_selector: customId };
  }
  return { mihomo_target: trimmed, proxy_selector: null };
}

/**
 * Decodes a `ShimConfig` back into the unified route dropdown value.
 */
export function decodeShimRouteSelection(
  shim: Pick<ShimConfig, "mihomo_target" | "proxy_selector">,
): string {
  const proxySel = shim.proxy_selector?.trim();
  if (proxySel) {
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(proxySel)) {
      return customProxyMihomoName(proxySel);
    }
    return proxySel;
  }
  return shim.mihomo_target?.trim() ?? "";
}

export function getShimHealthFlags(
  name: string,
  doctor: ShimDoctorReport | null | undefined,
): {
  shadowed: boolean;
  missingTarget: boolean;
  missingBinary: boolean;
  outdated: boolean;
  resolvedTarget: string | null;
} {
  if (!doctor) {
    return {
      shadowed: false,
      missingTarget: false,
      missingBinary: false,
      outdated: false,
      resolvedTarget: null,
    };
  }
  const lower = name.toLowerCase();
  return {
    shadowed: doctor.shadowed_shims.some((s) => s.toLowerCase() === lower),
    missingTarget: doctor.missing_target_shims.some((s) => s.toLowerCase() === lower),
    missingBinary: doctor.missing_binary_shims.some((s) => s.toLowerCase() === lower),
    outdated: doctor.outdated_shims.some((s) => s.toLowerCase() === lower),
    resolvedTarget: doctor.resolved_targets?.[name] ?? doctor.resolved_targets?.[lower] ?? null,
  };
}

export function filterUnshimmedDiscoveredTools(
  tools: DiscoveredCliTool[] | null | undefined,
): DiscoveredCliTool[] {
  if (!tools || tools.length === 0) return [];
  return tools.filter((tool) => !tool.already_shimmed);
}

export function formatShimModeTags(shim: ShimConfig): Array<
  "strict" | "root_only" | "quic" | "bypass_ts" | "bypass_lan"
> {
  const tags: Array<"strict" | "root_only" | "quic" | "bypass_ts" | "bypass_lan"> = [];
  if (shim.fail_closed) tags.push("strict");
  if (!shim.include_children) tags.push("root_only");
  if (shim.allow_quic) tags.push("quic");
  if (shim.bypass_tailscale) tags.push("bypass_ts");
  if (shim.bypass_lan_direct) tags.push("bypass_lan");
  return tags;
}
