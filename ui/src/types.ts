export const BUILTIN_MIHOMO_PROXY_ID = "00000000-0000-4000-8000-6d69686f6d6f";
export const DEFAULT_POLICY_RULE_ID = "00000000-0000-4000-8000-646566706f6c";
export const DEFAULT_PRESET_ID = "00000000-0000-4000-8000-646566707273";
export const BUILTIN_TEMPLATE_CLASH_FILTER_ID = "00000000-0000-4000-8000-74706c66696c";
export const BUILTIN_TEMPLATE_CLASH_MINIMAL_ID = "00000000-0000-4000-8000-74706c6d696e";
export const MAX_PRESETS = 32;
export const MAX_PRESET_NAME_CHARS = 80;

export const PRESET_CHANGED_CONFLICT = "PRESET_CHANGED_CONFLICT";
export const PENDING_RECOVERY_REQUIRED = "PENDING_RECOVERY_REQUIRED";
export const WIFI_PERMISSION_REQUIRED = "wifi_permission_required";
export const DOWNLOAD_PROXY_UNAVAILABLE = "DOWNLOAD_PROXY_UNAVAILABLE";

export const CUSTOM_PROXY_MIHOMO_PREFIX = "antlane-custom-";
export const CROSS_PROFILE_NODE_PREFIX = "antlane-xp-";
export const CROSS_PROFILE_NODE_KIND_PREFIX = "antlane-xp-n-";
export const CROSS_PROFILE_PROVIDER_KIND_PREFIX = "antlane-xp-p-";
export const CROSS_PROFILE_PROVIDER_NODE_PREFIX = "antlane-xp-m-";
export const CUSTOM_LISTENER_PREFIX = "antlane-in-";
export const MAX_CUSTOM_LISTENERS = 16;
export const SPLIT_DIRECT_LISTENER_NAME = "antlane-split-direct";
export const MAX_BATCH_RULES = 64;
export const MAX_SPLIT_LANES_PER_RULE = 16;
export const MAX_SPLIT_LANE_PATTERNS = 64;
export const MAX_FLOW_IP_TARGETS = 64;
export const MAX_FLOW_PORTS = 64;
export const PASSWORD_MASK = "********";

export type InboundListenerProtocol = "mixed" | "socks5" | "http";
export type InboundListenScope = "loopback" | "lan";

export interface CustomListenerConfig {
  id: string;
  name: string;
  enabled: boolean;
  protocol: InboundListenerProtocol;
  port: number;
  listen_scope: InboundListenScope;
  udp: boolean;
  username?: string | null;
  password?: string | null;
  target_override?: string | null;
  bypass_lan: boolean;
  fail_closed: boolean;
}

export interface CustomListenerRuntimeStatus {
  id: string;
  listening: boolean;
  listen_addr?: string | null;
  protocol?: InboundListenerProtocol;
  config_fingerprint?: string;
  target_stale: boolean;
  blocked_by_fail_closed: boolean;
  firewall_rule_synced: boolean;
  lan_suppressed_by_guard?: boolean;
  last_error?: string | null;
}

export interface RedactedCustomListenerInfo {
  id: string;
  name: string;
  enabled: boolean;
  protocol: InboundListenerProtocol;
  port: number;
  listen_scope: InboundListenScope;
  udp: boolean;
  has_auth: boolean;
  target_override?: string | null;
  bypass_lan: boolean;
  fail_closed: boolean;
}

export function customProxyMihomoName(proxyId: string): string {
  return `${CUSTOM_PROXY_MIHOMO_PREFIX}${proxyId.replace(/-/g, "").toLowerCase()}`;
}

export function parseCustomProxyMihomoName(name?: string | null): string | null {
  if (!name) return null;
  const trimmed = name.trim();
  if (!trimmed.startsWith(CUSTOM_PROXY_MIHOMO_PREFIX)) return null;
  const hex = trimmed.slice(CUSTOM_PROXY_MIHOMO_PREFIX.length);
  if (!/^[0-9a-f]{32}$/i.test(hex)) return null;
  const lower = hex.toLowerCase();
  return `${lower.slice(0, 8)}-${lower.slice(8, 12)}-${lower.slice(12, 16)}-${lower.slice(16, 20)}-${lower.slice(20)}`;
}

export interface ProfileBindableNode {
  name: string;
  proxy_type: string;
}

export interface ProfileBindableNodesEntry {
  profile_id: string;
  profile_name: string;
  nodes: ProfileBindableNode[];
  provider_count?: number;
}

export interface ParsedCrossProfileNodeTarget {
  profileId: string;
  nodeName: string;
}

function utf8ToBase64UrlNoPad(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlNoPadToUtf8(input: string): string | null {
  if (!input || !/^[A-Za-z0-9\-_]+$/.test(input) || input.length % 4 === 1) {
    return null;
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  const b64 = padded + "=".repeat(padLen);
  let binary: string;
  try {
    binary = atob(b64);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  if (utf8ToBase64UrlNoPad(decoded) !== input) {
    return null;
  }
  return decoded;
}

function hasControlChars(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function isValidCrossProfileRawNodeName(nodeName: string): boolean {
  if (nodeName.trim().length === 0 || hasControlChars(nodeName)) {
    return false;
  }
  const lower = nodeName.trim().toLowerCase();
  return (
    !lower.startsWith(CUSTOM_PROXY_MIHOMO_PREFIX) &&
    !lower.startsWith(CROSS_PROFILE_NODE_PREFIX)
  );
}

export function isCrossProfileMihomoName(name?: string | null): boolean {
  if (!name) return false;
  return name.trim().toLowerCase().startsWith(CROSS_PROFILE_NODE_PREFIX);
}

export function crossProfileNodeMihomoName(
  profileId: string,
  nodeName: string,
): string | null {
  const cleanHex = profileId.replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(cleanHex)) return null;
  if (!isValidCrossProfileRawNodeName(nodeName)) return null;
  const encoded = utf8ToBase64UrlNoPad(nodeName);
  const candidate = `${CROSS_PROFILE_NODE_KIND_PREFIX}${cleanHex}-${encoded}`;
  if (Array.from(candidate).length > 512) return null;
  return candidate;
}

export function parseCrossProfileNodeMihomoName(
  name?: string | null,
): ParsedCrossProfileNodeTarget | null {
  if (!name) return null;
  const trimmed = name.trim();
  if (Array.from(trimmed).length > 512) return null;
  if (!trimmed.startsWith(CROSS_PROFILE_NODE_KIND_PREFIX)) return null;
  const rest = trimmed.slice(CROSS_PROFILE_NODE_KIND_PREFIX.length);
  if (rest.length <= 33) return null;
  const hex = rest.slice(0, 32);
  if (!/^[0-9a-f]{32}$/i.test(hex) || rest[32] !== "-") return null;
  const encoded = rest.slice(33);
  const nodeName = base64UrlNoPadToUtf8(encoded);
  if (!nodeName || !isValidCrossProfileRawNodeName(nodeName)) return null;
  const lower = hex.toLowerCase();
  const profileId = `${lower.slice(0, 8)}-${lower.slice(8, 12)}-${lower.slice(12, 16)}-${lower.slice(16, 20)}-${lower.slice(20)}`;
  return { profileId, nodeName };
}

export interface ParsedCrossProfileProviderTarget {
  profileId: string;
  providerName: string;
}

function isValidCrossProfileRawProviderName(providerName: string): boolean {
  if (providerName.trim().length === 0 || hasControlChars(providerName)) {
    return false;
  }
  const lower = providerName.trim().toLowerCase();
  return (
    !lower.startsWith(CUSTOM_PROXY_MIHOMO_PREFIX) &&
    !lower.startsWith(CROSS_PROFILE_NODE_PREFIX) &&
    !lower.startsWith("antlane-ks-")
  );
}

export function parseCrossProfileProviderMihomoName(
  name?: string | null,
): ParsedCrossProfileProviderTarget | null {
  if (!name) return null;
  const trimmed = name.trim();
  if (Array.from(trimmed).length > 512) return null;
  if (!trimmed.startsWith(CROSS_PROFILE_PROVIDER_KIND_PREFIX)) return null;
  const rest = trimmed.slice(CROSS_PROFILE_PROVIDER_KIND_PREFIX.length);
  if (rest.length <= 33) return null;
  const hex = rest.slice(0, 32);
  if (!/^[0-9a-f]{32}$/i.test(hex) || rest[32] !== "-") return null;
  const encoded = rest.slice(33);
  const providerName = base64UrlNoPadToUtf8(encoded);
  if (!providerName || !isValidCrossProfileRawProviderName(providerName)) return null;
  const lower = hex.toLowerCase();
  const profileId = `${lower.slice(0, 8)}-${lower.slice(8, 12)}-${lower.slice(12, 16)}-${lower.slice(16, 20)}-${lower.slice(20)}`;
  return { profileId, providerName };
}

export function parseCrossProfileProviderNodeMihomoName(
  name?: string | null,
): ParsedCrossProfileNodeTarget | null {
  if (!name) return null;
  const trimmed = name.trim();
  if (!trimmed.startsWith(CROSS_PROFILE_PROVIDER_NODE_PREFIX)) return null;
  const rest = trimmed.slice(CROSS_PROFILE_PROVIDER_NODE_PREFIX.length);
  if (rest.length <= 33) return null;
  const hex = rest.slice(0, 32);
  if (!/^[0-9a-f]{32}$/i.test(hex) || rest[32] !== "-") return null;
  const rawNodeName = rest.slice(33);
  if (!rawNodeName || hasControlChars(rawNodeName)) return null;
  const lower = hex.toLowerCase();
  const profileId = `${lower.slice(0, 8)}-${lower.slice(8, 12)}-${lower.slice(12, 16)}-${lower.slice(16, 20)}-${lower.slice(20)}`;
  return { profileId, nodeName: rawNodeName };
}

export function formatCrossProfileProviderDisplay(
  name: string | null | undefined,
  profiles?: Array<{ id: string; name: string }>,
): { profileName: string; providerName: string; display: string } | null {
  const parsed = parseCrossProfileProviderMihomoName(name);
  if (!parsed) return null;
  const found = profiles?.find(
    (p) => p.id.toLowerCase() === parsed.profileId.toLowerCase(),
  );
  const profileName = found?.name.trim() || parsed.profileId.slice(0, 8);
  return {
    profileName,
    providerName: parsed.providerName,
    display: `${profileName} / ${parsed.providerName}`,
  };
}

export function formatCrossProfileTargetDisplay(
  target: string | null | undefined,
  profiles?: Array<{ id: string; name: string }>,
): string | null {
  const parsed =
    parseCrossProfileNodeMihomoName(target) ??
    parseCrossProfileProviderNodeMihomoName(target);
  if (!parsed) return null;
  const found = profiles?.find(
    (p) => p.id.toLowerCase() === parsed.profileId.toLowerCase(),
  );
  if (found && found.name.trim().length > 0) {
    return `${found.name.trim()} / ${parsed.nodeName}`;
  }
  return parsed.nodeName;
}

export type ProxyProtocol = "socks5" | "http" | "mihomo_node";

export function formatProxyProtocolLabel(
  proxy: Pick<ProxyServerConfig, "protocol" | "mihomo_type">,
): string {
  if (proxy.protocol === "mihomo_node") {
    return (proxy.mihomo_type?.trim() || "NODE").toUpperCase();
  }
  return proxy.protocol.toUpperCase();
}

export type MihomoMode = "rule" | "global" | "direct";

export type MihomoLogLevel = "silent" | "error" | "warning" | "info" | "debug";

export type MixedDefaultPolicy = "rule" | "direct" | "proxy";

export type ProfileSourceType = "remote" | "local";

export interface SubscriptionUserInfo {
  upload: number;
  download: number;
  total: number;
  expire?: number | null;
}

export interface MihomoProfile {
  id: string;
  name: string;
  source_type: ProfileSourceType;
  url?: string | null;
  user_agent?: string | null;
  update_interval_minutes: number;
  use_proxy_for_update: boolean;
  updated_at_ms: number;
  subscription_info?: SubscriptionUserInfo | null;
  home_page?: string | null;
  last_error?: string | null;
}

export interface MihomoProfilesResult {
  items: MihomoProfile[];
  active_profile_id?: string | null;
}

export type RoutingTemplateKind = "builtin" | "custom";

export interface RoutingTemplate {
  id: string;
  name: string;
  description: string;
  kind: RoutingTemplateKind;
  updated_at_ms: number;
  group_count: number;
  rule_provider_count: number;
  rule_count: number;
  has_sniffer: boolean;
}

export interface RoutingTemplateDetail {
  template: RoutingTemplate;
  yaml_content: string;
  redacted?: boolean;
}

export type SubscriptionRoutingState = "available" | "no_routing" | "unavailable";

export type SubscriptionRoutingUnavailableReason =
  | "empty_profile"
  | "too_large"
  | "invalid_yaml"
  | "invalid_routing";

export interface SubscriptionRoutingSummary {
  state?: SubscriptionRoutingState;
  has_routing: boolean;
  extractable?: boolean;
  error_code?: SubscriptionRoutingUnavailableReason | null;
  error_message?: string | null;
  group_count: number;
  rule_provider_count: number;
  rule_count: number;
  has_sniffer: boolean;
}

export interface RoutingTemplatesResult {
  items: RoutingTemplate[];
  active_template_id?: string | null;
  subscription_routing?: SubscriptionRoutingSummary | null;
}

export interface ExtractedRoutingTemplateResult {
  yaml_content: string;
  stripped_keys: string[];
}

export interface SavedRoutingTemplateResult {
  template: RoutingTemplate;
  stripped_keys: string[];
}

export interface PickedYamlFile {
  file_name: string;
  content: string;
}

export interface MihomoProxyNode {
  name: string;
  proxy_type: string;
  udp: boolean;
  delay_ms?: number | null;
  now?: string | null;
}

export interface MihomoProxyGroup {
  name: string;
  group_type: string;
  now: string;
  all: string[];
  udp: boolean;
  hidden: boolean;
  icon?: string | null;
}

export interface MihomoProxiesSnapshot {
  mode: MihomoMode;
  groups: MihomoProxyGroup[];
  nodes: Record<string, MihomoProxyNode>;
  bindable_nodes?: string[];
}

export interface MihomoDelayResult {
  name: string;
  delay_ms?: number | null;
  error?: string | null;
}

export type DnsProxyScope = "off" | "controlled_apps" | "system_transparent";
export type DnsEnhancedMode = "redir_host" | "fake_ip";

export interface DnsNameserverPolicyEntry {
  pattern: string;
  servers: string[];
}

export interface MihomoDnsConfig {
  scope: DnsProxyScope;
  enhanced_mode: DnsEnhancedMode;
  block_dot_853: boolean;
  fail_closed?: boolean;
  default_nameservers: string[];
  nameservers: string[];
  fallback: string[];
  fake_ip_filter: string[];
  nameserver_policy?: DnsNameserverPolicyEntry[];
  sync_windows_nrpt?: boolean;
}

export interface MihomoConfig {
  enabled: boolean;
  custom_binary_path?: string | null;
  bundled_binary_name?: string | null;
  mode: MihomoMode;
  log_level?: MihomoLogLevel;
  mixed_port_enabled: boolean;
  mixed_port: number;
  mixed_allow_lan?: boolean;
  mixed_default_policy: MixedDefaultPolicy;
  active_profile_id?: string | null;
  active_profile_name?: string | null;
  active_profile_updated_at_ms?: number | null;
  active_routing_template_id?: string | null;
  active_routing_template_name?: string | null;
  delay_test_url: string;
  delay_test_timeout_ms: number;
  unified_delay?: boolean;
  dns?: MihomoDnsConfig;
  custom_rules?: string[];
}

export interface UserMihomoConfigPatch {
  mode?: MihomoMode;
  mixed_port_enabled?: boolean;
  mixed_port?: number;
  mixed_default_policy?: MixedDefaultPolicy;
  delay_test_url?: string;
  delay_test_timeout_ms?: number;
  unified_delay?: boolean;
  custom_rules?: string[];
}

export interface MihomoTelemetry {
  up_bytes_per_sec: number;
  down_bytes_per_sec: number;
  memory_bytes: number;
}

export type MihomoCoreChannel = "stable" | "alpha";

export type MihomoCoreSource = "bundled" | "managed" | "custom";

export interface MihomoManagedCoreInfo {
  version: string;
  channel: MihomoCoreChannel;
  asset_name: string;
  sha256: string;
  updated_at_ms: number;
}

export interface MihomoCoreUpdateTarget {
  tag: string;
  version: string;
  asset_name: string;
  sha256: string;
}

export interface MihomoCoreUpdateCheckResult {
  channel: MihomoCoreChannel;
  current_version?: string | null;
  current_source: MihomoCoreSource;
  bundled_version?: string | null;
  managed_core?: MihomoManagedCoreInfo | null;
  latest_version: string;
  latest_tag: string;
  published_at?: string | null;
  release_notes: string;
  html_url: string;
  asset_name: string;
  asset_size: number;
  asset_sha256?: string | null;
  has_update: boolean;
}

export type MihomoCoreUpdatePhase =
  | "idle"
  | "checking"
  | "downloading"
  | "verifying"
  | "testing_config"
  | "swapping"
  | "restarting"
  | "done"
  | "failed";

export interface MihomoCoreUpdateProgress {
  active: boolean;
  phase: MihomoCoreUpdatePhase;
  channel?: MihomoCoreChannel | null;
  target_version?: string | null;
  downloaded_bytes: number;
  total_bytes?: number | null;
  percent?: number | null;
  message?: string | null;
  error?: string | null;
  updated_at_ms: number;
}

export interface GeoAssetInfo {
  name: string;
  exists: boolean;
  size_bytes: number;
  modified_ms?: number | null;
}

export interface MihomoRuleItem {
  type: string;
  payload: string;
  proxy: string;
}

export interface MihomoProviderSubscriptionInfo {
  upload?: number | null;
  download?: number | null;
  total?: number | null;
  expire?: number | null;
}

export interface MihomoProxyProviderInfo {
  name: string;
  vehicle_type: string;
  proxy_count: number;
  updated_at?: string | null;
  subscription_info?: MihomoProviderSubscriptionInfo | null;
}

export interface MihomoRuleProviderInfo {
  name: string;
  vehicle_type: string;
  behavior: string;
  format?: string | null;
  rule_count: number;
  updated_at?: string | null;
}

export type DirectBlockReason =
  | "direct_mode"
  | "target_direct"
  | "group_selected_direct"
  | "global_selected_direct"
  | "stale_target"
  | "no_effective_proxy";

export interface RuleDirectBlockInfo {
  rule_id: string;
  reason: DirectBlockReason;
  target?: string | null;
  detail: string;
}

export interface BrokenCustomProxyInfo {
  id: string;
  reason: string;
}

export type CustomProxyGroupType =
  | "select"
  | "fallback"
  | "url_test"
  | "load_balance";

export type LoadBalanceStrategy =
  | "consistent_hashing"
  | "round_robin"
  | "sticky_sessions";

export interface CustomProxyGroupSource {
  profile_id?: string | null;
  include_filter?: string | null;
  exclude_filter?: string | null;
  include_providers?: boolean;
}

export interface CustomProxyGroupConfig {
  id: string;
  name: string;
  group_type: CustomProxyGroupType;
  members: string[];
  sources?: CustomProxyGroupSource[];
  interval_secs?: number | null;
  tolerance_ms?: number | null;
  strategy?: LoadBalanceStrategy | null;
}

export type CustomProxyGroupRuntimeState = "healthy" | "degraded" | "broken";

export interface CustomProxyGroupRuntimeStatus {
  id: string;
  name: string;
  state: CustomProxyGroupRuntimeState;
  missing_members: string[];
  expanded_member_count?: number;
  expanded_provider_count?: number;
  source_warnings?: string[];
  reason?: string | null;
}

export interface CustomProxyGroupSourcePreviewEntry {
  profile_id?: string | null;
  source_label: string;
  missing_profile: boolean;
  matched_count: number;
  matched_nodes: string[];
  include_error?: string | null;
  exclude_error?: string | null;
  include_providers?: boolean;
  provider_count?: number;
  provider_names?: string[];
  provider_preview_matched_count?: number;
  provider_preview_nodes?: string[];
  provider_warnings?: string[];
}

export interface CustomProxyGroupSourcesPreview {
  per_source: CustomProxyGroupSourcePreviewEntry[];
  total_dynamic_count: number;
  raw_dynamic_match_count?: number;
  total_combined_count: number;
  total_provider_count?: number;
  total_provider_preview_count?: number;
  truncated: boolean;
  members_truncated?: boolean;
  providers_truncated?: boolean;
  has_errors: boolean;
  all_dynamic_nodes: string[];
}

export interface UserCustomProxyGroupInfo {
  id: string;
  name: string;
  group_type: CustomProxyGroupType;
  members: string[];
  sources?: CustomProxyGroupSource[];
  interval_secs?: number | null;
  tolerance_ms?: number | null;
  strategy?: LoadBalanceStrategy | null;
  privileged_bound: boolean;
}

export interface ParsedCustomProxyPreview {
  suggested_name?: string | null;
  mihomo_type: string;
  host: string;
  port: number;
  udp_enabled: boolean;
  tls: boolean;
  summary?: string | null;
  normalized_yaml: string;
}

export interface MihomoStatus {
  enabled: boolean;
  running: boolean;
  pid?: number | null;
  version?: string | null;
  binary_path?: string | null;
  binary_exists: boolean;
  bundled_binary_exists?: boolean | null;
  has_profile: boolean;
  active_profile_id?: string | null;
  active_profile_name?: string | null;
  active_profile_updated_at_ms?: number | null;
  active_routing_template_id?: string | null;
  active_routing_template_name?: string | null;
  runtime_config_generation?: number;
  active_rules_count?: number | null;
  profiles_count: number;
  internal_socks_port?: number | null;
  internal_dns_port?: number | null;
  internal_dns_ready?: boolean;
  nrpt_synced_policies?: DnsNameserverPolicyEntry[];
  controller_port?: number | null;
  mixed_port?: number | null;
  mixed_listen_addr?: string | null;
  mixed_firewall_rule_synced?: boolean;
  mixed_firewall_error?: string | null;
  lan_guard_active?: boolean;
  lan_guard_reason?: LanGuardReason | null;
  lan_guard_apply_error?: string | null;
  last_error?: string | null;
  stale_rule_bindings?: string[];
  broken_custom_proxies?: BrokenCustomProxyInfo[];
  custom_proxy_group_statuses?: CustomProxyGroupRuntimeStatus[];
  direct_blocked_rules?: RuleDirectBlockInfo[];
  system_updater_target_stale?: boolean;
  has_custom_binary?: boolean;
  core_source?: MihomoCoreSource;
  managed_core?: MihomoManagedCoreInfo | null;
  bundled_version?: string | null;
  core_recovery_pending?: boolean;
  telemetry?: MihomoTelemetry;
  custom_listeners_runtime?: CustomListenerRuntimeStatus[];
  config: MihomoConfig;
}

export interface ProxyServerConfig {
  id: string;
  name: string;
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username?: string | null;
  password?: string | null;
  udp_enabled: boolean;
  probe_target?: string | null;
  tls?: boolean;
  tls_server_name?: string | null;
  mihomo_type?: string | null;
  mihomo_node_yaml?: string | null;
  mihomo_node_summary?: string | null;
  dialer_proxy?: string | null;
}

export type MatchMode =
  | "executable_path"
  | "directory_prefix"
  | "process_name"
  | "package_family";

export type ProcessFilterCombineMode = "all" | "any";

export interface ProcessRuntimeFilter {
  cmdline_patterns: string[];
  cwd_prefixes: string[];
  combine_mode: ProcessFilterCombineMode;
}

export interface SystemUpdaterProxyConfig {
  enabled: boolean;
  target_override?: string | null;
  fallback_proxy_id?: string | null;
  bypass_microsoft_update: boolean;
}

export interface DirectBypassConfig {
  lan_targets: string[];
  exclude_default_gateway: boolean;
  allow_during_kill_switch: boolean;
}

export type WslProxyMode = "auto" | "transparent" | "port";

export interface WslProxyConfig {
  enabled: boolean;
  mode: WslProxyMode;
  target_override?: string | null;
  fallback_proxy_id?: string | null;
  proxy_dns: boolean;
  bypass_lan: boolean;
  port_enabled: boolean;
  port: number;
}

export type WslNetworkMode = "not_detected" | "nat" | "mirrored" | "unknown";

export type WslEffectiveMode =
  | "disabled"
  | "transparent_nat"
  | "port_only"
  | "transparent_and_port"
  | "waiting_for_wsl";

export interface WslAdapterInfo {
  name: string;
  if_idx: number;
  host_ip: string;
  subnet_cidr: string;
}

export interface WslRuntimeStatus {
  wsl_installed: boolean;
  detected_network_mode: WslNetworkMode;
  effective_mode: WslEffectiveMode;
  adapters: WslAdapterInfo[];
  transparent_active: boolean;
  active_port?: number | null;
  active_listen_ips: string[];
  firewall_rule_synced: boolean;
  target_stale: boolean;
  last_error?: string | null;
}

export type RuleAction =
  | { type: "proxy"; proxy_id: string }
  | { type: "direct" }
  | { type: "block" };

export type SplitLaneCombineMode = "any" | "all";

export type SplitLaneTarget =
  | { type: "builtin_auto" }
  | { type: "proxy"; mihomo_target: string }
  | { type: "direct" }
  | { type: "block" };

export interface FlowTargetCriteria {
  domains?: string[];
  domain_presets?: string[];
  ip_targets?: string[];
  ports?: string[];
}

export interface SplitLaneMatchCriteria {
  child_processes?: string[];
  domains?: string[];
  domain_presets?: string[];
  ip_targets?: string[];
  ports?: string[];
  combine_mode?: SplitLaneCombineMode;
}

export interface AppSplitLaneRule {
  id: string;
  name: string;
  enabled: boolean;
  criteria: SplitLaneMatchCriteria;
  target: SplitLaneTarget;
}

export type ExitDriftMode = "off" | "country" | "exact_ip";

export type ExitGuardAction =
  | { type: "alert_only" }
  | { type: "block" }
  | {
      type: "failover";
      fallback_target: string;
      block_if_fallback_fails?: boolean;
    };

export interface RuleExitGuardConfig {
  enabled: boolean;
  allowed_countries?: string[];
  required_ai_services?: string[];
  max_risk_score?: number | null;
  reject_datacenter?: boolean;
  drift_mode?: ExitDriftMode;
  pinned_ip?: string | null;
  pinned_country_code?: string | null;
  check_interval_minutes?: number;
  probe_error_threshold?: number;
  block_until_verified?: boolean;
  action?: ExitGuardAction;
}

export type RuleExitGuardPhase =
  | "idle"
  | "checking"
  | "healthy"
  | "alert"
  | "failover_active"
  | "tripped_block"
  | "paused";

export interface RuleExitGuardStatus {
  rule_id: string;
  phase: RuleExitGuardPhase;
  active_target?: string | null;
  reason?: string | null;
  consecutive_errors?: number;
  paused_until_ms?: number | null;
  last_probe?: ExitIpInfo | null;
  checked_at_ms?: number | null;
}

export type ExitGuardAlertKind =
  | "tripped_block"
  | "failover_active"
  | "alert"
  | "recovered";

export interface ExitGuardAlertEvent {
  id: number;
  rule_id: string;
  rule_name: string;
  kind: ExitGuardAlertKind;
  reason: string;
  fallback_target?: string | null;
  timestamp_ms: number;
}

export interface UiPrefsSummary {
  desktop_notifications_enabled: boolean;
  lightweight_mode: boolean;
  locale: string;
  theme_mode: string;
  theme_palette: string;
}

export interface AppRule {
  id: string;
  name: string;
  enabled: boolean;
  match_mode: MatchMode;
  pattern: string;
  include_children: boolean;
  kill_switch: boolean;
  action: RuleAction;
  mihomo_target?: string | null;
  allow_quic?: boolean;
  bypass_tailscale?: boolean;
  bypass_lan_direct?: boolean;
  split_lanes?: AppSplitLaneRule[];
  exit_guard?: RuleExitGuardConfig | null;
  process_filter?: ProcessRuntimeFilter | null;
  target_scope?: FlowTargetCriteria | null;
}

export interface RuleSaveResult {
  persisted: boolean;
  rule: AppRule;
  apply_error?: string | null;
}

export interface RulesBatchSaveResult {
  persisted: boolean;
  rules: AppRule[];
  apply_error?: string | null;
}

export interface RuleDeleteResult {
  persisted: boolean;
  rule_id: string;
  apply_error?: string | null;
}

export type DefaultAppPolicy =
  | { type: "direct" }
  | {
      type: "proxy";
      mihomo_target?: string | null;
      allow_quic?: boolean;
    }
  | { type: "block" };

export type GroupSelectionsState =
  | "fresh_blank"
  | "legacy_migrated_pending_capture"
  | "snapshot";

export interface ConfigPreset {
  id: string;
  name: string;
  default_app_policy: DefaultAppPolicy;
  rules: AppRule[];
  active_profile_id?: string | null;
  active_routing_template_id?: string | null;
  mihomo_mode: MihomoMode;
  group_selections: Record<string, string>;
  group_selections_state: GroupSelectionsState;
  allow_standard_user_switch: boolean;
  pending_selection_caller_elevated?: boolean | null;
  pending_unverified_groups?: string[];
  created_at_ms: number;
  updated_at_ms: number;
}

export interface ConfigPresetInput {
  id?: string | null;
  name: string;
  default_app_policy: DefaultAppPolicy;
  active_profile_id?: string | null;
  active_routing_template_id?: string | null;
  mihomo_mode: MihomoMode;
  allow_standard_user_switch: boolean;
}

export interface PresetSummary {
  id: string;
  name: string;
  is_builtin: boolean;
  is_active: boolean;
  default_app_policy: DefaultAppPolicy;
  rules_count: number;
  enabled_rules_count: number;
  active_profile_id?: string | null;
  active_profile_name?: string | null;
  active_routing_template_id?: string | null;
  active_routing_template_name?: string | null;
  mihomo_mode: MihomoMode;
  group_selections_count: number;
  group_selections_state: GroupSelectionsState;
  allow_standard_user_switch: boolean;
  profile_valid: boolean;
  template_valid: boolean;
  proxies_valid: boolean;
  reference_errors: string[];
  created_at_ms: number;
  updated_at_ms: number;
}

export interface PresetRegistrySnapshot {
  active_preset_id: string;
  revision: number;
  started_at_ms?: number;
  presets: PresetSummary[];
}

export interface PresetSwitchResult {
  committed: boolean;
  active_preset_id: string;
  apply_error?: string | null;
  warnings: string[];
}

export interface PresetSaveResult {
  persisted: boolean;
  preset: PresetSummary;
  revision: number;
  apply_error?: string | null;
}

export interface PresetDeleteResult {
  preset_id: string;
  revision: number;
}

export interface MinimalPresetItem {
  id: string;
  name: string;
  allow_standard_user_switch: boolean;
}

export interface PresetConcurrencyToken {
  expectedPresetId?: string | null;
  expectedRevision?: number | null;
}

export type AdapterMatchMode = "contains" | "exact";

export type NetworkProfileCategory = "public" | "private" | "domain";

export type NetworkTriggerCondition =
  | { type: "wifi_ssid"; ssid: string }
  | { type: "default_gateway"; gateway: string }
  | { type: "local_subnet"; cidr: string }
  | { type: "adapter"; name: string; match_mode: AdapterMatchMode }
  | { type: "dns_suffix"; suffix: string }
  | { type: "network_category"; category: NetworkProfileCategory };

export interface NetworkAutomationRule {
  id: string;
  enabled: boolean;
  name?: string | null;
  condition: NetworkTriggerCondition;
  target_preset_id: string;
  trusted_for_lan: boolean;
}

export type AutomationFallback =
  | "keep_current"
  | "switch_to_default"
  | "restore_previous";

export type LanGuardMode = "public_network_only" | "strict_trusted_only";

export interface LanGuardConfig {
  enabled: boolean;
  mode: LanGuardMode;
}

export type LanGuardReason =
  | "initializing"
  | "public_network"
  | "category_unavailable"
  | "untrusted_network";

export interface WifiAutomationRule {
  id: string;
  enabled: boolean;
  ssid: string;
  target_preset_id: string;
}

export interface AutomationConfig {
  enabled: boolean;
  fallback: AutomationFallback;
  rules: NetworkAutomationRule[];
  wifi_rules?: WifiAutomationRule[];
  lan_guard?: LanGuardConfig;
}

export interface ActiveNetworkAdapter {
  friendly_name: string;
  description: string;
  if_type: number;
  is_vpn_like: boolean;
  ipv4_cidrs: string[];
  ipv6_cidrs: string[];
  dns_suffix?: string | null;
}

export interface ConnectedNetworkProfile {
  name: string;
  category: NetworkProfileCategory;
}

export type NetworkCategoryProbeState =
  | {
      type: "resolved";
      categories: NetworkProfileCategory[];
      profiles: ConnectedNetworkProfile[];
    }
  | { type: "no_connected_network" }
  | { type: "unavailable"; reason: string };

export interface NetworkContextSnapshot {
  wlan_supported: boolean;
  wlan_state: WlanProbeState;
  gateways_v4: string[];
  gateways_error?: string | null;
  adapters: ActiveNetworkAdapter[];
  adapters_error?: string | null;
  category_state: NetworkCategoryProbeState;
}

export function getEffectiveAutomationRules(
  config?: AutomationConfig | null,
): NetworkAutomationRule[] {
  if (!config) return [];
  if (config.rules && config.rules.length > 0) {
    return config.rules;
  }
  if (config.wifi_rules && config.wifi_rules.length > 0) {
    return config.wifi_rules.map((r) => ({
      id: r.id,
      enabled: r.enabled,
      name: null,
      condition: { type: "wifi_ssid", ssid: r.ssid },
      target_preset_id: r.target_preset_id,
      trusted_for_lan: false,
    }));
  }
  return [];
}

export function hasEnabledWifiRule(config?: AutomationConfig | null): boolean {
  return getEffectiveAutomationRules(config).some(
    (r) => r.enabled && r.condition.type === "wifi_ssid",
  );
}

export type WlanProbeState =
  | { type: "connected"; ssids: string[] }
  | { type: "disconnected" }
  | { type: "unavailable"; reason: string };

export interface AutomationRuntimeStatus {
  wlan_supported: boolean;
  wlan_state?: WlanProbeState | null;
  current_ssids: string[];
  current_ssid?: string | null;
  last_matched_rule_id?: string | null;
  last_switched_preset_id?: string | null;
  last_switch_at_ms?: number | null;
  last_error?: string | null;
  network?: NetworkContextSnapshot | null;
  lan_guard_active?: boolean;
  lan_guard_reason?: LanGuardReason | null;
  lan_guard_apply_error?: string | null;
  pre_automation_preset_id?: string | null;
  has_enabled_wifi_rules?: boolean;
}

export interface AutomationRuntimeSummary {
  enabled: boolean;
  wlan_state?: WlanProbeState | null;
  current_ssids: string[];
  last_triggered_rule?: string | null;
  last_error?: string | null;
  lan_guard_enabled?: boolean;
  lan_guard_active?: boolean;
  lan_guard_reason?: LanGuardReason | null;
  lan_guard_apply_error?: string | null;
  has_enabled_wifi_rules?: boolean;
  network_categories?: NetworkProfileCategory[];
  network_context_revision?: number;
}

export interface AutomationStatusSnapshot {
  config: AutomationConfig;
  runtime: AutomationRuntimeStatus;
}

export interface AppConfig {
  engine_enabled: boolean;
  default_proxy_id?: string | null;
  default_app_policy?: DefaultAppPolicy;
  proxies: ProxyServerConfig[];
  custom_proxy_groups?: CustomProxyGroupConfig[];
  rules: AppRule[];
  block_ipv6_on_proxy: boolean;
  scan_app_dir_for_kill_switch: boolean;
  system_updater?: SystemUpdaterProxyConfig;
  wsl_proxy?: WslProxyConfig;
  custom_listeners?: CustomListenerConfig[];
  direct_bypass?: DirectBypassConfig;
}

export interface ProxyHealthStatus {
  proxy_id: string;
  healthy: boolean;
  latency_ms?: number | null;
  last_checked_ms: number;
  last_error?: string | null;
}

export type ExitIpNetworkType = "residential" | "datacenter" | "mobile" | "unknown";

export type AiServiceProbeStatus = "available" | "restricted" | "unknown" | "error";

export interface AiServiceProbeResult {
  service: string;
  status: AiServiceProbeStatus;
  country_code?: string | null;
  exit_ip?: string | null;
  latency_ms: number;
  detail?: string | null;
  region_inferred?: boolean;
}

export interface CachedExitProbeEntry {
  info: ExitIpInfo | null;
  ip_fetched_at_ms: number | null;
  ai_probes: AiServiceProbeResult[] | null;
  ai_fetched_at_ms: number | null;
  ai_legacy_unsupported: boolean;
}

export interface ExitIpInfo {
  ip: string;
  country?: string | null;
  country_code?: string | null;
  region?: string | null;
  city?: string | null;
  isp?: string | null;
  asn?: number | null;
  organization?: string | null;
  via_kind: string;
  via_label: string;
  mihomo_mode?: MihomoMode | null;
  provider: string;
  latency_ms: number;
  checked_at_ms: number;
  risk_score?: number | null;
  risk_provider?: string | null;
  network_type?: ExitIpNetworkType | null;
  is_native?: boolean | null;
  ai_probes?: AiServiceProbeResult[];
}

export interface DiagnosticsSnapshot {
  relay_port: number;
  nat_entries: number;
  udp_flows: number;
  cached_processes: number;
  active_jobs: number;
  total_connections: number;
  total_blocked: number;
  total_proxied: number;
}

export interface WfpFilterRecord {
  filter_id: number;
  name: string;
  layer: string;
  action: string;
  persistent: boolean;
  boottime: boolean;
  dynamic: boolean;
  weight?: number | null;
  legacy: boolean;
}

export interface RunningProcessInstance {
  pid: number;
  cmdline_preview?: string | null;
  cwd?: string | null;
}

export interface RunningProcessInfo {
  pid: number;
  pids?: number[];
  name: string;
  exe_path: string;
  instance_count: number;
  package_family_name?: string | null;
  instances?: RunningProcessInstance[];
}

export type InstalledAppKind = "msix" | "desktop";

export interface InstalledAppInfo {
  id: string;
  display_name: string;
  kind: InstalledAppKind;
  package_family_name?: string | null;
  exe_path?: string | null;
  aumid?: string | null;
  aumids?: string[];
  is_hidden_entry: boolean;
  aliases?: string[];
}

export type ResolvedRuleTargetKind = "executable_path" | "package_family";

export type ResolvedRuleSource =
  | "executable"
  | "windows_apps_exe"
  | "app_exec_alias"
  | "shortcut"
  | "msix_package_file";

export interface ResolvedRuleTarget {
  kind: ResolvedRuleTargetKind;
  pattern: string;
  suggested_name?: string | null;
  source: ResolvedRuleSource;
}

export type LiveLaneOutboundKind = "proxy" | "direct" | "block" | "unknown";

export interface LiveAppLane {
  id: string;
  rule_key: string;
  rule_name: string;
  app_name: string;
  exe_path: string;
  mihomo_target?: string | null;
  kill_switch: boolean;
  active_connections: number;
  proxied_connections?: number;
  direct_connections?: number;
  blocked_connections?: number;
  upload_bytes: number;
  download_bytes: number;
  outbound?: string | null;
  outbound_kind?: LiveLaneOutboundKind | null;
}

export interface CustomProxyGroupReferenceSummary {
  total_count: number;
  other_preset_count: number;
  active_rule_ref_counts?: Record<string, number>;
}

export interface EngineStatus {
  service_running: boolean;
  engine_enabled: boolean;
  windivert_loaded: boolean;
  windivert_error?: string | null;
  config_error?: string | null;
  wfp_active: boolean;
  persistent_kill_switch_rules: number;
  wfp_error?: string | null;
  wfp_filters?: WfpFilterRecord[];
  upstream_health: Record<string, ProxyHealthStatus>;
  active_tracked_pids: number;
  active_connections?: number | null;
  active_apps?: number | null;
  live_apps?: LiveAppLane[];
  rules_count?: number | null;
  enabled_rules_count?: number | null;
  kill_switch_rules_count?: number | null;
  builtin_proxy_kill_switch_rules_count?: number | null;
  total_connections?: number | null;
  total_proxied?: number | null;
  total_blocked?: number | null;
  privileged_proxy_ids?: string[];
  privileged_custom_proxy_group_ids?: string[];
  custom_proxy_group_refs?: Record<string, CustomProxyGroupReferenceSummary>;
  custom_listener_auth_ids?: string[];
  detected_default_gateways?: string[];
  user_scoped?: boolean;
  config: AppConfig;
  diagnostics?: DiagnosticsSnapshot | null;
  started_at_ms?: number;
  mihomo?: MihomoStatus;
  wsl_status?: WslRuntimeStatus;
  active_preset_id?: string;
  active_preset_name?: string;
  presets_revision?: number;
  active_default_policy?: DefaultAppPolicy;
  presets_count?: number;
  automation?: AutomationRuntimeSummary;
  exit_guard_statuses?: RuleExitGuardStatus[];
  exit_guard_alerts?: ExitGuardAlertEvent[];
}

export interface MinimalCustomListenerItem {
  id: string;
  name: string;
  protocol: InboundListenerProtocol;
  port: number;
  listen_scope: InboundListenScope;
  enabled: boolean;
  listening: boolean;
  blocked_by_fail_closed?: boolean;
}

export interface MinimalEngineStatus {
  service_running: boolean;
  engine_enabled: boolean;
  windivert_loaded: boolean;
  wfp_active: boolean;
  persistent_kill_switch_rules: number;
  builtin_proxy_kill_switch_rules_count?: number;
  mihomo_enabled: boolean;
  mihomo_running: boolean;
  mihomo_mode: MihomoMode;
  mixed_port_enabled: boolean;
  mixed_port?: number | null;
  mixed_allow_lan?: boolean;
  lan_guard_active?: boolean;
  lan_guard_reason?: LanGuardReason | null;
  lan_guard_apply_error?: string | null;
  started_at_ms: number;
  active_preset_id?: string;
  active_preset_name?: string;
  presets?: MinimalPresetItem[];
  presets_revision?: number | null;
  custom_listeners?: MinimalCustomListenerItem[];
}

export type BackendStartupPhase = "checking" | "starting" | "running" | "failed";
export type WindowsServiceState =
  | "not_installed"
  | "running"
  | "start_pending"
  | "stop_pending"
  | "stopped"
  | "disabled"
  | "other";

export interface BackendStartupStatus {
  seq: number;
  phase: BackendStartupPhase;
  error_code?: string | null;
  message?: string | null;
}

export type ThemeMode = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";
export type ThemePalette =
  | "default"
  | "atelier"
  | "spring"
  | "eve"
  | `custom:${string}`;
export type IconBackplate = "none" | "light" | "dark";

export interface ThemeSwatches {
  shell_bg: string;
  pane_bg: string;
  card_bg: string;
  text: string;
  accent: string;
  ok: string;
  warn: string;
  danger: string;
}

export interface ThemeWarning {
  code: string;
  variant?: string | null;
  message: string;
}

export interface InstalledCustomTheme {
  id: string;
  palette_id: ThemePalette;
  name: string;
  author?: string | null;
  version?: string | null;
  license?: string | null;
  description?: string | null;
  has_dark: boolean;
  has_light: boolean;
  dark_swatches: ThemeSwatches;
  light_swatches: ThemeSwatches;
  has_texture: boolean;
  tile_size_px?: number | null;
  css: string;
}

export interface CustomThemePreview {
  id: string;
  palette_id: ThemePalette;
  name: string;
  author?: string | null;
  version?: string | null;
  license?: string | null;
  description?: string | null;
  has_dark: boolean;
  has_light: boolean;
  dark_swatches: ThemeSwatches;
  light_swatches: ThemeSwatches;
  has_texture: boolean;
  tile_size_px?: number | null;
  will_overwrite: boolean;
  warnings: ThemeWarning[];
  canonical_json: string;
}

export interface DeleteCustomThemeResult {
  deleted_id: string;
  active_palette: ThemePalette;
  fallback_to_default: boolean;
}

export interface ResolvedAppIcon {
  dataUrl: string;
  backplate: IconBackplate;
}
export type Locale = "zh-CN" | "zh-TW" | "en" | "ru";

export type LineageInheritanceSource =
  | "direct_match"
  | "parent_chain"
  | "tombstone_bridge"
  | "nested_job_object"
  | "cli_run_session"
  | "shim_session"
  | "default_policy"
  | "unmatched";

export type ConnectionDiagnosticCode =
  | "quic_fallback_drop"
  | "upstream_udp_unsupported"
  | "ipv6_anti_leak_drop"
  | "ipv6_dns_redirect_drop"
  | "ipv6_strict_session_drop"
  | "kill_switch_core_offline"
  | "kill_switch_direct_blocked"
  | "stale_cross_profile_target"
  | "exit_guard_tripped"
  | "upstream_proxy_error"
  | "dns_fail_closed_drop"
  | "unmatched_direct";

export type ProcessLineageTreeKind =
  | "app_rule"
  | "cli_run_session"
  | "shim_session"
  | "default_policy"
  | "active_unmatched";

export interface ProcessLineageNode {
  pid: number;
  ppid: number;
  name: string;
  exe_path: string;
  alive: boolean;
  cmdline_redacted?: string | null;
  cwd?: string | null;
  inheritance_source: LineageInheritanceSource;
  effective_rule_id?: string | null;
  effective_rule_name?: string | null;
  effective_action: string;
  effective_target?: string | null;
  shim_name?: string | null;
  kill_switch: boolean;
  active_connections: number;
  recent_blocked: number;
  recent_domains?: string[];
  children?: ProcessLineageNode[];
}

export interface ProcessLineageTree {
  id: string;
  kind: ProcessLineageTreeKind;
  label: string;
  rule_id?: string | null;
  shim_name?: string | null;
  effective_action: string;
  effective_target?: string | null;
  kill_switch: boolean;
  total_live_processes: number;
  total_active_connections: number;
  total_recent_blocked: number;
  roots: ProcessLineageNode[];
}

export interface ProcessLineageSnapshot {
  generated_at_ms: number;
  trees: ProcessLineageTree[];
  truncated: boolean;
}

export interface ConnectionEvent {
  id: number;
  timestamp_ms: number;
  pid: number;
  process_name: string;
  process_path: string;
  root_process_name?: string | null;
  protocol: string;
  dst_ip: string;
  dst_port: number;
  domain_sni?: string | null;
  decision: string;
  rule_name?: string | null;
  error?: string | null;
  mihomo_outbound?: string | null;
  mihomo_rule?: string | null;
  mihomo_chains?: string[] | null;
  rule_id?: string | null;
  root_pid?: number | null;
  root_process_path?: string | null;
  split_lane_id?: string | null;
  split_lane_name?: string | null;
  shim_name?: string | null;
  inheritance_source?: LineageInheritanceSource | null;
  diagnostic_code?: ConnectionDiagnosticCode | null;
  preset_id?: string | null;
}

export interface ReleaseNoteEntry {
  version: string;
  tag: string;
  name: string;
  published_at?: string | null;
  prerelease: boolean;
  html_url: string;
  notes_zh?: string | null;
  notes_en?: string | null;
  notes_raw: string;
  notes_unavailable?: boolean;
}

export interface UpdateCheckResult {
  current_version: string;
  has_update: boolean;
  latest_version?: string | null;
  latest_tag?: string | null;
  latest_html_url?: string | null;
  asset_name?: string | null;
  asset_size?: number | null;
  releases: ReleaseNoteEntry[];
  current_release?: ReleaseNoteEntry | null;
  used_proxy_name?: string | null;
}

export type UpdateProgressPhase =
  | "downloading"
  | "verifying"
  | "extracting"
  | "launching_updater";

export interface UpdateProgressEvent {
  phase: UpdateProgressPhase;
  downloaded_bytes: number;
  total_bytes?: number | null;
  percent?: number | null;
}

export interface BackupUiPrefs {
  locale?: Locale | string | null;
  theme_mode?: ThemeMode | string | null;
  theme_palette?: ThemePalette | string | null;
  auto_check_update?: boolean | null;
  include_prerelease?: boolean | null;
  update_use_proxy?: boolean | null;
  lightweight_mode?: boolean | null;
  proxy_groups_default_collapsed?: boolean | null;
  desktop_notifications_enabled?: boolean;
}

export interface BackupWarning {
  code: string;
  message: string;
}

export interface BackupEnvelopeInfo {
  schema_version: number;
  min_reader_schema: number;
  app_version: string;
  exported_at_ms: number;
  encrypted: boolean;
  includes_secrets: boolean;
  compatible: boolean;
  newer_version: boolean;
  incompatibility_reason?: string | null;
}

export interface PickedBackupFile {
  file_name: string;
  json_content: string;
  info: BackupEnvelopeInfo;
}

export interface BackupPreview {
  envelope: BackupEnvelopeInfo;
  rules_count: number;
  custom_proxies_count: number;
  custom_rules_count: number;
  includes_profiles: boolean;
  profiles_count: number;
  mihomo_enabled: boolean;
  engine_enabled: boolean;
  dns_scope: DnsProxyScope;
  ui_prefs?: BackupUiPrefs | null;
  warnings: BackupWarning[];
  unknown_fields: string[];
  skipped_items: string[];
  missing_local_paths: string[];
  proxies_missing_passwords: string[];
}

export interface BackupImportResult {
  rules_imported: number;
  custom_proxies_imported: number;
  custom_rules_imported: number;
  profiles_imported: number;
  profiles_preserved_existing: boolean;
  ui_prefs?: BackupUiPrefs | null;
  rollback_backup_path?: string | null;
  warnings: BackupWarning[];
}

export const TRAFFIC_MIXED_PORT_KEY = "__mixed_port__";
export const TRAFFIC_SYSTEM_UPDATER_KEY = "__system_updater__";
export const TRAFFIC_WSL_PROXY_KEY = "__wsl_proxy__";
export const TRAFFIC_CUSTOM_LISTENER_PREFIX = "__inbound__:";
export const TRAFFIC_APP_RULES_SUMMARY_KEY = "__app_rules_summary__";
export const TRAFFIC_RUN_SESSION_KEY = "__cli_run__";
export const TRAFFIC_DEFAULT_POLICY_KEY = "__default_policy__";
export const TRAFFIC_OTHER_DOMAINS_KEY = "__other_domains__";
export const TRAFFIC_UNRESOLVED_DOMAIN_KEY = "__unresolved_domain__";

export function parseTrafficCustomListenerKey(key?: string | null): string | null {
  if (!key) return null;
  const trimmed = key.trim();
  if (!trimmed.startsWith(TRAFFIC_CUSTOM_LISTENER_PREFIX)) return null;
  const hex = trimmed.slice(TRAFFIC_CUSTOM_LISTENER_PREFIX.length);
  if (!/^[0-9a-f]{32}$/i.test(hex)) return null;
  const lower = hex.toLowerCase();
  return `${lower.slice(0, 8)}-${lower.slice(8, 12)}-${lower.slice(12, 16)}-${lower.slice(16, 20)}-${lower.slice(20)}`;
}

export type TrafficRange =
  | "today"
  | "yesterday"
  | "last_24h"
  | "this_month"
  | "last_month"
  | "last_30d";

export interface TrafficBucketWindow {
  start_hour_epoch: number;
  end_hour_epoch: number;
}

export interface TrafficBucketPoint {
  start_hour_epoch: number;
  end_hour_epoch: number;
  upload_bytes: number;
  download_bytes: number;
  connections: number;
}

export interface TrafficAppStat {
  app_key: string;
  app_name: string;
  exe_path: string;
  upload_bytes: number;
  download_bytes: number;
  connections: number;
}

export interface TrafficDomainStat {
  domain: string;
  upload_bytes: number;
  download_bytes: number;
  connections: number;
}

export interface TrafficRuleStat {
  rule_key: string;
  rule_name: string;
  upload_bytes: number;
  download_bytes: number;
  connections: number;
  apps: TrafficAppStat[];
  domains?: TrafficDomainStat[];
}

export interface TrafficProxyStat {
  proxy_name: string;
  upload_bytes: number;
  download_bytes: number;
  connections: number;
}

export interface TrafficStatsSnapshot {
  total_upload_bytes: number;
  total_download_bytes: number;
  total_connections: number;
  buckets: TrafficBucketPoint[];
  rules: TrafficRuleStat[];
  proxies: TrafficProxyStat[];
  apps: TrafficAppStat[];
  domains?: TrafficDomainStat[];
}

export interface CliEntrypointStatus {
  cli_exists: boolean;
  install_dir: string;
}

export type ShimIssueSeverity = "error" | "warning" | "info";

export interface ShimConfig {
  name: string;
  enabled: boolean;
  target_command: string;
  mihomo_target?: string | null;
  proxy_selector?: string | null;
  fail_closed: boolean;
  include_children: boolean;
  allow_quic: boolean;
  bypass_tailscale: boolean;
  bypass_lan_direct: boolean;
  extra_args: string[];
  cwd?: string | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface ShimManifest {
  schema_version: number;
  cli_version: string;
  cli_sha256?: string | null;
  shims: ShimConfig[];
}

export interface ShimPathStatus {
  shims_dir: string;
  hkcu_enabled: boolean;
  effective_in_process_path: boolean;
  shims_dir_exists: boolean;
  hkcu_position?: number | null;
  shadowed_by_system_path_shims: string[];
}

export interface ShimDiagnosticIssue {
  severity: ShimIssueSeverity;
  code: string;
  shim_name?: string | null;
  message: string;
  detail?: string | null;
  path?: string | null;
  target_command?: string | null;
  error?: string | null;
  path_position?: number | null;
  locked?: boolean | null;
}

export interface ShimDoctorReport {
  shims_dir: string;
  cli_source_path?: string | null;
  cli_source_sha256?: string | null;
  cli_source_version: string;
  path_status: ShimPathStatus;
  healthy: boolean;
  outdated_shims: string[];
  missing_binary_shims: string[];
  missing_target_shims: string[];
  shadowed_shims: string[];
  resolved_targets: Record<string, string | null>;
  issues: ShimDiagnosticIssue[];
}

export interface DiscoveredCliTool {
  name: string;
  display_name: string;
  command_path: string;
  extension: string;
  is_batch: boolean;
  shadowed_by_system_path: boolean;
  system_path_hit?: string | null;
  already_shimmed: boolean;
}

export interface ShimCommandCandidate {
  command_path: string;
  extension: string;
  is_batch: boolean;
  source: string;
  shadowed_by_system_path: boolean;
}

export interface ShimSaveInput {
  original_name?: string | null;
  overwrite?: boolean;
  expected_updated_at_ms?: number | null;
  config: ShimConfig;
  auto_detect_target: boolean;
}

export interface ShimSnapshot {
  manifest: ShimManifest;
  path_status: ShimPathStatus;
  doctor: ShimDoctorReport;
  discovered_tools: DiscoveredCliTool[];
}
