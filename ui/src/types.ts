export const BUILTIN_MIHOMO_PROXY_ID = "00000000-0000-4000-8000-6d69686f6d6f";

export type ProxyProtocol = "socks5" | "http";

export type MihomoMode = "rule" | "global" | "direct";

export interface MihomoConfig {
  enabled: boolean;
  custom_binary_path?: string | null;
  mode: MihomoMode;
  mixed_port_enabled: boolean;
  mixed_port: number;
  active_profile_name?: string | null;
}

export interface MihomoStatus {
  enabled: boolean;
  running: boolean;
  pid?: number | null;
  version?: string | null;
  binary_path?: string | null;
  binary_exists: boolean;
  has_profile: boolean;
  active_profile_name?: string | null;
  internal_socks_port?: number | null;
  controller_port?: number | null;
  mixed_port?: number | null;
  last_error?: string | null;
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
}

export type MatchMode = "executable_path" | "directory_prefix" | "process_name";

export type RuleAction =
  | { type: "proxy"; proxy_id: string }
  | { type: "direct" }
  | { type: "block" };

export interface AppRule {
  id: string;
  name: string;
  enabled: boolean;
  match_mode: MatchMode;
  pattern: string;
  include_children: boolean;
  kill_switch: boolean;
  action: RuleAction;
}

export interface AppConfig {
  engine_enabled: boolean;
  default_proxy_id?: string | null;
  proxies: ProxyServerConfig[];
  rules: AppRule[];
  block_ipv6_on_proxy: boolean;
  scan_app_dir_for_kill_switch: boolean;
}

export interface ProxyHealthStatus {
  proxy_id: string;
  healthy: boolean;
  latency_ms?: number | null;
  last_checked_ms: number;
  last_error?: string | null;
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

export interface RunningProcessInfo {
  pid: number;
  pids?: number[];
  name: string;
  exe_path: string;
  instance_count: number;
}

export interface EngineStatus {
  service_running: boolean;
  engine_enabled: boolean;
  windivert_loaded: boolean;
  windivert_error?: string | null;
  wfp_active: boolean;
  persistent_kill_switch_rules: number;
  wfp_filters?: WfpFilterRecord[];
  upstream_health: Record<string, ProxyHealthStatus>;
  active_tracked_pids: number;
  config: AppConfig;
  diagnostics?: DiagnosticsSnapshot | null;
  mihomo?: MihomoStatus;
}

export type BackendStartupPhase = "checking" | "starting" | "running" | "failed";
export type WindowsServiceState =
  | "not_installed"
  | "running"
  | "start_pending"
  | "stop_pending"
  | "stopped"
  | "other";

export interface BackendStartupStatus {
  seq: number;
  phase: BackendStartupPhase;
  error_code?: string | null;
  message?: string | null;
}

export type ThemeMode = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";
export type Locale = "zh-CN" | "zh-TW" | "en";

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
