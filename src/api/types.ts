// Field names are snake_case on purpose:
// they mirror the JSON that the Rust side serialises. Keep in sync with contract.md.

export type GuardState =
  "On" | "Off" | "Partial" | "LegacyActive" | "LegacyInactive" | "Unsupported" | "Unknown";

export type ProtectionBackend = "group_policy" | "wfp";
export type CoreMode = "external_v2rayn" | "managed_mihomo";
export type DnsMode = "clean_doh" | "system";
export type CoreLogLevel = "silent" | "error" | "warning" | "info" | "debug";
export type TunStack = "mixed" | "gvisor";

/** Why an active guard may not hold as expected; absent when there is none. */
export type StatusWarning = "core_routing" | "foreign_hard_permit" | "outdated_policy";

export type Status = {
  state: GuardState;
  adapter_up: boolean;
  active_backend?: ProtectionBackend;
  /** Unix time in ms of the read that produced this status. */
  checked_at: number;
  warnings?: StatusWarning[];
};

export type Settings = {
  client_path: string;
  adapter: string;
  proxy_port: number;
  protection_backend: ProtectionBackend;
  core_mode: CoreMode;
  core_path: string;
  controller_port: number;
  dns_mode: DnsMode;
  bypass_ru_direct: boolean;
  bypass_lan_direct: boolean;
  log_level: CoreLogLevel;
  tun_stack: TunStack;
  route_exclude_addresses: string[];
};

export type SubscriptionSummary = {
  id: string;
  name: string;
  host_hint: string;
  enabled: boolean;
  updated_at: number;
  node_count: number;
  last_error: string | null;
};

export type NodeSummary = {
  id: string;
  name: string;
  source_id: string;
  protocol: string;
  server_hint: string;
};

export type ProfilesView = {
  subscriptions: SubscriptionSummary[];
  nodes: NodeSummary[];
  active_node_id: string | null;
  v2raytun_available: boolean;
  v2rayn_mixin_available: boolean;
};

export type ImportReport = {
  added_nodes: number;
  added_subscriptions: number;
  skipped: number;
  note: string | null;
};

export type ManagedCoreStatus = {
  running: boolean;
  version: string | null;
  active_proxy: string | null;
  controller_port: number;
  proxy_port: number;
  adapter: string;
  core_installed: boolean;
  core_path: string;
  node_count: number;
  last_error: string | null;
  installed_for_all_users: boolean;
  tun_stack: TunStack;
  route_exclude_count: number;
};

export type MixinImportReport = {
  source_path: string;
  added_rules: number;
  route_exclude_count: number;
  added_nodes: number;
  tun_stack: TunStack;
};

export type ProvisionResult = {
  core_path: string;
  copied_wintun: boolean;
  source: string;
};

export type ConnectionRouteKind = "direct" | "proxy" | "reject";

export type LiveConnection = {
  id: string;
  process: string;
  process_path: string;
  host: string;
  destination_ip: string;
  destination_port: string;
  network: string;
  rule: string;
  rule_payload: string;
  chains: string[];
  route_kind: ConnectionRouteKind;
  direct_internet: boolean;
  upload: number;
  download: number;
  start: string;
};

export type DirectExitRecord = {
  key: string;
  process: string;
  host: string;
  destination_ip: string;
  destination_port: string;
  rule: string;
  hits: number;
  first_seen: number;
  last_seen: number;
};

export type ProcessTraffic = {
  process: string;
  connections: number;
  direct_count: number;
  upload: number;
  download: number;
};

export type LogLevel = "error" | "warn" | "info";

export type CoreLogEntry = {
  level: LogLevel;
  time: string;
  message: string;
};

export type TrafficSnapshot = {
  controller_reachable: boolean;
  upload_total: number;
  download_total: number;
  connections: LiveConnection[];
  direct_internet_count: number;
  proxy_count: number;
  reject_count: number;
  direct_history: DirectExitRecord[];
  top_processes: ProcessTraffic[];
  logs: CoreLogEntry[];
  error_count: number;
  warn_count: number;
  log_level: CoreLogLevel;
  log_file_bytes: number;
  checked_at: number;
};

export type ProbeStatus = "ok" | "warn" | "fail";

export type ServiceProbe = {
  id: string;
  label: string;
  status: ProbeStatus;
  http_code: number;
  latency_ms: number;
  detail: string;
};

export type EgressGeo = {
  ip: string;
  country: string | null;
  country_code: string | null;
  city: string | null;
  isp: string | null;
};

export type HealthReport = {
  checked_at: number;
  system_egress: EgressGeo | null;
  proxy_ip: string | null;
  ip_matches: boolean | null;
  cloudflare_loc: string | null;
  cloudflare_colo: string | null;
  dns_status: ProbeStatus;
  dns_detail: string;
  ipv6_leak: boolean;
  ipv6_detail: string;
  services: ServiceProbe[];
  download_mbps: number | null;
  speed_detail: string | null;
};
export type ConfigSnapshot = { settings: Settings; rules: string[] | null };

export type CheckId =
  "client" | "core" | "mixin" | "client_running" | "proxy" | "controller" | "adapter" | "tun" | "mode";

/** `skip` means the check could not run because a prerequisite failed. */
export type CheckStatus = "ok" | "fail" | "warn" | "skip";
export type Check = { id: CheckId; status: CheckStatus; detail: string | null };

export type ProxyGroup = { name: string; kind: string; now: string | null };
export type CoreInfo = {
  version: string | null;
  mode: string | null;
  tun_enabled: boolean;
  tun_device: string | null;
  groups: ProxyGroup[];
};

export type Diagnosis = {
  checks: Check[];
  /** Every check except `mixin` and `client_running` is `ok`. */
  ready: boolean;
  /** `null` when the Mihomo controller is unreachable. */
  core: CoreInfo | null;
  checked_at: number;
};

export type CoreRulesState = {
  state: "applied" | "pending" | "unknown";
  detail: string | null;
};

export type ProtectionAction = "enable" | "disable" | "clean_legacy";

export type ProgressStage =
  | "preflight"
  | "elevate"
  | "settings"
  | "tun"
  | "egress"
  | "backup"
  | "apply"
  | "policy"
  | "verify"
  | "restore"
  | "cleanup"
  | "done"
  | "failed";

export type Progress = { action: ProtectionAction; stage: ProgressStage; at: number };

export type ClientDetection = {
  settings: Settings | null;
  /** Other v2rayN.exe paths that were found. */
  candidates: string[];
  note: string | null;
};

// Process groups (unchanged from 0.4).
export type SelectorKind = "name" | "path" | "package_family" | "argument" | "service";
export type Selector = { kind: SelectorKind; value: string; image?: string };
export type ProcessGroup = {
  id: string;
  title: string;
  selectors: Selector[];
  includes: string[];
};
export type ProcessGroupsConfig = { groups: ProcessGroup[] };
export type ProcessNetworkState = "off" | "blocked" | "partial";
export type ProcessInfo = { pid: number; name: string; owned: boolean };
export type ServiceOutcome = { name: string; status: string; error?: string | null };
export type Outcome = {
  matched: ProcessInfo[];
  caller_in_group?: boolean;
  stopped?: ProcessInfo[];
  remaining?: ProcessInfo[];
  complete?: boolean;
  services: ServiceOutcome[];
};

export type UpdateInfo = {
  current_version: string;
  latest_version: string | null;
  update_available: boolean;
  tag_name: string | null;
  release_url: string;
  notes: string;
  published_at: string | null;
  asset_name: string | null;
  asset_url: string | null;
  asset_size: number | null;
  expected_sha256: string | null;
};

/** Payloads of the events the backend emits. */
export type EventMap = {
  "guard-state": Status;
  "guard-config": ConfigSnapshot;
  "guard-progress": Progress;
};

/** Argument shape of every backend command, keyed by command name. */
export type CommandMap = {
  load_settings: { args: undefined; result: Settings };
  save_settings: { args: { settings: Settings; original: Settings }; result: null };
  config_snapshot: { args: undefined; result: ConfigSnapshot };
  recover_routing_draft: { args: undefined; result: string[] | null };
  load_rules: { args: undefined; result: string[] };
  save_rules: { args: { rules: string[]; original: string[]; settings: Settings }; result: null };
  vpn_targets: { args: undefined; result: string[] };
  pick_exe: { args: undefined; result: string | null };
  open_client: { args: undefined; result: null };
  load_process_groups: { args: undefined; result: ProcessGroupsConfig };
  save_process_groups: { args: { config: ProcessGroupsConfig; original: ProcessGroupsConfig }; result: null };
  run_process_group: { args: { id: string; stop: boolean; original: ProcessGroupsConfig }; result: Outcome };
  process_network_states: { args: undefined; result: Record<string, ProcessNetworkState> };
  set_process_network: {
    args: { id: string; blocked: boolean; original: ProcessGroupsConfig };
    result: null;
  };
  change_protection: { args: { action: ProtectionAction }; result: null };
  guard_status: { args: undefined; result: Status };
  diagnose: { args: undefined; result: Diagnosis };
  core_rules_state: { args: undefined; result: CoreRulesState };
  reload_core: { args: undefined; result: CoreRulesState };
  detect_client: { args: undefined; result: ClientDetection };
  set_window_visible: { args: { visible: boolean }; result: null };
  profiles_load: { args: undefined; result: ProfilesView };
  profiles_import_text: { args: { text: string }; result: [ProfilesView, ImportReport] };
  profiles_add_subscription: {
    args: { name: string | null; url: string };
    result: [ProfilesView, ImportReport];
  };
  profiles_refresh_subscription: { args: { id: string }; result: [ProfilesView, ImportReport] };
  profiles_delete_subscription: { args: { id: string }; result: ProfilesView };
  profiles_delete_node: { args: { id: string }; result: ProfilesView };
  profiles_select_node: { args: { id: string }; result: ProfilesView };
  profiles_import_v2raytun: { args: undefined; result: [ProfilesView, ImportReport] };
  profiles_ping_node: { args: { id: string }; result: number };
  managed_core_status: { args: undefined; result: ManagedCoreStatus };
  managed_core_provision: { args: { sourcePath: string | null }; result: ProvisionResult };
  managed_core_start: { args: undefined; result: ManagedCoreStatus };
  managed_core_stop: { args: undefined; result: ManagedCoreStatus };
  managed_core_import_mixin: { args: { path: string | null }; result: MixinImportReport };
  traffic_snapshot: { args: undefined; result: TrafficSnapshot };
  traffic_close_connection: { args: { id: string }; result: null };
  traffic_close_all: { args: undefined; result: null };
  traffic_quick_route: { args: { kind: string; value: string; target: string }; result: string[] };
  health_check: { args: { includeSpeed: boolean }; result: HealthReport };
  set_core_log_level: { args: { level: CoreLogLevel }; result: CoreLogLevel };
  clear_core_log: { args: undefined; result: null };
  clear_direct_history: { args: undefined; result: null };
  mcp_command_path: { args: undefined; result: string };
  check_update: { args: undefined; result: UpdateInfo };
  install_update: {
    args: { assetUrl: string; assetName: string; expectedSha256: string | null };
    result: string;
  };
};

export type Command = keyof CommandMap;
