export type CoreKind =
  | "masque"
  | "wireguard"
  | "gool"
  | "mim"
  | "psiphon"
  | "tor"
  | "urnetwork"
  | "socks5"
  | "http";

export interface UrNetworkOptions {
  endpoint?: string | null;
  binary?: string | null;
  auth_code?: string | null;
  jwt?: string | null;
  user_auth?: string | null;
  password?: string | null;
  country?: string | null;
  region?: string | null;
  city?: string | null;
  provider_id?: string | null;
  api_url?: string | null;
  platform_url?: string | null;
  socks_user?: string | null;
  socks_password?: string | null;
  ready_secs?: number | null;
  pool_size?: number | null;
  active_workers?: number | null;
  probe_interval_secs?: number | null;
  rotate_interval_secs?: number | null;
  probe_url?: string | null;
  exclude_countries?: string[] | null;
}

export interface UrWorkerSnapshot {
  id: string;
  label: string;
  healthy: boolean;
  active: boolean;
  rtt_ms: number | null;
  consecutive_failures: number;
  port: number;
}

export interface UrPoolSnapshot {
  mode: "global" | "location" | "pinned" | "endpoint" | string;
  active_node: string | null;
  active_rtt_ms: number | null;
  healthy_workers: number;
  total_workers: number;
  candidate_count: number;
  workers: UrWorkerSnapshot[];
}

export interface PsiphonOptions {
  region?: string | null;
  mode?: string | null;
  binary?: string | null;
}

export interface CoreProfile {
  name: string;
  kind: CoreKind;
  enabled: boolean;
  transport?: string | null;
  ip_version?: string | null;
  scan?: string | null;
  config_file?: string | null;
  url?: string | null;
  extra_args?: string[];
  urnetwork?: UrNetworkOptions | null;
  psiphon?: PsiphonOptions | null;
}

export type GroupType = "select" | "fallback";

export interface ProxyGroup {
  name: string;
  type: GroupType;
  proxies: string[];
}

export interface ListenConfig {
  socks: string;
  http?: string | null;
  api?: string | null;
}

export interface GeoDataConfig {
  geoip_path?: string | null;
  geosite_path?: string | null;
  geoip_url?: string | null;
  geosite_url?: string | null;
}

export interface GeoDbInfo {
  loaded: boolean;
  source: string;
  path: string | null;
  entries_count: number;
  file_size: number;
  modified_secs: number | null;
}

export interface GeoDataStatus {
  geoip: GeoDbInfo;
  geosite: GeoDbInfo;
  default_geoip_url: string;
  default_geosite_url: string;
}

export interface TunConfig {
  enabled: boolean;
  name: string;
  address: string;
  address_v6?: string | null;
  mtu: number;
  auto_route: boolean;
  dns: string[];
  exclude_routes?: string[];
  dns_hijack: boolean;
  wintun_dll?: string | null;
}

export interface MultiCoreConfig {
  listen: ListenConfig;
  sniff: boolean;
  default_core: string;
  tun?: TunConfig;
  state_dir?: string | null;
  geodata?: GeoDataConfig | null;
  cores: CoreProfile[];
  groups: ProxyGroup[];
  rules: string[];
}

export interface GuiSettings {
  aether_bin?: string | null;
  urnetwork_bin?: string | null;
  geoip_path?: string | null;
  geosite_path?: string | null;
}

export interface BootstrapInfo {
  config_path: string;
  aether_bin: string | null;
  urnetwork_bin: string | null;
  settings: GuiSettings;
  system_proxy_enabled: boolean;
  engine_running: boolean;
  is_elevated?: boolean;
  tun_active?: boolean;
  auto_tun_requested?: boolean;
}

export interface EngineStatus {
  running: boolean;
  process_running?: boolean;
  version?: string;
  uptime_secs: number;
  socks_addr?: string | null;
  http_addr?: string | null;
  api_addr?: string | null;
  total_tx: number;
  total_rx: number;
  active_conns: number;
  rules_count: number;
  cores_count: number;
  system_proxy_enabled: boolean;
  tun_active?: boolean;
  tun_name?: string | null;
  tun_address?: string | null;
  tun_error?: string | null;
  is_elevated?: boolean;
}

export interface CoreSnapshot {
  name: string;
  kind: CoreKind;
  enabled: boolean;
  status: "stopped" | "starting" | "running" | "degraded" | "error";
  port: number | null;
  endpoint: string | null;
  tx_bytes: number;
  rx_bytes: number;
  active_conns: number;
  restarts: number;
  last_error: string | null;
  urnetwork_pool?: UrPoolSnapshot | null;
}

export interface GroupSnapshot {
  name: string;
  type: GroupType;
  proxies: string[];
  selected: string;
  resolved: string;
}

export interface LogEntry {
  id: number;
  ts: string;
  level: string;
  source: string;
  message: string;
}

export interface ConnectionEntry {
  id: number;
  seq: number;
  ts: string;
  proto: string;
  host: string;
  port: number;
  ip: string | null;
  reverse_domain: string | null;
  dest: string;
  rule: string;
  allow_resolve: boolean;
}

export interface RulePreset {
  id: string;
  name: string;
  description: string;
  rules: string[];
}

export interface RuleParseError {
  line: number;
  text: string;
  message: string;
}

export interface RuleTestResult {
  host: string;
  port: number;
  target: string;
  resolved: string | null;
  matched_rule_index: number | null;
  matched_rule: string | null;
}

export interface UrnetPassphraseCreateResponse {
  by_jwt: string;
  seedphrase: string;
  network_name: string | null;
}

export interface UrnetPassphraseLoginResponse {
  by_jwt: string;
}

export type PageId = "dashboard" | "cores" | "rules" | "connections" | "logs" | "settings";
