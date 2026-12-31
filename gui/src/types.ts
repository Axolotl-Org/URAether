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

export interface MultiCoreConfig {
  listen: ListenConfig;
  sniff: boolean;
  default_core: string;
  state_dir?: string | null;
  cores: CoreProfile[];
  groups: ProxyGroup[];
  rules: string[];
}

export interface GuiSettings {
  aether_bin?: string | null;
  urnetwork_bin?: string | null;
}

export interface BootstrapInfo {
  config_path: string;
  aether_bin: string | null;
  urnetwork_bin: string | null;
  settings: GuiSettings;
  system_proxy_enabled: boolean;
  engine_running: boolean;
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

export interface UrnetRegisterArgs {
  apiUrl?: string;
  userName: string;
  userAuth: string;
  password: string;
  networkName: string;
  referralCode?: string;
  terms: boolean;
  useLocalProxy?: boolean;
}

export interface UrnetRegisterResponse {
  status: "verified" | "verification_required";
  by_jwt: string | null;
  network_name: string | null;
  user_auth: string | null;
  send_error: string | null;
  seedphrase: string | null;
}

export interface UrnetVerifyResponse {
  by_jwt: string;
}

export type PageId = "dashboard" | "cores" | "rules" | "logs" | "settings";
