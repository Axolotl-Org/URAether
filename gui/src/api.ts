import { invoke } from "@tauri-apps/api/core";
import type {
  BootstrapInfo,
  ConnectionEntry,
  CoreSnapshot,
  EngineStatus,
  GeoDataStatus,
  GroupSnapshot,
  GuiSettings,
  LogEntry,
  MultiCoreConfig,
  RuleParseError,
  RulePreset,
  RuleTestResult,
  UrnetPassphraseCreateResponse,
  UrnetPassphraseLoginResponse,
} from "./types";

export const api = {
  getBootstrapInfo: () => invoke<BootstrapInfo>("get_bootstrap_info"),
  saveGuiSettings: (settings: GuiSettings) =>
    invoke<BootstrapInfo>("save_gui_settings", { settings }),
  loadConfig: () => invoke<MultiCoreConfig>("load_config"),
  loadConfigYaml: () => invoke<string>("load_config_yaml"),
  saveConfig: (config: MultiCoreConfig) => invoke<void>("save_config", { config }),
  saveConfigYaml: (yaml: string) =>
    invoke<MultiCoreConfig>("save_config_yaml", { yaml }),
  startEngine: () => invoke<EngineStatus>("start_engine"),
  stopEngine: () => invoke<void>("stop_engine"),
  restartEngine: () => invoke<EngineStatus>("restart_engine"),
  getEngineStatus: () => invoke<EngineStatus>("get_engine_status"),
  getCores: () => invoke<{ cores: CoreSnapshot[] }>("get_cores"),
  getGroups: () => invoke<{ groups: GroupSnapshot[] }>("get_groups"),
  restartCore: (name: string) =>
    invoke<{ ok: boolean; error?: string }>("restart_core", { name }),
  rotateCore: (name: string) =>
    invoke<{ ok: boolean; message?: string; error?: string }>("rotate_core", { name }),
  selectGroup: (group: string, member: string) =>
    invoke<{ ok: boolean; error?: string }>("select_group", { group, member }),
  getLogs: (since?: number, limit?: number) =>
    invoke<{ logs: LogEntry[] }>("get_logs", { since, limit }),
  getConnections: (since?: number, limit?: number) =>
    invoke<{ connections: ConnectionEntry[]; seq: number }>("get_connections", {
      since,
      limit,
    }),
  clearConnections: () => invoke<{ ok: boolean }>("clear_connections"),
  getRules: () =>
    invoke<{ rules: string[]; default_core: string }>("get_rules"),
  updateRules: (rules: string[], defaultCore?: string) =>
    invoke<{
      ok: boolean;
      count?: number;
      hot_reloaded?: boolean;
      errors?: RuleParseError[];
    }>("update_rules", { rules, defaultCore }),
  validateRuleLine: (line: string) =>
    invoke<{
      raw: string;
      rule_type: string;
      pattern: string;
      target: { kind: string; name?: string };
      no_resolve: boolean;
    }>("validate_rule_line", { line }),
  testRule: (host: string, port?: number) =>
    invoke<RuleTestResult>("test_rule", { host, port }),
  getRulePresets: () => invoke<RulePreset[]>("get_rule_presets"),
  getGeodataStatus: () => invoke<GeoDataStatus>("get_geodata_status"),
  updateGeodata: (args?: {
    useLocalProxy?: boolean;
    geoipUrl?: string;
    geositeUrl?: string;
  }) => invoke<GeoDataStatus>("update_geodata", args || {}),
  setSystemProxy: (enable: boolean) =>
    invoke<boolean>("set_system_proxy", { enable }),
  setTunMode: (enable: boolean) =>
    invoke<EngineStatus>("set_tun_mode", { enable }),
  relaunchAsAdmin: (autoTun?: boolean) =>
    invoke<void>("relaunch_as_admin", { autoTun }),
  clearAutoTunFlag: () => invoke<void>("clear_auto_tun_flag"),
  urnetworkCreatePassphrase: (args: {
    apiUrl?: string;
    networkName?: string;
    referralCode?: string;
    terms: boolean;
    useLocalProxy?: boolean;
  }) => invoke<UrnetPassphraseCreateResponse>("urnetwork_create_passphrase", args),
  urnetworkLoginPassphrase: (args: {
    apiUrl?: string;
    seedphrase: string;
    useLocalProxy?: boolean;
  }) => invoke<UrnetPassphraseLoginResponse>("urnetwork_login_passphrase", args),
};

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatUptime(secs: number): string {
  if (!secs || secs <= 0) return "00:00:00";
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
}
