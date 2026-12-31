import { invoke } from "@tauri-apps/api/core";
import type {
  BootstrapInfo,
  CoreSnapshot,
  EngineStatus,
  GroupSnapshot,
  GuiSettings,
  LogEntry,
  MultiCoreConfig,
  RuleParseError,
  RulePreset,
  RuleTestResult,
  UrnetRegisterArgs,
  UrnetRegisterResponse,
  UrnetVerifyResponse,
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
  selectGroup: (group: string, member: string) =>
    invoke<{ ok: boolean; error?: string }>("select_group", { group, member }),
  getLogs: (since?: number, limit?: number) =>
    invoke<{ logs: LogEntry[] }>("get_logs", { since, limit }),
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
  setSystemProxy: (enable: boolean) =>
    invoke<boolean>("set_system_proxy", { enable }),
  urnetworkRegister: (args: UrnetRegisterArgs) =>
    invoke<UrnetRegisterResponse>("urnetwork_register", { ...args }),
  urnetworkVerify: (args: {
    apiUrl?: string;
    userAuth: string;
    verifyCode: string;
    useLocalProxy?: boolean;
  }) => invoke<UrnetVerifyResponse>("urnetwork_verify", args),
  urnetworkVerifySend: (args: {
    apiUrl?: string;
    userAuth: string;
    useLocalProxy?: boolean;
  }) => invoke<string>("urnetwork_verify_send", args),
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
