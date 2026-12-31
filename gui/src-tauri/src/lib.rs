mod process;
mod sysproxy;
mod urnet_auth;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::{Manager, RunEvent, State};
use uraether_config::{
    presets, validate_rule, MultiCoreConfig, RouteHost, RulePreset,
};

use crate::process::{discover_aether_binary, discover_urnetwork_binary, ProcessManager};
use crate::sysproxy::SystemProxyGuard;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuiSettings {
    pub aether_bin: Option<String>,
    pub urnetwork_bin: Option<String>,
}

pub struct AppState {
    pub config_path: PathBuf,
    pub settings_path: PathBuf,
    pub settings: Mutex<GuiSettings>,
    pub proc_mgr: ProcessManager,
    pub sysproxy: SystemProxyGuard,
    pub http: reqwest::Client,
}

impl AppState {
    fn new() -> Self {
        let data_dir = ProjectDirs::from("io", "uraether", "URAether")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let _ = std::fs::create_dir_all(&data_dir);
        let config_path = data_dir.join("uraether.yaml");
        let settings_path = data_dir.join("gui-settings.json");

        if !config_path.exists() {
            let tpl = MultiCoreConfig::default_template();
            if let Ok(yaml) = tpl.to_yaml_string() {
                let _ = std::fs::write(&config_path, yaml);
            }
        }

        let settings = std::fs::read_to_string(&settings_path)
            .ok()
            .and_then(|s| serde_json::from_str::<GuiSettings>(&s).ok())
            .unwrap_or_default();

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            config_path,
            settings_path,
            settings: Mutex::new(settings),
            proc_mgr: ProcessManager::new(),
            sysproxy: SystemProxyGuard::default(),
            http,
        }
    }

    fn read_config(&self) -> Result<MultiCoreConfig, String> {
        let text = std::fs::read_to_string(&self.config_path)
            .map_err(|e| format!("读取配置失败: {e}"))?;
        MultiCoreConfig::from_yaml_str(&text).map_err(|e| e.to_string())
    }

    fn write_config(&self, cfg: &MultiCoreConfig) -> Result<String, String> {
        cfg.validate().map_err(|e| e.to_string())?;
        let yaml = cfg.to_yaml_string().map_err(|e| e.to_string())?;
        std::fs::write(&self.config_path, &yaml).map_err(|e| format!("保存配置失败: {e}"))?;
        Ok(yaml)
    }

    fn save_settings(&self, s: &GuiSettings) -> Result<(), String> {
        let json = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
        std::fs::write(&self.settings_path, json).map_err(|e| format!("保存设置失败: {e}"))
    }
}

#[derive(Serialize)]
struct BootstrapInfo {
    config_path: String,
    aether_bin: Option<String>,
    urnetwork_bin: Option<String>,
    settings: GuiSettings,
    system_proxy_enabled: bool,
    engine_running: bool,
}

#[tauri::command]
fn get_bootstrap_info(state: State<'_, AppState>) -> BootstrapInfo {
    let settings = state.settings.lock().unwrap().clone();
    BootstrapInfo {
        config_path: state.config_path.display().to_string(),
        aether_bin: discover_aether_binary(settings.aether_bin.as_deref())
            .map(|p| p.display().to_string()),
        urnetwork_bin: discover_urnetwork_binary(settings.urnetwork_bin.as_deref())
            .map(|p| p.display().to_string()),
        settings,
        system_proxy_enabled: state.sysproxy.is_active(),
        engine_running: state.proc_mgr.is_running(),
    }
}

#[tauri::command]
fn save_gui_settings(state: State<'_, AppState>, settings: GuiSettings) -> Result<BootstrapInfo, String> {
    state.save_settings(&settings)?;
    *state.settings.lock().unwrap() = settings;
    Ok(get_bootstrap_info(state))
}

#[tauri::command]
fn load_config(state: State<'_, AppState>) -> Result<MultiCoreConfig, String> {
    state.read_config()
}

#[tauri::command]
fn load_config_yaml(state: State<'_, AppState>) -> Result<String, String> {
    std::fs::read_to_string(&state.config_path).map_err(|e| format!("读取 YAML 失败: {e}"))
}

#[tauri::command]
async fn save_config(state: State<'_, AppState>, config: MultiCoreConfig) -> Result<(), String> {
    let yaml = state.write_config(&config)?;
    if state.proc_mgr.is_running() {
        let url = format!("{}/api/config", state.proc_mgr.api_url());
        let _ = state.http.put(&url).body(yaml).send().await;
    }
    Ok(())
}

#[tauri::command]
async fn save_config_yaml(state: State<'_, AppState>, yaml: String) -> Result<MultiCoreConfig, String> {
    let cfg = MultiCoreConfig::from_yaml_str(&yaml).map_err(|e| e.to_string())?;
    std::fs::write(&state.config_path, &yaml).map_err(|e| format!("写入 YAML 失败: {e}"))?;
    if state.proc_mgr.is_running() {
        let url = format!("{}/api/config", state.proc_mgr.api_url());
        let _ = state.http.put(&url).body(yaml).send().await;
    }
    Ok(cfg)
}

#[tauri::command]
async fn start_engine(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let settings = state.settings.lock().unwrap().clone();
    let bin = discover_aether_binary(settings.aether_bin.as_deref()).ok_or_else(|| {
        "未找到 aether(.exe) 可执行文件，请在「设置」中指定路径或先运行 cargo build --bin aether".to_string()
    })?;
    let cfg = state.read_config()?;
    let api_addr = cfg
        .listen
        .api
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:1899".to_string());

    state.proc_mgr.start(&bin, &state.config_path, &api_addr)?;

    // Wait up to 3 seconds for Control API to become responsive.
    let status_url = format!("http://{api_addr}/api/status");
    for _ in 0..15 {
        if let Ok(resp) = state.http.get(&status_url).send().await {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                return Ok(val);
            }
        }
        if !state.proc_mgr.is_running() {
            return Err("Aether 启动后立即退出，请前往「实时日志」查看详情".to_string());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    Ok(json!({ "running": state.proc_mgr.is_running(), "api_addr": api_addr }))
}

#[tauri::command]
fn stop_engine(state: State<'_, AppState>) -> Result<(), String> {
    state.sysproxy.restore_if_enabled();
    state.proc_mgr.stop();
    Ok(())
}

#[tauri::command]
async fn restart_engine(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    state.proc_mgr.stop();
    tokio::time::sleep(Duration::from_millis(250)).await;
    start_engine(state).await
}

#[tauri::command]
async fn get_engine_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let process_running = state.proc_mgr.is_running();
    let api_url = format!("{}/api/status", state.proc_mgr.api_url());
    if let Ok(resp) = state.http.get(&api_url).send().await {
        if let Ok(mut val) = resp.json::<serde_json::Value>().await {
            if let Some(obj) = val.as_object_mut() {
                obj.insert("system_proxy_enabled".to_string(), json!(state.sysproxy.is_active()));
            }
            return Ok(val);
        }
    }
    Ok(json!({
        "running": false,
        "process_running": process_running,
        "system_proxy_enabled": state.sysproxy.is_active(),
        "total_tx": 0,
        "total_rx": 0,
        "active_conns": 0,
        "uptime_secs": 0,
        "rules_count": state.read_config().map(|c| c.rules.len()).unwrap_or(0),
        "cores_count": state.read_config().map(|c| c.cores.len()).unwrap_or(0),
    }))
}

#[tauri::command]
async fn get_cores(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let url = format!("{}/api/cores", state.proc_mgr.api_url());
    if let Ok(resp) = state.http.get(&url).send().await {
        if let Ok(val) = resp.json::<serde_json::Value>().await {
            return Ok(val);
        }
    }
    let cfg = state.read_config()?;
    let cores: Vec<serde_json::Value> = cfg
        .cores
        .into_iter()
        .map(|c| {
            json!({
                "name": c.name,
                "kind": c.kind,
                "enabled": c.enabled,
                "status": "stopped",
                "port": null,
                "endpoint": c.url,
                "tx_bytes": 0,
                "rx_bytes": 0,
                "active_conns": 0,
                "restarts": 0,
                "last_error": null,
            })
        })
        .collect();
    Ok(json!({ "cores": cores }))
}

#[tauri::command]
async fn get_groups(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let url = format!("{}/api/groups", state.proc_mgr.api_url());
    if let Ok(resp) = state.http.get(&url).send().await {
        if let Ok(val) = resp.json::<serde_json::Value>().await {
            return Ok(val);
        }
    }
    let cfg = state.read_config()?;
    let groups: Vec<serde_json::Value> = cfg
        .groups
        .into_iter()
        .map(|g| {
            let first = g.proxies.first().cloned().unwrap_or_default();
            json!({
                "name": g.name,
                "type": g.group_type,
                "proxies": g.proxies,
                "selected": first,
                "resolved": first,
            })
        })
        .collect();
    Ok(json!({ "groups": groups }))
}

#[tauri::command]
async fn restart_core(state: State<'_, AppState>, name: String) -> Result<serde_json::Value, String> {
    let url = format!("{}/api/cores/{}/restart", state.proc_mgr.api_url(), name);
    let resp = state
        .http
        .post(&url)
        .send()
        .await
        .map_err(|e| format!("无法连接核心 Control API: {e}"))?;
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("解析响应失败: {e}"))
}

#[tauri::command]
async fn select_group(
    state: State<'_, AppState>,
    group: String,
    member: String,
) -> Result<serde_json::Value, String> {
    let url = format!("{}/api/groups/{group}", state.proc_mgr.api_url());
    let resp = state
        .http
        .post(&url)
        .json(&json!({ "name": member }))
        .send()
        .await
        .map_err(|e| format!("切换策略组失败: {e}"))?;
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("解析响应失败: {e}"))
}

#[tauri::command]
async fn get_logs(
    state: State<'_, AppState>,
    since: Option<u64>,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    let s = since.unwrap_or(0);
    let l = limit.unwrap_or(200);
    let url = format!(
        "{}/api/logs?since={s}&limit={l}",
        state.proc_mgr.api_url()
    );
    if let Ok(resp) = state.http.get(&url).send().await {
        if let Ok(val) = resp.json::<serde_json::Value>().await {
            return Ok(val);
        }
    }
    Ok(json!({ "logs": state.proc_mgr.fallback_logs() }))
}

#[tauri::command]
async fn get_rules(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let url = format!("{}/api/rules", state.proc_mgr.api_url());
    if let Ok(resp) = state.http.get(&url).send().await {
        if let Ok(val) = resp.json::<serde_json::Value>().await {
            return Ok(val);
        }
    }
    let cfg = state.read_config()?;
    Ok(json!({ "rules": cfg.rules, "default_core": cfg.default_core }))
}

#[tauri::command]
async fn update_rules(
    state: State<'_, AppState>,
    rules: Vec<String>,
    default_core: Option<String>,
) -> Result<serde_json::Value, String> {
    let mut cfg = state.read_config()?;
    cfg.rules = rules.clone();
    if let Some(dc) = &default_core {
        cfg.default_core = dc.clone();
    }
    let (_table, errors) = cfg.route_table();
    if !errors.is_empty() {
        return Ok(json!({ "ok": false, "errors": errors }));
    }
    state.write_config(&cfg)?;

    let mut hot_reloaded = false;
    if state.proc_mgr.is_running() {
        let url = format!("{}/api/rules", state.proc_mgr.api_url());
        if let Ok(resp) = state
            .http
            .put(&url)
            .json(&json!({ "rules": rules, "default_core": default_core }))
            .send()
            .await
        {
            hot_reloaded = resp.status().is_success();
        }
    }
    Ok(json!({
        "ok": true,
        "count": cfg.rules.len(),
        "hot_reloaded": hot_reloaded,
    }))
}

#[tauri::command]
fn validate_rule_line(line: String) -> Result<serde_json::Value, String> {
    let parsed = validate_rule(&line)?;
    Ok(serde_json::to_value(parsed).map_err(|e| e.to_string())?)
}

#[tauri::command]
async fn test_rule(
    state: State<'_, AppState>,
    host: String,
    port: Option<u16>,
) -> Result<serde_json::Value, String> {
    let p = port.unwrap_or(443);
    let url = format!("{}/api/rules/test", state.proc_mgr.api_url());
    if let Ok(resp) = state
        .http
        .post(&url)
        .json(&json!({ "host": host, "port": p }))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                return Ok(val);
            }
        }
    }

    // Fallback to local rule engine when core is stopped.
    let cfg = state.read_config()?;
    let (table, _) = cfg.route_table();
    let trimmed = host.trim();
    let route_host = match trimmed.parse::<IpAddr>() {
        Ok(ip) => RouteHost::Ip(ip),
        Err(_) => RouteHost::Domain(trimmed),
    };
    let d = table.decide(route_host, p);
    Ok(json!({
        "host": trimmed,
        "port": p,
        "target": d.target.display_name(),
        "resolved": d.target.display_name(),
        "matched_rule_index": d.matched_rule_index,
        "matched_rule": d.matched_rule,
    }))
}

#[tauri::command]
fn get_rule_presets() -> Vec<RulePreset> {
    presets()
}

#[tauri::command]
fn set_system_proxy(state: State<'_, AppState>, enable: bool) -> Result<bool, String> {
    let cfg = state.read_config()?;
    let proxy = cfg
        .listen
        .http
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.listen.socks.as_str());
    state.sysproxy.set(enable, proxy)
}

fn resolve_optional_proxy(state: &AppState, use_local_proxy: bool) -> Option<String> {
    if !use_local_proxy || !state.proc_mgr.is_running() {
        return None;
    }
    let cfg = state.read_config().ok()?;
    let socks = cfg.listen.socks.trim();
    if socks.is_empty() {
        None
    } else {
        Some(format!("socks5h://{socks}"))
    }
}

#[tauri::command]
async fn urnetwork_register(
    state: State<'_, AppState>,
    api_url: Option<String>,
    user_name: String,
    user_auth: String,
    password: String,
    network_name: String,
    referral_code: Option<String>,
    terms: bool,
    use_local_proxy: Option<bool>,
) -> Result<urnet_auth::UrnetRegisterResponse, String> {
    let proxy_url = resolve_optional_proxy(&state, use_local_proxy.unwrap_or(false));
    urnet_auth::register(urnet_auth::UrnetRegisterArgs {
        api_url,
        user_name,
        user_auth,
        password,
        network_name,
        referral_code,
        terms,
        proxy_url,
    })
    .await
}

#[tauri::command]
async fn urnetwork_verify(
    state: State<'_, AppState>,
    api_url: Option<String>,
    user_auth: String,
    verify_code: String,
    use_local_proxy: Option<bool>,
) -> Result<urnet_auth::UrnetVerifyResponse, String> {
    let proxy_url = resolve_optional_proxy(&state, use_local_proxy.unwrap_or(false));
    urnet_auth::verify(api_url.as_deref(), &user_auth, &verify_code, proxy_url.as_deref()).await
}

#[tauri::command]
async fn urnetwork_verify_send(
    state: State<'_, AppState>,
    api_url: Option<String>,
    user_auth: String,
    use_local_proxy: Option<bool>,
) -> Result<String, String> {
    let proxy_url = resolve_optional_proxy(&state, use_local_proxy.unwrap_or(false));
    urnet_auth::verify_send(api_url.as_deref(), &user_auth, proxy_url.as_deref()).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::new();
    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_info,
            save_gui_settings,
            load_config,
            load_config_yaml,
            save_config,
            save_config_yaml,
            start_engine,
            stop_engine,
            restart_engine,
            get_engine_status,
            get_cores,
            get_groups,
            restart_core,
            select_group,
            get_logs,
            get_rules,
            update_rules,
            validate_rule_line,
            test_rule,
            get_rule_presets,
            set_system_proxy,
            urnetwork_register,
            urnetwork_verify,
            urnetwork_verify_send,
        ])
        .build(tauri::generate_context!())
        .expect("error while building URAether GUI")
        .run(|app_handle, event| {
            if matches!(event, RunEvent::Exit | RunEvent::ExitRequested { .. }) {
                if let Some(state) = app_handle.try_state::<AppState>() {
                    state.sysproxy.restore_if_enabled();
                    state.proc_mgr.stop();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_presets_are_exposed_to_gui() {
        let p = presets();
        assert!(p.len() >= 3);
    }

    #[test]
    fn validate_rule_line_accepts_clash_rule() {
        let ok = validate_rule_line("DOMAIN-SUFFIX,openai.com,UR-US".to_string()).unwrap();
        assert_eq!(ok["rule_type"], "DOMAIN-SUFFIX");
        assert_eq!(ok["pattern"], "openai.com");
    }
}
