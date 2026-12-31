mod bundled;
mod process;
mod sysproxy;
mod urnet_auth;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::{Manager, RunEvent, State};
use uraether_config::geodata::{
    discover_geodata_file, geo_status, load_geoip_file, load_geosite_file, GeoIpDb, GeoSiteDb,
    DEFAULT_GEOIP_URL, DEFAULT_GEOSITE_URL,
};
use uraether_config::{
    presets, validate_rule, GeoDataStatus, MultiCoreConfig, RouteHost, RulePreset,
};
use uraether_router::{BinaryPaths, RouterHandle};

use crate::process::{discover_aether_binary, discover_urnetwork_binary};
use crate::sysproxy::SystemProxyGuard;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuiSettings {
    pub aether_bin: Option<String>,
    pub urnetwork_bin: Option<String>,
    #[serde(default)]
    pub geoip_path: Option<String>,
    #[serde(default)]
    pub geosite_path: Option<String>,
}

pub struct AppState {
    pub config_path: PathBuf,
    pub settings_path: PathBuf,
    pub settings: Mutex<GuiSettings>,
    pub router: Mutex<Option<RouterHandle>>,
    pub sysproxy: SystemProxyGuard,
    pub pending_auto_tun: AtomicBool,
}

impl AppState {
    fn new() -> Self {
        bundled::ensure_extracted();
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

        let pending_auto_tun = std::env::args().any(|a| a == "--auto-tun");
        let state = Self {
            config_path,
            settings_path,
            settings: Mutex::new(settings),
            router: Mutex::new(None),
            sysproxy: SystemProxyGuard::default(),
            pending_auto_tun: AtomicBool::new(pending_auto_tun),
        };
        state.load_active_geodata();
        state
    }

    fn data_dir(&self) -> PathBuf {
        self.config_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn load_active_geodata(&self) {
        let settings = self.settings.lock().unwrap().clone();
        let cfg = self.read_config().ok();
        let gd = cfg.as_ref().and_then(|c| c.geodata.as_ref());
        let data_dir = self.data_dir();

        let geoip_candidates = [
            settings
                .geoip_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            gd.and_then(|g| g.geoip_path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            Some(data_dir.join("geoip.dat")),
            bundled::bundled_geoip_path(),
            discover_geodata_file(None, &[], "geoip.dat"),
        ];
        for cand in geoip_candidates.into_iter().flatten() {
            if cand.is_file() && load_geoip_file(&cand).is_ok() {
                break;
            }
        }

        let geosite_candidates = [
            settings
                .geosite_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            gd.and_then(|g| g.geosite_path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            Some(data_dir.join("geosite.dat")),
            bundled::bundled_geosite_path(),
            discover_geodata_file(None, &[], "geosite.dat"),
        ];
        for cand in geosite_candidates.into_iter().flatten() {
            if cand.is_file() && load_geosite_file(&cand).is_ok() {
                break;
            }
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

    fn is_running(&self) -> bool {
        self.router.lock().unwrap().is_some()
    }

    fn stop_router(&self) {
        if let Some(mut handle) = self.router.lock().unwrap().take() {
            handle.stop();
        }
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
    is_elevated: bool,
    tun_active: bool,
    auto_tun_requested: bool,
}

#[tauri::command]
fn get_bootstrap_info(state: State<'_, AppState>) -> BootstrapInfo {
    let settings = state.settings.lock().unwrap().clone();
    let tun_active = state
        .router
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|r| r.status().tun_active);
    BootstrapInfo {
        config_path: state.config_path.display().to_string(),
        aether_bin: discover_aether_binary(settings.aether_bin.as_deref())
            .map(|p| p.display().to_string()),
        urnetwork_bin: discover_urnetwork_binary(settings.urnetwork_bin.as_deref())
            .map(|p| p.display().to_string()),
        settings,
        system_proxy_enabled: state.sysproxy.is_active(),
        engine_running: state.is_running(),
        is_elevated: uraether_router::tun::is_elevated(),
        tun_active,
        auto_tun_requested: state.pending_auto_tun.load(Ordering::Relaxed),
    }
}

#[tauri::command]
fn clear_auto_tun_flag(state: State<'_, AppState>) {
    state.pending_auto_tun.store(false, Ordering::Relaxed);
}

#[tauri::command]
fn save_gui_settings(state: State<'_, AppState>, settings: GuiSettings) -> Result<BootstrapInfo, String> {
    state.save_settings(&settings)?;
    *state.settings.lock().unwrap() = settings;
    state.load_active_geodata();
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        r.notify_geodata_updated();
    }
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
fn save_config(state: State<'_, AppState>, config: MultiCoreConfig) -> Result<(), String> {
    state.write_config(&config)?;
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        r.apply_config(config);
    }
    state.load_active_geodata();
    Ok(())
}

#[tauri::command]
fn save_config_yaml(state: State<'_, AppState>, yaml: String) -> Result<MultiCoreConfig, String> {
    let cfg = MultiCoreConfig::from_yaml_str(&yaml).map_err(|e| e.to_string())?;
    std::fs::write(&state.config_path, &yaml).map_err(|e| format!("写入 YAML 失败: {e}"))?;
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        r.apply_config(cfg.clone());
    }
    state.load_active_geodata();
    Ok(cfg)
}

#[tauri::command]
async fn start_engine(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if state.is_running() {
        return get_engine_status(state);
    }
    let settings = state.settings.lock().unwrap().clone();
    let cfg = state.read_config()?;
    let binaries = BinaryPaths {
        aether: discover_aether_binary(settings.aether_bin.as_deref()),
        urnetwork: discover_urnetwork_binary(settings.urnetwork_bin.as_deref()),
    };
    let handle = RouterHandle::start(state.config_path.clone(), cfg, binaries, None).await?;
    let mut val = serde_json::to_value(handle.status()).map_err(|e| e.to_string())?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "system_proxy_enabled".to_string(),
            json!(state.sysproxy.is_active()),
        );
    }
    *state.router.lock().unwrap() = Some(handle);
    Ok(val)
}

#[tauri::command]
fn stop_engine(state: State<'_, AppState>) -> Result<(), String> {
    state.sysproxy.restore_if_enabled();
    state.stop_router();
    Ok(())
}

#[tauri::command]
async fn restart_engine(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    state.stop_router();
    start_engine(state).await
}

#[tauri::command]
fn get_engine_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        let mut val = serde_json::to_value(r.status()).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "system_proxy_enabled".to_string(),
                json!(state.sysproxy.is_active()),
            );
        }
        return Ok(val);
    }
    let cfg = state.read_config().ok();
    Ok(json!({
        "running": false,
        "system_proxy_enabled": state.sysproxy.is_active(),
        "total_tx": 0,
        "total_rx": 0,
        "active_conns": 0,
        "uptime_secs": 0,
        "rules_count": cfg.as_ref().map(|c| c.rules.len()).unwrap_or(0),
        "cores_count": cfg.as_ref().map(|c| c.cores.len()).unwrap_or(0),
        "tun_active": false,
        "tun_name": null,
        "tun_address": null,
        "tun_error": null,
        "is_elevated": uraether_router::tun::is_elevated(),
    }))
}

#[tauri::command]
fn get_cores(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        return Ok(json!({ "cores": r.cores() }));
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
fn get_groups(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        return Ok(json!({ "groups": r.groups() }));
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
    let maybe_sup = state
        .router
        .lock()
        .unwrap()
        .as_ref()
        .map(|_| true)
        .unwrap_or(false);
    if !maybe_sup {
        return Ok(json!({ "ok": false, "error": "外层路由未启动" }));
    }
    // Brief lock around restart_core call? RouterHandle::restart_core is async; call directly via tokio?
    // Move lock out by adding a small helper on AppState or checking Arc.
    let res = {
        let guard = state.router.lock().unwrap();
        let handle = guard.as_ref().ok_or("外层路由未启动")?;
        let status = handle.status();
        let api_addr = status
            .api_addr
            .ok_or("Control API 未启用，无法重启单个核心")?;
        api_addr
    };
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{res}/api/cores/{name}/restart"))
        .send()
        .await
        .map_err(|e| format!("重启核心请求失败: {e}"))?;
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("解析响应失败: {e}"))
}

#[tauri::command]
fn rotate_core(state: State<'_, AppState>, name: String) -> Result<serde_json::Value, String> {
    let guard = state.router.lock().unwrap();
    let Some(r) = guard.as_ref() else {
        return Ok(json!({ "ok": false, "error": "外层路由未启动" }));
    };
    match r.rotate_core(&name) {
        Ok(msg) => Ok(json!({ "ok": true, "core": name, "message": msg })),
        Err(e) => Ok(json!({ "ok": false, "error": e })),
    }
}

#[tauri::command]
fn select_group(
    state: State<'_, AppState>,
    group: String,
    member: String,
) -> Result<serde_json::Value, String> {
    let guard = state.router.lock().unwrap();
    let Some(r) = guard.as_ref() else {
        return Ok(json!({ "ok": false, "error": "外层路由未启动" }));
    };
    match r.select_group(&group, &member) {
        Ok(()) => Ok(json!({ "ok": true, "group": group, "selected": member })),
        Err(e) => Ok(json!({ "ok": false, "error": e })),
    }
}

#[tauri::command]
fn get_logs(
    state: State<'_, AppState>,
    since: Option<u64>,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        return Ok(json!({ "logs": r.logs(since.unwrap_or(0), limit.unwrap_or(200)) }));
    }
    Ok(json!({ "logs": [] }))
}

#[tauri::command]
fn get_connections(
    state: State<'_, AppState>,
    since: Option<u64>,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        let (connections, seq) = r.connections(since.unwrap_or(0), limit.unwrap_or(500));
        return Ok(json!({ "connections": connections, "seq": seq }));
    }
    Ok(json!({ "connections": [], "seq": 0 }))
}

#[tauri::command]
fn clear_connections(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        r.clear_connections();
    }
    Ok(json!({ "ok": true }))
}

#[tauri::command]
fn get_rules(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        let (rules, default_core) = r.rules();
        return Ok(json!({ "rules": rules, "default_core": default_core }));
    }
    let cfg = state.read_config()?;
    Ok(json!({ "rules": cfg.rules, "default_core": cfg.default_core }))
}

#[tauri::command]
fn update_rules(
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

    let mut hot_reloaded = false;
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        match r.update_rules(rules, default_core) {
            Ok(_) => hot_reloaded = true,
            Err(errors) => return Ok(json!({ "ok": false, "errors": errors })),
        }
    }
    // Write full config from disk after hot-reload so fields like tun/geodata/cores/groups stay preserved.
    state.write_config(&cfg)?;

    Ok(json!({
        "ok": true,
        "count": cfg.rules.len(),
        "hot_reloaded": hot_reloaded,
    }))
}

#[tauri::command]
fn validate_rule_line(line: String) -> Result<serde_json::Value, String> {
    let parsed = validate_rule(&line)?;
    serde_json::to_value(parsed).map_err(|e| e.to_string())
}

#[tauri::command]
fn test_rule(
    state: State<'_, AppState>,
    host: String,
    port: Option<u16>,
) -> Result<serde_json::Value, String> {
    let p = port.unwrap_or(443);
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        return Ok(r.test_rule(&host, p));
    }
    let cfg = state.read_config()?;
    let (table, _) = cfg.route_table();
    let trimmed = host.trim();
    let route_host = match trimmed.parse::<IpAddr>() {
        Ok(ip) => RouteHost::Ip(ip),
        Err(_) => RouteHost::Domain(trimmed),
    };
    let d = table.decide(route_host, p);
    let target_name = d.target.display_name().to_string();
    let resolved_name = match &d.target {
        uraether_config::RouteTarget::Direct | uraether_config::RouteTarget::Reject => {
            target_name.clone()
        }
        uraether_config::RouteTarget::Core(name) => {
            let explicit_direct_or_reject = cfg.groups.iter().any(|g| {
                g.name.eq_ignore_ascii_case(name)
                    && matches!(g.group_type, uraether_config::GroupType::Select)
                    && g.proxies.first().is_some_and(|first| {
                        first.eq_ignore_ascii_case("DIRECT")
                            || first.eq_ignore_ascii_case("REJECT")
                    })
            });
            if explicit_direct_or_reject {
                target_name.clone()
            } else {
                let mut enabled = cfg.cores.iter().filter(|c| c.enabled);
                if let (Some(sole), None) = (enabled.next(), enabled.next()) {
                    sole.name.clone()
                } else {
                    target_name.clone()
                }
            }
        }
    };
    Ok(json!({
        "host": trimmed,
        "port": p,
        "target": target_name,
        "resolved": resolved_name,
        "matched_rule_index": d.matched_rule_index,
        "matched_rule": d.matched_rule,
    }))
}

#[tauri::command]
fn get_rule_presets() -> Vec<RulePreset> {
    presets()
}

#[tauri::command]
fn get_geodata_status() -> GeoDataStatus {
    geo_status()
}

fn write_atomic_file(dest: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("无法创建目录 {}: {e}", parent.display()))?;
    }
    let tmp = dest.with_extension("dat.tmp");
    std::fs::write(&tmp, bytes)
        .map_err(|e| format!("写入临时文件 {} 失败: {e}", tmp.display()))?;
    if dest.exists() {
        let _ = std::fs::remove_file(dest);
    }
    std::fs::rename(&tmp, dest)
        .map_err(|e| format!("重命名文件到 {} 失败: {e}", dest.display()))?;
    Ok(())
}

#[tauri::command]
async fn update_geodata(
    state: State<'_, AppState>,
    use_local_proxy: Option<bool>,
    geoip_url: Option<String>,
    geosite_url: Option<String>,
) -> Result<GeoDataStatus, String> {
    let cfg = state.read_config().ok();
    let gd = cfg.as_ref().and_then(|c| c.geodata.as_ref());

    let ip_url = geoip_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            gd.and_then(|g| g.geoip_url.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(DEFAULT_GEOIP_URL)
        .to_string();

    let site_url = geosite_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            gd.and_then(|g| g.geosite_url.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(DEFAULT_GEOSITE_URL)
        .to_string();

    let data_dir = state.data_dir();
    let proxy_url = resolve_optional_proxy(&state, use_local_proxy.unwrap_or(false));

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .user_agent("URAether-geodata/1.0");
    if let Some(pu) = &proxy_url {
        let proxy = reqwest::Proxy::all(pu).map_err(|e| format!("代理地址无效: {e}"))?;
        builder = builder.proxy(proxy);
    }
    let client = builder
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

    let ip_resp = client
        .get(&ip_url)
        .send()
        .await
        .map_err(|e| format!("下载 geoip.dat 失败: {e}"))?;
    if !ip_resp.status().is_success() {
        return Err(format!("下载 geoip.dat 失败: HTTP {}", ip_resp.status()));
    }
    let ip_bytes = ip_resp
        .bytes()
        .await
        .map_err(|e| format!("读取 geoip.dat 响应失败: {e}"))?
        .to_vec();
    if ip_bytes.is_empty() {
        return Err("下载的 geoip.dat 为空文件".to_string());
    }
    // Validate before writing to disk.
    let _ = GeoIpDb::from_bytes(ip_bytes.clone(), None, None)
        .map_err(|e| format!("geoip.dat 校验失败: {e}"))?;

    let site_resp = client
        .get(&site_url)
        .send()
        .await
        .map_err(|e| format!("下载 geosite.dat 失败: {e}"))?;
    if !site_resp.status().is_success() {
        return Err(format!("下载 geosite.dat 失败: HTTP {}", site_resp.status()));
    }
    let site_bytes = site_resp
        .bytes()
        .await
        .map_err(|e| format!("读取 geosite.dat 响应失败: {e}"))?
        .to_vec();
    if site_bytes.is_empty() {
        return Err("下载的 geosite.dat 为空文件".to_string());
    }
    // Validate before writing to disk.
    let _ = GeoSiteDb::from_bytes(site_bytes.clone(), None, None)
        .map_err(|e| format!("geosite.dat 校验失败: {e}"))?;

    let ip_dest = data_dir.join("geoip.dat");
    let site_dest = data_dir.join("geosite.dat");
    write_atomic_file(&ip_dest, &ip_bytes)?;
    write_atomic_file(&site_dest, &site_bytes)?;

    load_geoip_file(&ip_dest)?;
    load_geosite_file(&site_dest)?;
    if let Some(r) = state.router.lock().unwrap().as_ref() {
        r.notify_geodata_updated();
    }
    Ok(geo_status())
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

#[tauri::command]
async fn set_tun_mode(state: State<'_, AppState>, enable: bool) -> Result<serde_json::Value, String> {
    let sup = {
        let guard = state.router.lock().unwrap();
        guard.as_ref().map(|r| r.supervisor())
    };
    let Some(sup) = sup else {
        if enable {
            return Err("请先启动外层路由".to_string());
        }
        return get_engine_status(state);
    };
    let status = sup.set_tun_enabled(enable).await?;
    let mut val = serde_json::to_value(status).map_err(|e| e.to_string())?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "system_proxy_enabled".to_string(),
            json!(state.sysproxy.is_active()),
        );
    }
    Ok(val)
}

#[tauri::command]
fn relaunch_as_admin(
    app_handle: tauri::AppHandle,
    state: State<'_, AppState>,
    auto_tun: Option<bool>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut std::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }

        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let verb: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();
        let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let params: Option<Vec<u16>> = if auto_tun.unwrap_or(false) {
            Some(OsStr::new("--auto-tun").encode_wide().chain(Some(0)).collect())
        } else {
            None
        };
        let dir: Vec<u16> = exe
            .parent()
            .map(|p| p.as_os_str().encode_wide().chain(Some(0)).collect())
            .unwrap_or_else(|| vec![0]);

        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
                dir.as_ptr(),
                1, // SW_SHOWNORMAL
            )
        };
        if rc <= 32 {
            return Err(format!("提权启动失败或用户已取消 (code={rc})"));
        }
        state.sysproxy.restore_if_enabled();
        state.stop_router();
        app_handle.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (app_handle, state, auto_tun);
        Err("一键提权重启目前仅支持 Windows".to_string())
    }
}

fn resolve_optional_proxy(state: &AppState, use_local_proxy: bool) -> Option<String> {
    if !use_local_proxy || !state.is_running() {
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
async fn urnetwork_create_passphrase(
    state: State<'_, AppState>,
    api_url: Option<String>,
    network_name: Option<String>,
    referral_code: Option<String>,
    terms: bool,
    use_local_proxy: Option<bool>,
) -> Result<urnet_auth::UrnetPassphraseCreateResult, String> {
    let proxy_url = resolve_optional_proxy(&state, use_local_proxy.unwrap_or(false));
    urnet_auth::create_passphrase_account(
        api_url.as_deref(),
        network_name.as_deref(),
        referral_code.as_deref(),
        terms,
        proxy_url.as_deref(),
    )
    .await
}

#[tauri::command]
async fn urnetwork_login_passphrase(
    state: State<'_, AppState>,
    api_url: Option<String>,
    seedphrase: String,
    use_local_proxy: Option<bool>,
) -> Result<urnet_auth::UrnetPassphraseLoginResult, String> {
    let proxy_url = resolve_optional_proxy(&state, use_local_proxy.unwrap_or(false));
    urnet_auth::login_with_passphrase(api_url.as_deref(), &seedphrase, proxy_url.as_deref()).await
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
            rotate_core,
            select_group,
            get_logs,
            get_connections,
            clear_connections,
            get_rules,
            update_rules,
            validate_rule_line,
            test_rule,
            get_rule_presets,
            get_geodata_status,
            update_geodata,
            set_system_proxy,
            set_tun_mode,
            relaunch_as_admin,
            clear_auto_tun_flag,
            urnetwork_create_passphrase,
            urnetwork_login_passphrase,
        ])
        .build(tauri::generate_context!())
        .expect("error while building URAether GUI")
        .run(|app_handle, event| {
            if matches!(event, RunEvent::Exit | RunEvent::ExitRequested { .. }) {
                if let Some(state) = app_handle.try_state::<AppState>() {
                    state.sysproxy.restore_if_enabled();
                    state.stop_router();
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
