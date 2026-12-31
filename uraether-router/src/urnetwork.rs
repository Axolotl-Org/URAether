//! Multi-node candidate pool and subprocess manager for unmodified upstream `urnetwork-proxy-socks`.
//!
//! Features:
//! - Global auto mode (no country restriction): discovers top countries by `provider_count`
//!   via `GET /network/provider-locations` (default pool size 16).
//! - Location-pinned pool: discovers distinct `provider_id`s via `POST /network/find-providers2`
//!   for a requested country/region/city, with fallback to location-level workers.
//! - Real end-to-end HTTP probe & keepalive through each worker's SOCKS5 tunnel.
//! - Hot-standby concurrency (`active_workers`, default 3), automatic failover, hysteresis
//!   promotion of significantly faster nodes, cooldown eviction/refill, optional periodic
//!   rotation, and manual instant rotation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use uraether_config::UrNetworkOptions;

use crate::job::ProcessJob;
use crate::supervisor::{CoreStatus, LogHub};
use crate::upstream::{socks_answers, Upstream};

pub const DEFAULT_API_URL: &str = "https://api.bringyour.com";
pub const DEFAULT_PROBE_URL: &str = "http://cp.cloudflare.com/generate_204";

const DEFAULT_POOL_SIZE: usize = 16;
const MIN_POOL_SIZE: usize = 4;
const MAX_POOL_SIZE: usize = 32;

const DEFAULT_ACTIVE_WORKERS: usize = 3;
const MIN_ACTIVE_WORKERS: usize = 1;
const MAX_ACTIVE_WORKERS: usize = 6;

const DEFAULT_PROBE_INTERVAL_SECS: u64 = 25;
const MIN_PROBE_INTERVAL_SECS: u64 = 10;
const MAX_PROBE_INTERVAL_SECS: u64 = 300;

const DEFAULT_WORKER_READY_SECS: u64 = 45;
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const FAILOVER_FAILURES: u32 = 2;
const EVICT_FAILURES: u32 = 3;
const COOLDOWN_DURATION: Duration = Duration::from_secs(300);
const LOG_TAIL_LINES: usize = 12;

const CURATED_FALLBACK_COUNTRIES: &[(&str, &str)] = &[
    ("United States", "US"),
    ("Germany", "DE"),
    ("United Kingdom", "GB"),
    ("Netherlands", "NL"),
    ("France", "FR"),
    ("Canada", "CA"),
    ("Japan", "JP"),
    ("Singapore", "SG"),
    ("Switzerland", "CH"),
    ("Sweden", "SE"),
    ("Australia", "AU"),
    ("Finland", "FI"),
    ("Poland", "PL"),
    ("Spain", "ES"),
    ("Italy", "IT"),
    ("Brazil", "BR"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrWorkerSnapshot {
    pub id: String,
    pub label: String,
    pub healthy: bool,
    pub active: bool,
    pub rtt_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrPoolSnapshot {
    /// "global" | "location" | "pinned" | "endpoint"
    pub mode: String,
    pub active_node: Option<String>,
    pub active_rtt_ms: Option<u64>,
    pub healthy_workers: usize,
    pub total_workers: usize,
    pub candidate_count: usize,
    pub workers: Vec<UrWorkerSnapshot>,
}

/// Shared sink trait implemented by `CoreEntry` so `UrNetworkPool` updates active routing state dynamically.
pub trait UrTargetSink: Send + Sync + 'static {
    fn set_active_endpoint(&self, upstream: Upstream, port: u16);
    fn set_status(&self, status: CoreStatus);
    fn set_last_error(&self, err: Option<String>);
    fn set_pool_snapshot(&self, snapshot: UrPoolSnapshot);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UrCandidate {
    id: String,
    label: String,
    env_pairs: Vec<(&'static str, String)>,
    provider_count: Option<u32>,
}

struct ManagedWorker {
    candidate: UrCandidate,
    child: Child,
    upstream: Upstream,
    port: u16,
    log_tasks: Vec<tokio::task::AbortHandle>,
    healthy: bool,
    last_rtt_ms: Option<u64>,
    consecutive_failures: u32,
    faster_streak: u32,
}

impl ManagedWorker {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(&mut self) {
        for t in self.log_tasks.drain(..) {
            t.abort();
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for ManagedWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

enum PoolCommand {
    RotateNow,
}

pub struct UrNetworkProcess {
    pub upstream: Upstream,
    pub socks: SocketAddr,
    mode: UrProcessMode,
}

enum UrProcessMode {
    Attach,
    Pool {
        workers: Arc<Mutex<Vec<ManagedWorker>>>,
        cmd_tx: mpsc::UnboundedSender<PoolCommand>,
        shutdown_tx: watch::Sender<bool>,
        manager_task: Option<JoinHandle<()>>,
    },
}

impl UrNetworkProcess {
    pub fn is_pool(&self) -> bool {
        matches!(self.mode, UrProcessMode::Pool { .. })
    }

    pub fn alive(&mut self) -> bool {
        match &mut self.mode {
            UrProcessMode::Attach => true,
            UrProcessMode::Pool { manager_task, .. } => {
                manager_task.as_ref().is_some_and(|t| !t.is_finished())
            }
        }
    }

    pub fn trigger_rotate(&self) -> Result<(), String> {
        match &self.mode {
            UrProcessMode::Attach => Err("外部 Endpoint 挂载模式不支持切换节点".to_string()),
            UrProcessMode::Pool { cmd_tx, .. } => cmd_tx
                .send(PoolCommand::RotateNow)
                .map_err(|_| "URNetwork 节点池管理任务已停止".to_string()),
        }
    }

    pub fn stop(&mut self) {
        if let UrProcessMode::Pool {
            workers,
            shutdown_tx,
            manager_task,
            ..
        } = &mut self.mode
        {
            let _ = shutdown_tx.send(true);
            if let Some(task) = manager_task.take() {
                task.abort();
            }
            let mut guard = workers.lock().unwrap_or_else(|p| p.into_inner());
            for mut w in guard.drain(..) {
                w.stop();
            }
        }
    }
}

impl Drop for UrNetworkProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

fn has_credentials(opts: &UrNetworkOptions) -> bool {
    let ok = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
    ok(&opts.jwt) || ok(&opts.auth_code) || (ok(&opts.user_auth) && ok(&opts.password))
}

fn find_urnetwork_binary(override_path: Option<&PathBuf>, opt_bin: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = opt_bin.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(p) = override_path {
        if p.is_file() {
            return Some(p.clone());
        }
    }
    let names: &[&str] = if cfg!(windows) {
        &["urnetwork-proxy-socks.exe", "socksproxy.exe"]
    } else {
        &["urnetwork-proxy-socks", "socksproxy"]
    };
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.to_path_buf());
            dirs.push(d.join("bin"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("bin"));
        dirs.push(cwd.join("..").join("bin"));
    }
    for dir in dirs {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn pick_free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .map_err(|e| format!("无法分配本地端口: {e}"))?;
    Ok(l.local_addr().map_err(|e| e.to_string())?.port())
}

fn normalize_api_url(raw: Option<&str>) -> String {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_API_URL)
        .trim_end_matches('/')
        .to_string()
}

fn api_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败: {e}"))
}

fn tail8(s: &str) -> &str {
    if s.len() <= 8 {
        s
    } else {
        &s[s.len() - 8..]
    }
}

fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn extract_api_error(val: &Value) -> Option<String> {
    val.get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

async fn resolve_jwt(client: &reqwest::Client, api_url: &str, opts: &UrNetworkOptions) -> Result<String, String> {
    if let Some(jwt) = non_empty(&opts.jwt) {
        return Ok(jwt.to_string());
    }
    if let Some(code) = non_empty(&opts.auth_code) {
        let url = format!("{api_url}/auth/code-login");
        let resp = client
            .post(&url)
            .json(&json!({ "auth_code": code }))
            .send()
            .await
            .map_err(|e| format!("URNetwork Auth Code 登录请求失败 ({url}): {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("读取 Auth Code 登录响应失败: {e}"))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("解析 Auth Code 登录响应失败 (HTTP {status}): {e}"))?;
        if let Some(err) = extract_api_error(&val) {
            return Err(format!("URNetwork Auth Code 登录失败: {err}"));
        }
        if !status.is_success() {
            return Err(format!("URNetwork Auth Code 登录失败 (HTTP {status})"));
        }
        return val
            .get("by_jwt")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "URNetwork Auth Code 登录未返回 by_jwt".to_string());
    }
    if let (Some(user_auth), Some(password)) = (non_empty(&opts.user_auth), non_empty(&opts.password))
    {
        let url = format!("{api_url}/auth/login-with-password");
        let resp = client
            .post(&url)
            .json(&json!({
                "user_auth": user_auth,
                "password": password,
            }))
            .send()
            .await
            .map_err(|e| format!("URNetwork 账号密码登录请求失败 ({url}): {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("读取账号密码登录响应失败: {e}"))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("解析账号密码登录响应失败 (HTTP {status}): {e}"))?;
        if let Some(err) = extract_api_error(&val) {
            return Err(format!("URNetwork 登录失败: {err}"));
        }
        if val.get("verification_required").is_some_and(|v| !v.is_null()) {
            return Err("URNetwork 账号需要额外验证，请改用 JWT 或 Passphrase 登录".to_string());
        }
        if !status.is_success() {
            return Err(format!("URNetwork 账号密码登录失败 (HTTP {status})"));
        }
        return val
            .get("network")
            .and_then(|n| n.get("by_jwt"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "URNetwork 登录未返回 network.by_jwt".to_string());
    }
    Err(
        "缺少 URNetwork 凭据：请填写 JWT / Passphrase 登录 / Auth Code / 账号密码，或填写已有 endpoint"
            .to_string(),
    )
}

fn is_country_excluded(name: &str, code: Option<&str>, excludes: &[String]) -> bool {
    let name_lc = name.trim().to_ascii_lowercase();
    let code_lc = code.map(|c| c.trim().to_ascii_lowercase());
    excludes.iter().any(|raw| {
        let ex = raw.trim().to_ascii_lowercase();
        !ex.is_empty() && (ex == name_lc || code_lc.as_deref() == Some(ex.as_str()))
    })
}

fn parse_country_candidates(val: &Value, pool_size: usize, excludes: &[String]) -> Vec<UrCandidate> {
    let Some(items) = val.get("locations").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut rows: Vec<(String, String, u32)> = Vec::new();
    for item in items {
        let loc_type = item.get("location_type").and_then(Value::as_str).unwrap_or("");
        if loc_type != "country" {
            continue;
        }
        let count = item.get("provider_count").and_then(Value::as_u64).unwrap_or(0) as u32;
        if count == 0 {
            continue;
        }
        let Some(name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let code = item
            .get("country_code")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if is_country_excluded(name, if code.is_empty() { None } else { Some(code) }, excludes) {
            continue;
        }
        rows.push((name.to_string(), code.to_string(), count));
    }
    rows.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (name, code, count) in rows {
        let key = name.to_ascii_lowercase();
        if !seen.insert(key) {
            continue;
        }
        let label = if code.is_empty() {
            name.clone()
        } else {
            format!("{name} ({code})")
        };
        out.push(UrCandidate {
            id: format!("country:{name}"),
            label,
            env_pairs: vec![("COUNTRY", name)],
            provider_count: Some(count),
        });
        if out.len() >= pool_size {
            break;
        }
    }
    out
}

fn curated_country_candidates(pool_size: usize, excludes: &[String]) -> Vec<UrCandidate> {
    let mut out = Vec::new();
    for (name, code) in CURATED_FALLBACK_COUNTRIES {
        if is_country_excluded(name, Some(code), excludes) {
            continue;
        }
        out.push(UrCandidate {
            id: format!("country:{name}"),
            label: format!("{name} ({code})"),
            env_pairs: vec![("COUNTRY", (*name).to_string())],
            provider_count: None,
        });
        if out.len() >= pool_size {
            break;
        }
    }
    out
}

async fn find_location_id(
    client: &reqwest::Client,
    api_url: &str,
    jwt: &str,
    city: Option<&str>,
    country: Option<&str>,
    region: Option<&str>,
) -> Option<(String, String)> {
    let mut locations: Vec<Value> = Vec::new();
    if let Ok(resp) = client
        .get(format!("{api_url}/network/provider-locations"))
        .bearer_auth(jwt)
        .send()
        .await
    {
        if let Ok(val) = resp.json::<Value>().await {
            if let Some(arr) = val.get("locations").and_then(Value::as_array) {
                locations.extend(arr.iter().cloned());
            }
        }
    }
    for q in [city, region].into_iter().flatten() {
        if let Ok(resp) = client
            .post(format!("{api_url}/network/find-provider-locations"))
            .bearer_auth(jwt)
            .json(&json!({ "query": q }))
            .send()
            .await
        {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some(arr) = val.get("locations").and_then(Value::as_array) {
                    locations.extend(arr.iter().cloned());
                }
            }
        }
    }

    let lookup = |loc_type: &str, target: &str| -> Option<(String, String)> {
        let t_lc = target.trim().to_ascii_lowercase();
        for v in &locations {
            if v.get("location_type").and_then(Value::as_str) != Some(loc_type) {
                continue;
            }
            let name = v.get("name").and_then(Value::as_str).unwrap_or("");
            if name.trim().to_ascii_lowercase() == t_lc {
                if let Some(id) = v.get("location_id").and_then(Value::as_str) {
                    return Some((id.to_string(), name.trim().to_string()));
                }
            }
        }
        None
    };

    if let Some(c) = city {
        if let Some(hit) = lookup("city", c) {
            return Some(hit);
        }
    }
    if let Some(c) = country {
        if let Some(hit) = lookup("country", c) {
            return Some(hit);
        }
    }
    if let Some(r) = region {
        if let Some(hit) = lookup("region", r) {
            return Some(hit);
        }
    }
    None
}

async fn discover_location_providers(
    client: &reqwest::Client,
    api_url: &str,
    jwt: &str,
    city: Option<&str>,
    country: Option<&str>,
    region: Option<&str>,
    pool_size: usize,
) -> Result<Vec<UrCandidate>, String> {
    let (loc_id, loc_label) = find_location_id(client, api_url, jwt, city, country, region)
        .await
        .ok_or_else(|| "未在 API 中匹配到指定地区 location_id".to_string())?;

    let auth_resp = client
        .post(format!("{api_url}/network/auth-client"))
        .bearer_auth(jwt)
        .json(&json!({
            "description": "uraether-pool",
            "device_spec": "socks5",
        }))
        .send()
        .await
        .map_err(|e| format!("auth-client 请求失败: {e}"))?;
    let auth_val: Value = auth_resp
        .json()
        .await
        .map_err(|e| format!("解析 auth-client 响应失败: {e}"))?;
    if let Some(err) = extract_api_error(&auth_val) {
        return Err(format!("auth-client 失败: {err}"));
    }
    let client_jwt = auth_val
        .get("by_client_jwt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "auth-client 未返回 by_client_jwt".to_string())?;

    let fp_resp = client
        .post(format!("{api_url}/network/find-providers2"))
        .bearer_auth(client_jwt)
        .json(&json!({
            "specs": [{ "location_id": loc_id }],
            "count": pool_size,
            "exclude_client_ids": [],
            "rank_mode": "quality",
        }))
        .send()
        .await
        .map_err(|e| format!("find-providers2 请求失败: {e}"))?;
    let fp_val: Value = fp_resp
        .json()
        .await
        .map_err(|e| format!("解析 find-providers2 响应失败: {e}"))?;
    if let Some(err) = extract_api_error(&fp_val) {
        return Err(format!("find-providers2 失败: {err}"));
    }

    let Some(providers) = fp_val.get("providers").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in providers {
        let Some(cid) = p
            .get("client_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if !seen.insert(cid.to_string()) {
            continue;
        }
        out.push(UrCandidate {
            id: format!("provider:{cid}"),
            label: format!("{loc_label} · {}", tail8(cid)),
            env_pairs: vec![("PROVIDER_ID", cid.to_string())],
            provider_count: None,
        });
        if out.len() >= pool_size {
            break;
        }
    }
    Ok(out)
}

async fn discover_candidates(
    client: &reqwest::Client,
    api_url: &str,
    jwt: &str,
    opts: &UrNetworkOptions,
    pool_size: usize,
    active_workers: usize,
    source_name: &str,
    logs: &LogHub,
) -> (String, Vec<UrCandidate>, usize) {
    let provider_id = non_empty(&opts.provider_id);
    let country = non_empty(&opts.country);
    let region = non_empty(&opts.region);
    let city = non_empty(&opts.city);
    let excludes = opts.exclude_countries.clone().unwrap_or_default();

    // 1. Pinned provider ID mode.
    if let Some(pid) = provider_id {
        let cand = UrCandidate {
            id: format!("provider:{pid}"),
            label: format!("Provider · {}", tail8(pid)),
            env_pairs: vec![("PROVIDER_ID", pid.to_string())],
            provider_count: None,
        };
        return ("pinned".to_string(), vec![cand], 1);
    }

    // 2. Global auto mode (no country/region/city restriction).
    if country.is_none() && region.is_none() && city.is_none() {
        let mut cands = match client
            .get(format!("{api_url}/network/provider-locations"))
            .bearer_auth(jwt)
            .send()
            .await
        {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(val) => parse_country_candidates(&val, pool_size, &excludes),
                Err(e) => {
                    logs.push(
                        "warn",
                        source_name,
                        format!("解析 URNetwork 节点地区列表失败，改用内置候选国家列表: {e}"),
                    );
                    Vec::new()
                }
            },
            Err(e) => {
                logs.push(
                    "warn",
                    source_name,
                    format!("拉取 URNetwork 节点地区列表失败，改用内置候选国家列表: {e}"),
                );
                Vec::new()
            }
        };

        if cands.len() < 4 {
            let fallback = curated_country_candidates(pool_size, &excludes);
            if !fallback.is_empty() {
                if !cands.is_empty() {
                    logs.push(
                        "warn",
                        source_name,
                        format!(
                            "API 仅返回 {} 个可用国家，补充内置候选国家列表",
                            cands.len()
                        ),
                    );
                }
                let mut seen: HashSet<String> =
                    cands.iter().map(|c| c.id.to_ascii_lowercase()).collect();
                for fc in fallback {
                    if seen.insert(fc.id.to_ascii_lowercase()) {
                        cands.push(fc);
                    }
                    if cands.len() >= pool_size {
                        break;
                    }
                }
            }
        }

        let target_workers = active_workers.min(cands.len()).max(1);
        return ("global".to_string(), cands, target_workers);
    }

    // 3. Location mode: try to discover multiple distinct providers in that location.
    match discover_location_providers(client, api_url, jwt, city, country, region, pool_size).await
    {
        Ok(cands) if cands.len() >= 2 => {
            let target_workers = active_workers.min(cands.len()).max(1);
            return ("location".to_string(), cands, target_workers);
        }
        Ok(cands) => {
            logs.push(
                "info",
                source_name,
                format!(
                    "指定地区仅发现 {} 个独立 provider，改用 {} 个地区并发工作节点（内部自动多出口）",
                    cands.len(),
                    active_workers
                ),
            );
        }
        Err(e) => {
            logs.push(
                "warn",
                source_name,
                format!("拉取指定地区候选节点失败，回退地区多工作节点模式: {e}"),
            );
        }
    }

    let loc_label = city
        .or(country)
        .or(region)
        .unwrap_or("Location")
        .to_string();
    let mut base_env = Vec::new();
    if let Some(c) = country {
        base_env.push(("COUNTRY", c.to_string()));
    }
    if let Some(r) = region {
        base_env.push(("REGION", r.to_string()));
    }
    if let Some(ct) = city {
        base_env.push(("CITY", ct.to_string()));
    }
    let cands: Vec<UrCandidate> = (1..=active_workers)
        .map(|i| UrCandidate {
            id: format!("loc:{loc_label}#{i}"),
            label: format!("{loc_label} #{i}"),
            env_pairs: base_env.clone(),
            provider_count: None,
        })
        .collect();
    ("location".to_string(), cands, active_workers.max(1))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeTarget {
    host: String,
    port: u16,
    path: String,
}

fn parse_probe_url(raw: Option<&str>) -> ProbeTarget {
    let url = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_URL);
    let stripped = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let (authority, path_part) = match stripped.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (stripped, "/generate_204".to_string()),
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, tail)) => {
                let p = tail
                    .strip_prefix(':')
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(80);
                (h.to_string(), p)
            }
            None => (authority.to_string(), 80),
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            (h.to_string(), p)
        } else {
            (authority.to_string(), 80)
        }
    } else {
        (authority.to_string(), 80)
    };
    let path = if path_part.is_empty() {
        "/".to_string()
    } else {
        path_part
    };
    ProbeTarget { host, port, path }
}

async fn probe_upstream_e2e(
    upstream: &Upstream,
    target: &ProbeTarget,
    timeout: Duration,
) -> Result<u64, String> {
    let start = Instant::now();
    let probe = async {
        let mut stream = upstream.connect_host(&target.host, target.port).await?;
        let host_header = if target.port == 80 {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let req = format!(
            "HEAD {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: URAether-Probe/1.0\r\nConnection: close\r\n\r\n",
            target.path, host_header
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("发送探测请求失败: {e}"))?;
        let mut buf = [0u8; 128];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("读取探测响应失败: {e}"))?;
        if n == 0 {
            return Err("探测连接被远端提前关闭".to_string());
        }
        if buf[..n].starts_with(b"HTTP/1.") {
            Ok(start.elapsed().as_millis() as u64)
        } else {
            Err("探测响应非 HTTP/1.x".to_string())
        }
    };
    tokio::time::timeout(timeout, probe)
        .await
        .map_err(|_| format!("探测超时 ({}ms)", timeout.as_millis()))?
}

fn build_local_upstream(bind: SocketAddr, opts: &UrNetworkOptions) -> Result<Upstream, String> {
    let url = match (non_empty(&opts.socks_user), non_empty(&opts.socks_password)) {
        (Some(u), Some(p)) => format!("socks5://{u}:{p}@{bind}"),
        (Some(u), None) => format!("socks5://{u}@{bind}"),
        _ => format!("socks5://{bind}"),
    };
    Upstream::parse(&url)
}

async fn spawn_worker(
    bin: PathBuf,
    jwt: String,
    candidate: UrCandidate,
    opts: UrNetworkOptions,
    source_name: String,
    logs: Arc<LogHub>,
    job: Option<Arc<ProcessJob>>,
    ready_timeout: Duration,
) -> Result<ManagedWorker, String> {
    let port = pick_free_port()?;
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    let mut cmd = Command::new(&bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("ADDR", bind.to_string())
        .env("JWT", &jwt);

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    for (k, v) in &candidate.env_pairs {
        cmd.env(k, v);
    }
    let extra_env: &[(&str, &Option<String>)] = &[
        ("API_URL", &opts.api_url),
        ("PLATFORM_URL", &opts.platform_url),
        ("SOCKS_USER", &opts.socks_user),
        ("SOCKS_PASSWORD", &opts.socks_password),
    ];
    for (k, v) in extra_env {
        if let Some(val) = non_empty(v) {
            cmd.env(k, val);
        }
    }

    logs.push(
        "info",
        &source_name,
        format!("正在启动工作节点 [{}] ({bind})", candidate.label),
    );
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动工作节点 [{}] 失败: {e}", candidate.label))?;
    if let Some(j) = job.as_deref() {
        j.assign_tokio_child(&child);
    }

    let tail = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(LOG_TAIL_LINES)));
    let mut log_tasks = Vec::new();
    let tag = format!("[{}]", candidate.label);
    if let Some(stdout) = child.stdout.take() {
        log_tasks.push(spawn_log_reader(
            stdout,
            source_name.clone(),
            tag.clone(),
            "info",
            Arc::clone(&logs),
            Arc::clone(&tail),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        log_tasks.push(spawn_log_reader(
            stderr,
            source_name.clone(),
            tag,
            "warn",
            Arc::clone(&logs),
            Arc::clone(&tail),
        ));
    }

    let deadline = Instant::now() + ready_timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let detail = tail
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ");
            for t in log_tasks {
                t.abort();
            }
            return Err(format!(
                "工作节点 [{}] 提前退出 ({status}): {detail}",
                candidate.label
            ));
        }
        if socks_answers(bind, Duration::from_millis(400)).await {
            break;
        }
        if Instant::now() >= deadline {
            for t in log_tasks {
                t.abort();
            }
            let _ = child.start_kill();
            return Err(format!(
                "工作节点 [{}] 在 {}s 内未就绪",
                candidate.label,
                ready_timeout.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let upstream = build_local_upstream(bind, &opts)?;
    logs.push(
        "info",
        &source_name,
        format!("工作节点 [{}] SOCKS5 已就绪 ({bind})", candidate.label),
    );

    Ok(ManagedWorker {
        candidate,
        child,
        upstream,
        port,
        log_tasks,
        healthy: true,
        last_rtt_ms: None,
        consecutive_failures: 0,
        faster_streak: 0,
    })
}

fn pick_next_candidate(
    candidates: &[UrCandidate],
    in_use: &HashSet<String>,
    cooldowns: &mut HashMap<String, Instant>,
    now: Instant,
) -> Option<UrCandidate> {
    cooldowns.retain(|_, until| *until > now);

    // First try candidates neither in use nor in cooldown.
    if let Some(cand) = candidates
        .iter()
        .find(|c| !in_use.contains(&c.id) && !cooldowns.contains_key(&c.id))
    {
        return Some(cand.clone());
    }

    // If all unused candidates are cooling down, clear cooldowns and pick one not in use.
    let unused_exists = candidates.iter().any(|c| !in_use.contains(&c.id));
    if unused_exists {
        cooldowns.clear();
        return candidates
            .iter()
            .find(|c| !in_use.contains(&c.id))
            .cloned();
    }

    None
}

fn build_pool_snapshot(
    mode: &str,
    candidate_count: usize,
    active_id: Option<&str>,
    workers: &[ManagedWorker],
) -> UrPoolSnapshot {
    let mut active_node = None;
    let mut active_rtt_ms = None;
    let mut healthy_workers = 0usize;
    let mut snap_workers = Vec::with_capacity(workers.len());

    for w in workers {
        let is_active = active_id == Some(w.candidate.id.as_str());
        if w.healthy {
            healthy_workers += 1;
        }
        if is_active {
            active_node = Some(w.candidate.label.clone());
            active_rtt_ms = w.last_rtt_ms;
        }
        snap_workers.push(UrWorkerSnapshot {
            id: w.candidate.id.clone(),
            label: w.candidate.label.clone(),
            healthy: w.healthy,
            active: is_active,
            rtt_ms: w.last_rtt_ms,
            consecutive_failures: w.consecutive_failures,
            port: w.port,
        });
    }

    UrPoolSnapshot {
        mode: mode.to_string(),
        active_node,
        active_rtt_ms,
        healthy_workers,
        total_workers: workers.len(),
        candidate_count,
        workers: snap_workers,
    }
}

fn choose_best_healthy_index(workers: &[ManagedWorker], exclude_id: Option<&str>) -> Option<usize> {
    workers
        .iter()
        .enumerate()
        .filter(|(_, w)| w.healthy && exclude_id != Some(w.candidate.id.as_str()))
        .min_by_key(|(_, w)| w.last_rtt_ms.unwrap_or(u64::MAX / 2))
        .map(|(idx, _)| idx)
}

fn should_promote_faster(
    active_rtt: Option<u64>,
    cand_rtt: Option<u64>,
) -> bool {
    let (Some(a), Some(c)) = (active_rtt, cand_rtt) else {
        return false;
    };
    a >= c.saturating_add(150) && (c as f64) < (a as f64) * 0.6
}

fn publish_pool_state(
    mode: &str,
    candidate_count: usize,
    active_id: &Option<String>,
    workers: &[ManagedWorker],
    sink: &Arc<dyn UrTargetSink>,
) {
    let snap = build_pool_snapshot(mode, candidate_count, active_id.as_deref(), workers);
    let status = if snap.healthy_workers > 0 {
        CoreStatus::Running
    } else if snap.total_workers > 0 {
        CoreStatus::Degraded
    } else {
        CoreStatus::Error("无可用 URNetwork 工作节点".to_string())
    };
    sink.set_status(status);
    sink.set_pool_snapshot(snap);
}

#[allow(clippy::too_many_arguments)]
pub async fn start_urnetwork(
    source_name: &str,
    opts: &UrNetworkOptions,
    override_bin: Option<&PathBuf>,
    logs: Arc<LogHub>,
    job: Option<Arc<ProcessJob>>,
    sink: Arc<dyn UrTargetSink>,
) -> Result<UrNetworkProcess, String> {
    // 1. Attach mode: existing URNetwork SOCKS5 proxy endpoint.
    if let Some(ep_raw) = non_empty(&opts.endpoint) {
        let upstream = Upstream::parse(ep_raw)?;
        let addr = if let Ok(ip) = upstream.host.parse::<IpAddr>() {
            SocketAddr::new(ip, upstream.port)
        } else {
            tokio::net::lookup_host((upstream.host.as_str(), upstream.port))
                .await
                .map_err(|e| format!("无法解析 endpoint '{ep_raw}': {e}"))?
                .next()
                .ok_or_else(|| format!("endpoint '{ep_raw}' 未解析到 IP"))?
        };
        sink.set_pool_snapshot(UrPoolSnapshot {
            mode: "endpoint".to_string(),
            active_node: Some(upstream.endpoint()),
            active_rtt_ms: None,
            healthy_workers: 1,
            total_workers: 1,
            candidate_count: 1,
            workers: vec![UrWorkerSnapshot {
                id: "endpoint".to_string(),
                label: upstream.endpoint(),
                healthy: true,
                active: true,
                rtt_ms: None,
                consecutive_failures: 0,
                port: addr.port(),
            }],
        });
        logs.push(
            "info",
            source_name,
            format!("已挂载外部 URNetwork 代理: {}", upstream.endpoint()),
        );
        return Ok(UrNetworkProcess {
            upstream,
            socks: addr,
            mode: UrProcessMode::Attach,
        });
    }

    // 2. Pool mode: discover candidates and manage concurrent upstream `urnetwork-proxy-socks` workers.
    let bin = find_urnetwork_binary(override_bin, opts.binary.as_deref()).ok_or_else(|| {
        "未找到 urnetwork-proxy-socks 可执行文件，请运行 scripts/setup-urnetwork.ps1 或填写 endpoint"
            .to_string()
    })?;
    if !has_credentials(opts) {
        return Err(
            "缺少 URNetwork 凭据：请填写 JWT / Passphrase 登录 / Auth Code / 账号密码，或填写已有 endpoint"
                .to_string(),
        );
    }

    let pool_size = opts
        .pool_size
        .unwrap_or(DEFAULT_POOL_SIZE)
        .clamp(MIN_POOL_SIZE, MAX_POOL_SIZE);
    let requested_workers = opts
        .active_workers
        .unwrap_or(DEFAULT_ACTIVE_WORKERS)
        .clamp(MIN_ACTIVE_WORKERS, MAX_ACTIVE_WORKERS);
    let probe_interval = Duration::from_secs(
        opts.probe_interval_secs
            .unwrap_or(DEFAULT_PROBE_INTERVAL_SECS)
            .clamp(MIN_PROBE_INTERVAL_SECS, MAX_PROBE_INTERVAL_SECS),
    );
    let rotate_interval = opts
        .rotate_interval_secs
        .filter(|&s| s > 0)
        .map(Duration::from_secs);
    let ready_timeout = Duration::from_secs(opts.ready_secs.unwrap_or(DEFAULT_WORKER_READY_SECS));
    let probe_target = parse_probe_url(opts.probe_url.as_deref());
    let api_url = normalize_api_url(opts.api_url.as_deref());

    let http_client = api_client()?;
    let jwt = resolve_jwt(&http_client, &api_url, opts).await?;

    let (pool_mode, candidates, target_workers) = discover_candidates(
        &http_client,
        &api_url,
        &jwt,
        opts,
        pool_size,
        requested_workers,
        source_name,
        &logs,
    )
    .await;

    if candidates.is_empty() {
        return Err("未发现任何可用的 URNetwork 候选节点".to_string());
    }

    let mode_label = match pool_mode.as_str() {
        "global" => "全球自动模式",
        "pinned" => "指定 Provider 模式",
        _ => "指定地区候选池模式",
    };
    logs.push(
        "info",
        source_name,
        format!(
            "URNetwork {mode_label}：已发现 {} 个候选节点，启动 {target_workers} 个并发保活工作节点",
            candidates.len()
        ),
    );

    let initial_cands: Vec<UrCandidate> = candidates.iter().take(target_workers).cloned().collect();
    let (init_tx, mut init_rx) = mpsc::channel::<Result<ManagedWorker, String>>(initial_cands.len());
    for cand in initial_cands.clone() {
        let tx = init_tx.clone();
        let bin_c = bin.clone();
        let jwt_c = jwt.clone();
        let opts_c = opts.clone();
        let src_c = source_name.to_string();
        let logs_c = Arc::clone(&logs);
        let job_c = job.clone();
        tokio::spawn(async move {
            let res = spawn_worker(
                bin_c,
                jwt_c,
                cand,
                opts_c,
                src_c,
                logs_c,
                job_c,
                ready_timeout,
            )
            .await;
            let _ = tx.send(res).await;
        });
    }
    drop(init_tx);

    // Wait for the FIRST ready worker so startup stays fast while remaining workers finish warming.
    let mut first_worker: Option<ManagedWorker> = None;
    let mut errors: Vec<String> = Vec::new();
    while let Some(res) = init_rx.recv().await {
        match res {
            Ok(w) => {
                first_worker = Some(w);
                break;
            }
            Err(e) => {
                logs.push("warn", source_name, e.clone());
                errors.push(e);
            }
        }
    }

    let mut first_worker = first_worker.ok_or_else(|| {
        format!(
            "所有初始 URNetwork 工作节点均启动失败: {}",
            errors.join(" | ")
        )
    })?;

    // Run a quick initial E2E probe (non-fatal on startup while exits warm up).
    if let Ok(rtt) = probe_upstream_e2e(&first_worker.upstream, &probe_target, PROBE_TIMEOUT).await {
        first_worker.last_rtt_ms = Some(rtt);
        first_worker.healthy = true;
        logs.push(
            "info",
            source_name,
            format!(
                "URNetwork 节点 [{}] 端到端探测通过 ({rtt}ms)",
                first_worker.candidate.label
            ),
        );
    }

    let first_upstream = first_worker.upstream.clone();
    let first_port = first_worker.port;
    let first_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), first_port);
    let first_id = first_worker.candidate.id.clone();

    let workers = Arc::new(Mutex::new(vec![first_worker]));
    sink.set_active_endpoint(first_upstream.clone(), first_port);
    {
        let g = workers.lock().unwrap_or_else(|p| p.into_inner());
        publish_pool_state(
            &pool_mode,
            candidates.len(),
            &Some(first_id.clone()),
            &g,
            &sink,
        );
    }

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<PoolCommand>();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let manager_task = tokio::spawn(run_pool_manager(PoolManagerArgs {
        source_name: source_name.to_string(),
        pool_mode,
        candidates,
        target_workers,
        bin,
        jwt,
        opts: opts.clone(),
        ready_timeout,
        probe_interval,
        rotate_interval,
        probe_target,
        workers: Arc::clone(&workers),
        active_id: Some(first_id),
        init_rx: Some(init_rx),
        cmd_rx,
        shutdown_rx,
        logs,
        job,
        sink,
    }));

    Ok(UrNetworkProcess {
        upstream: first_upstream,
        socks: first_bind,
        mode: UrProcessMode::Pool {
            workers,
            cmd_tx,
            shutdown_tx,
            manager_task: Some(manager_task),
        },
    })
}

struct PoolManagerArgs {
    source_name: String,
    pool_mode: String,
    candidates: Vec<UrCandidate>,
    target_workers: usize,
    bin: PathBuf,
    jwt: String,
    opts: UrNetworkOptions,
    ready_timeout: Duration,
    probe_interval: Duration,
    rotate_interval: Option<Duration>,
    probe_target: ProbeTarget,
    workers: Arc<Mutex<Vec<ManagedWorker>>>,
    active_id: Option<String>,
    init_rx: Option<mpsc::Receiver<Result<ManagedWorker, String>>>,
    cmd_rx: mpsc::UnboundedReceiver<PoolCommand>,
    shutdown_rx: watch::Receiver<bool>,
    logs: Arc<LogHub>,
    job: Option<Arc<ProcessJob>>,
    sink: Arc<dyn UrTargetSink>,
}

async fn run_pool_manager(mut args: PoolManagerArgs) {
    let mut cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut active_since = Instant::now();
    let mut pending_spawns: usize = 0;

    // Channel for background refill spawns.
    let (refill_tx, mut refill_rx) = mpsc::unbounded_channel::<(String, Result<ManagedWorker, String>)>();
    let mut spawning_ids: HashSet<String> = HashSet::new();

    // Drain remaining initial workers if any.
    if let Some(mut init_rx) = args.init_rx.take() {
        let tx = refill_tx.clone();
        tokio::spawn(async move {
            while let Some(res) = init_rx.recv().await {
                let id = res
                    .as_ref()
                    .map(|w| w.candidate.id.clone())
                    .unwrap_or_default();
                let _ = tx.send((id, res));
            }
        });
        pending_spawns = args.target_workers.saturating_sub(1);
    }

    let mut ticker = tokio::time::interval(args.probe_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip immediate first tick since we already probed the first worker.
    ticker.tick().await;

    let mut rotate_requested_without_standby = false;

    loop {
        let do_probe;
        let mut rotate_now = false;

        tokio::select! {
            changed = args.shutdown_rx.changed() => {
                if changed.is_err() || *args.shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            Some(cmd) = args.cmd_rx.recv() => {
                match cmd {
                    PoolCommand::RotateNow => {
                        rotate_now = true;
                        do_probe = false;
                    }
                }
            }
            Some((cand_id, res)) = refill_rx.recv() => {
                pending_spawns = pending_spawns.saturating_sub(1);
                if !cand_id.is_empty() {
                    spawning_ids.remove(&cand_id);
                }
                match res {
                    Ok(mut w) => {
                        if let Ok(rtt) = probe_upstream_e2e(&w.upstream, &args.probe_target, PROBE_TIMEOUT).await {
                            w.last_rtt_ms = Some(rtt);
                            w.healthy = true;
                        }
                        let new_id = w.candidate.id.clone();
                        let new_label = w.candidate.label.clone();
                        let new_up = w.upstream.clone();
                        let new_port = w.port;
                        let new_rtt = w.last_rtt_ms;

                        let should_activate = rotate_requested_without_standby
                            || args.active_id.is_none()
                            || {
                                let g = args.workers.lock().unwrap_or_else(|p| p.into_inner());
                                !g.iter().any(|ew| Some(ew.candidate.id.as_str()) == args.active_id.as_deref() && ew.healthy)
                            };

                        {
                            let mut g = args.workers.lock().unwrap_or_else(|p| p.into_inner());
                            g.push(w);
                            if should_activate {
                                args.active_id = Some(new_id);
                                active_since = Instant::now();
                                rotate_requested_without_standby = false;
                                args.sink.set_active_endpoint(new_up, new_port);
                                let rtt_txt = new_rtt.map(|r| format!(" ({r}ms)")).unwrap_or_default();
                                args.logs.push(
                                    "info",
                                    &args.source_name,
                                    format!("URNetwork 已切换至新节点 [{new_label}]{rtt_txt}"),
                                );
                            }
                            publish_pool_state(
                                &args.pool_mode,
                                args.candidates.len(),
                                &args.active_id,
                                &g,
                                &args.sink,
                            );
                        }
                    }
                    Err(e) => {
                        args.logs.push("warn", &args.source_name, e);
                        if !cand_id.is_empty() {
                            cooldowns.insert(cand_id, Instant::now() + COOLDOWN_DURATION);
                        }
                    }
                }
                continue;
            }
            _ = ticker.tick() => {
                do_probe = true;
            }
        }

        // 1. Prune exited children.
        {
            let mut g = args.workers.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            let mut i = 0;
            while i < g.len() {
                if !g[i].is_alive() {
                    let dead = g.remove(i);
                    args.logs.push(
                        "warn",
                        &args.source_name,
                        format!("工作节点 [{}] 进程已退出，加入冷却并准备替换", dead.candidate.label),
                    );
                    cooldowns.insert(dead.candidate.id.clone(), now + COOLDOWN_DURATION);
                    if args.active_id.as_deref() == Some(dead.candidate.id.as_str()) {
                        args.active_id = None;
                    }
                } else {
                    i += 1;
                }
            }
        }

        // 2. Concurrent E2E probe & keepalive on all live workers.
        if do_probe {
            let targets: Vec<(String, Upstream)> = {
                let g = args.workers.lock().unwrap_or_else(|p| p.into_inner());
                g.iter()
                    .map(|w| (w.candidate.id.clone(), w.upstream.clone()))
                    .collect()
            };

            let mut probe_tasks = Vec::with_capacity(targets.len());
            for (id, up) in targets {
                let target = args.probe_target.clone();
                probe_tasks.push(tokio::spawn(async move {
                    let res = probe_upstream_e2e(&up, &target, PROBE_TIMEOUT).await;
                    (id, res)
                }));
            }

            let mut results = Vec::with_capacity(probe_tasks.len());
            for t in probe_tasks {
                if let Ok(item) = t.await {
                    results.push(item);
                }
            }

            let mut g = args.workers.lock().unwrap_or_else(|p| p.into_inner());
            let active_rtt_before = g
                .iter()
                .find(|w| args.active_id.as_deref() == Some(w.candidate.id.as_str()))
                .and_then(|w| w.last_rtt_ms);

            for (id, res) in results {
                if let Some(w) = g.iter_mut().find(|w| w.candidate.id == id) {
                    match res {
                        Ok(rtt) => {
                            let was_unhealthy = !w.healthy;
                            w.healthy = true;
                            w.last_rtt_ms = Some(rtt);
                            w.consecutive_failures = 0;
                            if was_unhealthy {
                                args.logs.push(
                                    "info",
                                    &args.source_name,
                                    format!("工作节点 [{}] 探测恢复 ({rtt}ms)", w.candidate.label),
                                );
                            }
                            if args.active_id.as_deref() != Some(w.candidate.id.as_str())
                                && should_promote_faster(active_rtt_before, Some(rtt))
                            {
                                w.faster_streak = w.faster_streak.saturating_add(1);
                            } else {
                                w.faster_streak = 0;
                            }
                        }
                        Err(err) => {
                            w.consecutive_failures = w.consecutive_failures.saturating_add(1);
                            w.faster_streak = 0;
                            if w.consecutive_failures >= FAILOVER_FAILURES && w.healthy {
                                w.healthy = false;
                                args.logs.push(
                                    "warn",
                                    &args.source_name,
                                    format!(
                                        "工作节点 [{}] 连续 {} 次探测失败 ({err})，标记为不健康",
                                        w.candidate.label, w.consecutive_failures
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        // 3. Handle manual rotation, automatic failover, hysteresis promotion, periodic rotation, and eviction.
        let mut to_spawn: Vec<UrCandidate> = Vec::new();
        {
            let mut g = args.workers.lock().unwrap_or_else(|p| p.into_inner());
            let old_active_id = args.active_id.clone();
            let old_active_label = old_active_id
                .as_deref()
                .and_then(|aid| g.iter().find(|w| w.candidate.id == aid))
                .map(|w| w.candidate.label.clone())
                .unwrap_or_else(|| "无".to_string());

            let active_healthy = args
                .active_id
                .as_deref()
                .and_then(|aid| g.iter().find(|w| w.candidate.id == aid))
                .is_some_and(|w| w.healthy);

            if rotate_now {
                if let Some(best_idx) = choose_best_healthy_index(&g, args.active_id.as_deref()) {
                    let chosen = &g[best_idx];
                    args.active_id = Some(chosen.candidate.id.clone());
                    active_since = Instant::now();
                    rotate_requested_without_standby = false;
                    args.sink.set_active_endpoint(chosen.upstream.clone(), chosen.port);
                    let rtt_txt = chosen
                        .last_rtt_ms
                        .map(|r| format!(" ({r}ms)"))
                        .unwrap_or_default();
                    args.logs.push(
                        "info",
                        &args.source_name,
                        format!(
                            "URNetwork 手动切换节点: {old_active_label} -> [{}]{rtt_txt}",
                            chosen.candidate.label
                        ),
                    );
                } else {
                    rotate_requested_without_standby = true;
                    args.logs.push(
                        "info",
                        &args.source_name,
                        "URNetwork 暂无其他健康备选节点，正在拉起新候选节点并准备切换",
                    );
                    // Spawn one extra replacement if there are unused candidates.
                    let in_use: HashSet<String> = g
                        .iter()
                        .map(|w| w.candidate.id.clone())
                        .chain(spawning_ids.iter().cloned())
                        .collect();
                    if let Some(cand) =
                        pick_next_candidate(&args.candidates, &in_use, &mut cooldowns, Instant::now())
                    {
                        spawning_ids.insert(cand.id.clone());
                        to_spawn.push(cand);
                    }
                }
            } else if !active_healthy {
                if let Some(best_idx) = choose_best_healthy_index(&g, None) {
                    let chosen = &g[best_idx];
                    args.active_id = Some(chosen.candidate.id.clone());
                    active_since = Instant::now();
                    args.sink.set_active_endpoint(chosen.upstream.clone(), chosen.port);
                    let rtt_txt = chosen
                        .last_rtt_ms
                        .map(|r| format!(" ({r}ms)"))
                        .unwrap_or_default();
                    args.logs.push(
                        "info",
                        &args.source_name,
                        format!(
                            "URNetwork 自动切换节点: {old_active_label} -> [{}]{rtt_txt}",
                            chosen.candidate.label
                        ),
                    );
                }
            } else if let Some(rot_iv) = args.rotate_interval {
                if active_since.elapsed() >= rot_iv {
                    if let Some(best_idx) = choose_best_healthy_index(&g, args.active_id.as_deref()) {
                        let chosen = &g[best_idx];
                        args.active_id = Some(chosen.candidate.id.clone());
                        active_since = Instant::now();
                        args.sink.set_active_endpoint(chosen.upstream.clone(), chosen.port);
                        let rtt_txt = chosen
                            .last_rtt_ms
                            .map(|r| format!(" ({r}ms)"))
                            .unwrap_or_default();
                        args.logs.push(
                            "info",
                            &args.source_name,
                            format!(
                                "URNetwork 定时轮换节点: {old_active_label} -> [{}]{rtt_txt}",
                                chosen.candidate.label
                            ),
                        );
                    }
                }
            } else if let Some((best_idx, _)) = g
                .iter()
                .enumerate()
                .filter(|(_, w)| {
                    w.healthy
                        && args.active_id.as_deref() != Some(w.candidate.id.as_str())
                        && w.faster_streak >= 2
                })
                .min_by_key(|(_, w)| w.last_rtt_ms.unwrap_or(u64::MAX))
                .map(|(i, w)| (i, w.last_rtt_ms))
            {
                let chosen_id = g[best_idx].candidate.id.clone();
                let chosen_label = g[best_idx].candidate.label.clone();
                let chosen_up = g[best_idx].upstream.clone();
                let chosen_port = g[best_idx].port;
                let chosen_rtt = g[best_idx].last_rtt_ms;
                for w in g.iter_mut() {
                    w.faster_streak = 0;
                }
                args.active_id = Some(chosen_id);
                active_since = Instant::now();
                args.sink.set_active_endpoint(chosen_up, chosen_port);
                let rtt_txt = chosen_rtt.map(|r| format!(" ({r}ms)")).unwrap_or_default();
                args.logs.push(
                    "info",
                    &args.source_name,
                    format!(
                        "URNetwork 优选更低延迟节点: {old_active_label} -> [{chosen_label}]{rtt_txt}"
                    ),
                );
            }

            // Evict workers that reached EVICT_FAILURES (keep at least 1 worker if it's the only one and no standby exists).
            let now = Instant::now();
            let mut idx = 0;
            while idx < g.len() {
                let can_evict = g[idx].consecutive_failures >= EVICT_FAILURES
                    && (g.len() > 1 || args.candidates.len() > 1);
                if can_evict {
                    let mut evicted = g.remove(idx);
                    evicted.stop();
                    cooldowns.insert(evicted.candidate.id.clone(), now + COOLDOWN_DURATION);
                    args.logs.push(
                        "warn",
                        &args.source_name,
                        format!(
                            "淘汰连续失败工作节点 [{}]（冷却 {}s）",
                            evicted.candidate.label,
                            COOLDOWN_DURATION.as_secs()
                        ),
                    );
                    if args.active_id.as_deref() == Some(evicted.candidate.id.as_str()) {
                        args.active_id = None;
                    }
                } else {
                    idx += 1;
                }
            }

            // Refill pool up to target_workers.
            let mut in_use: HashSet<String> = g
                .iter()
                .map(|w| w.candidate.id.clone())
                .chain(spawning_ids.iter().cloned())
                .collect();
            while g.len() + pending_spawns + to_spawn.len() < args.target_workers {
                let Some(cand) = pick_next_candidate(&args.candidates, &in_use, &mut cooldowns, now)
                else {
                    break;
                };
                in_use.insert(cand.id.clone());
                spawning_ids.insert(cand.id.clone());
                to_spawn.push(cand);
            }

            publish_pool_state(
                &args.pool_mode,
                args.candidates.len(),
                &args.active_id,
                &g,
                &args.sink,
            );
        }

        // Launch replacement spawns outside lock.
        for cand in to_spawn {
            pending_spawns += 1;
            let tx = refill_tx.clone();
            let bin_c = args.bin.clone();
            let jwt_c = args.jwt.clone();
            let opts_c = args.opts.clone();
            let src_c = args.source_name.clone();
            let logs_c = Arc::clone(&args.logs);
            let job_c = args.job.clone();
            let timeout = args.ready_timeout;
            let cid = cand.id.clone();
            tokio::spawn(async move {
                let res = spawn_worker(bin_c, jwt_c, cand, opts_c, src_c, logs_c, job_c, timeout).await;
                let _ = tx.send((cid, res));
            });
        }
    }
}

fn spawn_log_reader<R>(
    reader: R,
    source: String,
    prefix: String,
    level: &'static str,
    logs: Arc<LogHub>,
    tail: Arc<Mutex<VecDeque<String>>>,
) -> tokio::task::AbortHandle
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            {
                let mut g = tail.lock().unwrap_or_else(|p| p.into_inner());
                if g.len() >= LOG_TAIL_LINES {
                    g.pop_front();
                }
                g.push_back(trimmed.to_string());
            }
            logs.push(level, &source, format!("{prefix} {trimmed}"));
        }
    })
    .abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_country_candidates_sorted_filtered_and_capped() {
        let mut locs = vec![
            json!({"location_type": "city", "name": "New York", "country_code": "US", "provider_count": 999}),
            json!({"location_type": "country", "name": "ZeroPop", "country_code": "ZZ", "provider_count": 0}),
            json!({"location_type": "country", "name": "China", "country_code": "CN", "provider_count": 500}),
            json!({"location_type": "country", "name": "Russia", "country_code": "RU", "provider_count": 400}),
            json!({"location_type": "country", "name": "United States", "country_code": "US", "provider_count": 1000}),
            json!({"location_type": "country", "name": "United States", "country_code": "US", "provider_count": 900}),
        ];
        for i in 0..20 {
            locs.push(json!({
                "location_type": "country",
                "name": format!("Country{i:02}"),
                "country_code": format!("C{i}"),
                "provider_count": 100 + i
            }));
        }
        let val = json!({ "locations": locs });
        let excludes = vec!["china".to_string(), "RU".to_string()];
        let cands = parse_country_candidates(&val, 16, &excludes);

        assert_eq!(cands.len(), 16);
        assert_eq!(cands[0].label, "United States (US)");
        assert_eq!(cands[0].env_pairs, vec![("COUNTRY", "United States".to_string())]);
        assert!(cands.iter().all(|c| !c.label.contains("China") && !c.label.contains("Russia")));
        assert!(cands.iter().all(|c| !c.label.contains("New York") && !c.label.contains("ZeroPop")));
        // Sorted descending by provider_count.
        for pair in cands.windows(2) {
            assert!(pair[0].provider_count.unwrap() >= pair[1].provider_count.unwrap());
        }
    }

    #[test]
    fn parses_probe_urls() {
        let def = parse_probe_url(None);
        assert_eq!(def.host, "cp.cloudflare.com");
        assert_eq!(def.port, 80);
        assert_eq!(def.path, "/generate_204");

        let custom = parse_probe_url(Some("http://127.0.0.1:8080/health"));
        assert_eq!(custom.host, "127.0.0.1");
        assert_eq!(custom.port, 8080);
        assert_eq!(custom.path, "/health");
    }

    #[test]
    fn candidate_selection_respects_cooldowns_and_recovers() {
        let cands = vec![
            UrCandidate {
                id: "a".into(),
                label: "A".into(),
                env_pairs: vec![],
                provider_count: None,
            },
            UrCandidate {
                id: "b".into(),
                label: "B".into(),
                env_pairs: vec![],
                provider_count: None,
            },
            UrCandidate {
                id: "c".into(),
                label: "C".into(),
                env_pairs: vec![],
                provider_count: None,
            },
        ];
        let now = Instant::now();
        let mut in_use = HashSet::from(["a".to_string()]);
        let mut cooldowns = HashMap::from([("b".to_string(), now + Duration::from_secs(60))]);

        let next = pick_next_candidate(&cands, &in_use, &mut cooldowns, now).unwrap();
        assert_eq!(next.id, "c");

        // When both unused candidates are cooling down, cooldowns clear so pool can recover.
        in_use.insert("c".to_string());
        let next2 = pick_next_candidate(&cands, &in_use, &mut cooldowns, now).unwrap();
        assert_eq!(next2.id, "b");
        assert!(cooldowns.is_empty());
    }

    #[test]
    fn hysteresis_promotion_threshold() {
        assert!(!should_promote_faster(Some(200), Some(150)));
        assert!(!should_promote_faster(Some(250), Some(150)));
        assert!(should_promote_faster(Some(400), Some(150)));
        assert!(should_promote_faster(Some(300), Some(100)));
        assert!(!should_promote_faster(None, Some(50)));
    }

    #[tokio::test]
    async fn e2e_probe_succeeds_on_204_and_fails_on_closed_upstream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut cli, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            cli.read_exact(&mut g).await.unwrap();
            cli.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            cli.read_exact(&mut head).await.unwrap();
            if head[3] == 0x03 {
                let mut l = [0u8; 1];
                cli.read_exact(&mut l).await.unwrap();
                let mut b = vec![0u8; l[0] as usize + 2];
                cli.read_exact(&mut b).await.unwrap();
            } else {
                let mut b = [0u8; 6];
                cli.read_exact(&mut b).await.unwrap();
            }
            cli.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut req_buf = [0u8; 256];
            let _ = cli.read(&mut req_buf).await.unwrap();
            cli.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let up = Upstream::parse(&format!("socks5://{addr}")).unwrap();
        let target = parse_probe_url(Some("http://cp.cloudflare.com/generate_204"));
        let rtt = probe_upstream_e2e(&up, &target, Duration::from_secs(2))
            .await
            .expect("probe should succeed");
        assert!(rtt < 2000);
        server.await.unwrap();

        // Failing mock: closes right after SOCKS5 OK without returning HTTP.
        let bad_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_l.local_addr().unwrap();
        let bad_srv = tokio::spawn(async move {
            let (mut cli, _) = bad_l.accept().await.unwrap();
            let mut g = [0u8; 3];
            cli.read_exact(&mut g).await.unwrap();
            cli.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            cli.read_exact(&mut head).await.unwrap();
            let mut l = [0u8; 1];
            cli.read_exact(&mut l).await.unwrap();
            let mut b = vec![0u8; l[0] as usize + 2];
            cli.read_exact(&mut b).await.unwrap();
            cli.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            // drop immediately
        });
        let bad_up = Upstream::parse(&format!("socks5://{bad_addr}")).unwrap();
        assert!(probe_upstream_e2e(&bad_up, &target, Duration::from_secs(2))
            .await
            .is_err());
        bad_srv.await.unwrap();
    }
}
