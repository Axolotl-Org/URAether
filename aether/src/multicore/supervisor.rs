use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use uraether_config::{CoreKind, CoreProfile, GroupType, MultiCoreConfig, ProxyGroup, RouteTable, RouteTarget};

use crate::multicore::job::ProcessJob;
use crate::upstream::Upstream;
use crate::urnetwork::UrNetworkConfig;

const MAX_LOG_ENTRIES: usize = 2000;
const HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: u64,
    pub ts: String,
    pub level: String,
    pub source: String,
    pub message: String,
}

pub struct LogHub {
    next_id: AtomicU64,
    entries: Mutex<VecDeque<LogEntry>>,
}

impl Default for LogHub {
    fn default() -> Self {
        Self::new()
    }
}

impl LogHub {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
        }
    }

    pub fn push(&self, level: &str, source: &str, message: impl Into<String>) {
        let message = message.into();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = LogEntry {
            id,
            ts: Utc::now().format("%H:%M:%S%.3f").to_string(),
            level: level.to_ascii_lowercase(),
            source: source.to_string(),
            message,
        };
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() >= MAX_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    pub fn query(&self, since: u64, limit: usize) -> Vec<LogEntry> {
        let guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let cap = limit.clamp(1, 500);
        let items: Vec<LogEntry> = guard
            .iter()
            .filter(|e| e.id > since)
            .cloned()
            .collect();
        if items.len() > cap {
            items[items.len() - cap..].to_vec()
        } else {
            items
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "lowercase")]
pub enum CoreStatus {
    Stopped,
    Starting,
    Running,
    Degraded,
    Error(String),
}

impl CoreStatus {
    pub fn is_healthy(&self) -> bool {
        matches!(self, CoreStatus::Running)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CoreStatus::Stopped => "stopped",
            CoreStatus::Starting => "starting",
            CoreStatus::Running => "running",
            CoreStatus::Degraded => "degraded",
            CoreStatus::Error(_) => "error",
        }
    }
}

pub struct CoreMetrics {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub active_conns: AtomicU64,
}

impl Default for CoreMetrics {
    fn default() -> Self {
        Self {
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            active_conns: AtomicU64::new(0),
        }
    }
}

struct ManagedHandle {
    child: Option<Child>,
    urnet: Option<crate::urnetwork::Running>,
    log_tasks: Vec<tokio::task::AbortHandle>,
}

impl ManagedHandle {
    fn is_alive(&mut self) -> bool {
        if let Some(child) = &mut self.child {
            matches!(child.try_wait(), Ok(None))
        } else if let Some(urnet) = &mut self.urnet {
            urnet.alive()
        } else {
            true
        }
    }

    fn stop(&mut self) {
        for t in self.log_tasks.drain(..) {
            t.abort();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        self.urnet.take();
    }
}

impl Drop for ManagedHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct CoreEntry {
    pub profile: CoreProfile,
    pub metrics: Arc<CoreMetrics>,
    pub status: RwLock<CoreStatus>,
    pub upstream: RwLock<Option<Upstream>>,
    pub port: RwLock<Option<u16>>,
    pub last_error: RwLock<Option<String>>,
    pub restarts: AtomicU64,
    handle: Mutex<Option<ManagedHandle>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreSnapshot {
    pub name: String,
    pub kind: CoreKind,
    pub enabled: bool,
    pub status: String,
    pub port: Option<u16>,
    pub endpoint: Option<String>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_conns: u64,
    pub restarts: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupSnapshot {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: GroupType,
    pub proxies: Vec<String>,
    pub selected: String,
    pub resolved: String,
}

pub struct ResolvedBackend {
    pub name: String,
    pub upstream: Upstream,
    pub metrics: Arc<CoreMetrics>,
}

pub struct Supervisor {
    pub config_path: PathBuf,
    pub config: RwLock<MultiCoreConfig>,
    pub route_table: RwLock<RouteTable>,
    pub cores: RwLock<HashMap<String, Arc<CoreEntry>>>,
    pub core_order: RwLock<Vec<String>>,
    pub groups: RwLock<Vec<ProxyGroup>>,
    pub group_selected: RwLock<HashMap<String, String>>,
    pub logs: Arc<LogHub>,
    pub started_at: Instant,
    pub total_tx: AtomicU64,
    pub total_rx: AtomicU64,
    pub total_active: AtomicU64,
    pub socks_addr: RwLock<Option<SocketAddr>>,
    pub http_addr: RwLock<Option<SocketAddr>>,
    pub api_addr: RwLock<Option<SocketAddr>>,
    shutting_down: AtomicBool,
    job: Option<ProcessJob>,
}

impl Supervisor {
    pub fn new(config_path: PathBuf, config: MultiCoreConfig) -> Arc<Self> {
        let (table, _) = config.route_table();
        let mut core_map = HashMap::new();
        let mut order = Vec::new();
        for profile in &config.cores {
            order.push(profile.name.clone());
            core_map.insert(
                profile.name.clone(),
                Arc::new(CoreEntry {
                    profile: profile.clone(),
                    metrics: Arc::new(CoreMetrics::default()),
                    status: RwLock::new(CoreStatus::Stopped),
                    upstream: RwLock::new(None),
                    port: RwLock::new(None),
                    last_error: RwLock::new(None),
                    restarts: AtomicU64::new(0),
                    handle: Mutex::new(None),
                }),
            );
        }

        let mut selected = HashMap::new();
        for group in &config.groups {
            if let Some(first) = group.proxies.first() {
                selected.insert(group.name.clone(), first.clone());
            }
        }

        Arc::new(Self {
            config_path,
            config: RwLock::new(config.clone()),
            route_table: RwLock::new(table),
            cores: RwLock::new(core_map),
            core_order: RwLock::new(order),
            groups: RwLock::new(config.groups),
            group_selected: RwLock::new(selected),
            logs: Arc::new(LogHub::new()),
            started_at: Instant::now(),
            total_tx: AtomicU64::new(0),
            total_rx: AtomicU64::new(0),
            total_active: AtomicU64::new(0),
            socks_addr: RwLock::new(None),
            http_addr: RwLock::new(None),
            api_addr: RwLock::new(None),
            shutting_down: AtomicBool::new(false),
            job: ProcessJob::new(),
        })
    }

    pub fn state_dir(&self) -> PathBuf {
        let cfg = self.config.read().unwrap();
        if let Some(dir) = cfg
            .state_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return PathBuf::from(dir);
        }
        self.config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("uraether-state")
    }

    pub async fn start_all(self: &Arc<Self>) {
        let names = self.core_order.read().unwrap().clone();
        for name in names {
            let entry = self.cores.read().unwrap().get(&name).cloned();
            if let Some(entry) = entry {
                if entry.profile.enabled {
                    let sup = Arc::clone(self);
                    tokio::spawn(async move {
                        if let Err(err) = sup.start_core(&entry.profile.name).await {
                            sup.logs.push("error", &entry.profile.name, err);
                        }
                    });
                }
            }
        }
    }

    pub async fn start_core(self: &Arc<Self>, name: &str) -> Result<(), String> {
        let entry = self
            .cores
            .read()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| format!("核心 '{name}' 不存在"))?;

        if !entry.profile.enabled {
            *entry.status.write().unwrap() = CoreStatus::Stopped;
            return Ok(());
        }

        // Stop any existing handle first.
        if let Some(mut old) = entry.handle.lock().unwrap().take() {
            old.stop();
        }

        *entry.status.write().unwrap() = CoreStatus::Starting;
        *entry.last_error.write().unwrap() = None;
        self.logs
            .push("info", name, format!("正在启动核心 ({})", entry.profile.kind.label()));

        match entry.profile.kind {
            CoreKind::Socks5 | CoreKind::Http => {
                let raw = entry
                    .profile
                    .url
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let upstream = match Upstream::parse(&raw) {
                    Ok(u) => u,
                    Err(e) => {
                        let msg = e.detail();
                        *entry.status.write().unwrap() = CoreStatus::Error(msg.clone());
                        *entry.last_error.write().unwrap() = Some(msg.clone());
                        return Err(msg);
                    }
                };
                *entry.port.write().unwrap() = Some(upstream.port);
                *entry.upstream.write().unwrap() = Some(upstream);
                *entry.status.write().unwrap() = CoreStatus::Running;
                self.logs
                    .push("info", name, format!("外部代理核心已就绪: {raw}"));
                Ok(())
            }
            CoreKind::UrNetwork => {
                let opts = entry.profile.urnetwork.clone().unwrap_or_default();
                let cfg = UrNetworkConfig {
                    endpoint: opts.endpoint,
                    binary: opts.binary.map(PathBuf::from),
                    auth_code: opts.auth_code,
                    jwt: opts.jwt,
                    user_auth: opts.user_auth,
                    password: opts.password,
                    country: opts.country,
                    region: opts.region,
                    city: opts.city,
                    provider_id: opts.provider_id,
                    api_url: opts.api_url,
                    platform_url: opts.platform_url,
                    socks_user: opts.socks_user,
                    socks_password: opts.socks_password,
                    ready_secs: opts.ready_secs,
                };
                match crate::urnetwork::start_backend(&cfg, None).await {
                    Ok(running) => {
                        let port = running.socks.port();
                        let up = running.upstream.clone();
                        *entry.port.write().unwrap() = Some(port);
                        *entry.upstream.write().unwrap() = Some(up);
                        *entry.status.write().unwrap() = CoreStatus::Running;
                        *entry.handle.lock().unwrap() = Some(ManagedHandle {
                            child: None,
                            urnet: Some(running),
                            log_tasks: Vec::new(),
                        });
                        self.logs
                            .push("info", name, format!("URNetwork 核心已就绪 (端口 {port})"));
                        Ok(())
                    }
                    Err(e) => {
                        let msg = e.detail();
                        *entry.status.write().unwrap() = CoreStatus::Error(msg.clone());
                        *entry.last_error.write().unwrap() = Some(msg.clone());
                        Err(msg)
                    }
                }
            }
            CoreKind::Masque
            | CoreKind::WireGuard
            | CoreKind::Gool
            | CoreKind::Mim
            | CoreKind::Psiphon
            | CoreKind::Tor => self.spawn_aether_child(&entry).await,
        }
    }

    async fn spawn_aether_child(self: &Arc<Self>, entry: &Arc<CoreEntry>) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;
        let port = pick_free_port().map_err(|e| format!("无法分配本地端口: {e}"))?;
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

        let state_dir = self.state_dir();
        let _ = std::fs::create_dir_all(&state_dir);
        let safe_name = sanitize_name(&entry.profile.name);
        let cfg_path = entry
            .profile
            .config_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join(format!("{safe_name}.toml")));

        let mut cmd = Command::new(&exe);
        cmd.arg("--bind")
            .arg(bind.to_string())
            .arg("--config")
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        match entry.profile.kind {
            CoreKind::Masque => {
                cmd.arg("--masque");
            }
            CoreKind::WireGuard => {
                cmd.arg("--wg");
            }
            CoreKind::Gool => {
                cmd.arg("--gool");
            }
            CoreKind::Mim => {
                cmd.arg("--mim");
            }
            CoreKind::Psiphon => {
                cmd.arg("--psiphon-only");
                if let Some(ps) = &entry.profile.psiphon {
                    if let Some(region) = ps.region.as_deref().filter(|s| !s.trim().is_empty()) {
                        cmd.arg("--psiphon-region").arg(region);
                    }
                    if let Some(mode) = ps.mode.as_deref().filter(|s| !s.trim().is_empty()) {
                        cmd.arg("--psiphon-mode").arg(mode);
                    }
                    if let Some(bin) = ps.binary.as_deref().filter(|s| !s.trim().is_empty()) {
                        cmd.arg("--psiphon-bin").arg(bin);
                    }
                }
            }
            CoreKind::Tor => {
                cmd.arg("--tor-only");
            }
            _ => unreachable!(),
        }

        if let Some(t) = entry.profile.transport.as_deref().map(str::trim) {
            match t.to_ascii_lowercase().as_str() {
                "h2" | "http2" => {
                    cmd.arg("--h2");
                }
                "h3" | "quic" => {
                    cmd.arg("--h3");
                }
                _ => {}
            }
        }
        if let Some(ip) = entry.profile.ip_version.as_deref().map(str::trim) {
            match ip.to_ascii_lowercase().as_str() {
                "v4" | "4" => {
                    cmd.arg("-4");
                }
                "v6" | "6" => {
                    cmd.arg("-6");
                }
                "both" | "dual" => {
                    cmd.arg("--dual");
                }
                _ => {}
            }
        }
        if let Some(scan) = entry.profile.scan.as_deref().map(str::trim) {
            if !scan.is_empty() {
                cmd.arg("--scan").arg(scan);
            }
        }
        for arg in &entry.profile.extra_args {
            cmd.arg(arg);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动子核心进程失败: {e}"))?;
        if let Some(job) = &self.job {
            job.assign_tokio_child(&child);
        }

        let mut log_tasks = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            log_tasks.push(spawn_child_log(stdout, entry.profile.name.clone(), "info", Arc::clone(&self.logs)));
        }
        if let Some(stderr) = child.stderr.take() {
            log_tasks.push(spawn_child_log(stderr, entry.profile.name.clone(), "warn", Arc::clone(&self.logs)));
        }

        let upstream = Upstream::parse(&format!("socks5://{bind}")).map_err(|e| e.detail())?;
        *entry.port.write().unwrap() = Some(port);
        *entry.upstream.write().unwrap() = Some(upstream);
        *entry.handle.lock().unwrap() = Some(ManagedHandle {
            child: Some(child),
            urnet: None,
            log_tasks,
        });

        self.logs.push(
            "info",
            &entry.profile.name,
            format!("子进程已启动，监听 {bind}，等待隧道就绪"),
        );

        // Wait briefly for quick exit vs initial readiness; health loop updates to Running once serving.
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Some(handle) = entry.handle.lock().unwrap().as_mut() {
            if !handle.is_alive() {
                let msg = "核心进程启动后立即退出，请查看日志".to_string();
                *entry.status.write().unwrap() = CoreStatus::Error(msg.clone());
                *entry.last_error.write().unwrap() = Some(msg.clone());
                return Err(msg);
            }
        }
        if crate::socks::answers(bind, Duration::from_millis(300)).await {
            *entry.status.write().unwrap() = CoreStatus::Running;
            self.logs
                .push("info", &entry.profile.name, format!("核心已就绪 ({bind})"));
        }
        Ok(())
    }

    pub async fn restart_core(self: &Arc<Self>, name: &str) -> Result<(), String> {
        let entry = self
            .cores
            .read()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| format!("核心 '{name}' 不存在"))?;
        entry.restarts.fetch_add(1, Ordering::Relaxed);
        self.logs.push("info", name, "收到重启指令");
        self.start_core(name).await
    }

    pub fn spawn_health_monitor(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let sup = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff_secs: HashMap<String, u64> = HashMap::new();
            let mut next_retry: HashMap<String, Instant> = HashMap::new();

            loop {
                tokio::time::sleep(HEALTH_POLL_INTERVAL).await;
                if sup.shutting_down.load(Ordering::Relaxed) {
                    break;
                }

                let names = sup.core_order.read().unwrap().clone();
                for name in names {
                    let Some(entry) = sup.cores.read().unwrap().get(&name).cloned() else {
                        continue;
                    };
                    if !entry.profile.enabled {
                        continue;
                    }

                    // External proxies have no child process; skip restart logic.
                    if matches!(entry.profile.kind, CoreKind::Socks5 | CoreKind::Http) {
                        continue;
                    }

                    let alive = entry
                        .handle
                        .lock()
                        .unwrap()
                        .as_mut()
                        .is_some_and(ManagedHandle::is_alive);

                    if !alive {
                        let status = entry.status.read().unwrap().clone();
                        if !matches!(status, CoreStatus::Error(_)) {
                            let msg = "核心进程已退出".to_string();
                            *entry.status.write().unwrap() = CoreStatus::Error(msg.clone());
                            *entry.last_error.write().unwrap() = Some(msg.clone());
                            sup.logs.push("warn", &name, msg);
                        }

                        let due = next_retry.get(&name).copied().unwrap_or_else(Instant::now);
                        if Instant::now() >= due {
                            let delay = next_backoff(backoff_secs.get(&name).copied().unwrap_or(0));
                            backoff_secs.insert(name.clone(), delay);
                            next_retry.insert(name.clone(), Instant::now() + Duration::from_secs(delay));
                            entry.restarts.fetch_add(1, Ordering::Relaxed);
                            sup.logs.push(
                                "info",
                                &name,
                                format!("尝试自动重启核心 (下次退避 {delay}s)"),
                            );
                            let sup_clone = Arc::clone(&sup);
                            let name_clone = name.clone();
                            tokio::spawn(async move {
                                let _ = sup_clone.start_core(&name_clone).await;
                            });
                        }
                        continue;
                    }

                    let maybe_port = *entry.port.read().unwrap();
                    if let Some(port) = maybe_port {
                        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                        let ok = crate::socks::answers(addr, Duration::from_millis(500)).await;
                        let mut st = entry.status.write().unwrap();
                        if ok {
                            if !matches!(*st, CoreStatus::Running) {
                                sup.logs
                                    .push("info", &name, format!("核心已恢复就绪 ({addr})"));
                            }
                            *st = CoreStatus::Running;
                            backoff_secs.remove(&name);
                            next_retry.remove(&name);
                        } else if matches!(*st, CoreStatus::Running) {
                            *st = CoreStatus::Degraded;
                            sup.logs
                                .push("warn", &name, format!("核心健康检查未响应 ({addr})"));
                        }
                    }
                }
            }
        })
    }

    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Relaxed);
        let cores: Vec<Arc<CoreEntry>> = self.cores.read().unwrap().values().cloned().collect();
        for entry in cores {
            if let Some(mut h) = entry.handle.lock().unwrap().take() {
                h.stop();
            }
            *entry.status.write().unwrap() = CoreStatus::Stopped;
        }
    }

    pub fn resolve_target(&self, raw_name: &str) -> Option<ResolvedBackend> {
        self.resolve_target_inner(raw_name, 0)
    }

    fn resolve_target_inner(&self, raw_name: &str, depth: usize) -> Option<ResolvedBackend> {
        if depth > 8 {
            return None;
        }

        // Case-insensitive lookup for group first.
        let group_opt = self
            .groups
            .read()
            .unwrap()
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(raw_name))
            .cloned();

        if let Some(group) = group_opt {
            match group.group_type {
                GroupType::Select => {
                    let chosen = self
                        .group_selected
                        .read()
                        .unwrap()
                        .get(&group.name)
                        .cloned()
                        .or_else(|| group.proxies.first().cloned())?;
                    if chosen.eq_ignore_ascii_case("DIRECT") || chosen.eq_ignore_ascii_case("REJECT")
                    {
                        return None;
                    }
                    return self.resolve_target_inner(&chosen, depth + 1);
                }
                GroupType::Fallback => {
                    // First healthy member wins.
                    for member in &group.proxies {
                        if let Some(resolved) = self.resolve_target_inner(member, depth + 1) {
                            if self.is_core_healthy(&resolved.name) {
                                return Some(resolved);
                            }
                        }
                    }
                    // Otherwise first member that has an upstream configured.
                    for member in &group.proxies {
                        if let Some(resolved) = self.resolve_target_inner(member, depth + 1) {
                            return Some(resolved);
                        }
                    }
                    return None;
                }
            }
        }

        // Lookup core by name (case-insensitive).
        let cores = self.cores.read().unwrap();
        let entry = cores
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(raw_name))
            .map(|(_, v)| Arc::clone(v))?;
        drop(cores);

        let upstream = entry.upstream.read().unwrap().clone()?;
        Some(ResolvedBackend {
            name: entry.profile.name.clone(),
            upstream,
            metrics: Arc::clone(&entry.metrics),
        })
    }

    pub fn resolve_target_action(&self, target: &RouteTarget) -> (RouteTarget, Option<String>) {
        match target {
            RouteTarget::Direct => (RouteTarget::Direct, Some("DIRECT".to_string())),
            RouteTarget::Reject => (RouteTarget::Reject, Some("REJECT".to_string())),
            RouteTarget::Core(name) => {
                if let Some(resolved) = self.resolve_target(name) {
                    (target.clone(), Some(resolved.name))
                } else {
                    (target.clone(), None)
                }
            }
        }
    }

    fn is_core_healthy(&self, name: &str) -> bool {
        self.cores
            .read()
            .unwrap()
            .get(name)
            .is_some_and(|e| e.status.read().unwrap().is_healthy())
    }

    /// Registers an already-running external backend directly (used by integration tests).
    #[cfg(test)]
    pub fn register_mock_core(&self, name: &str, upstream: Upstream) {
        let entry = Arc::new(CoreEntry {
            profile: CoreProfile {
                name: name.to_string(),
                kind: CoreKind::Socks5,
                enabled: true,
                transport: None,
                ip_version: None,
                scan: None,
                config_file: None,
                url: Some(upstream.url()),
                extra_args: vec![],
                urnetwork: None,
                psiphon: None,
            },
            metrics: Arc::new(CoreMetrics::default()),
            status: RwLock::new(CoreStatus::Running),
            upstream: RwLock::new(Some(upstream)),
            port: RwLock::new(None),
            last_error: RwLock::new(None),
            restarts: AtomicU64::new(0),
            handle: Mutex::new(None),
        });
        self.cores.write().unwrap().insert(name.to_string(), entry);
        let mut order = self.core_order.write().unwrap();
        if !order.iter().any(|n| n == name) {
            order.push(name.to_string());
        }
    }

    pub fn select_group_member(&self, group_name: &str, member: &str) -> Result<(), String> {
        let groups = self.groups.read().unwrap();
        let group = groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(group_name))
            .ok_or_else(|| format!("策略组 '{group_name}' 不存在"))?;
        if !group.proxies.iter().any(|p| p == member) {
            return Err(format!("策略组 '{}' 不包含成员 '{member}'", group.name));
        }
        let key = group.name.clone();
        drop(groups);
        self.group_selected
            .write()
            .unwrap()
            .insert(key.clone(), member.to_string());
        self.logs
            .push("info", "group", format!("策略组 {key} 切换为 {member}"));
        Ok(())
    }

    pub fn snapshots_cores(&self) -> Vec<CoreSnapshot> {
        let order = self.core_order.read().unwrap().clone();
        let cores = self.cores.read().unwrap();
        order
            .into_iter()
            .filter_map(|name| {
                let e = cores.get(&name)?;
                let up = e.upstream.read().unwrap();
                Some(CoreSnapshot {
                    name: e.profile.name.clone(),
                    kind: e.profile.kind,
                    enabled: e.profile.enabled,
                    status: e.status.read().unwrap().as_str().to_string(),
                    port: *e.port.read().unwrap(),
                    endpoint: up.as_ref().map(Upstream::endpoint),
                    tx_bytes: e.metrics.tx_bytes.load(Ordering::Relaxed),
                    rx_bytes: e.metrics.rx_bytes.load(Ordering::Relaxed),
                    active_conns: e.metrics.active_conns.load(Ordering::Relaxed),
                    restarts: e.restarts.load(Ordering::Relaxed),
                    last_error: e.last_error.read().unwrap().clone(),
                })
            })
            .collect()
    }

    pub fn snapshots_groups(&self) -> Vec<GroupSnapshot> {
        let groups = self.groups.read().unwrap().clone();
        let selected_map = self.group_selected.read().unwrap().clone();
        groups
            .into_iter()
            .map(|g| {
                let selected = selected_map
                    .get(&g.name)
                    .cloned()
                    .or_else(|| g.proxies.first().cloned())
                    .unwrap_or_default();
                let resolved = self
                    .resolve_target(&g.name)
                    .map(|r| r.name)
                    .unwrap_or_else(|| selected.clone());
                GroupSnapshot {
                    name: g.name,
                    group_type: g.group_type,
                    proxies: g.proxies,
                    selected,
                    resolved,
                }
            })
            .collect()
    }
}

fn next_backoff(prev: u64) -> u64 {
    match prev {
        0 => 1,
        1 => 2,
        2 => 5,
        _ => 10,
    }
}

fn pick_free_port() -> std::io::Result<u16> {
    let l = std::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    Ok(l.local_addr()?.port())
}

fn sanitize_name(name: &str) -> String {
    let out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "core".to_string()
    } else {
        out
    }
}

fn spawn_child_log<R>(
    reader: R,
    source: String,
    level: &'static str,
    logs: Arc<LogHub>,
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
            logs.push(level, &source, trimmed.to_string());
        }
    })
    .abort_handle()
}
