//! Outer-router supervisor managing downstream upstream `aether`,
//! `urnetwork-proxy-socks`, and external SOCKS5/HTTP proxy cores.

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

use crate::job::ProcessJob;
use crate::upstream::{socks_answers, Upstream};
use crate::urnetwork::{start_urnetwork, UrNetworkProcess, UrPoolSnapshot, UrTargetSink};

const MAX_LOG_ENTRIES: usize = 2000;
const MAX_CONN_ENTRIES: usize = 2000;
const HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Default)]
pub struct BinaryPaths {
    pub aether: Option<PathBuf>,
    pub urnetwork: Option<PathBuf>,
}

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
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = LogEntry {
            id,
            ts: Utc::now().format("%H:%M:%S%.3f").to_string(),
            level: level.to_ascii_lowercase(),
            source: source.to_string(),
            message: message.into(),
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
        let items: Vec<LogEntry> = guard.iter().filter(|e| e.id > since).cloned().collect();
        if items.len() > cap {
            items[items.len() - cap..].to_vec()
        } else {
            items
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionEntry {
    pub id: u64,
    pub seq: u64,
    pub ts: String,
    pub proto: String,
    pub host: String,
    pub port: u16,
    pub ip: Option<String>,
    pub reverse_domain: Option<String>,
    pub dest: String,
    pub rule: String,
    pub allow_resolve: bool,
}

pub struct ConnectionHub {
    next_id: AtomicU64,
    next_seq: AtomicU64,
    entries: Mutex<VecDeque<ConnectionEntry>>,
}

impl Default for ConnectionHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionHub {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            next_seq: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::with_capacity(MAX_CONN_ENTRIES)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &self,
        proto: &str,
        host: &str,
        port: u16,
        ip: Option<String>,
        reverse_domain: Option<String>,
        dest: &str,
        rule: String,
        allow_resolve: bool,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let entry = ConnectionEntry {
            id,
            seq,
            ts: Utc::now().format("%H:%M:%S%.3f").to_string(),
            proto: proto.to_string(),
            host: host.to_string(),
            port,
            ip,
            reverse_domain,
            dest: dest.to_string(),
            rule,
            allow_resolve,
        };
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() >= MAX_CONN_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(entry);
        id
    }

    pub fn set_reverse_domain(&self, id: u64, domain: String) {
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = guard.iter_mut().find(|e| e.id == id) {
            entry.reverse_domain = Some(domain);
            entry.seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn query(&self, since_seq: u64, limit: usize) -> (Vec<ConnectionEntry>, u64) {
        let guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let cap = limit.clamp(1, 1000);
        let cur_seq = self.next_seq.load(Ordering::Relaxed).saturating_sub(1);
        let items: Vec<ConnectionEntry> =
            guard.iter().filter(|e| e.seq > since_seq).cloned().collect();
        let trimmed = if items.len() > cap {
            items[items.len() - cap..].to_vec()
        } else {
            items
        };
        (trimmed, cur_seq)
    }

    pub fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        guard.clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

enum ManagedHandle {
    Child {
        child: Child,
        log_tasks: Vec<tokio::task::AbortHandle>,
    },
    UrNetwork(UrNetworkProcess),
}

impl ManagedHandle {
    fn is_alive(&mut self) -> bool {
        match self {
            ManagedHandle::Child { child, .. } => matches!(child.try_wait(), Ok(None)),
            ManagedHandle::UrNetwork(u) => u.alive(),
        }
    }

    fn stop(&mut self) {
        match self {
            ManagedHandle::Child { child, log_tasks } => {
                for t in log_tasks.drain(..) {
                    t.abort();
                }
                let _ = child.start_kill();
            }
            ManagedHandle::UrNetwork(u) => u.stop(),
        }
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
    pub urnetwork_pool: RwLock<Option<UrPoolSnapshot>>,
    pub restarts: AtomicU64,
    handle: Mutex<Option<ManagedHandle>>,
}

impl UrTargetSink for CoreEntry {
    fn set_active_endpoint(&self, upstream: Upstream, port: u16) {
        *self.port.write().unwrap() = Some(port);
        *self.upstream.write().unwrap() = Some(upstream);
    }

    fn set_status(&self, status: CoreStatus) {
        *self.status.write().unwrap() = status;
    }

    fn set_last_error(&self, err: Option<String>) {
        *self.last_error.write().unwrap() = err;
    }

    fn set_pool_snapshot(&self, snapshot: UrPoolSnapshot) {
        *self.urnetwork_pool.write().unwrap() = Some(snapshot);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub urnetwork_pool: Option<UrPoolSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupSnapshot {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: GroupType,
    pub proxies: Vec<String>,
    pub selected: String,
    pub resolved: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub running: bool,
    pub version: String,
    pub uptime_secs: u64,
    pub socks_addr: Option<String>,
    pub http_addr: Option<String>,
    pub api_addr: Option<String>,
    pub total_tx: u64,
    pub total_rx: u64,
    pub active_conns: u64,
    pub rules_count: usize,
    pub cores_count: usize,
    pub tun_active: bool,
    pub tun_name: Option<String>,
    pub tun_address: Option<String>,
    pub tun_error: Option<String>,
    pub is_elevated: bool,
}

pub struct ResolvedBackend {
    pub name: String,
    pub upstream: Upstream,
    pub metrics: Arc<CoreMetrics>,
}

enum ResolveOutcome {
    Backend(ResolvedBackend),
    ExplicitDirectOrReject,
    Unresolved,
}

pub struct Supervisor {
    pub config_path: PathBuf,
    pub binaries: BinaryPaths,
    pub config: RwLock<MultiCoreConfig>,
    pub route_table: RwLock<Arc<RouteTable>>,
    pub dns_cache: Arc<crate::tun::dns::DnsCache>,
    pub rdns_cache: Arc<crate::tun::dns::ReverseDnsCache>,
    pub rdns_sem: Arc<tokio::sync::Semaphore>,
    pub cores: RwLock<HashMap<String, Arc<CoreEntry>>>,
    pub core_order: RwLock<Vec<String>>,
    pub groups: RwLock<Vec<ProxyGroup>>,
    pub group_selected: RwLock<HashMap<String, String>>,
    pub logs: Arc<LogHub>,
    pub connections: Arc<ConnectionHub>,
    pub started_at: Instant,
    pub total_tx: AtomicU64,
    pub total_rx: AtomicU64,
    pub total_active: AtomicU64,
    pub socks_addr: RwLock<Option<SocketAddr>>,
    pub http_addr: RwLock<Option<SocketAddr>>,
    pub api_addr: RwLock<Option<SocketAddr>>,
    pub outbound_if_index: RwLock<Option<u32>>,
    pub tun_active: AtomicBool,
    pub tun_name: RwLock<Option<String>>,
    pub tun_address: RwLock<Option<String>>,
    pub tun_error: RwLock<Option<String>>,
    tun_handle: Mutex<Option<crate::tun::TunHandle>>,
    tun_op_lock: tokio::sync::Mutex<()>,
    route_gen_tx: tokio::sync::watch::Sender<u64>,
    shutting_down: AtomicBool,
    job: Option<Arc<ProcessJob>>,
}

impl Supervisor {
    pub fn new(config_path: PathBuf, config: MultiCoreConfig, binaries: BinaryPaths) -> Arc<Self> {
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
                    urnetwork_pool: RwLock::new(None),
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

        let logs = Arc::new(LogHub::new());
        init_geodata(&config_path, &config, &logs);
        let (route_gen_tx, _route_gen_rx) = tokio::sync::watch::channel(0u64);

        Arc::new(Self {
            config_path,
            binaries,
            config: RwLock::new(config.clone()),
            route_table: RwLock::new(Arc::new(table)),
            dns_cache: Arc::new(crate::tun::dns::DnsCache::new()),
            rdns_cache: Arc::new(crate::tun::dns::ReverseDnsCache::new()),
            rdns_sem: Arc::new(tokio::sync::Semaphore::new(16)),
            cores: RwLock::new(core_map),
            core_order: RwLock::new(order),
            groups: RwLock::new(config.groups),
            group_selected: RwLock::new(selected),
            logs,
            connections: Arc::new(ConnectionHub::new()),
            started_at: Instant::now(),
            total_tx: AtomicU64::new(0),
            total_rx: AtomicU64::new(0),
            total_active: AtomicU64::new(0),
            socks_addr: RwLock::new(None),
            http_addr: RwLock::new(None),
            api_addr: RwLock::new(None),
            outbound_if_index: RwLock::new(None),
            tun_active: AtomicBool::new(false),
            tun_name: RwLock::new(None),
            tun_address: RwLock::new(None),
            tun_error: RwLock::new(None),
            tun_handle: Mutex::new(None),
            tun_op_lock: tokio::sync::Mutex::new(()),
            route_gen_tx,
            shutting_down: AtomicBool::new(false),
            job: ProcessJob::new().map(Arc::new),
        })
    }

    pub fn subscribe_route_gen(&self) -> tokio::sync::watch::Receiver<u64> {
        self.route_gen_tx.subscribe()
    }

    pub fn bump_route_generation(&self, reason: &str) {
        let next = self.route_gen_tx.borrow().wrapping_add(1);
        let _ = self.route_gen_tx.send(next);
        self.dns_cache.clear();
        if self.tun_active.load(Ordering::Relaxed) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(crate::tun::sysroute::flush_dns_cache);
            } else {
                std::thread::spawn(crate::tun::sysroute::flush_dns_cache);
            }
        }
        self.logs.push(
            "info",
            "rules",
            format!("{reason}（已重置现有连接与 DNS 缓存，gen={next}）"),
        );
    }

    pub fn notify_geodata_updated(&self) {
        self.bump_route_generation("GeoData 数据库已更新");
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_connection(
        self: &Arc<Self>,
        proto: &str,
        host: &str,
        port: u16,
        target_ip: Option<IpAddr>,
        dest: &str,
        decision: &uraether_config::RouteDecision,
        preferred_core: Option<&str>,
    ) {
        let allow_resolve = !decision.no_resolve;
        let rule = decision.matched_rule.as_deref().unwrap_or("DEFAULT").to_string();
        let ip_str = target_ip.map(|ip| ip.to_string());
        let needs_rdns = allow_resolve
            && target_ip.is_some_and(|ip| !uraether_config::rules::is_private_ip(ip))
            && host.parse::<IpAddr>().is_ok();

        if needs_rdns {
            let ip = target_ip.unwrap();
            if let Some(cached) = self.rdns_cache.lookup(ip) {
                self.connections
                    .push(proto, host, port, ip_str, cached, dest, rule, allow_resolve);
                return;
            }
            let id = self
                .connections
                .push(proto, host, port, ip_str, None, dest, rule, allow_resolve);
            let sup = Arc::clone(self);
            let preferred = preferred_core.map(ToString::to_string);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Some(domain) =
                        crate::tun::dns::reverse_lookup(ip, &sup, preferred.as_deref()).await
                    {
                        sup.connections.set_reverse_domain(id, domain);
                    }
                });
            }
        } else {
            self.connections
                .push(proto, host, port, ip_str, None, dest, rule, allow_resolve);
        }
    }

    pub fn outbound_if_index(&self) -> Option<u32> {
        *self.outbound_if_index.read().unwrap()
    }

    pub fn is_managed_pid(&self, pid: u32) -> bool {
        if pid == std::process::id() {
            return true;
        }
        self.job.as_ref().is_some_and(|j| j.contains_pid(pid))
    }

    pub async fn set_tun_enabled(self: &Arc<Self>, enable: bool) -> Result<EngineStatus, String> {
        let _op = self.tun_op_lock.lock().await;
        if enable {
            if self.tun_handle.lock().unwrap().is_some() {
                return Ok(self.snapshot_status());
            }
            let tun_cfg = self.config.read().unwrap().tun.clone();
            match crate::tun::start_tun(tun_cfg, Arc::clone(self)).await {
                Ok(mut handle) => {
                    if self.shutting_down.load(Ordering::Relaxed) {
                        handle.stop();
                        return Ok(self.snapshot_status());
                    }
                    *self.tun_handle.lock().unwrap() = Some(handle);
                    Ok(self.snapshot_status())
                }
                Err(err) => {
                    self.tun_active.store(false, Ordering::Relaxed);
                    *self.tun_error.write().unwrap() = Some(err.clone());
                    self.logs.push("error", "tun", err.clone());
                    Err(err)
                }
            }
        } else {
            let existing = self.tun_handle.lock().unwrap().take();
            if let Some(mut handle) = existing {
                handle.stop();
            }
            self.tun_active.store(false, Ordering::Relaxed);
            *self.tun_name.write().unwrap() = None;
            *self.tun_address.write().unwrap() = None;
            *self.tun_error.write().unwrap() = None;
            Ok(self.snapshot_status())
        }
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

    pub fn snapshot_status(&self) -> EngineStatus {
        let socks = self.socks_addr.read().unwrap().map(|a| a.to_string());
        let http = self.http_addr.read().unwrap().map(|a| a.to_string());
        let api = self.api_addr.read().unwrap().map(|a| a.to_string());
        let rules_count = self.route_table.read().unwrap().rules().len();
        EngineStatus {
            running: !self.shutting_down.load(Ordering::Relaxed),
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            socks_addr: socks,
            http_addr: http,
            api_addr: api,
            total_tx: self.total_tx.load(Ordering::Relaxed),
            total_rx: self.total_rx.load(Ordering::Relaxed),
            active_conns: self.total_active.load(Ordering::Relaxed),
            rules_count,
            cores_count: self.cores.read().unwrap().len(),
            tun_active: self.tun_active.load(Ordering::Relaxed),
            tun_name: self.tun_name.read().unwrap().clone(),
            tun_address: self.tun_address.read().unwrap().clone(),
            tun_error: self.tun_error.read().unwrap().clone(),
            is_elevated: crate::tun::is_elevated(),
        }
    }

    pub async fn start_all(self: &Arc<Self>) {
        let names = self.core_order.read().unwrap().clone();
        let enabled_names: Vec<String> = {
            let cores = self.cores.read().unwrap();
            names
                .iter()
                .filter(|n| cores.get(*n).is_some_and(|e| e.profile.enabled))
                .cloned()
                .collect()
        };
        if self.cores.read().unwrap().len() > 1 && enabled_names.len() == 1 {
            self.logs.push(
                "info",
                "router",
                format!(
                    "当前仅启用了核心 {}，其余核心规则将自动路由到该核心",
                    enabled_names[0]
                ),
            );
        }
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

        if let Some(mut old) = entry.handle.lock().unwrap().take() {
            old.stop();
        }

        *entry.status.write().unwrap() = CoreStatus::Starting;
        *entry.last_error.write().unwrap() = None;
        self.logs.push(
            "info",
            name,
            format!("正在启动下游核心 ({})", entry.profile.kind.label()),
        );

        match entry.profile.kind {
            CoreKind::Socks5 | CoreKind::Http => {
                let raw = entry
                    .profile
                    .url
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                match Upstream::parse(&raw) {
                    Ok(u) => {
                        *entry.port.write().unwrap() = Some(u.port);
                        *entry.upstream.write().unwrap() = Some(u);
                        *entry.status.write().unwrap() = CoreStatus::Running;
                        self.logs
                            .push("info", name, format!("外部代理核心已就绪: {raw}"));
                        Ok(())
                    }
                    Err(msg) => {
                        *entry.status.write().unwrap() = CoreStatus::Error(msg.clone());
                        *entry.last_error.write().unwrap() = Some(msg.clone());
                        Err(msg)
                    }
                }
            }
            CoreKind::UrNetwork => {
                let opts = entry.profile.urnetwork.clone().unwrap_or_default();
                let sink: Arc<dyn UrTargetSink> = Arc::clone(&entry) as Arc<dyn UrTargetSink>;
                match start_urnetwork(
                    name,
                    &opts,
                    self.binaries.urnetwork.as_ref(),
                    Arc::clone(&self.logs),
                    self.job.clone(),
                    sink,
                )
                .await
                {
                    Ok(proc) => {
                        let port = proc.socks.port();
                        let up = proc.upstream.clone();
                        *entry.port.write().unwrap() = Some(port);
                        *entry.upstream.write().unwrap() = Some(up);
                        *entry.status.write().unwrap() = CoreStatus::Running;
                        *entry.handle.lock().unwrap() = Some(ManagedHandle::UrNetwork(proc));
                        Ok(())
                    }
                    Err(msg) => {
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
            | CoreKind::Tor => self.spawn_upstream_aether(&entry).await,
        }
    }

    async fn spawn_upstream_aether(self: &Arc<Self>, entry: &Arc<CoreEntry>) -> Result<(), String> {
        let bin = find_aether_binary(self.binaries.aether.as_ref()).ok_or_else(|| {
            "未找到上游 aether 可执行文件，请运行 scripts/setup-aether.ps1 或在设置中指定路径"
                .to_string()
        })?;
        let port = pick_free_port().map_err(|e| format!("无法分配本地端口: {e}"))?;
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

        let state_dir = self.state_dir();
        let _ = std::fs::create_dir_all(&state_dir);
        let safe_name = sanitize_name(&entry.profile.name);
        let default_cfg_path = {
            #[cfg(windows)]
            {
                if crate::tun::is_elevated() {
                    state_dir.join("elevated").join(format!("{safe_name}.toml"))
                } else {
                    state_dir.join(format!("{safe_name}.toml"))
                }
            }
            #[cfg(not(windows))]
            {
                state_dir.join(format!("{safe_name}.toml"))
            }
        };
        let requested_cfg_path = entry
            .profile
            .config_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or(default_cfg_path);
        let cfg_path = prepare_aether_config_path(
            &requested_cfg_path,
            &state_dir,
            &safe_name,
            &entry.profile.name,
            &self.logs,
        );
        let cfg_dir = cfg_path.parent().unwrap_or(&state_dir);

        let mut cmd = Command::new(&bin);
        cmd.current_dir(cfg_dir)
            .arg("--bind")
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
                    if let Some(r) = ps.region.as_deref().filter(|s| !s.trim().is_empty()) {
                        cmd.arg("--psiphon-region").arg(r);
                    }
                    if let Some(m) = ps.mode.as_deref().filter(|s| !s.trim().is_empty()) {
                        cmd.arg("--psiphon-mode").arg(m);
                    }
                    if let Some(b) = ps.binary.as_deref().filter(|s| !s.trim().is_empty()) {
                        cmd.arg("--psiphon-bin").arg(b);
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
            .map_err(|e| format!("启动上游 aether 进程失败 ({}): {e}", bin.display()))?;
        if let Some(job) = &self.job {
            job.assign_tokio_child(&child);
        }

        let mut log_tasks = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            log_tasks.push(spawn_child_log(
                stdout,
                entry.profile.name.clone(),
                "info",
                Arc::clone(&self.logs),
            ));
        }
        if let Some(stderr) = child.stderr.take() {
            log_tasks.push(spawn_child_log(
                stderr,
                entry.profile.name.clone(),
                "warn",
                Arc::clone(&self.logs),
            ));
        }

        let upstream = Upstream::parse(&format!("socks5://{bind}"))?;
        *entry.port.write().unwrap() = Some(port);
        *entry.upstream.write().unwrap() = Some(upstream);
        *entry.handle.lock().unwrap() = Some(ManagedHandle::Child { child, log_tasks });

        self.logs.push(
            "info",
            &entry.profile.name,
            format!(
                "已拉起上游 {} ({bind})，等待隧道就绪",
                bin.display()
            ),
        );

        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Some(handle) = entry.handle.lock().unwrap().as_mut() {
            if !handle.is_alive() {
                let msg = "上游 aether 进程启动后立即退出，请查看日志".to_string();
                *entry.status.write().unwrap() = CoreStatus::Error(msg.clone());
                *entry.last_error.write().unwrap() = Some(msg.clone());
                return Err(msg);
            }
        }
        if socks_answers(bind, Duration::from_millis(300)).await {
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

    pub fn rotate_core(&self, name: &str) -> Result<String, String> {
        let entry = self
            .cores
            .read()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| format!("核心 '{name}' 不存在"))?;
        let guard = entry.handle.lock().unwrap();
        match guard.as_ref() {
            Some(ManagedHandle::UrNetwork(u)) => {
                u.trigger_rotate()?;
                Ok(format!("已触发核心 '{name}' 节点切换"))
            }
            Some(_) => Err(format!("核心 '{name}' 不支持节点轮换")),
            None => Err(format!("核心 '{name}' 当前未运行")),
        }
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
                    if !entry.profile.enabled
                        || matches!(entry.profile.kind, CoreKind::Socks5 | CoreKind::Http)
                    {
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
                            let msg = "下游核心进程已退出".to_string();
                            *entry.status.write().unwrap() = CoreStatus::Error(msg.clone());
                            *entry.last_error.write().unwrap() = Some(msg.clone());
                            sup.logs.push("warn", &name, msg);
                        }

                        let due = next_retry.get(&name).copied().unwrap_or_else(Instant::now);
                        if Instant::now() >= due {
                            let delay = next_backoff(backoff_secs.get(&name).copied().unwrap_or(0));
                            backoff_secs.insert(name.clone(), delay);
                            next_retry
                                .insert(name.clone(), Instant::now() + Duration::from_secs(delay));
                            entry.restarts.fetch_add(1, Ordering::Relaxed);
                            sup.logs
                                .push("info", &name, format!("自动重启核心 (下次退避 {delay}s)"));
                            let sc = Arc::clone(&sup);
                            let nc = name.clone();
                            tokio::spawn(async move {
                                let _ = sc.start_core(&nc).await;
                            });
                        }
                        continue;
                    }

                    let is_urnet_pool = entry
                        .handle
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|h| matches!(h, ManagedHandle::UrNetwork(u) if u.is_pool()));
                    if is_urnet_pool {
                        backoff_secs.remove(&name);
                        next_retry.remove(&name);
                        continue;
                    }

                    let maybe_port = *entry.port.read().unwrap();
                    if let Some(port) = maybe_port {
                        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                        let ok = socks_answers(addr, Duration::from_millis(500)).await;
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
                                .push("warn", &name, format!("健康检查未响应 ({addr})"));
                        }
                    }
                }
            }
        })
    }

    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Relaxed);
        if let Some(mut handle) = self.tun_handle.lock().unwrap().take() {
            handle.stop();
        }
        *self.tun_name.write().unwrap() = None;
        *self.tun_address.write().unwrap() = None;
        let cores: Vec<Arc<CoreEntry>> = self.cores.read().unwrap().values().cloned().collect();
        for entry in cores {
            if let Some(mut h) = entry.handle.lock().unwrap().take() {
                h.stop();
            }
            *entry.status.write().unwrap() = CoreStatus::Stopped;
        }
    }

    pub fn resolve_target(&self, raw_name: &str) -> Option<ResolvedBackend> {
        match self.resolve_target_inner(raw_name, 0) {
            ResolveOutcome::Backend(b) => Some(b),
            ResolveOutcome::ExplicitDirectOrReject => None,
            ResolveOutcome::Unresolved => self.sole_enabled_core(),
        }
    }

    fn sole_enabled_core(&self) -> Option<ResolvedBackend> {
        let cores = self.cores.read().unwrap();
        let mut enabled = cores.values().filter(|e| e.profile.enabled);
        let sole = enabled.next()?;
        if enabled.next().is_some() {
            return None;
        }
        let upstream = sole.upstream.read().unwrap().clone()?;
        Some(ResolvedBackend {
            name: sole.profile.name.clone(),
            upstream,
            metrics: Arc::clone(&sole.metrics),
        })
    }

    fn resolve_target_inner(&self, raw_name: &str, depth: usize) -> ResolveOutcome {
        if depth > 8 {
            return ResolveOutcome::Unresolved;
        }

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
                    let Some(chosen) = self
                        .group_selected
                        .read()
                        .unwrap()
                        .get(&group.name)
                        .cloned()
                        .or_else(|| group.proxies.first().cloned())
                    else {
                        return ResolveOutcome::Unresolved;
                    };
                    if chosen.eq_ignore_ascii_case("DIRECT")
                        || chosen.eq_ignore_ascii_case("REJECT")
                    {
                        return ResolveOutcome::ExplicitDirectOrReject;
                    }
                    return self.resolve_target_inner(&chosen, depth + 1);
                }
                GroupType::Fallback => {
                    for member in &group.proxies {
                        if let ResolveOutcome::Backend(r) =
                            self.resolve_target_inner(member, depth + 1)
                        {
                            if self.is_core_healthy(&r.name) {
                                return ResolveOutcome::Backend(r);
                            }
                        }
                    }
                    for member in &group.proxies {
                        if let ResolveOutcome::Backend(r) =
                            self.resolve_target_inner(member, depth + 1)
                        {
                            return ResolveOutcome::Backend(r);
                        }
                    }
                    return ResolveOutcome::Unresolved;
                }
            }
        }

        let entry = self
            .cores
            .read()
            .unwrap()
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(raw_name))
            .map(|(_, v)| Arc::clone(v));
        let Some(entry) = entry else {
            return ResolveOutcome::Unresolved;
        };
        if !entry.profile.enabled {
            return ResolveOutcome::Unresolved;
        }
        let Some(upstream) = entry.upstream.read().unwrap().clone() else {
            return ResolveOutcome::Unresolved;
        };
        ResolveOutcome::Backend(ResolvedBackend {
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
                let resolved = self.resolve_target(name).map(|r| r.name);
                (target.clone(), resolved)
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
            urnetwork_pool: RwLock::new(None),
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
        self.bump_route_generation(&format!("策略组 {key} 切换为 {member}"));
        Ok(())
    }

    pub fn update_rules(
        &self,
        rules: Vec<String>,
        default_core: Option<String>,
    ) -> Result<usize, Vec<uraether_config::RuleParseError>> {
        let default_target = default_core
            .as_deref()
            .map(RouteTarget::parse)
            .unwrap_or_else(|| self.route_table.read().unwrap().default_target().clone());
        let (table, errors) = RouteTable::from_rules(&rules, default_target);
        if !errors.is_empty() {
            return Err(errors);
        }
        let count = table.rules().len();
        *self.route_table.write().unwrap() = Arc::new(table);
        {
            let mut cfg = self.config.write().unwrap();
            cfg.rules = rules;
            if let Some(dc) = default_core {
                cfg.default_core = dc;
            }
            if let Ok(yaml) = cfg.to_yaml_string() {
                let _ = std::fs::write(&self.config_path, yaml);
            }
        }
        self.bump_route_generation(&format!("外层路由规则已热重载 ({count} 条)"));
        Ok(count)
    }

    pub fn apply_config(&self, new_cfg: MultiCoreConfig) {
        let (table, _) = new_cfg.route_table();
        init_geodata(&self.config_path, &new_cfg, &self.logs);
        *self.route_table.write().unwrap() = Arc::new(table);
        *self.groups.write().unwrap() = new_cfg.groups.clone();
        if let Ok(yaml) = new_cfg.to_yaml_string() {
            let _ = std::fs::write(&self.config_path, yaml);
        }
        *self.config.write().unwrap() = new_cfg;
        self.bump_route_generation("外层路由配置已热更新（新增/修改核心需重启引擎生效）");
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
                    urnetwork_pool: e.urnetwork_pool.read().unwrap().clone(),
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

fn init_geodata(config_path: &Path, config: &MultiCoreConfig, logs: &LogHub) {
    let mut extra_dirs = Vec::new();
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            extra_dirs.push(parent.to_path_buf());
        }
    }
    let gd = config.geodata.as_ref();
    let cur = uraether_config::geodata::geo_status();

    let custom_geoip = gd
        .and_then(|g| g.geoip_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if custom_geoip.is_some() || !cur.geoip.loaded {
        if let Some(path) =
            uraether_config::geodata::discover_geodata_file(custom_geoip, &extra_dirs, "geoip.dat")
        {
            match uraether_config::geodata::load_geoip_file(&path) {
                Ok(info) => logs.push(
                    "info",
                    "geodata",
                    format!(
                        "已加载 geoip.dat: {} ({} 条国家/地区)",
                        path.display(),
                        info.entries_count
                    ),
                ),
                Err(e) => logs.push("warn", "geodata", format!("加载 geoip.dat 失败: {e}")),
            }
        } else if !cur.geoip.loaded {
            logs.push(
                "info",
                "geodata",
                "未发现 geoip.dat，使用内置轻量 PRIVATE/CN 回退规则",
            );
        }
    }

    let custom_geosite = gd
        .and_then(|g| g.geosite_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if custom_geosite.is_some() || !cur.geosite.loaded {
        if let Some(path) = uraether_config::geodata::discover_geodata_file(
            custom_geosite,
            &extra_dirs,
            "geosite.dat",
        ) {
            match uraether_config::geodata::load_geosite_file(&path) {
                Ok(info) => logs.push(
                    "info",
                    "geodata",
                    format!(
                        "已加载 geosite.dat: {} ({} 个域名集合)",
                        path.display(),
                        info.entries_count
                    ),
                ),
                Err(e) => logs.push("warn", "geodata", format!("加载 geosite.dat 失败: {e}")),
            }
        } else if !cur.geosite.loaded {
            logs.push(
                "info",
                "geodata",
                "未发现 geosite.dat，使用内置轻量 private/cn/ai 回退规则",
            );
        }
    }
}

fn find_aether_binary(override_path: Option<&PathBuf>) -> Option<PathBuf> {
    if let Some(p) = override_path {
        if p.is_file() {
            return Some(p.clone());
        }
    }
    let names: &[&str] = if cfg!(windows) {
        &["aether.exe"]
    } else {
        &["aether"]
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

fn aether_config_stem_matches(file_name: &str, stem: &str) -> bool {
    #[cfg(windows)]
    let (name_cmp, stem_cmp) = (file_name.to_ascii_lowercase(), stem.to_ascii_lowercase());
    #[cfg(not(windows))]
    let (name_cmp, stem_cmp) = (file_name.to_string(), stem.to_string());

    let Some(base) = name_cmp.strip_suffix(".toml") else {
        return false;
    };
    base == stem_cmp
        || base
            .strip_prefix(&stem_cmp)
            .is_some_and(|rest| rest.starts_with('-'))
}

fn ensure_writable_user_cfg(state_dir: &Path, safe_name: &str) -> PathBuf {
    let user_dir = state_dir.join("user");
    if std::fs::create_dir_all(&user_dir).is_ok() {
        return user_dir.join(format!("{safe_name}.toml"));
    }
    let tmp_dir = std::env::temp_dir().join("uraether-state");
    let _ = std::fs::create_dir_all(&tmp_dir);
    tmp_dir.join(format!("{safe_name}.toml"))
}

fn prepare_aether_config_path(
    cfg_path: &Path,
    state_dir: &Path,
    safe_name: &str,
    core_name: &str,
    logs: &LogHub,
) -> PathBuf {
    let parent = match cfg_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => p,
        None => state_dir,
    };

    if let Err(err) = std::fs::create_dir_all(parent) {
        let fallback = ensure_writable_user_cfg(state_dir, safe_name);
        logs.push(
            "warn",
            core_name,
            format!(
                "无法创建配置目录 {} ({err})，已改用可写路径 {}",
                parent.display(),
                fallback.display()
            ),
        );
        return fallback;
    }

    let Some(stem) = cfg_path.file_stem().and_then(|s| s.to_str()) else {
        return cfg_path.to_path_buf();
    };

    let Ok(entries) = std::fs::read_dir(parent) else {
        return cfg_path.to_path_buf();
    };

    for dir_entry in entries.flatten() {
        let path = dir_entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !aether_config_stem_matches(file_name, stem) {
            continue;
        }

        if let Err(err) = std::fs::OpenOptions::new().read(true).write(true).open(&path) {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        logs.push(
                            "warn",
                            core_name,
                            format!(
                                "检测到无权访问的旧身份文件 {}（可能由管理员模式创建），已自动清理以便重新注册",
                                path.display()
                            ),
                        );
                    }
                    Err(rm_err) => {
                        let fallback = ensure_writable_user_cfg(state_dir, safe_name);
                        logs.push(
                            "warn",
                            core_name,
                            format!(
                                "检测到无权访问的旧身份文件 {} 且无法删除 ({rm_err})，已改用独立配置路径 {}",
                                path.display(),
                                fallback.display()
                            ),
                        );
                        return fallback;
                    }
                }
            }
        }
    }

    cfg_path.to_path_buf()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aether_config_stem_matches_base_and_suffix_files_only() {
        assert!(aether_config_stem_matches("warp.toml", "warp"));
        assert!(aether_config_stem_matches("warp-masque.toml", "warp"));
        assert!(aether_config_stem_matches("warp-masque-lastconn.toml", "warp"));
        assert!(!aether_config_stem_matches("warp2.toml", "warp"));
        assert!(!aether_config_stem_matches("other-warp.toml", "warp"));
        assert!(!aether_config_stem_matches("warp.toml.bak", "warp"));
        #[cfg(windows)]
        {
            assert!(aether_config_stem_matches("WARP-MASQUE.TOML", "warp"));
        }
    }

    #[test]
    fn prepare_aether_config_path_returns_original_when_writable() {
        let dir = std::env::temp_dir().join(format!(
            "uraether-cfg-prep-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("warp.toml");
        let sidecar = dir.join("warp-masque.toml");
        std::fs::write(&cfg_path, "ok").unwrap();
        std::fs::write(&sidecar, "ok").unwrap();

        let logs = LogHub::new();
        let resolved = prepare_aether_config_path(&cfg_path, &dir, "warp", "WARP", &logs);
        assert_eq!(resolved, cfg_path);
        assert!(cfg_path.exists());
        assert!(sidecar.exists());
        assert!(logs.query(0, 10).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
