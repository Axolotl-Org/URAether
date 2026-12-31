use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};

use crate::error::Result;
use crate::upstream::Upstream;

const DEFAULT_BIND: &str = "127.0.0.1:1822";
const DEFAULT_READY_SECS: u64 = 90;
const LOG_TAIL_LINES: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum UrNetworkError {
    #[error("{0}")]
    NotInstalled(String),
    #[error(
        "urnetwork credentials are missing: set --urnetwork-auth-code, --urnetwork-jwt, \
         --urnetwork-user + --urnetwork-password, or point to a running proxy with --urnetwork-endpoint"
    )]
    MissingCredentials,
    #[error("urnetwork bind address '{0}' is invalid")]
    BadListen(String),
    #[error("urnetwork endpoint '{0}' is invalid: {1}")]
    BadEndpoint(String, String),
    #[error("urnetwork exited early ({status}){detail}")]
    ExitedEarly { status: String, detail: String },
    #[error("urnetwork did not become ready within {secs}s{detail}")]
    StartupTimeout { secs: u64, detail: String },
    #[error("urnetwork listener on {listen} stopped{reason}")]
    ListenerStopped { listen: SocketAddr, reason: String },
    #[error("urnetwork could not pick a free local port: {0}")]
    NoFreePort(std::io::Error),
    #[error("urnetwork io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Chain,
    Reverse,
    Only,
}

pub fn mode() -> Mode {
    let raw = crate::settings::var("AETHER_URNETWORK")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    match raw.as_str() {
        "" | "0" | "false" | "no" | "off" => Mode::Off,
        "only" => Mode::Only,
        "reverse" => Mode::Reverse,
        "chain" | "1" | "true" | "yes" | "on" => Mode::Chain,
        _ => {
            log::warn!("[-] unknown AETHER_URNETWORK value '{raw}'; treating as off");
            Mode::Off
        }
    }
}

pub fn listen_address() -> SocketAddr {
    crate::settings::var("AETHER_URNETWORK_BIND")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| DEFAULT_BIND.parse().expect("valid default bind"))
}

pub fn http_listen_address() -> Option<SocketAddr> {
    crate::settings::var("AETHER_URNETWORK_HTTP")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse().ok())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UrNetworkConfig {
    pub endpoint: Option<String>,
    pub binary: Option<PathBuf>,
    pub auth_code: Option<String>,
    pub jwt: Option<String>,
    pub user_auth: Option<String>,
    pub password: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub provider_id: Option<String>,
    pub api_url: Option<String>,
    pub platform_url: Option<String>,
    pub socks_user: Option<String>,
    pub socks_password: Option<String>,
    pub ready_secs: Option<u64>,
}

impl UrNetworkConfig {
    pub fn from_env() -> Self {
        let opt = |key: &str| {
            crate::settings::var(key)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let ready_secs = opt("AETHER_URNETWORK_READY_SECS").and_then(|v| v.parse::<u64>().ok());

        Self {
            endpoint: opt("AETHER_URNETWORK_ENDPOINT"),
            binary: opt("AETHER_URNETWORK_BIN").map(PathBuf::from),
            auth_code: opt("AETHER_URNETWORK_AUTH_CODE"),
            jwt: opt("AETHER_URNETWORK_JWT"),
            user_auth: opt("AETHER_URNETWORK_USER"),
            password: opt("AETHER_URNETWORK_PASSWORD"),
            country: opt("AETHER_URNETWORK_COUNTRY"),
            region: opt("AETHER_URNETWORK_REGION"),
            city: opt("AETHER_URNETWORK_CITY"),
            provider_id: opt("AETHER_URNETWORK_PROVIDER_ID"),
            api_url: opt("AETHER_URNETWORK_API_URL"),
            platform_url: opt("AETHER_URNETWORK_PLATFORM_URL"),
            socks_user: opt("AETHER_URNETWORK_SOCKS_USER"),
            socks_password: opt("AETHER_URNETWORK_SOCKS_PASSWORD"),
            ready_secs,
        }
    }

    pub fn has_credentials(&self) -> bool {
        let nonempty = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
        nonempty(&self.jwt)
            || nonempty(&self.auth_code)
            || (nonempty(&self.user_auth) && nonempty(&self.password))
    }

    pub fn parse_endpoint(&self) -> Result<Option<Upstream>> {
        let Some(raw) = self
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let upstream = Upstream::parse(raw)
            .map_err(|e| UrNetworkError::BadEndpoint(raw.to_string(), e.detail()))?;
        Ok(Some(upstream))
    }

    pub fn resolve_binary(&self) -> Option<PathBuf> {
        if let Some(explicit) = &self.binary {
            if explicit.is_file() {
                return Some(explicit.clone());
            }
            return None;
        }
        find_binary()
    }
}

pub fn binary_names() -> &'static [&'static str] {
    if cfg!(windows) {
        &[
            "urnetwork-proxy-socks.exe",
            "socksproxy.exe",
            "urnetwork-proxy.exe",
        ]
    } else {
        &["urnetwork-proxy-socks", "socksproxy", "urnetwork-proxy"]
    }
}

pub fn find_binary() -> Option<PathBuf> {
    if let Ok(given) = crate::settings::var("AETHER_URNETWORK_BIN") {
        let path = PathBuf::from(given.trim());
        if !given.trim().is_empty() && path.is_file() {
            return Some(path);
        }
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            search_dirs.push(dir.to_path_buf());
            search_dirs.push(dir.join("bin"));
            search_dirs.push(dir.join("pt"));
            // Repo-relative layouts when running target/{debug,release}/aether.exe
            if let Some(p1) = dir.parent() {
                search_dirs.push(p1.join("bin"));
                if let Some(p2) = p1.parent() {
                    search_dirs.push(p2.join("bin"));
                    if let Some(p3) = p2.parent() {
                        search_dirs.push(p3.join("bin"));
                    }
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        search_dirs.push(cwd.join("bin"));
        search_dirs.push(cwd.join("pt"));
        search_dirs.push(cwd);
    }

    for dir in search_dirs {
        for name in binary_names() {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in binary_names() {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

pub fn install_hint() -> String {
    if cfg!(windows) {
        "urnetwork-proxy-socks.exe was not found next to aether, in ./bin, ./pt, or PATH. \
         Run scripts\\setup-urnetwork.ps1 or pass --urnetwork-bin <path> / --urnetwork-endpoint <addr>."
            .to_string()
    } else {
        "urnetwork-proxy-socks was not found next to aether, in ./bin, ./pt, or PATH. \
         Run scripts/setup-urnetwork.sh or pass --urnetwork-bin <path> / --urnetwork-endpoint <addr>."
            .to_string()
    }
}

#[derive(Clone, Default)]
struct LogTail {
    lines: Arc<Mutex<VecDeque<String>>>,
}

impl LogTail {
    fn push(&self, line: String) {
        let mut guard = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() >= LOG_TAIL_LINES {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    fn format_detail(&self) -> String {
        let guard = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_empty() {
            String::new()
        } else {
            format!(": {}", guard.iter().cloned().collect::<Vec<_>>().join(" | "))
        }
    }
}

pub struct Running {
    child: Option<Child>,
    pub upstream: Upstream,
    pub socks: SocketAddr,
    tail: LogTail,
    log_tasks: Vec<tokio::task::AbortHandle>,
}

impl Running {
    pub fn is_attached(&self) -> bool {
        self.child.is_none()
    }

    pub fn alive(&mut self) -> bool {
        match &mut self.child {
            None => true,
            Some(child) => matches!(child.try_wait(), Ok(None)),
        }
    }

    pub async fn wait(&mut self) -> Result<()> {
        match &mut self.child {
            None => {
                // Attached external proxy: poll reachability periodically so callers detect loss.
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if !crate::socks::answers(self.socks, Duration::from_secs(2)).await {
                        log::warn!(
                            "[-] attached urnetwork endpoint {} stopped answering",
                            self.socks
                        );
                    }
                }
            }
            Some(child) => {
                let status = child.wait().await.map_err(UrNetworkError::Io)?;
                Err(UrNetworkError::ExitedEarly {
                    status: status.to_string(),
                    detail: self.tail.format_detail(),
                }
                .into())
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        for task in self.log_tasks.drain(..) {
            task.abort();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

fn pick_free_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ))
    .map_err(UrNetworkError::NoFreePort)?;
    let port = listener
        .local_addr()
        .map_err(UrNetworkError::NoFreePort)?
        .port();
    Ok(port)
}

fn redact_secret(key: &str) -> bool {
    matches!(key, "JWT" | "AUTH_CODE" | "PASSWORD" | "SOCKS_PASSWORD")
}

fn apply_config_env(cmd: &mut Command, config: &UrNetworkConfig, bind: SocketAddr, upstream: Option<&str>) {
    cmd.env("ADDR", bind.to_string());

    let pairs: &[(&str, &Option<String>)] = &[
        ("JWT", &config.jwt),
        ("AUTH_CODE", &config.auth_code),
        ("USER_AUTH", &config.user_auth),
        ("PASSWORD", &config.password),
        ("COUNTRY", &config.country),
        ("REGION", &config.region),
        ("CITY", &config.city),
        ("PROVIDER_ID", &config.provider_id),
        ("API_URL", &config.api_url),
        ("PLATFORM_URL", &config.platform_url),
        ("SOCKS_USER", &config.socks_user),
        ("SOCKS_PASSWORD", &config.socks_password),
    ];

    for (key, value) in pairs {
        if let Some(val) = value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cmd.env(key, val);
            if redact_secret(key) {
                log::debug!("[urnetwork] env {key}=<redacted>");
            } else {
                log::debug!("[urnetwork] env {key}={val}");
            }
        }
    }

    if let Some(proxy_url) = upstream.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env("ALL_PROXY", proxy_url);
        cmd.env("HTTPS_PROXY", proxy_url);
        cmd.env("HTTP_PROXY", proxy_url);
        log::debug!("[urnetwork] routing helper API/transport through {proxy_url}");
    }
}

fn configure_windows_spawn(cmd: &mut Command) {
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd;
}

fn spawn_log_reader<R>(reader: R, label: &'static str, tail: LogTail) -> tokio::task::AbortHandle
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
            tail.push(trimmed.to_string());
            if label == "stderr" {
                log::warn!("[urnetwork] {trimmed}");
            } else {
                log::info!("[urnetwork] {trimmed}");
            }
        }
    })
    .abort_handle()
}

pub async fn start_backend(config: &UrNetworkConfig, upstream: Option<String>) -> Result<Running> {
    // 1. Attach mode: use an already-running URNetwork SOCKS5 proxy.
    if let Some(ep) = config.parse_endpoint()? {
        let resolved_ip: SocketAddr = if let Ok(ip) = ep.host.parse::<IpAddr>() {
            SocketAddr::new(ip, ep.port)
        } else {
            tokio::net::lookup_host((ep.host.as_str(), ep.port))
                .await
                .map_err(UrNetworkError::Io)?
                .next()
                .ok_or_else(|| {
                    UrNetworkError::BadEndpoint(ep.endpoint(), "did not resolve".to_string())
                })?
        };
        log::info!(
            "[+] attached to existing urnetwork proxy at {} ({})",
            ep.endpoint(),
            resolved_ip
        );
        return Ok(Running {
            child: None,
            upstream: ep,
            socks: resolved_ip,
            tail: LogTail::default(),
            log_tasks: Vec::new(),
        });
    }

    // 2. Subprocess mode: locate binary and verify credentials.
    let bin = config
        .resolve_binary()
        .ok_or_else(|| UrNetworkError::NotInstalled(install_hint()))?;

    if !config.has_credentials() {
        return Err(UrNetworkError::MissingCredentials.into());
    }

    let port = pick_free_loopback_port()?;
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    let mut cmd = Command::new(&bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_windows_spawn(&mut cmd);
    apply_config_env(&mut cmd, config, bind, upstream.as_deref());

    log::info!(
        "[*] starting urnetwork binary {} on {bind}",
        bin.display()
    );
    let mut child = cmd.spawn().map_err(UrNetworkError::Io)?;
    let tail = LogTail::default();
    let mut log_tasks = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        log_tasks.push(spawn_log_reader(stdout, "stdout", tail.clone()));
    }
    if let Some(stderr) = child.stderr.take() {
        log_tasks.push(spawn_log_reader(stderr, "stderr", tail.clone()));
    }

    let timeout = Duration::from_secs(config.ready_secs.unwrap_or(DEFAULT_READY_SECS));
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(UrNetworkError::Io)? {
            // Give readers a brief moment to flush remaining lines.
            tokio::time::sleep(Duration::from_millis(50)).await;
            return Err(UrNetworkError::ExitedEarly {
                status: status.to_string(),
                detail: tail.format_detail(),
            }
            .into());
        }

        if crate::socks::answers(bind, Duration::from_millis(400)).await {
            break;
        }

        if Instant::now() >= deadline {
            let _ = child.start_kill();
            return Err(UrNetworkError::StartupTimeout {
                secs: timeout.as_secs(),
                detail: tail.format_detail(),
            }
            .into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let socks_url = format_socks_url(bind, &config.socks_user, &config.socks_password);
    let upstream_handle = Upstream::parse(&socks_url)?;
    log::info!("[+] urnetwork backend is ready on {bind}");

    Ok(Running {
        child: Some(child),
        upstream: upstream_handle,
        socks: bind,
        tail,
        log_tasks,
    })
}

fn format_socks_url(addr: SocketAddr, user: &Option<String>, pass: &Option<String>) -> String {
    match (
        user.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        pass.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => format!("socks5://{u}:{p}@{addr}"),
        (Some(u), None) => format!("socks5://{u}@{addr}"),
        _ => format!("socks5://{addr}"),
    }
}

async fn bind_http() -> Result<Option<(SocketAddr, TcpListener)>> {
    let Some(address) = http_listen_address() else {
        return Ok(None);
    };
    let listener =
        crate::socks::bind_listener("urnetwork http proxy", address, "--urnetwork-http").await?;
    Ok(Some((listener.local_addr().unwrap_or(address), listener)))
}

async fn relay_to(
    mut running: Running,
    listen: SocketAddr,
    socks_listener: TcpListener,
    http: Option<(SocketAddr, TcpListener)>,
    count: crate::socks::Count,
) -> Result<()> {
    let routed = crate::socks::routes_given();
    let has_auth = running.upstream.user.is_some();
    let through = running.upstream.clone();
    let connector = move |host: String, port: u16| {
        let through = through.clone();
        async move {
            through
                .connect_host(&host, port)
                .await
                .map_err(std::io::Error::other)
        }
    };
    let behind_socks = running.socks;
    let http_connector = connector.clone();

    let socks_relay = async move {
        if routed || has_auth {
            crate::socks::serve_connector(
                socks_listener,
                "urnetwork socks5",
                routed,
                count,
                connector,
            )
            .await
        } else {
            crate::socks::forward(socks_listener, "urnetwork socks5", behind_socks, count).await
        }
    };

    let http_relay = async {
        if let Some((address, listener)) = http {
            log::info!("[+] urnetwork http proxy on {address}");
            if let Err(e) = crate::socks::serve_http_connector(
                listener,
                "urnetwork http proxy",
                count,
                http_connector,
            )
            .await
            {
                log::error!("[-] urnetwork http proxy on {address} stopped: {e}");
            }
        }
        std::future::pending::<std::convert::Infallible>().await
    };

    tokio::select! {
        ended = running.wait() => ended,
        relayed = socks_relay => Err(UrNetworkError::ListenerStopped {
            listen,
            reason: relayed.err().map(|e| format!(": {e}")).unwrap_or_default(),
        }
        .into()),
        never = http_relay => match never {},
    }
}

pub async fn run_only(listener: TcpListener, listen: SocketAddr) -> Result<()> {
    let listen = listener.local_addr().unwrap_or(listen);
    let http = bind_http().await?;
    let config = UrNetworkConfig::from_env();
    let upstream = crate::settings::var("AETHER_UPSTREAM")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    log::info!("[*] starting urnetwork with no tunnel underneath it");
    let running = start_backend(&config, upstream).await?;
    log::info!("[+] urnetwork is ready; {listen} leaves through urnetwork");

    relay_to(running, listen, listener, http, crate::socks::Count::Here).await
}

pub async fn run_chain(through: SocketAddr) -> Result<()> {
    let config = UrNetworkConfig::from_env();
    if config.endpoint.is_none() && config.resolve_binary().is_none() {
        return Err(UrNetworkError::NotInstalled(install_hint()).into());
    }
    if config.endpoint.is_none() && !config.has_credentials() {
        return Err(UrNetworkError::MissingCredentials.into());
    }

    let listen = listen_address();
    let socks_listener =
        crate::socks::bind_listener("urnetwork socks5", listen, "--urnetwork-bind").await?;
    let listen = socks_listener.local_addr().unwrap_or(listen);
    let http = bind_http().await?;

    crate::socks::until_answered(through, Duration::from_millis(500), || {
        log::info!("[*] urnetwork is waiting for the tunnel on {through}")
    })
    .await;

    log::info!("[*] starting urnetwork through the tunnel at {through}");
    let running = start_backend(&config, Some(format!("socks5://{through}"))).await?;
    log::info!("[+] urnetwork is ready; {listen} leaves through urnetwork, carried by the tunnel");

    relay_to(
        running,
        listen,
        socks_listener,
        http,
        crate::socks::Count::FurtherOn,
    )
    .await
}

pub async fn start_reverse() -> Result<(SocketAddr, crate::carrier::Carrier)> {
    let config = UrNetworkConfig::from_env();
    let upstream = crate::settings::var("AETHER_UPSTREAM")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    log::info!("[*] starting urnetwork; the tunnel will be dialled through it");
    let mut running = start_backend(&config, upstream).await?;
    let bound = running.socks;
    let socks = crate::socks::dialable(bound);
    log::info!("[+] urnetwork is ready on {bound}; the tunnel goes out through {socks}");

    let waiting = tokio::spawn(async move { running.wait().await });
    Ok((socks, waiting))
}

#[allow(dead_code)]
fn _assert_path_used(_: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn hold() -> std::sync::MutexGuard<'static, ()> {
        ENV.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn clear_env() {
        for key in [
            "AETHER_URNETWORK",
            "AETHER_URNETWORK_BIND",
            "AETHER_URNETWORK_HTTP",
            "AETHER_URNETWORK_ENDPOINT",
            "AETHER_URNETWORK_BIN",
            "AETHER_URNETWORK_AUTH_CODE",
            "AETHER_URNETWORK_JWT",
            "AETHER_URNETWORK_USER",
            "AETHER_URNETWORK_PASSWORD",
            "AETHER_URNETWORK_COUNTRY",
            "AETHER_URNETWORK_REGION",
            "AETHER_URNETWORK_CITY",
            "AETHER_URNETWORK_PROVIDER_ID",
            "AETHER_URNETWORK_API_URL",
            "AETHER_URNETWORK_PLATFORM_URL",
            "AETHER_URNETWORK_SOCKS_USER",
            "AETHER_URNETWORK_SOCKS_PASSWORD",
            "AETHER_URNETWORK_READY_SECS",
        ] {
            crate::settings::remove(key);
        }
    }

    #[test]
    fn mode_parses_all_variants() {
        let _g = hold();
        clear_env();
        assert_eq!(mode(), Mode::Off);

        crate::settings::set("AETHER_URNETWORK", "chain");
        assert_eq!(mode(), Mode::Chain);

        crate::settings::set("AETHER_URNETWORK", "reverse");
        assert_eq!(mode(), Mode::Reverse);

        crate::settings::set("AETHER_URNETWORK", "only");
        assert_eq!(mode(), Mode::Only);

        crate::settings::set("AETHER_URNETWORK", "off");
        assert_eq!(mode(), Mode::Off);

        clear_env();
    }

    #[test]
    fn credentials_validation_accepts_jwt_auth_code_or_user_pass() {
        let mut cfg = UrNetworkConfig::default();
        assert!(!cfg.has_credentials());

        cfg.user_auth = Some("alice".into());
        assert!(!cfg.has_credentials());

        cfg.password = Some("secret".into());
        assert!(cfg.has_credentials());

        cfg = UrNetworkConfig::default();
        cfg.auth_code = Some("code-123".into());
        assert!(cfg.has_credentials());

        cfg = UrNetworkConfig::default();
        cfg.jwt = Some("eyJ.abc.def".into());
        assert!(cfg.has_credentials());
    }

    #[test]
    fn config_reads_env_vars_and_parses_endpoint() {
        let _g = hold();
        clear_env();
        crate::settings::set("AETHER_URNETWORK_ENDPOINT", "socks5://127.0.0.1:9999");
        crate::settings::set("AETHER_URNETWORK_COUNTRY", "United States");
        crate::settings::set("AETHER_URNETWORK_READY_SECS", "45");

        let cfg = UrNetworkConfig::from_env();
        assert_eq!(cfg.country.as_deref(), Some("United States"));
        assert_eq!(cfg.ready_secs, Some(45));
        let ep = cfg.parse_endpoint().unwrap().unwrap();
        assert_eq!(ep.host, "127.0.0.1");
        assert_eq!(ep.port, 9999);

        clear_env();
    }

    #[test]
    fn bad_endpoint_returns_error() {
        let cfg = UrNetworkConfig {
            endpoint: Some("ftp://127.0.0.1:9999".into()),
            ..Default::default()
        };
        assert!(cfg.parse_endpoint().is_err());
    }

    #[test]
    fn cli_flags_populate_urnetwork_settings() {
        let _g = hold();
        clear_env();

        let parsed = crate::cli::parse_args(vec![
            "--urnetwork-only".into(),
            "--urnetwork-country".into(),
            "Germany".into(),
            "--urnetwork-auth-code".into(),
            "auth-xyz".into(),
            "--urnetwork-bind".into(),
            "127.0.0.1:1922".into(),
        ])
        .unwrap();
        assert_eq!(parsed, crate::cli::Parsed::Run);
        assert_eq!(mode(), Mode::Only);
        assert_eq!(listen_address(), "127.0.0.1:1922".parse().unwrap());
        let cfg = UrNetworkConfig::from_env();
        assert_eq!(cfg.country.as_deref(), Some("Germany"));
        assert_eq!(cfg.auth_code.as_deref(), Some("auth-xyz"));
        assert!(cfg.has_credentials());

        clear_env();
    }

    #[tokio::test]
    async fn run_only_forwards_tcp_through_attached_endpoint() {
        let _g = hold();
        clear_env();

        // Echo target server.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // Minimal mock SOCKS5 server representing an existing URNetwork proxy.
        let mock_socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socks.local_addr().unwrap();
        let mock_task = tokio::spawn(async move {
            while let Ok((mut cli, _)) = mock_socks.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 3];
                    if cli.read_exact(&mut greeting).await.is_err() {
                        return;
                    }
                    if cli.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }

                    let mut head = [0u8; 4];
                    if cli.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut ip_bytes = [0u8; 4];
                    if cli.read_exact(&mut ip_bytes).await.is_err() {
                        return;
                    }
                    let mut port_bytes = [0u8; 2];
                    if cli.read_exact(&mut port_bytes).await.is_err() {
                        return;
                    }
                    let target = SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(ip_bytes)),
                        u16::from_be_bytes(port_bytes),
                    );
                    let Ok(mut remote) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    if cli
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut cli, &mut remote).await;
                });
            }
        });

        crate::settings::set("AETHER_URNETWORK_ENDPOINT", format!("socks5://{mock_addr}"));

        let listen_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen_sock.local_addr().unwrap();
        let server_task = tokio::spawn(run_only(listen_sock, listen_addr));

        // Wait until relay is serving.
        tokio::time::timeout(
            Duration::from_secs(3),
            crate::socks::until_answered(listen_addr, Duration::from_millis(20), || {}),
        )
        .await
        .unwrap();

        let mut client = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);

        let IpAddr::V4(v4) = echo_addr.ip() else {
            panic!("expected v4");
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&v4.octets());
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        client.write_all(b"ping-urnetwork").await.unwrap();
        let mut got = [0u8; 14];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping-urnetwork");

        server_task.abort();
        mock_task.abort();
        echo_task.abort();
        clear_env();
    }
}
