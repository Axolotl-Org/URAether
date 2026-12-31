//! Subprocess / endpoint manager for unmodified upstream `urnetwork-proxy-socks`.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use uraether_config::UrNetworkOptions;

use crate::job::ProcessJob;
use crate::supervisor::LogHub;
use crate::upstream::{socks_answers, Upstream};

const DEFAULT_READY_SECS: u64 = 90;
const LOG_TAIL_LINES: usize = 12;

pub struct UrNetworkProcess {
    child: Option<Child>,
    pub upstream: Upstream,
    pub socks: SocketAddr,
    log_tasks: Vec<tokio::task::AbortHandle>,
}

impl UrNetworkProcess {
    pub fn alive(&mut self) -> bool {
        match &mut self.child {
            None => true,
            Some(c) => matches!(c.try_wait(), Ok(None)),
        }
    }

    pub fn stop(&mut self) {
        for t in self.log_tasks.drain(..) {
            t.abort();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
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

pub async fn start_urnetwork(
    source_name: &str,
    opts: &UrNetworkOptions,
    override_bin: Option<&PathBuf>,
    logs: Arc<LogHub>,
    job: Option<&ProcessJob>,
) -> Result<UrNetworkProcess, String> {
    // 1. Attach mode: existing URNetwork SOCKS5 proxy endpoint.
    if let Some(ep_raw) = opts
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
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
        logs.push(
            "info",
            source_name,
            format!("已挂载外部 URNetwork 代理: {}", upstream.endpoint()),
        );
        return Ok(UrNetworkProcess {
            child: None,
            upstream,
            socks: addr,
            log_tasks: Vec::new(),
        });
    }

    // 2. Subprocess mode: launch upstream `urnetwork-proxy-socks`.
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

    let port = pick_free_port()?;
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    let mut cmd = Command::new(&bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("ADDR", bind.to_string());

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let env_pairs: &[(&str, &Option<String>)] = &[
        ("JWT", &opts.jwt),
        ("AUTH_CODE", &opts.auth_code),
        ("USER_AUTH", &opts.user_auth),
        ("PASSWORD", &opts.password),
        ("COUNTRY", &opts.country),
        ("REGION", &opts.region),
        ("CITY", &opts.city),
        ("PROVIDER_ID", &opts.provider_id),
        ("API_URL", &opts.api_url),
        ("PLATFORM_URL", &opts.platform_url),
        ("SOCKS_USER", &opts.socks_user),
        ("SOCKS_PASSWORD", &opts.socks_password),
    ];
    for (k, v) in env_pairs {
        if let Some(val) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cmd.env(k, val);
        }
    }

    logs.push(
        "info",
        source_name,
        format!("正在启动上游 {} ({bind})", bin.display()),
    );
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 urnetwork-proxy-socks 失败: {e}"))?;
    if let Some(j) = job {
        j.assign_tokio_child(&child);
    }

    let tail = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(LOG_TAIL_LINES)));
    let mut log_tasks = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        log_tasks.push(spawn_log_reader(
            stdout,
            source_name.to_string(),
            "info",
            Arc::clone(&logs),
            Arc::clone(&tail),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        log_tasks.push(spawn_log_reader(
            stderr,
            source_name.to_string(),
            "warn",
            Arc::clone(&logs),
            Arc::clone(&tail),
        ));
    }

    let timeout = Duration::from_secs(opts.ready_secs.unwrap_or(DEFAULT_READY_SECS));
    let deadline = Instant::now() + timeout;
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
            return Err(format!("urnetwork-proxy-socks 提前退出 ({status}): {detail}"));
        }
        if socks_answers(bind, Duration::from_millis(400)).await {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.start_kill();
            return Err(format!(
                "urnetwork-proxy-socks 在 {}s 内未就绪",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let url = match (
        opts.socks_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        opts.socks_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => format!("socks5://{u}:{p}@{bind}"),
        (Some(u), None) => format!("socks5://{u}@{bind}"),
        _ => format!("socks5://{bind}"),
    };
    let upstream = Upstream::parse(&url)?;
    logs.push(
        "info",
        source_name,
        format!("URNetwork 上游内核已就绪 ({bind})"),
    );

    Ok(UrNetworkProcess {
        child: Some(child),
        upstream,
        socks: bind,
        log_tasks,
    })
}

fn spawn_log_reader<R>(
    reader: R,
    source: String,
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
            logs.push(level, &source, trimmed.to_string());
        }
    })
    .abort_handle()
}
