use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const MAX_FALLBACK_LOGS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackLog {
    pub id: u64,
    pub ts: String,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Default)]
struct LogBuf {
    next_id: u64,
    entries: VecDeque<FallbackLog>,
}

pub struct ProcessManager {
    child: Mutex<Option<Child>>,
    api_url: Mutex<String>,
    logs: Arc<Mutex<LogBuf>>,
    reader_tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    job: Option<JobGuard>,
}

impl Default for ProcessManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessManager {
    pub fn new() -> Self {
        Self {
            child: Mutex::new(None),
            api_url: Mutex::new("http://127.0.0.1:1899".to_string()),
            logs: Arc::new(Mutex::new(LogBuf::default())),
            reader_tasks: Mutex::new(Vec::new()),
            job: JobGuard::new(),
        }
    }

    pub fn push_log(&self, level: &str, source: &str, message: impl Into<String>) {
        let mut guard = self.logs.lock().unwrap_or_else(|p| p.into_inner());
        guard.next_id += 1;
        let id = guard.next_id;
        if guard.entries.len() >= MAX_FALLBACK_LOGS {
            guard.entries.pop_front();
        }
        guard.entries.push_back(FallbackLog {
            id,
            ts: Utc::now().format("%H:%M:%S%.3f").to_string(),
            level: level.to_string(),
            source: source.to_string(),
            message: message.into(),
        });
    }

    pub fn fallback_logs(&self) -> Vec<FallbackLog> {
        self.logs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .iter()
            .cloned()
            .collect()
    }

    pub fn api_url(&self) -> String {
        self.api_url.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn is_running(&self) -> bool {
        let mut guard = self.child.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                _ => {
                    guard.take();
                    false
                }
            },
            None => false,
        }
    }

    pub fn start(
        &self,
        aether_bin: &Path,
        config_path: &Path,
        api_addr: &str,
    ) -> Result<(), String> {
        if self.is_running() {
            return Ok(());
        }

        let mut cmd = Command::new(aether_bin);
        cmd.arg("--multi-config")
            .arg(config_path)
            .arg("--api-bind")
            .arg(api_addr)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("无法启动 Aether ({}): {e}", aether_bin.display()))?;
        if let Some(job) = &self.job {
            job.assign_tokio_child(&child);
        }

        let mut tasks = self.reader_tasks.lock().unwrap_or_else(|p| p.into_inner());
        for t in tasks.drain(..) {
            t.abort();
        }
        if let Some(stdout) = child.stdout.take() {
            tasks.push(spawn_log(stdout, "info", Arc::clone(&self.logs)));
        }
        if let Some(stderr) = child.stderr.take() {
            tasks.push(spawn_log(stderr, "warn", Arc::clone(&self.logs)));
        }

        *self.api_url.lock().unwrap_or_else(|p| p.into_inner()) = format!("http://{api_addr}");
        *self.child.lock().unwrap_or_else(|p| p.into_inner()) = Some(child);
        self.push_log(
            "info",
            "launcher",
            format!("已启动 Aether: {} --multi-config {}", aether_bin.display(), config_path.display()),
        );
        Ok(())
    }

    pub fn stop(&self) {
        let mut tasks = self.reader_tasks.lock().unwrap_or_else(|p| p.into_inner());
        for t in tasks.drain(..) {
            t.abort();
        }
        let mut guard = self.child.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(mut child) = guard.take() {
            let _ = child.start_kill();
            self.push_log("info", "launcher", "已停止 Aether 引擎");
        }
    }
}

impl Drop for ProcessManager {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_log<R>(
    reader: R,
    level: &'static str,
    logs: Arc<Mutex<LogBuf>>,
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
            let mut guard = logs.lock().unwrap_or_else(|p| p.into_inner());
            guard.next_id += 1;
            let id = guard.next_id;
            if guard.entries.len() >= MAX_FALLBACK_LOGS {
                guard.entries.pop_front();
            }
            guard.entries.push_back(FallbackLog {
                id,
                ts: Utc::now().format("%H:%M:%S%.3f").to_string(),
                level: level.to_string(),
                source: "aether".to_string(),
                message: trimmed.to_string(),
            });
        }
    })
    .abort_handle()
}

pub fn discover_aether_binary(custom: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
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
            // Handle repo dev layout: gui/src-tauri/target/{debug,release}/uraether-gui.exe
            let mut cur = d;
            for _ in 0..5 {
                if let Some(parent) = cur.parent() {
                    dirs.push(parent.join("aether").join("target").join("release"));
                    dirs.push(parent.join("aether").join("target").join("debug"));
                    dirs.push(parent.join("bin"));
                    cur = parent;
                } else {
                    break;
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("aether").join("target").join("release"));
        dirs.push(cwd.join("aether").join("target").join("debug"));
        dirs.push(cwd.join("..").join("aether").join("target").join("release"));
        dirs.push(cwd.join("..").join("aether").join("target").join("debug"));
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
    find_in_path(names)
}

pub fn discover_urnetwork_binary(custom: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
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
            let mut cur = d;
            for _ in 0..5 {
                if let Some(parent) = cur.parent() {
                    dirs.push(parent.join("bin"));
                    dirs.push(parent.join("pt"));
                    cur = parent;
                } else {
                    break;
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("bin"));
        dirs.push(cwd.join("..").join("bin"));
        dirs.push(cwd.join("pt"));
    }
    for dir in dirs {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    find_in_path(names)
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var("PATH").ok()?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

#[cfg(windows)]
struct JobGuard {
    handle: *mut std::ffi::c_void,
}

#[cfg(windows)]
unsafe impl Send for JobGuard {}
#[cfg(windows)]
unsafe impl Sync for JobGuard {}

#[cfg(windows)]
impl JobGuard {
    fn new() -> Option<Self> {
        use std::ffi::c_void;
        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
        #[repr(C)]
        #[derive(Default)]
        struct IoCounters {
            a: u64, b: u64, c: u64, d: u64, e: u64, f: u64,
        }
        #[repr(C)]
        #[derive(Default)]
        struct Basic {
            a: i64, b: i64, limit_flags: u32, c: usize, d: usize, e: u32, f: usize, g: u32, h: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct Ext {
            basic: Basic, io: IoCounters, a: usize, b: usize, c: usize, d: usize,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateJobObjectW(attr: *mut c_void, name: *const u16) -> *mut c_void;
            fn SetInformationJobObject(job: *mut c_void, cls: i32, info: *mut c_void, len: u32) -> i32;
            fn CloseHandle(h: *mut c_void) -> i32;
        }
        unsafe {
            let h = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if h.is_null() {
                return None;
            }
            let mut info = Ext::default();
            info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                h,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&mut info as *mut Ext).cast(),
                std::mem::size_of::<Ext>() as u32,
            ) == 0
            {
                CloseHandle(h);
                return None;
            }
            Some(Self { handle: h })
        }
    }

    fn assign_tokio_child(&self, child: &Child) {
        #[link(name = "kernel32")]
        extern "system" {
            fn AssignProcessToJobObject(job: *mut std::ffi::c_void, proc_h: *mut std::ffi::c_void) -> i32;
        }
        if let Some(raw) = child.raw_handle() {
            unsafe {
                let _ = AssignProcessToJobObject(self.handle, raw.cast());
            }
        }
    }
}

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
        }
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[cfg(not(windows))]
struct JobGuard;
#[cfg(not(windows))]
impl JobGuard {
    fn new() -> Option<Self> { None }
    fn assign_tokio_child(&self, _child: &Child) {}
}
