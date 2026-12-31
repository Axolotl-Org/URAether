//! Binary discovery for upstream `aether(.exe)` and `urnetwork-proxy-socks(.exe)`.
//! Priority: user custom path -> embedded bundled binary -> local `bin/` -> `PATH`.

use std::path::PathBuf;

pub fn discover_aether_binary(custom: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(bundled) = crate::bundled::bundled_aether_path() {
        return Some(bundled);
    }
    let names: &[&str] = if cfg!(windows) {
        &["aether.exe"]
    } else {
        &["aether"]
    };
    search_common_dirs(names)
}

pub fn discover_urnetwork_binary(custom: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(bundled) = crate::bundled::bundled_urnetwork_path() {
        return Some(bundled);
    }
    let names: &[&str] = if cfg!(windows) {
        &["urnetwork-proxy-socks.exe", "socksproxy.exe"]
    } else {
        &["urnetwork-proxy-socks", "socksproxy"]
    };
    search_common_dirs(names)
}

fn search_common_dirs(names: &[&str]) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.to_path_buf());
            dirs.push(d.join("bin"));
            let mut cur = d;
            for _ in 0..5 {
                if let Some(parent) = cur.parent() {
                    dirs.push(parent.join("bin"));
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
        dirs.push(cwd.join("..").join("..").join("bin"));
    }
    for dir in dirs {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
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
