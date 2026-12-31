use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use uraether_config::MultiCoreConfig;
use uraether_router::{check_config, BinaryPaths, RouterHandle};

const USAGE: &str = "\
URAether Outer Router — manages upstream Aether & URNetwork binaries with Clash rules.

Usage:
  uraether --config <path> [--tun] [--api-bind <addr>] [--aether-bin <path>] [--urnetwork-bin <path>]
  uraether --check-config <path>
  uraether --help
";

#[tokio::main]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path: Option<PathBuf> = None;
    let mut check_path: Option<PathBuf> = None;
    let mut api_override: Option<SocketAddr> = None;
    let mut aether_bin: Option<PathBuf> = None;
    let mut urnetwork_bin: Option<PathBuf> = None;
    let mut force_tun = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-c" | "--config" | "-M" | "--multi-config" => {
                i += 1;
                config_path = args.get(i).map(PathBuf::from);
            }
            "--check-config" => {
                i += 1;
                check_path = args.get(i).map(PathBuf::from);
            }
            "--api-bind" => {
                i += 1;
                if let Some(raw) = args.get(i) {
                    match raw.parse::<SocketAddr>() {
                        Ok(a) => api_override = Some(a),
                        Err(_) => {
                            eprintln!("Error: invalid --api-bind '{raw}'");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            "--aether-bin" => {
                i += 1;
                aether_bin = args.get(i).map(PathBuf::from);
            }
            "--urnetwork-bin" => {
                i += 1;
                urnetwork_bin = args.get(i).map(PathBuf::from);
            }
            "--tun" => {
                force_tun = true;
            }
            other => {
                eprintln!("Error: unknown option '{other}'\n\n{USAGE}");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    if let Some(cp) = check_path {
        return match check_config(&cp) {
            Ok(msg) => {
                println!("{msg}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let Some(cfg_path) = config_path else {
        eprint!("{USAGE}");
        return ExitCode::FAILURE;
    };

    let text = match std::fs::read_to_string(&cfg_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Error: cannot read {}: {e}", cfg_path.display());
            return ExitCode::FAILURE;
        }
    };
    let mut cfg = match MultiCoreConfig::from_yaml_str(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if force_tun {
        cfg.tun.enabled = true;
    }

    let mut handle = match RouterHandle::start(
        cfg_path,
        cfg,
        BinaryPaths {
            aether: aether_bin,
            urnetwork: urnetwork_bin,
        },
        api_override,
    )
    .await
    {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let status = handle.status();
    let tun_info = if status.tun_active {
        format!(
            "{}({})",
            status.tun_name.as_deref().unwrap_or("tun"),
            status.tun_address.as_deref().unwrap_or("")
        )
    } else if let Some(err) = status.tun_error.as_deref() {
        format!("error({err})")
    } else {
        "off".to_string()
    };
    println!(
        "URAether outer router running (socks={}, http={}, api={}, tun={tun_info})",
        status.socks_addr.as_deref().unwrap_or("off"),
        status.http_addr.as_deref().unwrap_or("off"),
        status.api_addr.as_deref().unwrap_or("off"),
    );

    let _ = tokio::signal::ctrl_c().await;
    handle.stop();
    ExitCode::SUCCESS
}
