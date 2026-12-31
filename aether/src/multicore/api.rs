use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uraether_config::{MultiCoreConfig, RouteHost, RouteTable, RouteTarget};

use crate::error::Result;
use crate::multicore::supervisor::Supervisor;

const MAX_BODY_SIZE: usize = 4 * 1024 * 1024;
const MAX_HEAD_SIZE: usize = 16 * 1024;

pub async fn serve_api(listener: TcpListener, sup: Arc<Supervisor>) -> Result<()> {
    let listen = listener.local_addr()?;
    *sup.api_addr.write().unwrap() = Some(listen);
    sup.logs
        .push("info", "api", format!("Control API 监听于 http://{listen}"));

    loop {
        match listener.accept().await {
            Ok((sock, _peer)) => {
                let sup = Arc::clone(&sup);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(15),
                        handle_http(sock, sup),
                    )
                    .await;
                });
            }
            Err(err) => {
                if let Some(backoff) = crate::socks::accept_backoff(&err) {
                    if !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                    }
                    continue;
                }
                return Err(err.into());
            }
        }
    }
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(sock: &mut TcpStream) -> std::io::Result<Option<Request>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEAD_SIZE {
            return Ok(None);
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");

    let (path, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (raw_target.to_string(), ""),
    };
    let mut query = HashMap::new();
    for pair in query_str.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            query.insert(k.to_string(), percent_decode(v));
        }
    }

    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0).min(MAX_BODY_SIZE);
            }
        }
    }

    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Ok(Some(Request {
        method,
        path,
        query,
        body,
    }))
}

fn percent_decode(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

async fn write_json(sock: &mut TcpStream, status: &str, body: serde_json::Value) {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    let _ = sock.write_all(head.as_bytes()).await;
    let _ = sock.write_all(&bytes).await;
    let _ = sock.flush().await;
}

async fn write_yaml(sock: &mut TcpStream, status: &str, yaml: &str) {
    let bytes = yaml.as_bytes();
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/x-yaml; charset=utf-8\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    let _ = sock.write_all(head.as_bytes()).await;
    let _ = sock.write_all(bytes).await;
    let _ = sock.flush().await;
}

#[derive(Deserialize)]
struct GroupSelectPayload {
    name: String,
}

#[derive(Deserialize)]
struct RulesUpdatePayload {
    rules: Vec<String>,
    default_core: Option<String>,
}

#[derive(Deserialize)]
struct RuleTestPayload {
    host: String,
    port: Option<u16>,
}

#[derive(Serialize)]
struct RuleTestResponse {
    host: String,
    port: u16,
    target: String,
    resolved: Option<String>,
    matched_rule_index: Option<usize>,
    matched_rule: Option<String>,
}

async fn handle_http(mut sock: TcpStream, sup: Arc<Supervisor>) -> std::io::Result<()> {
    let Some(req) = read_request(&mut sock).await? else {
        return Ok(());
    };

    if req.method == "OPTIONS" {
        let resp = "HTTP/1.1 204 No Content\r\n\
                    Access-Control-Allow-Origin: *\r\n\
                    Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS\r\n\
                    Access-Control-Allow-Headers: Content-Type\r\n\
                    Connection: close\r\n\r\n";
        let _ = sock.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/status") => {
            let socks = sup.socks_addr.read().unwrap().map(|a| a.to_string());
            let http = sup.http_addr.read().unwrap().map(|a| a.to_string());
            let api = sup.api_addr.read().unwrap().map(|a| a.to_string());
            let rules_count = sup.route_table.read().unwrap().rules().len();
            write_json(
                &mut sock,
                "200 OK",
                json!({
                    "running": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "uptime_secs": sup.started_at.elapsed().as_secs(),
                    "socks_addr": socks,
                    "http_addr": http,
                    "api_addr": api,
                    "total_tx": sup.total_tx.load(Ordering::Relaxed),
                    "total_rx": sup.total_rx.load(Ordering::Relaxed),
                    "active_conns": sup.total_active.load(Ordering::Relaxed),
                    "rules_count": rules_count,
                    "cores_count": sup.cores.read().unwrap().len(),
                }),
            )
            .await;
        }
        ("GET", "/api/cores") => {
            write_json(&mut sock, "200 OK", json!({ "cores": sup.snapshots_cores() })).await;
        }
        ("POST", path) if path.starts_with("/api/cores/") && path.ends_with("/restart") => {
            let name = path
                .trim_start_matches("/api/cores/")
                .trim_end_matches("/restart");
            let name = percent_decode(name);
            let sup_clone = Arc::clone(&sup);
            let name_clone = name.clone();
            match sup_clone.restart_core(&name_clone).await {
                Ok(()) => write_json(&mut sock, "200 OK", json!({ "ok": true, "core": name })).await,
                Err(e) => {
                    write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e }))
                        .await
                }
            }
        }
        ("GET", "/api/groups") => {
            write_json(&mut sock, "200 OK", json!({ "groups": sup.snapshots_groups() })).await;
        }
        ("POST", path) if path.starts_with("/api/groups/") => {
            let group_name = percent_decode(path.trim_start_matches("/api/groups/"));
            match serde_json::from_slice::<GroupSelectPayload>(&req.body) {
                Ok(payload) => match sup.select_group_member(&group_name, &payload.name) {
                    Ok(()) => {
                        write_json(
                            &mut sock,
                            "200 OK",
                            json!({ "ok": true, "group": group_name, "selected": payload.name }),
                        )
                        .await
                    }
                    Err(e) => {
                        write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e }))
                            .await
                    }
                },
                Err(e) => {
                    write_json(
                        &mut sock,
                        "400 Bad Request",
                        json!({ "ok": false, "error": format!("无效请求体: {e}") }),
                    )
                    .await
                }
            }
        }
        ("GET", "/api/rules") => {
            let (rules, default_core) = {
                let table = sup.route_table.read().unwrap();
                (
                    table.raw_lines(),
                    table.default_target().display_name().to_string(),
                )
            };
            write_json(
                &mut sock,
                "200 OK",
                json!({ "rules": rules, "default_core": default_core }),
            )
            .await;
        }
        ("PUT", "/api/rules") => match serde_json::from_slice::<RulesUpdatePayload>(&req.body) {
            Ok(payload) => {
                let default_target = payload
                    .default_core
                    .as_deref()
                    .map(RouteTarget::parse)
                    .unwrap_or_else(|| sup.route_table.read().unwrap().default_target().clone());
                let (table, errors) = RouteTable::from_rules(&payload.rules, default_target.clone());
                if !errors.is_empty() {
                    write_json(
                        &mut sock,
                        "400 Bad Request",
                        json!({ "ok": false, "errors": errors }),
                    )
                    .await;
                    return Ok(());
                }
                let count = table.rules().len();
                *sup.route_table.write().unwrap() = table;
                {
                    let mut cfg = sup.config.write().unwrap();
                    cfg.rules = payload.rules;
                    if let Some(dc) = payload.default_core {
                        cfg.default_core = dc;
                    }
                    if let Ok(yaml) = cfg.to_yaml_string() {
                        let _ = std::fs::write(&sup.config_path, yaml);
                    }
                }
                sup.logs
                    .push("info", "rules", format!("规则已热重载 ({count} 条)"));
                write_json(&mut sock, "200 OK", json!({ "ok": true, "count": count })).await;
            }
            Err(e) => {
                write_json(
                    &mut sock,
                    "400 Bad Request",
                    json!({ "ok": false, "error": format!("无效请求体: {e}") }),
                )
                .await
            }
        },
        ("POST", "/api/rules/test") => match serde_json::from_slice::<RuleTestPayload>(&req.body) {
            Ok(payload) => {
                let host_raw = payload.host.trim();
                let port = payload.port.unwrap_or(443);
                let host = match host_raw.parse::<IpAddr>() {
                    Ok(ip) => RouteHost::Ip(ip),
                    Err(_) => RouteHost::Domain(host_raw),
                };
                let decision = sup.route_table.read().unwrap().decide(host, port);
                let (target, resolved) = sup.resolve_target_action(&decision.target);
                let resp = RuleTestResponse {
                    host: host_raw.to_string(),
                    port,
                    target: target.display_name().to_string(),
                    resolved,
                    matched_rule_index: decision.matched_rule_index,
                    matched_rule: decision.matched_rule,
                };
                write_json(&mut sock, "200 OK", serde_json::to_value(resp).unwrap()).await;
            }
            Err(e) => {
                write_json(
                    &mut sock,
                    "400 Bad Request",
                    json!({ "ok": false, "error": format!("无效请求体: {e}") }),
                )
                .await
            }
        },
        ("GET", "/api/logs") => {
            let since = req
                .query
                .get("since")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = req
                .query
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(200);
            write_json(
                &mut sock,
                "200 OK",
                json!({ "logs": sup.logs.query(since, limit) }),
            )
            .await;
        }
        ("GET", "/api/config") => {
            let yaml = sup
                .config
                .read()
                .unwrap()
                .to_yaml_string()
                .unwrap_or_default();
            write_yaml(&mut sock, "200 OK", &yaml).await;
        }
        ("PUT", "/api/config") => {
            let yaml = String::from_utf8_lossy(&req.body).to_string();
            match MultiCoreConfig::from_yaml_str(&yaml) {
                Ok(new_cfg) => {
                    let (table, _) = new_cfg.route_table();
                    *sup.route_table.write().unwrap() = table;
                    *sup.groups.write().unwrap() = new_cfg.groups.clone();
                    *sup.config.write().unwrap() = new_cfg;
                    let _ = std::fs::write(&sup.config_path, &yaml);
                    sup.logs.push("info", "config", "配置已更新并重载规则/策略组");
                    write_json(&mut sock, "200 OK", json!({ "ok": true })).await;
                }
                Err(e) => {
                    write_json(
                        &mut sock,
                        "400 Bad Request",
                        json!({ "ok": false, "error": e.to_string() }),
                    )
                    .await
                }
            }
        }
        _ => {
            write_json(&mut sock, "404 Not Found", json!({ "error": "not found" })).await;
        }
    }

    Ok(())
}
