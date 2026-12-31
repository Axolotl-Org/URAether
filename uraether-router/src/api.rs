//! Lightweight loopback HTTP/1.1 JSON Control API for external tools and CLI mode.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uraether_config::{MultiCoreConfig, RouteHost};

use crate::supervisor::Supervisor;
use crate::upstream::percent_decode;

const MAX_BODY_SIZE: usize = 4 * 1024 * 1024;
const MAX_HEAD_SIZE: usize = 16 * 1024;

pub async fn serve_api(listener: TcpListener, sup: Arc<Supervisor>) -> std::io::Result<()> {
    let listen = listener.local_addr()?;
    *sup.api_addr.write().unwrap() = Some(listen);
    sup.logs
        .push("info", "api", format!("Control API 监听于 http://{listen}"));

    loop {
        match listener.accept().await {
            Ok((sock, _)) => {
                let sup = Arc::clone(&sup);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(15), handle_http(sock, sup))
                        .await;
                });
            }
            Err(e) => {
                log::debug!("api accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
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
    let (path, qs) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let mut query = HashMap::new();
    for pair in qs.split('&').filter(|s| !s.is_empty()) {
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
        path: path.to_string(),
        query,
        body,
    }))
}

async fn write_resp(sock: &mut TcpStream, status: &str, content_type: &str, bytes: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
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

async fn write_json(sock: &mut TcpStream, status: &str, val: serde_json::Value) {
    let bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    write_resp(sock, status, "application/json; charset=utf-8", &bytes).await;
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

#[derive(Deserialize)]
struct TunTogglePayload {
    enabled: bool,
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
        write_resp(&mut sock, "204 No Content", "text/plain", b"").await;
        return Ok(());
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/status") => {
            write_json(
                &mut sock,
                "200 OK",
                serde_json::to_value(sup.snapshot_status()).unwrap(),
            )
            .await;
        }
        ("POST", "/api/tun") => match serde_json::from_slice::<TunTogglePayload>(&req.body) {
            Ok(payload) => match sup.set_tun_enabled(payload.enabled).await {
                Ok(status) => {
                    write_json(&mut sock, "200 OK", json!({ "ok": true, "status": status })).await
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
                    json!({ "ok": false, "error": e.to_string() }),
                )
                .await
            }
        },
        ("GET", "/api/cores") => {
            write_json(&mut sock, "200 OK", json!({ "cores": sup.snapshots_cores() })).await;
        }
        ("POST", p) if p.starts_with("/api/cores/") && p.ends_with("/restart") => {
            let name = percent_decode(p.trim_start_matches("/api/cores/").trim_end_matches("/restart"));
            match sup.restart_core(&name).await {
                Ok(()) => write_json(&mut sock, "200 OK", json!({ "ok": true, "core": name })).await,
                Err(e) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e })).await,
            }
        }
        ("POST", p) if p.starts_with("/api/cores/") && p.ends_with("/rotate") => {
            let name = percent_decode(p.trim_start_matches("/api/cores/").trim_end_matches("/rotate"));
            match sup.rotate_core(&name) {
                Ok(msg) => write_json(&mut sock, "200 OK", json!({ "ok": true, "core": name, "message": msg })).await,
                Err(e) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e })).await,
            }
        }
        ("GET", "/api/groups") => {
            write_json(&mut sock, "200 OK", json!({ "groups": sup.snapshots_groups() })).await;
        }
        ("POST", p) if p.starts_with("/api/groups/") => {
            let gname = percent_decode(p.trim_start_matches("/api/groups/"));
            match serde_json::from_slice::<GroupSelectPayload>(&req.body) {
                Ok(payload) => match sup.select_group_member(&gname, &payload.name) {
                    Ok(()) => write_json(&mut sock, "200 OK", json!({ "ok": true, "group": gname, "selected": payload.name })).await,
                    Err(e) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e })).await,
                },
                Err(e) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e.to_string() })).await,
            }
        }
        ("GET", "/api/rules") => {
            let (rules, default_core) = {
                let t = sup.route_table.read().unwrap();
                (t.raw_lines(), t.default_target().display_name().to_string())
            };
            write_json(&mut sock, "200 OK", json!({ "rules": rules, "default_core": default_core })).await;
        }
        ("PUT", "/api/rules") => match serde_json::from_slice::<RulesUpdatePayload>(&req.body) {
            Ok(payload) => match sup.update_rules(payload.rules, payload.default_core) {
                Ok(count) => write_json(&mut sock, "200 OK", json!({ "ok": true, "count": count })).await,
                Err(errors) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "errors": errors })).await,
            },
            Err(e) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e.to_string() })).await,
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
                write_json(
                    &mut sock,
                    "200 OK",
                    serde_json::to_value(RuleTestResponse {
                        host: host_raw.to_string(),
                        port,
                        target: target.display_name().to_string(),
                        resolved,
                        matched_rule_index: decision.matched_rule_index,
                        matched_rule: decision.matched_rule,
                    })
                    .unwrap(),
                )
                .await;
            }
            Err(e) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e.to_string() })).await,
        },
        ("GET", "/api/logs") => {
            let since = req.query.get("since").and_then(|v| v.parse().ok()).unwrap_or(0);
            let limit = req.query.get("limit").and_then(|v| v.parse().ok()).unwrap_or(200);
            write_json(&mut sock, "200 OK", json!({ "logs": sup.logs.query(since, limit) })).await;
        }
        ("GET", "/api/connections") => {
            let since = req.query.get("since").and_then(|v| v.parse().ok()).unwrap_or(0);
            let limit = req.query.get("limit").and_then(|v| v.parse().ok()).unwrap_or(500);
            let (connections, seq) = sup.connections.query(since, limit);
            write_json(
                &mut sock,
                "200 OK",
                json!({ "connections": connections, "seq": seq }),
            )
            .await;
        }
        ("POST", "/api/connections/clear") => {
            sup.connections.clear();
            write_json(&mut sock, "200 OK", json!({ "ok": true })).await;
        }
        ("GET", "/api/config") => {
            let yaml = sup.config.read().unwrap().to_yaml_string().unwrap_or_default();
            write_resp(&mut sock, "200 OK", "application/x-yaml; charset=utf-8", yaml.as_bytes()).await;
        }
        ("PUT", "/api/config") => {
            let yaml = String::from_utf8_lossy(&req.body).to_string();
            match MultiCoreConfig::from_yaml_str(&yaml) {
                Ok(new_cfg) => {
                    sup.apply_config(new_cfg);
                    write_json(&mut sock, "200 OK", json!({ "ok": true })).await;
                }
                Err(e) => write_json(&mut sock, "400 Bad Request", json!({ "ok": false, "error": e.to_string() })).await,
            }
        }
        _ => write_json(&mut sock, "404 Not Found", json!({ "error": "not found" })).await,
    }
    Ok(())
}
