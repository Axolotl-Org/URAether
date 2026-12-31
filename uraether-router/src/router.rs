//! Outer unified SOCKS5 (TCP + UDP) and HTTP/HTTPS proxy server.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use uraether_config::{RouteDecision, RouteHost, RouteTarget, RuleType};

use crate::sniff;
use crate::supervisor::{CoreMetrics, Supervisor};
use crate::upstream::{ATYP_DOMAIN, ATYP_V4, ATYP_V6, CMD_CONNECT, CMD_UDP_ASSOCIATE, REP_OK, VER};

const REP_GENERAL: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_NOT_SUPPORTED: u8 = 0x07;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SNIFF_TIMEOUT: Duration = Duration::from_millis(400);
const HALF_CLOSE_LINGER: Duration = Duration::from_secs(30);
const HTTP_HEAD_LIMIT: usize = 16 * 1024;
const RELAY_BUF: usize = 32 * 1024;

#[derive(Debug, Clone)]
enum Target {
    Ip(IpAddr),
    Domain(String),
}

impl Target {
    fn as_route_host(&self) -> RouteHost<'_> {
        match self {
            Target::Domain(n) => RouteHost::Domain(n.as_str()),
            Target::Ip(ip) => RouteHost::Ip(*ip),
        }
    }

    fn as_string(&self) -> String {
        match self {
            Target::Domain(n) => n.clone(),
            Target::Ip(ip) => ip.to_string(),
        }
    }
}

pub async fn serve_socks(listener: TcpListener, sup: Arc<Supervisor>) -> std::io::Result<()> {
    let listen = listener.local_addr()?;
    *sup.socks_addr.write().unwrap() = Some(listen);
    sup.logs
        .push("info", "router", format!("外层 SOCKS5 监听于 {listen}"));

    loop {
        match listener.accept().await {
            Ok((sock, _peer)) => {
                let sup = Arc::clone(&sup);
                tokio::spawn(async move {
                    let _ = handle_socks_client(sock, sup).await;
                });
            }
            Err(e) => {
                log::debug!("socks accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

pub async fn serve_http(listener: TcpListener, sup: Arc<Supervisor>) -> std::io::Result<()> {
    let listen = listener.local_addr()?;
    *sup.http_addr.write().unwrap() = Some(listen);
    sup.logs
        .push("info", "router", format!("外层 HTTP 代理监听于 {listen}"));

    loop {
        match listener.accept().await {
            Ok((sock, _peer)) => {
                let sup = Arc::clone(&sup);
                tokio::spawn(async move {
                    let _ = handle_http_client(sock, sup).await;
                });
            }
            Err(e) => {
                log::debug!("http accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn decide_route_async(
    sup: &Supervisor,
    target: &Target,
    sniffed: Option<&str>,
    port: u16,
) -> RouteDecision {
    let table = Arc::clone(&sup.route_table.read().unwrap());
    let mut resolved_ips: Option<Vec<IpAddr>> = None;

    for (idx, rule) in table.rules().iter().enumerate() {
        let matched = if rule.rule_type == RuleType::Match {
            true
        } else if sniffed.is_some_and(|name| rule.matches(RouteHost::Domain(name), port))
            || rule.matches(target.as_route_host(), port)
        {
            true
        } else if !rule.no_resolve
            && matches!(
                rule.rule_type,
                RuleType::IpCidr | RuleType::IpCidr6 | RuleType::GeoIp
            )
        {
            if let Target::Domain(domain) = target {
                if resolved_ips.is_none() {
                    let ips = tokio::time::timeout(
                        Duration::from_millis(1500),
                        tokio::net::lookup_host((domain.as_str(), port)),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map(|it| it.map(|a| a.ip()).collect::<Vec<_>>())
                    .unwrap_or_default();
                    resolved_ips = Some(ips);
                }
                resolved_ips
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|ip| rule.matches(RouteHost::Ip(*ip), port))
            } else {
                false
            }
        } else {
            false
        };

        if matched {
            return RouteDecision {
                target: rule.target.clone(),
                matched_rule_index: Some(idx),
                matched_rule: Some(rule.raw.clone()),
                no_resolve: rule.no_resolve,
            };
        }
    }

    RouteDecision {
        target: table.default_target().clone(),
        matched_rule_index: None,
        matched_rule: None,
        no_resolve: false,
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn direct_target_allowed(client: IpAddr, target: IpAddr) -> bool {
    let t = normalize_ip(target);
    if t.is_loopback() || t.is_unspecified() {
        return normalize_ip(client).is_loopback();
    }
    true
}

async fn connect_direct(
    host: &str,
    port: u16,
    client: IpAddr,
    outbound_if: Option<u32>,
) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        if !direct_target_allowed(client, addr.ip()) {
            last_err = Some(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "only local clients may reach loopback directly",
            ));
            continue;
        }
        match crate::tun::sysroute::connect_tcp_bound(addr, outbound_if).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, format!("{host} unresolved"))
    }))
}

async fn read_socks_request(sock: &mut TcpStream) -> std::io::Result<(u8, Target, u16)> {
    let mut prefix = [0u8; 2];
    sock.read_exact(&mut prefix).await?;
    if prefix[0] != VER {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad socks version",
        ));
    }
    let mut methods = vec![0u8; prefix[1] as usize];
    sock.read_exact(&mut methods).await?;
    sock.write_all(&[VER, 0x00]).await?;

    let mut head = [0u8; 4];
    sock.read_exact(&mut head).await?;
    if head[0] != VER {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad socks request version",
        ));
    }
    let target = match head[3] {
        ATYP_V4 => {
            let mut b = [0u8; 4];
            sock.read_exact(&mut b).await?;
            Target::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        ATYP_V6 => {
            let mut b = [0u8; 16];
            sock.read_exact(&mut b).await?;
            Target::Ip(IpAddr::V6(b.into()))
        }
        ATYP_DOMAIN => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await?;
            let mut name = vec![0u8; l[0] as usize];
            sock.read_exact(&mut name).await?;
            Target::Domain(String::from_utf8_lossy(&name).to_string())
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unsupported atyp",
            ))
        }
    };
    let mut p = [0u8; 2];
    sock.read_exact(&mut p).await?;
    Ok((head[1], target, u16::from_be_bytes(p)))
}

async fn reply_socks(sock: &mut TcpStream, code: u8) {
    let _ = sock
        .write_all(&[VER, code, 0x00, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await;
}

async fn reply_bound(sock: &mut TcpStream, bound: SocketAddr) -> std::io::Result<()> {
    let mut buf = vec![VER, REP_OK, 0x00];
    match bound.ip() {
        IpAddr::V4(v4) => {
            buf.push(ATYP_V4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(ATYP_V6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&bound.port().to_be_bytes());
    sock.write_all(&buf).await
}

async fn handle_socks_client(mut sock: TcpStream, sup: Arc<Supervisor>) -> std::io::Result<()> {
    let (cmd, target, port) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_socks_request(&mut sock))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timeout"))??;

    if cmd == CMD_UDP_ASSOCIATE {
        return handle_udp_associate(sock, sup, target).await;
    }
    if cmd != CMD_CONNECT {
        reply_socks(&mut sock, REP_NOT_SUPPORTED).await;
        return Ok(());
    }

    let mut head = Vec::new();
    let mut replied = false;
    let mut sniffed: Option<String> = None;

    let should_sniff = matches!(target, Target::Ip(_))
        && sup.config.read().unwrap().sniff
        && sup.route_table.read().unwrap().has_domain_rules();

    if should_sniff {
        reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
        replied = true;
        let mut buf = vec![0u8; sniff::PEEK_BUDGET];
        match tokio::time::timeout(SNIFF_TIMEOUT, sock.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return Ok(()),
            Ok(Ok(n)) => {
                buf.truncate(n);
                sniffed = sniff::hostname(&buf);
                head = buf;
            }
            Err(_) => {}
        }
    }

    let display_host = sniffed.clone().unwrap_or_else(|| target.as_string());
    let target_ip = match target {
        Target::Ip(ip) => Some(ip),
        Target::Domain(_) => None,
    };
    let decision = decide_route_async(&sup, &target, sniffed.as_deref(), port).await;

    match &decision.target {
        RouteTarget::Reject => {
            sup.record_connection("tcp", &display_host, port, target_ip, "REJECT", &decision, None);
            if !replied {
                reply_socks(&mut sock, REP_NOT_ALLOWED).await;
            }
            Ok(())
        }
        RouteTarget::Direct => {
            sup.record_connection("tcp", &display_host, port, target_ip, "DIRECT", &decision, None);
            let client_ip = sock.peer_addr()?.ip();
            let host = target.as_string();
            let mut remote = match tokio::time::timeout(
                DIRECT_CONNECT_TIMEOUT,
                connect_direct(&host, port, client_ip, sup.outbound_if_index()),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    if !replied {
                        let code = if e.kind() == std::io::ErrorKind::PermissionDenied {
                            REP_NOT_ALLOWED
                        } else {
                            REP_GENERAL
                        };
                        reply_socks(&mut sock, code).await;
                    }
                    return Ok(());
                }
                Err(_) => {
                    if !replied {
                        reply_socks(&mut sock, REP_GENERAL).await;
                    }
                    return Ok(());
                }
            };
            if !replied {
                reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
            }
            if !head.is_empty() && remote.write_all(&head).await.is_err() {
                return Ok(());
            }
            relay_counted(sock, remote, sup, None).await;
            Ok(())
        }
        RouteTarget::Core(name) => {
            let Some(backend) = sup.resolve_target(name) else {
                sup.record_connection(
                    "tcp",
                    &display_host,
                    port,
                    target_ip,
                    &format!("UNAVAILABLE({name})"),
                    &decision,
                    None,
                );
                if !replied {
                    reply_socks(&mut sock, REP_GENERAL).await;
                }
                return Ok(());
            };
            sup.record_connection(
                "tcp",
                &display_host,
                port,
                target_ip,
                &backend.name,
                &decision,
                Some(backend.name.as_str()),
            );
            let host = sniffed.clone().unwrap_or_else(|| target.as_string());
            let mut remote = match backend.upstream.connect_host(&host, port).await {
                Ok(s) => s,
                Err(err) => {
                    sup.logs
                        .push("warn", &backend.name, format!("连接 {host}:{port} 失败: {err}"));
                    if !replied {
                        reply_socks(&mut sock, REP_GENERAL).await;
                    }
                    return Ok(());
                }
            };
            if !replied {
                reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
            }
            if !head.is_empty() && remote.write_all(&head).await.is_err() {
                return Ok(());
            }
            relay_counted(sock, remote, sup, Some(backend.metrics)).await;
            Ok(())
        }
    }
}

struct HttpReq {
    authority: String,
    port: u16,
    rewritten: Option<String>,
}

fn parse_authority(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((h.to_string(), p));
    }
    match raw.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse::<u16>().ok()?)),
        _ => Some((raw.to_string(), default_port)),
    }
}

fn parse_http_request_line(line: &str) -> Option<HttpReq> {
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (authority, port) = parse_authority(target, 443)?;
        return Some(HttpReq {
            authority,
            port,
            rewritten: None,
        });
    }
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))?;
    let (auth_part, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (authority, port) = parse_authority(auth_part, 80)?;
    Some(HttpReq {
        authority,
        port,
        rewritten: Some(format!("{method} {path} {version}\r\n")),
    })
}

fn forwarded_head(line: &str, head: &str) -> String {
    let rest = head.split_once("\r\n").map(|(_, t)| t).unwrap_or("");
    let mut out = String::from(line);
    for field in rest.split("\r\n").filter(|f| !f.is_empty()) {
        let is_hop = field.split_once(':').is_some_and(|(k, _)| {
            ["connection", "proxy-connection", "keep-alive"]
                .iter()
                .any(|h| k.trim().eq_ignore_ascii_case(h))
        });
        if !is_hop {
            out.push_str(field);
            out.push_str("\r\n");
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

async fn handle_http_client(mut sock: TcpStream, sup: Arc<Supervisor>) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let (head, early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            let n = sock.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "closed",
                ));
            }
            let from = buf.len().saturating_sub(3);
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
                let early = buf.split_off(from + pos + 4);
                return Ok((buf, early));
            }
            if buf.len() > HTTP_HEAD_LIMIT {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "http head too large",
                ));
            }
        }
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "http timeout"))??;

    let text = String::from_utf8_lossy(&head).to_string();
    let first_line = text.lines().next().unwrap_or_default();
    let Some(req) = parse_http_request_line(first_line) else {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    };

    let target = match req.authority.parse::<IpAddr>() {
        Ok(ip) => Target::Ip(ip),
        Err(_) => Target::Domain(req.authority.clone()),
    };
    let target_ip = match target {
        Target::Ip(ip) => Some(ip),
        Target::Domain(_) => None,
    };
    let decision = decide_route_async(&sup, &target, None, req.port).await;

    let (mut remote, metrics) = match &decision.target {
        RouteTarget::Reject => {
            sup.record_connection("http", &req.authority, req.port, target_ip, "REJECT", &decision, None);
            let _ = sock
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        RouteTarget::Direct => {
            sup.record_connection("http", &req.authority, req.port, target_ip, "DIRECT", &decision, None);
            let client_ip = sock.peer_addr()?.ip();
            match tokio::time::timeout(
                DIRECT_CONNECT_TIMEOUT,
                connect_direct(&req.authority, req.port, client_ip, sup.outbound_if_index()),
            )
            .await
            {
                Ok(Ok(s)) => (s, None),
                _ => {
                    let _ = sock
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    return Ok(());
                }
            }
        }
        RouteTarget::Core(name) => {
            let Some(backend) = sup.resolve_target(name) else {
                sup.record_connection(
                    "http",
                    &req.authority,
                    req.port,
                    target_ip,
                    &format!("UNAVAILABLE({name})"),
                    &decision,
                    None,
                );
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            };
            sup.record_connection(
                "http",
                &req.authority,
                req.port,
                target_ip,
                &backend.name,
                &decision,
                Some(backend.name.as_str()),
            );
            match backend
                .upstream
                .connect_host(&req.authority, req.port)
                .await
            {
                Ok(s) => (s, Some(backend.metrics)),
                Err(err) => {
                    sup.logs.push(
                        "warn",
                        &backend.name,
                        format!("HTTP 连接 {}:{} 失败: {err}", req.authority, req.port),
                    );
                    let _ = sock
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    return Ok(());
                }
            }
        }
    };

    match &req.rewritten {
        Some(line) => {
            remote
                .write_all(forwarded_head(line, &text).as_bytes())
                .await?;
        }
        None => {
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
        }
    }
    if !early.is_empty() {
        remote.write_all(&early).await?;
    }
    remote.flush().await?;
    relay_counted(sock, remote, sup, metrics).await;
    Ok(())
}

fn parse_udp_packet(buf: &[u8]) -> Option<(Target, u16, Vec<u8>)> {
    if buf.len() < 4 || buf[2] != 0 {
        return None;
    }
    let mut pos = 4;
    let target = match buf[3] {
        ATYP_V4 => {
            if buf.len() < pos + 4 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            pos += 4;
            Target::Ip(IpAddr::V4(ip))
        }
        ATYP_V6 => {
            if buf.len() < pos + 16 {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            Target::Ip(IpAddr::V6(b.into()))
        }
        ATYP_DOMAIN => {
            let l = *buf.get(pos)? as usize;
            pos += 1;
            if buf.len() < pos + l {
                return None;
            }
            let s = String::from_utf8_lossy(&buf[pos..pos + l]).to_string();
            pos += l;
            Target::Domain(s)
        }
        _ => return None,
    };
    if buf.len() < pos + 2 {
        return None;
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    Some((target, port, buf[pos..].to_vec()))
}

fn build_udp_reply(src: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0x00, 0x00, 0x00];
    match src.ip() {
        IpAddr::V4(v4) => {
            pkt.push(ATYP_V4);
            pkt.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            pkt.push(ATYP_V6);
            pkt.extend_from_slice(&v6.octets());
        }
    }
    pkt.extend_from_slice(&src.port().to_be_bytes());
    pkt.extend_from_slice(data);
    pkt
}

async fn handle_udp_associate(
    mut sock: TcpStream,
    sup: Arc<Supervisor>,
    requested: Target,
) -> std::io::Result<()> {
    let control_peer = sock.peer_addr()?;
    let expected_ip = match requested {
        Target::Ip(ip) if !ip.is_unspecified() => normalize_ip(ip),
        _ => normalize_ip(control_peer.ip()),
    };
    let bind_ip = normalize_ip(sock.local_addr()?.ip());
    let relay = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    reply_bound(&mut sock, relay.local_addr()?).await?;

    let direct_relay = crate::tun::sysroute::bind_udp_bound(true, sup.outbound_if_index())?;
    let mut client: Option<SocketAddr> = None;
    let mut cached_relay: Option<(String, crate::upstream::UdpRelay)> = None;
    let mut cbuf = vec![0u8; 65535];
    let mut dbuf = vec![0u8; 65535];
    let mut ubuf = vec![0u8; 65535];
    let mut ctrl = [0u8; 256];
    let mut route_gen = sup.subscribe_route_gen();

    loop {
        tokio::select! {
            res = route_gen.changed() => {
                if res.is_err() {
                    break;
                }
                cached_relay = None;
            }
            r = relay.recv_from(&mut cbuf) => {
                let (n, from) = match r { Ok(v) => v, Err(_) => break };
                let allowed = match client {
                    Some(known) => known == from,
                    None => normalize_ip(from.ip()) == expected_ip,
                };
                if !allowed { continue; }
                if client.is_none() { client = Some(from); }
                let Some((dst, dst_port, payload)) = parse_udp_packet(&cbuf[..n]) else { continue };
                let decision = decide_route_async(&sup, &dst, None, dst_port).await;
                match &decision.target {
                    RouteTarget::Reject => continue,
                    RouteTarget::Direct => {
                        let resolved = match &dst {
                            Target::Ip(ip) => Some(SocketAddr::new(*ip, dst_port)),
                            Target::Domain(name) => tokio::net::lookup_host((name.as_str(), dst_port))
                                .await.ok().and_then(|mut it| it.next()),
                        };
                        if let Some(addr) = resolved {
                            if direct_target_allowed(control_peer.ip(), addr.ip()) {
                                let _ = direct_relay.send_to(&payload, addr).await;
                            }
                        }
                    }
                    RouteTarget::Core(name) => {
                        let Some(backend) = sup.resolve_target(name) else { continue };
                        let resolved = match &dst {
                            Target::Ip(ip) => Some(SocketAddr::new(*ip, dst_port)),
                            Target::Domain(d) => tokio::net::lookup_host((d.as_str(), dst_port))
                                .await.ok().and_then(|mut it| it.next()),
                        };
                        let Some(addr) = resolved else { continue };
                        if cached_relay.as_ref().is_none_or(|(n, _)| n != &backend.name) {
                            match backend.upstream.associate().await {
                                Ok(r) => cached_relay = Some((backend.name.clone(), r)),
                                Err(_) => continue,
                            }
                        }
                        if let Some((_, ur)) = &cached_relay {
                            let _ = ur.send_to(&payload, addr).await;
                        }
                    }
                }
            }
            r = direct_relay.recv_from(&mut dbuf) => {
                if let (Ok((n, from)), Some(c)) = (r, client) {
                    let pkt = build_udp_reply(from, &dbuf[..n]);
                    let _ = relay.send_to(&pkt, c).await;
                }
            }
            r = async {
                match &cached_relay {
                    Some((_, ur)) => ur.recv_from(&mut ubuf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let (Ok((n, from)), Some(c)) = (r, client) {
                    let pkt = build_udp_reply(from, &ubuf[..n]);
                    let _ = relay.send_to(&pkt, c).await;
                }
            }
            r = sock.read(&mut ctrl) => {
                match r { Ok(0) | Err(_) => break, Ok(_) => {} }
            }
        }
    }
    Ok(())
}

async fn relay_counted(
    client: TcpStream,
    remote: TcpStream,
    sup: Arc<Supervisor>,
    metrics: Option<Arc<CoreMetrics>>,
) {
    relay_counted_io(client, remote, sup, metrics, true).await;
}

pub(crate) async fn relay_counted_io<C, R>(
    client: C,
    remote: R,
    sup: Arc<Supervisor>,
    metrics: Option<Arc<CoreMetrics>>,
    reset_on_route_change: bool,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    sup.total_active.fetch_add(1, Ordering::Relaxed);
    if let Some(m) = &metrics {
        m.active_conns.fetch_add(1, Ordering::Relaxed);
    }

    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut rr, mut rw) = tokio::io::split(remote);

    let sup_up = Arc::clone(&sup);
    let m_up = metrics.clone();
    let upload = async move {
        let mut buf = vec![0u8; RELAY_BUF];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if rw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    sup_up.total_tx.fetch_add(n as u64, Ordering::Relaxed);
                    if let Some(m) = &m_up {
                        m.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
        }
        let _ = rw.shutdown().await;
    };

    let sup_dn = Arc::clone(&sup);
    let m_dn = metrics.clone();
    let download = async move {
        let mut buf = vec![0u8; RELAY_BUF];
        loop {
            match rr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    sup_dn.total_rx.fetch_add(n as u64, Ordering::Relaxed);
                    if let Some(m) = &m_dn {
                        m.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };

    let mut route_gen = sup.subscribe_route_gen();
    tokio::pin!(upload);
    tokio::pin!(download);
    let mut up_done = false;
    let mut down_done = false;
    while !(up_done && down_done) {
        tokio::select! {
            _ = route_gen.changed(), if reset_on_route_change => {
                break;
            }
            _ = &mut upload, if !up_done => {
                up_done = true;
                if !down_done {
                    let _ = tokio::time::timeout(HALF_CLOSE_LINGER, &mut download).await;
                    down_done = true;
                }
            }
            _ = &mut download, if !down_done => {
                down_done = true;
                if !up_done {
                    let _ = tokio::time::timeout(HALF_CLOSE_LINGER, &mut upload).await;
                    up_done = true;
                }
            }
        }
    }

    sup.total_active.fetch_sub(1, Ordering::Relaxed);
    if let Some(m) = &metrics {
        m.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}
