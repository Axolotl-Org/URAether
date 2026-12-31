use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use uraether_config::{RouteDecision, RouteHost, RouteTarget};

use crate::error::{AetherError, Result};
use crate::multicore::supervisor::{CoreMetrics, Supervisor};
use crate::socks::{
    self, build_udp_reply, client_limit, connect_direct, direct_target_allowed, enable_keepalive,
    expected_udp_source, forwarded_head, half_close_linger, parse_request_line, parse_udp_request,
    read_head, read_request, read_sniff_head, refuse, reply, reply_bound, sniff_enabled,
    udp_relay_address, udp_source_allowed, Target, CMD_CONNECT, CMD_UDP_ASSOCIATE,
    REP_GENERAL, REP_NOT_ALLOWED, REP_NOT_SUPPORTED,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_BUF: usize = 32 * 1024;

pub async fn serve_socks(listener: TcpListener, sup: Arc<Supervisor>) -> Result<()> {
    let listen = listener.local_addr()?;
    *sup.socks_addr.write().unwrap() = Some(listen);
    sup.logs
        .push("info", "router", format!("多核心 SOCKS5 监听于 {listen}"));
    socks::warn_if_world_reachable("multicore socks5", listen);

    socks::accept_clients(listener, "multicore socks5", client_limit(), move |sock, peer| {
        let sup = Arc::clone(&sup);
        async move {
            if let Err(e) = handle_socks_client(sock, sup).await {
                log::debug!("[multicore] socks client {peer} ended: {e}");
            }
        }
    })
    .await
}

pub async fn serve_http(listener: TcpListener, sup: Arc<Supervisor>) -> Result<()> {
    let listen = listener.local_addr()?;
    *sup.http_addr.write().unwrap() = Some(listen);
    sup.logs
        .push("info", "router", format!("多核心 HTTP 代理监听于 {listen}"));
    socks::warn_if_world_reachable("multicore http", listen);

    socks::accept_clients(listener, "multicore http", client_limit(), move |sock, peer| {
        let sup = Arc::clone(&sup);
        async move {
            if let Err(e) = handle_http_client(sock, sup).await {
                log::debug!("[multicore] http client {peer} ended: {e}");
            }
        }
    })
    .await
}

fn target_to_host(target: &Target) -> RouteHost<'_> {
    match target {
        Target::Domain(name) => RouteHost::Domain(name.as_str()),
        Target::Ip(ip) => RouteHost::Ip(*ip),
    }
}

fn target_host_string(target: &Target) -> String {
    match target {
        Target::Domain(name) => name.clone(),
        Target::Ip(ip) => ip.to_string(),
    }
}

fn decide_route(sup: &Supervisor, target: &Target, sniffed: Option<&str>, port: u16) -> RouteDecision {
    sup.route_table
        .read()
        .unwrap()
        .decide_with_sniff(target_to_host(target), sniffed, port)
}

fn log_route(sup: &Supervisor, proto: &str, host: &str, port: u16, dest: &str, decision: &RouteDecision) {
    let rule_info = decision.matched_rule.as_deref().unwrap_or("DEFAULT");
    sup.logs.push(
        "info",
        "route",
        format!("{proto} {host}:{port} -> {dest} ({rule_info})"),
    );
}

async fn handle_socks_client(mut sock: TcpStream, sup: Arc<Supervisor>) -> Result<()> {
    let (cmd, target, port) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut sock))
        .await
        .map_err(|_| AetherError::from(socks::SocksError::HandshakeTimeout))??;

    if cmd == CMD_UDP_ASSOCIATE {
        return handle_udp_associate(sock, sup, target).await;
    }
    if cmd != CMD_CONNECT {
        let _ = reply(&mut sock, REP_NOT_SUPPORTED).await;
        return Err(AetherError::from(socks::SocksError::NotCarried));
    }

    let mut head = Vec::new();
    let mut replied = false;
    let mut sniffed: Option<String> = None;

    let should_sniff = matches!(target, Target::Ip(_))
        && sup.config.read().unwrap().sniff
        && sniff_enabled()
        && sup.route_table.read().unwrap().has_domain_rules();

    if should_sniff {
        reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
        replied = true;
        if let Some(bytes) = read_sniff_head(&mut sock).await {
            if !bytes.is_empty() {
                sniffed = crate::sniff::hostname(&bytes);
            }
            head = bytes;
        } else {
            return Ok(());
        }
    }

    let display_host = sniffed
        .clone()
        .unwrap_or_else(|| target_host_string(&target));
    let decision = decide_route(&sup, &target, sniffed.as_deref(), port);

    match &decision.target {
        RouteTarget::Reject => {
            log_route(&sup, "tcp", &display_host, port, "REJECT", &decision);
            if !replied {
                let _ = reply(&mut sock, REP_NOT_ALLOWED).await;
            }
            Ok(())
        }
        RouteTarget::Direct => {
            log_route(&sup, "tcp", &display_host, port, "DIRECT", &decision);
            let client_ip = sock.peer_addr()?.ip();
            let host = target_host_string(&target);
            let mut remote = match tokio::time::timeout(
                DIRECT_CONNECT_TIMEOUT,
                connect_direct(&host, port, client_ip),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    let code = if err.kind() == std::io::ErrorKind::PermissionDenied {
                        REP_NOT_ALLOWED
                    } else {
                        REP_GENERAL
                    };
                    refuse(&mut sock, replied, code).await;
                    return Ok(());
                }
                Err(_) => {
                    refuse(&mut sock, replied, REP_GENERAL).await;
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
        RouteTarget::Core(core_name) => {
            let Some(backend) = sup.resolve_target(core_name) else {
                log_route(
                    &sup,
                    "tcp",
                    &display_host,
                    port,
                    &format!("UNAVAILABLE({core_name})"),
                    &decision,
                );
                refuse(&mut sock, replied, REP_GENERAL).await;
                return Ok(());
            };
            log_route(&sup, "tcp", &display_host, port, &backend.name, &decision);
            let host = sniffed
                .clone()
                .unwrap_or_else(|| target_host_string(&target));
            let mut remote = match backend.upstream.connect_host(&host, port).await {
                Ok(s) => s,
                Err(err) => {
                    sup.logs.push(
                        "warn",
                        &backend.name,
                        format!("连接 {host}:{port} 失败: {}", err.detail()),
                    );
                    refuse(&mut sock, replied, REP_GENERAL).await;
                    return Ok(());
                }
            };
            let _ = remote.set_nodelay(true);
            enable_keepalive(&remote);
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

async fn handle_http_client(mut sock: TcpStream, sup: Arc<Supervisor>) -> Result<()> {
    let (head, early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(&mut sock))
        .await
        .map_err(|_| AetherError::Other("http handshake timeout".into()))??;
    let text = String::from_utf8_lossy(&head).to_string();
    let first_line = text.lines().next().unwrap_or_default();

    let Some(request) = parse_request_line(first_line) else {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    };

    let target = match request.authority.parse::<IpAddr>() {
        Ok(ip) => Target::Ip(ip),
        Err(_) => Target::Domain(request.authority.clone()),
    };
    let decision = decide_route(&sup, &target, None, request.port);

    let (mut remote, metrics) = match &decision.target {
        RouteTarget::Reject => {
            log_route(
                &sup,
                "http",
                &request.authority,
                request.port,
                "REJECT",
                &decision,
            );
            let _ = sock
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        RouteTarget::Direct => {
            log_route(
                &sup,
                "http",
                &request.authority,
                request.port,
                "DIRECT",
                &decision,
            );
            let client_ip = sock.peer_addr()?.ip();
            match tokio::time::timeout(
                DIRECT_CONNECT_TIMEOUT,
                connect_direct(&request.authority, request.port, client_ip),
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
        RouteTarget::Core(core_name) => {
            let Some(backend) = sup.resolve_target(core_name) else {
                log_route(
                    &sup,
                    "http",
                    &request.authority,
                    request.port,
                    &format!("UNAVAILABLE({core_name})"),
                    &decision,
                );
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            };
            log_route(
                &sup,
                "http",
                &request.authority,
                request.port,
                &backend.name,
                &decision,
            );
            match backend
                .upstream
                .connect_host(&request.authority, request.port)
                .await
            {
                Ok(s) => (s, Some(backend.metrics)),
                Err(err) => {
                    sup.logs.push(
                        "warn",
                        &backend.name,
                        format!(
                            "HTTP 连接 {}:{} 失败: {}",
                            request.authority,
                            request.port,
                            err.detail()
                        ),
                    );
                    let _ = sock
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    return Ok(());
                }
            }
        }
    };

    match &request.rewritten {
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

async fn handle_udp_associate(
    mut sock: TcpStream,
    sup: Arc<Supervisor>,
    requested: Target,
) -> Result<()> {
    let control_peer = sock.peer_addr()?;
    let expected_ip = expected_udp_source(control_peer, &requested);

    let relay = UdpSocket::bind(udp_relay_address(&sock)?).await?;
    let relay_addr = relay.local_addr()?;
    reply_bound(&mut sock, relay_addr).await?;

    let direct_relay = crate::egress::udp_bind("0.0.0.0:0".parse().expect("wildcard"))?;
    let mut client: Option<SocketAddr> = None;
    let mut cached_relay: Option<(String, crate::upstream::UdpRelay)> = None;
    let mut cbuf = vec![0u8; 65535];
    let mut dbuf = vec![0u8; 65535];
    let mut ubuf = vec![0u8; 65535];
    let mut ctrl = [0u8; 256];

    loop {
        tokio::select! {
            r = relay.recv_from(&mut cbuf) => {
                let (n, from) = match r { Ok(v) => v, Err(_) => break };
                if !udp_source_allowed(expected_ip, client, from) {
                    continue;
                }
                if client.is_none() {
                    client = Some(from);
                }
                let Some((dst, (dst_port, payload))) = parse_udp_request(&cbuf[..n]) else {
                    continue;
                };
                let decision = decide_route(&sup, &dst, None, dst_port);
                match &decision.target {
                    RouteTarget::Reject => continue,
                    RouteTarget::Direct => {
                        let resolved = match &dst {
                            Target::Ip(ip) => Some(SocketAddr::new(*ip, dst_port)),
                            Target::Domain(name) => tokio::net::lookup_host((name.as_str(), dst_port))
                                .await
                                .ok()
                                .and_then(|mut it| it.next()),
                        };
                        if let Some(addr) = resolved {
                            if direct_target_allowed(control_peer.ip(), addr.ip()) {
                                let _ = direct_relay.send_to(&payload, addr).await;
                            }
                        }
                    }
                    RouteTarget::Core(core_name) => {
                        let Some(backend) = sup.resolve_target(core_name) else {
                            continue;
                        };
                        let resolved_addr = match &dst {
                            Target::Ip(ip) => Some(SocketAddr::new(*ip, dst_port)),
                            Target::Domain(name) => tokio::net::lookup_host((name.as_str(), dst_port))
                                .await
                                .ok()
                                .and_then(|mut it| it.next()),
                        };
                        let Some(target_addr) = resolved_addr else {
                            continue;
                        };
                        let need_new = cached_relay
                            .as_ref()
                            .is_none_or(|(name, _)| name != &backend.name);
                        if need_new {
                            match backend.upstream.associate().await {
                                Ok(r) => cached_relay = Some((backend.name.clone(), r)),
                                Err(_) => continue,
                            }
                        }
                        if let Some((_, udp_rel)) = &cached_relay {
                            let _ = udp_rel.send_to(&payload, target_addr).await;
                        }
                    }
                }
            }
            r = direct_relay.recv_from(&mut dbuf) => {
                let (n, from) = match r { Ok(v) => v, Err(_) => continue };
                if let Some(c) = client {
                    let pkt = build_udp_reply(from, &dbuf[..n]);
                    let _ = relay.send_to(&pkt, c).await;
                }
            }
            r = async {
                match &cached_relay {
                    Some((_, udp_rel)) => udp_rel.recv_from(&mut ubuf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, from)) = r {
                    if let Some(c) = client {
                        let pkt = build_udp_reply(from, &ubuf[..n]);
                        let _ = relay.send_to(&pkt, c).await;
                    }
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
    sup.total_active.fetch_add(1, Ordering::Relaxed);
    if let Some(m) = &metrics {
        m.active_conns.fetch_add(1, Ordering::Relaxed);
    }

    let (mut cr, mut cw) = client.into_split();
    let (mut rr, mut rw) = remote.into_split();
    let linger = half_close_linger();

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
                    let n64 = n as u64;
                    sup_up.total_tx.fetch_add(n64, Ordering::Relaxed);
                    if let Some(m) = &m_up {
                        m.tx_bytes.fetch_add(n64, Ordering::Relaxed);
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
                    let n64 = n as u64;
                    sup_dn.total_rx.fetch_add(n64, Ordering::Relaxed);
                    if let Some(m) = &m_dn {
                        m.rx_bytes.fetch_add(n64, Ordering::Relaxed);
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };

    tokio::pin!(upload);
    tokio::pin!(download);
    let mut up_done = false;
    let mut down_done = false;
    while !(up_done && down_done) {
        tokio::select! {
            _ = &mut upload, if !up_done => {
                up_done = true;
                if !down_done {
                    let _ = tokio::time::timeout(linger, &mut download).await;
                    down_done = true;
                }
            }
            _ = &mut download, if !down_done => {
                down_done = true;
                if !up_done {
                    let _ = tokio::time::timeout(linger, &mut upload).await;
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
